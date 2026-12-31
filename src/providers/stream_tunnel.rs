use std::future::Future;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::ipc::DaemonMetrics;
use crate::net::tun::TunDevice;
use crate::providers::wait_disconnect;

const TX_DATA_BACKPRESSURE_BYTES: usize = 256 * 1024;
const TX_CTRL_MAX_BYTES: usize = 64 * 1024;
const RX_MAX_BUFFERED_BYTES: usize = 128 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const DISCONNECT_FLUSH_TIMEOUT: Duration = Duration::from_millis(300);

/// Packet I/O abstraction implemented by `TunDevice` (and mock `duplex` adapters in E2E tests).
pub trait PacketIo {
    fn iface_name(&self) -> Option<&str> {
        None
    }
    fn read_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + 'a;
    fn write_packet<'a>(&'a self, pkt: &'a [u8]) -> impl Future<Output = io::Result<usize>> + 'a;
}

impl PacketIo for TunDevice {
    fn iface_name(&self) -> Option<&str> {
        Some(self.name())
    }

    fn read_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + 'a {
        TunDevice::read_packet(self, buf)
    }

    fn write_packet<'a>(&'a self, pkt: &'a [u8]) -> impl Future<Output = io::Result<usize>> + 'a {
        TunDevice::write_packet(self, pkt)
    }
}

/// Action produced by decoding a single inbound tunnel frame.
pub enum FrameAction {
    /// Decoded IPv4 packet was written into `rx_pkt`.
    IpPacket,
    /// Control frame(s) (if any) were appended to `ctrl_out`.
    Control,
    /// Peer requested shutdown (optional final reply was appended to `ctrl_out`).
    Terminate(String),
}

/// Cursor-tracked receive buffer eliminating `O(n)` memmoves per decoded frame.
pub struct RxBuffer {
    buf: Vec<u8>,
    pos: usize,
}

impl RxBuffer {
    pub fn with_initial(initial: Vec<u8>) -> Self {
        let mut buf = initial;
        buf.reserve(16 * 1024);
        Self { buf, pos: 0 }
    }

    pub fn unread(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    pub fn consume(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n).min(self.buf.len());
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= 32 * 1024 && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    pub fn is_over_limit(&self) -> bool {
        self.buf.len().saturating_sub(self.pos) > RX_MAX_BUFFERED_BYTES
    }
}

pub trait StreamTunnelHandler {
    fn label(&self) -> &'static str;

    /// Encodes an outbound IPv4 packet directly into `out`, returning `Ok(true)` if written.
    fn encode_tx_ip(&mut self, ip_pkt: &[u8], out: &mut Vec<u8>) -> Result<bool>;

    /// Attempts to decode one frame from `rx_buf`. Returns `Ok(None)` when more bytes are needed.
    fn try_decode_rx(
        &mut self,
        rx_buf: &mut RxBuffer,
        rx_pkt: &mut Vec<u8>,
        ctrl_out: &mut Vec<u8>,
    ) -> Result<Option<FrameAction>>;

    /// Handles a periodic keepalive tick, optionally appending an encoded probe to `ctrl_out`.
    fn on_keepalive_tick(&mut self, ctrl_out: &mut Vec<u8>) -> Result<()>;

    /// Appends an optional graceful disconnect frame to `ctrl_out`.
    fn encode_disconnect(&mut self, ctrl_out: &mut Vec<u8>);
}

fn promote_queued_writes(
    ctrl_buf: &mut Vec<u8>,
    data_buf: &mut Vec<u8>,
    in_flight: &mut Vec<u8>,
    write_offset: &mut usize,
    need_flush: &mut bool,
    write_deadline: &mut Option<tokio::time::Instant>,
    write_timeout: Duration,
) {
    if *write_offset < in_flight.len() {
        return;
    }
    in_flight.clear();
    *write_offset = 0;
    if !ctrl_buf.is_empty() {
        in_flight.extend_from_slice(ctrl_buf);
        ctrl_buf.clear();
    }
    if !data_buf.is_empty() {
        in_flight.extend_from_slice(data_buf);
        data_buf.clear();
    }
    if !in_flight.is_empty() {
        *need_flush = true;
        if write_deadline.is_none() {
            *write_deadline = Some(tokio::time::Instant::now() + write_timeout);
        }
    }
}

async fn flush_disconnect<W: AsyncWrite + Unpin>(
    tls_tx: &mut W,
    in_flight: &mut Vec<u8>,
    write_offset: &mut usize,
    ctrl_buf: &[u8],
) {
    let _ = tokio::time::timeout(DISCONNECT_FLUSH_TIMEOUT, async {
        if *write_offset < in_flight.len() {
            let _ = tls_tx.write_all(&in_flight[*write_offset..]).await;
            in_flight.clear();
            *write_offset = 0;
        }
        if !ctrl_buf.is_empty() {
            let _ = tls_tx.write_all(ctrl_buf).await;
        }
        let _ = tls_tx.flush().await;
    })
    .await;
}

/// Shared single-task, cancel-safe, buffered, coalescing stream-tunnel event loop
/// used by AnyConnect, F5, FortiNet, and GlobalProtect sessions.
#[allow(clippy::too_many_arguments)]
pub async fn run_stream_tunnel<S, T, H>(
    stream: &mut S,
    tun: Arc<T>,
    metrics: Arc<DaemonMetrics>,
    disconnect_rx: &mut watch::Receiver<bool>,
    tun_mtu: u16,
    initial_rx: Vec<u8>,
    keepalive_interval: Duration,
    handler: &mut H,
) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: PacketIo,
    H: StreamTunnelHandler,
{
    run_stream_tunnel_with_write_timeout(
        stream,
        tun,
        metrics,
        disconnect_rx,
        tun_mtu,
        initial_rx,
        keepalive_interval,
        WRITE_TIMEOUT,
        handler,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_stream_tunnel_with_write_timeout<S, T, H>(
    stream: &mut S,
    tun: Arc<T>,
    metrics: Arc<DaemonMetrics>,
    disconnect_rx: &mut watch::Receiver<bool>,
    tun_mtu: u16,
    initial_rx: Vec<u8>,
    keepalive_interval: Duration,
    write_timeout: Duration,
    handler: &mut H,
) -> String
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: PacketIo,
    H: StreamTunnelHandler,
{
    let (mut tls_rx, mut tls_tx) = tokio::io::split(stream);
    let mut rx_buf = RxBuffer::with_initial(initial_rx);
    let mut rx_pkt = Vec::with_capacity(usize::from(tun_mtu).max(2048));
    let mut tun_buf = vec![0u8; usize::from(tun_mtu).saturating_add(128).max(4096)];
    let mut ctrl_buf = Vec::with_capacity(1024);
    let mut data_buf = Vec::with_capacity(16 * 1024);
    let mut in_flight = Vec::with_capacity(16 * 1024);
    let mut write_offset = 0usize;
    let mut need_flush = false;
    let mut write_deadline: Option<tokio::time::Instant> = None;

    let mut keepalive = tokio::time::interval(keepalive_interval);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;

    // Drain any frames that arrived pipelined with the HTTP upgrade response.
    let mut initial_error: Option<String> = None;
    loop {
        match handler.try_decode_rx(&mut rx_buf, &mut rx_pkt, &mut ctrl_buf) {
            Ok(None) => break,
            Ok(Some(FrameAction::IpPacket)) => {
                if rx_pkt.first().map(|b| b >> 4) == Some(4) {
                    if let Err(e) = tun.write_packet(&rx_pkt).await {
                        warn!("TUN write failed: {e}");
                    } else {
                        metrics.rx_packets.fetch_add(1, Ordering::Relaxed);
                        metrics
                            .rx_bytes
                            .fetch_add(rx_pkt.len() as u64, Ordering::Relaxed);
                    }
                }
            }
            Ok(Some(FrameAction::Control)) => {}
            Ok(Some(FrameAction::Terminate(reason))) => {
                initial_error = Some(reason);
                break;
            }
            Err(e) => {
                initial_error = Some(format!("{} tunnel frame error: {e}", handler.label()));
                break;
            }
        }
    }

    if let Some(reason) = initial_error {
        flush_disconnect(&mut tls_tx, &mut in_flight, &mut write_offset, &ctrl_buf).await;
        return reason;
    }

    promote_queued_writes(
        &mut ctrl_buf,
        &mut data_buf,
        &mut in_flight,
        &mut write_offset,
        &mut need_flush,
        &mut write_deadline,
        write_timeout,
    );

    let reason = loop {
        let has_in_flight = write_offset < in_flight.len();
        let can_read_tun = data_buf.len() < TX_DATA_BACKPRESSURE_BYTES;

        tokio::select! {
            biased;
            _ = wait_disconnect(disconnect_rx) => {
                handler.encode_disconnect(&mut ctrl_buf);
                flush_disconnect(&mut tls_tx, &mut in_flight, &mut write_offset, &ctrl_buf).await;
                break "disconnected by user".to_string();
            }
            _ = async {
                if let Some(dl) = write_deadline {
                    tokio::time::sleep_until(dl).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if write_deadline.is_some() => {
                break format!("{} tunnel write timed out after {}s", handler.label(), write_timeout.as_secs());
            }
            tx_res = async {
                if has_in_flight {
                    tls_tx.write(&in_flight[write_offset..]).await.map(Some)
                } else {
                    tls_tx.flush().await.map(|()| None)
                }
            }, if has_in_flight || need_flush => {
                match tx_res {
                    Ok(Some(0)) => {
                        break format!("{} tunnel write error: unexpected EOF", handler.label());
                    }
                    Ok(Some(n)) => {
                        write_offset += n;
                        write_deadline = Some(tokio::time::Instant::now() + write_timeout);
                        if write_offset >= in_flight.len() {
                            promote_queued_writes(
                                &mut ctrl_buf,
                                &mut data_buf,
                                &mut in_flight,
                                &mut write_offset,
                                &mut need_flush,
                                &mut write_deadline,
                                write_timeout,
                            );
                        }
                    }
                    Ok(None) => {
                        need_flush = false;
                        write_deadline = None;
                    }
                    Err(e) => {
                        let op = if has_in_flight { "write" } else { "flush" };
                        break format!("{} tunnel {op} error: {e}", handler.label());
                    }
                }
            }
            r = tls_rx.read_buf(&mut rx_buf.buf) => {
                match r {
                    Ok(0) => {
                        break format!("{} tunnel closed: EOF", handler.label());
                    }
                    Ok(_) => {
                        let mut term_reason: Option<String> = None;
                        loop {
                            match handler.try_decode_rx(&mut rx_buf, &mut rx_pkt, &mut ctrl_buf) {
                                Ok(None) => break,
                                Ok(Some(FrameAction::IpPacket)) => {
                                    if rx_pkt.first().map(|b| b >> 4) == Some(4) {
                                        if let Err(e) = tun.write_packet(&rx_pkt).await {
                                            warn!("TUN write failed: {e}");
                                        } else {
                                            metrics.rx_packets.fetch_add(1, Ordering::Relaxed);
                                            metrics.rx_bytes.fetch_add(rx_pkt.len() as u64, Ordering::Relaxed);
                                        }
                                    }
                                }
                                Ok(Some(FrameAction::Control)) => {}
                                Ok(Some(FrameAction::Terminate(reason))) => {
                                    term_reason = Some(reason);
                                    break;
                                }
                                Err(e) => {
                                    term_reason = Some(format!("{} tunnel closed: {e}", handler.label()));
                                    break;
                                }
                            }
                        }
                        if rx_buf.is_over_limit() {
                            break format!("{} tunnel receive buffer exceeded limit", handler.label());
                        }
                        if ctrl_buf.len() > TX_CTRL_MAX_BYTES {
                            break format!("{} keepalive control queue saturated", handler.label());
                        }
                        promote_queued_writes(
                            &mut ctrl_buf,
                            &mut data_buf,
                            &mut in_flight,
                            &mut write_offset,
                            &mut need_flush,
                            &mut write_deadline,
                            write_timeout,
                        );
                        if let Some(reason) = term_reason {
                            flush_disconnect(&mut tls_tx, &mut in_flight, &mut write_offset, &ctrl_buf).await;
                            break reason;
                        }
                    }
                    Err(e) => {
                        break format!("{} tunnel closed: {e}", handler.label());
                    }
                }
            }
            t = tun.read_packet(&mut tun_buf), if can_read_tun => {
                match t {
                    Ok(n) if n > 0 => {
                        if tun_buf[0] >> 4 != 4 {
                            continue;
                        }
                        match handler.encode_tx_ip(&tun_buf[..n], &mut data_buf) {
                            Ok(true) => {
                                metrics.tx_packets.fetch_add(1, Ordering::Relaxed);
                                metrics.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                promote_queued_writes(
                                    &mut ctrl_buf,
                                    &mut data_buf,
                                    &mut in_flight,
                                    &mut write_offset,
                                    &mut need_flush,
                                    &mut write_deadline,
                                    write_timeout,
                                );
                            }
                            Ok(false) => {}
                            Err(e) => {
                                warn!("{} outbound packet dropped: {e}", handler.label());
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        debug!("TUN read ended: {e}");
                        break format!("TUN read error: {e}");
                    }
                }
            }
            _ = keepalive.tick() => {
                if let Err(e) = handler.on_keepalive_tick(&mut ctrl_buf) {
                    break format!("{e:#}");
                }
                if ctrl_buf.len() > TX_CTRL_MAX_BYTES {
                    break format!("{} keepalive control queue saturated", handler.label());
                }
                promote_queued_writes(
                    &mut ctrl_buf,
                    &mut data_buf,
                    &mut in_flight,
                    &mut write_offset,
                    &mut need_flush,
                    &mut write_deadline,
                    write_timeout,
                );
            }
        }
    };

    if reason != "disconnected by user" {
        warn!("{} VPN session interrupted: {reason}", handler.label());
    }
    reason
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::sync::{mpsc, Mutex, Notify};

    struct SlowPartialStream {
        chunk_limit: usize,
        delay: Duration,
        sleep: Option<Pin<Box<tokio::time::Sleep>>>,
        written: usize,
        target: usize,
        done: Arc<Notify>,
        stall: bool,
    }

    impl AsyncRead for SlowPartialStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for SlowPartialStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stall {
                return Poll::Pending;
            }
            if self.sleep.is_none() {
                self.sleep = Some(Box::pin(tokio::time::sleep(self.delay)));
            }
            if let Some(ref mut s) = self.sleep {
                if s.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
            }
            self.sleep = None;
            let n = buf.len().min(self.chunk_limit);
            self.written += n;
            if self.written >= self.target {
                self.done.notify_one();
            }
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct QueueTun {
        rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    }

    impl PacketIo for QueueTun {
        async fn read_packet<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<usize> {
            let mut rx = self.rx.lock().await;
            match rx.recv().await {
                Some(pkt) => {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    Ok(n)
                }
                None => std::future::pending().await,
            }
        }

        async fn write_packet<'a>(&'a self, pkt: &'a [u8]) -> io::Result<usize> {
            Ok(pkt.len())
        }
    }

    struct PassthroughHandler;

    impl StreamTunnelHandler for PassthroughHandler {
        fn label(&self) -> &'static str {
            "Test"
        }

        fn encode_tx_ip(&mut self, ip_pkt: &[u8], out: &mut Vec<u8>) -> Result<bool> {
            out.extend_from_slice(ip_pkt);
            Ok(true)
        }

        fn try_decode_rx(
            &mut self,
            _rx_buf: &mut RxBuffer,
            _rx_pkt: &mut Vec<u8>,
            _ctrl_out: &mut Vec<u8>,
        ) -> Result<Option<FrameAction>> {
            Ok(None)
        }

        fn on_keepalive_tick(&mut self, _ctrl_out: &mut Vec<u8>) -> Result<()> {
            Ok(())
        }

        fn encode_disconnect(&mut self, _ctrl_out: &mut Vec<u8>) {}
    }

    #[tokio::test]
    async fn test_sustained_partial_tx_resets_write_deadline() {
        let (tx, rx) = mpsc::channel(16);
        let pkt = vec![0x45u8; 20];
        for _ in 0..8 {
            tx.send(pkt.clone()).await.unwrap();
        }
        drop(tx);

        let done = Arc::new(Notify::new());
        let mut stream = SlowPartialStream {
            chunk_limit: 8,
            delay: Duration::from_millis(15),
            sleep: None,
            written: 0,
            target: 160,
            done: Arc::clone(&done),
            stall: false,
        };
        let tun = Arc::new(QueueTun { rx: Mutex::new(rx) });
        let metrics = Arc::new(DaemonMetrics::default());
        let (disc_tx, mut disc_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let mut handler = PassthroughHandler;
            run_stream_tunnel_with_write_timeout(
                &mut stream,
                tun,
                metrics,
                &mut disc_rx,
                1400,
                Vec::new(),
                Duration::from_secs(60),
                Duration::from_millis(80),
                &mut handler,
            )
            .await
        });

        tokio::time::timeout(Duration::from_secs(5), done.notified())
            .await
            .expect("sustained partial TX should finish without timing out");
        disc_tx.send(true).unwrap();
        assert_eq!(task.await.unwrap(), "disconnected by user");
    }

    #[tokio::test]
    async fn test_stalled_tx_times_out() {
        let (tx, rx) = mpsc::channel(4);
        tx.send(vec![0x45u8; 20]).await.unwrap();
        drop(tx);

        let mut stream = SlowPartialStream {
            chunk_limit: 8,
            delay: Duration::from_millis(15),
            sleep: None,
            written: 0,
            target: 20,
            done: Arc::new(Notify::new()),
            stall: true,
        };
        let tun = Arc::new(QueueTun { rx: Mutex::new(rx) });
        let metrics = Arc::new(DaemonMetrics::default());
        let (_disc_tx, mut disc_rx) = watch::channel(false);
        let mut handler = PassthroughHandler;

        let reason = run_stream_tunnel_with_write_timeout(
            &mut stream,
            tun,
            metrics,
            &mut disc_rx,
            1400,
            Vec::new(),
            Duration::from_secs(60),
            Duration::from_millis(60),
            &mut handler,
        )
        .await;
        assert!(reason.contains("write timed out"), "unexpected: {reason}");
    }
}
