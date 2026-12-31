use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FORTI_MAGIC: u16 = 0x5050;
pub const HEADER_LEN: usize = 6;
pub const MAX_FRAME_PAYLOAD: usize = 16384;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("gateway returned HTTP error instead of SSL-VPN binary stream:\n{0}")]
    GatewayHttpError(String),
    #[error(
        "received bad frame header from gateway: total={total}, magic=0x{magic:04x}, size={size}"
    )]
    InvalidHeader { total: u16, magic: u16, size: u16 },
    #[error("outbound frame payload too large ({0} > {MAX_FRAME_PAYLOAD})")]
    PayloadTooLarge(usize),
    #[error("empty frame payload")]
    EmptyPayload,
    #[error("I/O error on tunnel stream: {0}")]
    Io(#[from] std::io::Error),
}

pub fn encode_frame_into(payload: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
    if payload.is_empty() {
        return Err(FrameError::EmptyPayload);
    }
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(payload.len()));
    }
    let size = payload.len() as u16;
    let total = size + HEADER_LEN as u16;
    out.reserve(total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&FORTI_MAGIC.to_be_bytes());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(payload.len() + HEADER_LEN);
    encode_frame_into(payload, &mut out)?;
    Ok(out)
}

/// Decodes one FortiGate 0x5050 frame from `raw`, returning `Ok(Some(consumed_bytes))` with the
/// payload copied into `out`, `Ok(None)` if incomplete, or `Err` on HTTP error/invalid header.
pub fn try_decode_frame(raw: &[u8], out: &mut Vec<u8>) -> Result<Option<usize>, FrameError> {
    if raw.len() < HEADER_LEN {
        return Ok(None);
    }
    if raw.starts_with(b"HTTP/") {
        let snippet_len = raw.len().min(2048);
        let text = String::from_utf8_lossy(&raw[..snippet_len])
            .trim()
            .to_string();
        return Err(FrameError::GatewayHttpError(text));
    }
    let total = u16::from_be_bytes([raw[0], raw[1]]);
    let magic = u16::from_be_bytes([raw[2], raw[3]]);
    let size = u16::from_be_bytes([raw[4], raw[5]]);
    if magic != FORTI_MAGIC
        || size == 0
        || (size as usize) > MAX_FRAME_PAYLOAD
        || total != size.saturating_add(HEADER_LEN as u16)
    {
        return Err(FrameError::InvalidHeader { total, magic, size });
    }
    let total_usize = total as usize;
    if raw.len() < total_usize {
        return Ok(None);
    }
    out.clear();
    out.extend_from_slice(&raw[HEADER_LEN..total_usize]);
    Ok(Some(total_usize))
}

/// Buffered, cancel-safe reader wrapper for FortiGate 0x5050 frames during PPP negotiation.
/// Preserves partially received frames across cancelled `select!` polls and returns any
/// pipelined leftover bytes via `into_parts()` for handoff to `run_stream_tunnel`.
pub struct FortiBufferedReader<R> {
    pub inner: R,
    buf: Vec<u8>,
    pos: usize,
}

impl<R> FortiBufferedReader<R> {
    pub fn with_initial(inner: R, initial: Vec<u8>) -> Self {
        let mut buf = initial;
        buf.reserve(8192);
        Self {
            inner,
            buf,
            pos: 0,
        }
    }

    pub fn into_parts(mut self) -> (R, Vec<u8>) {
        let leftover = if self.pos < self.buf.len() {
            self.buf.split_off(self.pos)
        } else {
            Vec::new()
        };
        (self.inner, leftover)
    }
}

impl<R: AsyncRead + Unpin> FortiBufferedReader<R> {
    pub async fn read_frame(&mut self, out: &mut Vec<u8>) -> Result<(), FrameError> {
        loop {
            match try_decode_frame(&self.buf[self.pos..], out) {
                Ok(Some(consumed)) => {
                    self.pos += consumed;
                    if self.pos == self.buf.len() {
                        self.buf.clear();
                        self.pos = 0;
                    } else if self.pos >= 16 * 1024 && self.pos * 2 >= self.buf.len() {
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                    }
                    return Ok(());
                }
                Ok(None) => {
                    if self.buf.len().saturating_sub(self.pos) > MAX_FRAME_PAYLOAD + HEADER_LEN + 64
                    {
                        return Err(FrameError::Io(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "FortiGate PPP frame buffer exceeded maximum size",
                        )));
                    }
                    let n = self.inner.read_buf(&mut self.buf).await?;
                    if n == 0 {
                        return Err(FrameError::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF reading FortiGate frame",
                        )));
                    }
                }
                Err(FrameError::GatewayHttpError(_)) => {
                    let unread_len = self.buf.len().saturating_sub(self.pos);
                    let mut snippet = self.buf[self.pos..self.pos + unread_len.min(2048)].to_vec();
                    if snippet.len() < 2048 {
                        let mut extra = vec![0u8; 2048 - snippet.len()];
                        if let Ok(Ok(n)) = tokio::time::timeout(
                            Duration::from_millis(250),
                            self.inner.read(&mut extra),
                        )
                        .await
                        {
                            snippet.extend_from_slice(&extra[..n]);
                        }
                    }
                    return Err(FrameError::GatewayHttpError(
                        String::from_utf8_lossy(&snippet).trim().to_string(),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    let frame = encode_frame(payload)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr).await?;

    if hdr.starts_with(b"HTTP/") {
        let mut snippet = hdr.to_vec();
        let mut extra = [0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(250), reader.read(&mut extra)).await
        {
            snippet.extend_from_slice(&extra[..n]);
        }
        let text = String::from_utf8_lossy(&snippet).trim().to_string();
        return Err(FrameError::GatewayHttpError(text));
    }

    let total = u16::from_be_bytes([hdr[0], hdr[1]]);
    let magic = u16::from_be_bytes([hdr[2], hdr[3]]);
    let size = u16::from_be_bytes([hdr[4], hdr[5]]);

    if magic != FORTI_MAGIC
        || size == 0
        || (size as usize) > MAX_FRAME_PAYLOAD
        || total != size.saturating_add(HEADER_LEN as u16)
    {
        return Err(FrameError::InvalidHeader { total, magic, size });
    }

    buf.clear();
    buf.reserve(size as usize);
    let mut remaining = size as usize;
    let mut tmp = [0u8; 2048];
    while remaining > 0 {
        let to_read = remaining.min(tmp.len());
        let n = reader.read(&mut tmp[..to_read]).await?;
        if n == 0 {
            return Err(FrameError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading FortiGate frame payload",
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
        remaining -= n;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_frame_roundtrip_and_fragmented_read() {
        let (mut client, mut server) = duplex(1024);
        let payload = vec![0x00, 0x21, 0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];

        let encoded = encode_frame(&payload).unwrap();
        assert_eq!(&encoded[0..2], &(payload.len() as u16 + 6).to_be_bytes());
        assert_eq!(&encoded[2..4], &0x5050u16.to_be_bytes());
        assert_eq!(&encoded[4..6], &(payload.len() as u16).to_be_bytes());

        let half = encoded.len() / 2;
        server.write_all(&encoded[..half]).await.unwrap();
        server.flush().await.unwrap();
        let write_rest = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            server.write_all(&encoded[half..]).await.unwrap();
            server.flush().await.unwrap();
        });

        let mut out = Vec::new();
        read_frame(&mut client, &mut out).await.unwrap();
        assert_eq!(out, payload);
        write_rest.await.unwrap();
    }

    #[tokio::test]
    async fn test_detects_http_error_from_gateway() {
        let (mut client, mut server) = duplex(1024);
        server
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();

        let mut out = Vec::new();
        let err = read_frame(&mut client, &mut out).await.unwrap_err();
        match err {
            FrameError::GatewayHttpError(s) => assert!(s.starts_with("HTTP/1.1 403 Forbidden")),
            other => panic!("expected GatewayHttpError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_rejects_bad_magic_header() {
        let (mut client, mut server) = duplex(1024);
        server
            .write_all(&[0, 10, 0x12, 0x34, 0, 4, 1, 2, 3, 4])
            .await
            .unwrap();
        let mut out = Vec::new();
        let err = read_frame(&mut client, &mut out).await.unwrap_err();
        assert!(matches!(err, FrameError::InvalidHeader { .. }));
    }

    #[tokio::test]
    async fn test_buffered_reader_cancel_safe_and_preserves_leftover() {
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::task::{Context, Poll};
        use tokio::sync::Notify;

        struct SplitGateReader {
            first: Vec<u8>,
            second: Vec<u8>,
            sent_first: bool,
            sent_second: bool,
            first_sent_notify: Arc<Notify>,
            allow_second: Arc<AtomicBool>,
        }

        impl AsyncRead for SplitGateReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if !self.sent_first {
                    self.sent_first = true;
                    buf.put_slice(&self.first);
                    self.first_sent_notify.notify_one();
                    return Poll::Ready(Ok(()));
                }
                if !self.allow_second.load(Ordering::SeqCst) {
                    return Poll::Pending;
                }
                if !self.sent_second {
                    self.sent_second = true;
                    buf.put_slice(&self.second);
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Ok(()))
            }
        }

        let payload1 = vec![0x00, 0x21, 0x45, 0x00, 0x01, 0x02, 0x03, 0x04];
        let payload2 = vec![0x00, 0x21, 0x45, 0x00, 0x0a, 0x0b, 0x0c, 0x0d];
        let frame1 = encode_frame(&payload1).unwrap();
        let frame2 = encode_frame(&payload2).unwrap();

        let split = frame1.len() / 2;
        let first_sent = Arc::new(Notify::new());
        let allow_second = Arc::new(AtomicBool::new(false));
        let mut second = frame1[split..].to_vec();
        second.extend_from_slice(&frame2);

        let r = SplitGateReader {
            first: frame1[..split].to_vec(),
            second,
            sent_first: false,
            sent_second: false,
            first_sent_notify: Arc::clone(&first_sent),
            allow_second: Arc::clone(&allow_second),
        };
        let mut reader = FortiBufferedReader::with_initial(r, Vec::new());
        let mut out = Vec::new();

        // Cancel read_frame right after the first half of frame1 is buffered (simulating select! retransmit tick).
        let cancelled = tokio::select! {
            _ = reader.read_frame(&mut out) => false,
            _ = first_sent.notified() => true,
        };
        assert!(cancelled, "read_frame should have been cancelled mid-frame");

        // Release remaining bytes of frame1 + pipelined frame2.
        allow_second.store(true, Ordering::SeqCst);
        reader.read_frame(&mut out).await.unwrap();
        assert_eq!(out, payload1);

        let (_, leftover) = reader.into_parts();
        assert_eq!(leftover, frame2);
    }

    #[tokio::test]
    async fn test_buffered_reader_detects_split_http_error() {
        let (c, mut s) = duplex(1024);
        s.write_all(b"HTTP/1.1 403").await.unwrap();
        s.flush().await.unwrap();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            s.write_all(b" Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            s.shutdown().await.unwrap();
        });

        let mut reader = FortiBufferedReader::with_initial(c, Vec::new());
        let mut out = Vec::new();
        let err = reader.read_frame(&mut out).await.unwrap_err();
        match err {
            FrameError::GatewayHttpError(text) => {
                assert!(text.starts_with("HTTP/1.1 403 Forbidden"), "got: {text}");
            }
            other => panic!("expected GatewayHttpError, got {other:?}"),
        }
        writer.await.unwrap();
    }
}
