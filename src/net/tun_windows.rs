use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;

use anyhow::{bail, Context, Result};
use tokio::sync::{mpsc, Mutex};
use tracing::{debug, warn};
use wintun::{Adapter, Session, Wintun};

const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB

fn load_wintun() -> Result<Wintun> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
        }
    }
    if let Some(pf) = std::env::var_os("ProgramFiles") {
        candidates.push(PathBuf::from(pf).join("Rusty VPNClient").join("wintun.dll"));
    }
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(
            PathBuf::from(local)
                .join("Rusty VPNClient")
                .join("wintun.dll"),
        );
    }

    for path in &candidates {
        if path.is_file() {
            if let Ok(w) = unsafe { wintun::load_from_path(path) } {
                return Ok(w);
            }
        }
    }

    if let Ok(w) = unsafe { wintun::load() } {
        return Ok(w);
    }

    let searched = candidates
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    bail!(
        "failed loading wintun.dll (searched: {searched}, plus system PATH). \
         Download the official Wintun release from https://www.wintun.net/ or install the Rusty VPNClient Windows zip bundle."
    )
}

pub struct TunDevice {
    _wintun: Wintun,
    adapter: Arc<Adapter>,
    session: Arc<Session>,
    name: String,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    reader_thread: Option<JoinHandle<()>>,
}

impl TunDevice {
    pub fn open(iface: &str) -> Result<Self> {
        let name = if iface.trim().is_empty() {
            "rvpn0"
        } else {
            iface.trim()
        };
        let wintun = load_wintun()?;

        let adapter = match Adapter::open(&wintun, name) {
            Ok(a) => a,
            Err(_) => Adapter::create(&wintun, name, "Rusty VPNClient", None)
                .with_context(|| format!("failed creating Wintun adapter '{name}' (Administrator privileges required)"))?,
        };

        let session = Arc::new(
            adapter
                .start_session(WINTUN_RING_CAPACITY)
                .with_context(|| format!("failed starting Wintun session on '{name}'"))?,
        );

        let (tx, rx) = mpsc::channel::<Vec<u8>>(512);
        let session_reader = Arc::clone(&session);
        let reader_thread = std::thread::Builder::new()
            .name(format!("wintun-rx-{name}"))
            .spawn(move || loop {
                match session_reader.receive_blocking() {
                    Ok(pkt) => {
                        let bytes = pkt.bytes().to_vec();
                        if tx.blocking_send(bytes).is_err() {
                            break;
                        }
                    }
                    Err(wintun::Error::ShuttingDown) => {
                        debug!("Wintun reader thread shutting down cleanly");
                        break;
                    }
                    Err(e) => {
                        warn!("Wintun receive_blocking stopped: {e}");
                        break;
                    }
                }
            })
            .context("failed spawning Wintun reader thread")?;

        let actual_name = adapter.get_name().unwrap_or_else(|_| name.to_string());
        Ok(Self {
            _wintun: wintun,
            adapter,
            session,
            name: actual_name,
            rx: Mutex::new(rx),
            reader_thread: Some(reader_thread),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn adapter(&self) -> &Arc<Adapter> {
        &self.adapter
    }

    pub fn luid_value(&self) -> u64 {
        unsafe { self.adapter.get_luid().Value }
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = self.rx.lock().await;
        match guard.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Wintun session closed",
            )),
        }
    }

    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        if pkt.is_empty() || pkt.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid IP packet size for Wintun",
            ));
        }
        let mut send_pkt = self
            .session
            .allocate_send_packet(pkt.len() as u16)
            .map_err(|e| io::Error::other(format!("Wintun allocate_send_packet failed: {e}")))?;
        send_pkt.bytes_mut().copy_from_slice(pkt);
        self.session.send_packet(send_pkt);
        Ok(pkt.len())
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        let _ = self.session.shutdown();
        if let Some(handle) = self.reader_thread.take() {
            let _ = handle.join();
        }
    }
}
