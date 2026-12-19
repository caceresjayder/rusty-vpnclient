use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, watch, Mutex, Notify, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::{
    bypass_fwmark, canonicalize_mapped_cidrs, normalize_cert_fingerprint, parse_host_port,
    validate_cgroup_name, validate_fwmark, validate_iface_name, validate_routing_table,
    ProfileConfig, VpnProvider, DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_TABLE,
};
use crate::ipc::{
    attach_pid_checked, attach_scope_checked, bind_control_socket, detach_pid_checked,
    get_peer_cred, read_ipc_request_line, write_ipc_response, ConnectionPhase, DaemonMetrics,
    DaemonStateSnapshot, IpcRequest, IpcResponse, PeerCred, StatusInfo, MAX_CONCURRENT_IPC_CLIENTS,
};
use crate::net::cgroup::{
    add_pid, cgroup_dir, cgroup_inode, collect_process_tree, list_pids, list_procs,
    load_tracked_procs, pid_is_strictly_owned_by, pid_tgid, reattach_tracked_procs,
    save_tracked_procs, snapshot_cgroup_tracked_procs, tracked_procs_path_for_socket,
    TrackedProcStore,
};
use crate::net::netlink::NetlinkRouteWatcher;
use crate::net::nft::nft_table_exists_for_iface;
use crate::net::routing::{
    has_policy_rule_for_table, inspect_table_routes, is_tun_interface, probe_gateway_route,
    GatewayRouteInfo, TableRouteOwnership,
};
use crate::net::tun::TunDevice;
use crate::net::{cleanup_stale_network, format_dns_list, NetGuard, NetSetupParams};
use crate::providers::tls::{extract_untrusted_cert_fingerprint, TlsVerifyMode};
use crate::providers::{AuthChallenge, ConnectContext, VpnSession};

#[derive(Debug, Clone)]
pub struct ServiceOptions {
    pub socket_path: PathBuf,
    pub allowed_uid: u32,
    pub allowed_gid: u32,
}

fn contains_http_status_class(lower: &str, leading_digit: u8) -> bool {
    let bytes = lower.as_bytes();
    let needle = b"http ";
    let mut i = 0;
    while i + needle.len() + 3 <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let d0 = bytes[i + needle.len()];
            let d1 = bytes[i + needle.len() + 1];
            let d2 = bytes[i + needle.len() + 2];
            let next_ok = bytes
                .get(i + needle.len() + 3)
                .is_none_or(|b| !b.is_ascii_digit());
            if d0 == leading_digit && d1.is_ascii_digit() && d2.is_ascii_digit() && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns true only for known transient network/tunnel/5xx errors that should trigger
/// auto-reconnect; all auth, HTTP 4xx, certificate, config, and unknown errors return false
/// so bad credentials or blocked accounts never trigger lockout loops.
pub fn is_retryable_connect_error(msg: &str) -> bool {
    if extract_untrusted_cert_fingerprint(msg).is_some() {
        return false;
    }
    let lower = msg.to_ascii_lowercase();
    if contains_http_status_class(&lower, b'4') {
        return false;
    }
    let non_retryable = [
        "authentication",
        "auth rejected",
        "auth failed",
        "auth returned",
        "login rejected",
        "login failed",
        "login denied",
        "logincheck",
        "2fa",
        "otp",
        "invalid credentials",
        "bad credentials",
        "wrong password",
        "wrong token",
        "password is required",
        "username is required",
        "unauthorized",
        "forbidden",
        "permission denied",
        "access denied",
        "account locked",
        "temporarily blocked",
        "too many",
        "rate limit",
        "lockout",
        "portal denied",
        "tunnel mode disabled",
        "rejected session",
        "rejected tunnel",
        "rejected /remote/",
        "without session-token",
        "missing <jnlp>",
        "did not issue mrhsession",
        "certificate",
        "unknownissuer",
        "wireguard private key",
        "wireguard peer public key",
        "wireguard interface",
        "is not valid base64",
        "must decode to 32 bytes",
        "xml parse error",
        "getconfig xml error",
    ];
    if non_retryable.iter().any(|needle| lower.contains(needle)) {
        return false;
    }

    if contains_http_status_class(&lower, b'5') {
        return true;
    }
    let retryable = [
        "tcp connect",
        "connection refused",
        "connection reset",
        "connection aborted",
        "broken pipe",
        "unexpected eof",
        "eof before",
        "eof inside",
        "failed to lookup",
        "failed resolving",
        "name or service not known",
        "temporary failure in name resolution",
        "dns",
        "network is unreachable",
        "host is unreachable",
        "no route to host",
        "message too long",
        "timed out",
        "timeout",
        "deadline has elapsed",
        "tls handshake",
        "tls tunnel closed",
        "tunnel closed",
        "tunnel read",
        "tunnel write",
        "lcp",
        "ipcp",
        "ppp",
        "dpd timed out",
        "keepalive timed out",
        "control queue saturated",
        "route to vpn gateway changed",
        "host route",
        "wireguard handshake",
        "wireguard udp",
        "wireguard session expired",
        "wireguard keepalive",
        "wireguard peer unresponsive",
    ];
    retryable.iter().any(|needle| lower.contains(needle))
}

/// Capped exponential backoff schedule in seconds for auto-reconnect attempts.
pub fn reconnect_backoff_secs(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 2,
        2 => 4,
        3 => 8,
        4 => 15,
        _ => 30,
    }
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` points to an initialized element inside the mutable slice.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: `0x00` is valid UTF-8, and we clear the vector immediately afterwards.
    let bytes = unsafe { s.as_mut_vec() };
    zeroize_bytes(bytes);
    bytes.clear();
}

struct SessionSecrets {
    password: String,
    last_cookie: Option<String>,
    wg_private_key: Option<String>,
    wg_preshared_key: Option<String>,
}

impl Drop for SessionSecrets {
    fn drop(&mut self) {
        zeroize_string(&mut self.password);
        if let Some(ref mut c) = self.last_cookie {
            zeroize_string(c);
        }
        if let Some(ref mut k) = self.wg_private_key {
            zeroize_string(k);
        }
        if let Some(ref mut k) = self.wg_preshared_key {
            zeroize_string(k);
        }
    }
}

struct ManagerState {
    current_session_id: u64,
    phase: ConnectionPhase,
    reconnect_at: Option<Instant>,
    active_cgroup: String,
    active_cgroup_ino: Option<u64>,
    managed_ifaces: HashSet<String>,
    managed_tables: HashSet<u32>,
    auto_reconnect: bool,
    reconnect_count: u32,
    metrics: Option<Arc<DaemonMetrics>>,
    session_task: Option<JoinHandle<()>>,
    disconnect_tx: Option<watch::Sender<bool>>,
    reconnect_now: Arc<Notify>,
    pending_otp: Option<oneshot::Sender<Option<String>>>,
    tracked_procs: TrackedProcStore,
}

impl Default for ManagerState {
    fn default() -> Self {
        let mut managed_ifaces = HashSet::new();
        managed_ifaces.insert(DEFAULT_IFACE.to_string());
        let mut managed_tables = HashSet::new();
        managed_tables.insert(DEFAULT_TABLE);
        Self {
            current_session_id: 0,
            phase: ConnectionPhase::Idle,
            reconnect_at: None,
            active_cgroup: DEFAULT_CGROUP.to_string(),
            active_cgroup_ino: None,
            managed_ifaces,
            managed_tables,
            auto_reconnect: true,
            reconnect_count: 0,
            metrics: None,
            session_task: None,
            disconnect_tx: None,
            reconnect_now: Arc::new(Notify::new()),
            pending_otp: None,
            tracked_procs: TrackedProcStore::default(),
        }
    }
}

fn is_cgroup_isolation_active(phase: &ConnectionPhase) -> bool {
    matches!(
        phase,
        ConnectionPhase::Connected(_) | ConnectionPhase::Reconnecting { .. }
    )
}

pub struct ServiceManager {
    pub allowed_uid: u32,
    pub allowed_gid: u32,
    pub fallback_cgroup: Option<String>,
    pub allow_cgroup_ops: bool,
    tracked_procs_path: Option<PathBuf>,
    lifecycle_lock: Mutex<()>,
    state: Mutex<ManagerState>,
    logs: Mutex<VecDeque<String>>,
    daemon_shutdown_tx: watch::Sender<bool>,
}

impl ServiceManager {
    pub fn new(
        allowed_uid: u32,
        allowed_gid: u32,
        daemon_shutdown_tx: watch::Sender<bool>,
        allow_cgroup_ops: bool,
    ) -> Self {
        Self {
            allowed_uid,
            allowed_gid,
            fallback_cgroup: None,
            allow_cgroup_ops,
            tracked_procs_path: None,
            lifecycle_lock: Mutex::new(()),
            state: Mutex::new(ManagerState::default()),
            logs: Mutex::new(VecDeque::with_capacity(200)),
            daemon_shutdown_tx,
        }
    }

    pub fn with_tracked_procs_path(mut self, path: PathBuf) -> Self {
        if self.allow_cgroup_ops {
            let store = load_tracked_procs(&path);
            self.state.get_mut().tracked_procs = store;
        }
        self.tracked_procs_path = Some(path);
        self
    }

    fn persist_tracked_store(&self, store: &TrackedProcStore) {
        if let Some(ref path) = self.tracked_procs_path {
            if let Err(e) = save_tracked_procs(path, store) {
                warn!(
                    "failed persisting tracked VPN processes to {}: {e:#}",
                    path.display()
                );
            }
        }
    }

    async fn snapshot_and_remember_cgroup(&self, cgroup: &str) {
        if !self.allow_cgroup_ops || !cgroup_dir(cgroup).map(|d| d.exists()).unwrap_or(false) {
            return;
        }
        let live = snapshot_cgroup_tracked_procs(cgroup, self.allowed_uid);
        let store_snap = {
            let mut guard = self.state.lock().await;
            if live.is_empty() {
                guard.tracked_procs.by_cgroup.remove(cgroup);
            } else {
                guard
                    .tracked_procs
                    .by_cgroup
                    .insert(cgroup.to_string(), live);
            }
            guard.tracked_procs.clone()
        };
        self.persist_tracked_store(&store_snap);
    }

    async fn reattach_remembered_procs(&self, cgroup: &str) -> usize {
        if !self.allow_cgroup_ops {
            return 0;
        }
        let remembered = {
            let guard = self.state.lock().await;
            guard
                .tracked_procs
                .by_cgroup
                .get(cgroup)
                .cloned()
                .unwrap_or_default()
        };
        if remembered.is_empty() {
            let live = snapshot_cgroup_tracked_procs(cgroup, self.allowed_uid);
            if !live.is_empty() {
                let store_snap = {
                    let mut guard = self.state.lock().await;
                    guard
                        .tracked_procs
                        .by_cgroup
                        .insert(cgroup.to_string(), live);
                    guard.tracked_procs.clone()
                };
                self.persist_tracked_store(&store_snap);
            }
            return 0;
        }
        let (reattached, surviving) = reattach_tracked_procs(cgroup, self.allowed_uid, &remembered);
        let store_snap = {
            let mut guard = self.state.lock().await;
            if surviving.is_empty() {
                guard.tracked_procs.by_cgroup.remove(cgroup);
            } else {
                guard
                    .tracked_procs
                    .by_cgroup
                    .insert(cgroup.to_string(), surviving);
            }
            guard.tracked_procs.clone()
        };
        self.persist_tracked_store(&store_snap);
        reattached
    }

    async fn untrack_pids(&self, cgroup: &str, pids: &[u32]) {
        if !self.allow_cgroup_ops || pids.is_empty() {
            return;
        }
        let store_snap = {
            let mut guard = self.state.lock().await;
            if let Some(entries) = guard.tracked_procs.by_cgroup.get_mut(cgroup) {
                entries.retain(|tp| !pids.contains(&tp.pid));
                if entries.is_empty() {
                    guard.tracked_procs.by_cgroup.remove(cgroup);
                }
            }
            guard.tracked_procs.clone()
        };
        self.persist_tracked_store(&store_snap);
    }

    async fn clear_tracked_cgroup(&self, cgroup: &str) {
        if !self.allow_cgroup_ops {
            return;
        }
        let store_snap = {
            let mut guard = self.state.lock().await;
            guard.tracked_procs.by_cgroup.remove(cgroup);
            guard.tracked_procs.clone()
        };
        self.persist_tracked_store(&store_snap);
    }

    async fn push_log(&self, msg: impl Into<String>) {
        let line = msg.into();
        info!("{line}");
        let mut guard = self.logs.lock().await;
        if guard.len() >= 200 {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    async fn set_phase(&self, phase: ConnectionPhase) {
        let mut guard = self.state.lock().await;
        guard.reconnect_at = match &phase {
            ConnectionPhase::Reconnecting {
                next_retry_secs, ..
            } => Some(Instant::now() + Duration::from_secs(*next_retry_secs)),
            _ => None,
        };
        guard.phase = phase;
    }

    async fn set_phase_if_current(&self, session_id: u64, phase: ConnectionPhase) {
        let mut guard = self.state.lock().await;
        if guard.current_session_id != session_id {
            return;
        }
        guard.reconnect_at = match &phase {
            ConnectionPhase::Reconnecting {
                next_retry_secs, ..
            } => Some(Instant::now() + Duration::from_secs(*next_retry_secs)),
            _ => None,
        };
        guard.phase = phase;
    }

    async fn stop_active_session(&self) {
        let active_cgroup = {
            let guard = self.state.lock().await;
            if guard.session_task.is_some() || is_cgroup_isolation_active(&guard.phase) {
                Some(guard.active_cgroup.clone())
            } else {
                None
            }
        };
        if let Some(ref cg) = active_cgroup {
            self.snapshot_and_remember_cgroup(cg).await;
        }

        let (disc_tx, task, otp_tx) = {
            let mut guard = self.state.lock().await;
            guard.current_session_id = guard.current_session_id.wrapping_add(1);
            guard.reconnect_at = None;
            (
                guard.disconnect_tx.take(),
                guard.session_task.take(),
                guard.pending_otp.take(),
            )
        };
        if let Some(tx) = otp_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = disc_tx {
            let _ = tx.send(true);
        }
        if let Some(mut handle) = task {
            if tokio::time::timeout(Duration::from_secs(4), &mut handle)
                .await
                .is_err()
            {
                warn!("Active VPN session did not exit within 4s; aborting task cleanly");
                handle.abort();
                if tokio::time::timeout(Duration::from_secs(3), &mut handle)
                    .await
                    .is_err()
                {
                    warn!("Aborted VPN session task did not finish within 3s; continuing teardown");
                }
            }
        }
    }

    async fn snapshot(&self) -> DaemonStateSnapshot {
        let (phase, reconnect_at, active_cgroup, auto_reconnect, reconnect_count, metrics) = {
            let guard = self.state.lock().await;
            (
                guard.phase.clone(),
                guard.reconnect_at,
                guard.active_cgroup.clone(),
                guard.auto_reconnect,
                guard.reconnect_count,
                guard.metrics.clone(),
            )
        };

        let procs = if self.allow_cgroup_ops && is_cgroup_isolation_active(&phase) {
            list_procs(&active_cgroup).unwrap_or_default()
        } else {
            Vec::new()
        };

        let phase = match phase {
            ConnectionPhase::Connected(mut s) => {
                if let Some(m) = metrics {
                    s.uptime_secs = m.started_at.elapsed().as_secs();
                    s.tx_bytes = m.tx_bytes.load(Ordering::Relaxed);
                    s.rx_bytes = m.rx_bytes.load(Ordering::Relaxed);
                    s.tx_packets = m.tx_packets.load(Ordering::Relaxed);
                    s.rx_packets = m.rx_packets.load(Ordering::Relaxed);
                }
                s.proc_count = procs.len();
                ConnectionPhase::Connected(s)
            }
            ConnectionPhase::Reconnecting {
                profile_name,
                gateway,
                attempt,
                next_retry_secs,
                last_error,
            } => ConnectionPhase::Reconnecting {
                profile_name,
                gateway,
                attempt,
                next_retry_secs: reconnect_at
                    .map(|at| at.saturating_duration_since(Instant::now()).as_secs())
                    .unwrap_or(next_retry_secs),
                last_error,
            },
            other => other,
        };

        let recent_logs = self.logs.lock().await.iter().cloned().collect();
        DaemonStateSnapshot {
            persistent: true,
            phase,
            auto_reconnect,
            reconnect_count,
            procs,
            recent_logs,
        }
    }
}

pub async fn run_persistent_daemon(opts: ServiceOptions) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient daemon` requires root privileges");
    }

    if !std::path::Path::new("/dev/net/tun").exists() {
        bail!("/dev/net/tun does not exist; ensure the Linux `tun` kernel module is loaded");
    }

    let tracked_path = tracked_procs_path_for_socket(&opts.socket_path);
    let stranded = snapshot_cgroup_tracked_procs(DEFAULT_CGROUP, opts.allowed_uid);
    if !stranded.is_empty() {
        let mut store = load_tracked_procs(&tracked_path);
        let entry = store
            .by_cgroup
            .entry(DEFAULT_CGROUP.to_string())
            .or_default();
        for tp in stranded {
            if !entry.contains(&tp) {
                entry.push(tp);
            }
        }
        let _ = save_tracked_procs(&tracked_path, &store);
    }

    if let Err(e) = cleanup_stale_network(
        DEFAULT_IFACE,
        DEFAULT_CGROUP,
        DEFAULT_TABLE,
        DEFAULT_FWMARK,
        opts.allowed_uid,
    ) {
        debug!("startup stale-network cleanup note: {e:#}");
    }

    let listener = bind_control_socket(&opts.socket_path, opts.allowed_uid, opts.allowed_gid)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgr = Arc::new(
        ServiceManager::new(
            opts.allowed_uid,
            opts.allowed_gid,
            shutdown_tx.clone(),
            true,
        )
        .with_tracked_procs_path(tracked_path),
    );

    mgr.push_log(format!(
        "rusty-vpnclient persistent daemon listening on {} (allowed_uid={})",
        opts.socket_path.display(),
        opts.allowed_uid
    ))
    .await;

    let ipc_task = tokio::spawn(run_service_ipc_loop(
        listener,
        Arc::clone(&mgr),
        shutdown_rx.clone(),
    ));

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut shutdown_wait = shutdown_rx;

    tokio::select! {
        _ = sigint.recv() => {
            info!("rusty-vpnclient daemon received SIGINT");
        }
        _ = sigterm.recv() => {
            info!("rusty-vpnclient daemon received SIGTERM");
        }
        _ = shutdown_wait.changed() => {
            info!("rusty-vpnclient daemon received IPC shutdown");
        }
    }

    let _ = shutdown_tx.send(true);
    match tokio::time::timeout(Duration::from_secs(5), mgr.lifecycle_lock.lock()).await {
        Ok(_lc) => {
            mgr.stop_active_session().await;
        }
        Err(_) => {
            warn!("Timed out waiting for lifecycle lock during daemon shutdown; stopping active session");
            mgr.stop_active_session().await;
        }
    }
    ipc_task.abort();
    let _ = std::fs::remove_file(&opts.socket_path);
    info!("rusty-vpnclient daemon stopped cleanly.");
    Ok(())
}

pub async fn run_service_ipc_loop(
    listener: UnixListener,
    mgr: Arc<ServiceManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_IPC_CLIENTS));
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, _)) => {
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            debug!("service IPC client limit reached ({MAX_CONCURRENT_IPC_CLIENTS}); dropping connection");
                            drop(stream);
                            continue;
                        };
                        let mgr_c = Arc::clone(&mgr);
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_service_client(stream, mgr_c).await {
                                debug!("service IPC client closed: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("service IPC accept error: {e}");
                    }
                }
            }
        }
    }
}

async fn handle_service_client(stream: UnixStream, mgr: Arc<ServiceManager>) -> Result<()> {
    let cred = get_peer_cred(&stream)?;
    let (read_half, mut write_half) = stream.into_split();

    if cred.uid != mgr.allowed_uid && cred.uid != 0 {
        let resp = IpcResponse::Error {
            message: format!(
                "permission denied: UID {} is not authorized (allowed UID: {} or 0)",
                cred.uid, mgr.allowed_uid
            ),
        };
        write_ipc_response(&mut write_half, &resp).await?;
        return Ok(());
    }

    let line = match read_ipc_request_line(read_half).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(e) => {
            let resp = IpcResponse::Error {
                message: format!("{e:#}"),
            };
            let _ = write_ipc_response(&mut write_half, &resp).await;
            return Ok(());
        }
    };

    let resp = match serde_json::from_str::<IpcRequest>(&line) {
        Ok(req) => dispatch_service_request(req, cred, &mgr).await,
        Err(e) => IpcResponse::Error {
            message: format!("invalid IPC request: {e}"),
        },
    };

    write_ipc_response(&mut write_half, &resp).await
}

async fn dispatch_service_request(
    req: IpcRequest,
    cred: PeerCred,
    mgr: &Arc<ServiceManager>,
) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong { persistent: true },
        IpcRequest::DaemonState => IpcResponse::DaemonState(mgr.snapshot().await),
        IpcRequest::Connect {
            profile_name,
            mut profile,
            password,
            otp,
            cookie,
            wg_private_key,
            wg_preshared_key,
            auto_reconnect,
        } => {
            if let Err(e) = profile.validate() {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
            let raw_host = match profile
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(h) => h.to_string(),
                None => {
                    return IpcResponse::Error {
                        message: "VPN gateway host / endpoint is required".to_string(),
                    };
                }
            };
            let (host, port) = match parse_host_port(&raw_host, profile.port) {
                Ok(hp) => hp,
                Err(e) => {
                    return IpcResponse::Error {
                        message: format!("{e:#}"),
                    };
                }
            };
            let tls_mode = if profile.insecure {
                TlsVerifyMode::Insecure
            } else if let Some(ref fp_str) = profile.trusted_cert {
                match normalize_cert_fingerprint(fp_str) {
                    Ok(fp) => TlsVerifyMode::PinnedSha256(fp),
                    Err(e) => {
                        return IpcResponse::Error {
                            message: format!("{e:#}"),
                        };
                    }
                }
            } else {
                TlsVerifyMode::SystemRoots
            };

            let pre_cookie = cookie.filter(|c| !c.trim().is_empty());
            let username = profile.username.clone().unwrap_or_default();
            let pw = password
                .or_else(|| profile.password.take())
                .unwrap_or_default();
            let wg_priv = wg_private_key
                .or_else(|| profile.wireguard.private_key.take())
                .filter(|k| !k.trim().is_empty());
            let wg_psk = wg_preshared_key
                .or_else(|| profile.wireguard.preshared_key.take())
                .filter(|k| !k.trim().is_empty());

            if profile.provider == VpnProvider::WireGuard {
                if wg_priv.is_none() {
                    return IpcResponse::Error {
                        message: "WireGuard private key is required to connect".to_string(),
                    };
                }
                if profile
                    .wireguard
                    .peer_public_key
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return IpcResponse::Error {
                        message: "WireGuard peer public key is required".to_string(),
                    };
                }
                if profile
                    .wireguard
                    .address
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return IpcResponse::Error {
                        message: "WireGuard interface IPv4 address is required".to_string(),
                    };
                }
            } else if pre_cookie.is_none() && (username.trim().is_empty() || pw.is_empty()) {
                return IpcResponse::Error {
                    message: "Username and password are required to connect".to_string(),
                };
            }

            let _lc = mgr.lifecycle_lock.lock().await;
            mgr.stop_active_session().await;

            let (disc_tx, disc_rx) = watch::channel(false);
            let reconnect_now = Arc::new(Notify::new());
            let metrics = Arc::new(DaemonMetrics::default());

            let mut guard = mgr.state.lock().await;
            let session_id = guard.current_session_id.wrapping_add(1);
            guard.current_session_id = session_id;
            guard.reconnect_at = None;
            guard.active_cgroup = profile.cgroup.clone();
            guard.active_cgroup_ino = None;
            guard.managed_ifaces.insert(profile.iface.clone());
            guard.managed_tables.insert(profile.table);
            guard.auto_reconnect = auto_reconnect;
            guard.reconnect_count = 0;
            guard.metrics = Some(Arc::clone(&metrics));
            guard.disconnect_tx = Some(disc_tx);
            guard.reconnect_now = Arc::clone(&reconnect_now);
            guard.phase = ConnectionPhase::Connecting {
                profile_name: profile_name.clone(),
                gateway: format!("{host}:{port}"),
            };

            let mgr_c = Arc::clone(mgr);
            let task = tokio::spawn(run_managed_session(
                mgr_c,
                session_id,
                ManagedSessionConfig {
                    profile_name,
                    profile: *profile,
                    host,
                    port,
                    tls_mode,
                    username,
                    secrets: SessionSecrets {
                        password: pw,
                        last_cookie: pre_cookie,
                        wg_private_key: wg_priv,
                        wg_preshared_key: wg_psk,
                    },
                    initial_otp: otp,
                    auto_reconnect,
                    metrics,
                    disconnect_rx: disc_rx,
                    reconnect_now,
                },
            ));

            guard.session_task = Some(task);
            IpcResponse::Ok
        }
        IpcRequest::SubmitOtp { code } => {
            let tx = mgr.state.lock().await.pending_otp.take();
            match tx {
                Some(sender) => {
                    let _ = sender.send(Some(code));
                    IpcResponse::Ok
                }
                None => IpcResponse::Error {
                    message: "no 2FA challenge is currently awaiting input".to_string(),
                },
            }
        }
        IpcRequest::CancelAuth => {
            let _lc = mgr.lifecycle_lock.lock().await;
            mgr.stop_active_session().await;
            mgr.set_phase(ConnectionPhase::Idle).await;
            IpcResponse::Ok
        }
        IpcRequest::ReconnectNow => {
            let notify = Arc::clone(&mgr.state.lock().await.reconnect_now);
            notify.notify_one();
            IpcResponse::Ok
        }
        IpcRequest::Disconnect => {
            let _lc = mgr.lifecycle_lock.lock().await;
            mgr.stop_active_session().await;
            mgr.set_phase(ConnectionPhase::Idle).await;
            IpcResponse::Ok
        }
        IpcRequest::Cleanup {
            iface,
            cgroup,
            table,
            fwmark,
        } => {
            if let Err(e) = validate_iface_name(&iface)
                .and_then(|()| validate_cgroup_name(&cgroup))
                .and_then(|()| validate_routing_table(table))
                .and_then(|()| validate_fwmark(fwmark))
            {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }

            let _lc = mgr.lifecycle_lock.lock().await;
            let (phase, iface_managed, table_managed) = {
                let guard = mgr.state.lock().await;
                (
                    guard.phase.clone(),
                    guard.managed_ifaces.contains(&iface),
                    guard.managed_tables.contains(&table),
                )
            };
            if !matches!(
                phase,
                ConnectionPhase::Idle
                    | ConnectionPhase::Error { .. }
                    | ConnectionPhase::CertUntrusted { .. }
            ) {
                return IpcResponse::Error {
                    message: "disconnect the active VPN session before running cleanup".to_string(),
                };
            }

            if cred.uid != 0 {
                if Path::new(&format!("/sys/class/net/{iface}")).exists()
                    && !(is_tun_interface(&iface)
                        && (iface.starts_with("rvpn")
                            || iface_managed
                            || nft_table_exists_for_iface(&iface)))
                {
                    return IpcResponse::Error {
                        message: format!(
                            "permission denied: interface '{iface}' is not managed by rusty-vpnclient"
                        ),
                    };
                }
                match inspect_table_routes(table, &iface) {
                    TableRouteOwnership::ForeignDevice(other) => {
                        return IpcResponse::Error {
                            message: format!(
                                "permission denied: routing table {table} contains routes for '{other}'"
                            ),
                        };
                    }
                    TableRouteOwnership::BlackholeOnly => {
                        let table_owned = table == DEFAULT_TABLE
                            || table_managed
                            || has_policy_rule_for_table(fwmark, &iface, table)
                            || nft_table_exists_for_iface(&iface);
                        if !table_owned {
                            return IpcResponse::Error {
                                message: format!(
                                    "permission denied: routing table {table} is not associated with rusty-vpnclient"
                                ),
                            };
                        }
                    }
                    TableRouteOwnership::OwnedByIface | TableRouteOwnership::Empty => {}
                }
            }

            match cleanup_stale_network(&iface, &cgroup, table, fwmark, mgr.allowed_uid) {
                Ok(()) => {
                    mgr.clear_tracked_cgroup(&cgroup).await;
                    mgr.set_phase(ConnectionPhase::Idle).await;
                    IpcResponse::Ok
                }
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::JoinCgroup => {
            let (cgroup, expected_ino, active) = {
                let guard = mgr.state.lock().await;
                (
                    guard.active_cgroup.clone(),
                    guard.active_cgroup_ino,
                    is_cgroup_isolation_active(&guard.phase),
                )
            };
            if !active {
                return IpcResponse::Error {
                    message: "VPN is not connected; connect a VPN profile before isolating apps"
                        .to_string(),
                };
            }
            if !mgr.allow_cgroup_ops {
                return IpcResponse::Ok;
            }
            if cred.uid != 0 {
                match pid_is_strictly_owned_by(cred.pid, cred.uid) {
                    Ok(true) => {}
                    Ok(false) => {
                        return IpcResponse::Error {
                            message: format!(
                                "permission denied: PID {} is not solely owned by UID {}",
                                cred.pid, cred.uid
                            ),
                        };
                    }
                    Err(e) => {
                        return IpcResponse::Error {
                            message: format!("{e:#}"),
                        };
                    }
                }
            }
            if let Some(want_ino) = expected_ino {
                match cgroup_inode(&cgroup) {
                    Ok(actual) if actual == want_ino => {}
                    Ok(actual) => {
                        return IpcResponse::Error {
                            message: format!(
                                "VPN cgroup /sys/fs/cgroup/{cgroup} inode changed ({actual} != {want_ino}); reconnect VPN"
                            ),
                        };
                    }
                    Err(e) => {
                        return IpcResponse::Error {
                            message: format!("{e:#}"),
                        };
                    }
                }
            }
            match add_pid(&cgroup, cred.pid) {
                Ok(()) => {
                    mgr.snapshot_and_remember_cgroup(&cgroup).await;
                    IpcResponse::Ok
                }
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Attach { pid, tree } => {
            let (cgroup, expected_ino, active) = {
                let guard = mgr.state.lock().await;
                (
                    guard.active_cgroup.clone(),
                    guard.active_cgroup_ino,
                    is_cgroup_isolation_active(&guard.phase),
                )
            };
            if !active {
                return IpcResponse::Error {
                    message:
                        "VPN is not connected; connect a VPN profile before attaching processes"
                            .to_string(),
                };
            }
            let resp =
                attach_pid_checked(&cgroup, expected_ino, cred, pid, tree, mgr.allow_cgroup_ops);
            if matches!(resp, IpcResponse::Ok) {
                mgr.snapshot_and_remember_cgroup(&cgroup).await;
            }
            resp
        }
        IpcRequest::AttachScope { scope_cgroup } => {
            let (cgroup, expected_ino, active) = {
                let guard = mgr.state.lock().await;
                (
                    guard.active_cgroup.clone(),
                    guard.active_cgroup_ino,
                    is_cgroup_isolation_active(&guard.phase),
                )
            };
            if !active {
                return IpcResponse::Error {
                    message:
                        "VPN is not connected; connect a VPN profile before attaching app scopes"
                            .to_string(),
                };
            }
            let resp = attach_scope_checked(
                &cgroup,
                expected_ino,
                cred,
                &scope_cgroup,
                mgr.allow_cgroup_ops,
            );
            if matches!(resp, IpcResponse::Ok) {
                mgr.snapshot_and_remember_cgroup(&cgroup).await;
            }
            resp
        }
        IpcRequest::Detach {
            pid,
            tree,
            target_cgroup,
        } => {
            let (cgroup, active) = {
                let guard = mgr.state.lock().await;
                (
                    guard.active_cgroup.clone(),
                    is_cgroup_isolation_active(&guard.phase),
                )
            };
            let detached_pids = if tree {
                collect_process_tree(pid)
            } else {
                vec![pid_tgid(pid).unwrap_or(pid)]
            };
            let resp = detach_pid_checked(
                &cgroup,
                cred,
                pid,
                tree,
                &target_cgroup,
                mgr.fallback_cgroup.as_deref(),
                mgr.allowed_uid,
                mgr.allow_cgroup_ops,
            );
            if matches!(resp, IpcResponse::Ok) {
                if active {
                    mgr.snapshot_and_remember_cgroup(&cgroup).await;
                } else {
                    mgr.untrack_pids(&cgroup, &detached_pids).await;
                }
            }
            resp
        }
        IpcRequest::Status => {
            let snap = mgr.snapshot().await;
            match snap.phase {
                ConnectionPhase::Connected(s) => IpcResponse::Status(s),
                other => IpcResponse::Error {
                    message: format!("VPN is not connected (current state: {other:?})"),
                },
            }
        }
        IpcRequest::ListProcs => {
            if !mgr.allow_cgroup_ops {
                return IpcResponse::Procs { procs: Vec::new() };
            }
            let (cgroup, active) = {
                let guard = mgr.state.lock().await;
                (
                    guard.active_cgroup.clone(),
                    is_cgroup_isolation_active(&guard.phase),
                )
            };
            if !active {
                return IpcResponse::Procs { procs: Vec::new() };
            }
            match list_procs(&cgroup) {
                Ok(procs) => IpcResponse::Procs { procs },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Shutdown => {
            let _ = mgr.daemon_shutdown_tx.send(true);
            IpcResponse::Ok
        }
    }
}

struct ManagedSessionConfig {
    profile_name: String,
    profile: ProfileConfig,
    host: String,
    port: u16,
    tls_mode: TlsVerifyMode,
    username: String,
    secrets: SessionSecrets,
    initial_otp: Option<String>,
    auto_reconnect: bool,
    metrics: Arc<DaemonMetrics>,
    disconnect_rx: watch::Receiver<bool>,
    reconnect_now: Arc<Notify>,
}

async fn teardown_guard_preserving_procs(
    mgr: &ServiceManager,
    cgroup: &str,
    net_guard: &mut Option<NetGuard>,
) {
    if let Some(mut ng) = net_guard.take() {
        mgr.snapshot_and_remember_cgroup(cgroup).await;
        ng.teardown();
    }
}

fn route_diverged(
    initial: &Option<GatewayRouteInfo>,
    current: &Option<GatewayRouteInfo>,
    session_local_ip: Option<IpAddr>,
) -> bool {
    let Some(curr) = current else {
        return initial.is_some();
    };
    if let Some(init) = initial {
        if curr.dev != init.dev {
            return true;
        }
        if curr.src.is_some() && init.src.is_some() && curr.src != init.src {
            return true;
        }
    }
    if let (Some(lip), Some(csrc)) = (session_local_ip, curr.src) {
        if csrc != lip {
            return true;
        }
    }
    false
}

async fn run_managed_session(
    mgr: Arc<ServiceManager>,
    session_id: u64,
    mut cfg: ManagedSessionConfig,
) {
    let host_header = if cfg.port == 443 {
        cfg.host.clone()
    } else {
        format!("{}:{}", cfg.host, cfg.port)
    };
    let gateway_label = format!("{}:{}", cfg.host, cfg.port);
    let provider_label = cfg.profile.provider.short_name().to_string();

    let mut tun: Option<Arc<TunDevice>> = None;
    let mut net_guard: Option<NetGuard> = None;
    let mut last_resolved_addr: Option<SocketAddr> = None;
    let mut attempt: u32 = 0;
    let mut has_connected_once = false;

    loop {
        if *cfg.disconnect_rx.borrow() {
            break;
        }

        if attempt == 0 {
            mgr.set_phase_if_current(
                session_id,
                ConnectionPhase::Connecting {
                    profile_name: cfg.profile_name.clone(),
                    gateway: gateway_label.clone(),
                },
            )
            .await;
            mgr.push_log(format!(
                "Connecting profile '{}' ({provider_label}) to {gateway_label}...",
                cfg.profile_name
            ))
            .await;
        } else {
            mgr.push_log(format!(
                "Reconnect attempt #{attempt} ({provider_label}) to {gateway_label}..."
            ))
            .await;
        }

        let mut cookie_for_attempt = cfg.secrets.last_cookie.clone();
        let initial_otp = cfg.initial_otp.take();
        let prefer_fallback = attempt == 1 && last_resolved_addr.is_some();
        let mut session_res = try_connect_once(
            &mgr,
            session_id,
            &cfg,
            &host_header,
            cookie_for_attempt.clone(),
            initial_otp,
            last_resolved_addr,
            prefer_fallback,
        )
        .await;

        if let Err(ref err) = session_res {
            let err_msg = format!("{err:#}");
            if !*cfg.disconnect_rx.borrow()
                && cookie_for_attempt.take().is_some()
                && !cfg.secrets.password.is_empty()
                && !is_retryable_connect_error(&err_msg)
                && extract_untrusted_cert_fingerprint(&err_msg).is_none()
            {
                mgr.push_log("Cached session token expired; re-authenticating with credentials...")
                    .await;
                cfg.secrets.last_cookie = None;
                session_res = try_connect_once(
                    &mgr,
                    session_id,
                    &cfg,
                    &host_header,
                    None,
                    None,
                    last_resolved_addr,
                    last_resolved_addr.is_some(),
                )
                .await;
            }
        }

        if *cfg.disconnect_rx.borrow() {
            if let Ok(sess) = session_res {
                sess.logout().await;
            }
            break;
        }

        let session = match session_res {
            Ok(s) => s,
            Err(err) => {
                let msg = format!("{err:#}");
                mgr.push_log(format!("Connection error: {msg}")).await;

                if let Some(fp) = extract_untrusted_cert_fingerprint(&msg) {
                    teardown_guard_preserving_procs(&mgr, &cfg.profile.cgroup, &mut net_guard)
                        .await;
                    mgr.set_phase_if_current(
                        session_id,
                        ConnectionPhase::CertUntrusted {
                            profile_name: cfg.profile_name.clone(),
                            fingerprint: fp,
                            message: msg,
                        },
                    )
                    .await;
                    return;
                }

                if !has_connected_once || !cfg.auto_reconnect || !is_retryable_connect_error(&msg) {
                    teardown_guard_preserving_procs(&mgr, &cfg.profile.cgroup, &mut net_guard)
                        .await;
                    mgr.set_phase_if_current(
                        session_id,
                        ConnectionPhase::Error {
                            profile_name: cfg.profile_name.clone(),
                            message: msg,
                        },
                    )
                    .await;
                    return;
                }

                attempt = attempt.saturating_add(1);
                let wait_secs = reconnect_backoff_secs(attempt);
                mgr.set_phase_if_current(
                    session_id,
                    ConnectionPhase::Reconnecting {
                        profile_name: cfg.profile_name.clone(),
                        gateway: gateway_label.clone(),
                        attempt,
                        next_retry_secs: wait_secs,
                        last_error: msg,
                    },
                )
                .await;

                if wait_for_retry_or_cancel(wait_secs, &mut cfg.disconnect_rx, &cfg.reconnect_now)
                    .await
                {
                    break;
                }
                continue;
            }
        };

        cfg.secrets.last_cookie = session.session_cookie();
        last_resolved_addr = Some(session.resolved_addr());
        let tunnel_cfg = session.tunnel_config().clone();
        let gateway_ip = Some(session.resolved_addr().ip());
        let gateway_is_udp = session.gateway_is_udp();
        let canonical_mapped =
            canonicalize_mapped_cidrs(&cfg.profile.mapped_cidrs).unwrap_or_default();

        let setup_res = if let (Some(ref t), Some(ref mut ng)) = (&tun, &mut net_guard) {
            ng.update_tunnel(t, &tunnel_cfg, gateway_ip)
                .await
                .map(|()| (ng.dns_port, ng.cgroup_ino, ng.effective_mtu()))
        } else {
            match TunDevice::open(&cfg.profile.iface) {
                Ok(opened) => {
                    let t = Arc::new(opened);
                    let net_params = NetSetupParams {
                        iface: t.name().to_string(),
                        cgroup: cfg.profile.cgroup.clone(),
                        table_id: cfg.profile.table,
                        fwmark: cfg.profile.fwmark,
                        rule_prio: cfg.profile.rule_prio,
                        dns_capture: cfg.profile.dns_capture,
                        dns_fallback_on_nxdomain: cfg.profile.dns_fallback_on_nxdomain,
                        bypass_tailscale: cfg.profile.bypass_tailscale,
                        route_all_host: cfg.profile.route_all_host,
                        split_tunnel: cfg.profile.split_tunnel,
                        extra_routes: cfg.profile.extra_routes.clone(),
                        mapped_cidrs: canonical_mapped.clone(),
                        gateway_ip,
                        gateway_port: cfg.port,
                        gateway_is_udp,
                        allow_ipv6: cfg.profile.allow_ipv6,
                        fallback_cgroup: mgr.fallback_cgroup.clone(),
                        fallback_uid: mgr.allowed_uid,
                    };
                    match NetGuard::setup(net_params, &t, &tunnel_cfg).await {
                        Ok(ng) => {
                            let port = ng.dns_port;
                            let ino = ng.cgroup_ino;
                            let eff_mtu = ng.effective_mtu();
                            tun = Some(t);
                            net_guard = Some(ng);
                            Ok((port, ino, eff_mtu))
                        }
                        Err(e) => Err(e),
                    }
                }
                Err(e) => Err(e),
            }
        };

        let (dns_port, cgroup_ino, active_mtu) = match setup_res {
            Ok(vals) => vals,
            Err(e) => {
                let msg = format!("Network setup failed: {e:#}");
                mgr.push_log(msg.clone()).await;
                session.logout().await;
                teardown_guard_preserving_procs(&mgr, &cfg.profile.cgroup, &mut net_guard).await;
                {
                    let mut guard = mgr.state.lock().await;
                    if guard.current_session_id == session_id {
                        guard.active_cgroup_ino = None;
                    }
                }
                mgr.set_phase_if_current(
                    session_id,
                    ConnectionPhase::Error {
                        profile_name: cfg.profile_name.clone(),
                        message: msg,
                    },
                )
                .await;
                return;
            }
        };

        let reattached = mgr.reattach_remembered_procs(&cfg.profile.cgroup).await;
        if reattached > 0 {
            mgr.push_log(format!(
                "Re-attached {reattached} previously isolated process(es) into /sys/fs/cgroup/{}",
                cfg.profile.cgroup
            ))
            .await;
        }

        has_connected_once = true;
        {
            let mut guard = mgr.state.lock().await;
            if guard.current_session_id != session_id {
                drop(guard);
                session.logout().await;
                teardown_guard_preserving_procs(&mgr, &cfg.profile.cgroup, &mut net_guard).await;
                return;
            }
            guard.active_cgroup_ino = Some(cgroup_ino);
            if attempt > 0 {
                guard.reconnect_count = guard.reconnect_count.saturating_add(1);
            }
        }

        let mode_label = match (cfg.profile.route_all_host, cfg.profile.split_tunnel) {
            (true, false) => "full-pc (all host traffic via VPN)".to_string(),
            (true, true) => "full-pc split-tunnel (all host apps -> VPN subnets)".to_string(),
            (false, false) => "full-tunnel (isolated apps only)".to_string(),
            (false, true) => "split-tunnel (isolated apps -> VPN subnets)".to_string(),
        };
        let tun_ref = Arc::clone(tun.as_ref().unwrap());
        let proc_count = list_pids(&cfg.profile.cgroup).map(|v| v.len()).unwrap_or(0);

        mgr.set_phase_if_current(
            session_id,
            ConnectionPhase::Connected(StatusInfo {
                profile_name: cfg.profile_name.clone(),
                provider: provider_label.clone(),
                gateway: gateway_label.clone(),
                iface: tun_ref.name().to_string(),
                local_ip: tunnel_cfg.local_ip.to_string(),
                peer_ip: tunnel_cfg.peer_ip.to_string(),
                mtu: active_mtu,
                dns_servers: tunnel_cfg
                    .dns_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                dns_port,
                cgroup: cfg.profile.cgroup.clone(),
                mode: mode_label.clone(),
                route_all_host: cfg.profile.route_all_host,
                mapped_cidrs: canonical_mapped.clone(),
                dns_capture: cfg.profile.dns_capture.to_string(),
                split_tunnel: cfg.profile.split_tunnel,
                allow_ipv6: cfg.profile.allow_ipv6,
                uptime_secs: cfg.metrics.started_at.elapsed().as_secs(),
                tx_bytes: cfg.metrics.tx_bytes.load(Ordering::Relaxed),
                rx_bytes: cfg.metrics.rx_bytes.load(Ordering::Relaxed),
                tx_packets: cfg.metrics.tx_packets.load(Ordering::Relaxed),
                rx_packets: cfg.metrics.rx_packets.load(Ordering::Relaxed),
                proc_count,
            }),
        )
        .await;

        let mapped_suffix = if canonical_mapped.is_empty() {
            String::new()
        } else {
            format!(", mapped=[{}]", canonical_mapped.join(", "))
        };
        mgr.push_log(format!(
            "VPN active ({provider_label}): profile={}, iface={}, ip={} -> {}, mtu={}, mode=\"{}\", route_all_host={}, split_tunnel={}, dns_capture={}, dns_fallback={}, bypass_tailscale={}, cgroup={}, table={}, fwmark=0x{:x}, dns=[{}]{mapped_suffix}",
            cfg.profile_name,
            tun_ref.name(),
            tunnel_cfg.local_ip,
            tunnel_cfg.peer_ip,
            active_mtu,
            mode_label,
            cfg.profile.route_all_host,
            cfg.profile.split_tunnel,
            cfg.profile.dns_capture,
            cfg.profile.dns_fallback_on_nxdomain,
            cfg.profile.bypass_tailscale,
            cfg.profile.cgroup,
            cfg.profile.table,
            cfg.profile.fwmark,
            format_dns_list(&tunnel_cfg.dns_servers)
        ))
        .await;

        let session_local_ip = session.local_addr().map(|a| a.ip());
        let bypass = bypass_fwmark(cfg.profile.fwmark);
        let initial_route = if !gateway_is_udp {
            gateway_ip.and_then(|ip| probe_gateway_route(ip, bypass))
        } else {
            None
        };
        let mut nl_watcher = NetlinkRouteWatcher::open().ok();
        let nl_grace_until = tokio::time::Instant::now() + Duration::from_millis(1500);

        let (drop_reason, immediate_reconnect) = {
            let pump_fut = session.pump(tun_ref, Arc::clone(&cfg.metrics), &mut cfg.disconnect_rx);
            tokio::pin!(pump_fut);

            loop {
                tokio::select! {
                    reason = &mut pump_fut => {
                        break (reason, false);
                    }
                    nl_res = async {
                        if let Some(ref mut w) = nl_watcher {
                            w.wait_change(Duration::from_millis(350)).await
                        } else {
                            std::future::pending::<Result<()>>().await
                        }
                    } => {
                        match nl_res {
                            Ok(()) => {
                                if tokio::time::Instant::now() < nl_grace_until {
                                    continue;
                                }
                                if !gateway_is_udp {
                                    if let Some(gw_ip) = gateway_ip {
                                        let new_route = tokio::task::spawn_blocking(move || {
                                            probe_gateway_route(gw_ip, bypass)
                                        })
                                        .await
                                        .ok()
                                        .flatten();
                                        if route_diverged(&initial_route, &new_route, session_local_ip) {
                                            let detail = match &new_route {
                                                Some(r) => format!(
                                                    "Host route to VPN gateway changed (now dev={} src={:?}); reconnecting immediately...",
                                                    r.dev, r.src
                                                ),
                                                None => "Host route to VPN gateway vanished; reconnecting...".to_string(),
                                            };
                                            break (detail, new_route.is_some());
                                        }
                                    }
                                }
                                if let Some(ref mut ng) = net_guard {
                                    match ng.refresh_host_env(gateway_is_udp).await {
                                        Ok(true) => {
                                            mgr.push_log(
                                                "Host network changed; dynamically refreshed firewall/MTU."
                                                    .to_string(),
                                            )
                                            .await;
                                        }
                                        Ok(false) => {}
                                        Err(e) => {
                                            warn!("Failed refreshing host environment after route change: {e:#}");
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                debug!("Netlink watcher ended ({e:#}); continuing without live route watch");
                                nl_watcher = None;
                            }
                        }
                    }
                }
            }
        };

        if let Some(ref ng) = net_guard {
            ng.set_tunnel_ready(false);
        }

        if *cfg.disconnect_rx.borrow() {
            break;
        }

        mgr.push_log(format!("Tunnel dropped: {drop_reason}")).await;

        if !cfg.auto_reconnect {
            teardown_guard_preserving_procs(&mgr, &cfg.profile.cgroup, &mut net_guard).await;
            mgr.set_phase_if_current(
                session_id,
                ConnectionPhase::Error {
                    profile_name: cfg.profile_name.clone(),
                    message: drop_reason,
                },
            )
            .await;
            return;
        }

        attempt = 1;
        let wait_secs = if immediate_reconnect {
            0
        } else {
            reconnect_backoff_secs(attempt)
        };
        mgr.set_phase_if_current(
            session_id,
            ConnectionPhase::Reconnecting {
                profile_name: cfg.profile_name.clone(),
                gateway: gateway_label.clone(),
                attempt,
                next_retry_secs: wait_secs,
                last_error: drop_reason,
            },
        )
        .await;

        if wait_secs > 0
            && wait_for_retry_or_cancel(wait_secs, &mut cfg.disconnect_rx, &cfg.reconnect_now).await
        {
            break;
        }
    }

    teardown_guard_preserving_procs(&mgr, &cfg.profile.cgroup, &mut net_guard).await;
    {
        let mut guard = mgr.state.lock().await;
        if guard.current_session_id == session_id {
            guard.active_cgroup_ino = None;
            guard.reconnect_at = None;
            guard.phase = ConnectionPhase::Idle;
        }
    }
    drop(tun);
    mgr.push_log("VPN disconnected cleanly; host network untouched.")
        .await;
}

async fn wait_for_disconnect(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_connect_once(
    mgr: &Arc<ServiceManager>,
    session_id: u64,
    cfg: &ManagedSessionConfig,
    host_header: &str,
    pre_cookie: Option<String>,
    initial_otp: Option<String>,
    fallback_addr: Option<SocketAddr>,
    prefer_fallback_addr: bool,
) -> Result<VpnSession> {
    let mut supplied_otp = initial_otp;
    let mgr_c = Arc::clone(mgr);
    let profile_name = cfg.profile_name.clone();
    let disc_rx = cfg.disconnect_rx.clone();
    let mut cancel_rx = cfg.disconnect_rx.clone();

    let connect_fut = VpnSession::connect(
        ConnectContext {
            profile: cfg.profile.clone(),
            host: cfg.host.clone(),
            port: cfg.port,
            host_header: host_header.to_string(),
            tls_mode: cfg.tls_mode.clone(),
            username: cfg.username.clone(),
            password: cfg.secrets.password.clone(),
            pre_cookie,
            wg_private_key: cfg.secrets.wg_private_key.clone(),
            wg_preshared_key: cfg.secrets.wg_preshared_key.clone(),
            bypass_mark: Some(bypass_fwmark(cfg.profile.fwmark)),
            fallback_addr,
            prefer_fallback_addr,
        },
        move |chal: AuthChallenge| {
            let pre_otp = supplied_otp.take();
            let mgr_inner = Arc::clone(&mgr_c);
            let pname = profile_name.clone();
            let mut disc = disc_rx.clone();
            async move {
                if *disc.borrow() {
                    bail!("2FA cancelled by user");
                }
                if let Some(code) = pre_otp {
                    return Ok(code);
                }

                let (tx, rx) = oneshot::channel();
                {
                    let mut guard = mgr_inner.state.lock().await;
                    if guard.current_session_id != session_id {
                        bail!("2FA cancelled by user");
                    }
                    guard.pending_otp = Some(tx);
                    guard.reconnect_at = None;
                    guard.phase = ConnectionPhase::OtpRequired {
                        profile_name: pname,
                        prompt: chal.prompt,
                        tokeninfo: chal.tokeninfo,
                    };
                }

                tokio::select! {
                    _ = wait_for_disconnect(&mut disc) => {
                        bail!("2FA cancelled by user");
                    }
                    _ = tokio::time::sleep(Duration::from_secs(120)) => {
                        mgr_inner.state.lock().await.pending_otp = None;
                        bail!("2FA prompt timed out after 120s");
                    }
                    res = rx => {
                        match res {
                            Ok(Some(code)) => Ok(code),
                            _ => bail!("2FA cancelled by user"),
                        }
                    }
                }
            }
        },
    );

    tokio::select! {
        _ = wait_for_disconnect(&mut cancel_rx) => {
            bail!("connection cancelled by user");
        }
        res = connect_fut => res,
    }
}

async fn wait_for_retry_or_cancel(
    secs: u64,
    disconnect_rx: &mut watch::Receiver<bool>,
    reconnect_now: &Notify,
) -> bool {
    tokio::select! {
        _ = wait_for_disconnect(disconnect_rx) => true,
        _ = reconnect_now.notified() => false,
        _ = tokio::time::sleep(Duration::from_secs(secs)) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_retryable_error_classification_and_backoff() {
        assert!(!is_retryable_connect_error(
            "FortiGate authentication rejected (ret=0): invalid credentials"
        ));
        assert!(!is_retryable_connect_error(
            "FortiGate login step 1 failed: FortiGate /remote/logincheck returned HTTP 405"
        ));
        assert!(!is_retryable_connect_error(
            "FortiGate login authentication rejected (HTTP 405): invalid credentials"
        ));
        assert!(!is_retryable_connect_error(
            "FortiGate login authentication rejected (HTTP 401)"
        ));
        assert!(!is_retryable_connect_error(
            "FortiGate 2FA authentication blocked / too many attempts (HTTP 429)"
        ));
        assert!(!is_retryable_connect_error(
            "FortiGate 2FA failed (ret=0): wrong token"
        ));
        assert!(!is_retryable_connect_error("2FA cancelled by user"));
        assert!(!is_retryable_connect_error(
            "2FA prompt timed out after 120s"
        ));
        assert!(!is_retryable_connect_error(
            "AnyConnect auth returned HTTP 403"
        ));
        assert!(!is_retryable_connect_error(
            "GlobalProtect /ssl-vpn/login.esp returned HTTP 401"
        ));
        assert!(!is_retryable_connect_error(
            "F5 /my.policy returned HTTP 403"
        ));
        assert!(!is_retryable_connect_error(
            "F5 login failed: server did not issue MRHSession cookie"
        ));
        assert!(!is_retryable_connect_error(
            "WireGuard private key is not valid Base64"
        ));
        assert!(!is_retryable_connect_error(
            "some unexpected unrecognized error"
        ));
        let cert_err = format!(
            "gateway TLS certificate verification failed; retry with --trusted-cert {}",
            "ab".repeat(32)
        );
        assert!(!is_retryable_connect_error(&cert_err));

        assert!(is_retryable_connect_error(
            "TCP connect to vpn:443 timed out"
        ));
        assert!(is_retryable_connect_error(
            "TLS tunnel closed: unexpected EOF"
        ));
        assert!(is_retryable_connect_error("LCP keepalive timed out"));
        assert!(is_retryable_connect_error(
            "FortiGate login server error (HTTP 503)"
        ));
        assert!(is_retryable_connect_error(
            "WireGuard handshake with 1.2.3.4:51820 timed out after 10s (check endpoint, keys, and firewall)"
        ));

        assert_eq!(reconnect_backoff_secs(1), 2);
        assert_eq!(reconnect_backoff_secs(2), 4);
        assert_eq!(reconnect_backoff_secs(3), 8);
        assert_eq!(reconnect_backoff_secs(4), 15);
        assert_eq!(reconnect_backoff_secs(5), 30);
        assert_eq!(reconnect_backoff_secs(99), 30);
    }

    #[test]
    fn test_zeroize_bytes_and_string_scrub_memory() {
        let mut raw = b"super-secret-token".to_vec();
        zeroize_bytes(&mut raw);
        assert!(raw.iter().all(|&b| b == 0));

        let mut s = String::from("another-secret");
        zeroize_string(&mut s);
        assert!(s.is_empty());
    }

    #[tokio::test]
    async fn test_stop_active_session_while_idle_preserves_tracked_procs() {
        use crate::net::cgroup::TrackedProc;
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-stop-idle-tracked-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tracked_path = dir.join("tracked-procs.json");

        let cgroup_name = format!("rusty-vpnclient-test-nonexistent-{}", std::process::id());
        let mut store = TrackedProcStore::default();
        store.by_cgroup.insert(
            cgroup_name.clone(),
            vec![TrackedProc {
                pid: std::process::id(),
                start_ticks: 42,
            }],
        );
        save_tracked_procs(&tracked_path, &store).unwrap();

        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let mgr = ServiceManager::new(my_uid, my_gid, shutdown_tx, true)
            .with_tracked_procs_path(tracked_path.clone());
        mgr.state.lock().await.active_cgroup = cgroup_name.clone();

        mgr.stop_active_session().await;

        assert_eq!(
            mgr.state
                .lock()
                .await
                .tracked_procs
                .by_cgroup
                .get(&cgroup_name)
                .map(Vec::len),
            Some(1)
        );
        let reloaded = load_tracked_procs(&tracked_path);
        assert_eq!(reloaded.by_cgroup.get(&cgroup_name).map(Vec::len), Some(1));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
