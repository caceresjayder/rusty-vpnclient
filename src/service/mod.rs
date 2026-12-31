mod ipc_handlers;
mod retry;
mod session;
mod tracked;

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use tokio::net::UnixListener;
use tokio::sync::{oneshot, watch, Mutex, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::config::{DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_TABLE};
use crate::ipc::{
    bind_control_socket, remove_socket_if_socket, run_unix_ipc_loop, ConnectionPhase,
    DaemonMetrics, DaemonStateSnapshot, StatusInfo,
};
use crate::net::cgroup::{
    list_pids, list_procs, load_tracked_procs, save_tracked_procs, snapshot_cgroup_tracked_procs,
    tracked_procs_path_for_socket, TrackedProcStore,
};
use crate::net::cleanup_stale_network;
use crate::secret::SecretString;

use ipc_handlers::dispatch_service_request;
pub use retry::{is_retryable_connect_error, reconnect_backoff_secs, ReconnectState};

#[derive(Debug, Clone)]
pub struct ServiceOptions {
    pub socket_path: PathBuf,
    pub allowed_uid: u32,
    pub allowed_gid: u32,
}

pub(crate) struct ActiveSession {
    pub(crate) session_id: u64,
    pub(crate) reconnect_at: Option<Instant>,
    pub(crate) cgroup: String,
    pub(crate) cgroup_ino: Option<u64>,
    pub(crate) auto_reconnect: bool,
    pub(crate) metrics: Arc<DaemonMetrics>,
    pub(crate) session_task: Option<JoinHandle<()>>,
    pub(crate) disconnect_tx: watch::Sender<bool>,
    pub(crate) reconnect_now: Arc<Notify>,
    pub(crate) pending_otp: Option<oneshot::Sender<Option<SecretString>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ManagedTuple {
    pub(crate) iface: String,
    pub(crate) cgroup: String,
    pub(crate) table: u32,
    pub(crate) fwmark: u32,
}

pub(crate) struct StoppingSession {
    handle: JoinHandle<()>,
    deadline: Instant,
    aborted: bool,
}

struct PendingStopGuard<'a> {
    mgr: &'a ServiceManager,
    active_wait: Option<StoppingSession>,
    queued: Vec<StoppingSession>,
}

impl Drop for PendingStopGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .mgr
            .stopping_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = self.active_wait.take() {
            if !entry.handle.is_finished() {
                guard.push(entry);
            }
        }
        for entry in self.queued.drain(..) {
            if !entry.handle.is_finished() {
                guard.push(entry);
            }
        }
    }
}

pub(crate) struct ManagerState {
    pub(crate) next_session_id: u64,
    pub(crate) active_session: Option<ActiveSession>,
    pub(crate) phase: ConnectionPhase,
    pub(crate) reconnect_count: u32,
    pub(crate) managed_tuples: HashSet<ManagedTuple>,
    pub(crate) tracked_procs: TrackedProcStore,
}

impl ManagerState {
    pub(crate) fn current_cgroup(&self) -> String {
        self.active_session
            .as_ref()
            .map(|s| s.cgroup.clone())
            .unwrap_or_else(|| DEFAULT_CGROUP.to_string())
    }
}

impl Default for ManagerState {
    fn default() -> Self {
        let mut managed_tuples = HashSet::new();
        managed_tuples.insert(ManagedTuple {
            iface: DEFAULT_IFACE.to_string(),
            cgroup: DEFAULT_CGROUP.to_string(),
            table: DEFAULT_TABLE,
            fwmark: DEFAULT_FWMARK,
        });
        Self {
            next_session_id: 1,
            active_session: None,
            phase: ConnectionPhase::Idle,
            reconnect_count: 0,
            managed_tuples,
            tracked_procs: TrackedProcStore::default(),
        }
    }
}

pub(crate) fn is_cgroup_isolation_active(phase: &ConnectionPhase) -> bool {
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
    pub(crate) tracked_procs_path: Option<PathBuf>,
    pub(crate) lifecycle_lock: Mutex<()>,
    pub(crate) state: Mutex<ManagerState>,
    pub(crate) stopping_sessions: std::sync::Mutex<Vec<StoppingSession>>,
    logs: Mutex<VecDeque<String>>,
    pub(crate) daemon_shutdown_tx: watch::Sender<bool>,
    pub(crate) shutting_down: AtomicBool,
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
            stopping_sessions: std::sync::Mutex::new(Vec::new()),
            logs: Mutex::new(VecDeque::with_capacity(200)),
            daemon_shutdown_tx,
            shutting_down: AtomicBool::new(false),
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

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(crate) async fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
        let _ = self.daemon_shutdown_tx.send(true);
        let (otp_tx, disc_tx) = {
            let mut guard = self.state.lock().await;
            if let Some(ref mut active) = guard.active_session {
                (
                    active.pending_otp.take(),
                    Some(active.disconnect_tx.clone()),
                )
            } else {
                (None, None)
            }
        };
        if let Some(tx) = otp_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = disc_tx {
            let _ = tx.send(true);
        }
    }

    pub(crate) async fn active_cgroup_if_isolated(&self) -> Option<(String, Option<u64>)> {
        let guard = self.state.lock().await;
        if !is_cgroup_isolation_active(&guard.phase) {
            return None;
        }
        guard
            .active_session
            .as_ref()
            .map(|s| (s.cgroup.clone(), s.cgroup_ino))
    }

    pub(crate) async fn is_session_current(&self, session_id: u64) -> bool {
        self.state
            .lock()
            .await
            .active_session
            .as_ref()
            .is_some_and(|s| s.session_id == session_id)
    }

    #[cfg(test)]
    pub(crate) fn has_stopping_sessions(&self) -> bool {
        let mut guard = self
            .stopping_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|s| !s.handle.is_finished());
        !guard.is_empty()
    }

    #[cfg(test)]
    pub(crate) async fn register_managed_tuple_if_current(
        &self,
        session_id: u64,
        tuple: ManagedTuple,
    ) -> bool {
        let mut guard = self.state.lock().await;
        let is_current = guard
            .active_session
            .as_ref()
            .is_some_and(|s| s.session_id == session_id);
        if !is_current {
            return false;
        }
        guard.managed_tuples.insert(tuple);
        true
    }

    pub(crate) async fn clear_active_cgroup_ino_if_current(&self, session_id: u64) {
        let mut guard = self.state.lock().await;
        if let Some(active) = guard
            .active_session
            .as_mut()
            .filter(|s| s.session_id == session_id)
        {
            active.cgroup_ino = None;
        }
    }

    pub(crate) async fn push_log(&self, msg: impl Into<String>) {
        let line = msg.into();
        info!("{line}");
        let mut guard = self.logs.lock().await;
        if guard.len() >= 200 {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    pub(crate) async fn set_phase(&self, phase: ConnectionPhase) {
        let mut guard = self.state.lock().await;
        if let Some(ref mut active) = guard.active_session {
            active.reconnect_at = match &phase {
                ConnectionPhase::Reconnecting {
                    next_retry_secs, ..
                } => Some(Instant::now() + Duration::from_secs(*next_retry_secs)),
                _ => None,
            };
        }
        guard.phase = phase;
    }

    pub(crate) async fn set_phase_if_current(&self, session_id: u64, phase: ConnectionPhase) {
        let mut guard = self.state.lock().await;
        let is_current = guard
            .active_session
            .as_ref()
            .is_some_and(|s| s.session_id == session_id);
        if !is_current {
            return;
        }
        if let Some(ref mut active) = guard.active_session {
            active.reconnect_at = match &phase {
                ConnectionPhase::Reconnecting {
                    next_retry_secs, ..
                } => Some(Instant::now() + Duration::from_secs(*next_retry_secs)),
                _ => None,
            };
        }
        guard.phase = phase;
    }

    pub(crate) async fn drain_stopping_sessions(&self) {
        let mut pending = PendingStopGuard {
            mgr: self,
            active_wait: None,
            queued: Vec::new(),
        };
        {
            let mut sguard = self
                .stopping_sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.queued.append(&mut *sguard);
        }
        while let Some(entry) = pending.queued.pop() {
            if entry.handle.is_finished() {
                continue;
            }
            pending.active_wait = Some(entry);
            let Some(entry) = pending.active_wait.as_mut() else {
                continue;
            };
            if !entry.aborted {
                let rem = entry.deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, &mut entry.handle).await.is_err() {
                    warn!("Active VPN session did not exit within 6s; aborting task cleanly");
                    entry.handle.abort();
                    entry.aborted = true;
                    entry.deadline = Instant::now() + Duration::from_secs(5);
                } else {
                    pending.active_wait = None;
                    continue;
                }
            }
            if entry.aborted {
                let rem = entry.deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() || tokio::time::timeout(rem, &mut entry.handle).await.is_err() {
                    warn!("Aborted VPN session task did not finish within 5s; continuing teardown");
                }
            }
            pending.active_wait = None;
        }
    }

    pub(crate) async fn stop_active_session(&self) {
        let active_cgroup = {
            let guard = self.state.lock().await;
            if guard.active_session.is_some() || is_cgroup_isolation_active(&guard.phase) {
                Some(guard.current_cgroup())
            } else {
                None
            }
        };
        if let Some(ref cg) = active_cgroup {
            self.snapshot_and_remember_cgroup(cg).await;
        }

        let prev = {
            let mut guard = self.state.lock().await;
            guard.active_session.take()
        };
        if let Some(mut active) = prev {
            if let Some(tx) = active.pending_otp.take() {
                let _ = tx.send(None);
            }
            let _ = active.disconnect_tx.send(true);
            if let Some(handle) = active.session_task.take() {
                // Store the handle in `stopping_sessions` synchronously before any `.await` so
                // aborting the caller (e.g. IPC client drain timeout) never orphans NetGuard teardown.
                let mut sguard = self
                    .stopping_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                sguard.push(StoppingSession {
                    handle,
                    deadline: Instant::now() + Duration::from_secs(6),
                    aborted: false,
                });
            }
        }
        self.drain_stopping_sessions().await;
    }

    pub(crate) async fn status_info(
        &self,
    ) -> std::result::Result<StatusInfo, Box<ConnectionPhase>> {
        let (phase, active_cgroup, metrics) = {
            let guard = self.state.lock().await;
            let (cg, metrics) = match guard.active_session.as_ref() {
                Some(s) => (s.cgroup.clone(), Some(Arc::clone(&s.metrics))),
                None => (DEFAULT_CGROUP.to_string(), None),
            };
            (guard.phase.clone(), cg, metrics)
        };
        match phase {
            ConnectionPhase::Connected(mut s) => {
                let proc_count = if self.allow_cgroup_ops {
                    tokio::task::spawn_blocking(move || {
                        list_pids(&active_cgroup).map(|v| v.len()).unwrap_or(0)
                    })
                    .await
                    .unwrap_or(0)
                } else {
                    0
                };
                if let Some(m) = metrics {
                    s.uptime_secs = m.started_at.elapsed().as_secs();
                    s.tx_bytes = m.tx_bytes.load(Ordering::Relaxed);
                    s.rx_bytes = m.rx_bytes.load(Ordering::Relaxed);
                    s.tx_packets = m.tx_packets.load(Ordering::Relaxed);
                    s.rx_packets = m.rx_packets.load(Ordering::Relaxed);
                }
                s.proc_count = proc_count;
                Ok(s)
            }
            other => Err(Box::new(other)),
        }
    }

    pub(crate) async fn snapshot(&self) -> DaemonStateSnapshot {
        let (phase, reconnect_at, active_cgroup, auto_reconnect, reconnect_count, metrics) = {
            let guard = self.state.lock().await;
            let (reconnect_at, cg, auto_reconnect, metrics) = match guard.active_session.as_ref() {
                Some(s) => (
                    s.reconnect_at,
                    s.cgroup.clone(),
                    s.auto_reconnect,
                    Some(Arc::clone(&s.metrics)),
                ),
                None => (None, DEFAULT_CGROUP.to_string(), true, None),
            };
            (
                guard.phase.clone(),
                reconnect_at,
                cg,
                auto_reconnect,
                guard.reconnect_count,
                metrics,
            )
        };

        let procs = if self.allow_cgroup_ops && is_cgroup_isolation_active(&phase) {
            tokio::task::spawn_blocking(move || list_procs(&active_cgroup).unwrap_or_default())
                .await
                .unwrap_or_default()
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

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    let tracked_path = tracked_procs_path_for_socket(&opts.socket_path);
    let allowed_uid = opts.allowed_uid;
    let tracked_for_boot = tracked_path.clone();
    tokio::task::spawn_blocking(move || {
        let stranded = snapshot_cgroup_tracked_procs(DEFAULT_CGROUP, allowed_uid);
        if !stranded.is_empty() {
            let mut store = load_tracked_procs(&tracked_for_boot);
            let entry = store
                .by_cgroup
                .entry(DEFAULT_CGROUP.to_string())
                .or_default();
            for tp in stranded {
                if !entry.contains(&tp) {
                    entry.push(tp);
                }
            }
            let _ = save_tracked_procs(&tracked_for_boot, &store);
        }

        if let Err(e) = cleanup_stale_network(
            DEFAULT_IFACE,
            DEFAULT_CGROUP,
            DEFAULT_TABLE,
            DEFAULT_FWMARK,
            allowed_uid,
        ) {
            debug!("startup stale-network cleanup note: {e:#}");
        }
    })
    .await
    .ok();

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

    let mut ipc_task = tokio::spawn(run_service_ipc_loop(
        listener,
        Arc::clone(&mgr),
        shutdown_rx.clone(),
    ));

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

    // Mark shutting down and cancel any active session BEFORE draining IPC tasks so no new
    // Connect/Cleanup can start while we tear down.
    mgr.begin_shutdown().await;

    if tokio::time::timeout(Duration::from_secs(5), &mut ipc_task)
        .await
        .is_err()
    {
        warn!("Timed out draining service IPC loop during shutdown; aborting IPC task");
        ipc_task.abort();
        let _ = ipc_task.await;
    }

    let _lc = mgr.lifecycle_lock.lock().await;
    mgr.stop_active_session().await;

    let sock_rm = opts.socket_path.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(e) = remove_socket_if_socket(&sock_rm) {
            warn!(
                "failed removing control socket {}: {e:#}",
                sock_rm.display()
            );
        }
    })
    .await;
    info!("rusty-vpnclient daemon stopped cleanly.");
    Ok(())
}

pub async fn run_service_ipc_loop(
    listener: UnixListener,
    mgr: Arc<ServiceManager>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let allowed_uid = mgr.allowed_uid;
    let mgr_for_loop = Arc::clone(&mgr);
    run_unix_ipc_loop(
        listener,
        allowed_uid,
        shutdown_rx,
        "service",
        move |req, cred| {
            let mgr_c = Arc::clone(&mgr_for_loop);
            async move { dispatch_service_request(req, cred, &mgr_c).await }
        },
    )
    .await;
    mgr.drain_stopping_sessions().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{IpcRequest, IpcResponse};
    use crate::net::cgroup::TrackedProc;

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
    fn test_reconnect_state_escalation_stable_reset_and_immediate_floor() {
        let mut st = ReconnectState::default();
        let t0 = Instant::now();

        // Drops before 60s escalate backoff instead of resetting to 2s.
        st.mark_connected(t0);
        assert_eq!(
            st.next_delay_after_drop(t0 + Duration::from_secs(5), false),
            (1, 2)
        );
        st.mark_connected(t0 + Duration::from_secs(10));
        assert_eq!(
            st.next_delay_after_drop(t0 + Duration::from_secs(20), false),
            (2, 4)
        );
        st.mark_connected(t0 + Duration::from_secs(25));
        assert_eq!(
            st.next_delay_after_drop(t0 + Duration::from_secs(35), false),
            (3, 8)
        );

        // Stable connection >= 60s resets attempt back to 1 (2s).
        st.mark_connected(t0 + Duration::from_secs(40));
        assert_eq!(
            st.next_delay_after_drop(t0 + Duration::from_secs(105), false),
            (1, 2)
        );

        // First rapid route-flip is immediate (0s); repeated ones enforce a backoff floor.
        st.mark_connected(t0 + Duration::from_secs(110));
        assert_eq!(
            st.next_delay_after_drop(t0 + Duration::from_secs(112), true),
            (2, 0)
        );
        st.mark_connected(t0 + Duration::from_secs(115));
        let (att, delay) = st.next_delay_after_drop(t0 + Duration::from_secs(117), true);
        assert_eq!(att, 3);
        assert!(delay >= 2, "expected backoff floor >= 2s, got {delay}");
    }

    #[tokio::test]
    async fn test_otp_timeout_checks_session_id_and_reconnect_now_requires_reconnecting() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let mgr = Arc::new(ServiceManager::new(my_uid, my_gid, shutdown_tx, false));

        let (disc_tx, mut disc_rx) = watch::channel(false);
        let notify = Arc::new(Notify::new());
        let (stale_otp_tx, mut stale_otp_rx) = oneshot::channel();
        {
            let mut guard = mgr.state.lock().await;
            guard.active_session = Some(ActiveSession {
                session_id: 1,
                reconnect_at: None,
                cgroup: DEFAULT_CGROUP.to_string(),
                cgroup_ino: None,
                auto_reconnect: true,
                metrics: Arc::new(DaemonMetrics::default()),
                session_task: None,
                disconnect_tx: disc_tx.clone(),
                reconnect_now: Arc::clone(&notify),
                pending_otp: None,
            });
            guard.phase = ConnectionPhase::Connecting {
                profile_name: "p".into(),
                gateway: "gw:443".into(),
            };
        }

        // ReconnectNow while Connecting must fail and must NOT store a permit.
        let cred = crate::ipc::PeerCred {
            pid: std::process::id(),
            uid: my_uid,
            gid: my_gid,
        };
        let resp = dispatch_service_request(IpcRequest::ReconnectNow, cred, &mgr).await;
        assert!(matches!(resp, IpcResponse::Error { .. }));

        // If session 1 times out after session 2 took over, session 2's pending_otp stays intact.
        let wait_task = {
            let mgr_c = Arc::clone(&mgr);
            let mut disc = disc_rx.clone();
            tokio::spawn(async move {
                session::wait_for_otp_with_timeout(
                    &mgr_c,
                    1,
                    "p".into(),
                    "gw:443".into(),
                    "OTP:".into(),
                    String::new(),
                    &mut disc,
                    Duration::from_millis(80),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        {
            let mut guard = mgr.state.lock().await;
            let (new_disc_tx, _) = watch::channel(false);
            guard.active_session = Some(ActiveSession {
                session_id: 2,
                reconnect_at: None,
                cgroup: DEFAULT_CGROUP.to_string(),
                cgroup_ino: None,
                auto_reconnect: true,
                metrics: Arc::new(DaemonMetrics::default()),
                session_task: None,
                disconnect_tx: new_disc_tx,
                reconnect_now: Arc::clone(&notify),
                pending_otp: Some(stale_otp_tx),
            });
        }
        assert!(wait_task.await.unwrap().is_err());
        assert!(mgr
            .state
            .lock()
            .await
            .active_session
            .as_ref()
            .unwrap()
            .pending_otp
            .is_some());
        assert!(stale_otp_rx.try_recv().is_err());
        let _ = disc_tx.send(true);
        let _ = disc_rx.changed().await;
    }

    #[tokio::test]
    async fn test_stop_active_session_while_idle_preserves_tracked_procs() {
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
        assert!(mgr
            .state
            .lock()
            .await
            .tracked_procs
            .by_cgroup
            .contains_key(&cgroup_name));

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

    #[tokio::test]
    async fn test_otp_submission_resets_phase_to_connecting() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let mgr = Arc::new(ServiceManager::new(my_uid, my_gid, shutdown_tx, false));
        let (disc_tx, disc_rx) = watch::channel(false);
        let notify = Arc::new(Notify::new());
        {
            let mut guard = mgr.state.lock().await;
            guard.active_session = Some(ActiveSession {
                session_id: 7,
                reconnect_at: None,
                cgroup: DEFAULT_CGROUP.to_string(),
                cgroup_ino: None,
                auto_reconnect: false,
                metrics: Arc::new(DaemonMetrics::default()),
                session_task: None,
                disconnect_tx: disc_tx,
                reconnect_now: notify,
                pending_otp: None,
            });
            guard.phase = ConnectionPhase::Connecting {
                profile_name: "corp".into(),
                gateway: "gw.test:443".into(),
            };
        }

        let wait_task = {
            let mgr_c = Arc::clone(&mgr);
            let mut disc = disc_rx;
            tokio::spawn(async move {
                session::wait_for_otp_with_timeout(
                    &mgr_c,
                    7,
                    "corp".into(),
                    "gw.test:443".into(),
                    "Token:".into(),
                    String::new(),
                    &mut disc,
                    Duration::from_secs(5),
                )
                .await
            })
        };

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(matches!(
            mgr.state.lock().await.phase,
            ConnectionPhase::OtpRequired { .. }
        ));

        let cred = crate::ipc::PeerCred {
            pid: std::process::id(),
            uid: my_uid,
            gid: my_gid,
        };
        let resp = dispatch_service_request(
            IpcRequest::SubmitOtp {
                code: "654321".into(),
            },
            cred,
            &mgr,
        )
        .await;
        assert!(matches!(resp, IpcResponse::Ok));
        let code = wait_task.await.unwrap().unwrap();
        assert_eq!(code.expose_secret(), "654321");
        assert_eq!(
            mgr.state.lock().await.phase,
            ConnectionPhase::Connecting {
                profile_name: "corp".into(),
                gateway: "gw.test:443".into(),
            }
        );
    }

    #[test]
    fn test_should_retry_without_cookie_suppresses_429_and_lockout() {
        for blocked in [
            "FortiGate login returned HTTP 429",
            "FortiGate 2FA authentication blocked / too many attempts (HTTP 429)",
            "too many failed login attempts",
            "rate limit exceeded",
            "account locked by administrator",
            "user temporarily blocked",
            "login lockout active",
            "authentication blocked",
        ] {
            assert!(
                !session::should_retry_without_cookie(true, true, false, blocked),
                "expected cookie-expiry retry suppressed for: {blocked}"
            );
        }
        assert!(session::should_retry_without_cookie(
            true,
            true,
            false,
            "FortiGate login authentication rejected (HTTP 401)"
        ));
        assert!(session::should_retry_without_cookie(
            true,
            true,
            false,
            "F5 login failed: server did not issue MRHSession cookie"
        ));
        assert!(!session::should_retry_without_cookie(
            true,
            true,
            true,
            "FortiGate login authentication rejected (HTTP 401)"
        ));
        assert!(!session::should_retry_without_cookie(
            false,
            true,
            false,
            "FortiGate login authentication rejected (HTTP 401)"
        ));
    }

    #[tokio::test]
    async fn test_stop_active_session_preserves_stopping_handle_across_abort() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let mgr = Arc::new(ServiceManager::new(my_uid, my_gid, shutdown_tx, false));

        let release = Arc::new(Notify::new());
        let cleaned_up = Arc::new(AtomicBool::new(false));
        let (disc_tx, _disc_rx) = watch::channel(false);
        let session_task = {
            let release_c = Arc::clone(&release);
            let cleaned_c = Arc::clone(&cleaned_up);
            tokio::spawn(async move {
                release_c.notified().await;
                cleaned_c.store(true, Ordering::Release);
            })
        };
        {
            let mut guard = mgr.state.lock().await;
            guard.active_session = Some(ActiveSession {
                session_id: 99,
                reconnect_at: None,
                cgroup: DEFAULT_CGROUP.to_string(),
                cgroup_ino: None,
                auto_reconnect: false,
                metrics: Arc::new(DaemonMetrics::default()),
                session_task: Some(session_task),
                disconnect_tx: disc_tx,
                reconnect_now: Arc::new(Notify::new()),
                pending_otp: None,
            });
        }

        let stop_caller = {
            let mgr_c = Arc::clone(&mgr);
            tokio::spawn(async move {
                mgr_c.stop_active_session().await;
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Simulate IPC shutdown aborting the client task waiting inside stop_active_session().
        stop_caller.abort();
        let _ = stop_caller.await;

        assert!(mgr.has_stopping_sessions());
        assert!(!cleaned_up.load(Ordering::Acquire));

        release.notify_one();
        mgr.stop_active_session().await;
        assert!(cleaned_up.load(Ordering::Acquire));
        assert!(!mgr.has_stopping_sessions());
    }

    #[tokio::test]
    async fn test_managed_tuples_block_cross_session_cartesian_cleanup() {
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        if my_uid == 0 {
            return;
        }
        let mgr = Arc::new(ServiceManager::new(my_uid, my_gid, shutdown_tx, false));
        let (disc_tx, _disc_rx) = watch::channel(false);
        {
            let mut guard = mgr.state.lock().await;
            guard.active_session = Some(ActiveSession {
                session_id: 1,
                reconnect_at: None,
                cgroup: "cg-a".to_string(),
                cgroup_ino: None,
                auto_reconnect: false,
                metrics: Arc::new(DaemonMetrics::default()),
                session_task: None,
                disconnect_tx: disc_tx,
                reconnect_now: Arc::new(Notify::new()),
                pending_otp: None,
            });
        }
        assert!(
            !mgr.register_managed_tuple_if_current(
                999,
                ManagedTuple {
                    iface: "rvpn1".into(),
                    cgroup: "cg-a".into(),
                    table: 221,
                    fwmark: 0x1111,
                }
            )
            .await
        );
        assert!(
            mgr.register_managed_tuple_if_current(
                1,
                ManagedTuple {
                    iface: "rvpn1".into(),
                    cgroup: "cg-a".into(),
                    table: 221,
                    fwmark: 0x1111,
                }
            )
            .await
        );
        assert!(
            mgr.register_managed_tuple_if_current(
                1,
                ManagedTuple {
                    iface: "rvpn2".into(),
                    cgroup: "cg-b".into(),
                    table: 222,
                    fwmark: 0x2222,
                }
            )
            .await
        );

        let cred = crate::ipc::PeerCred {
            pid: std::process::id(),
            uid: my_uid,
            gid: my_gid,
        };
        for (iface, cgroup, table, fwmark) in [
            ("rvpn1", "cg-b", 221, 0x1111),
            ("rvpn1", "cg-a", 222, 0x1111),
            ("rvpn1", "cg-a", 221, 0x2222),
            ("rvpn2", "cg-a", 222, 0x2222),
            (DEFAULT_IFACE, "cg-a", DEFAULT_TABLE, DEFAULT_FWMARK),
        ] {
            let resp = dispatch_service_request(
                IpcRequest::Cleanup {
                    iface: iface.into(),
                    cgroup: cgroup.into(),
                    table,
                    fwmark,
                },
                cred,
                &mgr,
            )
            .await;
            match resp {
                IpcResponse::Error { message } => {
                    assert!(
                        message.contains("not managed by rusty-vpnclient"),
                        "unexpected message for cross-session combo ({iface},{cgroup},{table},0x{fwmark:x}): {message}"
                    );
                }
                other => panic!(
                    "expected Error for cross-session combo ({iface},{cgroup},{table},0x{fwmark:x}), got {other:?}"
                ),
            }
        }
    }
}
