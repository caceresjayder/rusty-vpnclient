use std::ffi::CString;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Semaphore};
use tracing::{debug, warn};

pub const MAX_IPC_REQUEST_BYTES: usize = 256 * 1024;
pub const IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 64;

use crate::config::ProfileConfig;
use crate::net::cgroup::{
    add_pid, cgroup_inode, collect_process_tree, detach_pids_from, list_pids, list_procs,
    list_scope_pids, pid_is_strictly_owned_by, pid_tgid, ProcInfo,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    DaemonState,
    Connect {
        profile_name: String,
        profile: Box<ProfileConfig>,
        password: Option<String>,
        otp: Option<String>,
        cookie: Option<String>,
        #[serde(default)]
        wg_private_key: Option<String>,
        #[serde(default)]
        wg_preshared_key: Option<String>,
        auto_reconnect: bool,
    },
    SubmitOtp {
        code: String,
    },
    CancelAuth,
    ReconnectNow,
    Disconnect,
    Cleanup {
        iface: String,
        cgroup: String,
        table: u32,
        fwmark: u32,
    },
    JoinCgroup,
    Attach {
        pid: u32,
        tree: bool,
    },
    AttachScope {
        scope_cgroup: String,
    },
    Detach {
        pid: u32,
        tree: bool,
        target_cgroup: String,
    },
    Status,
    ListProcs,
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusInfo {
    #[serde(default)]
    pub profile_name: String,
    #[serde(default)]
    pub provider: String,
    pub gateway: String,
    pub iface: String,
    pub local_ip: String,
    pub peer_ip: String,
    pub mtu: u16,
    pub dns_servers: Vec<String>,
    pub dns_port: u16,
    pub cgroup: String,
    pub mode: String,
    #[serde(default)]
    pub route_all_host: bool,
    #[serde(default)]
    pub mapped_cidrs: Vec<String>,
    #[serde(default)]
    pub dns_capture: String,
    #[serde(default)]
    pub split_tunnel: bool,
    #[serde(default)]
    pub allow_ipv6: bool,
    pub uptime_secs: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub proc_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ConnectionPhase {
    Idle,
    Connecting {
        profile_name: String,
        gateway: String,
    },
    OtpRequired {
        profile_name: String,
        prompt: String,
        tokeninfo: String,
    },
    CertUntrusted {
        profile_name: String,
        fingerprint: String,
        message: String,
    },
    Connected(StatusInfo),
    Reconnecting {
        profile_name: String,
        gateway: String,
        attempt: u32,
        next_retry_secs: u64,
        last_error: String,
    },
    Error {
        profile_name: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStateSnapshot {
    pub persistent: bool,
    pub phase: ConnectionPhase,
    pub auto_reconnect: bool,
    pub reconnect_count: u32,
    pub procs: Vec<ProcInfo>,
    pub recent_logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok,
    Pong { persistent: bool },
    Status(StatusInfo),
    DaemonState(DaemonStateSnapshot),
    Procs { procs: Vec<ProcInfo> },
    Error { message: String },
}

#[derive(Debug, Clone, Copy)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

pub fn get_peer_cred(stream: &UnixStream) -> Result<PeerCred> {
    let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        bail!("getsockopt(SO_PEERCRED) failed: {err}");
    }
    if ucred.pid <= 0 {
        bail!("kernel did not provide valid peer PID via SO_PEERCRED");
    }
    Ok(PeerCred {
        pid: ucred.pid as u32,
        uid: ucred.uid,
        gid: ucred.gid,
    })
}

pub struct DaemonMetrics {
    pub started_at: Instant,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_packets: AtomicU64,
    pub rx_packets: AtomicU64,
}

impl Default for DaemonMetrics {
    fn default() -> Self {
        Self {
            started_at: Instant::now(),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
        }
    }
}

#[derive(Clone)]
pub struct IpcServerContext {
    pub profile_name: String,
    pub provider: String,
    pub cgroup: String,
    pub cgroup_ino: Option<u64>,
    pub allowed_uid: u32,
    pub fallback_cgroup: Option<String>,
    pub gateway: String,
    pub iface: String,
    pub local_ip: String,
    pub peer_ip: String,
    pub mtu: u16,
    pub dns_servers: Vec<String>,
    pub dns_port: u16,
    pub mode: String,
    pub route_all_host: bool,
    pub mapped_cidrs: Vec<String>,
    pub dns_capture: String,
    pub split_tunnel: bool,
    pub allow_ipv6: bool,
    pub metrics: Arc<DaemonMetrics>,
    pub shutdown_tx: watch::Sender<bool>,
    pub allow_cgroup_ops: bool,
}

pub fn bind_control_socket(
    socket_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
) -> Result<UnixListener> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating socket dir {}", parent.display()))?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o755));
    }

    if socket_path.exists() {
        fs::remove_file(socket_path)
            .with_context(|| format!("failed removing stale socket {}", socket_path.display()))?;
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("failed binding control socket {}", socket_path.display()))?;

    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed chmod 0600 on {}", socket_path.display()))?;

    if unsafe { libc::geteuid() } == 0 && allowed_uid != 0 {
        if let Ok(c_path) = CString::new(socket_path.to_string_lossy().as_bytes()) {
            let rc = unsafe { libc::chown(c_path.as_ptr(), allowed_uid, allowed_gid) };
            if rc < 0 {
                warn!(
                    "chown({}, {}, {}) failed: {}",
                    socket_path.display(),
                    allowed_uid,
                    allowed_gid,
                    std::io::Error::last_os_error()
                );
            }
        }
    }

    Ok(listener)
}

/// Reads a single newline-delimited IPC request capped at `MAX_IPC_REQUEST_BYTES`
/// within `IPC_IO_TIMEOUT`. Returns `Ok(None)` on clean EOF.
pub async fn read_ipc_request_line<R: AsyncRead + Unpin>(reader: R) -> Result<Option<String>> {
    let limited = reader.take((MAX_IPC_REQUEST_BYTES + 1) as u64);
    let mut buf_reader = BufReader::new(limited);
    let mut line = String::new();
    let n = tokio::time::timeout(IPC_IO_TIMEOUT, buf_reader.read_line(&mut line))
        .await
        .context("timed out reading IPC request")?
        .context("failed reading IPC request")?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > MAX_IPC_REQUEST_BYTES {
        bail!("IPC request exceeds maximum size of {MAX_IPC_REQUEST_BYTES} bytes");
    }
    Ok(Some(line))
}

/// Writes an `IpcResponse` JSON line within `IPC_IO_TIMEOUT`.
pub async fn write_ipc_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &IpcResponse,
) -> Result<()> {
    let mut json = serde_json::to_string(resp)?;
    json.push('\n');
    tokio::time::timeout(IPC_IO_TIMEOUT, async {
        writer.write_all(json.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .context("timed out writing IPC response")??;
    Ok(())
}

pub async fn run_ipc_server(
    listener: UnixListener,
    ctx: IpcServerContext,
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
                            debug!("IPC client limit reached ({MAX_CONCURRENT_IPC_CLIENTS}); dropping connection");
                            drop(stream);
                            continue;
                        };
                        let ctx_c = ctx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_client(stream, ctx_c).await {
                                debug!("IPC client closed with error: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("IPC accept error: {e}");
                    }
                }
            }
        }
    }
}

async fn handle_client(stream: UnixStream, ctx: IpcServerContext) -> Result<()> {
    let cred = get_peer_cred(&stream)?;
    let (read_half, mut write_half) = stream.into_split();

    if cred.uid != ctx.allowed_uid && cred.uid != 0 {
        let resp = IpcResponse::Error {
            message: format!(
                "permission denied: UID {} is not authorized (allowed UID: {} or 0)",
                cred.uid, ctx.allowed_uid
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
        Ok(req) => dispatch_request(req, cred, &ctx),
        Err(e) => IpcResponse::Error {
            message: format!("invalid IPC request: {e}"),
        },
    };

    write_ipc_response(&mut write_half, &resp).await
}

pub fn attach_pid_checked(
    cgroup: &str,
    expected_ino: Option<u64>,
    cred: PeerCred,
    pid: u32,
    tree: bool,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    if let Some(want_ino) = expected_ino {
        match cgroup_inode(cgroup) {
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

    let root_pid = pid_tgid(pid).unwrap_or(pid);
    if cred.uid != 0 {
        match pid_is_strictly_owned_by(root_pid, cred.uid) {
            Ok(true) => {}
            Ok(false) => {
                return IpcResponse::Error {
                    message: format!(
                        "permission denied: PID {root_pid} is not solely owned by UID {}",
                        cred.uid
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

    let mut moved = 0usize;
    let mut last_err = None;
    let passes = if tree { 2 } else { 1 };
    for _ in 0..passes {
        let pids = if tree {
            collect_process_tree(root_pid)
        } else {
            vec![root_pid]
        };
        for p in pids {
            if cred.uid != 0 && !matches!(pid_is_strictly_owned_by(p, cred.uid), Ok(true)) {
                continue;
            }
            match add_pid(cgroup, p) {
                Ok(()) => moved += 1,
                Err(e) => last_err = Some(e),
            }
        }
    }

    if moved == 0 {
        IpcResponse::Error {
            message: last_err
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| format!("failed attaching PID {root_pid}")),
        }
    } else {
        IpcResponse::Ok
    }
}

/// Validates that `scope_cgroup` refers to a transient Snap, Flatpak, or desktop `app-*.scope`
/// unit owned by `uid` (when non-root).
pub fn validate_attachable_scope(scope_cgroup: &str, uid: u32) -> Result<String> {
    let clean = scope_cgroup
        .trim()
        .trim_start_matches('/')
        .trim_end_matches('/');
    if clean.is_empty()
        || clean.contains("..")
        || clean.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        bail!("invalid scope cgroup path '{scope_cgroup}'");
    }
    let basename = Path::new(clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_transient_app = basename.ends_with(".scope")
        && (basename.starts_with("snap.") || basename.starts_with("app-"));
    if !is_transient_app {
        bail!("scope '{clean}' is not a Snap, Flatpak, or desktop app-*.scope transient unit");
    }
    if uid != 0 {
        let expected_prefix = format!("user.slice/user-{uid}.slice/");
        if !clean.starts_with(&expected_prefix) {
            bail!("permission denied: scope '{clean}' is outside user-{uid}.slice");
        }
    }
    Ok(clean.to_string())
}

pub fn attach_scope_checked(
    cgroup: &str,
    expected_ino: Option<u64>,
    cred: PeerCred,
    scope_cgroup: &str,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    if let Some(want_ino) = expected_ino {
        match cgroup_inode(cgroup) {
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
    let clean_scope = match validate_attachable_scope(scope_cgroup, cred.uid) {
        Ok(s) => s,
        Err(e) => {
            return IpcResponse::Error {
                message: format!("{e:#}"),
            };
        }
    };
    let pids = match list_scope_pids(&clean_scope) {
        Ok(p) => p,
        Err(e) => {
            return IpcResponse::Error {
                message: format!("{e:#}"),
            };
        }
    };
    if pids.is_empty() {
        return IpcResponse::Ok;
    }

    let mut moved = 0usize;
    let mut live_owned = 0usize;
    let mut last_err = None;
    for p in pids {
        if cred.uid != 0 && !matches!(pid_is_strictly_owned_by(p, cred.uid), Ok(true)) {
            continue;
        }
        live_owned += 1;
        match add_pid(cgroup, p) {
            Ok(()) => moved += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if live_owned > 0 && moved == 0 {
        if let Some(err) = last_err {
            return IpcResponse::Error {
                message: format!("{err:#}"),
            };
        }
    }
    IpcResponse::Ok
}

fn sanitize_detach_target_for_peer<'a>(
    target_cgroup: &'a str,
    vpn_cgroup: &str,
    peer_uid: u32,
) -> Option<&'a str> {
    let clean = target_cgroup
        .trim()
        .trim_start_matches('/')
        .trim_end_matches('/');
    if clean.is_empty() || clean.contains("..") {
        return None;
    }
    let vpn_clean = vpn_cgroup.trim().trim_start_matches('/');
    if clean == vpn_clean || clean.starts_with(&format!("{vpn_clean}/")) {
        return None;
    }
    if Path::new(clean).file_name().and_then(|s| s.to_str()) == Some("rusty-vpnclient-tray.service")
    {
        return None;
    }
    if peer_uid != 0 && !clean.starts_with(&format!("user.slice/user-{peer_uid}.slice/")) {
        return None;
    }
    Some(clean)
}

#[allow(clippy::too_many_arguments)]
pub fn detach_pid_checked(
    vpn_cgroup: &str,
    cred: PeerCred,
    pid: u32,
    tree: bool,
    target_cgroup: &str,
    fallback_cgroup: Option<&str>,
    allowed_uid: u32,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    let root_pid = pid_tgid(pid).unwrap_or(pid);
    if cred.uid != 0 {
        match pid_is_strictly_owned_by(root_pid, cred.uid) {
            Ok(true) => {}
            Ok(false) => {
                return IpcResponse::Error {
                    message: format!(
                        "permission denied: PID {root_pid} is not solely owned by UID {}",
                        cred.uid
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
    let raw_pids = if tree {
        collect_process_tree(root_pid)
    } else {
        vec![root_pid]
    };
    let pids: Vec<u32> = if cred.uid != 0 {
        raw_pids
            .into_iter()
            .filter(|&p| matches!(pid_is_strictly_owned_by(p, cred.uid), Ok(true)))
            .collect()
    } else {
        raw_pids
    };
    if pids.is_empty() {
        return IpcResponse::Ok;
    }

    let preferred =
        sanitize_detach_target_for_peer(target_cgroup, vpn_cgroup, cred.uid).or(fallback_cgroup);
    match detach_pids_from(&pids, Some(vpn_cgroup), preferred, allowed_uid) {
        Ok(_) => IpcResponse::Ok,
        Err(e) => IpcResponse::Error {
            message: format!("{e:#}"),
        },
    }
}

fn dispatch_request(req: IpcRequest, cred: PeerCred, ctx: &IpcServerContext) -> IpcResponse {
    match req {
        IpcRequest::Ping => IpcResponse::Pong { persistent: false },
        IpcRequest::DaemonState => {
            let status = build_foreground_status(ctx);
            let procs = if ctx.allow_cgroup_ops {
                list_procs(&ctx.cgroup).unwrap_or_default()
            } else {
                Vec::new()
            };
            IpcResponse::DaemonState(DaemonStateSnapshot {
                persistent: false,
                phase: ConnectionPhase::Connected(status),
                auto_reconnect: false,
                reconnect_count: 0,
                procs,
                recent_logs: Vec::new(),
            })
        }
        IpcRequest::JoinCgroup => {
            if !ctx.allow_cgroup_ops {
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
            match add_pid(&ctx.cgroup, cred.pid) {
                Ok(()) => IpcResponse::Ok,
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Attach { pid, tree } => attach_pid_checked(
            &ctx.cgroup,
            ctx.cgroup_ino,
            cred,
            pid,
            tree,
            ctx.allow_cgroup_ops,
        ),
        IpcRequest::AttachScope { scope_cgroup } => attach_scope_checked(
            &ctx.cgroup,
            ctx.cgroup_ino,
            cred,
            &scope_cgroup,
            ctx.allow_cgroup_ops,
        ),
        IpcRequest::Detach {
            pid,
            tree,
            target_cgroup,
        } => detach_pid_checked(
            &ctx.cgroup,
            cred,
            pid,
            tree,
            &target_cgroup,
            ctx.fallback_cgroup.as_deref(),
            ctx.allowed_uid,
            ctx.allow_cgroup_ops,
        ),
        IpcRequest::Status => IpcResponse::Status(build_foreground_status(ctx)),
        IpcRequest::ListProcs => {
            if !ctx.allow_cgroup_ops {
                return IpcResponse::Procs { procs: Vec::new() };
            }
            match list_procs(&ctx.cgroup) {
                Ok(procs) => IpcResponse::Procs { procs },
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Disconnect | IpcRequest::Shutdown => {
            let _ = ctx.shutdown_tx.send(true);
            IpcResponse::Ok
        }
        IpcRequest::Connect { .. }
        | IpcRequest::SubmitOtp { .. }
        | IpcRequest::CancelAuth
        | IpcRequest::ReconnectNow
        | IpcRequest::Cleanup { .. } => IpcResponse::Error {
            message: "foreground daemon does not support persistent control commands".to_string(),
        },
    }
}

fn build_foreground_status(ctx: &IpcServerContext) -> StatusInfo {
    let proc_count = if ctx.allow_cgroup_ops {
        list_pids(&ctx.cgroup).map(|v| v.len()).unwrap_or(0)
    } else {
        0
    };
    StatusInfo {
        profile_name: ctx.profile_name.clone(),
        provider: ctx.provider.clone(),
        gateway: ctx.gateway.clone(),
        iface: ctx.iface.clone(),
        local_ip: ctx.local_ip.clone(),
        peer_ip: ctx.peer_ip.clone(),
        mtu: ctx.mtu,
        dns_servers: ctx.dns_servers.clone(),
        dns_port: ctx.dns_port,
        cgroup: ctx.cgroup.clone(),
        mode: ctx.mode.clone(),
        route_all_host: ctx.route_all_host,
        mapped_cidrs: ctx.mapped_cidrs.clone(),
        dns_capture: ctx.dns_capture.clone(),
        split_tunnel: ctx.split_tunnel,
        allow_ipv6: ctx.allow_ipv6,
        uptime_secs: ctx.metrics.started_at.elapsed().as_secs(),
        tx_bytes: ctx.metrics.tx_bytes.load(Ordering::Relaxed),
        rx_bytes: ctx.metrics.rx_bytes.load(Ordering::Relaxed),
        tx_packets: ctx.metrics.tx_packets.load(Ordering::Relaxed),
        rx_packets: ctx.metrics.rx_packets.load(Ordering::Relaxed),
        proc_count,
    }
}

fn ipc_request_timeout(req: &IpcRequest) -> std::time::Duration {
    match req {
        IpcRequest::Connect { .. }
        | IpcRequest::Disconnect
        | IpcRequest::CancelAuth
        | IpcRequest::Cleanup { .. } => std::time::Duration::from_secs(12),
        _ => std::time::Duration::from_secs(5),
    }
}

pub async fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse> {
    let dur = ipc_request_timeout(req);
    tokio::time::timeout(dur, async {
        let stream = UnixStream::connect(socket_path).await.with_context(|| {
            format!(
                "failed connecting to rusty-vpnclient daemon at {} (is `sudo rusty-vpnclient up` running?)",
                socket_path.display()
            )
        })?;

        let (read_half, mut write_half) = stream.into_split();
        let mut json = serde_json::to_string(req)?;
        json.push('\n');
        write_half.write_all(json.as_bytes()).await?;
        write_half.flush().await?;

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            bail!("rusty-vpnclient daemon closed IPC connection without a response");
        }
        let resp: IpcResponse =
            serde_json::from_str(&line).context("malformed IPC response from daemon")?;
        Ok(resp)
    })
    .await
    .with_context(|| format!("IPC request to {} timed out after {}s", socket_path.display(), dur.as_secs()))?
}

pub fn default_socket_path_buf(s: &str) -> PathBuf {
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ipc_roundtrip_and_so_peercred_auth() {
        let dir =
            std::env::temp_dir().join(format!("rusty-vpnclient-ipc-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = IpcServerContext {
            profile_name: "work".into(),
            provider: "FortiGate".into(),
            cgroup: "rusty-vpnclient".into(),
            cgroup_ino: None,
            allowed_uid: my_uid,
            fallback_cgroup: None,
            gateway: "vpn.test:443".into(),
            iface: "rvpn0".into(),
            local_ip: "10.212.134.10".into(),
            peer_ip: "10.212.134.1".into(),
            mtu: 1354,
            dns_servers: vec!["172.16.1.38".into()],
            dns_port: 53531,
            mode: "full-tunnel".into(),
            route_all_host: false,
            mapped_cidrs: vec![],
            dns_capture: "resolv".into(),
            split_tunnel: false,
            allow_ipv6: false,
            metrics: Arc::new(DaemonMetrics::default()),
            shutdown_tx,
            allow_cgroup_ops: false,
        };
        ctx.metrics.tx_bytes.store(1234, Ordering::Relaxed);

        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        let resp = send_ipc_request(&sock_path, &IpcRequest::Status)
            .await
            .unwrap();
        match resp {
            IpcResponse::Status(s) => {
                assert_eq!(s.local_ip, "10.212.134.10");
                assert_eq!(s.tx_bytes, 1234);
                assert_eq!(s.mtu, 1354);
            }
            other => panic!("expected Status, got {other:?}"),
        }

        let resp_join = send_ipc_request(&sock_path, &IpcRequest::JoinCgroup)
            .await
            .unwrap();
        assert!(matches!(resp_join, IpcResponse::Ok));

        let resp_procs = send_ipc_request(&sock_path, &IpcRequest::ListProcs)
            .await
            .unwrap();
        assert!(matches!(resp_procs, IpcResponse::Procs { .. }));

        let resp_down = send_ipc_request(&sock_path, &IpcRequest::Shutdown)
            .await
            .unwrap();
        assert!(matches!(resp_down, IpcResponse::Ok));

        let _ = srv.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_ipc_rejects_unauthorized_uid() {
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-ipc-auth-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = IpcServerContext {
            profile_name: "work".into(),
            provider: "FortiGate".into(),
            cgroup: "rusty-vpnclient".into(),
            cgroup_ino: None,
            allowed_uid: my_uid.wrapping_add(1), // different UID
            fallback_cgroup: None,
            gateway: "vpn.test:443".into(),
            iface: "rvpn0".into(),
            local_ip: "10.0.0.2".into(),
            peer_ip: "10.0.0.1".into(),
            mtu: 1354,
            dns_servers: vec![],
            dns_port: 53000,
            mode: "full-tunnel".into(),
            route_all_host: false,
            mapped_cidrs: vec![],
            dns_capture: "resolv".into(),
            split_tunnel: false,
            allow_ipv6: false,
            metrics: Arc::new(DaemonMetrics::default()),
            shutdown_tx: shutdown_tx.clone(),
            allow_cgroup_ops: false,
        };

        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        // If running as non-root, UID mismatch must return Error
        if my_uid != 0 {
            let resp = send_ipc_request(&sock_path, &IpcRequest::Status)
                .await
                .unwrap();
            match resp {
                IpcResponse::Error { message } => assert!(message.contains("permission denied")),
                other => panic!("expected Error, got {other:?}"),
            }
        }

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ipc_response_procs_roundtrip() {
        let resp = IpcResponse::Procs {
            procs: vec![ProcInfo {
                pid: 4242,
                comm: "curl".into(),
                cmdline: "curl https://ifconfig.me".into(),
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: IpcResponse = serde_json::from_str(&json).unwrap();
        match back {
            IpcResponse::Procs { procs } => {
                assert_eq!(procs.len(), 1);
                assert_eq!(procs[0].pid, 4242);
                assert_eq!(procs[0].comm, "curl");
            }
            other => panic!("expected Procs, got {other:?}"),
        }
    }

    #[test]
    fn test_attach_scope_validation_and_request_roundtrip() {
        let req = IpcRequest::AttachScope {
            scope_cgroup: "user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-123.scope".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: IpcRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, IpcRequest::AttachScope { .. }));

        assert!(validate_attachable_scope(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-123.scope",
            1000
        )
        .is_ok());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-456.scope",
            1000
        )
        .is_ok());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-677702.scope",
            1000
        )
        .is_ok());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-677702.scope",
            1001
        )
        .is_err());

        assert!(validate_attachable_scope("system.slice/foo.scope", 1000).is_err());
        assert!(
            validate_attachable_scope("user.slice/user-1000.slice/session-2.scope", 1000).is_err()
        );
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/init.scope",
            1000
        )
        .is_err());
        assert!(
            validate_attachable_scope("user.slice/user-0.slice/snap.foo.bar.scope", 1000).is_err()
        );
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/rusty-vpnclient-tray.service",
            1000
        )
        .is_err());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/../snap.firefox.firefox-1.scope",
            1000
        )
        .is_err());

        // Detach target sanitizer rejects VPN cgroup, tray service, and foreign UID slices
        assert_eq!(
            sanitize_detach_target_for_peer(
                "/user.slice/user-1000.slice/session-3.scope",
                "rusty-vpnclient",
                1000
            ),
            Some("user.slice/user-1000.slice/session-3.scope")
        );
        assert_eq!(
            sanitize_detach_target_for_peer("rusty-vpnclient", "rusty-vpnclient", 1000),
            None
        );
        assert_eq!(
            sanitize_detach_target_for_peer(
                "user.slice/user-1000.slice/user@1000.service/app.slice/rusty-vpnclient-tray.service",
                "rusty-vpnclient",
                1000
            ),
            None
        );
        assert_eq!(
            sanitize_detach_target_for_peer(
                "user.slice/user-0.slice/session-1.scope",
                "rusty-vpnclient",
                1000
            ),
            None
        );
    }

    #[tokio::test]
    async fn test_ipc_rejects_oversized_request_and_stays_healthy() {
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-ipc-oversize-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = IpcServerContext {
            profile_name: "work".into(),
            provider: "FortiGate".into(),
            cgroup: "rusty-vpnclient".into(),
            cgroup_ino: None,
            allowed_uid: my_uid,
            fallback_cgroup: None,
            gateway: "vpn.test:443".into(),
            iface: "rvpn0".into(),
            local_ip: "10.0.0.2".into(),
            peer_ip: "10.0.0.1".into(),
            mtu: 1354,
            dns_servers: vec![],
            dns_port: 53000,
            mode: "full-tunnel".into(),
            route_all_host: false,
            mapped_cidrs: vec![],
            dns_capture: "resolv".into(),
            split_tunnel: false,
            allow_ipv6: false,
            metrics: Arc::new(DaemonMetrics::default()),
            shutdown_tx,
            allow_cgroup_ops: false,
        };

        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut payload = vec![b'A'; MAX_IPC_REQUEST_BYTES + 128];
        payload.push(b'\n');
        let _ = write_half.write_all(&payload).await;
        let _ = write_half.flush().await;
        let _ = write_half.shutdown().await;

        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).await.unwrap();
        assert!(n > 0);
        let resp: IpcResponse = serde_json::from_str(&resp_line).unwrap();
        match resp {
            IpcResponse::Error { message } => assert!(message.contains("exceeds maximum size")),
            other => panic!("expected Error for oversized request, got {other:?}"),
        }

        // Server must still serve normal requests cleanly afterwards.
        let pong = send_ipc_request(&sock_path, &IpcRequest::Ping)
            .await
            .unwrap();
        assert!(matches!(pong, IpcResponse::Pong { persistent: false }));

        let _ = send_ipc_request(&sock_path, &IpcRequest::Shutdown).await;
        let _ = srv.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
