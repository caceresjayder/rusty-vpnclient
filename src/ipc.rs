#[cfg(unix)]
use std::ffi::CString;
#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tracing::{debug, warn};

use crate::config::ProfileConfig;
use crate::net::cgroup::{
    add_pid, collect_process_tree, detach_pids, list_pids, list_procs, pid_owner_uid, ProcInfo,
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
    Procs(Vec<ProcInfo>),
    Error { message: String },
}

#[derive(Debug, Clone, Copy)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

#[cfg(unix)]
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

/// Maps arbitrary test socket paths on Windows to a valid `\\.\pipe\...` name,
/// leaving existing `\\.\pipe\...` names unchanged.
pub fn normalize_windows_pipe_name_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with(r"\\.\pipe\") {
        return trimmed.to_string();
    }
    #[cfg(windows)]
    {
        let digest = hex::encode(Sha256::digest(trimmed.as_bytes()));
        format!(r"\\.\pipe\rusty-vpnclient-{}", &digest[..16])
    }
    #[cfg(not(windows))]
    {
        format!(r"\\.\pipe\rusty-vpnclient-{}", trimmed.len())
    }
}

#[cfg(windows)]
fn normalize_windows_pipe_name(path: &Path) -> String {
    normalize_windows_pipe_name_str(&path.to_string_lossy())
}

pub struct ControlStream {
    #[cfg(unix)]
    inner: UnixStream,
    #[cfg(windows)]
    inner: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl ControlStream {
    pub async fn read_request_line(&mut self) -> Result<Option<String>> {
        let mut reader = BufReader::new(&mut self.inner);
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            Ok(None)
        } else {
            Ok(Some(line))
        }
    }

    pub async fn write_response(&mut self, resp: &IpcResponse) -> Result<()> {
        let mut json = serde_json::to_string(resp)?;
        json.push('\n');
        self.inner.write_all(json.as_bytes()).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

pub struct ControlListener {
    #[cfg(unix)]
    inner: UnixListener,
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    next_server: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
}

#[cfg(windows)]
fn create_pipe_instance(
    pipe_name: &str,
    first_instance: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

    // SYSTEM (GA), Built-in Administrators (GA), Authenticated Users (GRGW)
    let sddl = crate::platform::to_wide_nul("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(std::io::Error::last_os_error())
            .context("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
    }

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };

    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(first_instance)
        .reject_remote_clients(true);
    let res = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            &mut sa as *mut SECURITY_ATTRIBUTES as *mut core::ffi::c_void,
        )
    };
    unsafe {
        let _ = LocalFree(sd);
    }

    res.with_context(|| format!("failed creating Windows Named Pipe {pipe_name}"))
}

impl ControlListener {
    pub async fn accept(&mut self) -> Result<(ControlStream, PeerCred)> {
        #[cfg(unix)]
        {
            let (stream, _) = self.inner.accept().await?;
            let cred = get_peer_cred(&stream)?;
            Ok((ControlStream { inner: stream }, cred))
        }
        #[cfg(windows)]
        {
            let server = match self.next_server.take() {
                Some(s) => s,
                None => create_pipe_instance(&self.pipe_name, false)?,
            };
            server.connect().await?;
            // Immediately prepare the next listening pipe instance so concurrent clients don't miss the window
            if let Ok(next) = create_pipe_instance(&self.pipe_name, false) {
                self.next_server = Some(next);
            }
            Ok((
                ControlStream { inner: server },
                PeerCred {
                    pid: 0,
                    uid: 0,
                    gid: 0,
                },
            ))
        }
    }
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
    pub metrics: Arc<DaemonMetrics>,
    pub shutdown_tx: watch::Sender<bool>,
    pub allow_cgroup_ops: bool,
}

#[cfg(unix)]
pub fn bind_control_socket(
    socket_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
) -> Result<ControlListener> {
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

    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))
        .with_context(|| format!("failed chmod 0660 on {}", socket_path.display()))?;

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

    Ok(ControlListener { inner: listener })
}

#[cfg(windows)]
pub fn bind_control_socket(
    socket_path: &Path,
    _allowed_uid: u32,
    _allowed_gid: u32,
) -> Result<ControlListener> {
    let pipe_name = normalize_windows_pipe_name(socket_path);
    let server = create_pipe_instance(&pipe_name, true)?;
    Ok(ControlListener {
        pipe_name,
        next_server: Some(server),
    })
}

pub async fn run_ipc_server(
    mut listener: ControlListener,
    ctx: IpcServerContext,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, cred)) => {
                        let ctx_c = ctx.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, cred, ctx_c).await {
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

async fn handle_client(
    mut stream: ControlStream,
    cred: PeerCred,
    ctx: IpcServerContext,
) -> Result<()> {
    let Some(line) = stream.read_request_line().await? else {
        return Ok(());
    };

    let resp = if cred.uid != ctx.allowed_uid && cred.uid != 0 {
        IpcResponse::Error {
            message: format!(
                "permission denied: UID {} is not authorized (allowed UID: {} or 0)",
                cred.uid, ctx.allowed_uid
            ),
        }
    } else {
        match serde_json::from_str::<IpcRequest>(&line) {
            Ok(req) => dispatch_request(req, cred, &ctx),
            Err(e) => IpcResponse::Error {
                message: format!("invalid IPC request: {e}"),
            },
        }
    };

    stream.write_response(&resp).await
}

pub fn attach_pid_checked(
    cgroup: &str,
    cred: PeerCred,
    pid: u32,
    tree: bool,
    allow_cgroup_ops: bool,
) -> IpcResponse {
    if !allow_cgroup_ops {
        return IpcResponse::Ok;
    }
    if cred.uid != 0 {
        match pid_owner_uid(pid) {
            Ok(owner) if owner != cred.uid => {
                return IpcResponse::Error {
                    message: format!(
                        "permission denied: PID {pid} is owned by UID {owner}, not {}",
                        cred.uid
                    ),
                };
            }
            Err(e) => {
                return IpcResponse::Error {
                    message: format!("{e:#}"),
                };
            }
            _ => {}
        }
    }
    let pids = if tree {
        collect_process_tree(pid)
    } else {
        vec![pid]
    };
    let mut moved = 0usize;
    let mut last_err = None;
    for p in pids {
        if cred.uid != 0 {
            if let Ok(owner) = pid_owner_uid(p) {
                if owner != cred.uid {
                    continue;
                }
            }
        }
        match add_pid(cgroup, p) {
            Ok(()) => moved += 1,
            Err(e) => last_err = Some(e),
        }
    }
    if moved == 0 {
        IpcResponse::Error {
            message: last_err
                .map(|e| format!("{e:#}"))
                .unwrap_or_else(|| format!("failed attaching PID {pid}")),
        }
    } else {
        IpcResponse::Ok
    }
}

pub fn detach_pid_checked(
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
    if cred.uid != 0 {
        if let Ok(owner) = pid_owner_uid(pid) {
            if owner != cred.uid {
                return IpcResponse::Error {
                    message: format!("permission denied: PID {pid} is owned by UID {owner}"),
                };
            }
        }
    }
    let pids = if tree {
        collect_process_tree(pid)
    } else {
        vec![pid]
    };
    let preferred = if target_cgroup.trim().is_empty() {
        fallback_cgroup
    } else {
        Some(target_cgroup)
    };
    match detach_pids(&pids, preferred, allowed_uid) {
        Ok(()) => IpcResponse::Ok,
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
            match add_pid(&ctx.cgroup, cred.pid) {
                Ok(()) => IpcResponse::Ok,
                Err(e) => IpcResponse::Error {
                    message: format!("{e:#}"),
                },
            }
        }
        IpcRequest::Attach { pid, tree } => {
            attach_pid_checked(&ctx.cgroup, cred, pid, tree, ctx.allow_cgroup_ops)
        }
        IpcRequest::Detach {
            pid,
            tree,
            target_cgroup,
        } => detach_pid_checked(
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
                return IpcResponse::Procs(Vec::new());
            }
            match list_procs(&ctx.cgroup) {
                Ok(procs) => IpcResponse::Procs(procs),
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
        uptime_secs: ctx.metrics.started_at.elapsed().as_secs(),
        tx_bytes: ctx.metrics.tx_bytes.load(Ordering::Relaxed),
        rx_bytes: ctx.metrics.rx_bytes.load(Ordering::Relaxed),
        tx_packets: ctx.metrics.tx_packets.load(Ordering::Relaxed),
        rx_packets: ctx.metrics.rx_packets.load(Ordering::Relaxed),
        proc_count,
    }
}

#[cfg(unix)]
pub async fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse> {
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
}

#[cfg(windows)]
pub async fn send_ipc_request(socket_path: &Path, req: &IpcRequest) -> Result<IpcResponse> {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;

    let pipe_name = normalize_windows_pipe_name(socket_path);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut client = loop {
        match ClientOptions::new().open(&pipe_name) {
            Ok(c) => break c,
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("failed connecting to rusty-vpnclient Windows service pipe {pipe_name}")
                });
            }
        }
    };

    let mut json = serde_json::to_string(req)?;
    json.push('\n');
    client.write_all(json.as_bytes()).await?;
    client.flush().await?;

    let mut reader = BufReader::new(&mut client);
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        bail!("rusty-vpnclient service closed IPC pipe without a response");
    }
    let resp: IpcResponse =
        serde_json::from_str(&line).context("malformed IPC response from service")?;
    Ok(resp)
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
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let (my_uid, my_gid) = crate::platform::current_user_uid_gid();
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = IpcServerContext {
            profile_name: "work".into(),
            provider: "FortiGate".into(),
            cgroup: "rusty-vpnclient".into(),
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

        let resp_down = send_ipc_request(&sock_path, &IpcRequest::Shutdown)
            .await
            .unwrap();
        assert!(matches!(resp_down, IpcResponse::Ok));

        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_ipc_rejects_unauthorized_uid() {
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-ipc-auth-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let (my_uid, my_gid) = crate::platform::current_user_uid_gid();
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = IpcServerContext {
            profile_name: "work".into(),
            provider: "FortiGate".into(),
            cgroup: "rusty-vpnclient".into(),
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
            metrics: Arc::new(DaemonMetrics::default()),
            shutdown_tx: shutdown_tx.clone(),
            allow_cgroup_ops: false,
        };

        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        // If running as non-root on Unix, UID mismatch must return Error
        #[cfg(unix)]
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
