use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use zeroize::Zeroize;

use crate::config::ProfileConfig;
use crate::net::cgroup::ProcInfo;

pub const MAX_IPC_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_IPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
pub const IPC_IO_TIMEOUT: Duration = Duration::from_secs(5);
pub const IPC_UNAUTH_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 64;

fn redact_opt(val: &Option<String>) -> Option<&'static str> {
    val.as_ref().map(|_| "[REDACTED]")
}

#[derive(Clone, Serialize, Deserialize)]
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

impl fmt::Debug for IpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping => f.write_str("Ping"),
            Self::DaemonState => f.write_str("DaemonState"),
            Self::Connect {
                profile_name,
                profile,
                password,
                otp,
                cookie,
                wg_private_key,
                wg_preshared_key,
                auto_reconnect,
            } => f
                .debug_struct("Connect")
                .field("profile_name", profile_name)
                .field("profile", profile)
                .field("password", &redact_opt(password))
                .field("otp", &redact_opt(otp))
                .field("cookie", &redact_opt(cookie))
                .field("wg_private_key", &redact_opt(wg_private_key))
                .field("wg_preshared_key", &redact_opt(wg_preshared_key))
                .field("auto_reconnect", auto_reconnect)
                .finish(),
            Self::SubmitOtp { .. } => f
                .debug_struct("SubmitOtp")
                .field("code", &"[REDACTED]")
                .finish(),
            Self::CancelAuth => f.write_str("CancelAuth"),
            Self::ReconnectNow => f.write_str("ReconnectNow"),
            Self::Disconnect => f.write_str("Disconnect"),
            Self::Cleanup {
                iface,
                cgroup,
                table,
                fwmark,
            } => f
                .debug_struct("Cleanup")
                .field("iface", iface)
                .field("cgroup", cgroup)
                .field("table", table)
                .field("fwmark", fwmark)
                .finish(),
            Self::JoinCgroup => f.write_str("JoinCgroup"),
            Self::Attach { pid, tree } => f
                .debug_struct("Attach")
                .field("pid", pid)
                .field("tree", tree)
                .finish(),
            Self::AttachScope { scope_cgroup } => f
                .debug_struct("AttachScope")
                .field("scope_cgroup", scope_cgroup)
                .finish(),
            Self::Detach {
                pid,
                tree,
                target_cgroup,
            } => f
                .debug_struct("Detach")
                .field("pid", pid)
                .field("tree", tree)
                .field("target_cgroup", target_cgroup)
                .finish(),
            Self::Status => f.write_str("Status"),
            Self::ListProcs => f.write_str("ListProcs"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

impl Zeroize for IpcRequest {
    fn zeroize(&mut self) {
        match self {
            Self::Connect {
                profile,
                password,
                otp,
                cookie,
                wg_private_key,
                wg_preshared_key,
                ..
            } => {
                profile.zeroize();
                for s in [password, otp, cookie, wg_private_key, wg_preshared_key]
                    .into_iter()
                    .flatten()
                {
                    s.zeroize();
                }
            }
            Self::SubmitOtp { code } => {
                code.zeroize();
            }
            _ => {}
        }
    }
}

impl Drop for IpcRequest {
    fn drop(&mut self) {
        self.zeroize();
    }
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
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

/// Returns the human-readable tunnel mode description shared by foreground and persistent daemons.
pub fn format_mode_label(route_all_host: bool, split_tunnel: bool) -> &'static str {
    match (route_all_host, split_tunnel) {
        (true, false) => "full-pc (all host traffic via VPN)",
        (true, true) => "full-pc split-tunnel (all host apps -> VPN subnets)",
        (false, false) => "full-tunnel (isolated apps only)",
        (false, true) => "split-tunnel (isolated apps -> VPN subnets)",
    }
}
