mod actor;
pub mod pkexec_bridge;
mod poller;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{mpsc, Arc};
use std::time::SystemTime;

use anyhow::Result;
use eframe::egui;
use tokio::runtime::Handle;
use tokio::sync::{mpsc as tokio_mpsc, Mutex, RwLock};
use zeroize::Zeroize;

use crate::config::{AppConfig, ProfileConfig, SavedApp, VpnProvider, DEFAULT_SOCKET_PATH};
use crate::ipc::{DaemonStateSnapshot, StatusInfo};
use crate::keyring::SystemKeyring;
use crate::net::cgroup::ProcInfo;
use crate::secret::SecretString;
use crate::ui::apps::UserProcess;
use crate::updater::{UpdateCheckResult, UpdateOutcome};

pub use pkexec_bridge::{build_pkexec_up_args, format_host_arg, ActiveBridge};
pub use poller::daemon_snapshots_eq;

#[derive(Debug, Clone, Zeroize)]
pub enum SecretAction {
    Save(SecretString),
    Clear,
    KeepExisting,
}

#[derive(Debug)]
pub enum UiCommand {
    LoadInitial {
        config_path: PathBuf,
    },
    SaveProfile {
        name: String,
        profile: ProfileConfig,
        password_action: SecretAction,
        wg_private_key_action: SecretAction,
        wg_preshared_key_action: SecretAction,
        set_default: bool,
    },
    DeleteProfile {
        name: String,
    },
    SaveApps {
        apps: Vec<SavedApp>,
    },
    CheckProfileSecrets {
        name: String,
        provider: VpnProvider,
    },
    Connect {
        profile_name: String,
        profile: ProfileConfig,
        override_password: Option<SecretString>,
        override_wg_private_key: Option<SecretString>,
        override_wg_preshared_key: Option<SecretString>,
    },
    SubmitOtp {
        code: SecretString,
    },
    CancelOtp,
    ReconnectNow,
    Disconnect {
        socket_path: PathBuf,
    },
    LaunchApp {
        socket_path: PathBuf,
        command: String,
    },
    AttachPid {
        socket_path: PathBuf,
        pid: u32,
        tree: bool,
    },
    DetachPid {
        socket_path: PathBuf,
        pid: u32,
        tree: bool,
    },
    RefreshUserProcesses,
    CleanupStale {
        profile: ProfileConfig,
    },
    StartDaemon,
    InstallDaemon,
    InstallDesktop,
    LaunchTray,
    ToggleTrayAutostart(bool),
    CheckForUpdates,
    SelfUpdate {
        target_tag: String,
    },
}

#[derive(Debug)]
pub enum UiEvent {
    ConfigLoaded {
        config: AppConfig,
        keyring_status: HashMap<String, bool>,
        wg_psk_status: HashMap<String, bool>,
        keyring_available: bool,
        keyring_error: Option<String>,
    },
    ConfigReloaded(AppConfig),
    ProfileSaved {
        name: String,
        profile: ProfileConfig,
        set_default: bool,
        has_secret: bool,
        has_wg_psk: bool,
        secret_updated: bool,
        is_error: bool,
        message: String,
    },
    ProfileDeleted {
        name: String,
        new_default: Option<String>,
    },
    SecretPresence {
        name: String,
        has_secret: bool,
        has_wg_psk: bool,
    },
    Connecting {
        gateway: String,
    },
    OtpRequested {
        prompt: String,
        tokeninfo: String,
    },
    CertUntrusted {
        profile_name: String,
        fingerprint: String,
        message: String,
    },
    Connected(StatusInfo),
    DaemonSnapshot(DaemonStateSnapshot),
    DaemonOffline,
    DaemonInstallStatus(bool),
    StatusUpdated {
        status: Option<StatusInfo>,
        procs: Vec<ProcInfo>,
    },
    UserProcesses(Vec<UserProcess>),
    TrayAutostartStatus(bool),
    LogLine(String),
    Notice {
        is_error: bool,
        text: String,
    },
    UpdateCheckResult(std::result::Result<UpdateCheckResult, String>),
    UpdateProgress(String),
    UpdateFinished(std::result::Result<UpdateOutcome, String>),
}

#[derive(Clone)]
pub struct UiControllerHandle {
    cmd_tx: tokio_mpsc::UnboundedSender<UiCommand>,
}

impl UiControllerHandle {
    pub fn send(&self, cmd: UiCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    #[cfg(test)]
    pub(crate) fn test_channel() -> (Self, tokio_mpsc::UnboundedReceiver<UiCommand>) {
        let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel();
        (Self { cmd_tx }, cmd_rx)
    }
}

pub(crate) struct ControllerState {
    pub(crate) config_path: RwLock<PathBuf>,
    pub(crate) config: RwLock<AppConfig>,
    pub(crate) last_config_mtime: Mutex<Option<SystemTime>>,
    pub(crate) active_socket: RwLock<PathBuf>,
    pub(crate) bridge_gen: AtomicU64,
    pub(crate) active_bridge: Mutex<Option<ActiveBridge>>,
    pub(crate) keyring: Mutex<Option<Arc<SystemKeyring>>>,
}

pub(crate) fn emit(tx: &mpsc::Sender<UiEvent>, ctx: &egui::Context, ev: UiEvent) {
    let _ = tx.send(ev);
    ctx.request_repaint();
}

pub(crate) async fn get_or_connect_keyring(state: &ControllerState) -> Result<Arc<SystemKeyring>> {
    let mut guard = state.keyring.lock().await;
    if let Some(ref kr) = *guard {
        return Ok(Arc::clone(kr));
    }
    let kr = Arc::new(SystemKeyring::connect().await?);
    *guard = Some(Arc::clone(&kr));
    Ok(kr)
}

pub fn spawn_controller(
    rt: Handle,
    egui_ctx: egui::Context,
) -> (UiControllerHandle, mpsc::Receiver<UiEvent>) {
    let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel::<UiCommand>();
    let (ev_tx, ev_rx) = mpsc::channel::<UiEvent>();

    let state = Arc::new(ControllerState {
        config_path: RwLock::new(PathBuf::new()),
        config: RwLock::new(AppConfig::default()),
        last_config_mtime: Mutex::new(None),
        active_socket: RwLock::new(PathBuf::from(DEFAULT_SOCKET_PATH)),
        bridge_gen: AtomicU64::new(0),
        active_bridge: Mutex::new(None),
        keyring: Mutex::new(None),
    });

    rt.spawn(poller::run_poller(
        Arc::clone(&state),
        ev_tx.clone(),
        egui_ctx.clone(),
    ));
    rt.spawn(actor::run_command_actor(
        cmd_rx,
        Arc::clone(&state),
        ev_tx,
        egui_ctx,
    ));

    (UiControllerHandle { cmd_tx }, ev_rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::VpnProvider;

    #[test]
    fn test_controller_command_debug_redacts_secrets() {
        let sa = SecretAction::Save(SecretString::from("my-super-secret-pw"));
        let dbg_sa = format!("{sa:?}");
        assert!(!dbg_sa.contains("my-super-secret-pw"));
        assert!(dbg_sa.contains("[REDACTED]"));

        let connect_cmd = UiCommand::Connect {
            profile_name: "work".into(),
            profile: ProfileConfig {
                provider: VpnProvider::WireGuard,
                ..Default::default()
            },
            override_password: Some(SecretString::from("pw-secret")),
            override_wg_private_key: Some(SecretString::from("priv-secret")),
            override_wg_preshared_key: Some(SecretString::from("psk-secret")),
        };
        let dbg_conn = format!("{connect_cmd:?}");
        assert!(!dbg_conn.contains("pw-secret"));
        assert!(!dbg_conn.contains("priv-secret"));
        assert!(!dbg_conn.contains("psk-secret"));
        assert!(dbg_conn.contains("[REDACTED]"));

        let otp_cmd = UiCommand::SubmitOtp {
            code: SecretString::from("654321"),
        };
        let dbg_otp = format!("{otp_cmd:?}");
        assert!(!dbg_otp.contains("654321"));
        assert!(dbg_otp.contains("[REDACTED]"));
    }
}
