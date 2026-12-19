use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use eframe::egui;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::runtime::Handle;
use tokio::sync::{mpsc as tokio_mpsc, Mutex, RwLock};

use crate::config::{
    canonicalize_mapped_cidrs, load_config, save_config, validate_profile_name, AppConfig,
    ProfileConfig, SavedApp, VpnProvider, CURRENT_CONFIG_VERSION, DEFAULT_SOCKET_PATH,
};
use crate::daemon::{UiBridgeEvent, UiBridgeInbound};
use crate::ipc::{send_ipc_request, DaemonStateSnapshot, IpcRequest, IpcResponse, StatusInfo};
use crate::keyring::{SecretKind, SystemKeyring};
use crate::net::cgroup::{pid_cgroup_path, ProcInfo};
use crate::systemd::{is_daemon_unit_installed, start_installed_daemon_service};
use crate::ui::apps::{
    command_exists_in_path, current_exe_sanitized, default_saved_apps,
    is_likely_long_lived_gui_app, list_attachable_user_processes, migrate_legacy_saved_apps,
    split_command_line, unwrap_command_prefixes, UserProcess,
};
use crate::ui::desktop::{
    ensure_user_tray_started, install_desktop_entry, install_tray_autostart,
    is_tray_autostart_enabled, uninstall_tray_autostart,
};
use crate::updater::{
    apply_staged_with_privilege, check_for_updates, default_target_user_ids, detect_install_method,
    stage_update, ArchTarget, ElevationMethod, UpdateCheckResult, UpdateOutcome, UpdaterEndpoints,
    CURRENT_VERSION,
};

#[derive(Debug, Clone)]
pub enum SecretAction {
    Save(String),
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
        override_password: Option<String>,
        override_wg_private_key: Option<String>,
        override_wg_preshared_key: Option<String>,
    },
    SubmitOtp {
        code: String,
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
        has_secret: bool,
        has_wg_psk: bool,
        secret_updated: bool,
        message: String,
    },
    ProfileDeleted {
        name: String,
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
}

struct ControllerState {
    config_path: RwLock<PathBuf>,
    config: RwLock<AppConfig>,
    last_config_mtime: Mutex<Option<SystemTime>>,
    active_socket: RwLock<PathBuf>,
    bridge_stdin: Mutex<Option<ChildStdin>>,
    keyring: Mutex<Option<Arc<SystemKeyring>>>,
}

pub fn spawn_controller(
    rt: Handle,
    egui_ctx: egui::Context,
) -> (UiControllerHandle, mpsc::Receiver<UiEvent>) {
    let (cmd_tx, mut cmd_rx) = tokio_mpsc::unbounded_channel::<UiCommand>();
    let (ev_tx, ev_rx) = mpsc::channel::<UiEvent>();

    let state = Arc::new(ControllerState {
        config_path: RwLock::new(PathBuf::new()),
        config: RwLock::new(AppConfig::default()),
        last_config_mtime: Mutex::new(None),
        active_socket: RwLock::new(PathBuf::from(DEFAULT_SOCKET_PATH)),
        bridge_stdin: Mutex::new(None),
        keyring: Mutex::new(None),
    });

    {
        let st = Arc::clone(&state);
        let ev = ev_tx.clone();
        let ctx = egui_ctx.clone();
        rt.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(1000));
            loop {
                interval.tick().await;
                let cfg_path = st.config_path.read().await.clone();
                if !cfg_path.as_os_str().is_empty() {
                    let current_mtime = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
                    let mut last_mtime = st.last_config_mtime.lock().await;
                    if current_mtime.is_some() && current_mtime != *last_mtime {
                        if let Ok(reloaded) = load_config(&cfg_path) {
                            *last_mtime = current_mtime;
                            *st.config.write().await = reloaded.clone();
                            emit(&ev, &ctx, UiEvent::ConfigReloaded(reloaded));
                        }
                    }
                }
                let sock = st.active_socket.read().await.clone();
                match send_ipc_request(&sock, &IpcRequest::DaemonState).await {
                    Ok(IpcResponse::DaemonState(snap)) => {
                        emit(&ev, &ctx, UiEvent::DaemonSnapshot(snap));
                    }
                    _ => {
                        emit(
                            &ev,
                            &ctx,
                            UiEvent::DaemonInstallStatus(is_daemon_unit_installed()),
                        );
                        emit(&ev, &ctx, UiEvent::DaemonOffline);
                    }
                }
            }
        });
    }

    {
        let st = Arc::clone(&state);
        let ev = ev_tx.clone();
        let ctx = egui_ctx.clone();
        rt.spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                let st_c = Arc::clone(&st);
                let ev_c = ev.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    handle_command(cmd, st_c, ev_c, ctx_c).await;
                });
            }
        });
    }

    (UiControllerHandle { cmd_tx }, ev_rx)
}

fn emit(tx: &mpsc::Sender<UiEvent>, ctx: &egui::Context, ev: UiEvent) {
    let _ = tx.send(ev);
    ctx.request_repaint();
}

async fn get_or_connect_keyring(state: &ControllerState) -> Result<Arc<SystemKeyring>> {
    let mut guard = state.keyring.lock().await;
    if let Some(ref kr) = *guard {
        return Ok(Arc::clone(kr));
    }
    let kr = Arc::new(SystemKeyring::connect().await?);
    *guard = Some(Arc::clone(&kr));
    Ok(kr)
}

fn primary_secret_kind(provider: VpnProvider) -> SecretKind {
    if provider == VpnProvider::WireGuard {
        SecretKind::WireGuardPrivateKey
    } else {
        SecretKind::Password
    }
}

async fn apply_secret_action(
    kr: &SystemKeyring,
    profile_name: &str,
    kind: SecretKind,
    username: &str,
    host: &str,
    action: SecretAction,
) -> Result<bool> {
    match action {
        SecretAction::Save(val) if !val.is_empty() => {
            kr.save_secret(profile_name, kind, username, host, &val)
                .await?;
            Ok(true)
        }
        SecretAction::Clear => {
            let _ = kr.delete_secret(profile_name, kind).await;
            Ok(false)
        }
        SecretAction::KeepExisting | SecretAction::Save(_) => {
            Ok(kr.has_secret(profile_name, kind).await.unwrap_or(false))
        }
    }
}

async fn handle_command(
    cmd: UiCommand,
    state: Arc<ControllerState>,
    ev_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) {
    match cmd {
        UiCommand::LoadInitial { config_path } => {
            *state.config_path.write().await = config_path.clone();

            let mut cfg = if config_path.exists() {
                match load_config(&config_path) {
                    Ok(c) => c,
                    Err(e) => {
                        emit(
                            &ev_tx,
                            &ctx,
                            UiEvent::Notice {
                                is_error: true,
                                text: format!("Failed reading {}: {e:#}", config_path.display()),
                            },
                        );
                        AppConfig::default()
                    }
                }
            } else {
                AppConfig::default()
            };

            if cfg.saved_apps.is_empty() {
                cfg.saved_apps = default_saved_apps();
                cfg.config_version = CURRENT_CONFIG_VERSION;
            } else if cfg.config_version < CURRENT_CONFIG_VERSION {
                let apps_changed = migrate_legacy_saved_apps(&mut cfg.saved_apps);
                cfg.config_version = CURRENT_CONFIG_VERSION;
                if apps_changed && config_path.exists() {
                    let _ = save_config(&config_path, &cfg);
                }
            }

            if let Some(ref def_name) = cfg.default_profile {
                if let Some(prof) = cfg.profiles.get(def_name) {
                    *state.active_socket.write().await = PathBuf::from(&prof.socket_path);
                }
            }

            let mut keyring_status = HashMap::new();
            let mut wg_psk_status = HashMap::new();
            let (keyring_available, keyring_error) = match get_or_connect_keyring(&state).await {
                Ok(kr) => {
                    for (name, prof) in &cfg.profiles {
                        let kind = primary_secret_kind(prof.provider);
                        let present = kr.has_secret(name, kind).await.unwrap_or(false);
                        keyring_status.insert(name.clone(), present);
                        if prof.provider == VpnProvider::WireGuard {
                            let has_psk = kr
                                .has_secret(name, SecretKind::WireGuardPresharedKey)
                                .await
                                .unwrap_or(false);
                            wg_psk_status.insert(name.clone(), has_psk);
                        }
                    }
                    (true, None)
                }
                Err(e) => (false, Some(format!("{e:#}"))),
            };

            *state.config.write().await = cfg.clone();
            *state.last_config_mtime.lock().await =
                fs::metadata(&config_path).and_then(|m| m.modified()).ok();
            emit(
                &ev_tx,
                &ctx,
                UiEvent::ConfigLoaded {
                    config: cfg,
                    keyring_status,
                    wg_psk_status,
                    keyring_available,
                    keyring_error,
                },
            );

            let procs = list_attachable_user_processes(&[]);
            emit(&ev_tx, &ctx, UiEvent::UserProcesses(procs));
            emit(
                &ev_tx,
                &ctx,
                UiEvent::TrayAutostartStatus(is_tray_autostart_enabled()),
            );
            emit(
                &ev_tx,
                &ctx,
                UiEvent::DaemonInstallStatus(is_daemon_unit_installed()),
            );

            let startup_sock = state.active_socket.read().await.clone();
            let startup_cfg_path = config_path.clone();
            let ev_bg = ev_tx.clone();
            let ctx_bg = ctx.clone();
            tokio::spawn(async move {
                if !is_persistent_daemon_running(&startup_sock).await && is_daemon_unit_installed()
                {
                    emit(
                        &ev_bg,
                        &ctx_bg,
                        UiEvent::LogLine(
                            "Background daemon is stopped; starting rusty-vpnclient.service..."
                                .to_string(),
                        ),
                    );
                    match start_daemon_and_emit_state(&startup_sock, &ev_bg, &ctx_bg).await {
                        Ok(()) => emit(
                            &ev_bg,
                            &ctx_bg,
                            UiEvent::LogLine("Background daemon started.".to_string()),
                        ),
                        Err(e) => emit(
                            &ev_bg,
                            &ctx_bg,
                            UiEvent::Notice {
                                is_error: true,
                                text: format!("Could not auto-start daemon: {e:#}"),
                            },
                        ),
                    }
                }
                if let Ok(exe) = current_exe_sanitized() {
                    let _ = tokio::task::spawn_blocking(move || {
                        ensure_user_tray_started(&exe, Some(&startup_cfg_path))
                    })
                    .await;
                }
            });
        }

        UiCommand::SaveProfile {
            name,
            mut profile,
            password_action,
            wg_private_key_action,
            wg_preshared_key_action,
            set_default,
        } => {
            if let Err(e) = validate_profile_name(&name).and_then(|_| profile.validate()) {
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
                return;
            }
            profile.password = None;
            profile.wireguard.private_key = None;
            profile.wireguard.preshared_key = None;
            profile.mapped_cidrs = match canonicalize_mapped_cidrs(&profile.mapped_cidrs) {
                Ok(c) => c,
                Err(e) => {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("{e:#}"),
                        },
                    );
                    return;
                }
            };

            let cfg_path = state.config_path.read().await.clone();
            {
                let mut cfg = state.config.write().await;
                cfg.profiles.insert(name.clone(), profile.clone());
                if set_default || cfg.default_profile.is_none() {
                    cfg.default_profile = Some(name.clone());
                }
                if let Err(e) = save_config(&cfg_path, &cfg) {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("Failed saving config: {e:#}"),
                        },
                    );
                    return;
                }
                *state.last_config_mtime.lock().await =
                    fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
            }
            *state.active_socket.write().await = PathBuf::from(&profile.socket_path);

            let user = profile.username.as_deref().unwrap_or("");
            let host = profile.host.as_deref().unwrap_or("");

            let secret_updated = !matches!(password_action, SecretAction::KeepExisting)
                || !matches!(wg_private_key_action, SecretAction::KeepExisting)
                || !matches!(wg_preshared_key_action, SecretAction::KeepExisting);
            let wants_write = matches!(
                (&password_action, &wg_private_key_action, &wg_preshared_key_action),
                (SecretAction::Save(s), _, _) if !s.is_empty()
            ) || matches!(&wg_private_key_action, SecretAction::Save(s) if !s.is_empty())
                || matches!(&wg_preshared_key_action, SecretAction::Save(s) if !s.is_empty());

            let (has_secret, has_wg_psk) = match get_or_connect_keyring(&state).await {
                Ok(kr) => {
                    let prim = if profile.provider == VpnProvider::WireGuard {
                        apply_secret_action(
                            &kr,
                            &name,
                            SecretKind::WireGuardPrivateKey,
                            user,
                            host,
                            wg_private_key_action,
                        )
                        .await
                    } else {
                        apply_secret_action(
                            &kr,
                            &name,
                            SecretKind::Password,
                            user,
                            host,
                            password_action,
                        )
                        .await
                    };
                    let prim_ok = match prim {
                        Ok(b) => b,
                        Err(e) => {
                            emit(
                                &ev_tx,
                                &ctx,
                                UiEvent::Notice {
                                    is_error: true,
                                    text: format!("Profile saved, but keyring write failed: {e:#}"),
                                },
                            );
                            return;
                        }
                    };
                    let psk_ok = apply_secret_action(
                        &kr,
                        &name,
                        SecretKind::WireGuardPresharedKey,
                        user,
                        host,
                        wg_preshared_key_action,
                    )
                    .await
                    .unwrap_or(false);
                    (prim_ok, psk_ok)
                }
                Err(e) => {
                    if wants_write {
                        emit(
                            &ev_tx,
                            &ctx,
                            UiEvent::Notice {
                                is_error: true,
                                text: format!(
                                    "Profile saved, but system keyring is unavailable: {e:#}"
                                ),
                            },
                        );
                        return;
                    }
                    (false, false)
                }
            };

            emit(
                &ev_tx,
                &ctx,
                UiEvent::ProfileSaved {
                    name: name.clone(),
                    profile,
                    has_secret,
                    has_wg_psk,
                    secret_updated,
                    message: format!("Saved profile '{name}'."),
                },
            );
        }

        UiCommand::DeleteProfile { name } => {
            let cfg_path = state.config_path.read().await.clone();
            {
                let mut cfg = state.config.write().await;
                cfg.profiles.remove(&name);
                if cfg.default_profile.as_deref() == Some(name.as_str()) {
                    cfg.default_profile = cfg.profiles.keys().next().cloned();
                }
                if let Err(e) = save_config(&cfg_path, &cfg) {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("Failed deleting profile: {e:#}"),
                        },
                    );
                    return;
                }
                *state.last_config_mtime.lock().await =
                    fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
            }
            if let Ok(kr) = get_or_connect_keyring(&state).await {
                let _ = kr.delete_all_profile_secrets(&name).await;
            }
            emit(&ev_tx, &ctx, UiEvent::ProfileDeleted { name });
        }

        UiCommand::SaveApps { apps } => {
            let cfg_path = state.config_path.read().await.clone();
            let mut cfg = state.config.write().await;
            cfg.saved_apps = apps;
            if let Err(e) = save_config(&cfg_path, &cfg) {
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("Failed saving favorite apps: {e:#}"),
                    },
                );
            } else {
                *state.last_config_mtime.lock().await =
                    fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Saved favorite apps.".to_string(),
                    },
                );
            }
        }

        UiCommand::CheckProfileSecrets { name, provider } => {
            let (has_secret, has_wg_psk) = match get_or_connect_keyring(&state).await {
                Ok(kr) => {
                    let s = kr
                        .has_secret(&name, primary_secret_kind(provider))
                        .await
                        .unwrap_or(false);
                    let psk = if provider == VpnProvider::WireGuard {
                        kr.has_secret(&name, SecretKind::WireGuardPresharedKey)
                            .await
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    (s, psk)
                }
                Err(_) => (false, false),
            };
            emit(
                &ev_tx,
                &ctx,
                UiEvent::SecretPresence {
                    name,
                    has_secret,
                    has_wg_psk,
                },
            );
        }

        UiCommand::Connect {
            profile_name,
            profile,
            override_password,
            override_wg_private_key,
            override_wg_preshared_key,
        } => {
            let sock = PathBuf::from(&profile.socket_path);
            if is_persistent_daemon_running(&sock).await {
                if let Err(e) = connect_via_daemon(
                    &profile_name,
                    &profile,
                    override_password,
                    override_wg_private_key,
                    override_wg_preshared_key,
                    &state,
                )
                .await
                {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("{e:#}"),
                        },
                    );
                }
            } else if let Err(e) = connect_via_pkexec(
                &profile_name,
                &profile,
                override_password,
                override_wg_private_key,
                override_wg_preshared_key,
                Arc::clone(&state),
                ev_tx.clone(),
                ctx.clone(),
            )
            .await
            {
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
            }
        }

        UiCommand::SubmitOtp { code } => {
            let sock = state.active_socket.read().await.clone();
            if is_persistent_daemon_running(&sock).await {
                if let Err(e) = send_ipc_checked(&sock, &IpcRequest::SubmitOtp { code }).await {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("{e:#}"),
                        },
                    );
                }
            } else {
                let mut guard = state.bridge_stdin.lock().await;
                if let Some(ref mut stdin) = *guard {
                    let msg = UiBridgeInbound::Otp { code };
                    if let Ok(json) = serde_json::to_string(&msg) {
                        let _ = stdin.write_all(format!("{json}\n").as_bytes()).await;
                        let _ = stdin.flush().await;
                    }
                }
            }
        }

        UiCommand::CancelOtp => {
            let sock = state.active_socket.read().await.clone();
            if is_persistent_daemon_running(&sock).await {
                let _ = send_ipc_request(&sock, &IpcRequest::CancelAuth).await;
            }
            let mut guard = state.bridge_stdin.lock().await;
            if let Some(mut stdin) = guard.take() {
                if let Ok(json) = serde_json::to_string(&UiBridgeInbound::Cancel) {
                    let _ = stdin.write_all(format!("{json}\n").as_bytes()).await;
                    let _ = stdin.flush().await;
                }
            }
        }

        UiCommand::ReconnectNow => {
            let sock = state.active_socket.read().await.clone();
            if let Err(e) = send_ipc_checked(&sock, &IpcRequest::ReconnectNow).await {
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
            }
        }

        UiCommand::Disconnect { socket_path } => {
            match send_ipc_request(&socket_path, &IpcRequest::Disconnect).await {
                Ok(IpcResponse::Ok) => {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Disconnect signal sent.".to_string(),
                        },
                    );
                }
                Ok(IpcResponse::Error { message }) => {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: message,
                        },
                    );
                }
                Ok(other) => {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("Unexpected IPC response: {other:?}"),
                        },
                    );
                }
                Err(e) => {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("{e:#}"),
                        },
                    );
                }
            }
        }

        UiCommand::LaunchApp {
            socket_path,
            command,
        } => {
            let launch_res: Result<()> = (|| {
                let argv = split_command_line(&command)?;
                let unwrapped = unwrap_command_prefixes(&argv);
                if unwrapped.argv.is_empty() {
                    bail!("Command cannot be empty.");
                }
                if !command_exists_in_path(&unwrapped.argv[0]) {
                    bail!(
                        "Application '{}' is not installed (not found in PATH).",
                        unwrapped.argv[0]
                    );
                }
                let exe = current_exe_sanitized()?;
                let long_lived_gui = is_likely_long_lived_gui_app(&unwrapped.argv);

                let mut cmd = Command::new(exe);
                cmd.arg("run")
                    .arg("--socket")
                    .arg(&socket_path)
                    .arg("--")
                    .args(&argv)
                    .stdin(Stdio::null());
                if long_lived_gui {
                    cmd.stdout(Stdio::null()).stderr(Stdio::null());
                } else {
                    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
                }

                let mut child = cmd.spawn().with_context(|| {
                    format!("failed spawning `{}` in VPN cgroup", unwrapped.argv[0])
                })?;

                let stdout = child.stdout.take();
                let stderr = child.stderr.take();
                let ev_tx_bg = ev_tx.clone();
                let ctx_bg = ctx.clone();
                let cmd_label = command.clone();
                let started = Instant::now();
                tokio::spawn(async move {
                    let out_task = stdout
                        .map(|r| tokio::spawn(async move { read_capped_stream(r, 4096).await }));
                    let err_task = stderr
                        .map(|r| tokio::spawn(async move { read_capped_stream(r, 4096).await }));
                    let status_res = child.wait().await;
                    let elapsed = started.elapsed();

                    let out_str = match out_task {
                        Some(t) => tokio::time::timeout(Duration::from_millis(250), t)
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .unwrap_or_default(),
                        None => String::new(),
                    };
                    let err_str = match err_task {
                        Some(t) => tokio::time::timeout(Duration::from_millis(250), t)
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .unwrap_or_default(),
                        None => String::new(),
                    };
                    match status_res {
                        Ok(status) if !status.success() => {
                            if !long_lived_gui || elapsed < Duration::from_secs(3) {
                                let detail = err_str.trim();
                                let text = if detail.is_empty() {
                                    format!("`{cmd_label}` exited with {status}")
                                } else {
                                    format!("`{cmd_label}` failed: {detail}")
                                };
                                emit(
                                    &ev_tx_bg,
                                    &ctx_bg,
                                    UiEvent::Notice {
                                        is_error: true,
                                        text,
                                    },
                                );
                            }
                        }
                        Ok(_) => {
                            let clean_out = out_str
                                .trim()
                                .lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty())
                                .collect::<Vec<_>>()
                                .join(" | ");
                            if !clean_out.is_empty() {
                                let truncated: String = clean_out.chars().take(240).collect();
                                emit(
                                    &ev_tx_bg,
                                    &ctx_bg,
                                    UiEvent::Notice {
                                        is_error: false,
                                        text: format!("{cmd_label} -> {truncated}"),
                                    },
                                );
                            }
                        }
                        Err(e) => {
                            emit(
                                &ev_tx_bg,
                                &ctx_bg,
                                UiEvent::Notice {
                                    is_error: true,
                                    text: format!("Failed waiting for `{cmd_label}`: {e}"),
                                },
                            );
                        }
                    }
                });
                Ok(())
            })();

            match launch_res {
                Ok(()) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: format!("Launched `{command}` in VPN cgroup."),
                    },
                ),
                Err(e) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
            }
        }

        UiCommand::AttachPid {
            socket_path,
            pid,
            tree,
        } => match send_ipc_request(&socket_path, &IpcRequest::Attach { pid, tree }).await {
            Ok(IpcResponse::Ok) => emit(
                &ev_tx,
                &ctx,
                UiEvent::Notice {
                    is_error: false,
                    text: format!("Attached PID {pid} to VPN cgroup."),
                },
            ),
            Ok(IpcResponse::Error { message }) => emit(
                &ev_tx,
                &ctx,
                UiEvent::Notice {
                    is_error: true,
                    text: message,
                },
            ),
            Err(e) => emit(
                &ev_tx,
                &ctx,
                UiEvent::Notice {
                    is_error: true,
                    text: format!("{e:#}"),
                },
            ),
            _ => {}
        },

        UiCommand::DetachPid {
            socket_path,
            pid,
            tree,
        } => {
            let target_cgroup = pid_cgroup_path(std::process::id()).unwrap_or_default();
            match send_ipc_request(
                &socket_path,
                &IpcRequest::Detach {
                    pid,
                    tree,
                    target_cgroup,
                },
            )
            .await
            {
                Ok(IpcResponse::Ok) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: format!("Detached PID {pid} from VPN cgroup."),
                    },
                ),
                Ok(IpcResponse::Error { message }) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: message,
                    },
                ),
                Err(e) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
                _ => {}
            }
        }

        UiCommand::RefreshUserProcesses => {
            let sock = state.active_socket.read().await.clone();
            let active_pids: Vec<u32> = match send_ipc_request(&sock, &IpcRequest::ListProcs).await
            {
                Ok(IpcResponse::Procs { procs: p }) => p.into_iter().map(|x| x.pid).collect(),
                _ => Vec::new(),
            };
            let procs = list_attachable_user_processes(&active_pids);
            emit(&ev_tx, &ctx, UiEvent::UserProcesses(procs));
        }

        UiCommand::CleanupStale { profile } => {
            let sock = PathBuf::from(&profile.socket_path);
            let res = if is_persistent_daemon_running(&sock).await {
                send_ipc_checked(
                    &sock,
                    &IpcRequest::Cleanup {
                        iface: profile.iface,
                        cgroup: profile.cgroup,
                        table: profile.table,
                        fwmark: profile.fwmark,
                    },
                )
                .await
            } else {
                run_pkexec_cleanup(&profile).await
            };
            match res {
                Ok(()) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Cleaned up stale rusty-vpnclient kernel state.".to_string(),
                    },
                ),
                Err(e) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
            }
        }

        UiCommand::StartDaemon => {
            let sock = state.active_socket.read().await.clone();
            let cfg_path = state.config_path.read().await.clone();
            match start_daemon_and_emit_state(&sock, &ev_tx, &ctx).await {
                Ok(()) => {
                    if let Ok(exe) = current_exe_sanitized() {
                        let _ = tokio::task::spawn_blocking(move || {
                            ensure_user_tray_started(&exe, Some(&cfg_path))
                        })
                        .await;
                    }
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Daemon started and ready.".to_string(),
                        },
                    );
                }
                Err(e) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("Failed starting daemon: {e:#}"),
                    },
                ),
            }
        }

        UiCommand::InstallDaemon => match run_pkexec_install_daemon().await {
            Ok(()) => {
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::DaemonInstallStatus(is_daemon_unit_installed()),
                );
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::TrayAutostartStatus(is_tray_autostart_enabled()),
                );
                emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Installed Rusty VPNClient daemon, desktop UI launcher, and GNOME top-bar tray widget!".to_string(),
                    },
                );
            }
            Err(e) => emit(
                &ev_tx,
                &ctx,
                UiEvent::Notice {
                    is_error: true,
                    text: format!("Installation failed: {e:#}"),
                },
            ),
        },

        UiCommand::InstallDesktop => match install_desktop_entry() {
            Ok((desktop_path, _icon_path)) => emit(
                &ev_tx,
                &ctx,
                UiEvent::Notice {
                    is_error: false,
                    text: format!("Installed desktop launcher: {}", desktop_path.display()),
                },
            ),
            Err(e) => emit(
                &ev_tx,
                &ctx,
                UiEvent::Notice {
                    is_error: true,
                    text: format!("Desktop install failed: {e:#}"),
                },
            ),
        },

        UiCommand::LaunchTray => {
            let cfg_path = state.config_path.read().await.clone();
            let res: Result<()> = async {
                let exe = current_exe_sanitized()?;
                tokio::task::spawn_blocking(move || {
                    ensure_user_tray_started(&exe, Some(&cfg_path)).map(|_| ())
                })
                .await
                .context("tray launcher task panicked")??;
                Ok(())
            }
            .await;
            match res {
                Ok(()) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Top-bar tray widget started (or already running).".to_string(),
                    },
                ),
                Err(e) => emit(
                    &ev_tx,
                    &ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
            }
        }

        UiCommand::ToggleTrayAutostart(enable) => {
            let res = if enable {
                install_tray_autostart()
                    .map(|p| format!("Enabled top-bar widget login autostart ({}).", p.display()))
            } else {
                uninstall_tray_autostart()
                    .map(|_| "Disabled top-bar widget login autostart.".to_string())
            };
            match res {
                Ok(msg) => {
                    emit(&ev_tx, &ctx, UiEvent::TrayAutostartStatus(enable));
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: msg,
                        },
                    );
                }
                Err(e) => {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::TrayAutostartStatus(is_tray_autostart_enabled()),
                    );
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("Autostart update failed: {e:#}"),
                        },
                    );
                }
            }
        }

        UiCommand::CheckForUpdates => {
            let res = check_for_updates().await.map_err(|e| format!("{e:#}"));
            emit(&ev_tx, &ctx, UiEvent::UpdateCheckResult(res));
        }

        UiCommand::SelfUpdate { target_tag } => {
            emit(
                &ev_tx,
                &ctx,
                UiEvent::UpdateProgress("Downloading release & verifying SHA-256...".to_string()),
            );
            let res: Result<UpdateOutcome> = async {
                let install_method = detect_install_method()?;
                let arch = ArchTarget::current()?;
                let endpoints = UpdaterEndpoints::github_default();
                let staged =
                    stage_update(&endpoints, &target_tag, install_method.clone(), arch).await?;

                if install_method.needs_root() && unsafe { libc::geteuid() } != 0 {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::UpdateProgress(
                            "Waiting for administrator authentication (pkexec)...".to_string(),
                        ),
                    );
                } else {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::UpdateProgress("Installing verified update...".to_string()),
                    );
                }

                let (uid, gid) = default_target_user_ids();
                let staged_ver = staged.version.clone();
                let staged_tag = staged.tag.clone();
                let staged_sha = staged.sha256.clone();
                let label = install_method.display_label().to_string();
                let bin_path = install_method.binary_path().to_path_buf();

                let report = tokio::task::spawn_blocking(move || {
                    apply_staged_with_privilege(&staged, ElevationMethod::Pkexec, uid, gid)
                })
                .await
                .context("update installer task panicked")??;

                Ok(UpdateOutcome {
                    from_version: CURRENT_VERSION.to_string(),
                    to_version: staged_ver,
                    to_tag: staged_tag,
                    sha256: staged_sha,
                    install_method_label: label,
                    binary_path: bin_path,
                    restarted_daemon: report.restarted_daemon,
                    restarted_tray: report.restarted_tray,
                })
            }
            .await;

            match res {
                Ok(outcome) => {
                    let msg = format!(
                        "Updated to v{} (SHA-256 verified). Restart the GUI to use the new version.",
                        outcome.to_version
                    );
                    emit(&ev_tx, &ctx, UiEvent::UpdateFinished(Ok(outcome)));
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: msg,
                        },
                    );
                }
                Err(e) => {
                    let err_str = format!("{e:#}");
                    emit(&ev_tx, &ctx, UiEvent::UpdateFinished(Err(err_str.clone())));
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("Update failed: {err_str}"),
                        },
                    );
                }
            }
        }
    }
}

fn find_pkexec() -> &'static str {
    if Path::new("/usr/bin/pkexec").exists() {
        "/usr/bin/pkexec"
    } else {
        "pkexec"
    }
}

async fn is_persistent_daemon_running(socket_path: &Path) -> bool {
    matches!(
        send_ipc_request(socket_path, &IpcRequest::Ping).await,
        Ok(IpcResponse::Pong { persistent: true })
    )
}

async fn start_daemon_and_emit_state(
    sock: &Path,
    ev_tx: &mpsc::Sender<UiEvent>,
    ctx: &egui::Context,
) -> Result<()> {
    let start_res = tokio::time::timeout(
        Duration::from_secs(35),
        tokio::task::spawn_blocking(|| start_installed_daemon_service(true)),
    )
    .await
    .context("timed out waiting for `systemctl start rusty-vpnclient.service`")?
    .context("daemon start task panicked")?;
    start_res?;

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Ok(IpcResponse::DaemonState(snap)) =
            send_ipc_request(sock, &IpcRequest::DaemonState).await
        {
            emit(ev_tx, ctx, UiEvent::DaemonSnapshot(snap));
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!(
        "Daemon started, but control socket {} did not become ready within 3s",
        sock.display()
    )
}

async fn send_ipc_checked(socket_path: &Path, req: &IpcRequest) -> Result<()> {
    match send_ipc_request(socket_path, req).await? {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => bail!("{message}"),
        other => bail!("unexpected IPC response: {other:?}"),
    }
}

async fn resolve_secret_for_connect(
    profile_name: &str,
    kind: SecretKind,
    override_val: Option<String>,
    state: &ControllerState,
) -> Result<String> {
    match override_val.filter(|s| !s.is_empty()) {
        Some(v) => Ok(v),
        None => {
            let kr = get_or_connect_keyring(state).await.with_context(|| {
                format!(
                    "No {} typed and system keyring is unavailable",
                    kind.display_noun()
                )
            })?;
            kr.load_secret(profile_name, kind).await?.with_context(|| {
                format!(
                    "No {} entered or saved in System Keyring for this profile",
                    kind.display_noun()
                )
            })
        }
    }
}

struct ResolvedCredentials {
    password: Option<String>,
    wg_private_key: Option<String>,
    wg_preshared_key: Option<String>,
}

async fn validate_and_resolve_credentials(
    profile_name: &str,
    profile: &ProfileConfig,
    override_password: Option<String>,
    override_wg_private_key: Option<String>,
    override_wg_preshared_key: Option<String>,
    state: &ControllerState,
) -> Result<ResolvedCredentials> {
    profile.validate()?;
    let _ = profile
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("Gateway host / endpoint is required")?;

    if profile.provider == VpnProvider::WireGuard {
        let _ = profile
            .wireguard
            .address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("WireGuard interface IPv4 address is required (e.g. 10.66.0.2/32)")?;
        let _ = profile
            .wireguard
            .peer_public_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("WireGuard server public key is required")?;

        let priv_key = resolve_secret_for_connect(
            profile_name,
            SecretKind::WireGuardPrivateKey,
            override_wg_private_key,
            state,
        )
        .await?;

        let psk = match override_wg_preshared_key.filter(|s| !s.trim().is_empty()) {
            Some(v) => Some(v),
            None => {
                if let Ok(kr) = get_or_connect_keyring(state).await {
                    kr.load_secret(profile_name, SecretKind::WireGuardPresharedKey)
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                }
            }
        };

        Ok(ResolvedCredentials {
            password: None,
            wg_private_key: Some(priv_key),
            wg_preshared_key: psk,
        })
    } else {
        let _ = profile
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .context("Username is required")?;

        let pw = resolve_secret_for_connect(
            profile_name,
            SecretKind::Password,
            override_password,
            state,
        )
        .await?;

        Ok(ResolvedCredentials {
            password: Some(pw),
            wg_private_key: None,
            wg_preshared_key: None,
        })
    }
}

async fn connect_via_daemon(
    profile_name: &str,
    profile: &ProfileConfig,
    override_password: Option<String>,
    override_wg_private_key: Option<String>,
    override_wg_preshared_key: Option<String>,
    state: &ControllerState,
) -> Result<()> {
    let creds = validate_and_resolve_credentials(
        profile_name,
        profile,
        override_password,
        override_wg_private_key,
        override_wg_preshared_key,
        state,
    )
    .await?;

    let sock = PathBuf::from(&profile.socket_path);
    *state.active_socket.write().await = sock.clone();

    send_ipc_checked(
        &sock,
        &IpcRequest::Connect {
            profile_name: profile_name.to_string(),
            profile: Box::new(profile.clone()),
            password: creds.password,
            otp: None,
            cookie: None,
            wg_private_key: creds.wg_private_key,
            wg_preshared_key: creds.wg_preshared_key,
            auto_reconnect: profile.auto_reconnect,
        },
    )
    .await
}

async fn run_pkexec_install_daemon() -> Result<()> {
    let exe = current_exe_sanitized()?;
    let uid = unsafe { libc::getuid() };
    let out = Command::new(find_pkexec())
        .arg(&exe)
        .arg("install")
        .arg("--user")
        .arg(uid.to_string())
        .output()
        .await
        .context("failed running `pkexec rusty-vpnclient install`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if out.status.code() == Some(126) || out.status.code() == Some(127) {
            bail!("Administrator authentication was cancelled or denied.");
        }
        bail!("install failed ({}): {}", out.status, stderr.trim());
    }
    Ok(())
}

fn format_host_arg(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else if (trimmed.starts_with('[') && !trimmed.contains("]:")) || !trimmed.contains(':') {
        format!("{trimmed}:{port}")
    } else {
        trimmed.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_via_pkexec(
    profile_name: &str,
    profile: &ProfileConfig,
    override_password: Option<String>,
    override_wg_private_key: Option<String>,
    override_wg_preshared_key: Option<String>,
    state: Arc<ControllerState>,
    ev_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) -> Result<()> {
    let creds = validate_and_resolve_credentials(
        profile_name,
        profile,
        override_password,
        override_wg_private_key,
        override_wg_preshared_key,
        &state,
    )
    .await?;

    let host = profile.host.as_deref().unwrap_or("").trim();
    *state.active_socket.write().await = PathBuf::from(&profile.socket_path);

    let exe = current_exe_sanitized()?;
    let mut cmd = Command::new(find_pkexec());
    cmd.arg(&exe)
        .arg("up")
        .arg("--ui-bridge")
        .arg("--provider")
        .arg(profile.provider.cli_slug())
        .arg("--host")
        .arg(format_host_arg(host, profile.port))
        .arg("--iface")
        .arg(&profile.iface)
        .arg("--cgroup")
        .arg(&profile.cgroup)
        .arg("--table")
        .arg(profile.table.to_string())
        .arg("--fwmark")
        .arg(format!("0x{:x}", profile.fwmark))
        .arg("--rule-prio")
        .arg(profile.rule_prio.to_string())
        .arg("--dns-capture")
        .arg(profile.dns_capture.to_string())
        .arg("--mtu")
        .arg(profile.mtu.to_string())
        .arg("--socket")
        .arg(&profile.socket_path);

    if profile.provider == VpnProvider::WireGuard {
        if let Some(addr) = profile
            .wireguard
            .address
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            cmd.arg("--wg-address").arg(addr.trim());
        }
        if let Some(pk) = profile
            .wireguard
            .peer_public_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            cmd.arg("--wg-peer-public-key").arg(pk.trim());
        }
        for dns in &profile.wireguard.dns_servers {
            cmd.arg("--wg-dns").arg(dns.trim());
        }
        for aip in &profile.wireguard.allowed_ips {
            cmd.arg("--wg-allowed-ip").arg(aip.trim());
        }
        if let Some(ka) = profile.wireguard.persistent_keepalive {
            cmd.arg("--wg-keepalive").arg(ka.to_string());
        }
    } else {
        if let Some(user) = profile.username.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--username").arg(user.trim());
        }
        if let Some(realm) = profile.realm.as_deref().filter(|s| !s.trim().is_empty()) {
            cmd.arg("--realm").arg(realm.trim());
        }
        if let Some(fp) = profile
            .trusted_cert
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            cmd.arg("--trusted-cert").arg(fp.trim());
        }
        if profile.insecure {
            cmd.arg("--insecure");
        }
    }

    if profile.split_tunnel {
        cmd.arg("--split");
    }
    if profile.route_all_host {
        cmd.arg("--all-traffic");
    }
    for route in &profile.extra_routes {
        cmd.arg("--route").arg(route);
    }
    for cidr in &profile.mapped_cidrs {
        cmd.arg("--map-cidr").arg(cidr);
    }
    if profile.allow_ipv6 {
        cmd.arg("--allow-ipv6");
    }
    if profile.dns_fallback_on_nxdomain {
        cmd.arg("--dns-fallback-on-nxdomain");
    } else {
        cmd.arg("--no-dns-fallback-on-nxdomain");
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .context("failed launching `pkexec rusty-vpnclient up --ui-bridge`")?;

    let mut stdin = child.stdin.take().context("failed capturing child stdin")?;
    let stdout = child
        .stdout
        .take()
        .context("failed capturing child stdout")?;
    let stderr = child
        .stderr
        .take()
        .context("failed capturing child stderr")?;

    let creds_msg = UiBridgeInbound::Credentials {
        password: creds.password,
        otp: None,
        cookie: None,
        wg_private_key: creds.wg_private_key,
        wg_preshared_key: creds.wg_preshared_key,
    };
    let json = serde_json::to_string(&creds_msg)?;
    stdin
        .write_all(format!("{json}\n").as_bytes())
        .await
        .context("failed writing credentials to UI bridge stdin")?;
    stdin.flush().await?;

    *state.bridge_stdin.lock().await = Some(stdin);

    {
        let ev = ev_tx.clone();
        let ctx_s = ctx.clone();
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                emit(&ev, &ctx_s, UiEvent::LogLine(line));
            }
        });
    }

    let prof_name_owned = profile_name.to_string();
    let st_out = Arc::clone(&state);
    let ev_out = ev_tx.clone();
    let ctx_out = ctx.clone();
    tokio::spawn(async move {
        let mut reader = BufReader::new(stdout).lines();
        let mut saw_connected = false;
        let mut saw_terminal_error = false;

        while let Ok(Some(line)) = reader.next_line().await {
            let Ok(event) = serde_json::from_str::<UiBridgeEvent>(&line) else {
                if !line.trim().is_empty() {
                    emit(&ev_out, &ctx_out, UiEvent::LogLine(line));
                }
                continue;
            };
            match event {
                UiBridgeEvent::Connecting { gateway } => {
                    emit(&ev_out, &ctx_out, UiEvent::Connecting { gateway });
                }
                UiBridgeEvent::OtpRequired { prompt, tokeninfo } => {
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::OtpRequested { prompt, tokeninfo },
                    );
                }
                UiBridgeEvent::CertUntrusted {
                    fingerprint,
                    message,
                } => {
                    saw_terminal_error = true;
                    *st_out.bridge_stdin.lock().await = None;
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::CertUntrusted {
                            profile_name: prof_name_owned.clone(),
                            fingerprint,
                            message,
                        },
                    );
                }
                UiBridgeEvent::Connected {
                    profile_name,
                    provider,
                    gateway,
                    iface,
                    local_ip,
                    peer_ip,
                    mtu,
                    dns_servers,
                    dns_port,
                    cgroup,
                    mode,
                    route_all_host,
                    mapped_cidrs,
                } => {
                    saw_connected = true;
                    *st_out.bridge_stdin.lock().await = None;
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::Connected(StatusInfo {
                            profile_name,
                            provider,
                            gateway,
                            iface,
                            local_ip,
                            peer_ip,
                            mtu,
                            dns_servers,
                            dns_port,
                            cgroup,
                            mode,
                            route_all_host,
                            mapped_cidrs,
                            dns_capture: String::new(),
                            split_tunnel: false,
                            allow_ipv6: false,
                            uptime_secs: 0,
                            tx_bytes: 0,
                            rx_bytes: 0,
                            tx_packets: 0,
                            rx_packets: 0,
                            proc_count: 0,
                        }),
                    );
                }
                UiBridgeEvent::Error { message } => {
                    saw_terminal_error = true;
                    *st_out.bridge_stdin.lock().await = None;
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::Notice {
                            is_error: true,
                            text: message,
                        },
                    );
                }
                UiBridgeEvent::Disconnected { reason } => {
                    *st_out.bridge_stdin.lock().await = None;
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::StatusUpdated {
                            status: None,
                            procs: Vec::new(),
                        },
                    );
                    emit(
                        &ev_out,
                        &ctx_out,
                        UiEvent::Notice {
                            is_error: false,
                            text: reason,
                        },
                    );
                }
            }
        }

        *st_out.bridge_stdin.lock().await = None;
        if let Ok(exit) = child.wait().await {
            if !exit.success() && !saw_terminal_error {
                let msg = if exit.code() == Some(126) || exit.code() == Some(127) {
                    "Administrator authentication (pkexec) was cancelled or denied.".to_string()
                } else {
                    format!("rusty-vpnclient daemon exited ({exit})")
                };
                emit(
                    &ev_out,
                    &ctx_out,
                    UiEvent::Notice {
                        is_error: true,
                        text: msg,
                    },
                );
            }
            if saw_connected || !saw_terminal_error {
                emit(
                    &ev_out,
                    &ctx_out,
                    UiEvent::StatusUpdated {
                        status: None,
                        procs: Vec::new(),
                    },
                );
            }
        }
    });

    Ok(())
}

async fn run_pkexec_cleanup(profile: &ProfileConfig) -> Result<()> {
    let exe = current_exe_sanitized()?;
    let out = Command::new(find_pkexec())
        .arg(&exe)
        .arg("cleanup")
        .arg("--iface")
        .arg(&profile.iface)
        .arg("--cgroup")
        .arg(&profile.cgroup)
        .arg("--table")
        .arg(profile.table.to_string())
        .arg("--fwmark")
        .arg(format!("0x{:x}", profile.fwmark))
        .arg("--socket")
        .arg(&profile.socket_path)
        .output()
        .await
        .context("failed running `pkexec rusty-vpnclient cleanup`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("cleanup failed ({}): {}", out.status, stderr.trim());
    }
    Ok(())
}

async fn read_capped_stream<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> String {
    let mut kept = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < cap {
                    let take = (cap - kept.len()).min(n);
                    kept.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}
