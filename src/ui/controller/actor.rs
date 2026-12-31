use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use eframe::egui;
use tokio::sync::mpsc as tokio_mpsc;
use tracing::warn;
use zeroize::Zeroize;

use crate::config::{
    canonicalize_mapped_cidrs, load_config, save_config, validate_profile_name, AppConfig,
    ProfileConfig, VpnProvider, CURRENT_CONFIG_VERSION, DEFAULT_SOCKET_PATH,
};
use crate::ipc::{send_ipc_request, IpcRequest, IpcResponse};
use crate::keyring::{SecretKind, SystemKeyring};
use crate::net::cgroup::pid_cgroup_path;
use crate::secret::SecretString;
use crate::systemd::{is_daemon_unit_installed, start_installed_daemon_service};
use crate::ui::apps::{
    current_exe_sanitized, default_saved_apps, list_attachable_user_processes,
    migrate_legacy_saved_apps,
};
use crate::ui::common::{
    launch_monitored_app, perform_self_update, validate_ipc_socket_path, zeroize_ipc_request,
};
use crate::ui::controller::pkexec_bridge::{
    cancel_active_bridge, connect_via_pkexec, run_pkexec_cleanup, run_pkexec_install_daemon,
    submit_otp_to_bridge, ResolvedCredentials,
};
use crate::ui::controller::{
    emit, get_or_connect_keyring, ControllerState, SecretAction, UiCommand, UiEvent,
};
use crate::ui::desktop::{
    ensure_user_tray_started, install_desktop_entry, install_tray_autostart,
    is_tray_autostart_enabled, uninstall_tray_autostart,
};
use crate::updater::{check_for_updates, ElevationMethod};

fn primary_secret_kind(provider: VpnProvider) -> SecretKind {
    if provider == VpnProvider::WireGuard {
        SecretKind::WireGuardPrivateKey
    } else {
        SecretKind::Password
    }
}

fn action_mutates_keyring(action: &SecretAction) -> bool {
    match action {
        SecretAction::Save(val) => !val.expose_secret().is_empty(),
        SecretAction::Clear => true,
        SecretAction::KeepExisting => false,
    }
}

struct BusyGuard(Arc<AtomicBool>);

impl Drop for BusyGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

fn try_acquire_busy_flag(flag: &Arc<AtomicBool>) -> Option<BusyGuard> {
    if flag.swap(true, Ordering::SeqCst) {
        None
    } else {
        Some(BusyGuard(Arc::clone(flag)))
    }
}

fn should_update_active_socket_on_save(
    saved_name: &str,
    prev_default: Option<&str>,
    effective_default: bool,
    prev_socket: Option<&Path>,
    prev_default_socket: Option<&Path>,
    cur_active_socket: &Path,
) -> bool {
    if prev_default.is_none() && effective_default {
        true
    } else if prev_default == Some(saved_name) {
        prev_socket == Some(cur_active_socket)
    } else {
        prev_socket == Some(cur_active_socket) && prev_default_socket != Some(cur_active_socket)
    }
}

fn next_active_socket_on_delete(
    deleted_name: &str,
    deleted_socket: Option<&Path>,
    prev_default: Option<&str>,
    prev_default_socket: Option<&Path>,
    new_default_socket: Option<&Path>,
    cur_active_socket: &Path,
) -> Option<PathBuf> {
    let deleted_was_active = deleted_socket == Some(cur_active_socket)
        && (prev_default == Some(deleted_name) || prev_default_socket != Some(cur_active_socket));
    if !deleted_was_active {
        return None;
    }
    let next_sock = new_default_socket
        .filter(|p| validate_ipc_socket_path(p).is_ok())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET_PATH));
    Some(next_sock)
}

fn sorted_first_profile(cfg: &AppConfig) -> Option<String> {
    let mut keys: Vec<String> = cfg.profiles.keys().cloned().collect();
    keys.sort();
    keys.into_iter().next()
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
        SecretAction::Save(val) if !val.expose_secret().is_empty() => {
            kr.save_secret(profile_name, kind, username, host, val.expose_secret())
                .await?;
            Ok(true)
        }
        SecretAction::Clear => {
            kr.delete_secret(profile_name, kind).await?;
            Ok(false)
        }
        SecretAction::KeepExisting | SecretAction::Save(_) => {
            Ok(kr.has_secret(profile_name, kind).await.unwrap_or(false))
        }
    }
}

async fn is_persistent_daemon_running(socket_path: &Path) -> bool {
    if validate_ipc_socket_path(socket_path).is_err() {
        return false;
    }
    matches!(
        send_ipc_request(socket_path, &IpcRequest::Ping).await,
        Ok(IpcResponse::Pong { persistent: true })
    )
}

async fn send_ipc_checked(socket_path: &Path, req: &IpcRequest) -> Result<()> {
    validate_ipc_socket_path(socket_path)?;
    match send_ipc_request(socket_path, req).await? {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => bail!("{message}"),
        other => bail!("unexpected IPC response: {other:?}"),
    }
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

async fn resolve_secret_for_connect(
    profile_name: &str,
    kind: SecretKind,
    override_val: Option<SecretString>,
    state: &ControllerState,
) -> Result<SecretString> {
    match override_val.filter(|s| !s.expose_secret().is_empty()) {
        Some(v) => Ok(v),
        None => {
            let kr = get_or_connect_keyring(state).await.with_context(|| {
                format!(
                    "No {} typed and system keyring is unavailable",
                    kind.display_noun()
                )
            })?;
            kr.load_secret_zeroized(profile_name, kind)
                .await?
                .with_context(|| {
                    format!(
                        "No {} entered or saved in System Keyring for this profile",
                        kind.display_noun()
                    )
                })
        }
    }
}

async fn validate_and_resolve_credentials(
    profile_name: &str,
    profile: &ProfileConfig,
    override_password: Option<SecretString>,
    override_wg_private_key: Option<SecretString>,
    override_wg_preshared_key: Option<SecretString>,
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

        let psk = match override_wg_preshared_key.filter(|s| !s.expose_secret().trim().is_empty()) {
            Some(v) => Some(v),
            None => {
                if let Ok(kr) = get_or_connect_keyring(state).await {
                    kr.load_secret_zeroized(profile_name, SecretKind::WireGuardPresharedKey)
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
    creds: ResolvedCredentials,
    state: &ControllerState,
) -> Result<()> {
    let sock = PathBuf::from(&profile.socket_path);
    validate_ipc_socket_path(&sock)?;
    *state.active_socket.write().await = sock.clone();

    let mut req = IpcRequest::Connect {
        profile_name: profile_name.to_string(),
        profile: Box::new(profile.clone()),
        password: creds
            .password
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        otp: None,
        cookie: None,
        wg_private_key: creds
            .wg_private_key
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        wg_preshared_key: creds
            .wg_preshared_key
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        auto_reconnect: profile.auto_reconnect,
    };
    let res = send_ipc_checked(&sock, &req).await;
    zeroize_ipc_request(&mut req);
    res
}

async fn save_config_blocking(
    cfg_path: PathBuf,
    cfg: AppConfig,
) -> Result<Option<std::time::SystemTime>> {
    tokio::task::spawn_blocking(move || {
        save_config(&cfg_path, &cfg)?;
        let mtime = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
        Ok(mtime)
    })
    .await
    .context("config save task panicked")?
}

/// Runs all state-mutating `UiCommand`s sequentially in FIFO order to eliminate races across
/// `config.toml`, System Keyring, and `active_bridge`. Independent slow operations that do not
/// mutate config/keyring (`CheckForUpdates`, `SelfUpdate`, `InstallDaemon`) run as spawned tasks
/// so `CancelOtp` and `Disconnect` remain responsive.
pub(crate) async fn run_command_actor(
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<UiCommand>,
    state: Arc<ControllerState>,
    ev_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) {
    let update_busy = Arc::new(AtomicBool::new(false));
    let install_busy = Arc::new(AtomicBool::new(false));

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            UiCommand::CheckForUpdates => {
                let ev = ev_tx.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let res = check_for_updates().await.map_err(|e| format!("{e:#}"));
                    emit(&ev, &ctx_c, UiEvent::UpdateCheckResult(res));
                });
            }
            UiCommand::SelfUpdate { target_tag } => {
                let Some(update_guard) = try_acquire_busy_flag(&update_busy) else {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Update already in progress.".to_string(),
                        },
                    );
                    continue;
                };
                if install_busy.load(Ordering::SeqCst) {
                    let msg = "Installation is already in progress; wait for it to finish before updating.".to_string();
                    emit(&ev_tx, &ctx, UiEvent::UpdateFinished(Err(msg.clone())));
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: msg,
                        },
                    );
                    continue;
                }
                let ev = ev_tx.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let _busy = update_guard;
                    let res = perform_self_update(&target_tag, ElevationMethod::Pkexec, |msg| {
                        emit(&ev, &ctx_c, UiEvent::UpdateProgress(msg));
                    })
                    .await;
                    match res {
                        Ok(outcome) => {
                            let msg = format!(
                                "Updated to v{} (SHA-256 verified). Restart the GUI to use the new version.",
                                outcome.to_version
                            );
                            emit(&ev, &ctx_c, UiEvent::UpdateFinished(Ok(outcome)));
                            emit(
                                &ev,
                                &ctx_c,
                                UiEvent::Notice {
                                    is_error: false,
                                    text: msg,
                                },
                            );
                        }
                        Err(e) => {
                            let err_str = format!("{e:#}");
                            emit(&ev, &ctx_c, UiEvent::UpdateFinished(Err(err_str.clone())));
                            emit(
                                &ev,
                                &ctx_c,
                                UiEvent::Notice {
                                    is_error: true,
                                    text: format!("Update failed: {err_str}"),
                                },
                            );
                        }
                    }
                });
            }
            UiCommand::InstallDaemon => {
                if update_busy.load(Ordering::SeqCst) {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Update is already in progress; wait for it to finish before installing.".to_string(),
                        },
                    );
                    continue;
                }
                let Some(install_guard) = try_acquire_busy_flag(&install_busy) else {
                    emit(
                        &ev_tx,
                        &ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Installation already in progress.".to_string(),
                        },
                    );
                    continue;
                };
                let ev = ev_tx.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let _busy = install_guard;
                    match run_pkexec_install_daemon().await {
                        Ok(()) => {
                            let installed = tokio::task::spawn_blocking(is_daemon_unit_installed)
                                .await
                                .unwrap_or(false);
                            let autostart = tokio::task::spawn_blocking(is_tray_autostart_enabled)
                                .await
                                .unwrap_or(false);
                            emit(&ev, &ctx_c, UiEvent::DaemonInstallStatus(installed));
                            emit(&ev, &ctx_c, UiEvent::TrayAutostartStatus(autostart));
                            emit(
                                &ev,
                                &ctx_c,
                                UiEvent::Notice {
                                    is_error: false,
                                    text: "Installed Rusty VPNClient daemon, desktop UI launcher, and GNOME top-bar tray widget!".to_string(),
                                },
                            );
                        }
                        Err(e) => emit(
                            &ev,
                            &ctx_c,
                            UiEvent::Notice {
                                is_error: true,
                                text: format!("Installation failed: {e:#}"),
                            },
                        ),
                    }
                });
            }
            other => {
                handle_serialized_command(other, Arc::clone(&state), &ev_tx, &ctx).await;
            }
        }
    }
}

async fn handle_serialized_command(
    cmd: UiCommand,
    state: Arc<ControllerState>,
    ev_tx: &mpsc::Sender<UiEvent>,
    ctx: &egui::Context,
) {
    match cmd {
        UiCommand::LoadInitial { config_path } => {
            *state.config_path.write().await = config_path.clone();

            let load_path = config_path.clone();
            let (cfg, mtime, load_err) = tokio::task::spawn_blocking(move || {
                let mut err_msg = None;
                let mut cfg = if load_path.exists() {
                    match load_config(&load_path) {
                        Ok(c) => c,
                        Err(e) => {
                            err_msg =
                                Some(format!("Failed reading {}: {e:#}", load_path.display()));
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
                    if apps_changed && load_path.exists() {
                        if let Err(e) = save_config(&load_path, &cfg) {
                            warn!("failed saving migrated favorite apps: {e:#}");
                        }
                    }
                }
                let mtime = fs::metadata(&load_path).and_then(|m| m.modified()).ok();
                (cfg, mtime, err_msg)
            })
            .await
            .unwrap_or_else(|e| {
                (
                    AppConfig::default(),
                    None,
                    Some(format!("Failed loading config: {e}")),
                )
            });

            if let Some(text) = load_err {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text,
                    },
                );
            }

            if let Some(ref def_name) = cfg.default_profile {
                if let Some(prof) = cfg.profiles.get(def_name) {
                    if validate_ipc_socket_path(Path::new(&prof.socket_path)).is_ok() {
                        *state.active_socket.write().await = PathBuf::from(&prof.socket_path);
                    }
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

            {
                let mut cfg_guard = state.config.write().await;
                let mut mtime_guard = state.last_config_mtime.lock().await;
                *cfg_guard = cfg.clone();
                *mtime_guard = mtime;
                super::poller::bump_config_gen();
            }
            emit(
                ev_tx,
                ctx,
                UiEvent::ConfigLoaded {
                    config: cfg,
                    keyring_status,
                    wg_psk_status,
                    keyring_available,
                    keyring_error,
                },
            );

            let (procs, autostart, daemon_installed) = tokio::task::spawn_blocking(|| {
                (
                    list_attachable_user_processes(&[]),
                    is_tray_autostart_enabled(),
                    is_daemon_unit_installed(),
                )
            })
            .await
            .unwrap_or_default();

            emit(ev_tx, ctx, UiEvent::UserProcesses(procs));
            emit(ev_tx, ctx, UiEvent::TrayAutostartStatus(autostart));
            emit(ev_tx, ctx, UiEvent::DaemonInstallStatus(daemon_installed));

            let startup_sock = state.active_socket.read().await.clone();
            let startup_cfg_path = config_path;
            let ev_bg = ev_tx.clone();
            let ctx_bg = ctx.clone();
            tokio::spawn(async move {
                if !is_persistent_daemon_running(&startup_sock).await && daemon_installed {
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
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
                return;
            }
            profile.zeroize();
            profile.password = None;
            profile.wireguard.private_key = None;
            profile.wireguard.preshared_key = None;
            profile.mapped_cidrs = match canonicalize_mapped_cidrs(&profile.mapped_cidrs) {
                Ok(c) => c,
                Err(e) => {
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("{e:#}"),
                        },
                    );
                    return;
                }
            };

            let cfg_path = state.config_path.read().await.clone();
            let (cfg_snapshot, prev_default, prev_socket, prev_default_socket) = {
                let mut cfg = state.config.write().await;
                let prev_default = cfg.default_profile.clone();
                let prev_socket = cfg
                    .profiles
                    .get(&name)
                    .map(|p| PathBuf::from(&p.socket_path));
                let prev_default_socket = prev_default
                    .as_deref()
                    .and_then(|d| cfg.profiles.get(d))
                    .map(|p| PathBuf::from(&p.socket_path));
                let mut next = cfg.clone();
                next.profiles.insert(name.clone(), profile.clone());
                if set_default || next.default_profile.is_none() {
                    next.default_profile = Some(name.clone());
                }
                match save_config_blocking(cfg_path.clone(), next.clone()).await {
                    Ok(mtime) => {
                        *cfg = next.clone();
                        *state.last_config_mtime.lock().await = mtime;
                        super::poller::bump_config_gen();
                        (next, prev_default, prev_socket, prev_default_socket)
                    }
                    Err(e) => {
                        emit(
                            ev_tx,
                            ctx,
                            UiEvent::Notice {
                                is_error: true,
                                text: format!("Failed saving config: {e:#}"),
                            },
                        );
                        return;
                    }
                }
            };
            let effective_default = cfg_snapshot.default_profile.as_deref() == Some(name.as_str());
            {
                let mut active_sock = state.active_socket.write().await;
                if should_update_active_socket_on_save(
                    &name,
                    prev_default.as_deref(),
                    effective_default,
                    prev_socket.as_deref(),
                    prev_default_socket.as_deref(),
                    active_sock.as_path(),
                ) {
                    *active_sock = PathBuf::from(&profile.socket_path);
                }
            }

            let user = profile.username.as_deref().unwrap_or("");
            let host = profile.host.as_deref().unwrap_or("");

            let primary_action = if profile.provider == VpnProvider::WireGuard {
                &wg_private_key_action
            } else {
                &password_action
            };
            let secret_updated = action_mutates_keyring(primary_action)
                || action_mutates_keyring(&wg_preshared_key_action);
            let wants_mutation = secret_updated;

            let (has_secret, has_wg_psk, keyring_err) = match get_or_connect_keyring(&state).await {
                Ok(kr) => {
                    let prim_res = if profile.provider == VpnProvider::WireGuard {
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
                    let psk_res = apply_secret_action(
                        &kr,
                        &name,
                        SecretKind::WireGuardPresharedKey,
                        user,
                        host,
                        wg_preshared_key_action,
                    )
                    .await;

                    let mut errs = Vec::new();
                    let prim_ok = match prim_res {
                        Ok(b) => b,
                        Err(e) => {
                            errs.push(format!("{e:#}"));
                            kr.has_secret(&name, primary_secret_kind(profile.provider))
                                .await
                                .unwrap_or(false)
                        }
                    };
                    let psk_ok = match psk_res {
                        Ok(b) => b,
                        Err(e) => {
                            errs.push(format!("{e:#}"));
                            kr.has_secret(&name, SecretKind::WireGuardPresharedKey)
                                .await
                                .unwrap_or(false)
                        }
                    };
                    let err_msg = (!errs.is_empty()).then(|| {
                        format!(
                            "Profile saved, but keyring operation failed: {}",
                            errs.join("; ")
                        )
                    });
                    (prim_ok, psk_ok, err_msg)
                }
                Err(e) => {
                    let err_msg = wants_mutation.then(|| {
                        format!("Profile saved, but system keyring is unavailable: {e:#}")
                    });
                    (false, false, err_msg)
                }
            };

            let (is_error, message) = match keyring_err {
                Some(err) => (true, err),
                None => (false, format!("Saved profile '{name}'.")),
            };

            // Always emit ProfileSaved so UI app_config remains in sync with disk even if keyring failed.
            emit(
                ev_tx,
                ctx,
                UiEvent::ProfileSaved {
                    name,
                    profile,
                    set_default: effective_default,
                    has_secret,
                    has_wg_psk,
                    secret_updated: secret_updated && !is_error,
                    is_error,
                    message,
                },
            );
        }

        UiCommand::DeleteProfile { name } => {
            let cfg_path = state.config_path.read().await.clone();
            let (
                new_default,
                prev_default,
                prev_default_socket,
                deleted_socket,
                new_default_socket,
            ) = {
                let mut cfg = state.config.write().await;
                let prev_default = cfg.default_profile.clone();
                let prev_default_socket = prev_default
                    .as_deref()
                    .and_then(|d| cfg.profiles.get(d))
                    .map(|p| PathBuf::from(&p.socket_path));
                let deleted_socket = cfg
                    .profiles
                    .get(&name)
                    .map(|p| PathBuf::from(&p.socket_path));
                let mut next = cfg.clone();
                next.profiles.remove(&name);
                if next.default_profile.as_deref() == Some(name.as_str()) {
                    next.default_profile = sorted_first_profile(&next);
                }
                match save_config_blocking(cfg_path, next.clone()).await {
                    Ok(mtime) => {
                        let def = next.default_profile.clone();
                        let def_sock = def
                            .as_deref()
                            .and_then(|d| next.profiles.get(d))
                            .map(|p| PathBuf::from(&p.socket_path));
                        *cfg = next;
                        *state.last_config_mtime.lock().await = mtime;
                        super::poller::bump_config_gen();
                        (
                            def,
                            prev_default,
                            prev_default_socket,
                            deleted_socket,
                            def_sock,
                        )
                    }
                    Err(e) => {
                        emit(
                            ev_tx,
                            ctx,
                            UiEvent::Notice {
                                is_error: true,
                                text: format!("Failed deleting profile: {e:#}"),
                            },
                        );
                        return;
                    }
                }
            };
            {
                let mut active_sock = state.active_socket.write().await;
                if let Some(next_sock) = next_active_socket_on_delete(
                    &name,
                    deleted_socket.as_deref(),
                    prev_default.as_deref(),
                    prev_default_socket.as_deref(),
                    new_default_socket.as_deref(),
                    active_sock.as_path(),
                ) {
                    *active_sock = next_sock;
                }
            }

            let keyring_err = match get_or_connect_keyring(&state).await {
                Ok(kr) => kr.delete_all_profile_secrets(&name).await.err(),
                Err(e) => Some(e),
            };
            emit(
                ev_tx,
                ctx,
                UiEvent::ProfileDeleted {
                    name: name.clone(),
                    new_default,
                },
            );
            if let Some(e) = keyring_err {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!(
                            "Deleted profile '{name}', but failed clearing keyring secrets: {e:#}"
                        ),
                    },
                );
            }
        }

        UiCommand::SaveApps { apps } => {
            let cfg_path = state.config_path.read().await.clone();
            let mut cfg = state.config.write().await;
            let mut next = cfg.clone();
            next.saved_apps = apps;
            match save_config_blocking(cfg_path, next.clone()).await {
                Ok(mtime) => {
                    *cfg = next;
                    *state.last_config_mtime.lock().await = mtime;
                    super::poller::bump_config_gen();
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Saved favorite apps.".to_string(),
                        },
                    );
                }
                Err(e) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("Failed saving favorite apps: {e:#}"),
                    },
                ),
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
                ev_tx,
                ctx,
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
            let creds = match validate_and_resolve_credentials(
                &profile_name,
                &profile,
                override_password,
                override_wg_private_key,
                override_wg_preshared_key,
                &state,
            )
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::StatusUpdated {
                            status: None,
                            procs: Vec::new(),
                        },
                    );
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("{e:#}"),
                        },
                    );
                    return;
                }
            };

            let sock = PathBuf::from(&profile.socket_path);
            let res = if is_persistent_daemon_running(&sock).await {
                connect_via_daemon(&profile_name, &profile, creds, &state).await
            } else {
                connect_via_pkexec(
                    &profile_name,
                    &profile,
                    creds,
                    Arc::clone(&state),
                    ev_tx.clone(),
                    ctx.clone(),
                )
                .await
            };
            if let Err(e) = res {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::StatusUpdated {
                        status: None,
                        procs: Vec::new(),
                    },
                );
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
            }
        }

        UiCommand::SubmitOtp { code } => {
            let sock = state.active_socket.read().await.clone();
            let res = if is_persistent_daemon_running(&sock).await {
                let mut req = IpcRequest::SubmitOtp {
                    code: code.expose_secret().to_string(),
                };
                let r = send_ipc_checked(&sock, &req).await;
                zeroize_ipc_request(&mut req);
                r
            } else {
                submit_otp_to_bridge(&state, code).await
            };
            if let Err(e) = res {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
            }
        }

        UiCommand::CancelOtp => {
            let sock = state.active_socket.read().await.clone();
            let daemon_err = if is_persistent_daemon_running(&sock).await {
                send_ipc_checked(&sock, &IpcRequest::CancelAuth).await.err()
            } else {
                None
            };
            let killed_bridge = cancel_active_bridge(&state).await;
            if killed_bridge {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::StatusUpdated {
                        status: None,
                        procs: Vec::new(),
                    },
                );
            }
            if let Some(e) = daemon_err {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("Failed cancelling auth: {e:#}"),
                    },
                );
            }
        }

        UiCommand::ReconnectNow => {
            let sock = state.active_socket.read().await.clone();
            if let Err(e) = send_ipc_checked(&sock, &IpcRequest::ReconnectNow).await {
                emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                );
            }
        }

        UiCommand::Disconnect { socket_path } => {
            let res = if validate_ipc_socket_path(&socket_path).is_ok() {
                send_ipc_checked(&socket_path, &IpcRequest::Disconnect).await
            } else {
                validate_ipc_socket_path(&socket_path)
            };
            match res {
                Ok(()) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Disconnect signal sent.".to_string(),
                    },
                ),
                Err(e) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
            }
        }

        UiCommand::LaunchApp {
            socket_path,
            command,
        } => {
            let ev_bg = ev_tx.clone();
            let ctx_bg = ctx.clone();
            let launch_res = launch_monitored_app(
                &socket_path,
                command.clone(),
                &command,
                move |is_error, text| {
                    emit(&ev_bg, &ctx_bg, UiEvent::Notice { is_error, text });
                },
            );
            match launch_res {
                Ok(()) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: format!("Launched `{command}` in VPN cgroup."),
                    },
                ),
                Err(e) => emit(
                    ev_tx,
                    ctx,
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
        } => match send_ipc_checked(&socket_path, &IpcRequest::Attach { pid, tree }).await {
            Ok(()) => emit(
                ev_tx,
                ctx,
                UiEvent::Notice {
                    is_error: false,
                    text: format!("Attached PID {pid} to VPN cgroup."),
                },
            ),
            Err(e) => emit(
                ev_tx,
                ctx,
                UiEvent::Notice {
                    is_error: true,
                    text: format!("{e:#}"),
                },
            ),
        },

        UiCommand::DetachPid {
            socket_path,
            pid,
            tree,
        } => {
            let target_cgroup = tokio::task::spawn_blocking(|| {
                pid_cgroup_path(std::process::id()).unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            match send_ipc_checked(
                &socket_path,
                &IpcRequest::Detach {
                    pid,
                    tree,
                    target_cgroup,
                },
            )
            .await
            {
                Ok(()) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: format!("Detached PID {pid} from VPN cgroup."),
                    },
                ),
                Err(e) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
            }
        }

        UiCommand::RefreshUserProcesses => {
            let sock = state.active_socket.read().await.clone();
            let active_pids: Vec<u32> = if validate_ipc_socket_path(&sock).is_ok() {
                match send_ipc_request(&sock, &IpcRequest::ListProcs).await {
                    Ok(IpcResponse::Procs { procs: p }) => p.into_iter().map(|x| x.pid).collect(),
                    _ => Vec::new(),
                }
            } else {
                Vec::new()
            };
            let procs =
                tokio::task::spawn_blocking(move || list_attachable_user_processes(&active_pids))
                    .await
                    .unwrap_or_default();
            emit(ev_tx, ctx, UiEvent::UserProcesses(procs));
        }

        UiCommand::CleanupStale { profile } => {
            let res = match profile.validate() {
                Err(e) => Err(e),
                Ok(()) => {
                    let sock = PathBuf::from(&profile.socket_path);
                    if is_persistent_daemon_running(&sock).await {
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
                    }
                }
            };
            match res {
                Ok(()) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Cleaned up stale rusty-vpnclient kernel state.".to_string(),
                    },
                ),
                Err(e) => emit(
                    ev_tx,
                    ctx,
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
            match start_daemon_and_emit_state(&sock, ev_tx, ctx).await {
                Ok(()) => {
                    if let Ok(exe) = current_exe_sanitized() {
                        let _ = tokio::task::spawn_blocking(move || {
                            ensure_user_tray_started(&exe, Some(&cfg_path))
                        })
                        .await;
                    }
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: "Daemon started and ready.".to_string(),
                        },
                    );
                }
                Err(e) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("Failed starting daemon: {e:#}"),
                    },
                ),
            }
        }

        UiCommand::InstallDesktop => {
            let res = tokio::task::spawn_blocking(install_desktop_entry)
                .await
                .context("desktop install task panicked")
                .and_then(|r| r);
            match res {
                Ok((desktop_path, _icon_path)) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: format!("Installed desktop launcher: {}", desktop_path.display()),
                    },
                ),
                Err(e) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("Desktop install failed: {e:#}"),
                    },
                ),
            }
        }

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
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: false,
                        text: "Top-bar tray widget started (or already running).".to_string(),
                    },
                ),
                Err(e) => emit(
                    ev_tx,
                    ctx,
                    UiEvent::Notice {
                        is_error: true,
                        text: format!("{e:#}"),
                    },
                ),
            }
        }

        UiCommand::ToggleTrayAutostart(enable) => {
            let res = tokio::task::spawn_blocking(move || {
                if enable {
                    install_tray_autostart().map(|p| {
                        format!("Enabled top-bar widget login autostart ({}).", p.display())
                    })
                } else {
                    uninstall_tray_autostart()
                        .map(|_| "Disabled top-bar widget login autostart.".to_string())
                }
            })
            .await
            .context("autostart task panicked")
            .and_then(|r| r);
            match res {
                Ok(msg) => {
                    emit(ev_tx, ctx, UiEvent::TrayAutostartStatus(enable));
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::Notice {
                            is_error: false,
                            text: msg,
                        },
                    );
                }
                Err(e) => {
                    let current = tokio::task::spawn_blocking(is_tray_autostart_enabled)
                        .await
                        .unwrap_or(false);
                    emit(ev_tx, ctx, UiEvent::TrayAutostartStatus(current));
                    emit(
                        ev_tx,
                        ctx,
                        UiEvent::Notice {
                            is_error: true,
                            text: format!("Autostart update failed: {e:#}"),
                        },
                    );
                }
            }
        }

        UiCommand::CheckForUpdates | UiCommand::SelfUpdate { .. } | UiCommand::InstallDaemon => {
            unreachable!("dispatched as background tasks in run_command_actor")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_mutates_keyring_ignores_empty_save() {
        assert!(!action_mutates_keyring(&SecretAction::KeepExisting));
        assert!(!action_mutates_keyring(&SecretAction::Save(
            SecretString::from("")
        )));
        assert!(action_mutates_keyring(&SecretAction::Save(
            SecretString::from("pw")
        )));
        assert!(action_mutates_keyring(&SecretAction::Clear));
    }

    #[test]
    fn test_try_acquire_busy_flag_guards_and_releases() {
        let flag = Arc::new(AtomicBool::new(false));
        let g1 = try_acquire_busy_flag(&flag);
        assert!(g1.is_some());
        assert!(try_acquire_busy_flag(&flag).is_none());
        drop(g1);
        assert!(try_acquire_busy_flag(&flag).is_some());
    }

    #[test]
    fn test_active_socket_updates_on_save_and_delete() {
        let work_sock = Path::new("/run/rusty-vpnclient/work.sock");
        let work2_sock = Path::new("/run/rusty-vpnclient/work2.sock");
        let home_sock = Path::new("/run/rusty-vpnclient/home.sock");
        let shared = Path::new(DEFAULT_SOCKET_PATH);

        // First profile in empty config updates active_socket.
        assert!(should_update_active_socket_on_save(
            "work", None, true, None, None, shared
        ));
        // Saving a non-active profile preserves active_socket even if set_default is requested.
        assert!(!should_update_active_socket_on_save(
            "home",
            Some("work"),
            true,
            Some(home_sock),
            Some(work_sock),
            work_sock,
        ));
        // Saving a non-default profile sharing default's socket must not hijack active_socket.
        assert!(!should_update_active_socket_on_save(
            "home",
            Some("work"),
            false,
            Some(shared),
            Some(shared),
            shared,
        ));
        // Saving the active default profile updates active_socket.
        assert!(should_update_active_socket_on_save(
            "work",
            Some("work"),
            true,
            Some(work_sock),
            Some(work_sock),
            work_sock,
        ));
        // Saving a connected non-default profile with its own socket updates active_socket.
        assert!(should_update_active_socket_on_save(
            "home",
            Some("work"),
            false,
            Some(home_sock),
            Some(work_sock),
            home_sock,
        ));
        // Saving default while another profile is active leaves active_socket alone.
        assert!(!should_update_active_socket_on_save(
            "work",
            Some("work"),
            true,
            Some(work_sock),
            Some(work_sock),
            home_sock,
        ));
        let _ = work2_sock;

        // Deleting non-active profile preserves active_socket.
        assert_eq!(
            next_active_socket_on_delete(
                "home",
                Some(home_sock),
                Some("work"),
                Some(work_sock),
                Some(work_sock),
                work_sock,
            ),
            None
        );
        // Deleting active profile switches to new default socket.
        assert_eq!(
            next_active_socket_on_delete(
                "work",
                Some(work_sock),
                Some("work"),
                Some(work_sock),
                Some(home_sock),
                work_sock,
            ),
            Some(home_sock.to_path_buf())
        );
        // Deleting last active profile resets to DEFAULT_SOCKET_PATH.
        assert_eq!(
            next_active_socket_on_delete(
                "work",
                Some(work_sock),
                Some("work"),
                Some(work_sock),
                None,
                work_sock,
            ),
            Some(PathBuf::from(DEFAULT_SOCKET_PATH))
        );
    }
}
