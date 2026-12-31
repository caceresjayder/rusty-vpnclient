use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use ksni::TrayMethods;
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;
use tracing::{info, warn};

use crate::config::{
    load_config, save_config, AppConfig, VpnProvider, CURRENT_CONFIG_VERSION, DEFAULT_SOCKET_PATH,
};
use crate::ipc::{send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse, StatusInfo};
use crate::keyring::{SecretKind, SystemKeyring};
use crate::systemd::{
    is_daemon_service_active, is_daemon_unit_installed, start_installed_daemon_service,
    stop_installed_daemon_service,
};
use crate::ui::apps::{current_exe_sanitized, default_saved_apps, migrate_legacy_saved_apps};
use crate::ui::common::{
    launch_monitored_app, perform_self_update, resolve_system_bin, validate_ipc_socket_path,
    zeroize_ipc_request,
};
use crate::ui::desktop::{
    find_rusty_pids, install_tray_autostart, is_daemon_cmdline, is_tray_autostart_enabled,
    stop_user_app_processes_for_quit, uninstall_tray_autostart,
};
use crate::ui::tray::lock::acquire_single_instance_lock;
use crate::ui::tray::menu::{build_visual_snapshot, TrayAction, VpnTray};
use crate::updater::{check_for_updates, ElevationMethod};

const NOTIFY_SEND_CANDIDATES: &[&str] = &["/usr/bin/notify-send", "/bin/notify-send"];

fn try_load_config(path: &Path) -> Result<(AppConfig, Option<SystemTime>)> {
    if !path.exists() {
        return Ok((AppConfig::default(), None));
    }
    let mtime = fs::metadata(path).and_then(|m| m.modified()).ok();
    let mut cfg = load_config(path)?;
    if cfg.config_version < CURRENT_CONFIG_VERSION {
        let _ = migrate_legacy_saved_apps(&mut cfg.saved_apps);
        cfg.config_version = CURRENT_CONFIG_VERSION;
    }
    Ok((cfg, mtime))
}

fn reload_config_preserving(
    path: &Path,
    last_mtime: Option<SystemTime>,
    force_reload: bool,
) -> (Option<(AppConfig, Option<SystemTime>)>, Option<String>) {
    let current_mtime = fs::metadata(path).and_then(|m| m.modified()).ok();
    if !force_reload && current_mtime == last_mtime {
        return (None, None);
    }
    match try_load_config(path) {
        Ok(loaded) => (Some(loaded), None),
        Err(e) => {
            let msg = format!("Config error: {e:#}");
            warn!("failed reloading {}: {msg}", path.display());
            (None, Some(msg))
        }
    }
}

fn resolve_socket_for_tray(cfg: &AppConfig, override_sock: Option<&Path>) -> PathBuf {
    if let Some(p) = override_sock {
        return p.to_path_buf();
    }
    if let Some(ref def_name) = cfg.default_profile {
        if let Some(prof) = cfg.profiles.get(def_name) {
            if !prof.socket_path.trim().is_empty() {
                return PathBuf::from(&prof.socket_path);
            }
        }
    }
    if let Some(prof) = cfg.profiles.values().next() {
        if !prof.socket_path.trim().is_empty() {
            return PathBuf::from(&prof.socket_path);
        }
    }
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

fn active_socket_for_phase(
    cfg: &AppConfig,
    phase: Option<&ConnectionPhase>,
    override_sock: Option<&Path>,
) -> PathBuf {
    if let Some(p) = override_sock {
        return p.to_path_buf();
    }
    if let Some(
        ConnectionPhase::Connected(StatusInfo { profile_name, .. })
        | ConnectionPhase::Connecting { profile_name, .. }
        | ConnectionPhase::Reconnecting { profile_name, .. }
        | ConnectionPhase::OtpRequired { profile_name, .. }
        | ConnectionPhase::CertUntrusted { profile_name, .. },
    ) = phase
    {
        if let Some(prof) = cfg.profiles.get(profile_name) {
            if !prof.socket_path.trim().is_empty() {
                return PathBuf::from(&prof.socket_path);
            }
        }
    }
    resolve_socket_for_tray(cfg, override_sock)
}

fn spawn_ui_detached(config_path: &Path, profile: Option<&str>) {
    let Ok(exe) = current_exe_sanitized() else {
        return;
    };
    let mut cmd = TokioCommand::new(exe);
    cmd.arg("--config").arg(config_path);
    if let Some(p) = profile.filter(|s| !s.trim().is_empty()) {
        cmd.arg("--profile").arg(p);
    }
    cmd.arg("ui")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Ok(mut child) = cmd.spawn() {
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
    }
}

pub(crate) fn build_notify_send_args<'a>(summary: &'a str, body: &'a str) -> [&'a str; 7] {
    [
        "-a",
        "Rusty VPNClient",
        "-i",
        "rusty-vpnclient",
        "--",
        summary,
        body,
    ]
}

fn send_desktop_notification(summary: &str, body: &str) {
    let bin = resolve_system_bin(NOTIFY_SEND_CANDIDATES);
    if !Path::new(bin).exists() {
        return;
    }
    let args = build_notify_send_args(summary, body);
    if let Ok(mut child) = TokioCommand::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        tokio::spawn(async move {
            let _ = child.wait().await;
        });
    }
}

async fn poll_daemon_phase(socket_path: &Path) -> Option<ConnectionPhase> {
    if validate_ipc_socket_path(socket_path).is_err() {
        return None;
    }
    let req = IpcRequest::DaemonState;
    let fut = send_ipc_request(socket_path, &req);
    match tokio::time::timeout(Duration::from_secs(1), fut).await {
        Ok(Ok(IpcResponse::DaemonState(snap))) => Some(snap.phase),
        _ => None,
    }
}

fn spawn_background_poll(
    config_path: PathBuf,
    last_mtime: Option<SystemTime>,
    force_reload: bool,
    socket_path: PathBuf,
    tx: mpsc::UnboundedSender<TrayAction>,
) {
    tokio::spawn(async move {
        let ((new_cfg, cfg_err), daemon_installed, autostart_enabled) =
            tokio::task::spawn_blocking(move || {
                (
                    reload_config_preserving(&config_path, last_mtime, force_reload),
                    is_daemon_unit_installed(),
                    is_tray_autostart_enabled(),
                )
            })
            .await
            .unwrap_or(((None, None), false, false));

        let phase = poll_daemon_phase(&socket_path).await;
        let _ = tx.send(TrayAction::PollFinished {
            new_cfg,
            daemon_installed,
            autostart_enabled,
            phase,
        });
        if let Some(msg) = cfg_err {
            let _ = tx.send(TrayAction::ActionFinished {
                notice: Some(msg),
                refresh_phase: false,
            });
        }
    });
}

pub(crate) fn collect_shutdown_sockets(
    cfg: &AppConfig,
    phase: Option<&ConnectionPhase>,
    override_sock: Option<&Path>,
) -> Vec<PathBuf> {
    let mut sockets = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty()
            && validate_ipc_socket_path(&p).is_ok()
            && !sockets.contains(&p)
        {
            sockets.push(p);
        }
    };
    push_unique(active_socket_for_phase(cfg, phase, override_sock));
    push_unique(resolve_socket_for_tray(cfg, override_sock));
    push_unique(PathBuf::from(DEFAULT_SOCKET_PATH));
    for prof in cfg.profiles.values() {
        let s = prof.socket_path.trim();
        if !s.is_empty() {
            push_unique(PathBuf::from(s));
        }
    }
    sockets
}

async fn start_daemon_and_wait(socket_path: &Path) -> Result<()> {
    validate_ipc_socket_path(socket_path)?;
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
        if let Ok(Ok(IpcResponse::Pong { persistent: true })) = tokio::time::timeout(
            Duration::from_millis(500),
            send_ipc_request(socket_path, &IpcRequest::Ping),
        )
        .await
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!(
        "Daemon started, but control socket {} did not become ready within 3s",
        socket_path.display()
    )
}

async fn connect_profile_from_tray(
    profile_name: &str,
    cfg: &AppConfig,
    socket_override: Option<&Path>,
) -> Result<()> {
    let profile = cfg
        .profiles
        .get(profile_name)
        .cloned()
        .with_context(|| format!("Profile '{profile_name}' not found in config"))?;
    profile.validate()?;

    let sock = socket_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(&profile.socket_path));
    validate_ipc_socket_path(&sock)?;

    let ping = tokio::time::timeout(
        Duration::from_secs(1),
        send_ipc_request(&sock, &IpcRequest::Ping),
    )
    .await;
    if !matches!(ping, Ok(Ok(IpcResponse::Pong { persistent: true }))) {
        let installed = tokio::task::spawn_blocking(is_daemon_unit_installed)
            .await
            .unwrap_or(false);
        if installed {
            start_daemon_and_wait(&sock).await?;
        } else {
            bail!("Background daemon offline — run `sudo rusty-vpnclient install-daemon`");
        }
    }

    let kr = SystemKeyring::connect()
        .await
        .context("System Keyring unavailable — open Rusty VPNClient UI to connect")?;

    let (password, wg_private_key, wg_preshared_key) = if profile.provider == VpnProvider::WireGuard
    {
        let priv_key = kr
            .load_secret_zeroized(profile_name, SecretKind::WireGuardPrivateKey)
            .await?
            .with_context(|| format!("No saved WireGuard private key for '{profile_name}'"))?;
        let psk = kr
            .load_secret_zeroized(profile_name, SecretKind::WireGuardPresharedKey)
            .await
            .ok()
            .flatten();
        (None, Some(priv_key), psk)
    } else {
        let pw = kr
            .load_secret_zeroized(profile_name, SecretKind::Password)
            .await?
            .with_context(|| format!("No saved keyring password for '{profile_name}'"))?;
        (Some(pw), None, None)
    };

    let mut req = IpcRequest::Connect {
        profile_name: profile_name.to_string(),
        profile: Box::new(profile.clone()),
        password: password.as_ref().map(|s| s.expose_secret().to_string()),
        otp: None,
        cookie: None,
        wg_private_key: wg_private_key
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        wg_preshared_key: wg_preshared_key
            .as_ref()
            .map(|s| s.expose_secret().to_string()),
        auto_reconnect: profile.auto_reconnect,
    };
    let resp = send_ipc_request(&sock, &req).await;
    zeroize_ipc_request(&mut req);
    match resp? {
        IpcResponse::Ok => Ok(()),
        IpcResponse::Error { message } => bail!("{message}"),
        other => bail!("unexpected daemon response: {other:?}"),
    }
}

/// Runs the standalone Ubuntu GNOME / StatusNotifierItem top-bar widget.
pub async fn run_tray(config_path: PathBuf, socket_override: Option<PathBuf>) -> Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        bail!(
            "`rusty-vpnclient tray` must run as your normal desktop user (without `sudo`) so it can connect to GNOME Shell and your System Keyring"
        );
    }

    let Some(_lock_file) = acquire_single_instance_lock()? else {
        info!("rusty-vpnclient tray is already running.");
        return Ok(());
    };

    let cfg_path_init = config_path.clone();
    let (init_cfg_res, mut autostart_enabled, mut daemon_installed, cached_defaults) =
        tokio::task::spawn_blocking(move || {
            (
                try_load_config(&cfg_path_init),
                is_tray_autostart_enabled(),
                is_daemon_unit_installed(),
                default_saved_apps(),
            )
        })
        .await
        .context("tray startup task panicked")?;

    let ((mut cfg, mut last_mtime), mut last_notice) = match init_cfg_res {
        Ok(loaded) => (loaded, None),
        Err(e) => {
            let msg = format!("Config error: {e:#}");
            warn!("failed loading {}: {msg}", config_path.display());
            send_desktop_notification("Rusty VPNClient", &msg);
            ((AppConfig::default(), None), Some(msg))
        }
    };

    let initial_sock = resolve_socket_for_tray(&cfg, socket_override.as_deref());
    let mut last_phase = poll_daemon_phase(&initial_sock).await;
    let mut update_available: Option<String> = None;
    let mut update_busy = false;
    let mut poll_in_flight = false;
    let mut update_task: Option<tokio::task::JoinHandle<()>> = None;

    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<TrayAction>();
    let action_tx_loop = action_tx.clone();
    let mut initial_tray = VpnTray::new(
        cfg.clone(),
        cached_defaults.clone(),
        autostart_enabled,
        action_tx,
    );
    initial_tray.phase = last_phase.clone();
    initial_tray.daemon_installed = daemon_installed;
    initial_tray.last_notice = last_notice.clone();
    let mut last_visual = build_visual_snapshot(
        &cfg,
        &cached_defaults,
        last_phase.as_ref(),
        daemon_installed,
        autostart_enabled,
        last_notice.as_deref(),
        update_available.as_deref(),
        update_busy,
    );

    let handle = initial_tray
        .assume_sni_available(true)
        .spawn()
        .await
        .context("failed starting StatusNotifierItem top-bar indicator")?;

    info!(
        "Rusty VPNClient GNOME top-bar widget started (config: {})",
        config_path.display()
    );

    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut poll_interval = tokio::time::interval(Duration::from_millis(1500));
    poll_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last_prompt_key: Option<String> = None;
    let mut full_shutdown = false;

    loop {
        let mut should_quit = false;

        tokio::select! {
            _ = sigint.recv() => {
                info!("rusty-vpnclient tray received SIGINT; exiting.");
                should_quit = true;
            }
            _ = sigterm.recv() => {
                info!("rusty-vpnclient tray received SIGTERM; exiting.");
                should_quit = true;
            }
            _ = poll_interval.tick() => {
                if !poll_in_flight {
                    poll_in_flight = true;
                    let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                    spawn_background_poll(
                        config_path.clone(),
                        last_mtime,
                        false,
                        sock,
                        action_tx_loop.clone(),
                    );
                }
            }
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                match action {
                    TrayAction::ReloadConfig => {
                        if !poll_in_flight {
                            poll_in_flight = true;
                            let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                            spawn_background_poll(
                                config_path.clone(),
                                last_mtime,
                                true,
                                sock,
                                action_tx_loop.clone(),
                            );
                        }
                    }
                    TrayAction::PollFinished {
                        new_cfg,
                        daemon_installed: installed,
                        autostart_enabled: autostart,
                        phase,
                    } => {
                        poll_in_flight = false;
                        if let Some((c, mt)) = new_cfg {
                            cfg = c;
                            last_mtime = mt;
                            if last_notice
                                .as_deref()
                                .is_some_and(|n| n.starts_with("Config error:"))
                            {
                                last_notice = None;
                            }
                        }
                        daemon_installed = installed;
                        autostart_enabled = autostart;
                        last_phase = phase;
                        if matches!(last_phase, Some(ConnectionPhase::Connected(_)))
                            && !last_notice
                                .as_deref()
                                .is_some_and(|n| n.starts_with("Config error:"))
                        {
                            last_notice = None;
                        }
                    }
                    TrayAction::StartDaemon => {
                        last_notice = Some("Starting background daemon...".to_string());
                        let sock = active_socket_for_phase(
                            &cfg,
                            last_phase.as_ref(),
                            socket_override.as_deref(),
                        );
                        let tx = action_tx_loop.clone();
                        tokio::spawn(async move {
                            let notice = match start_daemon_and_wait(&sock).await {
                                Ok(()) => None,
                                Err(e) => {
                                    let msg = format!("{e:#}");
                                    warn!("tray start-daemon failed: {msg}");
                                    send_desktop_notification("Rusty VPNClient", &msg);
                                    Some(msg)
                                }
                            };
                            let _ = tx.send(TrayAction::ActionFinished {
                                notice,
                                refresh_phase: true,
                            });
                        });
                    }
                    TrayAction::ConnectProfile(name) => {
                        last_notice = None;
                        let cfg_path = config_path.clone();
                        let sock_ov = socket_override.clone();
                        let tx = action_tx_loop.clone();
                        tokio::spawn(async move {
                            let cfg_path_err = cfg_path.clone();
                            let load_res = tokio::task::spawn_blocking(move || {
                                try_load_config(&cfg_path)
                            })
                            .await
                            .unwrap_or_else(|e| Err(anyhow::anyhow!("config load task panicked: {e}")));
                            let (new_cfg, new_mtime) = match load_res {
                                Ok(loaded) => loaded,
                                Err(e) => {
                                    let msg = format!("Config error: {e:#}");
                                    warn!("tray connect aborted due to {}: {msg}", cfg_path_err.display());
                                    send_desktop_notification("Rusty VPNClient", &msg);
                                    let _ = tx.send(TrayAction::ActionFinished {
                                        notice: Some(msg),
                                        refresh_phase: false,
                                    });
                                    return;
                                }
                            };
                            let notice = match connect_profile_from_tray(
                                &name,
                                &new_cfg,
                                sock_ov.as_deref(),
                            )
                            .await
                            {
                                Ok(()) => None,
                                Err(e) => {
                                    let msg = format!("{e:#}");
                                    warn!("tray connect failed: {msg}");
                                    send_desktop_notification("Rusty VPNClient", &msg);
                                    Some(msg)
                                }
                            };
                            let _ = tx.send(TrayAction::ConfigToggled {
                                cfg: new_cfg,
                                mtime: new_mtime,
                                notice,
                                reconnect_profile: None,
                            });
                        });
                    }
                    TrayAction::Disconnect => {
                        last_notice = None;
                        let sock = active_socket_for_phase(
                            &cfg,
                            last_phase.as_ref(),
                            socket_override.as_deref(),
                        );
                        let tx = action_tx_loop.clone();
                        tokio::spawn(async move {
                            let notice = if validate_ipc_socket_path(&sock).is_ok() {
                                match send_ipc_request(&sock, &IpcRequest::Disconnect).await {
                                    Ok(IpcResponse::Ok) => None,
                                    Ok(IpcResponse::Error { message }) => Some(message),
                                    Err(e) => Some(format!("{e:#}")),
                                    _ => None,
                                }
                            } else {
                                Some("Invalid control socket path".to_string())
                            };
                            let _ = tx.send(TrayAction::ActionFinished {
                                notice,
                                refresh_phase: true,
                            });
                        });
                    }
                    TrayAction::ReconnectNow => {
                        let sock = active_socket_for_phase(
                            &cfg,
                            last_phase.as_ref(),
                            socket_override.as_deref(),
                        );
                        let tx = action_tx_loop.clone();
                        tokio::spawn(async move {
                            if validate_ipc_socket_path(&sock).is_ok() {
                                let _ = send_ipc_request(&sock, &IpcRequest::ReconnectNow).await;
                            }
                            let _ = tx.send(TrayAction::ActionFinished {
                                notice: None,
                                refresh_phase: true,
                            });
                        });
                    }
                    TrayAction::LaunchApp { name, command } => {
                        let sock = active_socket_for_phase(
                            &cfg,
                            last_phase.as_ref(),
                            socket_override.as_deref(),
                        );
                        let label_ok = name.clone();
                        match launch_monitored_app(&sock, name, &command, move |is_err, msg| {
                            if is_err {
                                warn!("{msg}");
                            }
                            send_desktop_notification("Rusty VPNClient", &msg);
                        }) {
                            Ok(()) => {}
                            Err(e) => {
                                let msg = format!("Failed launching {label_ok}: {e:#}");
                                warn!("{msg}");
                                send_desktop_notification("Rusty VPNClient", &msg);
                                last_notice = Some(msg);
                            }
                        }
                    }
                    TrayAction::OpenUi { profile } => {
                        spawn_ui_detached(&config_path, profile.as_deref());
                    }
                    TrayAction::ToggleAutostart(enable) => {
                        let tx = action_tx_loop.clone();
                        tokio::task::spawn_blocking(move || {
                            let res = if enable {
                                install_tray_autostart()
                                    .map(|_| "Login autostart enabled".to_string())
                            } else {
                                uninstall_tray_autostart()
                                    .map(|_| "Login autostart disabled".to_string())
                            };
                            let (enabled, notice) = match res {
                                Ok(msg) => (enable, msg),
                                Err(e) => (is_tray_autostart_enabled(), format!("Autostart error: {e:#}")),
                            };
                            let _ = tx.send(TrayAction::AutostartUpdated { enabled, notice });
                        });
                    }
                    TrayAction::AutostartUpdated { enabled, notice } => {
                        autostart_enabled = enabled;
                        last_notice = Some(notice);
                    }
                    TrayAction::ToggleRouteAllHost(enable) => {
                        let cfg_path = config_path.clone();
                        let active_name = match &last_phase {
                            Some(ConnectionPhase::Connected(s)) => Some(s.profile_name.clone()),
                            Some(ConnectionPhase::Connecting { profile_name, .. })
                            | Some(ConnectionPhase::Reconnecting { profile_name, .. }) => {
                                Some(profile_name.clone())
                            }
                            _ => None,
                        };
                        let is_busy = matches!(
                            last_phase,
                            Some(ConnectionPhase::Connected(_))
                                | Some(ConnectionPhase::Connecting { .. })
                                | Some(ConnectionPhase::Reconnecting { .. })
                        );
                        let tx = action_tx_loop.clone();
                        tokio::task::spawn_blocking(move || {
                            let (mut new_cfg, mut new_mtime) = match try_load_config(&cfg_path) {
                                Ok(loaded) => loaded,
                                Err(e) => {
                                    let msg = format!("Config error: {e:#}");
                                    warn!("tray toggle aborted due to {}: {msg}", cfg_path.display());
                                    send_desktop_notification("Rusty VPNClient", &msg);
                                    let _ = tx.send(TrayAction::ActionFinished {
                                        notice: Some(msg),
                                        refresh_phase: false,
                                    });
                                    return;
                                }
                            };
                            let mut sorted_names: Vec<String> =
                                new_cfg.profiles.keys().cloned().collect();
                            sorted_names.sort();
                            let target_name = active_name
                                .filter(|n| new_cfg.profiles.contains_key(n.as_str()))
                                .or_else(|| {
                                    new_cfg
                                        .default_profile
                                        .clone()
                                        .filter(|n| new_cfg.profiles.contains_key(n.as_str()))
                                })
                                .or_else(|| sorted_names.into_iter().next());

                            let mut notice = None;
                            let mut reconnect_profile = None;
                            if let Some(name) = target_name {
                                if let Some(prof) = new_cfg.profiles.get_mut(&name) {
                                    prof.route_all_host = enable;
                                }
                                if let Err(e) = save_config(&cfg_path, &new_cfg) {
                                    notice = Some(format!("Failed saving config: {e:#}"));
                                } else {
                                    new_mtime =
                                        fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
                                    if is_busy {
                                        reconnect_profile = Some(name);
                                    } else {
                                        notice = Some(if enable {
                                            format!("{name}: Entire PC routing enabled")
                                        } else {
                                            format!("{name}: Selected apps only")
                                        });
                                    }
                                }
                            }
                            let _ = tx.send(TrayAction::ConfigToggled {
                                cfg: new_cfg,
                                mtime: new_mtime,
                                notice,
                                reconnect_profile,
                            });
                        });
                    }
                    TrayAction::ConfigToggled {
                        cfg: new_cfg,
                        mtime,
                        notice,
                        reconnect_profile,
                    } => {
                        cfg = new_cfg;
                        last_mtime = mtime;
                        if let Some(msg) = notice {
                            last_notice = Some(msg);
                        }
                        if let Some(name) = reconnect_profile {
                            last_notice = None;
                            let cfg_c = cfg.clone();
                            let sock_ov = socket_override.clone();
                            let tx = action_tx_loop.clone();
                            tokio::spawn(async move {
                                let notice = match connect_profile_from_tray(
                                    &name,
                                    &cfg_c,
                                    sock_ov.as_deref(),
                                )
                                .await
                                {
                                    Ok(()) => None,
                                    Err(e) => {
                                        let msg = format!("{e:#}");
                                        warn!("tray reconnect with updated scope failed: {msg}");
                                        send_desktop_notification("Rusty VPNClient", &msg);
                                        Some(msg)
                                    }
                                };
                                let _ = tx.send(TrayAction::ActionFinished {
                                    notice,
                                    refresh_phase: true,
                                });
                            });
                        } else if !poll_in_flight {
                            poll_in_flight = true;
                            let sock = active_socket_for_phase(
                                &cfg,
                                last_phase.as_ref(),
                                socket_override.as_deref(),
                            );
                            spawn_background_poll(
                                config_path.clone(),
                                last_mtime,
                                false,
                                sock,
                                action_tx_loop.clone(),
                            );
                        }
                    }
                    TrayAction::CheckForUpdates => {
                        if !update_busy {
                            update_busy = true;
                            last_notice = Some("Checking for updates...".to_string());
                            let tx = action_tx_loop.clone();
                            tokio::spawn(async move {
                                let res = check_for_updates().await.map_err(|e| format!("{e:#}"));
                                let _ = tx.send(TrayAction::UpdateCheckFinished(res));
                            });
                        }
                    }
                    TrayAction::InstallUpdate(tag) => {
                        if !update_busy {
                            update_busy = true;
                            last_notice = Some(format!("Downloading & verifying {tag}..."));
                            let tx = action_tx_loop.clone();
                            update_task = Some(tokio::spawn(async move {
                                let res =
                                    perform_self_update(&tag, ElevationMethod::Pkexec, |_| {})
                                        .await
                                        .map_err(|e| format!("{e:#}"));
                                let _ = tx.send(TrayAction::UpdateInstallFinished(res));
                            }));
                        }
                    }
                    TrayAction::UpdateCheckFinished(res) => {
                        update_busy = false;
                        match res {
                            Ok(info) => {
                                if info.update_available {
                                    let msg = format!(
                                        "Update available: v{} -> v{}",
                                        info.current_version, info.latest_version
                                    );
                                    update_available = Some(info.latest_tag);
                                    send_desktop_notification("Rusty VPNClient", &msg);
                                    last_notice = Some(msg);
                                } else {
                                    let msg = format!("Up to date (v{})", info.current_version);
                                    update_available = None;
                                    send_desktop_notification("Rusty VPNClient", &msg);
                                    last_notice = Some(msg);
                                }
                            }
                            Err(msg) => {
                                let text = format!("Update check failed: {msg}");
                                send_desktop_notification("Rusty VPNClient", &text);
                                last_notice = Some(text);
                            }
                        }
                    }
                    TrayAction::UpdateInstallFinished(res) => {
                        update_busy = false;
                        update_task = None;
                        match res {
                            Ok(outcome) => {
                                update_available = None;
                                let msg = format!(
                                    "Updated to v{} (SHA-256 verified)",
                                    outcome.to_version
                                );
                                send_desktop_notification("Rusty VPNClient", &msg);
                                last_notice = Some(msg);
                            }
                            Err(msg) => {
                                let text = format!("Update failed: {msg}");
                                send_desktop_notification("Rusty VPNClient", &text);
                                last_notice = Some(text);
                            }
                        }
                    }
                    TrayAction::ActionFinished {
                        notice,
                        refresh_phase,
                    } => {
                        if let Some(msg) = notice {
                            last_notice = Some(msg);
                        }
                        if refresh_phase && !poll_in_flight {
                            poll_in_flight = true;
                            let sock = active_socket_for_phase(
                                &cfg,
                                last_phase.as_ref(),
                                socket_override.as_deref(),
                            );
                            spawn_background_poll(
                                config_path.clone(),
                                last_mtime,
                                false,
                                sock,
                                action_tx_loop.clone(),
                            );
                        }
                    }
                    TrayAction::Quit => {
                        full_shutdown = true;
                        should_quit = true;
                    }
                }
            }
        }

        if should_quit {
            break;
        }

        let challenge_key = match &last_phase {
            Some(ConnectionPhase::OtpRequired {
                profile_name,
                prompt,
                ..
            }) => Some((
                format!("otp:{profile_name}:{prompt}"),
                Some(profile_name.clone()),
            )),
            Some(ConnectionPhase::CertUntrusted {
                profile_name,
                fingerprint,
                ..
            }) => Some((
                format!("cert:{profile_name}:{fingerprint}"),
                Some(profile_name.clone()),
            )),
            _ => None,
        };
        match challenge_key {
            Some((key, prof)) => {
                if last_prompt_key.as_deref() != Some(key.as_str()) {
                    last_prompt_key = Some(key);
                    spawn_ui_detached(&config_path, prof.as_deref());
                }
            }
            None => {
                last_prompt_key = None;
            }
        }

        let next_visual = build_visual_snapshot(
            &cfg,
            &cached_defaults,
            last_phase.as_ref(),
            daemon_installed,
            autostart_enabled,
            last_notice.as_deref(),
            update_available.as_deref(),
            update_busy,
        );
        if next_visual != last_visual {
            let cfg_snap = cfg.clone();
            let phase_snap = last_phase.clone();
            let notice_snap = last_notice.clone();
            let update_avail_snap = update_available.clone();
            let updated = handle
                .update(|tray: &mut VpnTray| {
                    tray.config = cfg_snap;
                    tray.phase = phase_snap;
                    tray.daemon_installed = daemon_installed;
                    tray.autostart_enabled = autostart_enabled;
                    tray.last_notice = notice_snap;
                    tray.update_available = update_avail_snap;
                    tray.update_busy = update_busy;
                })
                .await;
            if updated.is_none() {
                break;
            }
            last_visual = next_visual;
        }
    }

    // Do not abort an in-flight self-update mid-install.
    if let Some(task) = update_task.take() {
        let _ = handle
            .update(|tray: &mut VpnTray| {
                tray.last_notice = Some("Waiting for update installation to finish...".to_string());
            })
            .await;
        let _ = task.await;
    }

    if full_shutdown {
        info!("Quitting Rusty VPNClient from tray; stopping app processes and daemon...");
        let _ = handle
            .update(|tray: &mut VpnTray| {
                tray.last_notice = Some("Stopping Rusty VPNClient...".to_string());
            })
            .await;

        let uid = unsafe { libc::getuid() };
        let _ = tokio::task::spawn_blocking(move || stop_user_app_processes_for_quit(uid)).await;

        let sockets =
            collect_shutdown_sockets(&cfg, last_phase.as_ref(), socket_override.as_deref());
        // Probe all configured sockets concurrently with a bounded timeout instead of 4s*N sequentially.
        let mut shutdown_set = JoinSet::new();
        for sock in sockets.clone() {
            if sock.exists() {
                shutdown_set.spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        send_ipc_request(&sock, &IpcRequest::Shutdown),
                    )
                    .await;
                });
            }
        }
        while shutdown_set.join_next().await.is_some() {}

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            let mut ping_set = JoinSet::new();
            for sock in sockets.clone() {
                if sock.exists() {
                    ping_set.spawn(async move {
                        matches!(
                            tokio::time::timeout(
                                Duration::from_millis(250),
                                send_ipc_request(&sock, &IpcRequest::Ping),
                            )
                            .await,
                            Ok(Ok(IpcResponse::Pong { .. }))
                        )
                    });
                }
            }
            let mut any_pong = false;
            while let Some(res) = ping_set.join_next().await {
                if matches!(res, Ok(true)) {
                    any_pong = true;
                }
            }
            let (svc_active, daemon_pids) = tokio::task::spawn_blocking(|| {
                (
                    is_daemon_service_active(),
                    find_rusty_pids(None, is_daemon_cmdline),
                )
            })
            .await
            .unwrap_or((false, Vec::new()));
            if !any_pong && !svc_active && daemon_pids.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let still_active = tokio::task::spawn_blocking(is_daemon_service_active)
            .await
            .unwrap_or(false);
        if still_active {
            let _ = tokio::time::timeout(
                Duration::from_secs(6),
                tokio::task::spawn_blocking(|| stop_installed_daemon_service(false)),
            )
            .await;
            let stop_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < stop_deadline {
                if !tokio::task::spawn_blocking(is_daemon_service_active)
                    .await
                    .unwrap_or(false)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    handle.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::ProfileConfig;

    #[test]
    fn test_build_notify_send_args_has_terminator() {
        let args = build_notify_send_args("-urgent", "--bad-flag");
        assert_eq!(
            args,
            [
                "-a",
                "Rusty VPNClient",
                "-i",
                "rusty-vpnclient",
                "--",
                "-urgent",
                "--bad-flag",
            ]
        );
    }

    #[test]
    fn test_collect_shutdown_sockets_deduplicates_and_validates() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "a".to_string(),
            ProfileConfig {
                socket_path: DEFAULT_SOCKET_PATH.into(),
                ..Default::default()
            },
        );
        profiles.insert(
            "b".to_string(),
            ProfileConfig {
                socket_path: "/run/rusty-vpnclient/custom.sock".into(),
                ..Default::default()
            },
        );
        profiles.insert(
            "bad".to_string(),
            ProfileConfig {
                socket_path: "../relative.sock".into(),
                ..Default::default()
            },
        );
        let cfg = AppConfig {
            default_profile: Some("a".into()),
            profiles,
            ..Default::default()
        };
        let socks = collect_shutdown_sockets(&cfg, None, None);
        assert_eq!(socks.len(), 2);
        assert!(socks.contains(&PathBuf::from(DEFAULT_SOCKET_PATH)));
        assert!(socks.contains(&PathBuf::from("/run/rusty-vpnclient/custom.sock")));
    }

    #[test]
    fn test_reload_config_preserving_keeps_last_good_on_parse_error() {
        let tmp = crate::ui::common::tests::TestTempDir::new("tray-cfg-err");
        let cfg_path = tmp.0.join("config.toml");

        // Missing file returns empty default cleanly.
        let (missing_cfg, missing_err) = reload_config_preserving(&cfg_path, None, true);
        assert!(missing_cfg.is_some());
        assert!(missing_err.is_none());

        // Corrupt TOML returns None (preserving caller's last good config) and surfaces error.
        fs::write(&cfg_path, "this is not valid = [toml").unwrap();
        let (bad_cfg, bad_err) = reload_config_preserving(&cfg_path, None, true);
        assert!(bad_cfg.is_none());
        assert!(bad_err
            .as_deref()
            .is_some_and(|e| e.starts_with("Config error:")));

        // Fixing the file reloads cleanly.
        save_config(&cfg_path, &AppConfig::default()).unwrap();
        let (good_cfg, good_err) = reload_config_preserving(&cfg_path, None, true);
        assert!(good_cfg.is_some());
        assert!(good_err.is_none());
        assert_eq!(good_cfg.unwrap().0.config_version, CURRENT_CONFIG_VERSION);
    }
}
