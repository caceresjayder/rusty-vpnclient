use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime};

use anyhow::{bail, Context, Result};
use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
use ksni::{Category, Icon, OfflineReason, Status, ToolTip, Tray, TrayMethods};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::config::{load_config, save_config, AppConfig, VpnProvider, DEFAULT_SOCKET_PATH};
use crate::ipc::{send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse, StatusInfo};
use crate::keyring::{SecretKind, SystemKeyring};
use crate::systemd::{
    is_daemon_service_active, is_daemon_unit_installed, start_installed_daemon_service,
    stop_installed_daemon_service,
};
use crate::ui::apps::{
    command_exists_in_path, current_exe_sanitized, default_saved_apps,
    is_likely_long_lived_gui_app, migrate_legacy_saved_apps, split_command_line,
    unwrap_command_prefixes,
};
use crate::ui::desktop::{
    find_rusty_pids, install_tray_autostart, is_daemon_cmdline, is_tray_autostart_enabled,
    stop_user_app_processes_for_quit, uninstall_tray_autostart,
};
use crate::updater::{
    apply_staged_with_privilege, check_for_updates, default_target_user_ids, detect_install_method,
    stage_update, ArchTarget, ElevationMethod, UpdateCheckResult, UpdateOutcome, UpdaterEndpoints,
    CURRENT_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    Disconnected,
    Connecting,
    Connected,
    Attention,
}

#[derive(Debug, Clone)]
pub enum TrayAction {
    StartDaemon,
    ConnectProfile(String),
    Disconnect,
    ReconnectNow,
    LaunchApp {
        name: String,
        command: String,
    },
    OpenUi {
        profile: Option<String>,
    },
    ToggleAutostart(bool),
    ToggleRouteAllHost(bool),
    ReloadConfig,
    CheckForUpdates,
    InstallUpdate(String),
    UpdateCheckFinished(std::result::Result<UpdateCheckResult, String>),
    UpdateInstallFinished(std::result::Result<UpdateOutcome, String>),
    ActionFinished {
        notice: Option<String>,
        refresh_phase: bool,
    },
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrayPhaseKey {
    Offline,
    Idle,
    Connecting {
        profile_name: String,
        gateway: String,
    },
    OtpRequired {
        profile_name: String,
        prompt: String,
    },
    CertUntrusted {
        profile_name: String,
        fingerprint: String,
    },
    Reconnecting {
        profile_name: String,
        attempt: u32,
        next_retry_secs: u64,
    },
    Connected {
        profile_name: String,
        gateway: String,
        iface: String,
        local_ip: String,
        route_all_host: bool,
        proc_count: usize,
    },
    Error {
        profile_name: String,
        message: String,
    },
}

impl TrayPhaseKey {
    fn from_phase(phase: Option<&ConnectionPhase>) -> Self {
        match phase {
            None => Self::Offline,
            Some(ConnectionPhase::Idle) => Self::Idle,
            Some(ConnectionPhase::Connecting {
                profile_name,
                gateway,
            }) => Self::Connecting {
                profile_name: profile_name.clone(),
                gateway: gateway.clone(),
            },
            Some(ConnectionPhase::OtpRequired {
                profile_name,
                prompt,
                ..
            }) => Self::OtpRequired {
                profile_name: profile_name.clone(),
                prompt: prompt.clone(),
            },
            Some(ConnectionPhase::CertUntrusted {
                profile_name,
                fingerprint,
                ..
            }) => Self::CertUntrusted {
                profile_name: profile_name.clone(),
                fingerprint: fingerprint.clone(),
            },
            Some(ConnectionPhase::Reconnecting {
                profile_name,
                attempt,
                next_retry_secs,
                ..
            }) => Self::Reconnecting {
                profile_name: profile_name.clone(),
                attempt: *attempt,
                next_retry_secs: *next_retry_secs,
            },
            Some(ConnectionPhase::Connected(s)) => Self::Connected {
                profile_name: s.profile_name.clone(),
                gateway: s.gateway.clone(),
                iface: s.iface.clone(),
                local_ip: s.local_ip.clone(),
                route_all_host: s.route_all_host,
                proc_count: s.proc_count,
            },
            Some(ConnectionPhase::Error {
                profile_name,
                message,
            }) => Self::Error {
                profile_name: profile_name.clone(),
                message: message.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrayVisualSnapshot {
    phase: TrayPhaseKey,
    daemon_installed: bool,
    profile_modes: Vec<(String, VpnProvider, Option<String>, bool)>,
    saved_apps: Vec<(String, String)>,
    autostart_enabled: bool,
    last_notice: Option<String>,
    default_profile: Option<String>,
    update_available: Option<String>,
    update_busy: bool,
}

fn effective_saved_apps_for(cfg: &AppConfig) -> Vec<(String, String)> {
    let apps = if cfg.saved_apps.is_empty() {
        default_saved_apps()
    } else {
        cfg.saved_apps.clone()
    };
    apps.into_iter().map(|a| (a.name, a.command)).collect()
}

fn build_visual_snapshot(
    cfg: &AppConfig,
    phase: Option<&ConnectionPhase>,
    daemon_installed: bool,
    autostart_enabled: bool,
    last_notice: Option<&str>,
    update_available: Option<&str>,
    update_busy: bool,
) -> TrayVisualSnapshot {
    let mut profile_modes: Vec<(String, VpnProvider, Option<String>, bool)> = cfg
        .profiles
        .iter()
        .map(|(k, p)| (k.clone(), p.provider, p.host.clone(), p.route_all_host))
        .collect();
    profile_modes.sort_by(|a, b| a.0.cmp(&b.0));
    TrayVisualSnapshot {
        phase: TrayPhaseKey::from_phase(phase),
        daemon_installed,
        profile_modes,
        saved_apps: effective_saved_apps_for(cfg),
        autostart_enabled,
        last_notice: last_notice.map(ToString::to_string),
        default_profile: cfg.default_profile.clone(),
        update_available: update_available.map(ToString::to_string),
        update_busy,
    }
}

/// Escapes underscores for `com.canonical.dbusmenu` so literal `_` characters are preserved
/// instead of being stripped as access-key mnemonics.
pub fn escape_dbusmenu_label(s: &str) -> String {
    s.replace('_', "__")
}

#[derive(Debug)]
pub struct VpnTray {
    pub config: AppConfig,
    pub phase: Option<ConnectionPhase>,
    pub daemon_installed: bool,
    pub autostart_enabled: bool,
    pub last_notice: Option<String>,
    pub update_available: Option<String>,
    pub update_busy: bool,
    action_tx: mpsc::UnboundedSender<TrayAction>,
    icons_disconnected: Vec<Icon>,
    icons_connecting: Vec<Icon>,
    icons_connected: Vec<Icon>,
    icons_attention: Vec<Icon>,
}

impl VpnTray {
    pub fn new(
        config: AppConfig,
        autostart_enabled: bool,
        action_tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Self {
        Self {
            config,
            phase: None,
            daemon_installed: is_daemon_unit_installed(),
            autostart_enabled,
            last_notice: None,
            update_available: None,
            update_busy: false,
            action_tx,
            icons_disconnected: vec![
                render_tray_icon(24, TrayIconState::Disconnected),
                render_tray_icon(48, TrayIconState::Disconnected),
            ],
            icons_connecting: vec![
                render_tray_icon(24, TrayIconState::Connecting),
                render_tray_icon(48, TrayIconState::Connecting),
            ],
            icons_connected: vec![
                render_tray_icon(24, TrayIconState::Connected),
                render_tray_icon(48, TrayIconState::Connected),
            ],
            icons_attention: vec![
                render_tray_icon(24, TrayIconState::Attention),
                render_tray_icon(48, TrayIconState::Attention),
            ],
        }
    }

    fn icon_state(&self) -> TrayIconState {
        match &self.phase {
            Some(ConnectionPhase::Connected(_)) => TrayIconState::Connected,
            Some(ConnectionPhase::Connecting { .. })
            | Some(ConnectionPhase::Reconnecting { .. }) => TrayIconState::Connecting,
            None
            | Some(ConnectionPhase::OtpRequired { .. })
            | Some(ConnectionPhase::CertUntrusted { .. })
            | Some(ConnectionPhase::Error { .. }) => TrayIconState::Attention,
            Some(ConnectionPhase::Idle) => TrayIconState::Disconnected,
        }
    }

    fn active_profile_name(&self) -> Option<String> {
        match &self.phase {
            Some(ConnectionPhase::Connected(s)) => {
                if !s.profile_name.trim().is_empty() {
                    Some(s.profile_name.clone())
                } else {
                    self.config.default_profile.clone()
                }
            }
            Some(ConnectionPhase::Connecting { profile_name, .. })
            | Some(ConnectionPhase::Reconnecting { profile_name, .. })
            | Some(ConnectionPhase::OtpRequired { profile_name, .. })
            | Some(ConnectionPhase::CertUntrusted { profile_name, .. }) => {
                Some(profile_name.clone())
            }
            _ => None,
        }
    }

    fn effective_saved_apps(&self) -> Vec<(String, String)> {
        effective_saved_apps_for(&self.config)
    }

    fn status_summary(&self) -> (String, bool) {
        match &self.phase {
            None => {
                if self.daemon_installed {
                    ("Daemon offline — Click to start daemon".to_string(), true)
                } else {
                    (
                        "Daemon offline — Click to open UI / install daemon".to_string(),
                        true,
                    )
                }
            }
            Some(ConnectionPhase::Idle) => (
                "Daemon running (OK) — VPN: Disconnected".to_string(),
                false,
            ),
            Some(ConnectionPhase::Connecting {
                profile_name,
                gateway,
            }) => (
                format!("Daemon running — Connecting: {profile_name} ({gateway})..."),
                false,
            ),
            Some(ConnectionPhase::OtpRequired { profile_name, .. }) => (
                format!("2FA Required ({profile_name}) — Click to enter code"),
                true,
            ),
            Some(ConnectionPhase::CertUntrusted { profile_name, .. }) => (
                format!("Trust Certificate ({profile_name}) — Click to review"),
                true,
            ),
            Some(ConnectionPhase::Reconnecting {
                profile_name,
                attempt,
                next_retry_secs,
                ..
            }) => (
                format!("Daemon running — Reconnecting: {profile_name} (#{attempt}, {next_retry_secs}s)"),
                false,
            ),
            Some(ConnectionPhase::Connected(s)) => {
                let name = if s.profile_name.trim().is_empty() {
                    "VPN"
                } else {
                    s.profile_name.trim()
                };
                let full_tag = if s.route_all_host { " [Full PC]" } else { "" };
                (
                    format!("Connected (OK): {name} ({}){full_tag}", s.local_ip),
                    false,
                )
            }
            Some(ConnectionPhase::Error {
                profile_name,
                message,
            }) => {
                let short_err: String = message.chars().take(48).collect();
                (format!("Error ({profile_name}): {short_err}"), true)
            }
        }
    }
}

impl Tray for VpnTray {
    const MENU_ON_ACTIVATE: bool = true;

    fn id(&self) -> String {
        "rusty-vpnclient".into()
    }

    fn category(&self) -> Category {
        Category::SystemServices
    }

    fn title(&self) -> String {
        "Rusty VPNClient".into()
    }

    fn status(&self) -> Status {
        match &self.phase {
            None
            | Some(ConnectionPhase::OtpRequired { .. })
            | Some(ConnectionPhase::CertUntrusted { .. })
            | Some(ConnectionPhase::Error { .. }) => Status::NeedsAttention,
            _ => Status::Active,
        }
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        match self.icon_state() {
            TrayIconState::Disconnected => self.icons_disconnected.clone(),
            TrayIconState::Connecting => self.icons_connecting.clone(),
            TrayIconState::Connected => self.icons_connected.clone(),
            TrayIconState::Attention => self.icons_attention.clone(),
        }
    }

    fn attention_icon_pixmap(&self) -> Vec<Icon> {
        self.icons_attention.clone()
    }

    fn icon_accessible_desc(&self) -> String {
        self.status_summary().0
    }

    fn attention_accessible_desc(&self) -> String {
        self.status_summary().0
    }

    fn x_ayatana_label(&self) -> String {
        match &self.phase {
            Some(ConnectionPhase::Connected(s)) => {
                let raw = s.profile_name.trim();
                if raw.is_empty() {
                    "VPN".to_string()
                } else {
                    raw.chars().take(16).collect()
                }
            }
            Some(ConnectionPhase::Connecting { .. })
            | Some(ConnectionPhase::Reconnecting { .. }) => "VPN…".to_string(),
            None
            | Some(ConnectionPhase::OtpRequired { .. })
            | Some(ConnectionPhase::CertUntrusted { .. })
            | Some(ConnectionPhase::Error { .. }) => "VPN !".to_string(),
            Some(ConnectionPhase::Idle) => String::new(),
        }
    }

    fn x_ayatana_label_guide(&self) -> String {
        "VPN (work)".into()
    }

    fn tool_tip(&self) -> ToolTip {
        let (summary, _) = self.status_summary();
        let (title, description) = match &self.phase {
            None => (
                "Rusty VPNClient — Daemon Offline".to_string(),
                "Background daemon is not running or not responding.\nClick to start the daemon or open the UI.".to_string(),
            ),
            Some(ConnectionPhase::Idle) => (
                "Rusty VPNClient — Ready".to_string(),
                "Daemon: running (OK)\nVPN: disconnected\nClick to connect a stored VPN profile.".to_string(),
            ),
            Some(ConnectionPhase::Connected(s)) => (
                summary,
                format!(
                    "Daemon: running (OK)\nGateway: {}\nInterface: {} ({})\nCgroup procs: {}",
                    s.gateway, s.iface, s.local_ip, s.proc_count
                ),
            ),
            Some(ConnectionPhase::Connecting { .. })
            | Some(ConnectionPhase::Reconnecting { .. }) => (
                summary,
                "Daemon: running (OK)\nEstablishing VPN tunnel...".to_string(),
            ),
            Some(ConnectionPhase::Error { message, .. }) => (
                summary,
                format!("Daemon: running\nLast error: {message}"),
            ),
            _ => (
                summary,
                "Daemon: running\nAction required — click to open UI.".to_string(),
            ),
        };
        ToolTip {
            title,
            description,
            ..Default::default()
        }
    }

    fn menu_about_to_show(&mut self) {
        let _ = self.action_tx.send(TrayAction::ReloadConfig);
    }

    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        true
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();
        let is_connected = matches!(&self.phase, Some(ConnectionPhase::Connected(_)));
        let is_busy = matches!(
            &self.phase,
            Some(ConnectionPhase::Connected(_))
                | Some(ConnectionPhase::Connecting { .. })
                | Some(ConnectionPhase::OtpRequired { .. })
                | Some(ConnectionPhase::Reconnecting { .. })
        );
        let is_reconnecting = matches!(&self.phase, Some(ConnectionPhase::Reconnecting { .. }));
        let active_profile = self.active_profile_name();

        // 1. Status header
        let (status_label, clickable_status) = self.status_summary();
        let tx_status = self.action_tx.clone();
        let target_profile = active_profile.clone();
        let header_starts_daemon = self.phase.is_none() && self.daemon_installed;
        items.push(
            StandardItem {
                label: escape_dbusmenu_label(&status_label),
                enabled: clickable_status,
                activate: Box::new(move |_| {
                    if header_starts_daemon {
                        let _ = tx_status.send(TrayAction::StartDaemon);
                    } else {
                        let _ = tx_status.send(TrayAction::OpenUi {
                            profile: target_profile.clone(),
                        });
                    }
                }),
                ..Default::default()
            }
            .into(),
        );

        // 2. Optional notice line
        if let Some(ref notice) = self.last_notice {
            items.push(
                StandardItem {
                    label: escape_dbusmenu_label(notice),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        // 2b. Dedicated Start Daemon action when installed but stopped
        if self.phase.is_none() && self.daemon_installed {
            let tx = self.action_tx.clone();
            items.push(
                StandardItem {
                    label: "Start Daemon".into(),
                    icon_name: "media-playback-start".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::StartDaemon);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // 3. Disconnect / Retry Now controls when active
        if is_reconnecting {
            let tx = self.action_tx.clone();
            items.push(
                StandardItem {
                    label: "Retry Now".into(),
                    icon_name: "view-refresh".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::ReconnectNow);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        if is_busy {
            let tx = self.action_tx.clone();
            items.push(
                StandardItem {
                    label: "Disconnect".into(),
                    icon_name: "network-offline".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::Disconnect);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // 4. Stored VPN Connections
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Connections".into(),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        let mut profile_names: Vec<String> = self.config.profiles.keys().cloned().collect();
        profile_names.sort();

        if profile_names.is_empty() {
            let tx = self.action_tx.clone();
            items.push(
                StandardItem {
                    label: "No saved profiles — Open UI...".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::OpenUi { profile: None });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        } else {
            for name in &profile_names {
                let is_active = active_profile.as_deref() == Some(name.as_str()) && is_busy;
                let prof_opt = self.config.profiles.get(name);
                let prov_tag = prof_opt
                    .map(|p| format!(" [{}]", p.provider.short_name()))
                    .unwrap_or_default();
                let host_suffix = prof_opt
                    .and_then(|p| p.host.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                let full_tag = if prof_opt.map(|p| p.route_all_host).unwrap_or(false) {
                    " [Full PC]"
                } else {
                    ""
                };
                let label = format!("{name}{prov_tag}{host_suffix}{full_tag}");
                let tx = self.action_tx.clone();
                let name_c = name.clone();
                items.push(
                    CheckmarkItem {
                        label: escape_dbusmenu_label(&label),
                        checked: is_active,
                        activate: Box::new(move |_| {
                            if is_active {
                                let _ = tx.send(TrayAction::Disconnect);
                            } else {
                                let _ = tx.send(TrayAction::ConnectProfile(name_c.clone()));
                            }
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }

            let target_prof_name = active_profile
                .as_ref()
                .filter(|n| self.config.profiles.contains_key(n.as_str()))
                .cloned()
                .or_else(|| self.config.default_profile.clone())
                .or_else(|| profile_names.first().cloned());
            if let Some(target_name) = target_prof_name {
                let route_all = match &self.phase {
                    Some(ConnectionPhase::Connected(ref s)) => s.route_all_host,
                    _ => self
                        .config
                        .profiles
                        .get(&target_name)
                        .map(|p| p.route_all_host)
                        .unwrap_or(false),
                };
                let tx = self.action_tx.clone();
                let next_route_all = !route_all;
                items.push(
                    CheckmarkItem {
                        label: "Route Entire PC (All Traffic)".into(),
                        checked: route_all,
                        activate: Box::new(move |_| {
                            let _ = tx.send(TrayAction::ToggleRouteAllHost(next_route_all));
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        // 5. Open App in VPN
        items.push(MenuItem::Separator);
        let apps_header = if is_connected {
            "Open App in VPN"
        } else {
            "Open App in VPN (connect first)"
        };
        items.push(
            StandardItem {
                label: apps_header.into(),
                enabled: false,
                ..Default::default()
            }
            .into(),
        );

        for (app_name, app_cmd) in self.effective_saved_apps() {
            let tx = self.action_tx.clone();
            let app_name_c = app_name.clone();
            let app_cmd_c = app_cmd.clone();
            items.push(
                StandardItem {
                    label: escape_dbusmenu_label(&app_name),
                    enabled: is_connected,
                    icon_name: "system-run".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::LaunchApp {
                            name: app_name_c.clone(),
                            command: app_cmd_c.clone(),
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // 6. Footer controls
        items.push(MenuItem::Separator);
        {
            let tx = self.action_tx.clone();
            let target_profile = active_profile;
            items.push(
                StandardItem {
                    label: "Open Rusty VPNClient UI...".into(),
                    icon_name: "preferences-system".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::OpenUi {
                            profile: target_profile.clone(),
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        if self.update_busy {
            items.push(
                StandardItem {
                    label: "Checking / Updating...".into(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        } else {
            if let Some(ref tag) = self.update_available {
                let tx = self.action_tx.clone();
                let tag_c = tag.clone();
                items.push(
                    StandardItem {
                        label: escape_dbusmenu_label(&format!("Install Update ({tag})...")),
                        icon_name: "software-update-available".into(),
                        activate: Box::new(move |_| {
                            let _ = tx.send(TrayAction::InstallUpdate(tag_c.clone()));
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            let tx = self.action_tx.clone();
            items.push(
                StandardItem {
                    label: "Check for Updates".into(),
                    icon_name: "view-refresh".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::CheckForUpdates);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        {
            let tx = self.action_tx.clone();
            let next_state = !self.autostart_enabled;
            items.push(
                CheckmarkItem {
                    label: "Start on Login".into(),
                    checked: self.autostart_enabled,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::ToggleAutostart(next_state));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        {
            let tx = self.action_tx.clone();
            items.push(
                StandardItem {
                    label: "Quit Rusty VPNClient".into(),
                    icon_name: "application-exit".into(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayAction::Quit);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items
    }
}

/// Renders a crisp anti-aliased ARGB32 shield icon (`24x24` or `48x48`) for GNOME's AppIndicator bar.
pub fn render_tray_icon(size: i32, state: TrayIconState) -> Icon {
    let s = size.max(16) as usize;
    let mut data = vec![0u8; s * s * 4];

    let (fill_rgb, stroke_rgb, draw_check, filled) = match state {
        TrayIconState::Disconnected => ([226u8, 232, 240], [226u8, 232, 240], false, false),
        TrayIconState::Connected => ([52u8, 211, 153], [16, 185, 129], true, true),
        TrayIconState::Connecting => ([251u8, 191, 36], [245, 158, 11], false, true),
        TrayIconState::Attention => ([248u8, 113, 113], [239, 68, 68], false, true),
    };

    // Normalized shield polygon vertices in [0, 1] x [0, 1]
    const OUTER: [(f32, f32); 6] = [
        (0.50, 0.09),
        (0.86, 0.21),
        (0.86, 0.49),
        (0.73, 0.74),
        (0.50, 0.91),
        (0.27, 0.74),
    ];
    // Symmetric left edge completes at (0.14, 0.49), (0.14, 0.21)
    const POLY_OUTER: [(f32, f32); 8] = [
        OUTER[0],
        OUTER[1],
        OUTER[2],
        OUTER[3],
        OUTER[4],
        OUTER[5],
        (0.14, 0.49),
        (0.14, 0.21),
    ];
    const POLY_INNER: [(f32, f32); 8] = [
        (0.50, 0.21),
        (0.74, 0.29),
        (0.74, 0.48),
        (0.64, 0.67),
        (0.50, 0.78),
        (0.36, 0.67),
        (0.26, 0.48),
        (0.26, 0.29),
    ];

    for y in 0..s {
        for x in 0..s {
            let mut sum_a = 0.0f32;
            let mut sum_r = 0.0f32;
            let mut sum_g = 0.0f32;
            let mut sum_b = 0.0f32;

            // 2x2 supersampling per pixel for clean curves at 24px
            for sy in 0..2 {
                for sx in 0..2 {
                    let px = (x as f32 + (sx as f32 + 0.5) * 0.5) / s as f32;
                    let py = (y as f32 + (sy as f32 + 0.5) * 0.5) / s as f32;

                    let in_outer = point_in_poly(px, py, &POLY_OUTER);
                    let in_inner = point_in_poly(px, py, &POLY_INNER);

                    let pixel_rgba = if state == TrayIconState::Disconnected {
                        let dot_dist = ((px - 0.79).powi(2) + (py - 0.79).powi(2)).sqrt();
                        if dot_dist <= 0.13 {
                            Some([52u8, 211, 153, 255])
                        } else if dot_dist <= 0.175 {
                            Some([15u8, 23, 42, 255])
                        } else if in_outer && !in_inner {
                            Some([stroke_rgb[0], stroke_rgb[1], stroke_rgb[2], 255])
                        } else {
                            None
                        }
                    } else if filled {
                        if !in_outer {
                            None
                        } else if (draw_check && on_checkmark(px, py))
                            || (state == TrayIconState::Attention && on_exclamation(px, py))
                        {
                            Some([15u8, 23, 42, 255])
                        } else if in_inner {
                            Some([fill_rgb[0], fill_rgb[1], fill_rgb[2], 255])
                        } else {
                            Some([stroke_rgb[0], stroke_rgb[1], stroke_rgb[2], 255])
                        }
                    } else if in_outer && !in_inner {
                        Some([stroke_rgb[0], stroke_rgb[1], stroke_rgb[2], 255])
                    } else {
                        None
                    };

                    if let Some([r, g, b, a]) = pixel_rgba {
                        let af = a as f32 / 255.0;
                        sum_a += af;
                        sum_r += r as f32 * af;
                        sum_g += g as f32 * af;
                        sum_b += b as f32 * af;
                    }
                }
            }

            let cov = sum_a / 4.0;
            let idx = (y * s + x) * 4;
            if cov > 0.0 {
                let a_byte = (cov * 255.0).round().clamp(0.0, 255.0) as u8;
                let r_byte = (sum_r / sum_a).round().clamp(0.0, 255.0) as u8;
                let g_byte = (sum_g / sum_a).round().clamp(0.0, 255.0) as u8;
                let b_byte = (sum_b / sum_a).round().clamp(0.0, 255.0) as u8;
                // ARGB32 network byte order (big-endian: A, R, G, B)
                data[idx] = a_byte;
                data[idx + 1] = r_byte;
                data[idx + 2] = g_byte;
                data[idx + 3] = b_byte;
            }
        }
    }

    Icon {
        width: s as i32,
        height: s as i32,
        data,
    }
}

fn point_in_poly(px: f32, py: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersect = ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi) + xi);
        if intersect {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len_sq = dx * dx + dy * dy;
    let t = if len_sq == 0.0 {
        0.0
    } else {
        (((px - ax) * dx + (py - ay) * dy) / len_sq).clamp(0.0, 1.0)
    };
    let cx = ax + t * dx;
    let cy = ay + t * dy;
    ((px - cx).powi(2) + (py - cy).powi(2)).sqrt()
}

fn on_checkmark(px: f32, py: f32) -> bool {
    let d1 = dist_to_segment(px, py, 0.34, 0.50, 0.46, 0.62);
    let d2 = dist_to_segment(px, py, 0.46, 0.62, 0.67, 0.37);
    d1.min(d2) <= 0.055
}

fn on_exclamation(px: f32, py: f32) -> bool {
    let bar = dist_to_segment(px, py, 0.50, 0.30, 0.50, 0.56);
    let dot = ((px - 0.50).powi(2) + (py - 0.69).powi(2)).sqrt();
    bar.min(dot) <= 0.055
}

fn tray_lock_path() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime_dir).join("rusty-vpnclient-tray.lock")
    } else {
        let uid = unsafe { libc::getuid() };
        PathBuf::from(format!("/tmp/rusty-vpnclient-tray-{uid}.lock"))
    }
}

fn acquire_single_instance_lock() -> Result<Option<File>> {
    let path = tray_lock_path();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("failed opening tray lock file {}", path.display()))?;

    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.kind() == std::io::ErrorKind::WouldBlock
        {
            return Ok(None);
        }
        return Err(err).context("failed locking rusty-vpnclient tray instance");
    }
    Ok(Some(file))
}

fn load_config_or_default(path: &Path) -> (AppConfig, Option<SystemTime>) {
    let mtime = fs::metadata(path).and_then(|m| m.modified()).ok();
    let mut cfg = if path.exists() {
        load_config(path).unwrap_or_default()
    } else {
        AppConfig::default()
    };
    let _ = migrate_legacy_saved_apps(&mut cfg.saved_apps);
    (cfg, mtime)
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

fn send_desktop_notification(summary: &str, body: &str) {
    if let Ok(mut child) = TokioCommand::new("notify-send")
        .args([
            "-a",
            "Rusty VPNClient",
            "-i",
            "rusty-vpnclient",
            summary,
            body,
        ])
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
    let fut = send_ipc_request(socket_path, &IpcRequest::DaemonState);
    match tokio::time::timeout(Duration::from_secs(1), fut).await {
        Ok(Ok(IpcResponse::DaemonState(snap))) => Some(snap.phase),
        _ => None,
    }
}

pub(crate) fn collect_shutdown_sockets(
    cfg: &AppConfig,
    phase: Option<&ConnectionPhase>,
    override_sock: Option<&Path>,
) -> Vec<PathBuf> {
    let mut sockets = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !p.as_os_str().is_empty() && !sockets.contains(&p) {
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

    let ping = tokio::time::timeout(
        Duration::from_secs(1),
        send_ipc_request(&sock, &IpcRequest::Ping),
    )
    .await;
    if !matches!(ping, Ok(Ok(IpcResponse::Pong { persistent: true }))) {
        if is_daemon_unit_installed() {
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
            .load_secret(profile_name, SecretKind::WireGuardPrivateKey)
            .await?
            .with_context(|| format!("No saved WireGuard private key for '{profile_name}'"))?;
        let psk = kr
            .load_secret(profile_name, SecretKind::WireGuardPresharedKey)
            .await
            .ok()
            .flatten();
        (None, Some(priv_key), psk)
    } else {
        let pw = kr
            .load_password(profile_name)
            .await?
            .with_context(|| format!("No saved keyring password for '{profile_name}'"))?;
        (Some(pw), None, None)
    };

    match send_ipc_request(
        &sock,
        &IpcRequest::Connect {
            profile_name: profile_name.to_string(),
            profile: Box::new(profile.clone()),
            password,
            otp: None,
            cookie: None,
            wg_private_key,
            wg_preshared_key,
            auto_reconnect: profile.auto_reconnect,
        },
    )
    .await?
    {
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

    let (mut cfg, mut last_mtime) = load_config_or_default(&config_path);
    let mut autostart_enabled = is_tray_autostart_enabled();
    let mut daemon_installed = is_daemon_unit_installed();
    let initial_sock = resolve_socket_for_tray(&cfg, socket_override.as_deref());
    let mut last_phase = poll_daemon_phase(&initial_sock).await;
    let mut last_notice: Option<String> = None;
    let mut update_available: Option<String> = None;
    let mut update_busy = false;

    let (action_tx, mut action_rx) = mpsc::unbounded_channel::<TrayAction>();
    let action_tx_loop = action_tx.clone();
    let mut initial_tray = VpnTray::new(cfg.clone(), autostart_enabled, action_tx);
    initial_tray.phase = last_phase.clone();
    initial_tray.daemon_installed = daemon_installed;
    let mut last_visual = build_visual_snapshot(
        &cfg,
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
                let current_mtime = fs::metadata(&config_path).and_then(|m| m.modified()).ok();
                if current_mtime != last_mtime {
                    let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                    cfg = new_cfg;
                    last_mtime = new_mtime;
                }
                autostart_enabled = is_tray_autostart_enabled();
                daemon_installed = is_daemon_unit_installed();
                let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                last_phase = poll_daemon_phase(&sock).await;
                if matches!(last_phase, Some(ConnectionPhase::Connected(_))) {
                    last_notice = None;
                }
            }
            maybe_action = action_rx.recv() => {
                let Some(action) = maybe_action else {
                    break;
                };
                match action {
                    TrayAction::ReloadConfig => {
                        let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                        cfg = new_cfg;
                        last_mtime = new_mtime;
                        autostart_enabled = is_tray_autostart_enabled();
                        daemon_installed = is_daemon_unit_installed();
                        let sock = active_socket_for_phase(&cfg, last_phase.as_ref(), socket_override.as_deref());
                        last_phase = poll_daemon_phase(&sock).await;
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
                        let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                        cfg = new_cfg.clone();
                        last_mtime = new_mtime;
                        last_notice = None;
                        let sock_ov = socket_override.clone();
                        let tx = action_tx_loop.clone();
                        tokio::spawn(async move {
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
                            let _ = tx.send(TrayAction::ActionFinished {
                                notice,
                                refresh_phase: true,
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
                            let notice = match send_ipc_request(&sock, &IpcRequest::Disconnect).await
                            {
                                Ok(IpcResponse::Ok) => None,
                                Ok(IpcResponse::Error { message }) => Some(message),
                                Err(e) => Some(format!("{e:#}")),
                                _ => None,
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
                            let _ = send_ipc_request(&sock, &IpcRequest::ReconnectNow).await;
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
                        match launch_tray_app_monitored(&sock, &name, &command) {
                            Ok(()) => {}
                            Err(e) => {
                                let msg = format!("Failed launching {name}: {e:#}");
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
                        let res = if enable {
                            install_tray_autostart().map(|_| "Login autostart enabled".to_string())
                        } else {
                            uninstall_tray_autostart().map(|_| "Login autostart disabled".to_string())
                        };
                        match res {
                            Ok(msg) => {
                                autostart_enabled = enable;
                                last_notice = Some(msg);
                            }
                            Err(e) => {
                                last_notice = Some(format!("Autostart error: {e:#}"));
                            }
                        }
                    }
                    TrayAction::ToggleRouteAllHost(enable) => {
                        let (new_cfg, new_mtime) = load_config_or_default(&config_path);
                        cfg = new_cfg;
                        last_mtime = new_mtime;

                        let active_name = match &last_phase {
                            Some(ConnectionPhase::Connected(s)) => Some(s.profile_name.clone()),
                            Some(ConnectionPhase::Connecting { profile_name, .. })
                            | Some(ConnectionPhase::Reconnecting { profile_name, .. }) => {
                                Some(profile_name.clone())
                            }
                            _ => None,
                        };
                        let mut sorted_names: Vec<String> = cfg.profiles.keys().cloned().collect();
                        sorted_names.sort();
                        let target_name = active_name
                            .clone()
                            .filter(|n| cfg.profiles.contains_key(n.as_str()))
                            .or_else(|| {
                                cfg.default_profile
                                    .clone()
                                    .filter(|n| cfg.profiles.contains_key(n.as_str()))
                            })
                            .or_else(|| sorted_names.into_iter().next());

                        if let Some(name) = target_name {
                            if let Some(prof) = cfg.profiles.get_mut(&name) {
                                prof.route_all_host = enable;
                            }
                            if let Err(e) = save_config(&config_path, &cfg) {
                                last_notice = Some(format!("Failed saving config: {e:#}"));
                            } else {
                                last_mtime =
                                    fs::metadata(&config_path).and_then(|m| m.modified()).ok();
                                let is_busy = matches!(
                                    last_phase,
                                    Some(ConnectionPhase::Connected(_))
                                        | Some(ConnectionPhase::Connecting { .. })
                                        | Some(ConnectionPhase::Reconnecting { .. })
                                );
                                if is_busy {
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
                                                warn!(
                                                    "tray reconnect with updated scope failed: {msg}"
                                                );
                                                send_desktop_notification("Rusty VPNClient", &msg);
                                                Some(msg)
                                            }
                                        };
                                        let _ = tx.send(TrayAction::ActionFinished {
                                            notice,
                                            refresh_phase: true,
                                        });
                                    });
                                } else {
                                    last_notice = Some(if enable {
                                        format!("{name}: Entire PC routing enabled")
                                    } else {
                                        format!("{name}: Selected apps only")
                                    });
                                }
                            }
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
                            tokio::spawn(async move {
                                let inner: Result<UpdateOutcome> = async {
                                    let install_method = detect_install_method()?;
                                    let arch = ArchTarget::current()?;
                                    let endpoints = UpdaterEndpoints::github_default();
                                    let staged =
                                        stage_update(&endpoints, &tag, install_method.clone(), arch)
                                            .await?;
                                    let (uid, gid) = default_target_user_ids();
                                    let to_version = staged.version.clone();
                                    let to_tag = staged.tag.clone();
                                    let sha256 = staged.sha256.clone();
                                    let install_method_label =
                                        install_method.display_label().to_string();
                                    let binary_path = install_method.binary_path().to_path_buf();
                                    let report = tokio::task::spawn_blocking(move || {
                                        apply_staged_with_privilege(
                                            &staged,
                                            ElevationMethod::Pkexec,
                                            uid,
                                            gid,
                                        )
                                    })
                                    .await
                                    .context("update installer task panicked")??;
                                    Ok(UpdateOutcome {
                                        from_version: CURRENT_VERSION.to_string(),
                                        to_version,
                                        to_tag,
                                        sha256,
                                        install_method_label,
                                        binary_path,
                                        restarted_daemon: report.restarted_daemon,
                                        restarted_tray: report.restarted_tray,
                                    })
                                }
                                .await;
                                let res = inner.map_err(|e| format!("{e:#}"));
                                let _ = tx.send(TrayAction::UpdateInstallFinished(res));
                            });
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
                                    let msg =
                                        format!("Up to date (v{})", info.current_version);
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
                        if refresh_phase {
                            let sock = active_socket_for_phase(
                                &cfg,
                                last_phase.as_ref(),
                                socket_override.as_deref(),
                            );
                            last_phase = poll_daemon_phase(&sock).await;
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

        // Auto-open GUI once if interactive 2FA or untrusted certificate confirmation is needed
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
        for sock in &sockets {
            if sock.exists() {
                let _ = tokio::time::timeout(
                    Duration::from_secs(4),
                    send_ipc_request(sock, &IpcRequest::Shutdown),
                )
                .await;
            }
        }

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            let mut any_pong = false;
            for sock in &sockets {
                if sock.exists()
                    && matches!(
                        tokio::time::timeout(
                            Duration::from_millis(250),
                            send_ipc_request(sock, &IpcRequest::Ping),
                        )
                        .await,
                        Ok(Ok(IpcResponse::Pong { .. }))
                    )
                {
                    any_pong = true;
                    break;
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

fn launch_tray_app_monitored(socket_path: &Path, name: &str, command: &str) -> Result<()> {
    let argv = split_command_line(command)?;
    let unwrapped = unwrap_command_prefixes(&argv);
    if unwrapped.argv.is_empty() {
        bail!("application command cannot be empty");
    }
    if !command_exists_in_path(&unwrapped.argv[0]) {
        bail!(
            "application '{}' is not installed (not found in PATH)",
            unwrapped.argv[0]
        );
    }
    let exe = current_exe_sanitized()?;
    let long_lived_gui = is_likely_long_lived_gui_app(&unwrapped.argv);

    let mut cmd = TokioCommand::new(exe);
    cmd.arg("run")
        .arg("--socket")
        .arg(socket_path)
        .arg("--")
        .args(&argv)
        .stdin(Stdio::null());
    if long_lived_gui {
        // Avoid Chrome/Brave `>(exec cat)` pipe hangs and `SIGPIPE` kills if the tray restarts.
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning `{}` in VPN cgroup", unwrapped.argv[0]))?;

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let label = name.to_string();
    let started = Instant::now();
    tokio::spawn(async move {
        let out_task =
            stdout.map(|r| tokio::spawn(async move { read_capped_stream(r, 4096).await }));
        let err_task =
            stderr.map(|r| tokio::spawn(async move { read_capped_stream(r, 4096).await }));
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
                // For interactive GUIs/terminals that ran >3s, a non-zero exit when closed later is normal.
                if !long_lived_gui || elapsed < Duration::from_secs(3) {
                    let detail = err_str.trim();
                    let msg = if detail.is_empty() {
                        format!("{label} exited with {status}")
                    } else {
                        format!("{label} failed: {detail}")
                    };
                    warn!("{msg}");
                    send_desktop_notification("Rusty VPNClient", &msg);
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
                    send_desktop_notification("Rusty VPNClient", &format!("{label}: {truncated}"));
                }
            }
            Err(e) => {
                warn!("Failed waiting for {label}: {e}");
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::{ProfileConfig, SavedApp};

    fn menu_labels(items: &[MenuItem<VpnTray>]) -> Vec<(String, bool, Option<bool>)> {
        items
            .iter()
            .filter_map(|item| match item {
                MenuItem::Standard(s) => Some((s.label.clone(), s.enabled, None)),
                MenuItem::Checkmark(c) => Some((c.label.clone(), c.enabled, Some(c.checked))),
                MenuItem::Separator => None,
                _ => None,
            })
            .collect()
    }

    #[test]
    fn test_escape_dbusmenu_label() {
        assert_eq!(escape_dbusmenu_label("work_vpn_prod"), "work__vpn__prod");
        assert_eq!(escape_dbusmenu_label("Chrome (VPN)"), "Chrome (VPN)");
    }

    #[test]
    fn test_render_tray_icon_dimensions_and_colors() {
        for state in [
            TrayIconState::Disconnected,
            TrayIconState::Connecting,
            TrayIconState::Connected,
            TrayIconState::Attention,
        ] {
            let icon24 = render_tray_icon(24, state);
            assert_eq!(icon24.width, 24);
            assert_eq!(icon24.height, 24);
            assert_eq!(icon24.data.len(), 24 * 24 * 4);
            assert!(icon24.data.as_chunks::<4>().0.iter().any(|px| px[0] > 0));
            assert!(icon24.data.as_chunks::<4>().0.iter().any(|px| px[0] == 0));

            let icon48 = render_tray_icon(48, state);
            assert_eq!(icon48.width, 48);
            assert_eq!(icon48.height, 48);
            assert_eq!(icon48.data.len(), 48 * 48 * 4);
        }

        // Connected center shield must contain emerald green pixels (G > R and G > B)
        let connected = render_tray_icon(24, TrayIconState::Connected);
        let has_emerald = connected
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] > 200 && px[2] > px[1] && px[2] > px[3]);
        assert!(has_emerald);

        // Disconnected (daemon healthy) shield displays an emerald green healthy dot at bottom-right
        let ready = render_tray_icon(24, TrayIconState::Disconnected);
        let has_ready_dot = ready
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] > 200 && px[2] > px[1] && px[2] > px[3]);
        assert!(has_ready_dot);

        // Attention (daemon offline / error) shield has red pixels and dark `!` glyph pixels inside
        let attention = render_tray_icon(24, TrayIconState::Attention);
        let has_red = attention
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] > 200 && px[1] > px[2] && px[1] > px[3]);
        let has_dark_mark = attention
            .data
            .as_chunks::<4>()
            .0
            .iter()
            .any(|px| px[0] == 255 && px[1] < 30 && px[2] < 40 && px[3] < 60);
        assert!(has_red);
        assert!(has_dark_mark);
    }

    #[test]
    fn test_tray_menu_reflects_connection_profiles_and_apps() {
        let mut profiles = HashMap::new();
        profiles.insert(
            "work_prod".to_string(),
            ProfileConfig {
                provider: VpnProvider::Fortinet,
                host: Some("vpn.company.com".into()),
                ..Default::default()
            },
        );
        profiles.insert(
            "mullvad_se".to_string(),
            ProfileConfig {
                provider: VpnProvider::WireGuard,
                host: Some("198.51.100.10".into()),
                port: 51820,
                route_all_host: true,
                ..Default::default()
            },
        );

        let cfg = AppConfig {
            default_profile: Some("work_prod".into()),
            profiles,
            saved_apps: vec![SavedApp {
                name: "Chrome_VPN".into(),
                command: "google-chrome --user-data-dir=/tmp/chrome-vpn".into(),
            }],
            ..Default::default()
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        let mut tray = VpnTray::new(cfg, true, tx);
        assert!(!tray.attention_icon_pixmap().is_empty());

        // When offline & unit installed: Attention state, NeedsAttention, Start Daemon item
        tray.phase = None;
        tray.daemon_installed = true;
        assert_eq!(tray.icon_state(), TrayIconState::Attention);
        assert_eq!(tray.status(), Status::NeedsAttention);
        assert_eq!(tray.x_ayatana_label(), "VPN !");
        let offline_inst_labels = menu_labels(&tray.menu());
        assert!(offline_inst_labels
            .iter()
            .any(|(l, en, _)| l == "Daemon offline — Click to start daemon" && *en));
        assert!(offline_inst_labels
            .iter()
            .any(|(l, en, _)| l == "Start Daemon" && *en));
        assert!(offline_inst_labels
            .iter()
            .any(|(l, en, _)| l == "Quit Rusty VPNClient" && *en));

        // When offline & unit NOT installed: clickable open UI header, no Start Daemon item
        tray.daemon_installed = false;
        let offline_uninst_labels = menu_labels(&tray.menu());
        assert!(offline_uninst_labels
            .iter()
            .any(|(l, en, _)| l == "Daemon offline — Click to open UI / install daemon" && *en));
        assert!(!offline_uninst_labels
            .iter()
            .any(|(l, _, _)| l == "Start Daemon"));

        tray.phase = Some(ConnectionPhase::Idle);
        assert_eq!(tray.icon_state(), TrayIconState::Disconnected);
        assert_eq!(tray.status(), Status::Active);
        assert_eq!(tray.x_ayatana_label(), "");
        let idle_tip = tray.tool_tip();
        assert!(idle_tip.description.contains("Daemon: running (OK)"));

        // When disconnected (daemon running OK): apps disabled, neither profile checked, no Disconnect item
        let disc_labels = menu_labels(&tray.menu());
        assert!(disc_labels
            .iter()
            .any(|(l, en, _)| l == "Daemon running (OK) — VPN: Disconnected" && !en));
        assert!(!disc_labels.iter().any(|(l, _, _)| l == "Disconnect"));
        assert!(disc_labels
            .iter()
            .any(|(l, en, _)| l == "Chrome__VPN" && !en));
        assert!(disc_labels.iter().any(|(l, _, chk)| l
            == "work__prod [FortiGate] (vpn.company.com)"
            && *chk == Some(false)));
        assert!(disc_labels.iter().any(|(l, _, chk)| l
            == "mullvad__se [WireGuard] (198.51.100.10) [Full PC]"
            && *chk == Some(false)));
        assert!(disc_labels
            .iter()
            .any(|(l, _, chk)| l == "Route Entire PC (All Traffic)" && *chk == Some(false)));
        assert!(disc_labels
            .iter()
            .any(|(l, _, chk)| l == "Start on Login" && *chk == Some(true)));
        assert!(disc_labels
            .iter()
            .any(|(l, en, _)| l == "Quit Rusty VPNClient" && *en));

        // When connected on work_prod: work_prod checked, Disconnect shown, app enabled
        tray.phase = Some(ConnectionPhase::Connected(StatusInfo {
            profile_name: "work_prod".into(),
            provider: "FortiGate".into(),
            gateway: "vpn.company.com:443".into(),
            iface: "rvpn0".into(),
            local_ip: "10.99.0.200".into(),
            peer_ip: "198.51.100.100".into(),
            mtu: 1354,
            dns_servers: vec!["10.99.0.53".into()],
            dns_port: 54095,
            cgroup: "rusty-vpnclient".into(),
            mode: "full-tunnel".into(),
            route_all_host: false,
            mapped_cidrs: vec!["10.10.0.0/16".into()],
            dns_capture: "resolv".into(),
            split_tunnel: false,
            allow_ipv6: false,
            uptime_secs: 42,
            tx_bytes: 100,
            rx_bytes: 200,
            tx_packets: 1,
            rx_packets: 2,
            proc_count: 3,
        }));
        assert_eq!(tray.x_ayatana_label(), "work_prod");
        let conn_labels = menu_labels(&tray.menu());
        assert!(conn_labels
            .iter()
            .any(|(l, en, _)| l == "Disconnect" && *en));
        assert!(conn_labels
            .iter()
            .any(|(l, en, _)| l == "Chrome__VPN" && *en));
        assert!(conn_labels.iter().any(|(l, _, chk)| l
            == "work__prod [FortiGate] (vpn.company.com)"
            && *chk == Some(true)));
        assert!(conn_labels.iter().any(|(l, _, chk)| l
            == "mullvad__se [WireGuard] (198.51.100.10) [Full PC]"
            && *chk == Some(false)));

        // Manual update menu items: default idle shows Check for Updates
        assert!(conn_labels
            .iter()
            .any(|(l, en, _)| l == "Check for Updates" && *en));
        assert!(!conn_labels
            .iter()
            .any(|(l, _, _)| l.starts_with("Install Update")));

        // When an update tag is discovered: shows Install Update (<tag>)... + Check for Updates
        tray.update_available = Some("v0.2.0".into());
        let avail_labels = menu_labels(&tray.menu());
        assert!(avail_labels
            .iter()
            .any(|(l, en, _)| l == "Install Update (v0.2.0)..." && *en));
        assert!(avail_labels
            .iter()
            .any(|(l, en, _)| l == "Check for Updates" && *en));

        // When update_busy is true: shows disabled Checking / Updating...
        tray.update_busy = true;
        let busy_labels = menu_labels(&tray.menu());
        assert!(busy_labels
            .iter()
            .any(|(l, en, _)| l == "Checking / Updating..." && !en));
    }

    #[test]
    fn test_collect_shutdown_sockets_deduplicates() {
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
}
