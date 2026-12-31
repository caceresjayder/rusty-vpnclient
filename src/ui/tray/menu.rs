use ksni::menu::{CheckmarkItem, MenuItem, StandardItem};
use ksni::{Category, Icon, OfflineReason, Status, ToolTip, Tray};
use tokio::sync::mpsc;

use crate::config::{AppConfig, SavedApp, VpnProvider};
use crate::ipc::ConnectionPhase;
use crate::systemd::is_daemon_unit_installed;
use crate::ui::tray::icon::{render_tray_icon, TrayIconState};
use crate::updater::{UpdateCheckResult, UpdateOutcome};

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
    PollFinished {
        new_cfg: Option<(AppConfig, Option<std::time::SystemTime>)>,
        daemon_installed: bool,
        autostart_enabled: bool,
        phase: Option<ConnectionPhase>,
    },
    ActionFinished {
        notice: Option<String>,
        refresh_phase: bool,
    },
    ConfigToggled {
        cfg: AppConfig,
        mtime: Option<std::time::SystemTime>,
        notice: Option<String>,
        reconnect_profile: Option<String>,
    },
    AutostartUpdated {
        enabled: bool,
        notice: String,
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
pub(crate) struct TrayVisualSnapshot {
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

fn effective_saved_apps_for(
    cfg: &AppConfig,
    cached_defaults: &[SavedApp],
) -> Vec<(String, String)> {
    let apps = if cfg.saved_apps.is_empty() {
        cached_defaults
    } else {
        cfg.saved_apps.as_slice()
    };
    apps.iter()
        .map(|a| (a.name.clone(), a.command.clone()))
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_visual_snapshot(
    cfg: &AppConfig,
    cached_defaults: &[SavedApp],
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
        saved_apps: effective_saved_apps_for(cfg, cached_defaults),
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
    pub cached_default_apps: Vec<SavedApp>,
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
        cached_default_apps: Vec<SavedApp>,
        autostart_enabled: bool,
        action_tx: mpsc::UnboundedSender<TrayAction>,
    ) -> Self {
        Self {
            config,
            cached_default_apps,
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
        effective_saved_apps_for(&self.config, &self.cached_default_apps)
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

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::config::ProfileConfig;
    use crate::ipc::StatusInfo;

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
                command:
                    "google-chrome --user-data-dir=/home/user/.config/rusty-vpnclient/chrome-vpn"
                        .into(),
            }],
            ..Default::default()
        };

        let (tx, _rx) = mpsc::unbounded_channel();
        let mut tray = VpnTray::new(cfg, Vec::new(), true, tx);
        assert!(!tray.attention_icon_pixmap().is_empty());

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

        let disc_labels = menu_labels(&tray.menu());
        assert!(disc_labels
            .iter()
            .any(|(l, en, _)| l == "Chrome__VPN" && !en));
        assert!(disc_labels.iter().any(|(l, _, chk)| l
            == "work__prod [FortiGate] (vpn.company.com)"
            && *chk == Some(false)));
        assert!(disc_labels.iter().any(|(l, _, chk)| l
            == "mullvad__se [WireGuard] (198.51.100.10) [Full PC]"
            && *chk == Some(false)));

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

        tray.update_available = Some("v0.2.0".into());
        let avail_labels = menu_labels(&tray.menu());
        assert!(avail_labels
            .iter()
            .any(|(l, en, _)| l == "Install Update (v0.2.0)..." && *en));

        tray.update_busy = true;
        let busy_labels = menu_labels(&tray.menu());
        assert!(busy_labels
            .iter()
            .any(|(l, en, _)| l == "Checking / Updating..." && !en));
    }
}
