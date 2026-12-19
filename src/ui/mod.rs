pub mod apps;
pub mod controller;
pub mod desktop;
pub mod tray;

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::process::{Command as StdCommand, Stdio};
use std::sync::{mpsc, Arc};
use std::time::Instant;

use anyhow::{anyhow, Result};
use eframe::egui;
use tokio::runtime::Runtime;

use crate::config::{
    canonicalize_mapped_cidrs, validate_profile_name, AppConfig, DnsCaptureMode, ProfileConfig,
    SavedApp, VpnProvider, DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_RULE_PRIO,
    DEFAULT_SOCKET_PATH, DEFAULT_TABLE,
};
use crate::ipc::{ConnectionPhase, StatusInfo};
use crate::net::cgroup::ProcInfo;
use crate::providers::tls::format_fingerprint_colons;
use crate::providers::wireguard::config_parser::{
    apply_parsed_conf_to_profile, parse_wireguard_conf,
};
use crate::systemd::is_daemon_unit_installed;
use crate::ui::apps::{default_saved_apps, UserProcess};
use crate::ui::controller::{
    spawn_controller, SecretAction, UiCommand, UiControllerHandle, UiEvent,
};
use crate::updater::{detect_install_method, UpdateCheckResult, UpdateOutcome, CURRENT_VERSION};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiTab {
    Connection,
    Apps,
    StatusLogs,
}

fn paint_status_dot(ui: &mut egui::Ui, color: egui::Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 14.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.5, color);
}

fn paint_brand_logo(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
    let p = ui.painter();
    let cx = rect.center().x;
    let cy = rect.center().y;
    let r = rect.width() * 0.44;

    let shield = vec![
        egui::pos2(cx, cy - r),
        egui::pos2(cx + r * 0.86, cy - r * 0.56),
        egui::pos2(cx + r * 0.86, cy + r * 0.08),
        egui::pos2(cx + r * 0.50, cy + r * 0.68),
        egui::pos2(cx, cy + r),
        egui::pos2(cx - r * 0.50, cy + r * 0.68),
        egui::pos2(cx - r * 0.86, cy + r * 0.08),
        egui::pos2(cx - r * 0.86, cy - r * 0.56),
    ];
    p.add(egui::Shape::convex_polygon(
        shield,
        egui::Color32::from_rgb(30, 41, 59),
        egui::Stroke::new(2.0, egui::Color32::from_rgb(234, 88, 12)),
    ));

    let cyan = egui::Color32::from_rgb(56, 189, 248);
    let emerald = egui::Color32::from_rgb(16, 185, 129);
    let center = egui::pos2(cx, cy + 0.5);
    let left = egui::pos2(cx - r * 0.36, cy - r * 0.22);
    let right = egui::pos2(cx + r * 0.36, cy - r * 0.22);
    let bottom = egui::pos2(cx, cy + r * 0.46);

    p.line_segment([left, center], egui::Stroke::new(1.8, cyan));
    p.line_segment([right, center], egui::Stroke::new(1.8, cyan));
    p.line_segment([center, bottom], egui::Stroke::new(1.8, emerald));
    p.circle_filled(left, 2.1, cyan);
    p.circle_filled(right, 2.1, cyan);
    p.circle_filled(center, 2.3, egui::Color32::from_rgb(248, 250, 252));
    p.circle_filled(bottom, 2.1, emerald);
}

#[derive(Debug, Clone)]
enum ConnectionUiState {
    Disconnected,
    Connecting {
        gateway: String,
    },
    Reconnecting {
        gateway: String,
        attempt: u32,
        next_retry_secs: u64,
        last_error: String,
    },
    Connected(Box<StatusInfo>),
}

struct OtpModalState {
    prompt: String,
    tokeninfo: String,
    code: String,
    focused_once: bool,
}

struct CertModalState {
    profile_name: String,
    fingerprint: String,
    message: String,
}

struct WgImportModalState {
    file_path: String,
    conf_text: String,
    error: Option<String>,
}

pub fn run_ui(
    rt: Arc<Runtime>,
    config_path: PathBuf,
    initial_profile: Option<String>,
    initial_tab: Option<UiTab>,
) -> Result<()> {
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980.0, 700.0])
            .with_min_inner_size([780.0, 540.0])
            .with_title("Rusty VPNClient — Multi-Provider Per-App VPN"),
        ..Default::default()
    };

    let rt_handle = rt.handle().clone();
    let res = eframe::run_native(
        "rusty-vpnclient",
        options,
        Box::new(move |cc| {
            configure_style(&cc.egui_ctx);
            let (controller, ev_rx) = spawn_controller(rt_handle, cc.egui_ctx.clone());
            controller.send(UiCommand::LoadInitial {
                config_path: config_path.clone(),
            });
            Ok(Box::new(RustyVpnClientApp::new(
                controller,
                ev_rx,
                config_path,
                initial_profile,
                initial_tab,
            )))
        }),
    )
    .map_err(|e| anyhow!("failed launching Rusty VPNClient UI: {e}"));
    // Drop `Arc<Runtime>` strictly on the main OS thread after eframe exits so a Tokio
    // worker never attempts blocking Runtime shutdown from within an async context.
    drop(rt);
    res
}

fn configure_style(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_corner_radius = egui::CornerRadius::same(8);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(6);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(6);
    ctx.set_visuals(visuals);
}

struct RustyVpnClientApp {
    controller: UiControllerHandle,
    ev_rx: mpsc::Receiver<UiEvent>,
    config_path: PathBuf,
    requested_initial_profile: Option<String>,
    app_config: AppConfig,
    keyring_available: bool,
    keyring_error: Option<String>,
    keyring_status: HashMap<String, bool>,
    wg_psk_status: HashMap<String, bool>,

    selected_profile: String,
    draft: ProfileConfig,
    draft_port_str: String,
    draft_table_str: String,
    draft_fwmark_str: String,
    draft_prio_str: String,
    draft_mtu_str: String,
    draft_routes_str: String,
    draft_mapped_cidrs_str: String,
    draft_password: String,
    draft_wg_private_key: String,
    draft_wg_preshared_key: String,
    draft_wg_dns_str: String,
    draft_wg_allowed_ips_str: String,
    draft_wg_keepalive_str: String,
    show_password: bool,
    show_wg_keys: bool,
    remember_secret: bool,
    set_as_default: bool,

    active_tab: UiTab,
    daemon_persistent: bool,
    daemon_unit_installed: bool,
    tray_autostart_enabled: bool,
    reconnect_count: u32,
    conn_state: ConnectionUiState,
    active_procs: Vec<ProcInfo>,
    user_procs: Vec<UserProcess>,
    user_proc_filter: String,
    custom_cmd: String,
    new_app_name: String,
    new_app_cmd: String,
    logs: VecDeque<String>,
    daemon_logs: Vec<String>,
    last_raw_daemon_logs: Vec<String>,
    cleared_daemon_logs_snapshot: Vec<String>,
    notice: Option<(bool, String)>,

    prev_tx_bytes: u64,
    prev_rx_bytes: u64,
    prev_sample_at: Option<Instant>,
    tx_kbps: f64,
    rx_kbps: f64,

    otp_modal: Option<OtpModalState>,
    otp_handled_for_phase: bool,
    cert_modal: Option<CertModalState>,
    cert_handled_for_fp: Option<String>,
    new_profile_modal: Option<String>,
    wg_import_modal: Option<WgImportModalState>,

    detected_install_label: String,
    update_checking: bool,
    update_installing: bool,
    update_progress: Option<String>,
    update_check: Option<UpdateCheckResult>,
    update_error: Option<String>,
    update_installed: Option<UpdateOutcome>,
    confirm_update_modal: Option<UpdateCheckResult>,
}

impl RustyVpnClientApp {
    fn new(
        controller: UiControllerHandle,
        ev_rx: mpsc::Receiver<UiEvent>,
        config_path: PathBuf,
        requested_initial_profile: Option<String>,
        initial_tab: Option<UiTab>,
    ) -> Self {
        let default_prof = ProfileConfig::default();
        let mut app = Self {
            controller,
            ev_rx,
            config_path,
            requested_initial_profile,
            app_config: AppConfig {
                saved_apps: default_saved_apps(),
                ..Default::default()
            },
            keyring_available: false,
            keyring_error: None,
            keyring_status: HashMap::new(),
            wg_psk_status: HashMap::new(),
            selected_profile: "work".to_string(),
            draft: default_prof.clone(),
            draft_port_str: default_prof.port.to_string(),
            draft_table_str: default_prof.table.to_string(),
            draft_fwmark_str: format!("0x{:x}", default_prof.fwmark),
            draft_prio_str: default_prof.rule_prio.to_string(),
            draft_mtu_str: default_prof.mtu.to_string(),
            draft_routes_str: String::new(),
            draft_mapped_cidrs_str: String::new(),
            draft_password: String::new(),
            draft_wg_private_key: String::new(),
            draft_wg_preshared_key: String::new(),
            draft_wg_dns_str: String::new(),
            draft_wg_allowed_ips_str: "0.0.0.0/0".to_string(),
            draft_wg_keepalive_str: "25".to_string(),
            show_password: false,
            show_wg_keys: false,
            remember_secret: true,
            set_as_default: true,
            active_tab: initial_tab.unwrap_or(UiTab::Connection),
            daemon_persistent: false,
            daemon_unit_installed: is_daemon_unit_installed(),
            tray_autostart_enabled: false,
            reconnect_count: 0,
            conn_state: ConnectionUiState::Disconnected,
            active_procs: Vec::new(),
            user_procs: Vec::new(),
            user_proc_filter: String::new(),
            custom_cmd: String::new(),
            new_app_name: String::new(),
            new_app_cmd: String::new(),
            logs: VecDeque::with_capacity(500),
            daemon_logs: Vec::new(),
            last_raw_daemon_logs: Vec::new(),
            cleared_daemon_logs_snapshot: Vec::new(),
            notice: None,
            prev_tx_bytes: 0,
            prev_rx_bytes: 0,
            prev_sample_at: None,
            tx_kbps: 0.0,
            rx_kbps: 0.0,
            otp_modal: None,
            otp_handled_for_phase: false,
            cert_modal: None,
            cert_handled_for_fp: None,
            new_profile_modal: None,
            wg_import_modal: None,
            detected_install_label: detect_install_method()
                .map(|m| m.display_label().to_string())
                .unwrap_or_else(|_| "Unknown".to_string()),
            update_checking: false,
            update_installing: false,
            update_progress: None,
            update_check: None,
            update_error: None,
            update_installed: None,
            confirm_update_modal: None,
        };
        app.sync_strings_from_draft();
        app
    }

    fn select_profile(&mut self, name: &str) {
        self.selected_profile = name.to_string();
        self.draft = self
            .app_config
            .profiles
            .get(name)
            .cloned()
            .unwrap_or_default();
        self.draft_password.clear();
        self.draft_wg_private_key.clear();
        self.draft_wg_preshared_key.clear();
        self.remember_secret = true;
        self.set_as_default = self.app_config.default_profile.as_deref() == Some(name);
        self.sync_strings_from_draft();
        self.controller.send(UiCommand::CheckProfileSecrets {
            name: name.to_string(),
            provider: self.draft.provider,
        });
    }

    fn sync_strings_from_draft(&mut self) {
        self.draft_port_str = self.draft.port.to_string();
        self.draft_table_str = self.draft.table.to_string();
        self.draft_fwmark_str = format!("0x{:x}", self.draft.fwmark);
        self.draft_prio_str = self.draft.rule_prio.to_string();
        self.draft_mtu_str = self.draft.mtu.to_string();
        self.draft_routes_str = self.draft.extra_routes.join(", ");
        self.draft_mapped_cidrs_str = self.draft.mapped_cidrs.join(", ");
        self.draft_wg_dns_str = self.draft.wireguard.dns_servers.join(", ");
        self.draft_wg_allowed_ips_str = if self.draft.wireguard.allowed_ips.is_empty() {
            "0.0.0.0/0".to_string()
        } else {
            self.draft.wireguard.allowed_ips.join(", ")
        };
        self.draft_wg_keepalive_str = self
            .draft
            .wireguard
            .persistent_keepalive
            .map(|k| k.to_string())
            .unwrap_or_default();
    }

    fn apply_strings_to_draft(&mut self) -> std::result::Result<(), String> {
        self.draft.port = self
            .draft_port_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "Port must be a valid number (1..=65535)".to_string())?;
        self.draft.table = self
            .draft_table_str
            .trim()
            .parse::<u32>()
            .map_err(|_| "Routing table must be a positive integer".to_string())?;
        let fw_s = self.draft_fwmark_str.trim();
        self.draft.fwmark =
            if let Some(h) = fw_s.strip_prefix("0x").or_else(|| fw_s.strip_prefix("0X")) {
                u32::from_str_radix(h, 16)
                    .map_err(|_| "Fwmark must be hex (e.g. 0x5650) or decimal".to_string())?
            } else {
                fw_s.parse::<u32>()
                    .map_err(|_| "Fwmark must be hex (e.g. 0x5650) or decimal".to_string())?
            };
        self.draft.rule_prio = self
            .draft_prio_str
            .trim()
            .parse::<u32>()
            .map_err(|_| "Rule priority must be an integer".to_string())?;
        self.draft.mtu = self
            .draft_mtu_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "MTU must be an integer (576..=9000)".to_string())?;
        self.draft.extra_routes = self
            .draft_routes_str
            .split([',', '\n', ';'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let raw_mapped: Vec<String> = self
            .draft_mapped_cidrs_str
            .split([',', '\n', ';'])
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.draft.mapped_cidrs =
            canonicalize_mapped_cidrs(&raw_mapped).map_err(|e| format!("{e:#}"))?;

        if self.draft.provider == VpnProvider::WireGuard {
            self.draft.wireguard.dns_servers = self
                .draft_wg_dns_str
                .split([',', '\n', ';', ' '])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            self.draft.wireguard.allowed_ips = self
                .draft_wg_allowed_ips_str
                .split([',', '\n', ';'])
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let ka_trimmed = self.draft_wg_keepalive_str.trim();
            self.draft.wireguard.persistent_keepalive =
                if ka_trimmed.is_empty() {
                    None
                } else {
                    Some(ka_trimmed.parse::<u16>().map_err(|_| {
                        "Persistent keepalive must be an integer (seconds)".to_string()
                    })?)
                };
        }

        self.draft.validate().map_err(|e| format!("{e:#}"))?;
        Ok(())
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.ev_rx.try_recv() {
            match ev {
                UiEvent::ConfigLoaded {
                    config,
                    keyring_status,
                    wg_psk_status,
                    keyring_available,
                    keyring_error,
                } => {
                    self.app_config = config;
                    self.keyring_status = keyring_status;
                    self.wg_psk_status = wg_psk_status;
                    self.keyring_available = keyring_available;
                    self.keyring_error = keyring_error;

                    let initial = self
                        .requested_initial_profile
                        .take()
                        .filter(|p| self.app_config.profiles.contains_key(p))
                        .or_else(|| self.app_config.default_profile.clone())
                        .or_else(|| {
                            let mut keys: Vec<_> =
                                self.app_config.profiles.keys().cloned().collect();
                            keys.sort();
                            keys.into_iter().next()
                        });

                    if let Some(name) = initial {
                        self.select_profile(&name);
                    } else {
                        self.selected_profile = "work".to_string();
                        self.draft = ProfileConfig::default();
                        self.sync_strings_from_draft();
                    }
                }
                UiEvent::ConfigReloaded(reloaded) => {
                    let prev_saved = self
                        .app_config
                        .profiles
                        .get(&self.selected_profile)
                        .cloned();
                    let was_clean = prev_saved.as_ref() == Some(&self.draft)
                        && self.draft_password.is_empty()
                        && self.draft_wg_private_key.is_empty()
                        && self.draft_wg_preshared_key.is_empty();
                    self.app_config = reloaded;
                    if was_clean {
                        if let Some(updated) = self
                            .app_config
                            .profiles
                            .get(&self.selected_profile)
                            .cloned()
                        {
                            self.draft = updated;
                            self.sync_strings_from_draft();
                        }
                    }
                }
                UiEvent::ProfileSaved {
                    name,
                    profile,
                    has_secret,
                    has_wg_psk,
                    secret_updated,
                    message,
                } => {
                    self.app_config.profiles.insert(name.clone(), profile);
                    if self.set_as_default || self.app_config.default_profile.is_none() {
                        self.app_config.default_profile = Some(name.clone());
                    }
                    self.keyring_status.insert(name.clone(), has_secret);
                    self.wg_psk_status.insert(name, has_wg_psk);
                    if secret_updated {
                        self.draft_password.clear();
                        self.draft_wg_private_key.clear();
                        self.draft_wg_preshared_key.clear();
                    }
                    let final_msg = if matches!(
                        self.conn_state,
                        ConnectionUiState::Connected(_)
                            | ConnectionUiState::Connecting { .. }
                            | ConnectionUiState::Reconnecting { .. }
                    ) {
                        format!("{message} Reconnect to apply updated network/subnet settings.")
                    } else {
                        message
                    };
                    self.notice = Some((false, final_msg));
                }
                UiEvent::ProfileDeleted { name } => {
                    self.app_config.profiles.remove(&name);
                    self.keyring_status.remove(&name);
                    self.wg_psk_status.remove(&name);
                    if self.app_config.default_profile.as_deref() == Some(name.as_str()) {
                        self.app_config.default_profile =
                            self.app_config.profiles.keys().next().cloned();
                    }
                    let next = self
                        .app_config
                        .default_profile
                        .clone()
                        .or_else(|| self.app_config.profiles.keys().next().cloned())
                        .unwrap_or_else(|| "work".to_string());
                    self.select_profile(&next);
                    self.notice = Some((false, format!("Deleted profile '{name}'.")));
                }
                UiEvent::SecretPresence {
                    name,
                    has_secret,
                    has_wg_psk,
                } => {
                    self.keyring_status.insert(name.clone(), has_secret);
                    self.wg_psk_status.insert(name, has_wg_psk);
                }
                UiEvent::Connecting { gateway } => {
                    self.conn_state = ConnectionUiState::Connecting { gateway };
                    self.notice = None;
                }
                UiEvent::OtpRequested { prompt, tokeninfo } => {
                    self.otp_modal = Some(OtpModalState {
                        prompt,
                        tokeninfo,
                        code: String::new(),
                        focused_once: false,
                    });
                }
                UiEvent::CertUntrusted {
                    profile_name,
                    fingerprint,
                    message,
                } => {
                    self.conn_state = ConnectionUiState::Disconnected;
                    self.otp_modal = None;
                    self.cert_modal = Some(CertModalState {
                        profile_name,
                        fingerprint,
                        message,
                    });
                }
                UiEvent::Connected(status) => {
                    self.otp_modal = None;
                    self.conn_state = ConnectionUiState::Connected(Box::new(status));
                    self.notice = Some((false, "VPN tunnel connected.".to_string()));
                }
                UiEvent::DaemonSnapshot(snap) => {
                    self.daemon_persistent = snap.persistent;
                    self.reconnect_count = snap.reconnect_count;
                    self.active_procs = snap.procs;
                    if !snap.recent_logs.is_empty() {
                        self.last_raw_daemon_logs = snap.recent_logs.clone();
                        if self.cleared_daemon_logs_snapshot.is_empty() {
                            self.daemon_logs = snap.recent_logs;
                        } else {
                            let cleared = &self.cleared_daemon_logs_snapshot;
                            let recent = &snap.recent_logs;
                            let max_k = cleared.len().min(recent.len());
                            let matched_k = (1..=max_k)
                                .rev()
                                .find(|&k| cleared[cleared.len() - k..] == recent[..k]);
                            if let Some(k) = matched_k {
                                self.daemon_logs = recent[k..].to_vec();
                            } else {
                                self.cleared_daemon_logs_snapshot.clear();
                                self.daemon_logs = snap.recent_logs;
                            }
                        }
                    }

                    if !matches!(snap.phase, ConnectionPhase::OtpRequired { .. }) {
                        self.otp_handled_for_phase = false;
                        if self.daemon_persistent {
                            self.otp_modal = None;
                        }
                    }
                    if !matches!(snap.phase, ConnectionPhase::CertUntrusted { .. }) {
                        self.cert_handled_for_fp = None;
                    }

                    match snap.phase {
                        ConnectionPhase::Idle => {
                            if !matches!(self.conn_state, ConnectionUiState::Disconnected) {
                                self.conn_state = ConnectionUiState::Disconnected;
                                self.tx_kbps = 0.0;
                                self.rx_kbps = 0.0;
                                self.prev_sample_at = None;
                            }
                        }
                        ConnectionPhase::Connecting { gateway, .. } => {
                            self.conn_state = ConnectionUiState::Connecting { gateway };
                        }
                        ConnectionPhase::OtpRequired {
                            prompt, tokeninfo, ..
                        } => {
                            if self.otp_modal.is_none() && !self.otp_handled_for_phase {
                                self.otp_modal = Some(OtpModalState {
                                    prompt,
                                    tokeninfo,
                                    code: String::new(),
                                    focused_once: false,
                                });
                            }
                        }
                        ConnectionPhase::CertUntrusted {
                            profile_name,
                            fingerprint,
                            message,
                        } => {
                            self.conn_state = ConnectionUiState::Disconnected;
                            if self.cert_modal.is_none()
                                && self.cert_handled_for_fp.as_deref() != Some(fingerprint.as_str())
                            {
                                self.cert_handled_for_fp = Some(fingerprint.clone());
                                self.cert_modal = Some(CertModalState {
                                    profile_name,
                                    fingerprint,
                                    message,
                                });
                            }
                        }
                        ConnectionPhase::Reconnecting {
                            gateway,
                            attempt,
                            next_retry_secs,
                            last_error,
                            ..
                        } => {
                            self.conn_state = ConnectionUiState::Reconnecting {
                                gateway,
                                attempt,
                                next_retry_secs,
                                last_error,
                            };
                        }
                        ConnectionPhase::Connected(s) => {
                            let now = Instant::now();
                            if let Some(prev_t) = self.prev_sample_at {
                                let dt = now.duration_since(prev_t).as_secs_f64();
                                if dt > 0.2 {
                                    let dtx = s.tx_bytes.saturating_sub(self.prev_tx_bytes) as f64;
                                    let drx = s.rx_bytes.saturating_sub(self.prev_rx_bytes) as f64;
                                    self.tx_kbps = (dtx / 1024.0) / dt;
                                    self.rx_kbps = (drx / 1024.0) / dt;
                                }
                            }
                            self.prev_tx_bytes = s.tx_bytes;
                            self.prev_rx_bytes = s.rx_bytes;
                            self.prev_sample_at = Some(now);
                            self.conn_state = ConnectionUiState::Connected(Box::new(s));
                        }
                        ConnectionPhase::Error { message, .. } => {
                            self.conn_state = ConnectionUiState::Disconnected;
                            self.notice = Some((true, message));
                        }
                    }
                }
                UiEvent::DaemonOffline => {
                    self.daemon_persistent = false;
                    self.reconnect_count = 0;
                    self.active_procs.clear();
                    if matches!(
                        self.conn_state,
                        ConnectionUiState::Connected(_) | ConnectionUiState::Reconnecting { .. }
                    ) {
                        self.conn_state = ConnectionUiState::Disconnected;
                        self.tx_kbps = 0.0;
                        self.rx_kbps = 0.0;
                        self.prev_sample_at = None;
                    }
                }
                UiEvent::DaemonInstallStatus(installed) => {
                    self.daemon_unit_installed = installed;
                }
                UiEvent::StatusUpdated { status, procs } => {
                    self.active_procs = procs;
                    match status {
                        Some(s) => {
                            let now = Instant::now();
                            if let Some(prev_t) = self.prev_sample_at {
                                let dt = now.duration_since(prev_t).as_secs_f64();
                                if dt > 0.2 {
                                    let dtx = s.tx_bytes.saturating_sub(self.prev_tx_bytes) as f64;
                                    let drx = s.rx_bytes.saturating_sub(self.prev_rx_bytes) as f64;
                                    self.tx_kbps = (dtx / 1024.0) / dt;
                                    self.rx_kbps = (drx / 1024.0) / dt;
                                }
                            }
                            self.prev_tx_bytes = s.tx_bytes;
                            self.prev_rx_bytes = s.rx_bytes;
                            self.prev_sample_at = Some(now);
                            self.conn_state = ConnectionUiState::Connected(Box::new(s));
                        }
                        None => {
                            if matches!(self.conn_state, ConnectionUiState::Connected(_)) {
                                self.conn_state = ConnectionUiState::Disconnected;
                                self.tx_kbps = 0.0;
                                self.rx_kbps = 0.0;
                                self.prev_sample_at = None;
                            }
                        }
                    }
                }
                UiEvent::UserProcesses(procs) => {
                    self.user_procs = procs;
                }
                UiEvent::TrayAutostartStatus(enabled) => {
                    self.tray_autostart_enabled = enabled;
                }
                UiEvent::LogLine(line) => {
                    if self.logs.len() >= 500 {
                        self.logs.pop_front();
                    }
                    self.logs.push_back(line);
                }
                UiEvent::Notice { is_error, text } => {
                    if is_error && matches!(self.conn_state, ConnectionUiState::Connecting { .. }) {
                        self.conn_state = ConnectionUiState::Disconnected;
                        self.otp_modal = None;
                    }
                    self.notice = Some((is_error, text));
                }
                UiEvent::UpdateCheckResult(res) => {
                    self.update_checking = false;
                    match res {
                        Ok(info) => {
                            self.update_error = None;
                            self.update_check = Some(info);
                        }
                        Err(e) => {
                            self.update_error = Some(e);
                        }
                    }
                }
                UiEvent::UpdateProgress(msg) => {
                    self.update_progress = Some(msg);
                }
                UiEvent::UpdateFinished(res) => {
                    self.update_installing = false;
                    self.update_progress = None;
                    match res {
                        Ok(outcome) => {
                            self.update_error = None;
                            self.update_installed = Some(outcome);
                        }
                        Err(e) => {
                            self.update_error = Some(e);
                        }
                    }
                }
            }
        }
    }

    fn save_current_profile(&mut self) -> bool {
        if let Err(msg) = self.apply_strings_to_draft() {
            self.notice = Some((true, msg));
            return false;
        }
        self.sync_strings_from_draft();
        let password_action = if !self.draft_password.is_empty() && self.remember_secret {
            SecretAction::Save(self.draft_password.clone())
        } else {
            SecretAction::KeepExisting
        };
        let wg_private_key_action = if !self.draft_wg_private_key.is_empty() && self.remember_secret
        {
            SecretAction::Save(self.draft_wg_private_key.trim().to_string())
        } else {
            SecretAction::KeepExisting
        };
        let wg_preshared_key_action =
            if !self.draft_wg_preshared_key.is_empty() && self.remember_secret {
                SecretAction::Save(self.draft_wg_preshared_key.trim().to_string())
            } else {
                SecretAction::KeepExisting
            };

        self.controller.send(UiCommand::SaveProfile {
            name: self.selected_profile.clone(),
            profile: self.draft.clone(),
            password_action,
            wg_private_key_action,
            wg_preshared_key_action,
            set_default: self.set_as_default,
        });
        true
    }

    fn auto_save_existing_profile_toggles(&mut self) {
        if !self
            .app_config
            .profiles
            .contains_key(&self.selected_profile)
        {
            return;
        }
        if self.apply_strings_to_draft().is_ok() {
            self.sync_strings_from_draft();
            self.controller.send(UiCommand::SaveProfile {
                name: self.selected_profile.clone(),
                profile: self.draft.clone(),
                password_action: SecretAction::KeepExisting,
                wg_private_key_action: SecretAction::KeepExisting,
                wg_preshared_key_action: SecretAction::KeepExisting,
                set_default: self.set_as_default,
            });
        }
    }

    fn connect_current_profile(&mut self) {
        if let Err(msg) = self.apply_strings_to_draft() {
            self.notice = Some((true, msg));
            return;
        }
        self.sync_strings_from_draft();

        let has_new_secret = !self.draft_password.is_empty()
            || !self.draft_wg_private_key.is_empty()
            || !self.draft_wg_preshared_key.is_empty();
        let profile_changed =
            self.app_config.profiles.get(&self.selected_profile) != Some(&self.draft);
        if profile_changed || (has_new_secret && self.remember_secret) {
            let save_secret = has_new_secret && self.remember_secret;
            self.controller.send(UiCommand::SaveProfile {
                name: self.selected_profile.clone(),
                profile: self.draft.clone(),
                password_action: if save_secret && !self.draft_password.is_empty() {
                    SecretAction::Save(self.draft_password.clone())
                } else {
                    SecretAction::KeepExisting
                },
                wg_private_key_action: if save_secret && !self.draft_wg_private_key.is_empty() {
                    SecretAction::Save(self.draft_wg_private_key.trim().to_string())
                } else {
                    SecretAction::KeepExisting
                },
                wg_preshared_key_action: if save_secret && !self.draft_wg_preshared_key.is_empty() {
                    SecretAction::Save(self.draft_wg_preshared_key.trim().to_string())
                } else {
                    SecretAction::KeepExisting
                },
                set_default: self.set_as_default,
            });
        }

        let override_pw = if self.draft_password.is_empty() {
            None
        } else {
            Some(self.draft_password.clone())
        };
        let override_wg_priv = if self.draft_wg_private_key.trim().is_empty() {
            None
        } else {
            Some(self.draft_wg_private_key.trim().to_string())
        };
        let override_wg_psk = if self.draft_wg_preshared_key.trim().is_empty() {
            None
        } else {
            Some(self.draft_wg_preshared_key.trim().to_string())
        };

        let gw = self
            .draft
            .host
            .clone()
            .unwrap_or_else(|| "gateway".to_string());
        self.otp_handled_for_phase = false;
        self.cert_handled_for_fp = None;
        self.conn_state = ConnectionUiState::Connecting {
            gateway: format!("{gw}:{}", self.draft.port),
        };
        self.controller.send(UiCommand::Connect {
            profile_name: self.selected_profile.clone(),
            profile: self.draft.clone(),
            override_password: override_pw,
            override_wg_private_key: override_wg_priv,
            override_wg_preshared_key: override_wg_psk,
        });
    }

    fn active_socket_path(&self) -> PathBuf {
        let s = if self.draft.socket_path.trim().is_empty() {
            DEFAULT_SOCKET_PATH
        } else {
            self.draft.socket_path.trim()
        };
        PathBuf::from(s)
    }
}

impl eframe::App for RustyVpnClientApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_events();

        // Top Bar
        egui::Panel::top("top_bar").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                paint_brand_logo(ui);
                ui.heading("Rusty VPNClient");
                ui.label(
                    egui::RichText::new(format!("v{CURRENT_VERSION}"))
                        .small()
                        .weak(),
                );
                if let Some(ref outcome) = self.update_installed {
                    if ui
                        .small_button(
                            egui::RichText::new(format!("Restart GUI (v{})", outcome.to_version))
                                .color(egui::Color32::from_rgb(52, 211, 153))
                                .strong(),
                        )
                        .clicked()
                    {
                        self.active_tab = UiTab::StatusLogs;
                    }
                } else if let Some(ref info) = self.update_check {
                    if info.update_available
                        && ui
                            .small_button(
                                egui::RichText::new(format!("Update v{}", info.latest_version))
                                    .color(egui::Color32::from_rgb(56, 189, 248))
                                    .strong(),
                            )
                            .clicked()
                    {
                        self.active_tab = UiTab::StatusLogs;
                    }
                }
                ui.separator();

                match &self.conn_state {
                    ConnectionUiState::Disconnected => {
                        paint_status_dot(ui, egui::Color32::from_rgb(148, 163, 184));
                        ui.label(
                            egui::RichText::new("Disconnected")
                                .color(egui::Color32::from_rgb(148, 163, 184))
                                .strong(),
                        );
                    }
                    ConnectionUiState::Connecting { gateway } => {
                        ui.spinner();
                        ui.label(
                            egui::RichText::new(format!("Connecting to {gateway}..."))
                                .color(egui::Color32::from_rgb(251, 191, 36))
                                .strong(),
                        );
                    }
                    ConnectionUiState::Reconnecting {
                        gateway,
                        attempt,
                        next_retry_secs,
                        ..
                    } => {
                        ui.spinner();
                        ui.label(
                            egui::RichText::new(format!(
                                "Reconnecting to {gateway} (#{attempt}, retry {next_retry_secs}s)"
                            ))
                            .color(egui::Color32::from_rgb(251, 191, 36))
                            .strong(),
                        );
                    }
                    ConnectionUiState::Connected(s) => {
                        let extra = if self.reconnect_count > 0 {
                            format!(" | reconnected {}x", self.reconnect_count)
                        } else {
                            String::new()
                        };
                        let prov = if s.provider.is_empty() {
                            String::new()
                        } else {
                            format!("{} | ", s.provider)
                        };
                        paint_status_dot(ui, egui::Color32::from_rgb(52, 211, 153));
                        ui.label(
                            egui::RichText::new(format!(
                                "Connected ({prov}{} | {}{extra})",
                                s.iface, s.local_ip
                            ))
                            .color(egui::Color32::from_rgb(52, 211, 153))
                            .strong(),
                        );
                    }
                }

                ui.separator();
                if self.daemon_persistent {
                    ui.horizontal(|ui| {
                        paint_status_dot(ui, egui::Color32::from_rgb(52, 211, 153));
                        ui.label(
                            egui::RichText::new("Daemon Ready")
                                .small()
                                .color(egui::Color32::from_rgb(52, 211, 153)),
                        )
                        .on_hover_text(
                            "Background systemd daemon active: passwordless connect & auto-reconnect enabled",
                        );
                    });
                } else if self.daemon_unit_installed {
                    if ui
                        .small_button("Start Daemon")
                        .on_hover_text("Start rusty-vpnclient.service")
                        .clicked()
                    {
                        self.controller.send(UiCommand::StartDaemon);
                    }
                } else if ui
                    .small_button("Install App (Daemon + UI + Tray)")
                    .clicked()
                {
                    self.controller.send(UiCommand::InstallDaemon);
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    match &self.conn_state {
                        ConnectionUiState::Connected(_) => {
                            if ui
                                .button(
                                    egui::RichText::new("Disconnect")
                                        .color(egui::Color32::from_rgb(248, 113, 113)),
                                )
                                .clicked()
                            {
                                self.controller.send(UiCommand::Disconnect {
                                    socket_path: self.active_socket_path(),
                                });
                            }
                        }
                        ConnectionUiState::Reconnecting { .. } => {
                            if ui
                                .button(
                                    egui::RichText::new("Disconnect")
                                        .color(egui::Color32::from_rgb(248, 113, 113)),
                                )
                                .clicked()
                            {
                                self.controller.send(UiCommand::Disconnect {
                                    socket_path: self.active_socket_path(),
                                });
                            }
                            if ui.button("Retry Now").clicked() {
                                self.controller.send(UiCommand::ReconnectNow);
                            }
                        }
                        ConnectionUiState::Connecting { .. } => {
                            if ui.button("Cancel").clicked() {
                                self.controller.send(UiCommand::CancelOtp);
                                self.conn_state = ConnectionUiState::Disconnected;
                            }
                        }
                        ConnectionUiState::Disconnected => {
                            if ui
                                .button(
                                    egui::RichText::new("Connect")
                                        .color(egui::Color32::from_rgb(52, 211, 153))
                                        .strong(),
                                )
                                .clicked()
                            {
                                self.connect_current_profile();
                            }
                        }
                    }

                    ui.separator();
                    ui.selectable_value(&mut self.active_tab, UiTab::StatusLogs, "Status & Logs");
                    ui.selectable_value(&mut self.active_tab, UiTab::Apps, "Apps & Isolation");
                    ui.selectable_value(&mut self.active_tab, UiTab::Connection, "Connection");
                });
            });
            ui.add_space(4.0);
        });

        // Left Sidebar: Profiles
        egui::Panel::left("profiles_sidebar")
            .resizable(true)
            .default_size(230.0)
            .min_size(185.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.strong("Profiles");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.small_button("+ New").clicked() {
                            self.new_profile_modal = Some(String::new());
                        }
                    });
                });
                ui.separator();

                let mut profile_names: Vec<String> =
                    self.app_config.profiles.keys().cloned().collect();
                if !profile_names.contains(&self.selected_profile) {
                    profile_names.push(self.selected_profile.clone());
                }
                profile_names.sort();

                egui::ScrollArea::vertical()
                    .max_height(ui.available_height() - 95.0)
                    .show(ui, |ui| {
                        for name in profile_names {
                            let is_sel = self.selected_profile == name;
                            let is_def =
                                self.app_config.default_profile.as_deref() == Some(name.as_str());
                            let prov = if is_sel {
                                self.draft.provider.short_name()
                            } else {
                                self.app_config
                                    .profiles
                                    .get(&name)
                                    .map(|p| p.provider.short_name())
                                    .unwrap_or("FortiGate")
                            };
                            let has_key = *self.keyring_status.get(&name).unwrap_or(&false);
                            let mut label = format!("{name} [{prov}]");
                            if is_def {
                                label.push_str(" [default]");
                            }
                            if has_key {
                                label.push_str(" [key]");
                            }
                            if ui.selectable_label(is_sel, label).clicked() && !is_sel {
                                self.select_profile(&name);
                            }
                        }
                    });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.add_space(6.0);
                    if self.keyring_available {
                        ui.horizontal(|ui| {
                            paint_status_dot(ui, egui::Color32::from_rgb(52, 211, 153));
                            ui.label(
                                egui::RichText::new("System Keyring Ready")
                                    .small()
                                    .color(egui::Color32::from_rgb(52, 211, 153)),
                            );
                        });
                    } else {
                        let msg = self
                            .keyring_error
                            .as_deref()
                            .unwrap_or("Keyring unavailable");
                        ui.horizontal(|ui| {
                            paint_status_dot(ui, egui::Color32::from_rgb(251, 191, 36));
                            ui.label(
                                egui::RichText::new("Keyring unavailable")
                                    .small()
                                    .color(egui::Color32::from_rgb(251, 191, 36)),
                            )
                            .on_hover_text(msg);
                        });
                    }
                    ui.separator();
                    let can_delete = self
                        .app_config
                        .profiles
                        .contains_key(&self.selected_profile);
                    if ui
                        .add_enabled(can_delete, egui::Button::new("Delete Selected Profile"))
                        .clicked()
                    {
                        self.controller.send(UiCommand::DeleteProfile {
                            name: self.selected_profile.clone(),
                        });
                    }
                });
            });

        // Main Central Panel
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some((is_err, ref text)) = self.notice.clone() {
                let (bg, fg) = if is_err {
                    (
                        egui::Color32::from_rgb(69, 26, 26),
                        egui::Color32::from_rgb(254, 202, 202),
                    )
                } else {
                    (
                        egui::Color32::from_rgb(20, 62, 52),
                        egui::Color32::from_rgb(167, 243, 208),
                    )
                };
                egui::Frame::new()
                    .fill(bg)
                    .corner_radius(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(text).color(fg));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("Dismiss").clicked() {
                                        self.notice = None;
                                    }
                                },
                            );
                        });
                    });
                ui.add_space(6.0);
            }

            match self.active_tab {
                UiTab::Connection => self.render_connection_tab(ui),
                UiTab::Apps => self.render_apps_tab(ui),
                UiTab::StatusLogs => self.render_status_logs_tab(ui),
            }
        });

        self.render_modals(ui.ctx());
    }
}

impl RustyVpnClientApp {
    fn render_connection_tab(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(format!("Profile: {}", self.selected_profile));
                ui.add_space(12.0);
                ui.checkbox(&mut self.set_as_default, "Default profile");
                if self.draft.provider == VpnProvider::WireGuard {
                    ui.add_space(12.0);
                    if ui.button("Import WireGuard .conf...").clicked() {
                        self.wg_import_modal = Some(WgImportModalState {
                            file_path: String::new(),
                            conf_text: String::new(),
                            error: None,
                        });
                    }
                }
            });
            ui.label(
                egui::RichText::new(format!("Config file: {}", self.config_path.display()))
                    .small()
                    .weak(),
            );
            ui.add_space(8.0);

            egui::Grid::new("provider_grid")
                .num_columns(2)
                .spacing([12.0, 8.0])
                .show(ui, |ui| {
                    ui.label("VPN Provider:");
                    let prev_provider = self.draft.provider;
                    egui::ComboBox::from_id_salt("provider_combo")
                        .width(340.0)
                        .selected_text(self.draft.provider.display_name())
                        .show_ui(ui, |ui| {
                            for &prov in VpnProvider::all() {
                                ui.selectable_value(
                                    &mut self.draft.provider,
                                    prov,
                                    prov.display_name(),
                                );
                            }
                        });
                    if self.draft.provider != prev_provider {
                        let new_prov = self.draft.provider;
                        if self.draft.port == prev_provider.default_port()
                            || self.draft_port_str.trim()
                                == prev_provider.default_port().to_string()
                        {
                            self.draft.port = new_prov.default_port();
                            self.draft_port_str = self.draft.port.to_string();
                        }
                        if self.draft.mtu == prev_provider.default_mtu()
                            || self.draft_mtu_str.trim() == prev_provider.default_mtu().to_string()
                        {
                            self.draft.mtu = new_prov.default_mtu();
                            self.draft_mtu_str = self.draft.mtu.to_string();
                        }
                        self.controller.send(UiCommand::CheckProfileSecrets {
                            name: self.selected_profile.clone(),
                            provider: new_prov,
                        });
                    }
                    ui.end_row();
                });

            ui.add_space(6.0);

            if self.draft.provider == VpnProvider::WireGuard {
                self.render_wireguard_fields(ui);
            } else {
                self.render_tls_provider_fields(ui);
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            ui.strong("Reliability");
            if ui
                .checkbox(
                    &mut self.draft.auto_reconnect,
                    "Auto-reconnect if connection drops (keeps kill-switch active)",
                )
                .changed()
            {
                self.auto_save_existing_profile_toggles();
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            ui.strong("Routing Scope");
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .radio_value(
                        &mut self.draft.route_all_host,
                        false,
                        "Selected apps only (per-app isolation + mapped subnets)",
                    )
                    .changed()
                    || ui
                        .radio_value(
                            &mut self.draft.route_all_host,
                            true,
                            "Entire PC (route all host traffic & DNS through VPN)",
                        )
                        .changed()
                {
                    self.auto_save_existing_profile_toggles();
                }
            });
            ui.label(
                egui::RichText::new(
                    "In Entire PC mode, localhost and local LAN/Docker networks stay direct, and host routing / DNS rules are restored automatically on disconnect.",
                )
                .small()
                .weak(),
            );
            if ui
                .checkbox(
                    &mut self.draft.bypass_tailscale,
                    "Bypass Tailscale (keep 100.64.0.0/10, fd7a:115c:a1e0::/48 & *.ts.net MagicDNS direct)",
                )
                .on_hover_text(
                    "When coexisting with Tailscale in Full-PC mode, keeps Tailscale peer traffic and MagicDNS direct unless the corporate VPN itself uses 100.64.0.0/10",
                )
                .changed()
            {
                self.auto_save_existing_profile_toggles();
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            ui.strong("Mapped VPN Subnets (All Apps)");
            ui.add_space(4.0);
            egui::Grid::new("mapped_cidrs_grid")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Mapped CIDRs / IPs:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.draft_mapped_cidrs_str)
                            .desired_width(460.0)
                            .hint_text("10.10.0.0/16, 10.10.1.100/32 (reachable from any app without rusty-vpnclient run)"),
                    );
                    ui.end_row();
                });
            ui.label(
                egui::RichText::new(
                    "Traffic to these IPv4 subnets/IPs from ANY app on your PC routes through the VPN. Everything else stays direct (except apps launched in the VPN cgroup).",
                )
                .small()
                .weak(),
            );

            ui.add_space(8.0);
            egui::CollapsingHeader::new("Advanced Per-App Networking")
                .default_open(false)
                .show(ui, |ui| {
                    egui::Grid::new("adv_grid")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Tunnel Mode (isolated apps):");
                            ui.horizontal(|ui| {
                                if ui
                                    .radio_value(
                                        &mut self.draft.split_tunnel,
                                        false,
                                        "Full-tunnel (all app traffic via VPN)",
                                    )
                                    .changed()
                                    || ui
                                        .radio_value(
                                            &mut self.draft.split_tunnel,
                                            true,
                                            "Split-tunnel (VPN subnets only)",
                                        )
                                        .changed()
                                {
                                    self.auto_save_existing_profile_toggles();
                                }
                            });
                            ui.end_row();

                            ui.label("Extra CIDRs (split mode):");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft_routes_str)
                                    .desired_width(360.0)
                                    .hint_text("10.20.0.0/16, 192.168.50.0/24"),
                            );
                            ui.end_row();

                            ui.label("DNS Capture:");
                            let prev_dns_capture = self.draft.dns_capture;
                            egui::ComboBox::from_id_salt("dns_capture_combo")
                                .selected_text(self.draft.dns_capture.to_string())
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(
                                        &mut self.draft.dns_capture,
                                        DnsCaptureMode::Resolv,
                                        "resolv (127.0.0.53/54 + resolv.conf)",
                                    );
                                    ui.selectable_value(
                                        &mut self.draft.dns_capture,
                                        DnsCaptureMode::All,
                                        "all (all port 53 from VPN apps)",
                                    );
                                    ui.selectable_value(
                                        &mut self.draft.dns_capture,
                                        DnsCaptureMode::None,
                                        "none",
                                    );
                                });
                            if self.draft.dns_capture != prev_dns_capture {
                                self.auto_save_existing_profile_toggles();
                            }
                            ui.end_row();

                            ui.label("Split-Horizon DNS:");
                            if ui
                                .checkbox(
                                    &mut self.draft.dns_fallback_on_nxdomain,
                                    "Fallback to public DNS (1.1.1.1 / 8.8.8.8) on VPN NXDOMAIN",
                                )
                                .on_hover_text(
                                    "Fixes corporate split-horizon zones where internal VPN DNS lacks public subdomains (tries inside VPN tunnel first, then bypasses if blocked; skips .local/.internal/.lan/.ts.net)",
                                )
                                .changed()
                            {
                                self.auto_save_existing_profile_toggles();
                            }
                            ui.end_row();

                            ui.label("IPv6 Leak Protection:");
                            let mut block_v6 = !self.draft.allow_ipv6;
                            if ui
                                .checkbox(
                                    &mut block_v6,
                                    "Block IPv6 traffic & AAAA queries for isolated apps",
                                )
                                .changed()
                            {
                                self.draft.allow_ipv6 = !block_v6;
                                self.auto_save_existing_profile_toggles();
                            }
                            ui.end_row();

                            ui.label("TUN Interface:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft.iface)
                                    .desired_width(180.0),
                            );
                            ui.end_row();

                            ui.label("Cgroup v2 Name:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft.cgroup)
                                    .desired_width(180.0),
                            );
                            ui.end_row();

                            ui.label("Routing Table / Fwmark / Prio:");
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_table_str)
                                        .desired_width(60.0),
                                );
                                ui.label("fwmark:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_fwmark_str)
                                        .desired_width(80.0),
                                );
                                ui.label("prio:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.draft_prio_str)
                                        .desired_width(60.0),
                                );
                            });
                            ui.end_row();

                            ui.label("MTU:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft_mtu_str)
                                    .desired_width(80.0),
                            );
                            ui.end_row();

                            ui.label("Control Socket Path:");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.draft.socket_path)
                                    .desired_width(340.0),
                            );
                            ui.end_row();
                        });

                    if ui.small_button("Reset Networking to Defaults").clicked() {
                        self.draft.iface = DEFAULT_IFACE.to_string();
                        self.draft.cgroup = DEFAULT_CGROUP.to_string();
                        self.draft.table = DEFAULT_TABLE;
                        self.draft.fwmark = DEFAULT_FWMARK;
                        self.draft.rule_prio = DEFAULT_RULE_PRIO;
                        self.draft.mtu = self.draft.provider.default_mtu();
                        self.draft.socket_path = DEFAULT_SOCKET_PATH.to_string();
                        self.sync_strings_from_draft();
                    }
                });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("Save Profile").clicked() {
                    self.save_current_profile();
                }
                let is_connected = matches!(
                    self.conn_state,
                    ConnectionUiState::Connected(_)
                        | ConnectionUiState::Connecting { .. }
                        | ConnectionUiState::Reconnecting { .. }
                );
                if ui
                    .add_enabled(!is_connected, egui::Button::new("Save & Connect"))
                    .clicked()
                    && self.save_current_profile()
                {
                    self.connect_current_profile();
                }
                let has_unsaved = self
                    .app_config
                    .profiles
                    .get(&self.selected_profile)
                    .is_some_and(|saved| saved != &self.draft)
                    || !self.draft_password.is_empty()
                    || !self.draft_wg_private_key.is_empty()
                    || !self.draft_wg_preshared_key.is_empty();
                if has_unsaved {
                    ui.label(
                        egui::RichText::new("Unsaved changes")
                            .small()
                            .color(egui::Color32::from_rgb(251, 191, 36)),
                    );
                }
            });
        });
    }

    fn render_tls_provider_fields(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("conn_tls_fields")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Gateway Host:");
                let mut host_s = self.draft.host.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut host_s)
                            .desired_width(320.0)
                            .hint_text("vpn.company.com"),
                    )
                    .changed()
                {
                    self.draft.host = if host_s.trim().is_empty() {
                        None
                    } else {
                        Some(host_s)
                    };
                }
                ui.end_row();

                ui.label("Port:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft_port_str)
                        .desired_width(90.0)
                        .hint_text("443"),
                );
                ui.end_row();

                ui.label("Username:");
                let mut user_s = self.draft.username.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut user_s)
                            .desired_width(320.0)
                            .hint_text("alice"),
                    )
                    .changed()
                {
                    self.draft.username = if user_s.trim().is_empty() {
                        None
                    } else {
                        Some(user_s)
                    };
                }
                ui.end_row();

                if self.draft.provider.supports_realm() {
                    ui.label(self.draft.provider.realm_label());
                    let mut realm_s = self.draft.realm.clone().unwrap_or_default();
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut realm_s)
                                .desired_width(320.0)
                                .hint_text("leave empty unless required"),
                        )
                        .changed()
                    {
                        self.draft.realm = if realm_s.trim().is_empty() {
                            None
                        } else {
                            Some(realm_s)
                        };
                    }
                    ui.end_row();
                }

                ui.label("Password:");
                ui.horizontal(|ui| {
                    let has_saved = *self
                        .keyring_status
                        .get(&self.selected_profile)
                        .unwrap_or(&false);
                    let hint = if has_saved {
                        "(saved in System Keyring — leave blank to keep)"
                    } else {
                        "enter VPN password"
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut self.draft_password)
                            .password(!self.show_password)
                            .desired_width(260.0)
                            .hint_text(hint),
                    );
                    if ui
                        .button(if self.show_password { "Hide" } else { "Show" })
                        .clicked()
                    {
                        self.show_password = !self.show_password;
                    }
                    if has_saved && ui.button("Clear Keyring").clicked() {
                        self.controller.send(UiCommand::SaveProfile {
                            name: self.selected_profile.clone(),
                            profile: self.draft.clone(),
                            password_action: SecretAction::Clear,
                            wg_private_key_action: SecretAction::KeepExisting,
                            wg_preshared_key_action: SecretAction::KeepExisting,
                            set_default: self.set_as_default,
                        });
                    }
                });
                ui.end_row();

                ui.label("");
                ui.horizontal(|ui| {
                    ui.checkbox(
                        &mut self.remember_secret,
                        "Remember password securely in System Keyring",
                    );
                    let has_saved = *self
                        .keyring_status
                        .get(&self.selected_profile)
                        .unwrap_or(&false);
                    if has_saved {
                        ui.label(
                            egui::RichText::new("Saved in Keyring")
                                .small()
                                .color(egui::Color32::from_rgb(52, 211, 153)),
                        );
                    }
                });
                ui.end_row();
            });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(6.0);
        ui.strong("TLS Certificate Verification");
        ui.add_space(4.0);

        egui::Grid::new("tls_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Trusted SHA-256:");
                let mut fp_s = self.draft.trusted_cert.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut fp_s)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(480.0)
                            .hint_text(
                                "optional 64-char SHA-256 fingerprint (auto-offered on first connect)",
                            ),
                    )
                    .changed()
                {
                    self.draft.trusted_cert = if fp_s.trim().is_empty() {
                        None
                    } else {
                        Some(fp_s)
                    };
                }
                ui.end_row();

                ui.label("");
                if ui
                    .checkbox(
                        &mut self.draft.insecure,
                        "Allow insecure TLS (skip certificate check — not recommended)",
                    )
                    .changed()
                {
                    self.auto_save_existing_profile_toggles();
                }
                ui.end_row();
            });
    }

    fn render_wireguard_fields(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("conn_wg_fields")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Endpoint Host:");
                let mut host_s = self.draft.host.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut host_s)
                            .desired_width(320.0)
                            .hint_text("198.51.100.10 or se-got-wg-001.relays.mullvad.net"),
                    )
                    .changed()
                {
                    self.draft.host = if host_s.trim().is_empty() {
                        None
                    } else {
                        Some(host_s)
                    };
                }
                ui.end_row();

                ui.label("UDP Port:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft_port_str)
                        .desired_width(90.0)
                        .hint_text("51820"),
                );
                ui.end_row();

                ui.label("Tunnel IPv4 Address:");
                let mut addr_s = self.draft.wireguard.address.clone().unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut addr_s)
                            .desired_width(220.0)
                            .hint_text("10.66.0.2/32"),
                    )
                    .changed()
                {
                    self.draft.wireguard.address = if addr_s.trim().is_empty() {
                        None
                    } else {
                        Some(addr_s)
                    };
                }
                ui.end_row();

                ui.label("Server Public Key:");
                let mut pub_s = self
                    .draft
                    .wireguard
                    .peer_public_key
                    .clone()
                    .unwrap_or_default();
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut pub_s)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(420.0)
                            .hint_text("Base64 32-byte server public key"),
                    )
                    .changed()
                {
                    self.draft.wireguard.peer_public_key = if pub_s.trim().is_empty() {
                        None
                    } else {
                        Some(pub_s)
                    };
                }
                ui.end_row();

                ui.label("Client Private Key:");
                ui.horizontal(|ui| {
                    let has_saved = *self
                        .keyring_status
                        .get(&self.selected_profile)
                        .unwrap_or(&false);
                    let hint = if has_saved {
                        "(saved in System Keyring — leave blank to keep)"
                    } else {
                        "Base64 32-byte private key"
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut self.draft_wg_private_key)
                            .password(!self.show_wg_keys)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(340.0)
                            .hint_text(hint),
                    );
                    if ui
                        .button(if self.show_wg_keys { "Hide" } else { "Show" })
                        .clicked()
                    {
                        self.show_wg_keys = !self.show_wg_keys;
                    }
                    if has_saved && ui.button("Clear").clicked() {
                        self.controller.send(UiCommand::SaveProfile {
                            name: self.selected_profile.clone(),
                            profile: self.draft.clone(),
                            password_action: SecretAction::KeepExisting,
                            wg_private_key_action: SecretAction::Clear,
                            wg_preshared_key_action: SecretAction::KeepExisting,
                            set_default: self.set_as_default,
                        });
                    }
                });
                ui.end_row();

                ui.label("Preshared Key (opt):");
                ui.horizontal(|ui| {
                    let has_psk = *self
                        .wg_psk_status
                        .get(&self.selected_profile)
                        .unwrap_or(&false);
                    let hint = if has_psk {
                        "(saved in System Keyring — leave blank to keep)"
                    } else {
                        "optional Base64 PresharedKey"
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut self.draft_wg_preshared_key)
                            .password(!self.show_wg_keys)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(340.0)
                            .hint_text(hint),
                    );
                    if has_psk && ui.button("Clear PSK").clicked() {
                        self.controller.send(UiCommand::SaveProfile {
                            name: self.selected_profile.clone(),
                            profile: self.draft.clone(),
                            password_action: SecretAction::KeepExisting,
                            wg_private_key_action: SecretAction::KeepExisting,
                            wg_preshared_key_action: SecretAction::Clear,
                            set_default: self.set_as_default,
                        });
                    }
                });
                ui.end_row();

                ui.label("");
                ui.horizontal(|ui| {
                    ui.checkbox(
                        &mut self.remember_secret,
                        "Remember WireGuard key(s) securely in System Keyring",
                    );
                    let has_saved = *self
                        .keyring_status
                        .get(&self.selected_profile)
                        .unwrap_or(&false);
                    if has_saved {
                        ui.label(
                            egui::RichText::new("Saved in Keyring")
                                .small()
                                .color(egui::Color32::from_rgb(52, 211, 153)),
                        );
                    }
                });
                ui.end_row();

                ui.label("VPN DNS Servers:");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft_wg_dns_str)
                        .desired_width(320.0)
                        .hint_text("10.64.0.1, 1.1.1.1"),
                );
                ui.end_row();

                ui.label("Allowed IPs (peer):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft_wg_allowed_ips_str)
                        .desired_width(320.0)
                        .hint_text("0.0.0.0/0"),
                );
                ui.end_row();

                ui.label("Keepalive (secs):");
                ui.add(
                    egui::TextEdit::singleline(&mut self.draft_wg_keepalive_str)
                        .desired_width(90.0)
                        .hint_text("25"),
                );
                ui.end_row();
            });
    }

    fn render_apps_tab(&mut self, ui: &mut egui::Ui) {
        let is_connected = matches!(self.conn_state, ConnectionUiState::Connected(_));
        let sock = self.active_socket_path();

        if !is_connected {
            egui::Frame::new()
                .fill(egui::Color32::from_rgb(55, 45, 20))
                .corner_radius(6.0)
                .inner_margin(8.0)
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(
                            "VPN is currently disconnected. Connect a profile first to launch or attach apps.",
                        )
                        .color(egui::Color32::from_rgb(253, 230, 138)),
                    );
                });
            ui.add_space(6.0);
        } else if let ConnectionUiState::Connected(ref s) = self.conn_state {
            if s.route_all_host {
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(20, 62, 52))
                    .corner_radius(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(
                                "Full PC Routing is active: all host apps already traffic through the VPN automatically.",
                            )
                            .color(egui::Color32::from_rgb(167, 243, 208)),
                        );
                    });
                ui.add_space(6.0);
            }
        }

        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.strong("Launch Custom Command in VPN");
            ui.horizontal(|ui| {
                let enter = ui
                    .add(
                        egui::TextEdit::singleline(&mut self.custom_cmd)
                            .desired_width(440.0)
                            .hint_text("e.g. firefox --no-remote --new-instance --profile ~/snap/firefox/common/.mozilla/firefox/rusty-vpn  or  ssh internal-host"),
                    )
                    .lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let clicked = ui
                    .add_enabled(
                        is_connected && !self.custom_cmd.trim().is_empty(),
                        egui::Button::new("Launch in VPN"),
                    )
                    .clicked();
                if (clicked || enter) && is_connected && !self.custom_cmd.trim().is_empty() {
                    self.controller.send(UiCommand::LaunchApp {
                        socket_path: sock.clone(),
                        command: self.custom_cmd.trim().to_string(),
                    });
                }
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "Tip: Browsers/IDEs reuse an existing non-VPN window unless given an isolated profile (`--no-remote --new-instance --profile ...` or `--user-data-dir=...`). New tabs inside ptyxis/gnome-terminal spawn outside the cgroup.",
                )
                .small()
                .weak(),
            );

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.strong("Saved Favorite Apps");
                if ui.small_button("Reset Defaults").clicked() {
                    self.app_config.saved_apps = default_saved_apps();
                    self.controller.send(UiCommand::SaveApps {
                        apps: self.app_config.saved_apps.clone(),
                    });
                }
            });
            let mut remove_idx = None;
            let mut launch_cmd = None;
            egui::Grid::new("fav_apps_grid")
                .num_columns(4)
                .spacing([8.0, 6.0])
                .show(ui, |ui| {
                    for (idx, app) in self.app_config.saved_apps.iter().enumerate() {
                        ui.label(&app.name);
                        ui.label(egui::RichText::new(&app.command).monospace().small());
                        if ui
                            .add_enabled(is_connected, egui::Button::new("Launch"))
                            .clicked()
                        {
                            launch_cmd = Some(app.command.clone());
                        }
                        if ui.small_button("Remove").clicked() {
                            remove_idx = Some(idx);
                        }
                        ui.end_row();
                    }
                });

            if let Some(cmd) = launch_cmd {
                self.controller.send(UiCommand::LaunchApp {
                    socket_path: sock.clone(),
                    command: cmd,
                });
            }
            if let Some(idx) = remove_idx {
                self.app_config.saved_apps.remove(idx);
                self.controller.send(UiCommand::SaveApps {
                    apps: self.app_config.saved_apps.clone(),
                });
            }

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_app_name)
                        .desired_width(160.0)
                        .hint_text("Label (e.g. DBeaver)"),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_app_cmd)
                        .desired_width(280.0)
                        .hint_text("Command (e.g. dbeaver)"),
                );
                let can_add =
                    !self.new_app_name.trim().is_empty() && !self.new_app_cmd.trim().is_empty();
                if ui
                    .add_enabled(can_add, egui::Button::new("+ Add Favorite"))
                    .clicked()
                {
                    self.app_config.saved_apps.push(SavedApp {
                        name: self.new_app_name.trim().to_string(),
                        command: self.new_app_cmd.trim().to_string(),
                    });
                    self.new_app_name.clear();
                    self.new_app_cmd.clear();
                    self.controller.send(UiCommand::SaveApps {
                        apps: self.app_config.saved_apps.clone(),
                    });
                }
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            ui.strong(format!("Processes Currently in VPN ({})", self.active_procs.len()));
            if self.active_procs.is_empty() {
                ui.label(
                    egui::RichText::new("No processes currently running inside the VPN cgroup.")
                        .weak(),
                );
            } else {
                let mut detach_pid = None;
                egui::Grid::new("active_procs_grid")
                    .num_columns(4)
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        ui.strong("PID");
                        ui.strong("Process");
                        ui.strong("Command");
                        ui.strong("");
                        ui.end_row();
                        for p in &self.active_procs {
                            ui.label(p.pid.to_string());
                            ui.label(&p.comm);
                            let cmd_preview: String = p.cmdline.chars().take(64).collect();
                            ui.label(egui::RichText::new(cmd_preview).monospace().small());
                            if ui.small_button("Detach").clicked() {
                                detach_pid = Some(p.pid);
                            }
                            ui.end_row();
                        }
                    });
                if let Some(pid) = detach_pid {
                    self.controller.send(UiCommand::DetachPid {
                        socket_path: sock.clone(),
                        pid,
                        tree: true,
                    });
                }
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.strong("Attach Running App to VPN");
                ui.add(
                    egui::TextEdit::singleline(&mut self.user_proc_filter)
                        .desired_width(200.0)
                        .hint_text("filter by name or pid"),
                );
                if ui.button("Refresh").clicked() {
                    self.controller.send(UiCommand::RefreshUserProcesses);
                }
            });
            ui.label(
                egui::RichText::new(
                    "Note: Attaching a running app only routes new connections (existing open sockets keep their previous routing).",
                )
                .small()
                .weak(),
            );

            let filter = self.user_proc_filter.trim().to_ascii_lowercase();
            let mut attach_pid = None;
            egui::Grid::new("user_procs_grid")
                .num_columns(4)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    for p in self
                        .user_procs
                        .iter()
                        .filter(|p| {
                            filter.is_empty()
                                || p.comm.to_ascii_lowercase().contains(&filter)
                                || p.cmdline.to_ascii_lowercase().contains(&filter)
                                || p.pid.to_string().contains(&filter)
                        })
                        .take(60)
                    {
                        ui.label(p.pid.to_string());
                        ui.label(&p.comm);
                        let preview: String = p.cmdline.chars().take(60).collect();
                        ui.label(egui::RichText::new(preview).monospace().small());
                        if ui
                            .add_enabled(is_connected, egui::Button::new("Attach"))
                            .clicked()
                        {
                            attach_pid = Some(p.pid);
                        }
                        ui.end_row();
                    }
                });
            if let Some(pid) = attach_pid {
                self.controller.send(UiCommand::AttachPid {
                    socket_path: sock,
                    pid,
                    tree: true,
                });
                self.controller.send(UiCommand::RefreshUserProcesses);
            }
        });
    }

    fn render_status_logs_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.strong("Daemon Mode:");
            if self.daemon_persistent {
                ui.label(
                    egui::RichText::new(
                        "Persistent systemd service (passwordless + auto-reconnect)",
                    )
                    .color(egui::Color32::from_rgb(52, 211, 153)),
                );
            } else {
                ui.label(
                    egui::RichText::new("Not installed (using pkexec per connect)")
                        .color(egui::Color32::from_rgb(251, 191, 36)),
                );
            }
        });
        ui.add_space(4.0);

        match &self.conn_state {
            ConnectionUiState::Connected(s) => {
                ui.strong("Active Tunnel Metrics");
                ui.add_space(4.0);
                egui::Grid::new("metrics_grid")
                    .num_columns(2)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        if !s.profile_name.is_empty() {
                            ui.label("Profile:");
                            ui.label(&s.profile_name);
                            ui.end_row();
                        }
                        if !s.provider.is_empty() {
                            ui.label("Provider:");
                            ui.label(&s.provider);
                            ui.end_row();
                        }
                        ui.label("Gateway:");
                        ui.label(&s.gateway);
                        ui.end_row();
                        ui.label("Interface / MTU:");
                        ui.label(format!("{} (MTU {})", s.iface, s.mtu));
                        ui.end_row();
                        ui.label("Tunnel IP -> Peer:");
                        ui.label(format!("{} -> {}", s.local_ip, s.peer_ip));
                        ui.end_row();
                        ui.label("Mode:");
                        ui.label(&s.mode);
                        ui.end_row();
                        if !s.dns_capture.is_empty() {
                            ui.label("DNS Capture / IPv6:");
                            ui.label(format!(
                                "{}{}",
                                s.dns_capture,
                                if s.allow_ipv6 {
                                    " (IPv6 bypass enabled)"
                                } else {
                                    " (IPv6 blocked)"
                                }
                            ));
                            ui.end_row();
                        }
                        if !s.mapped_cidrs.is_empty() {
                            ui.label("Mapped Subnets (All Apps):");
                            ui.label(s.mapped_cidrs.join(", "));
                            ui.end_row();
                        }
                        ui.label("VPN DNS / Local Forwarder:");
                        ui.label(format!(
                            "[{}] via 127.0.0.1:{}",
                            if s.dns_servers.is_empty() {
                                "fallback 1.1.1.1, 8.8.8.8".to_string()
                            } else {
                                s.dns_servers.join(", ")
                            },
                            s.dns_port
                        ));
                        ui.end_row();
                        ui.label("Cgroup / Processes:");
                        ui.label(format!(
                            "/sys/fs/cgroup/{} ({} procs)",
                            s.cgroup, s.proc_count
                        ));
                        ui.end_row();
                        ui.label("Uptime / Reconnects:");
                        ui.label(format!(
                            "{}s ({} auto-reconnects)",
                            s.uptime_secs, self.reconnect_count
                        ));
                        ui.end_row();
                        ui.label("Traffic:");
                        ui.label(format!(
                            "TX {} B ({} pkts, {:.1} KB/s) | RX {} B ({} pkts, {:.1} KB/s)",
                            s.tx_bytes,
                            s.tx_packets,
                            self.tx_kbps,
                            s.rx_bytes,
                            s.rx_packets,
                            self.rx_kbps
                        ));
                        ui.end_row();
                    });
            }
            ConnectionUiState::Reconnecting {
                gateway,
                attempt,
                next_retry_secs,
                last_error,
            } => {
                ui.label(
                    egui::RichText::new(format!(
                        "Reconnecting to {gateway} (attempt #{attempt}, retrying in {next_retry_secs}s): {last_error}"
                    ))
                    .color(egui::Color32::from_rgb(251, 191, 36)),
                );
            }
            _ => {
                ui.label(egui::RichText::new("No active VPN session.").weak());
            }
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let cleanup_label = if self.daemon_persistent {
                "Cleanup Stale Kernel State"
            } else {
                "Cleanup Stale Kernel State (pkexec)"
            };
            if ui.button(cleanup_label).clicked() {
                self.controller.send(UiCommand::CleanupStale {
                    profile: self.draft.clone(),
                });
            }
            if ui
                .button("Install / Update App (Daemon + UI + Tray)")
                .clicked()
            {
                self.controller.send(UiCommand::InstallDaemon);
            }
            if ui
                .button("Install Desktop App Launcher (.desktop)")
                .clicked()
            {
                self.controller.send(UiCommand::InstallDesktop);
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Launch Top-Bar Widget").clicked() {
                self.controller.send(UiCommand::LaunchTray);
            }
            let mut autostart = self.tray_autostart_enabled;
            if ui
                .checkbox(&mut autostart, "Start Top-Bar Widget on Login")
                .changed()
            {
                self.tray_autostart_enabled = autostart;
                self.controller
                    .send(UiCommand::ToggleTrayAutostart(autostart));
            }
        });

        ui.add_space(8.0);
        ui.separator();
        ui.strong("Software Updates");
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(format!("Installed: v{CURRENT_VERSION}"));
            ui.label(
                egui::RichText::new(format!("({})", self.detected_install_label))
                    .small()
                    .weak(),
            );
            let can_check = !self.update_checking && !self.update_installing;
            if ui
                .add_enabled(can_check, egui::Button::new("Check for Updates"))
                .clicked()
            {
                self.update_checking = true;
                self.update_error = None;
                self.controller.send(UiCommand::CheckForUpdates);
            }
            if self.update_checking || self.update_installing {
                ui.spinner();
            }
        });

        if let Some(ref prog) = self.update_progress {
            ui.label(
                egui::RichText::new(prog)
                    .small()
                    .color(egui::Color32::from_rgb(56, 189, 248)),
            );
        }

        if let Some(ref outcome) = self.update_installed {
            let outcome_bin = outcome.binary_path.clone();
            let outcome_ver = outcome.to_version.clone();
            let outcome_sha_short: String = outcome.sha256.chars().take(12).collect();
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Updated to v{outcome_ver} — SHA-256 verified ({outcome_sha_short}...)"
                    ))
                    .color(egui::Color32::from_rgb(52, 211, 153))
                    .strong(),
                );
                if ui.button("Restart GUI Now").clicked() {
                    let mut cmd = StdCommand::new(&outcome_bin);
                    if !self.config_path.as_os_str().is_empty() {
                        cmd.arg("--config").arg(&self.config_path);
                    }
                    let _ = cmd
                        .arg("ui")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn();
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        } else if let Some(ref info) = self.update_check {
            if info.update_available {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Update available: v{} -> v{}",
                            info.current_version, info.latest_version
                        ))
                        .color(egui::Color32::from_rgb(56, 189, 248))
                        .strong(),
                    );
                    if ui
                        .add_enabled(
                            !self.update_installing,
                            egui::Button::new(format!("Install Update (v{})", info.latest_version)),
                        )
                        .clicked()
                    {
                        self.confirm_update_modal = Some(info.clone());
                    }
                    ui.hyperlink_to("View Release on GitHub", &info.release_url);
                });
            } else {
                ui.label(
                    egui::RichText::new(format!("Up to date (latest: v{})", info.latest_version))
                        .color(egui::Color32::from_rgb(52, 211, 153)),
                );
            }
        }

        if let Some(ref err) = self.update_error {
            ui.label(
                egui::RichText::new(format!("Update check/install error: {err}"))
                    .small()
                    .color(egui::Color32::from_rgb(248, 113, 113)),
            );
        }

        ui.add_space(8.0);
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Daemon Logs");
            if ui.small_button("Clear").clicked() {
                self.logs.clear();
                self.cleared_daemon_logs_snapshot = self.last_raw_daemon_logs.clone();
                self.daemon_logs.clear();
            }
            if ui.small_button("Copy").clicked() {
                let text = if !self.daemon_logs.is_empty() {
                    self.daemon_logs.join("\n")
                } else {
                    self.logs.iter().cloned().collect::<Vec<_>>().join("\n")
                };
                ui.ctx().copy_text(text);
            }
        });

        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .show(ui, |ui| {
                if !self.daemon_logs.is_empty() {
                    for line in &self.daemon_logs {
                        ui.label(egui::RichText::new(line).monospace().small());
                    }
                }
                for line in &self.logs {
                    ui.label(egui::RichText::new(line).monospace().small());
                }
            });
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        // 1. 2FA / OTP Modal
        if let Some(ref mut modal) = self.otp_modal {
            let mut submit_code: Option<String> = None;
            let mut cancel = false;

            egui::Window::new("Two-Factor Authentication Required")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(&modal.prompt);
                    if !modal.tokeninfo.is_empty() {
                        ui.label(
                            egui::RichText::new(format!("Token: {}", modal.tokeninfo))
                                .small()
                                .weak(),
                        );
                    }
                    ui.add_space(6.0);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut modal.code)
                            .desired_width(240.0)
                            .hint_text("6-digit OTP code (or leave empty for Push)"),
                    );
                    if !modal.focused_once {
                        resp.request_focus();
                        modal.focused_once = true;
                    }
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Submit Code").clicked() || enter {
                            submit_code = Some(modal.code.trim().to_string());
                        }
                        if ui.button("Approve Push (Empty)").clicked() {
                            submit_code = Some(String::new());
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });

            if let Some(code) = submit_code {
                self.otp_modal = None;
                self.otp_handled_for_phase = true;
                self.controller.send(UiCommand::SubmitOtp { code });
            } else if cancel {
                self.otp_modal = None;
                self.otp_handled_for_phase = true;
                self.conn_state = ConnectionUiState::Disconnected;
                self.controller.send(UiCommand::CancelOtp);
            }
        }

        // 2. Untrusted Gateway Certificate Modal
        if let Some(ref modal) = self.cert_modal {
            let mut trust_and_reconnect = false;
            let mut cancel = false;
            let formatted = format_fingerprint_colons(&modal.fingerprint);

            egui::Window::new("Untrusted Gateway TLS Certificate")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("The gateway's certificate is not trusted by system CAs or does not match the pinned fingerprint.");
                    ui.add_space(6.0);
                    ui.strong("Leaf Certificate SHA-256 Fingerprint:");
                    ui.label(egui::RichText::new(&formatted).monospace().small());
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(&modal.message).small().weak());
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button("Trust, Pin & Reconnect").clicked() {
                            trust_and_reconnect = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });

            if trust_and_reconnect {
                let fp = modal.fingerprint.clone();
                let prof_name = modal.profile_name.clone();
                self.cert_modal = None;
                if self.selected_profile != prof_name {
                    self.select_profile(&prof_name);
                }
                self.draft.trusted_cert = Some(fp);
                self.draft.insecure = false;
                if self.save_current_profile() {
                    self.connect_current_profile();
                }
            } else if cancel {
                self.cert_modal = None;
            }
        }

        // 3. New Profile Modal
        if let Some(ref mut name_buf) = self.new_profile_modal {
            let mut create_name: Option<String> = None;
            let mut cancel = false;

            egui::Window::new("Create New VPN Profile")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Enter a profile name (letters, digits, '.', '_', '-'):");
                    let resp = ui.add(
                        egui::TextEdit::singleline(name_buf)
                            .desired_width(240.0)
                            .hint_text("e.g. corp"),
                    );
                    let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Create").clicked() || enter {
                            create_name = Some(name_buf.trim().to_string());
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });

            if let Some(new_name) = create_name {
                if let Err(e) = validate_profile_name(&new_name) {
                    self.notice = Some((true, format!("{e:#}")));
                } else {
                    self.new_profile_modal = None;
                    let fresh = ProfileConfig::default();
                    self.app_config.profiles.insert(new_name.clone(), fresh);
                    self.select_profile(&new_name);
                    self.notice = Some((
                        false,
                        format!(
                            "Created draft profile '{new_name}'. Pick a provider, fill details, and click Save Profile."
                        ),
                    ));
                }
            } else if cancel {
                self.new_profile_modal = None;
            }
        }

        // 4. Import WireGuard .conf Modal
        if let Some(ref mut modal) = self.wg_import_modal {
            let mut do_import = false;
            let mut close_modal = false;

            egui::Window::new("Import WireGuard Configuration (.conf)")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label("Load from a `.conf` file or paste config contents below (ProtonVPN, Mullvad, Surfshark, custom):");
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("File Path:");
                        ui.add(
                            egui::TextEdit::singleline(&mut modal.file_path)
                                .desired_width(340.0)
                                .hint_text("/home/user/Downloads/mullvad.conf"),
                        );
                        if ui.button("Load File").clicked() {
                            match fs::read_to_string(modal.file_path.trim()) {
                                Ok(content) => {
                                    modal.conf_text = content;
                                    modal.error = None;
                                }
                                Err(e) => {
                                    modal.error = Some(format!("Failed reading file: {e}"));
                                }
                            }
                        }
                    });
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut modal.conf_text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(480.0)
                                .desired_rows(9)
                                .hint_text("[Interface]\nPrivateKey = ...\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = ...\nEndpoint = 198.51.100.10:51820"),
                        );
                    });
                    if let Some(ref err) = modal.error {
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(err)
                                .color(egui::Color32::from_rgb(248, 113, 113))
                                .small(),
                        );
                    }
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Apply Config").clicked() {
                            do_import = true;
                        }
                        if ui.button("Cancel").clicked() {
                            close_modal = true;
                        }
                    });
                });

            if close_modal {
                self.wg_import_modal = None;
            } else if do_import {
                match parse_wireguard_conf(&modal.conf_text) {
                    Ok(parsed) => {
                        apply_parsed_conf_to_profile(&parsed, &mut self.draft);
                        self.draft_wg_private_key = parsed.private_key;
                        self.draft_wg_preshared_key = parsed.preshared_key.unwrap_or_default();
                        self.sync_strings_from_draft();
                        self.wg_import_modal = None;
                        self.notice = Some((
                            false,
                            "Imported WireGuard .conf into profile. Click Save Profile to store keys in System Keyring.".to_string(),
                        ));
                    }
                    Err(e) => {
                        modal.error = Some(format!("{e:#}"));
                    }
                }
            }
        }

        // 5. Confirm Software Update Modal
        if let Some(ref info) = self.confirm_update_modal.clone() {
            let mut proceed = false;
            let mut cancel = false;

            egui::Window::new("Confirm Software Update")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Update Rusty VPNClient: v{} -> v{}",
                            info.current_version, info.latest_version
                        ))
                        .strong(),
                    );
                    ui.add_space(4.0);
                    ui.label(format!("Install Method : {}", info.install_method_label));
                    ui.label(format!("Target Binary  : {}", info.binary_path));
                    ui.label(format!("Release Asset  : {}", info.asset_name));
                    ui.add_space(4.0);
                    if let Some(ref notes) = info.release_notes {
                        ui.strong("Release Notes:");
                        egui::ScrollArea::vertical()
                            .max_height(150.0)
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(notes).small());
                            });
                        ui.add_space(4.0);
                    }
                    ui.label(
                        egui::RichText::new(
                            "Warning: active VPN connections will disconnect temporarily while the daemon restarts.",
                        )
                        .small()
                        .color(egui::Color32::from_rgb(251, 191, 36)),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Download, Verify & Install").clicked() {
                            proceed = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });

            if proceed {
                let tag = info.latest_tag.clone();
                self.confirm_update_modal = None;
                self.update_installing = true;
                self.update_error = None;
                self.update_progress = Some("Starting update...".to_string());
                self.controller
                    .send(UiCommand::SelfUpdate { target_tag: tag });
            } else if cancel {
                self.confirm_update_modal = None;
            }
        }
    }
}
