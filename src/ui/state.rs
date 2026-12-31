use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Instant;

use zeroize::Zeroize;

use crate::config::{
    canonicalize_mapped_cidrs, AppConfig, ProfileConfig, VpnProvider, DEFAULT_SOCKET_PATH,
};
use crate::ipc::{ConnectionPhase, StatusInfo};
use crate::net::cgroup::ProcInfo;
use crate::secret::SecretString;
use crate::systemd::is_daemon_unit_installed;
use crate::ui::apps::{default_saved_apps, UserProcess};
use crate::ui::controller::{SecretAction, UiCommand, UiControllerHandle, UiEvent};
use crate::updater::{detect_install_method, UpdateCheckResult, UpdateOutcome};

pub(crate) const MAX_LOG_LINES: usize = 500;
pub(crate) const MAX_USER_PROC_ROWS: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiTab {
    Connection,
    Apps,
    StatusLogs,
}

#[derive(Debug, Clone)]
pub(crate) enum ConnectionUiState {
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

pub(crate) struct OtpModalState {
    pub(crate) prompt: String,
    pub(crate) tokeninfo: String,
    pub(crate) code: String,
    pub(crate) focused_once: bool,
}

impl Drop for OtpModalState {
    fn drop(&mut self) {
        self.code.zeroize();
    }
}

pub(crate) struct CertModalState {
    pub(crate) profile_name: String,
    pub(crate) fingerprint: String,
    pub(crate) message: String,
}

pub(crate) struct WgImportModalState {
    pub(crate) file_path: String,
    pub(crate) conf_text: String,
    pub(crate) error: Option<String>,
}

impl Drop for WgImportModalState {
    fn drop(&mut self) {
        self.conf_text.zeroize();
    }
}

pub(crate) struct UserProcessRow {
    pub(crate) proc: UserProcess,
    pub(crate) pid_str: String,
    pub(crate) comm_lower: String,
    pub(crate) cmdline_lower: String,
}

impl UserProcessRow {
    pub(crate) fn from_proc(proc: UserProcess) -> Self {
        let pid_str = proc.pid.to_string();
        let comm_lower = proc.comm.to_ascii_lowercase();
        let cmdline_lower = proc.cmdline.to_ascii_lowercase();
        Self {
            proc,
            pid_str,
            comm_lower,
            cmdline_lower,
        }
    }
}

pub(crate) fn scrub_string(s: &mut String) {
    s.zeroize();
    s.clear();
}

pub(crate) fn opt_str_from_field(s: &str) -> Option<String> {
    if s.trim().is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// Applies daemon log updates with reset-on-empty, overlap matching, and a strict client-side cap.
pub(crate) fn apply_daemon_logs_update(
    recent_logs: Vec<String>,
    last_raw: &mut Vec<String>,
    cleared_snapshot: &mut Vec<String>,
    daemon_logs: &mut Vec<String>,
) {
    if recent_logs.is_empty() {
        last_raw.clear();
        cleared_snapshot.clear();
        daemon_logs.clear();
        return;
    }

    *last_raw = recent_logs.clone();
    let visible = if cleared_snapshot.is_empty() {
        recent_logs
    } else if recent_logs == *cleared_snapshot {
        Vec::new()
    } else {
        let is_strict_prefix = recent_logs.len() < cleared_snapshot.len()
            && cleared_snapshot.starts_with(&recent_logs);
        if is_strict_prefix {
            // Daemon restarted and emitted the same initial lines; clear stale snapshot.
            cleared_snapshot.clear();
            recent_logs
        } else {
            let max_k = cleared_snapshot.len().min(recent_logs.len());
            let matched_k = (1..=max_k)
                .rev()
                .find(|&k| cleared_snapshot[cleared_snapshot.len() - k..] == recent_logs[..k]);
            if let Some(k) = matched_k {
                recent_logs[k..].to_vec()
            } else {
                cleared_snapshot.clear();
                recent_logs
            }
        }
    };

    if visible.len() > MAX_LOG_LINES {
        *daemon_logs = visible[visible.len() - MAX_LOG_LINES..].to_vec();
    } else {
        *daemon_logs = visible;
    }
}

fn sorted_first_key(map: &HashMap<String, ProfileConfig>) -> Option<String> {
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    keys.into_iter().next()
}

pub(crate) struct RustyVpnClientApp {
    pub(crate) controller: UiControllerHandle,
    pub(crate) ev_rx: mpsc::Receiver<UiEvent>,
    pub(crate) config_path: PathBuf,
    pub(crate) requested_initial_profile: Option<String>,
    pub(crate) app_config: AppConfig,
    pub(crate) cached_profile_names: Vec<String>,
    pub(crate) keyring_available: bool,
    pub(crate) keyring_error: Option<String>,
    pub(crate) keyring_status: HashMap<String, bool>,
    pub(crate) wg_psk_status: HashMap<String, bool>,

    pub(crate) selected_profile: String,
    pub(crate) draft: ProfileConfig,
    pub(crate) draft_host_str: String,
    pub(crate) draft_username_str: String,
    pub(crate) draft_realm_str: String,
    pub(crate) draft_trusted_cert_str: String,
    pub(crate) draft_wg_address_str: String,
    pub(crate) draft_wg_peer_pub_str: String,
    pub(crate) draft_port_str: String,
    pub(crate) draft_table_str: String,
    pub(crate) draft_fwmark_str: String,
    pub(crate) draft_prio_str: String,
    pub(crate) draft_mtu_str: String,
    pub(crate) draft_routes_str: String,
    pub(crate) draft_mapped_cidrs_str: String,
    pub(crate) draft_password: String,
    pub(crate) draft_wg_private_key: String,
    pub(crate) draft_wg_preshared_key: String,
    pub(crate) draft_wg_dns_str: String,
    pub(crate) draft_wg_allowed_ips_str: String,
    pub(crate) draft_wg_keepalive_str: String,
    pub(crate) show_password: bool,
    pub(crate) show_wg_keys: bool,
    pub(crate) remember_secret: bool,
    pub(crate) set_as_default: bool,

    pub(crate) active_tab: UiTab,
    pub(crate) daemon_persistent: bool,
    pub(crate) daemon_unit_installed: bool,
    pub(crate) tray_autostart_enabled: bool,
    pub(crate) reconnect_count: u32,
    pub(crate) conn_state: ConnectionUiState,
    pub(crate) active_procs: Vec<ProcInfo>,
    pub(crate) user_procs: Vec<UserProcessRow>,
    pub(crate) user_proc_filter: String,
    pub(crate) custom_cmd: String,
    pub(crate) new_app_name: String,
    pub(crate) new_app_cmd: String,
    pub(crate) logs: VecDeque<String>,
    pub(crate) daemon_logs: Vec<String>,
    pub(crate) last_raw_daemon_logs: Vec<String>,
    pub(crate) cleared_daemon_logs_snapshot: Vec<String>,
    pub(crate) notice: Option<(bool, String)>,

    pub(crate) prev_tx_bytes: u64,
    pub(crate) prev_rx_bytes: u64,
    pub(crate) prev_sample_at: Option<Instant>,
    pub(crate) tx_kbps: f64,
    pub(crate) rx_kbps: f64,

    pub(crate) otp_modal: Option<OtpModalState>,
    pub(crate) otp_handled_for_phase: bool,
    pub(crate) cert_modal: Option<CertModalState>,
    pub(crate) cert_handled_for_fp: Option<String>,
    pub(crate) new_profile_modal: Option<String>,
    pub(crate) wg_import_modal: Option<WgImportModalState>,

    pub(crate) detected_install_label: String,
    pub(crate) update_checking: bool,
    pub(crate) update_installing: bool,
    pub(crate) update_progress: Option<String>,
    pub(crate) update_check: Option<UpdateCheckResult>,
    pub(crate) update_error: Option<String>,
    pub(crate) update_installed: Option<UpdateOutcome>,
    pub(crate) confirm_update_modal: Option<UpdateCheckResult>,
}

impl Drop for RustyVpnClientApp {
    fn drop(&mut self) {
        self.clear_typed_secrets();
        self.draft.zeroize();
    }
}

impl RustyVpnClientApp {
    pub(crate) fn new(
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
            cached_profile_names: vec!["work".to_string()],
            keyring_available: false,
            keyring_error: None,
            keyring_status: HashMap::new(),
            wg_psk_status: HashMap::new(),
            selected_profile: "work".to_string(),
            draft: default_prof.clone(),
            draft_host_str: String::new(),
            draft_username_str: String::new(),
            draft_realm_str: String::new(),
            draft_trusted_cert_str: String::new(),
            draft_wg_address_str: String::new(),
            draft_wg_peer_pub_str: String::new(),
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
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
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

    pub(crate) fn rebuild_profile_names(&mut self) {
        let mut names: Vec<String> = self.app_config.profiles.keys().cloned().collect();
        if !names.contains(&self.selected_profile) {
            names.push(self.selected_profile.clone());
        }
        names.sort();
        self.cached_profile_names = names;
    }

    pub(crate) fn clear_typed_secrets(&mut self) {
        scrub_string(&mut self.draft_password);
        scrub_string(&mut self.draft_wg_private_key);
        scrub_string(&mut self.draft_wg_preshared_key);
    }

    pub(crate) fn select_profile(&mut self, name: &str) {
        self.selected_profile = name.to_string();
        self.draft = self
            .app_config
            .profiles
            .get(name)
            .cloned()
            .unwrap_or_default();
        self.clear_typed_secrets();
        self.show_password = false;
        self.show_wg_keys = false;
        self.remember_secret = true;
        self.set_as_default = self.app_config.default_profile.as_deref() == Some(name);
        self.sync_strings_from_draft();
        self.rebuild_profile_names();
        self.controller.send(UiCommand::CheckProfileSecrets {
            name: name.to_string(),
            provider: self.draft.provider,
        });
    }

    pub(crate) fn sync_strings_from_draft(&mut self) {
        self.draft_host_str = self.draft.host.clone().unwrap_or_default();
        self.draft_username_str = self.draft.username.clone().unwrap_or_default();
        self.draft_realm_str = self.draft.realm.clone().unwrap_or_default();
        self.draft_trusted_cert_str = self.draft.trusted_cert.clone().unwrap_or_default();
        self.draft_wg_address_str = self.draft.wireguard.address.clone().unwrap_or_default();
        self.draft_wg_peer_pub_str = self
            .draft
            .wireguard
            .peer_public_key
            .clone()
            .unwrap_or_default();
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

    pub(crate) fn apply_strings_to_draft(&mut self) -> std::result::Result<(), String> {
        self.draft.host = opt_str_from_field(&self.draft_host_str);
        self.draft.username = opt_str_from_field(&self.draft_username_str);
        self.draft.realm = opt_str_from_field(&self.draft_realm_str);
        self.draft.trusted_cert = opt_str_from_field(&self.draft_trusted_cert_str);
        self.draft.wireguard.address = opt_str_from_field(&self.draft_wg_address_str);
        self.draft.wireguard.peer_public_key = opt_str_from_field(&self.draft_wg_peer_pub_str);

        let port = self
            .draft_port_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "Port must be a valid number (1..=65535)".to_string())?;
        if port == 0 {
            return Err("Port must be a valid number (1..=65535)".to_string());
        }
        self.draft.port = port;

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

    pub(crate) fn is_draft_dirty(&self) -> bool {
        if !self.draft_password.is_empty()
            || !self.draft_wg_private_key.is_empty()
            || !self.draft_wg_preshared_key.is_empty()
        {
            return true;
        }
        let Some(saved) = self.app_config.profiles.get(&self.selected_profile) else {
            return true;
        };
        if saved != &self.draft {
            return true;
        }
        if self.draft_host_str != saved.host.as_deref().unwrap_or("")
            || self.draft_username_str != saved.username.as_deref().unwrap_or("")
            || self.draft_realm_str != saved.realm.as_deref().unwrap_or("")
            || self.draft_trusted_cert_str != saved.trusted_cert.as_deref().unwrap_or("")
            || self.draft_wg_address_str != saved.wireguard.address.as_deref().unwrap_or("")
            || self.draft_wg_peer_pub_str
                != saved.wireguard.peer_public_key.as_deref().unwrap_or("")
            || self.draft_port_str.trim() != saved.port.to_string()
            || self.draft_table_str.trim() != saved.table.to_string()
            || self.draft_fwmark_str.trim() != format!("0x{:x}", saved.fwmark)
            || self.draft_prio_str.trim() != saved.rule_prio.to_string()
            || self.draft_mtu_str.trim() != saved.mtu.to_string()
            || self.draft_routes_str != saved.extra_routes.join(", ")
            || self.draft_mapped_cidrs_str != saved.mapped_cidrs.join(", ")
            || self.draft_wg_dns_str != saved.wireguard.dns_servers.join(", ")
        {
            return true;
        }
        let saved_allowed = if saved.wireguard.allowed_ips.is_empty() {
            "0.0.0.0/0".to_string()
        } else {
            saved.wireguard.allowed_ips.join(", ")
        };
        if self.draft_wg_allowed_ips_str != saved_allowed {
            return true;
        }
        let saved_ka = saved
            .wireguard
            .persistent_keepalive
            .map(|k| k.to_string())
            .unwrap_or_default();
        self.draft_wg_keepalive_str.trim() != saved_ka
    }

    pub(crate) fn copy_logs_text(&self) -> String {
        let mut lines: Vec<&str> = Vec::with_capacity(self.daemon_logs.len() + self.logs.len());
        lines.extend(self.daemon_logs.iter().map(String::as_str));
        lines.extend(self.logs.iter().map(String::as_str));
        lines.join("\n")
    }

    pub(crate) fn drain_events(&mut self) {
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
                        .or_else(|| sorted_first_key(&self.app_config.profiles));

                    if let Some(name) = initial {
                        self.select_profile(&name);
                    } else {
                        self.selected_profile = "work".to_string();
                        self.draft = ProfileConfig::default();
                        self.sync_strings_from_draft();
                        self.rebuild_profile_names();
                    }
                }
                UiEvent::ConfigReloaded(reloaded) => {
                    let was_clean = !self.is_draft_dirty();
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
                    self.rebuild_profile_names();
                }
                UiEvent::ProfileSaved {
                    name,
                    profile,
                    set_default,
                    has_secret,
                    has_wg_psk,
                    secret_updated,
                    is_error,
                    message,
                } => {
                    self.app_config.profiles.insert(name.clone(), profile);
                    if set_default || self.app_config.default_profile.is_none() {
                        self.app_config.default_profile = Some(name.clone());
                    }
                    self.keyring_status.insert(name.clone(), has_secret);
                    self.wg_psk_status.insert(name.clone(), has_wg_psk);
                    if secret_updated && name == self.selected_profile {
                        self.clear_typed_secrets();
                    }
                    self.rebuild_profile_names();
                    let final_msg = if !is_error
                        && matches!(
                            self.conn_state,
                            ConnectionUiState::Connected(_)
                                | ConnectionUiState::Connecting { .. }
                                | ConnectionUiState::Reconnecting { .. }
                        ) {
                        format!("{message} Reconnect to apply updated network/subnet settings.")
                    } else {
                        message
                    };
                    self.notice = Some((is_error, final_msg));
                }
                UiEvent::ProfileDeleted { name, new_default } => {
                    self.app_config.profiles.remove(&name);
                    self.keyring_status.remove(&name);
                    self.wg_psk_status.remove(&name);
                    if self.app_config.default_profile.as_deref() == Some(name.as_str()) {
                        self.app_config.default_profile = new_default
                            .clone()
                            .or_else(|| sorted_first_key(&self.app_config.profiles));
                    }
                    let next = self
                        .app_config
                        .default_profile
                        .clone()
                        .or_else(|| sorted_first_key(&self.app_config.profiles))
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
                    apply_daemon_logs_update(
                        snap.recent_logs,
                        &mut self.last_raw_daemon_logs,
                        &mut self.cleared_daemon_logs_snapshot,
                        &mut self.daemon_logs,
                    );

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
                            self.record_traffic_sample(&s);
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
                            self.record_traffic_sample(&s);
                            self.conn_state = ConnectionUiState::Connected(Box::new(s));
                        }
                        None => {
                            if matches!(
                                self.conn_state,
                                ConnectionUiState::Connected(_)
                                    | ConnectionUiState::Connecting { .. }
                            ) {
                                self.conn_state = ConnectionUiState::Disconnected;
                                self.otp_modal = None;
                                self.tx_kbps = 0.0;
                                self.rx_kbps = 0.0;
                                self.prev_sample_at = None;
                            }
                        }
                    }
                }
                UiEvent::UserProcesses(procs) => {
                    self.user_procs = procs.into_iter().map(UserProcessRow::from_proc).collect();
                }
                UiEvent::TrayAutostartStatus(enabled) => {
                    self.tray_autostart_enabled = enabled;
                }
                UiEvent::LogLine(line) => {
                    if self.logs.len() >= MAX_LOG_LINES {
                        self.logs.pop_front();
                    }
                    self.logs.push_back(line);
                }
                UiEvent::Notice { is_error, text } => {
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

    fn record_traffic_sample(&mut self, s: &StatusInfo) {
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
    }

    pub(crate) fn save_current_profile(&mut self) -> bool {
        if let Err(msg) = self.apply_strings_to_draft() {
            self.notice = Some((true, msg));
            return false;
        }
        self.sync_strings_from_draft();

        let password_action = if !self.draft_password.is_empty() && self.remember_secret {
            SecretAction::Save(SecretString::from(self.draft_password.as_str()))
        } else {
            SecretAction::KeepExisting
        };
        let wg_private_key_action = if !self.draft_wg_private_key.is_empty() && self.remember_secret
        {
            SecretAction::Save(SecretString::from(self.draft_wg_private_key.trim()))
        } else {
            SecretAction::KeepExisting
        };
        let wg_preshared_key_action =
            if !self.draft_wg_preshared_key.is_empty() && self.remember_secret {
                SecretAction::Save(SecretString::from(self.draft_wg_preshared_key.trim()))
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

    pub(crate) fn clear_keyring_secret(
        &mut self,
        password_action: SecretAction,
        wg_private_key_action: SecretAction,
        wg_preshared_key_action: SecretAction,
    ) {
        if let Err(msg) = self.apply_strings_to_draft() {
            self.notice = Some((
                true,
                format!("Fix invalid field before clearing keyring: {msg}"),
            ));
            return;
        }
        self.sync_strings_from_draft();
        self.controller.send(UiCommand::SaveProfile {
            name: self.selected_profile.clone(),
            profile: self.draft.clone(),
            password_action,
            wg_private_key_action,
            wg_preshared_key_action,
            set_default: self.set_as_default,
        });
    }

    pub(crate) fn auto_save_existing_profile_toggles(&mut self) {
        if !self
            .app_config
            .profiles
            .contains_key(&self.selected_profile)
        {
            return;
        }
        match self.apply_strings_to_draft() {
            Ok(()) => {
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
            Err(msg) => {
                self.notice = Some((
                    true,
                    format!("Toggle not saved yet — fix invalid field first: {msg}"),
                ));
            }
        }
    }

    pub(crate) fn connect_current_profile(&mut self) {
        self.connect_current_profile_inner(false);
    }

    pub(crate) fn connect_current_profile_after_save(&mut self) {
        self.connect_current_profile_inner(true);
    }

    fn connect_current_profile_inner(&mut self, already_saved: bool) {
        if let Err(msg) = self.apply_strings_to_draft() {
            self.notice = Some((true, msg));
            return;
        }
        self.sync_strings_from_draft();

        if !already_saved {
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
                        SecretAction::Save(SecretString::from(self.draft_password.as_str()))
                    } else {
                        SecretAction::KeepExisting
                    },
                    wg_private_key_action: if save_secret && !self.draft_wg_private_key.is_empty() {
                        SecretAction::Save(SecretString::from(self.draft_wg_private_key.trim()))
                    } else {
                        SecretAction::KeepExisting
                    },
                    wg_preshared_key_action: if save_secret
                        && !self.draft_wg_preshared_key.is_empty()
                    {
                        SecretAction::Save(SecretString::from(self.draft_wg_preshared_key.trim()))
                    } else {
                        SecretAction::KeepExisting
                    },
                    set_default: self.set_as_default,
                });
            }
        }

        let override_pw = if self.draft_password.is_empty() {
            None
        } else {
            Some(SecretString::from(self.draft_password.as_str()))
        };
        let override_wg_priv = if self.draft_wg_private_key.trim().is_empty() {
            None
        } else {
            Some(SecretString::from(self.draft_wg_private_key.trim()))
        };
        let override_wg_psk = if self.draft_wg_preshared_key.trim().is_empty() {
            None
        } else {
            Some(SecretString::from(self.draft_wg_preshared_key.trim()))
        };

        if !self.remember_secret {
            self.clear_typed_secrets();
        }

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

    pub(crate) fn cancel_connecting(&mut self) {
        self.controller.send(UiCommand::CancelOtp);
        self.conn_state = ConnectionUiState::Disconnected;
        if let Some(mut modal) = self.otp_modal.take() {
            modal.code.zeroize();
        }
        self.otp_handled_for_phase = false;
    }

    pub(crate) fn active_socket_path(&self) -> PathBuf {
        let s = if self.draft.socket_path.trim().is_empty() {
            DEFAULT_SOCKET_PATH
        } else {
            self.draft.socket_path.trim()
        };
        PathBuf::from(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc as tokio_mpsc;

    fn test_app() -> (
        RustyVpnClientApp,
        mpsc::Sender<UiEvent>,
        tokio_mpsc::UnboundedReceiver<UiCommand>,
    ) {
        let (ev_tx, ev_rx) = mpsc::channel();
        let (handle, cmd_rx) = UiControllerHandle::test_channel();
        let app = RustyVpnClientApp::new(
            handle,
            ev_rx,
            PathBuf::from("/tmp/nonexistent-test-config.toml"),
            None,
            None,
        );
        (app, ev_tx, cmd_rx)
    }

    #[test]
    fn test_apply_strings_rejects_port_zero() {
        let (mut app, _tx, _rx) = test_app();
        app.draft_host_str = "vpn.example.com".into();
        app.draft_port_str = "0".into();
        let err = app.apply_strings_to_draft().unwrap_err();
        assert!(err.contains("1..=65535"));
    }

    #[test]
    fn test_config_reloaded_preserves_dirty_string_buffers() {
        let (mut app, ev_tx, _rx) = test_app();
        let saved = ProfileConfig {
            host: Some("vpn.old.com".into()),
            port: 443,
            ..Default::default()
        };
        app.app_config.profiles.insert("work".into(), saved.clone());
        app.select_profile("work");
        app.draft_port_str = "8443".into();
        assert!(app.is_draft_dirty());

        let mut reloaded_cfg = app.app_config.clone();
        reloaded_cfg.profiles.get_mut("work").unwrap().host = Some("vpn.new.com".into());
        ev_tx.send(UiEvent::ConfigReloaded(reloaded_cfg)).unwrap();
        app.drain_events();
        assert_eq!(app.draft_port_str, "8443");
        assert_eq!(app.draft_host_str, "vpn.old.com");
    }

    #[test]
    fn test_profile_saved_uses_submitted_default_and_profile_match_for_secret_clear() {
        let (mut app, ev_tx, _rx) = test_app();
        app.app_config
            .profiles
            .insert("work".into(), ProfileConfig::default());
        app.app_config
            .profiles
            .insert("home".into(), ProfileConfig::default());
        app.app_config.default_profile = Some("work".into());
        app.select_profile("home");
        app.draft_password = "typed-for-home".into();
        app.set_as_default = true;

        ev_tx
            .send(UiEvent::ProfileSaved {
                name: "work".into(),
                profile: ProfileConfig::default(),
                set_default: false,
                has_secret: true,
                has_wg_psk: false,
                secret_updated: true,
                is_error: false,
                message: "Saved.".into(),
            })
            .unwrap();
        app.drain_events();
        assert_eq!(app.draft_password, "typed-for-home");
        assert_eq!(app.app_config.default_profile.as_deref(), Some("work"));
    }

    #[test]
    fn test_save_and_connect_emits_single_save_and_clears_when_not_remembered() {
        let (mut app, _tx, mut cmd_rx) = test_app();
        app.draft_host_str = "vpn.example.com".into();
        app.draft_username_str = "alice".into();
        app.draft_password = "ephemeral-password".into();
        app.remember_secret = false;

        assert!(app.save_current_profile());
        app.connect_current_profile_after_save();

        // Drain CheckProfileSecrets isn't here; only SaveProfile + Connect.
        let c1 = cmd_rx.try_recv().unwrap();
        let c2 = cmd_rx.try_recv().unwrap();
        assert!(matches!(c1, UiCommand::SaveProfile { .. }));
        assert!(matches!(c2, UiCommand::Connect { .. }));
        assert!(cmd_rx.try_recv().is_err());
        assert!(app.draft_password.is_empty());
    }

    #[test]
    fn test_select_profile_resets_show_flags_and_scrubs_secrets() {
        let (mut app, _tx, _rx) = test_app();
        app.show_password = true;
        app.show_wg_keys = true;
        app.draft_password = "secret".into();
        app.draft_wg_private_key = "priv".into();
        app.draft_wg_preshared_key = "psk".into();
        app.select_profile("other");
        assert!(!app.show_password);
        assert!(!app.show_wg_keys);
        assert!(app.draft_password.is_empty());
        assert!(app.draft_wg_private_key.is_empty());
        assert!(app.draft_wg_preshared_key.is_empty());
    }

    #[test]
    fn test_apply_daemon_logs_update_reset_cap_and_overlap() {
        let mut last_raw = Vec::new();
        let mut cleared = Vec::new();
        let mut visible = Vec::new();

        apply_daemon_logs_update(
            vec!["a".into(), "b".into(), "c".into()],
            &mut last_raw,
            &mut cleared,
            &mut visible,
        );
        assert_eq!(visible, vec!["a", "b", "c"]);

        cleared = last_raw.clone();
        visible.clear();
        apply_daemon_logs_update(
            vec!["b".into(), "c".into(), "d".into()],
            &mut last_raw,
            &mut cleared,
            &mut visible,
        );
        assert_eq!(visible, vec!["d"]);

        // Strict prefix means daemon restarted with same initial lines.
        cleared = vec!["start".into(), "connected".into(), "ready".into()];
        visible.clear();
        apply_daemon_logs_update(
            vec!["start".into()],
            &mut last_raw,
            &mut cleared,
            &mut visible,
        );
        assert_eq!(visible, vec!["start"]);
        assert!(cleared.is_empty());

        // Empty snapshot clears stale logs.
        apply_daemon_logs_update(Vec::new(), &mut last_raw, &mut cleared, &mut visible);
        assert!(visible.is_empty());
        assert!(last_raw.is_empty());
        assert!(cleared.is_empty());

        // Client cap at MAX_LOG_LINES.
        let huge: Vec<String> = (0..650).map(|i| format!("line-{i}")).collect();
        apply_daemon_logs_update(huge, &mut last_raw, &mut cleared, &mut visible);
        assert_eq!(visible.len(), MAX_LOG_LINES);
        assert_eq!(visible.first().map(String::as_str), Some("line-150"));
        assert_eq!(visible.last().map(String::as_str), Some("line-649"));
    }

    #[test]
    fn test_copy_logs_combines_daemon_and_ui_logs() {
        let (mut app, _tx, _rx) = test_app();
        app.daemon_logs = vec!["d1".into(), "d2".into()];
        app.logs.push_back("u1".into());
        assert_eq!(app.copy_logs_text(), "d1\nd2\nu1");
    }

    #[test]
    fn test_clear_keyring_validates_fields_first() {
        let (mut app, _tx, mut cmd_rx) = test_app();
        app.draft_port_str = "0".into();
        app.clear_keyring_secret(
            SecretAction::Clear,
            SecretAction::KeepExisting,
            SecretAction::KeepExisting,
        );
        assert!(cmd_rx.try_recv().is_err());
        assert!(matches!(app.notice, Some((true, _))));
    }

    #[test]
    fn test_unrelated_error_notice_preserves_connecting_and_otp_modal() {
        let (mut app, ev_tx, _rx) = test_app();
        app.conn_state = ConnectionUiState::Connecting {
            gateway: "vpn.example.com:443".into(),
        };
        app.otp_modal = Some(OtpModalState {
            prompt: "Enter OTP".into(),
            tokeninfo: "alice".into(),
            code: "1234".into(),
            focused_once: true,
        });

        for msg in [
            "Update failed: network timeout",
            "Desktop install failed: permission denied",
            "Autostart update failed: read-only fs",
            "Failed saving favorite apps: disk full",
            "Failed reading config.toml: parse error",
        ] {
            ev_tx
                .send(UiEvent::Notice {
                    is_error: true,
                    text: msg.into(),
                })
                .unwrap();
        }
        app.drain_events();

        assert!(matches!(
            app.conn_state,
            ConnectionUiState::Connecting { .. }
        ));
        assert!(app.otp_modal.is_some());
        assert_eq!(
            app.notice.as_ref().map(|(e, t)| (*e, t.as_str())),
            Some((true, "Failed reading config.toml: parse error"))
        );

        // Connection termination signals via StatusUpdated(None) still reset cleanly.
        ev_tx
            .send(UiEvent::StatusUpdated {
                status: None,
                procs: Vec::new(),
            })
            .unwrap();
        app.drain_events();
        assert!(matches!(app.conn_state, ConnectionUiState::Disconnected));
        assert!(app.otp_modal.is_none());
    }

    #[test]
    fn test_cancel_connecting_clears_otp_modal_and_phase_flag() {
        let (mut app, _tx, mut cmd_rx) = test_app();
        app.conn_state = ConnectionUiState::Connecting {
            gateway: "vpn.example.com:443".into(),
        };
        app.otp_modal = Some(OtpModalState {
            prompt: "Enter OTP".into(),
            tokeninfo: "alice".into(),
            code: "654321".into(),
            focused_once: true,
        });
        app.otp_handled_for_phase = true;

        app.cancel_connecting();

        assert!(matches!(cmd_rx.try_recv(), Ok(UiCommand::CancelOtp)));
        assert!(cmd_rx.try_recv().is_err());
        assert!(matches!(app.conn_state, ConnectionUiState::Disconnected));
        assert!(app.otp_modal.is_none());
        assert!(!app.otp_handled_for_phase);
    }
}
