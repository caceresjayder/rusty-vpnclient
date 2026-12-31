use eframe::egui;

use crate::config::{
    DnsCaptureMode, VpnProvider, DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_RULE_PRIO,
    DEFAULT_SOCKET_PATH, DEFAULT_TABLE,
};
use crate::ui::controller::{SecretAction, UiCommand};
use crate::ui::state::{
    opt_str_from_field, ConnectionUiState, RustyVpnClientApp, WgImportModalState,
};

impl RustyVpnClientApp {
    pub(crate) fn render_connection_tab(&mut self, ui: &mut egui::Ui) {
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
                    self.connect_current_profile_after_save();
                }
                if self.is_draft_dirty() {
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
        let mut clear_password = false;
        egui::Grid::new("conn_tls_fields")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Gateway Host:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.draft_host_str)
                            .desired_width(320.0)
                            .hint_text("vpn.company.com"),
                    )
                    .changed()
                {
                    self.draft.host = opt_str_from_field(&self.draft_host_str);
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
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.draft_username_str)
                            .desired_width(320.0)
                            .hint_text("alice"),
                    )
                    .changed()
                {
                    self.draft.username = opt_str_from_field(&self.draft_username_str);
                }
                ui.end_row();

                if self.draft.provider.supports_realm() {
                    ui.label(self.draft.provider.realm_label());
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.draft_realm_str)
                                .desired_width(320.0)
                                .hint_text("leave empty unless required"),
                        )
                        .changed()
                    {
                        self.draft.realm = opt_str_from_field(&self.draft_realm_str);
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
                        clear_password = true;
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

        if clear_password {
            self.clear_keyring_secret(
                SecretAction::Clear,
                SecretAction::KeepExisting,
                SecretAction::KeepExisting,
            );
        }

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
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.draft_trusted_cert_str)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(480.0)
                            .hint_text(
                                "optional 64-char SHA-256 fingerprint (auto-offered on first connect)",
                            ),
                    )
                    .changed()
                {
                    self.draft.trusted_cert = opt_str_from_field(&self.draft_trusted_cert_str);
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
        let mut clear_wg_priv = false;
        let mut clear_wg_psk = false;

        egui::Grid::new("conn_wg_fields")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label("Endpoint Host:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.draft_host_str)
                            .desired_width(320.0)
                            .hint_text("198.51.100.10 or se-got-wg-001.relays.mullvad.net"),
                    )
                    .changed()
                {
                    self.draft.host = opt_str_from_field(&self.draft_host_str);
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
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.draft_wg_address_str)
                            .desired_width(220.0)
                            .hint_text("10.66.0.2/32"),
                    )
                    .changed()
                {
                    self.draft.wireguard.address = opt_str_from_field(&self.draft_wg_address_str);
                }
                ui.end_row();

                ui.label("Server Public Key:");
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.draft_wg_peer_pub_str)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(420.0)
                            .hint_text("Base64 32-byte server public key"),
                    )
                    .changed()
                {
                    self.draft.wireguard.peer_public_key =
                        opt_str_from_field(&self.draft_wg_peer_pub_str);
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
                        clear_wg_priv = true;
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
                        clear_wg_psk = true;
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

        if clear_wg_priv || clear_wg_psk {
            self.clear_keyring_secret(
                SecretAction::KeepExisting,
                if clear_wg_priv {
                    SecretAction::Clear
                } else {
                    SecretAction::KeepExisting
                },
                if clear_wg_psk {
                    SecretAction::Clear
                } else {
                    SecretAction::KeepExisting
                },
            );
        }
    }
}
