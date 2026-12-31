use eframe::egui;
use zeroize::Zeroize;

use crate::config::{validate_profile_name, ProfileConfig};
use crate::providers::tls::format_fingerprint_colons;
use crate::providers::wireguard::config_parser::{
    apply_parsed_conf_to_profile, parse_wireguard_conf,
};
use crate::secret::SecretString;
use crate::ui::apps::expand_tilde;
use crate::ui::common::{read_file_capped_nofollow, WG_CONF_MAX_BYTES};
use crate::ui::controller::UiCommand;
use crate::ui::state::{ConnectionUiState, RustyVpnClientApp};

impl RustyVpnClientApp {
    pub(crate) fn render_modals(&mut self, ctx: &egui::Context) {
        // 1. 2FA / OTP Modal
        if let Some(ref mut modal) = self.otp_modal {
            let mut submit_code: Option<SecretString> = None;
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
                            submit_code = Some(SecretString::from(modal.code.trim()));
                        }
                        if ui.button("Approve Push (Empty)").clicked() {
                            submit_code = Some(SecretString::default());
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
                self.draft_trusted_cert_str = fp.clone();
                self.draft.trusted_cert = Some(fp);
                self.draft.insecure = false;
                if self.save_current_profile() {
                    self.connect_current_profile_after_save();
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
                            let path = expand_tilde(&modal.file_path);
                            match read_file_capped_nofollow(&path, WG_CONF_MAX_BYTES) {
                                Ok(content) => {
                                    modal.conf_text.zeroize();
                                    modal.conf_text = content;
                                    modal.error = None;
                                }
                                Err(e) => {
                                    modal.error = Some(format!("Failed reading file: {e:#}"));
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
                if modal.conf_text.len() > WG_CONF_MAX_BYTES {
                    modal.error = Some(format!(
                        "Configuration exceeds maximum size of {} bytes",
                        WG_CONF_MAX_BYTES
                    ));
                } else {
                    match parse_wireguard_conf(&modal.conf_text) {
                        Ok(parsed) => {
                            apply_parsed_conf_to_profile(&parsed, &mut self.draft);
                            self.clear_typed_secrets();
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
        }

        // 5. Confirm Software Update Modal (borrowed without cloning release_notes per frame)
        let mut proceed_tag: Option<String> = None;
        let mut cancel_update = false;
        if let Some(ref info) = self.confirm_update_modal {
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
                            proceed_tag = Some(info.latest_tag.clone());
                        }
                        if ui.button("Cancel").clicked() {
                            cancel_update = true;
                        }
                    });
                });
        }
        if let Some(tag) = proceed_tag {
            self.confirm_update_modal = None;
            self.update_installing = true;
            self.update_error = None;
            self.update_progress = Some("Starting update...".to_string());
            self.controller
                .send(UiCommand::SelfUpdate { target_tag: tag });
        } else if cancel_update {
            self.confirm_update_modal = None;
        }
    }
}
