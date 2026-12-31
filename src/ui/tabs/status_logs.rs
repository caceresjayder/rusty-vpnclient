use std::process::{Command as StdCommand, Stdio};

use eframe::egui;

use crate::ui::common::is_allowed_release_url;
use crate::ui::controller::UiCommand;
use crate::ui::state::{ConnectionUiState, RustyVpnClientApp};
use crate::updater::CURRENT_VERSION;

impl RustyVpnClientApp {
    pub(crate) fn render_status_logs_tab(&mut self, ui: &mut egui::Ui) {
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

        let mut restart_err: Option<String> = None;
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
                    match cmd
                        .arg("ui")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        Ok(_) => ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => restart_err = Some(format!("Failed restarting GUI: {e}")),
                    }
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
                    if is_allowed_release_url(&info.release_url) {
                        ui.hyperlink_to("View Release on GitHub", &info.release_url);
                    } else {
                        ui.label(
                            egui::RichText::new("(release link omitted: unverified URL)")
                                .small()
                                .weak(),
                        );
                    }
                });
            } else {
                ui.label(
                    egui::RichText::new(format!("Up to date (latest: v{})", info.latest_version))
                        .color(egui::Color32::from_rgb(52, 211, 153)),
                );
            }
        }
        if let Some(msg) = restart_err {
            self.notice = Some((true, msg));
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
                ui.ctx().copy_text(self.copy_logs_text());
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
}
