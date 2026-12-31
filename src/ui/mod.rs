pub mod apps;
pub mod common;
pub mod controller;
pub mod desktop;
mod modals;
mod state;
mod tabs;
pub mod tray;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use eframe::egui;
use tokio::runtime::Runtime;

use crate::ui::controller::{spawn_controller, UiCommand};
use crate::updater::CURRENT_VERSION;

pub use state::UiTab;
use state::{ConnectionUiState, RustyVpnClientApp};
use tabs::paint_brand_logo;
use tabs::paint_status_dot;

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

    // Avoid hanging indefinitely on shutdown if a blocking task (e.g. pkexec SelfUpdate) is still active.
    match Arc::try_unwrap(rt) {
        Ok(rt) => rt.shutdown_timeout(Duration::from_secs(2)),
        Err(rt) => drop(rt),
    }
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

                let mut selected_to_switch: Option<String> = None;
                egui::ScrollArea::vertical()
                    .max_height(ui.available_height() - 95.0)
                    .show(ui, |ui| {
                        for name in &self.cached_profile_names {
                            let is_sel = self.selected_profile == *name;
                            let is_def =
                                self.app_config.default_profile.as_deref() == Some(name.as_str());
                            let prov = if is_sel {
                                self.draft.provider.short_name()
                            } else {
                                self.app_config
                                    .profiles
                                    .get(name)
                                    .map(|p| p.provider.short_name())
                                    .unwrap_or("FortiGate")
                            };
                            let has_key = *self.keyring_status.get(name).unwrap_or(&false);
                            let mut label = format!("{name} [{prov}]");
                            if is_def {
                                label.push_str(" [default]");
                            }
                            if has_key {
                                label.push_str(" [key]");
                            }
                            if ui.selectable_label(is_sel, label).clicked() && !is_sel {
                                selected_to_switch = Some(name.clone());
                            }
                        }
                    });
                if let Some(name) = selected_to_switch {
                    self.select_profile(&name);
                }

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
            let mut dismiss_notice = false;
            if let Some((is_err, ref text)) = self.notice {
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
                                        dismiss_notice = true;
                                    }
                                },
                            );
                        });
                    });
                ui.add_space(6.0);
            }
            if dismiss_notice {
                self.notice = None;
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
