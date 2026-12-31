use eframe::egui;

use crate::config::SavedApp;
use crate::ui::apps::default_saved_apps;
use crate::ui::controller::UiCommand;
use crate::ui::state::{ConnectionUiState, RustyVpnClientApp, MAX_USER_PROC_ROWS};

impl RustyVpnClientApp {
    pub(crate) fn render_apps_tab(&mut self, ui: &mut egui::Ui) {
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

            ui.strong(format!(
                "Processes Currently in VPN ({})",
                self.active_procs.len()
            ));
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
            let mut total_matches = 0usize;
            let mut attach_pid = None;
            egui::Grid::new("user_procs_grid")
                .num_columns(4)
                .spacing([10.0, 4.0])
                .show(ui, |ui| {
                    for row in &self.user_procs {
                        let matches = filter.is_empty()
                            || row.comm_lower.contains(&filter)
                            || row.cmdline_lower.contains(&filter)
                            || row.pid_str.contains(&filter);
                        if !matches {
                            continue;
                        }
                        total_matches += 1;
                        if total_matches > MAX_USER_PROC_ROWS {
                            continue;
                        }
                        ui.label(&row.pid_str);
                        ui.label(&row.proc.comm);
                        let preview: String = row.proc.cmdline.chars().take(60).collect();
                        ui.label(egui::RichText::new(preview).monospace().small());
                        if ui
                            .add_enabled(is_connected, egui::Button::new("Attach"))
                            .clicked()
                        {
                            attach_pid = Some(row.proc.pid);
                        }
                        ui.end_row();
                    }
                });
            if total_matches > MAX_USER_PROC_ROWS {
                ui.label(
                    egui::RichText::new(format!(
                        "Showing {MAX_USER_PROC_ROWS} of {total_matches} matching processes — narrow the filter to see more."
                    ))
                    .small()
                    .weak(),
                );
            }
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
}
