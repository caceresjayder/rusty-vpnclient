use std::fs;
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use eframe::egui;
use tokio::time::MissedTickBehavior;

use crate::config::load_config;
use crate::ipc::{send_ipc_request, DaemonStateSnapshot, IpcRequest, IpcResponse};
use crate::net::cgroup::ProcInfo;
use crate::systemd::is_daemon_unit_installed;
use crate::ui::common::validate_ipc_socket_path;
use crate::ui::controller::{emit, ControllerState, UiEvent};

fn procs_eq(a: &[ProcInfo], b: &[ProcInfo]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.pid == y.pid && x.comm == y.comm && x.cmdline == y.cmdline)
}

/// Compares two `DaemonStateSnapshot` values so idle identical polls do not force UI repaints.
pub fn daemon_snapshots_eq(a: &DaemonStateSnapshot, b: &DaemonStateSnapshot) -> bool {
    a.persistent == b.persistent
        && a.phase == b.phase
        && a.auto_reconnect == b.auto_reconnect
        && a.reconnect_count == b.reconnect_count
        && a.recent_logs == b.recent_logs
        && procs_eq(&a.procs, &b.procs)
}

pub(crate) async fn run_poller(
    state: Arc<ControllerState>,
    ev_tx: mpsc::Sender<UiEvent>,
    ctx: egui::Context,
) {
    let mut interval = tokio::time::interval(Duration::from_millis(1000));
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let mut last_snapshot: Option<DaemonStateSnapshot> = None;
    let mut last_offline: Option<bool> = None;
    let mut last_daemon_installed: Option<bool> = None;

    loop {
        interval.tick().await;

        let cfg_path = state.config_path.read().await.clone();
        if !cfg_path.as_os_str().is_empty() {
            let last_mtime = *state.last_config_mtime.lock().await;
            let reload_res = tokio::task::spawn_blocking(move || {
                let current_mtime = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
                if current_mtime.is_some() && current_mtime != last_mtime {
                    if let Ok(reloaded) = load_config(&cfg_path) {
                        return Some((current_mtime, reloaded));
                    }
                }
                None
            })
            .await
            .ok()
            .flatten();

            if let Some((new_mtime, reloaded)) = reload_res {
                *state.last_config_mtime.lock().await = new_mtime;
                *state.config.write().await = reloaded.clone();
                emit(&ev_tx, &ctx, UiEvent::ConfigReloaded(reloaded));
            }
        }

        let sock = state.active_socket.read().await.clone();
        let daemon_resp = if validate_ipc_socket_path(&sock).is_ok() {
            send_ipc_request(&sock, &IpcRequest::DaemonState).await
        } else {
            Err(anyhow::anyhow!("invalid control socket path"))
        };

        match daemon_resp {
            Ok(IpcResponse::DaemonState(snap)) => {
                let changed = !last_snapshot
                    .as_ref()
                    .is_some_and(|prev| daemon_snapshots_eq(prev, &snap));
                if changed || last_offline == Some(true) {
                    last_snapshot = Some(snap.clone());
                    last_offline = Some(false);
                    emit(&ev_tx, &ctx, UiEvent::DaemonSnapshot(snap));
                }
            }
            _ => {
                let installed = tokio::task::spawn_blocking(is_daemon_unit_installed)
                    .await
                    .unwrap_or(false);
                if last_daemon_installed != Some(installed) {
                    last_daemon_installed = Some(installed);
                    emit(&ev_tx, &ctx, UiEvent::DaemonInstallStatus(installed));
                }
                if last_offline != Some(true) {
                    last_offline = Some(true);
                    last_snapshot = None;
                    emit(&ev_tx, &ctx, UiEvent::DaemonOffline);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::ConnectionPhase;

    #[test]
    fn test_daemon_snapshots_eq_detects_diffs() {
        let base = DaemonStateSnapshot {
            persistent: true,
            phase: ConnectionPhase::Idle,
            auto_reconnect: true,
            reconnect_count: 0,
            procs: vec![ProcInfo {
                pid: 100,
                comm: "curl".into(),
                cmdline: "curl example.com".into(),
            }],
            recent_logs: vec!["ready".into()],
        };
        let same = base.clone();
        assert!(daemon_snapshots_eq(&base, &same));

        let mut diff_log = base.clone();
        diff_log.recent_logs.push("line2".into());
        assert!(!daemon_snapshots_eq(&base, &diff_log));

        let mut diff_proc = base.clone();
        diff_proc.procs[0].pid = 101;
        assert!(!daemon_snapshots_eq(&base, &diff_proc));
    }
}
