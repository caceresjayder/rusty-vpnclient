use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use eframe::egui;
use tokio::time::MissedTickBehavior;

use crate::config::{load_config, AppConfig};
use crate::ipc::{send_ipc_request, DaemonStateSnapshot, IpcRequest, IpcResponse};
use crate::net::cgroup::ProcInfo;
use crate::systemd::is_daemon_unit_installed;
use crate::ui::common::validate_ipc_socket_path;
use crate::ui::controller::{emit, ControllerState, UiEvent};

static CONFIG_MUTATION_GEN: AtomicU64 = AtomicU64::new(0);

/// Increments whenever `actor.rs` commits a config mutation so an in-flight poller read
/// cannot revert `state.config` or `state.last_config_mtime` to an older snapshot.
pub(crate) fn bump_config_gen() {
    CONFIG_MUTATION_GEN.fetch_add(1, Ordering::SeqCst);
}

#[allow(clippy::too_many_arguments)]
async fn commit_reloaded_config(
    state: &ControllerState,
    cfg_path: &Path,
    expected_mtime: Option<SystemTime>,
    gen: &AtomicU64,
    expected_gen: u64,
    new_mtime: Option<SystemTime>,
    reloaded: AppConfig,
    ev_tx: &mpsc::Sender<UiEvent>,
    ctx: &egui::Context,
) -> bool {
    let path_guard = state.config_path.read().await;
    if path_guard.as_path() != cfg_path {
        return false;
    }
    let mut cfg_guard = state.config.write().await;
    let mut mtime_guard = state.last_config_mtime.lock().await;
    if gen.load(Ordering::SeqCst) != expected_gen || *mtime_guard != expected_mtime {
        return false;
    }
    *mtime_guard = new_mtime;
    *cfg_guard = reloaded.clone();
    drop(mtime_guard);
    emit(ev_tx, ctx, UiEvent::ConfigReloaded(reloaded));
    true
}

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
            let (last_mtime, gen_before) = {
                let mtime = *state.last_config_mtime.lock().await;
                (mtime, CONFIG_MUTATION_GEN.load(Ordering::SeqCst))
            };
            let read_path = cfg_path.clone();
            let reload_res = tokio::task::spawn_blocking(move || {
                let current_mtime = fs::metadata(&read_path).and_then(|m| m.modified()).ok();
                if current_mtime.is_some() && current_mtime != last_mtime {
                    if let Ok(reloaded) = load_config(&read_path) {
                        return Some((current_mtime, reloaded));
                    }
                }
                None
            })
            .await
            .ok()
            .flatten();

            if let Some((new_mtime, reloaded)) = reload_res {
                let _ = commit_reloaded_config(
                    &state,
                    &cfg_path,
                    last_mtime,
                    &CONFIG_MUTATION_GEN,
                    gen_before,
                    new_mtime,
                    reloaded,
                    &ev_tx,
                    &ctx,
                )
                .await;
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

    #[tokio::test]
    async fn test_commit_reloaded_config_rejects_stale_generation_and_mtime() {
        use crate::config::{ProfileConfig, DEFAULT_SOCKET_PATH};
        use std::path::PathBuf;
        use std::sync::atomic::AtomicU64;
        use tokio::sync::{Mutex, RwLock};

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(10);
        let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(20);
        let t2 = SystemTime::UNIX_EPOCH + Duration::from_secs(30);
        let cfg_path = PathBuf::from("/tmp/test-poller-race.toml");

        let mut actor_cfg = AppConfig::default();
        actor_cfg.profiles.insert(
            "work".into(),
            ProfileConfig {
                host: Some("actor-newer.example.com".into()),
                ..Default::default()
            },
        );
        let mut stale_cfg = AppConfig::default();
        stale_cfg.profiles.insert(
            "work".into(),
            ProfileConfig {
                host: Some("stale-poll.example.com".into()),
                ..Default::default()
            },
        );

        let state = ControllerState {
            config_path: RwLock::new(cfg_path.clone()),
            config: RwLock::new(actor_cfg),
            last_config_mtime: Mutex::new(Some(t0)),
            active_socket: RwLock::new(PathBuf::from(DEFAULT_SOCKET_PATH)),
            bridge_gen: AtomicU64::new(0),
            active_bridge: Mutex::new(None),
            keyring: Mutex::new(None),
        };
        let (ev_tx, ev_rx) = mpsc::channel();
        let ctx = egui::Context::default();
        let gen = AtomicU64::new(1);

        // Generation bumped by actor between poller read and commit (even if mtime unchanged).
        gen.fetch_add(1, Ordering::SeqCst);
        let committed = commit_reloaded_config(
            &state,
            &cfg_path,
            Some(t0),
            &gen,
            1,
            Some(t1),
            stale_cfg.clone(),
            &ev_tx,
            &ctx,
        )
        .await;
        assert!(!committed);
        assert_eq!(
            state.config.read().await.profiles["work"].host.as_deref(),
            Some("actor-newer.example.com")
        );
        assert_eq!(*state.last_config_mtime.lock().await, Some(t0));
        assert!(ev_rx.try_recv().is_err());

        // Mtime changed between poller read and commit.
        *state.last_config_mtime.lock().await = Some(t2);
        let committed = commit_reloaded_config(
            &state,
            &cfg_path,
            Some(t0),
            &gen,
            2,
            Some(t1),
            stale_cfg.clone(),
            &ev_tx,
            &ctx,
        )
        .await;
        assert!(!committed);
        assert_eq!(*state.last_config_mtime.lock().await, Some(t2));
        assert!(ev_rx.try_recv().is_err());

        // Fresh reload commits and emits ConfigReloaded.
        let committed = commit_reloaded_config(
            &state,
            &cfg_path,
            Some(t2),
            &gen,
            2,
            Some(t1),
            stale_cfg,
            &ev_tx,
            &ctx,
        )
        .await;
        assert!(committed);
        assert_eq!(
            state.config.read().await.profiles["work"].host.as_deref(),
            Some("stale-poll.example.com")
        );
        assert_eq!(*state.last_config_mtime.lock().await, Some(t1));
        assert!(matches!(ev_rx.try_recv(), Ok(UiEvent::ConfigReloaded(_))));
    }
}
