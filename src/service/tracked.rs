use tracing::warn;

use crate::net::cgroup::{
    cgroup_dir, reattach_tracked_procs, save_tracked_procs, snapshot_cgroup_tracked_procs,
    TrackedProcStore,
};
use crate::service::ServiceManager;

impl ServiceManager {
    pub(crate) async fn persist_tracked_store(&self, store: TrackedProcStore) {
        let Some(path) = self.tracked_procs_path.clone() else {
            return;
        };
        let res = tokio::task::spawn_blocking(move || save_tracked_procs(&path, &store)).await;
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                warn!("failed persisting tracked VPN processes: {e:#}");
            }
            Err(e) => {
                warn!("tracked process persistence task panicked: {e}");
            }
        }
    }

    pub(crate) async fn snapshot_and_remember_cgroup(&self, cgroup: &str) {
        if !self.allow_cgroup_ops {
            return;
        }
        let cg = cgroup.to_string();
        let allowed_uid = self.allowed_uid;
        let live_opt = tokio::task::spawn_blocking(move || {
            if !cgroup_dir(&cg).map(|d| d.exists()).unwrap_or(false) {
                return None;
            }
            Some(snapshot_cgroup_tracked_procs(&cg, allowed_uid))
        })
        .await
        .ok()
        .flatten();
        let Some(live) = live_opt else {
            return;
        };

        let store_snap = {
            let mut guard = self.state.lock().await;
            let unchanged = match guard.tracked_procs.by_cgroup.get(cgroup) {
                Some(existing) => *existing == live,
                None => live.is_empty(),
            };
            if unchanged {
                None
            } else {
                if live.is_empty() {
                    guard.tracked_procs.by_cgroup.remove(cgroup);
                } else {
                    guard
                        .tracked_procs
                        .by_cgroup
                        .insert(cgroup.to_string(), live);
                }
                Some(guard.tracked_procs.clone())
            }
        };
        if let Some(store) = store_snap {
            self.persist_tracked_store(store).await;
        }
    }

    pub(crate) async fn reattach_remembered_procs(&self, cgroup: &str) -> usize {
        if !self.allow_cgroup_ops {
            return 0;
        }
        let remembered = {
            let guard = self.state.lock().await;
            guard
                .tracked_procs
                .by_cgroup
                .get(cgroup)
                .cloned()
                .unwrap_or_default()
        };
        let cg = cgroup.to_string();
        let allowed_uid = self.allowed_uid;
        if remembered.is_empty() {
            let live = tokio::task::spawn_blocking(move || {
                snapshot_cgroup_tracked_procs(&cg, allowed_uid)
            })
            .await
            .unwrap_or_default();
            if !live.is_empty() {
                let store_snap = {
                    let mut guard = self.state.lock().await;
                    let unchanged = guard.tracked_procs.by_cgroup.get(cgroup) == Some(&live);
                    if unchanged {
                        None
                    } else {
                        guard
                            .tracked_procs
                            .by_cgroup
                            .insert(cgroup.to_string(), live);
                        Some(guard.tracked_procs.clone())
                    }
                };
                if let Some(store) = store_snap {
                    self.persist_tracked_store(store).await;
                }
            }
            return 0;
        }

        let (reattached, surviving) = tokio::task::spawn_blocking(move || {
            reattach_tracked_procs(&cg, allowed_uid, &remembered)
        })
        .await
        .unwrap_or_else(|_| (0, Vec::new()));

        let store_snap = {
            let mut guard = self.state.lock().await;
            let unchanged = match guard.tracked_procs.by_cgroup.get(cgroup) {
                Some(existing) => *existing == surviving,
                None => surviving.is_empty(),
            };
            if unchanged {
                None
            } else {
                if surviving.is_empty() {
                    guard.tracked_procs.by_cgroup.remove(cgroup);
                } else {
                    guard
                        .tracked_procs
                        .by_cgroup
                        .insert(cgroup.to_string(), surviving);
                }
                Some(guard.tracked_procs.clone())
            }
        };
        if let Some(store) = store_snap {
            self.persist_tracked_store(store).await;
        }
        reattached
    }

    pub(crate) async fn untrack_pids(&self, cgroup: &str, pids: &[u32]) {
        if !self.allow_cgroup_ops || pids.is_empty() {
            return;
        }
        let store_snap = {
            let mut guard = self.state.lock().await;
            let mut changed = false;
            if let Some(entries) = guard.tracked_procs.by_cgroup.get_mut(cgroup) {
                let before = entries.len();
                entries.retain(|tp| !pids.contains(&tp.pid));
                changed = entries.len() != before;
                if entries.is_empty() {
                    guard.tracked_procs.by_cgroup.remove(cgroup);
                }
            }
            changed.then(|| guard.tracked_procs.clone())
        };
        if let Some(store) = store_snap {
            self.persist_tracked_store(store).await;
        }
    }

    pub(crate) async fn clear_tracked_cgroup(&self, cgroup: &str) {
        if !self.allow_cgroup_ops {
            return;
        }
        let store_snap = {
            let mut guard = self.state.lock().await;
            guard
                .tracked_procs
                .by_cgroup
                .remove(cgroup)
                .map(|_| guard.tracked_procs.clone())
        };
        if let Some(store) = store_snap {
            self.persist_tracked_store(store).await;
        }
    }
}
