use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use rusty_vpnclient::ipc::{send_ipc_request, IpcRequest, IpcResponse};
use rusty_vpnclient::net::cgroup::{
    collect_process_tree, list_scope_pids_for_uid, pid_cgroup_path,
};

pub const BOOTSTRAP_HOLDOFF: Duration = Duration::from_millis(500);
pub const FAST_EXIT_GRACE: Duration = Duration::from_secs(5);
pub const SETTLED_QUIET_WINDOW: Duration = Duration::from_secs(3);
pub const MAX_NO_SCOPE_WATCH: Duration = Duration::from_secs(20);

pub fn is_transient_app_scope(cg: &str) -> bool {
    let clean = cg.trim().trim_start_matches('/').trim_end_matches('/');
    let base = Path::new(clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    base.ends_with(".scope") && (base.starts_with("snap.") || base.starts_with("app-"))
}

pub fn is_bootstrap_comm(comm: &str) -> bool {
    matches!(
        comm,
        "snap"
            | "snap-confine"
            | "snap-exec"
            | "snap-update-ns"
            | "snap-discard-ns"
            | "snap-seccomp"
            | "snap-device-hel"
            | "flatpak"
            | "bwrap"
    )
}

pub fn ipc_is_disconnected_error(resp: &IpcResponse) -> bool {
    match resp {
        IpcResponse::Error { message } => message.to_ascii_lowercase().contains("not connected"),
        _ => false,
    }
}

/// Adaptive poll interval: 20ms initially, 50ms after 3s, 100ms after 6s.
pub fn adaptive_poll_delay(attached_once: bool, elapsed: Duration) -> Duration {
    if !attached_once && elapsed < Duration::from_secs(3) {
        Duration::from_millis(20)
    } else if elapsed < Duration::from_secs(6) {
        Duration::from_millis(50)
    } else {
        Duration::from_millis(100)
    }
}

/// Allows attaching once no bootstrap process is present, or after `BOOTSTRAP_HOLDOFF` so a
/// long-lived `snap`/`flatpak`/`bwrap` helper never blocks scope attachment indefinitely.
pub fn should_attempt_scope_attach(any_bootstrap: bool, elapsed: Duration) -> bool {
    !any_bootstrap || elapsed >= BOOTSTRAP_HOLDOFF
}

struct ScopeScanSnapshot {
    any_bootstrap: bool,
    tree_in_scope: bool,
    newly_observed_scopes: Vec<String>,
    scope_pids: HashMap<String, Vec<u32>>,
}

fn scan_scopes_blocking(
    child_pid: u32,
    child_alive: bool,
    caller_cg_norm: Option<String>,
    existing_scopes: Vec<String>,
    my_uid: u32,
) -> ScopeScanSnapshot {
    let tree = if child_alive {
        collect_process_tree(child_pid)
    } else {
        Vec::new()
    };

    let any_bootstrap = tree.iter().any(|&p| {
        std::fs::read_to_string(format!("/proc/{p}/comm"))
            .map(|s| is_bootstrap_comm(s.trim()))
            .unwrap_or(false)
    });

    let mut tree_in_scope = false;
    let mut newly_observed_scopes = Vec::new();
    let mut all_scopes = existing_scopes;
    for &p in &tree {
        if let Some(cg) = pid_cgroup_path(p) {
            let cg_norm = cg.trim().trim_start_matches('/').trim_end_matches('/');
            if caller_cg_norm.as_deref() == Some(cg_norm) {
                continue;
            }
            if is_transient_app_scope(cg_norm) {
                tree_in_scope = true;
                if !all_scopes.iter().any(|s| s == cg_norm) {
                    let s = cg_norm.to_string();
                    all_scopes.push(s.clone());
                    newly_observed_scopes.push(s);
                }
            }
        }
    }

    // Deduplicate scope PID lookup: read each observed scope exactly once per poll iteration.
    let mut scope_pids = HashMap::with_capacity(all_scopes.len());
    for scope in all_scopes {
        let pids = list_scope_pids_for_uid(&scope, my_uid).unwrap_or_default();
        scope_pids.insert(scope, pids);
    }

    ScopeScanSnapshot {
        any_bootstrap,
        tree_in_scope,
        newly_observed_scopes,
        scope_pids,
    }
}

/// Runs a Snap, Flatpak, or self-scoping app command while tracking any transient `.scope`
/// unit(s) it creates and moving processes back into the VPN cgroup without fighting later
/// manual `detach` or disconnect.
pub async fn run_scoped_command_in_cgroup(
    prog: &str,
    args: &[String],
    env_vars: &[(String, String)],
    socket_path: &Path,
    caller_initial_cgroup: Option<&str>,
) -> Result<()> {
    let mut cmd = Command::new(prog);
    cmd.args(args);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning '{prog}'"))?;
    let child_pid = child.id();
    let my_uid = unsafe { libc::geteuid() };
    let started = Instant::now();
    let caller_cg_norm = caller_initial_cgroup
        .map(|s| {
            s.trim()
                .trim_start_matches('/')
                .trim_end_matches('/')
                .to_string()
        })
        .filter(|s| !s.is_empty());

    let mut observed_scopes: Vec<String> = Vec::new();
    let mut attached_once = false;
    let mut last_scope_attach: Option<Instant> = None;
    let mut child_exit: Option<(std::process::ExitStatus, Instant)> = None;
    let mut stop_watching = false;

    loop {
        if child_exit.is_none() {
            if let Some(status) = child.try_wait()? {
                child_exit = Some((status, Instant::now()));
            }
        }

        if stop_watching {
            if let Some((status, _)) = child_exit {
                if !status.success() {
                    bail!("'{prog}' exited with {status}");
                }
                return Ok(());
            }
            let status = tokio::task::spawn_blocking(move || child.wait())
                .await
                .context("failed joining scoped app wait task")??;
            if !status.success() {
                bail!("'{prog}' exited with {status}");
            }
            return Ok(());
        }

        let caller_c = caller_cg_norm.clone();
        let existing_c = observed_scopes.clone();
        let child_alive = child_exit.is_none();
        let scan = tokio::task::spawn_blocking(move || {
            scan_scopes_blocking(child_pid, child_alive, caller_c, existing_c, my_uid)
        })
        .await
        .context("scope scanner task panicked")?;

        for s in scan.newly_observed_scopes {
            if !observed_scopes.iter().any(|cur| cur == &s) {
                observed_scopes.push(s);
            }
        }

        let elapsed = started.elapsed();
        if should_attempt_scope_attach(scan.any_bootstrap, elapsed) {
            for scope in &observed_scopes {
                let has_pids = scan
                    .scope_pids
                    .get(scope)
                    .is_some_and(|pids| !pids.is_empty());
                if !has_pids {
                    continue;
                }
                match send_ipc_request(
                    socket_path,
                    &IpcRequest::AttachScope {
                        scope_cgroup: scope.clone(),
                    },
                )
                .await
                {
                    Ok(ref resp) if ipc_is_disconnected_error(resp) => {
                        stop_watching = true;
                        break;
                    }
                    Ok(IpcResponse::Ok) => {
                        attached_once = true;
                        last_scope_attach = Some(Instant::now());
                    }
                    Ok(IpcResponse::Error { message }) => {
                        eprintln!(
                            "warning: failed attaching app scope '{scope}' to VPN: {message}"
                        );
                    }
                    Ok(other) => {
                        eprintln!(
                            "warning: unexpected IPC response attaching scope '{scope}': {other:?}"
                        );
                    }
                    Err(e) => {
                        eprintln!("warning: IPC error attaching scope '{scope}': {e:#}");
                        stop_watching = true;
                        break;
                    }
                }
            }

            if !stop_watching && child_exit.is_none() && scan.tree_in_scope {
                match send_ipc_request(
                    socket_path,
                    &IpcRequest::Attach {
                        pid: child_pid,
                        tree: true,
                    },
                )
                .await
                {
                    Ok(ref resp) if ipc_is_disconnected_error(resp) => {
                        stop_watching = true;
                    }
                    Ok(IpcResponse::Ok) => {
                        attached_once = true;
                        last_scope_attach = Some(Instant::now());
                    }
                    Ok(IpcResponse::Error { message }) => {
                        eprintln!("warning: failed attaching PID {child_pid} to VPN: {message}");
                    }
                    Ok(other) => {
                        eprintln!(
                            "warning: unexpected IPC response attaching PID {child_pid}: {other:?}"
                        );
                    }
                    Err(e) => {
                        eprintln!("warning: IPC error attaching PID {child_pid}: {e:#}");
                        stop_watching = true;
                    }
                }
            }
        }

        let scopes_empty = observed_scopes
            .iter()
            .all(|s| scan.scope_pids.get(s).is_none_or(Vec::is_empty));
        let settled = attached_once
            && scopes_empty
            && !scan.tree_in_scope
            && last_scope_attach.is_some_and(|t| t.elapsed() >= SETTLED_QUIET_WINDOW);

        if let Some((status, exit_at)) = child_exit {
            if observed_scopes.is_empty() || settled || exit_at.elapsed() >= FAST_EXIT_GRACE {
                if !status.success() {
                    bail!("'{prog}' exited with {status}");
                }
                return Ok(());
            }
        } else if settled || (started.elapsed() >= MAX_NO_SCOPE_WATCH && scopes_empty) {
            stop_watching = true;
            continue;
        }

        tokio::time::sleep(adaptive_poll_delay(attached_once, started.elapsed())).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_transient_app_scope() {
        assert!(is_transient_app_scope(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-123.scope"
        ));
        assert!(is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-456.scope"
        ));
        assert!(is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-677702.scope"
        ));

        assert!(!is_transient_app_scope(
            "user.slice/user-1000.slice/session-2.scope"
        ));
        assert!(!is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/init.scope"
        ));
        assert!(!is_transient_app_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/rusty-vpnclient-tray.service"
        ));
    }

    #[test]
    fn test_adaptive_poll_and_bootstrap_holdoff() {
        assert_eq!(
            adaptive_poll_delay(false, Duration::from_millis(100)),
            Duration::from_millis(20)
        );
        assert_eq!(
            adaptive_poll_delay(true, Duration::from_millis(100)),
            Duration::from_millis(50)
        );
        assert_eq!(
            adaptive_poll_delay(false, Duration::from_secs(4)),
            Duration::from_millis(50)
        );
        assert_eq!(
            adaptive_poll_delay(true, Duration::from_secs(7)),
            Duration::from_millis(100)
        );

        assert!(!should_attempt_scope_attach(
            true,
            Duration::from_millis(100)
        ));
        assert!(should_attempt_scope_attach(
            false,
            Duration::from_millis(100)
        ));
        assert!(should_attempt_scope_attach(true, BOOTSTRAP_HOLDOFF));

        assert!(ipc_is_disconnected_error(&IpcResponse::Error {
            message: "VPN is not connected".into(),
        }));
        assert!(!ipc_is_disconnected_error(&IpcResponse::Error {
            message: "permission denied".into(),
        }));
        assert!(!ipc_is_disconnected_error(&IpcResponse::Ok));
    }
}
