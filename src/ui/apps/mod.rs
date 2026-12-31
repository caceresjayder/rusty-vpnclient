pub mod cmdline;
pub mod defaults;
pub mod scoping;
pub mod terminals;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::config::invoking_user_identity;
use crate::net::cgroup::pid_owner_uid;

pub use cmdline::{
    command_exists_in_path, command_exists_in_path_with_env, is_executable_file,
    resolve_executable_path, resolve_executable_path_with_env, split_command_line,
    unwrap_command_prefixes, UnwrappedCommand,
};
pub use defaults::{default_saved_apps, migrate_legacy_saved_apps};
pub use scoping::{
    ensure_browser_profile_dir, is_flatpak_command, is_likely_long_lived_gui_app,
    is_portal_launcher, is_self_scoping_app_command, is_snap_command,
};
pub use terminals::{
    detect_terminal_kind, is_dbus_delegating_terminal, rewrite_dbus_terminal_argv, TerminalKind,
};

/// Resolves the current executable path, stripping Linux's `" (deleted)"` suffix
/// that `/proc/self/exe` acquires after an in-place binary upgrade.
pub fn current_exe_sanitized() -> Result<PathBuf> {
    let raw =
        std::env::current_exe().context("failed locating current rusty-vpnclient executable")?;
    let raw_str = raw.to_string_lossy();
    if let Some(stripped) = raw_str.strip_suffix(" (deleted)") {
        let p = PathBuf::from(stripped);
        if p.exists() {
            return Ok(fs::canonicalize(&p).unwrap_or(p));
        }
        return Ok(p);
    }
    Ok(fs::canonicalize(&raw).unwrap_or(raw))
}

pub(crate) fn user_home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
        if !h.as_os_str().is_empty() {
            return Some(h);
        }
    }
    invoking_user_identity().2
}

/// Expands a leading `~` or `~/` to the active user's home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    let trimmed = path.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = user_home_dir() {
            return home.join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = user_home_dir() {
            return home;
        }
    }
    PathBuf::from(trimmed)
}

#[derive(Debug, Clone)]
pub struct UserProcess {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
}

/// Scans `/proc` for running desktop user processes eligible to attach to the VPN cgroup.
pub fn list_attachable_user_processes(exclude_pids: &[u32]) -> Vec<UserProcess> {
    let my_uid = unsafe { libc::getuid() };
    let my_pid = std::process::id();
    let mut procs = Vec::new();

    let Ok(entries) = fs::read_dir("/proc") else {
        return procs;
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid || exclude_pids.contains(&pid) {
            continue;
        }
        let Ok(owner) = pid_owner_uid(pid) else {
            continue;
        };
        if owner != my_uid {
            continue;
        }

        let cmdline_bytes = fs::read(entry.path().join("cmdline")).unwrap_or_default();
        if cmdline_bytes.is_empty() {
            continue;
        }
        let cmdline = cmdline_bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        if cmdline.is_empty() {
            continue;
        }

        let comm = fs::read_to_string(entry.path().join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if comm == "rusty-vpnclient" {
            continue;
        }

        procs.push(UserProcess { pid, comm, cmdline });
    }

    procs.sort_by(|a, b| a.comm.cmp(&b.comm).then_with(|| a.pid.cmp(&b.pid)));
    procs
}

pub(crate) fn is_snap_shim_target(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    name == "snap" || name == "snapd"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_list_attachable_user_processes_runs_cleanly() {
        let procs = list_attachable_user_processes(&[]);
        let me = std::process::id();
        assert!(!procs.iter().any(|p| p.pid == me));
    }
}
