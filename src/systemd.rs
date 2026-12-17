use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::config::{invoking_user_identity, user_home_for_uid};
use crate::ui::desktop::{
    find_rusty_pids, install_desktop_entry_for, install_tray_autostart_for, is_daemon_cmdline,
    restart_user_tray_session, stop_user_tray_session, stop_user_ui_sessions,
    terminate_pids_gracefully, uninstall_desktop_entry_for, uninstall_tray_autostart_for,
};

pub const DEFAULT_INSTALL_BIN: &str = "/usr/local/bin/rusty-vpnclient";
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/rusty-vpnclient.service";
pub const SYSTEMD_UNIT_NAME: &str = "rusty-vpnclient.service";

#[derive(Debug, Clone)]
pub struct FullInstallReport {
    pub binary: PathBuf,
    pub socket_path: String,
    pub allowed_uid: u32,
    pub desktop_entry: PathBuf,
    pub icon_path: PathBuf,
    pub tray_autostart: PathBuf,
    pub tray_started: bool,
    pub stopped_ui_count: usize,
}

/// Stops `rusty-vpnclient.service` (if installed) and terminates any running standalone
/// `rusty-vpnclient daemon` / `rusty-vpnclient up` processes before binary replacement or uninstall.
pub fn stop_running_daemon() -> usize {
    let _ = Command::new("systemctl")
        .args(["stop", SYSTEMD_UNIT_NAME])
        .output();
    let pids = find_rusty_pids(None, is_daemon_cmdline);
    terminate_pids_gracefully(&pids, Duration::from_secs(5))
}

pub fn render_systemd_unit(
    bin_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> String {
    let bin = bin_path.display();
    format!(
        "[Unit]\n\
         Description=Rusty VPNClient persistent multi-provider per-app VPN daemon\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} daemon --allowed-uid {allowed_uid} --allowed-gid {allowed_gid} --socket {socket_path}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         RuntimeDirectory=rusty-vpnclient\n\
         RuntimeDirectoryMode=0755\n\
         RuntimeDirectoryPreserve=yes\n\
         KillMode=process\n\
         TimeoutStopSec=15\n\
         LimitNOFILE=65536\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("failed running `systemctl {}`", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`systemctl {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

pub fn install_daemon(
    target_bin: &Path,
    copy_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient install-daemon` requires root privileges (use `sudo rusty-vpnclient install-daemon`)");
    }

    stop_running_daemon();

    if copy_binary {
        let current =
            std::env::current_exe().context("failed locating current rusty-vpnclient binary")?;
        let current_canon = fs::canonicalize(&current).unwrap_or(current);
        let target_canon = fs::canonicalize(target_bin).ok();

        if target_canon.as_ref() != Some(&current_canon) {
            if let Some(parent) = target_bin.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("failed creating {}", parent.display()))?;
            }
            let tmp_bin =
                target_bin.with_file_name(format!(".rusty-vpnclient.new.{}", std::process::id()));
            fs::copy(&current_canon, &tmp_bin).with_context(|| {
                format!(
                    "failed copying {} to {}",
                    current_canon.display(),
                    tmp_bin.display()
                )
            })?;
            fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o755))
                .context("failed setting 0755 permissions on installed binary")?;
            fs::rename(&tmp_bin, target_bin)
                .with_context(|| format!("failed installing binary to {}", target_bin.display()))?;
        }
    }

    if !target_bin.exists() {
        bail!("target binary {} does not exist", target_bin.display());
    }

    let unit_content = render_systemd_unit(target_bin, allowed_uid, allowed_gid, socket_path);
    fs::write(SYSTEMD_UNIT_PATH, unit_content)
        .with_context(|| format!("failed writing {SYSTEMD_UNIT_PATH}"))?;
    fs::set_permissions(SYSTEMD_UNIT_PATH, fs::Permissions::from_mode(0o644))
        .with_context(|| format!("failed setting 0644 permissions on {SYSTEMD_UNIT_PATH}"))?;

    run_systemctl(&["daemon-reload"])?;
    run_systemctl(&["enable", "--now", SYSTEMD_UNIT_NAME])?;

    let sock = Path::new(socket_path);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sock.exists() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    bail!(
        "systemd started {SYSTEMD_UNIT_NAME}, but control socket {} did not appear within 3s (check `journalctl -u {SYSTEMD_UNIT_NAME}`)",
        sock.display()
    )
}

pub fn uninstall_daemon() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient uninstall-daemon` requires root privileges (use `sudo rusty-vpnclient uninstall-daemon`)");
    }

    let _ = Command::new("systemctl")
        .args(["disable", "--now", SYSTEMD_UNIT_NAME])
        .output();
    stop_running_daemon();

    if Path::new(SYSTEMD_UNIT_PATH).exists() {
        fs::remove_file(SYSTEMD_UNIT_PATH)
            .with_context(|| format!("failed removing {SYSTEMD_UNIT_PATH}"))?;
    }

    run_systemctl(&["daemon-reload"])?;
    Ok(())
}

/// Installs the binary, persistent root daemon (`rusty-vpnclient.service`), desktop UI launcher,
/// top-bar tray autostart entry, and starts/restarts the tray widget in the user's session.
pub fn install_all(
    target_bin: &Path,
    copy_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> Result<FullInstallReport> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient install` requires root privileges (use `sudo rusty-vpnclient install`)");
    }

    let home = user_home_for_uid(allowed_uid)
        .or_else(|| invoking_user_identity().2)
        .context("could not resolve target user's home directory")?;

    // Stop any older running tray, GUI windows, and daemon before replacing files or starting services.
    stop_user_tray_session(allowed_uid, allowed_gid, &home);
    let stopped_ui_count = stop_user_ui_sessions(allowed_uid);
    stop_running_daemon();

    install_daemon(
        target_bin,
        copy_binary,
        allowed_uid,
        allowed_gid,
        socket_path,
    )?;

    let (desktop_entry, icon_path) =
        install_desktop_entry_for(&home, allowed_uid, allowed_gid, target_bin)?;
    let tray_autostart = install_tray_autostart_for(&home, allowed_uid, allowed_gid, target_bin)?;
    let tray_started =
        restart_user_tray_session(target_bin, allowed_uid, allowed_gid, &home).unwrap_or(false);

    Ok(FullInstallReport {
        binary: target_bin.to_path_buf(),
        socket_path: socket_path.to_string(),
        allowed_uid,
        desktop_entry,
        icon_path,
        tray_autostart,
        tray_started,
        stopped_ui_count,
    })
}

/// Uninstalls the daemon, top-bar tray session/autostart, desktop UI launcher, and optional binary.
pub fn uninstall_all(
    target_bin: &Path,
    remove_binary: bool,
    allowed_uid: u32,
    allowed_gid: u32,
) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("`rusty-vpnclient uninstall` requires root privileges (use `sudo rusty-vpnclient uninstall`)");
    }

    let home = user_home_for_uid(allowed_uid).or_else(|| invoking_user_identity().2);
    if let Some(ref home) = home {
        stop_user_tray_session(allowed_uid, allowed_gid, home);
        stop_user_ui_sessions(allowed_uid);
    }

    uninstall_daemon()?;

    if let Some(ref home) = home {
        let _ = uninstall_tray_autostart_for(home);
        let _ = uninstall_desktop_entry_for(home);
    }

    if remove_binary && target_bin.exists() {
        fs::remove_file(target_bin).with_context(|| {
            format!("failed removing installed binary {}", target_bin.display())
        })?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_systemd_unit() {
        let unit = render_systemd_unit(
            Path::new("/usr/local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/run/rusty-vpnclient/control.sock",
        );
        assert!(unit.contains("ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000 --allowed-gid 1000 --socket /run/rusty-vpnclient/control.sock"));
        assert!(unit.contains("KillMode=process"));
        assert!(unit.contains("LimitNOFILE=65536"));
        assert!(unit.contains("RuntimeDirectory=rusty-vpnclient"));
        assert!(unit.contains("RuntimeDirectoryPreserve=yes"));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("[Install]\nWantedBy=multi-user.target\n"));
        assert!(!unit.contains('\\'));
    }
}
