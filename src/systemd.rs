use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tracing::warn;

use crate::config::{invoking_user_identity, user_home_for_uid, username_for_uid};
use crate::ui::desktop::{
    find_rusty_pids, install_desktop_entry_for, install_tray_autostart_for, is_daemon_cmdline,
    restart_user_tray_session, stop_user_tray_session, stop_user_ui_sessions,
    terminate_pids_gracefully, uninstall_desktop_entry_for, uninstall_tray_autostart_for,
};

pub const DEFAULT_INSTALL_BIN: &str = "/usr/local/bin/rusty-vpnclient";
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/rusty-vpnclient.service";
pub const SYSTEMD_UNIT_NAME: &str = "rusty-vpnclient.service";
pub const POLKIT_RULE_PATH: &str = "/etc/polkit-1/rules.d/50-rusty-vpnclient.rules";
const POLKIT_RULES_DIR: &str = "/etc/polkit-1/rules.d";

/// Returns `true` when the persistent systemd service unit file is installed.
pub fn is_daemon_unit_installed() -> bool {
    Path::new(SYSTEMD_UNIT_PATH).exists()
}

/// Returns `true` when `rusty-vpnclient.service` is currently reported active by systemd.
pub fn is_daemon_service_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", SYSTEMD_UNIT_NAME])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn manage_installed_daemon_service(verb: &str, allow_interactive_auth: bool) -> Result<()> {
    if !is_daemon_unit_installed() {
        bail!("{SYSTEMD_UNIT_NAME} is not installed; run `sudo rusty-vpnclient install`");
    }
    let mut cmd = Command::new("systemctl");
    if !allow_interactive_auth {
        cmd.arg("--no-ask-password");
    }
    let out = cmd
        .args([verb, SYSTEMD_UNIT_NAME])
        .output()
        .with_context(|| format!("failed running `systemctl {verb} {SYSTEMD_UNIT_NAME}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail = stderr.trim();
        if detail.is_empty() {
            bail!(
                "`systemctl {verb} {SYSTEMD_UNIT_NAME}` failed ({})",
                out.status
            );
        } else {
            bail!(
                "`systemctl {verb} {SYSTEMD_UNIT_NAME}` failed ({}): {detail}",
                out.status
            );
        }
    }
    Ok(())
}

/// Starts the installed `rusty-vpnclient.service` unit via `systemctl`.
pub fn start_installed_daemon_service(allow_interactive_auth: bool) -> Result<()> {
    manage_installed_daemon_service("start", allow_interactive_auth)
}

/// Stops the installed `rusty-vpnclient.service` unit via `systemctl`.
pub fn stop_installed_daemon_service(allow_interactive_auth: bool) -> Result<()> {
    manage_installed_daemon_service("stop", allow_interactive_auth)
}

/// Renders a Polkit JS authorization rule allowing `username` to start, stop, or restart
/// `rusty-vpnclient.service` without an administrator password prompt.
pub fn render_polkit_rule(username: &str) -> Result<String> {
    let user = username.trim();
    if user.is_empty()
        || user.len() > 64
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        bail!("invalid username '{username}' for polkit rule");
    }
    Ok(format!(
        "// Installed by rusty-vpnclient so the configured desktop user can start/stop\n\
         // rusty-vpnclient.service from the active local session without repeated prompts.\n\
         polkit.addRule(function(action, subject) {{\n\
             if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n\
                 action.lookup(\"unit\") == \"{SYSTEMD_UNIT_NAME}\" &&\n\
                 subject.user == \"{user}\" &&\n\
                 subject.local &&\n\
                 subject.active) {{\n\
                 var verb = action.lookup(\"verb\");\n\
                 if (verb == \"start\" || verb == \"stop\" || verb == \"restart\") {{\n\
                     return polkit.Result.YES;\n\
                 }}\n\
             }}\n\
         }});\n"
    ))
}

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

fn path_in_protected_home(p: &Path) -> bool {
    p.starts_with("/home") || p.starts_with("/root") || p.starts_with("/run/user")
}

pub fn render_systemd_unit(
    bin_path: &Path,
    allowed_uid: u32,
    allowed_gid: u32,
    socket_path: &str,
) -> String {
    let bin = bin_path.display();
    let sock_path = Path::new(socket_path);
    let protect_home = if path_in_protected_home(bin_path) || path_in_protected_home(sock_path) {
        "ProtectHome=read-only"
    } else {
        "ProtectHome=yes"
    };
    let extra_rw_paths_line = match sock_path.parent() {
        Some(parent)
            if !parent.as_os_str().is_empty()
                && parent != Path::new("/")
                && parent != Path::new("/run/rusty-vpnclient") =>
        {
            format!("ReadWritePaths={}\n", parent.display())
        }
        _ => String::new(),
    };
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
         LimitCORE=0\n\
         UMask=0077\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER\n\
         ProtectSystem=strict\n\
         {protect_home}\n\
         {extra_rw_paths_line}\
         PrivateTmp=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectClock=yes\n\
         DevicePolicy=closed\n\
         DeviceAllow=/dev/net/tun rw\n\
         LockPersonality=yes\n\
         RestrictSUIDSGID=yes\n\
         MemoryDenyWriteExecute=yes\n\
         RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK\n\
         SystemCallArchitectures=native\n\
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

    if allowed_uid == 0 {
        if Path::new(POLKIT_RULE_PATH).exists() {
            let _ = fs::remove_file(POLKIT_RULE_PATH);
        }
    } else if Path::new(POLKIT_RULES_DIR).is_dir() {
        match username_for_uid(allowed_uid) {
            Some(username) => match render_polkit_rule(&username) {
                Ok(rule) => {
                    if let Err(e) = fs::write(POLKIT_RULE_PATH, rule).and_then(|()| {
                        fs::set_permissions(POLKIT_RULE_PATH, fs::Permissions::from_mode(0o644))
                    }) {
                        warn!("failed installing polkit rule at {POLKIT_RULE_PATH}: {e}");
                    }
                }
                Err(e) => warn!("skipping polkit rule install: {e:#}"),
            },
            None => warn!("could not resolve username for uid {allowed_uid}; skipping polkit rule"),
        }
    }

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
    if Path::new(POLKIT_RULE_PATH).exists() {
        let _ = fs::remove_file(POLKIT_RULE_PATH);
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
        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit
            .contains("CapabilityBoundingSet=CAP_NET_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains("ProtectHome=yes"));
        assert!(!unit.contains("ReadWritePaths="));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("ProtectKernelModules=yes"));
        assert!(unit.contains("ProtectKernelLogs=yes"));
        assert!(unit.contains("ProtectClock=yes"));
        assert!(unit.contains("DevicePolicy=closed"));
        assert!(unit.contains("DeviceAllow=/dev/net/tun rw"));
        assert!(unit.contains("LockPersonality=yes"));
        assert!(unit.contains("RestrictSUIDSGID=yes"));
        assert!(unit.contains("MemoryDenyWriteExecute=yes"));
        assert!(unit.contains("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK"));
        assert!(unit.contains("SystemCallArchitectures=native"));
        assert!(unit.contains("LimitCORE=0"));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("After=network-online.target"));
        assert!(unit.contains("WantedBy=multi-user.target"));
        assert!(unit.contains("[Install]\nWantedBy=multi-user.target\n"));
        assert!(!unit.contains('\\'));

        let custom_unit = render_systemd_unit(
            Path::new("/home/alice/.local/bin/rusty-vpnclient"),
            1000,
            1000,
            "/var/run/custom-vpn/control.sock",
        );
        assert!(custom_unit.contains("ProtectHome=read-only"));
        assert!(custom_unit.contains("ReadWritePaths=/var/run/custom-vpn\n"));
    }

    #[test]
    fn test_render_polkit_rule_valid_and_rejects_injection() {
        let rule = render_polkit_rule("alice.dev_1-test").unwrap();
        assert!(rule.contains("org.freedesktop.systemd1.manage-units"));
        assert!(rule.contains("rusty-vpnclient.service"));
        assert!(rule.contains("subject.user == \"alice.dev_1-test\""));
        assert!(rule.contains("subject.local"));
        assert!(rule.contains("subject.active"));
        assert!(rule.contains("verb == \"start\""));
        assert!(rule.contains("verb == \"stop\""));
        assert!(rule.contains("verb == \"restart\""));
        assert!(rule.contains("return polkit.Result.YES;"));

        for bad in [
            "",
            "   ",
            "alice\" || true",
            "alice;rm",
            "alice smith",
            "alice\nbob",
        ] {
            assert!(
                render_polkit_rule(bad).is_err(),
                "expected polkit rule validation error for {bad:?}"
            );
        }
    }
}
