use std::ffi::CString;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::invoking_user_identity;
use crate::net::cgroup::pid_owner_uid;

const SVG_ICON: &str = include_str!("../../assets/logo.svg");

fn chown_if_root(path: &Path, uid: u32, gid: u32) {
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        if let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(c_path.as_ptr(), uid, gid);
            }
        }
    }
}

fn create_dir_all_owned(dir: &Path, stop_at: &Path, uid: u32, gid: u32) -> Result<()> {
    if let Ok(rel) = dir.strip_prefix(stop_at) {
        let mut cur = stop_at.to_path_buf();
        if !cur.exists() {
            fs::create_dir_all(&cur)
                .with_context(|| format!("failed creating {}", cur.display()))?;
            chown_if_root(&cur, uid, gid);
        }
        for comp in rel.components() {
            cur.push(comp);
            if !cur.exists() {
                match fs::create_dir(&cur) {
                    Ok(()) => chown_if_root(&cur, uid, gid),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(e).with_context(|| format!("failed creating {}", cur.display()))
                    }
                }
            }
        }
    } else {
        fs::create_dir_all(dir).with_context(|| format!("failed creating {}", dir.display()))?;
    }
    Ok(())
}

fn write_file_owned(path: &Path, content: &str, uid: u32, gid: u32) -> Result<()> {
    fs::write(path, content).with_context(|| format!("failed writing {}", path.display()))?;
    chown_if_root(path, uid, gid);
    Ok(())
}

fn format_exec_cmd(exe_path: &Path, subcommand: &str) -> String {
    let exec_str = exe_path.to_string_lossy();
    if exec_str.contains(' ') {
        format!("\"{exec_str}\" {subcommand}")
    } else {
        format!("{exec_str} {subcommand}")
    }
}

pub fn render_desktop_entry(exe_path: &Path) -> String {
    let quoted_exec = format_exec_cmd(exe_path, "ui");
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Rusty VPNClient\n\
         Comment=Multi-provider Linux VPN client with per-app cgroup v2 isolation\n\
         Exec={quoted_exec}\n\
         Icon=rusty-vpnclient\n\
         Terminal=false\n\
         Categories=Network;System;\n\
         StartupWMClass=rusty-vpnclient\n"
    )
}

pub fn install_desktop_entry_for(
    home: &Path,
    uid: u32,
    gid: u32,
    exe_path: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let icon_dir = home.join(".local/share/icons/hicolor/scalable/apps");
    let app_dir = home.join(".local/share/applications");
    create_dir_all_owned(&icon_dir, home, uid, gid)?;
    create_dir_all_owned(&app_dir, home, uid, gid)?;

    let icon_path = icon_dir.join("rusty-vpnclient.svg");
    write_file_owned(&icon_path, SVG_ICON, uid, gid)?;

    let desktop_path = app_dir.join("rusty-vpnclient.desktop");
    let desktop = render_desktop_entry(exe_path);
    write_file_owned(&desktop_path, &desktop, uid, gid)?;

    Ok((desktop_path, icon_path))
}

pub fn install_desktop_entry() -> Result<(PathBuf, PathBuf)> {
    let (uid, gid, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    let exe = std::env::current_exe().context("failed finding rusty-vpnclient executable path")?;
    let canonical_exe = fs::canonicalize(&exe).unwrap_or(exe);
    install_desktop_entry_for(&home, uid, gid, &canonical_exe)
}

pub fn uninstall_desktop_entry_for(home: &Path) -> Result<bool> {
    let icon_path = home.join(".local/share/icons/hicolor/scalable/apps/rusty-vpnclient.svg");
    let desktop_path = home.join(".local/share/applications/rusty-vpnclient.desktop");
    let mut removed = false;
    for path in [&desktop_path, &icon_path] {
        if path.exists() {
            fs::remove_file(path)
                .with_context(|| format!("failed removing {}", path.display()))?;
            removed = true;
        }
    }
    Ok(removed)
}

pub fn tray_autostart_path() -> Result<PathBuf> {
    let (_, _, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    Ok(home.join(".config/autostart/rusty-vpnclient-tray.desktop"))
}

pub fn is_tray_autostart_enabled() -> bool {
    tray_autostart_path()
        .map(|p| p.exists())
        .unwrap_or(false)
}

pub fn render_tray_autostart_entry(exe_path: &Path) -> String {
    let quoted_exec = format_exec_cmd(exe_path, "tray");
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Rusty VPNClient Tray\n\
         Comment=Rusty VPNClient GNOME top-bar widget\n\
         Exec={quoted_exec}\n\
         Icon=rusty-vpnclient\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n\
         X-GNOME-Autostart-Delay=2\n"
    )
}

pub fn install_tray_autostart_for(
    home: &Path,
    uid: u32,
    gid: u32,
    exe_path: &Path,
) -> Result<PathBuf> {
    let autostart_dir = home.join(".config/autostart");
    create_dir_all_owned(&autostart_dir, home, uid, gid)?;
    let autostart_path = autostart_dir.join("rusty-vpnclient-tray.desktop");
    let content = render_tray_autostart_entry(exe_path);
    write_file_owned(&autostart_path, &content, uid, gid)?;
    Ok(autostart_path)
}

pub fn install_tray_autostart() -> Result<PathBuf> {
    let (uid, gid, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    let exe = std::env::current_exe().context("failed finding rusty-vpnclient executable path")?;
    let canonical_exe = fs::canonicalize(&exe).unwrap_or(exe);
    install_tray_autostart_for(&home, uid, gid, &canonical_exe)
}

pub fn uninstall_tray_autostart_for(home: &Path) -> Result<bool> {
    let autostart_path = home.join(".config/autostart/rusty-vpnclient-tray.desktop");
    if autostart_path.exists() {
        fs::remove_file(&autostart_path)
            .with_context(|| format!("failed removing autostart entry {}", autostart_path.display()))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn uninstall_tray_autostart() -> Result<bool> {
    let (_, _, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    uninstall_tray_autostart_for(&home)
}

fn run_as_user_cmd(program: &str, uid: u32, gid: u32, home: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        )
        .env("HOME", home);
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        cmd.uid(uid).gid(gid);
    }
    cmd
}

fn find_user_tray_pids(uid: u32) -> Vec<u32> {
    let my_pid = std::process::id();
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(pid_s) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = pid_s.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        if pid_owner_uid(pid).ok() != Some(uid) {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<String> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        let Some(arg0) = args.first() else {
            continue;
        };
        let is_tray_bin = Path::new(arg0)
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == "rusty-vpnclient")
            .unwrap_or(false);
        if is_tray_bin && args.iter().skip(1).any(|a| a == "tray") {
            pids.push(pid);
        }
    }
    pids
}

/// Stops any active `rusty-vpnclient tray` process or user systemd transient unit for `uid`.
pub fn stop_user_tray_session(uid: u32, gid: u32, home: &Path) {
    let bus_path = format!("/run/user/{uid}/bus");
    if Path::new(&bus_path).exists() {
        let _ = run_as_user_cmd("systemctl", uid, gid, home)
            .args(["--user", "stop", "rusty-vpnclient-tray.service"])
            .output();
        let _ = run_as_user_cmd("systemctl", uid, gid, home)
            .args(["--user", "reset-failed", "rusty-vpnclient-tray.service"])
            .output();
    }

    let pids = find_user_tray_pids(uid);
    for pid in &pids {
        unsafe {
            libc::kill(*pid as libc::pid_t, libc::SIGTERM);
        }
    }
    if !pids.is_empty() {
        let deadline = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < deadline {
            if pids
                .iter()
                .all(|pid| !Path::new(&format!("/proc/{pid}")).exists())
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Best-effort starts or restarts `rusty-vpnclient tray` inside the user's active graphical session
/// via `systemd-run --user` so it inherits `DISPLAY`, `WAYLAND_DISPLAY`, and D-Bus env vars.
pub fn restart_user_tray_session(
    exe_path: &Path,
    uid: u32,
    gid: u32,
    home: &Path,
) -> Result<bool> {
    let bus_path = format!("/run/user/{uid}/bus");
    if !Path::new(&bus_path).exists() {
        return Ok(false);
    }

    stop_user_tray_session(uid, gid, home);

    let exe_str = exe_path.to_string_lossy().into_owned();
    let out = run_as_user_cmd("systemd-run", uid, gid, home)
        .args([
            "--user",
            "--unit=rusty-vpnclient-tray",
            "--collect",
            "--description=Rusty VPNClient GNOME top-bar widget",
            "--",
            &exe_str,
            "tray",
        ])
        .output();

    Ok(matches!(out, Ok(o) if o.status.success()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_desktop_and_tray_autostart_entries() {
        let ui_plain = render_desktop_entry(Path::new("/usr/local/bin/rusty-vpnclient"));
        assert!(ui_plain.contains("Name=Rusty VPNClient\n"));
        assert!(ui_plain.contains("Exec=/usr/local/bin/rusty-vpnclient ui\n"));
        assert!(ui_plain.contains("Icon=rusty-vpnclient\n"));

        let ui_spaces = render_desktop_entry(Path::new("/opt/my tools/rusty-vpnclient"));
        assert!(ui_spaces.contains("Exec=\"/opt/my tools/rusty-vpnclient\" ui\n"));

        let plain = render_tray_autostart_entry(Path::new("/usr/local/bin/rusty-vpnclient"));
        assert!(plain.contains("Name=Rusty VPNClient Tray\n"));
        assert!(plain.contains("Exec=/usr/local/bin/rusty-vpnclient tray\n"));
        assert!(plain.contains("X-GNOME-Autostart-enabled=true\n"));
        assert!(plain.contains("X-GNOME-Autostart-Delay=2\n"));

        let with_spaces = render_tray_autostart_entry(Path::new("/opt/my tools/rusty-vpnclient"));
        assert!(with_spaces.contains("Exec=\"/opt/my tools/rusty-vpnclient\" tray\n"));
    }

    #[test]
    fn test_install_and_uninstall_desktop_and_autostart_roundtrip() {
        let home = std::env::temp_dir().join(format!(
            "rusty-vpnclient-desktop-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let bin = Path::new("/usr/local/bin/rusty-vpnclient");

        let (desktop_path, icon_path) =
            install_desktop_entry_for(&home, uid, gid, bin).unwrap();
        assert!(desktop_path.exists());
        assert!(icon_path.exists());
        assert!(fs::read_to_string(&desktop_path)
            .unwrap()
            .contains("Exec=/usr/local/bin/rusty-vpnclient ui"));

        let autostart_path = install_tray_autostart_for(&home, uid, gid, bin).unwrap();
        assert!(autostart_path.exists());
        assert!(fs::read_to_string(&autostart_path)
            .unwrap()
            .contains("Exec=/usr/local/bin/rusty-vpnclient tray"));

        assert!(uninstall_tray_autostart_for(&home).unwrap());
        assert!(!autostart_path.exists());
        assert!(!uninstall_tray_autostart_for(&home).unwrap());

        assert!(uninstall_desktop_entry_for(&home).unwrap());
        assert!(!desktop_path.exists());
        assert!(!icon_path.exists());
        assert!(!uninstall_desktop_entry_for(&home).unwrap());

        let _ = fs::remove_dir_all(&home);
    }
}
