use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::config::invoking_user_identity;
use crate::net::cgroup::pid_owner_uid;
use crate::ui::apps::current_exe_sanitized;

const SVG_ICON: &str = include_str!("../../assets/logo.svg");

fn chown_if_root(path: &Path, uid: u32, gid: u32) {
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        if let Ok(c_path) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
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
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("failed opening {}", path.display()))?;
    file.write_all(content.as_bytes())
        .and_then(|()| file.flush())
        .with_context(|| format!("failed writing {}", path.display()))?;
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        unsafe {
            libc::fchown(file.as_raw_fd(), uid, gid);
        }
    }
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
         StartupNotify=true\n\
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
    let exe = current_exe_sanitized()?;
    install_desktop_entry_for(&home, uid, gid, &exe)
}

pub fn uninstall_desktop_entry_for(home: &Path) -> Result<bool> {
    let icon_path = home.join(".local/share/icons/hicolor/scalable/apps/rusty-vpnclient.svg");
    let desktop_path = home.join(".local/share/applications/rusty-vpnclient.desktop");
    let mut removed = false;
    for path in [&desktop_path, &icon_path] {
        if path.exists() {
            fs::remove_file(path).with_context(|| format!("failed removing {}", path.display()))?;
            removed = true;
        }
    }
    Ok(removed)
}

const SYSTEM_TRAY_AUTOSTART: &str = "/etc/xdg/autostart/rusty-vpnclient-tray.desktop";

pub fn tray_autostart_path() -> Result<PathBuf> {
    let (_, _, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    Ok(home.join(".config/autostart/rusty-vpnclient-tray.desktop"))
}

fn autostart_file_is_hidden(path: &Path) -> bool {
    fs::read_to_string(path)
        .map(|raw| {
            raw.lines().any(|l| {
                let t = l.trim();
                t.eq_ignore_ascii_case("Hidden=true")
                    || t.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
            })
        })
        .unwrap_or(false)
}

pub fn is_tray_autostart_enabled_in(home: &Path, system_autostart_exists: bool) -> bool {
    let user_path = home.join(".config/autostart/rusty-vpnclient-tray.desktop");
    if user_path.exists() {
        return !autostart_file_is_hidden(&user_path);
    }
    system_autostart_exists
}

pub fn is_tray_autostart_enabled() -> bool {
    let (_, _, user_home) = invoking_user_identity();
    let Some(home) = user_home else {
        return false;
    };
    is_tray_autostart_enabled_in(&home, Path::new(SYSTEM_TRAY_AUTOSTART).exists())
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
         Hidden=false\n\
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
    let exe = current_exe_sanitized()?;
    install_tray_autostart_for(&home, uid, gid, &exe)
}

pub fn uninstall_tray_autostart_in(
    home: &Path,
    uid: u32,
    gid: u32,
    system_autostart_exists: bool,
) -> Result<bool> {
    let autostart_path = home.join(".config/autostart/rusty-vpnclient-tray.desktop");
    if system_autostart_exists {
        if autostart_path.exists() && autostart_file_is_hidden(&autostart_path) {
            return Ok(false);
        }
        let autostart_dir = home.join(".config/autostart");
        create_dir_all_owned(&autostart_dir, home, uid, gid)?;
        let content = "[Desktop Entry]\nType=Application\nName=Rusty VPNClient Tray\nHidden=true\nX-GNOME-Autostart-enabled=false\n";
        write_file_owned(&autostart_path, content, uid, gid)?;
        return Ok(true);
    }
    if autostart_path.exists() {
        fs::remove_file(&autostart_path).with_context(|| {
            format!(
                "failed removing autostart entry {}",
                autostart_path.display()
            )
        })?;
        Ok(true)
    } else {
        Ok(false)
    }
}

pub fn uninstall_tray_autostart_for(home: &Path) -> Result<bool> {
    let (uid, gid, _) = invoking_user_identity();
    uninstall_tray_autostart_in(home, uid, gid, Path::new(SYSTEM_TRAY_AUTOSTART).exists())
}

pub fn uninstall_tray_autostart() -> Result<bool> {
    let (uid, gid, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    uninstall_tray_autostart_in(&home, uid, gid, Path::new(SYSTEM_TRAY_AUTOSTART).exists())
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

/// Extracts the `rusty-vpnclient` subcommand from `/proc/<pid>/cmdline` argv tokens,
/// ignoring global flags (`--config`, `--profile`, `--socket`, `--verbose`) and stopping before `--`.
pub fn rusty_subcommand(args: &[String]) -> Option<&str> {
    let arg0 = args.first()?;
    let is_bin = Path::new(arg0)
        .file_name()
        .and_then(|n| n.to_str())
        .map(|n| n == "rusty-vpnclient")
        .unwrap_or(false);
    if !is_bin {
        return None;
    }
    let mut i = 1usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return None;
        }
        if matches!(a.as_str(), "--config" | "-p" | "--profile" | "--socket") {
            i += 2;
            continue;
        }
        if a.starts_with("--config=")
            || a.starts_with("--profile=")
            || a.starts_with("-p=")
            || a.starts_with("--socket=")
            || a == "-v"
            || a == "--verbose"
        {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a.as_str());
    }
    None
}

/// Returns true when `args` represents `rusty-vpnclient tray`.
pub fn is_tray_cmdline(args: &[String]) -> bool {
    rusty_subcommand(args) == Some("tray")
}

/// Returns true when `args` represents `rusty-vpnclient ui`.
pub fn is_ui_cmdline(args: &[String]) -> bool {
    rusty_subcommand(args) == Some("ui")
}

/// Returns true when `args` represents `rusty-vpnclient run`.
pub fn is_run_cmdline(args: &[String]) -> bool {
    rusty_subcommand(args) == Some("run")
}

/// Returns true when `args` represents a user-session app process (`ui`, `tray`, or `run`).
pub fn is_user_app_quit_cmdline(args: &[String]) -> bool {
    matches!(rusty_subcommand(args), Some("ui" | "tray" | "run"))
}

/// Returns true when `args` represents `rusty-vpnclient daemon` or `rusty-vpnclient up`.
pub fn is_daemon_cmdline(args: &[String]) -> bool {
    matches!(rusty_subcommand(args), Some("daemon" | "up"))
}

fn proc_stat_state_and_ppid(pid: u32) -> Option<(char, u32)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat[rparen + 1..].trim_start();
    let mut fields = after.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some((state, ppid))
}

/// Returns `pid` and its ancestor PIDs up to PID 1 so installers invoked from the UI never kill
/// themselves or their parent process chain.
pub fn ancestor_pids(pid: u32) -> HashSet<u32> {
    let mut ancestors = HashSet::new();
    let mut cur = pid;
    for _ in 0..64 {
        if cur == 0 || !ancestors.insert(cur) {
            break;
        }
        match proc_stat_state_and_ppid(cur) {
            Some((_, ppid)) if ppid > 0 && ppid != cur => {
                cur = ppid;
            }
            _ => break,
        }
    }
    ancestors
}

fn is_pid_alive_non_zombie(pid: u32) -> bool {
    match proc_stat_state_and_ppid(pid) {
        Some((state, _)) => !matches!(state, 'Z' | 'X'),
        None => false,
    }
}

/// Gracefully terminates `pids` with `SIGTERM`, waits up to `grace`, and sends `SIGKILL` to any
/// stragglers still alive. Returns how many live processes were signaled.
pub fn terminate_pids_gracefully(pids: &[u32], grace: Duration) -> usize {
    let alive: Vec<u32> = pids
        .iter()
        .copied()
        .filter(|&pid| is_pid_alive_non_zombie(pid))
        .collect();
    if alive.is_empty() {
        return 0;
    }

    for &pid in &alive {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }

    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if alive.iter().all(|&pid| !is_pid_alive_non_zombie(pid)) {
            return alive.len();
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let mut sent_kill = false;
    for &pid in &alive {
        if is_pid_alive_non_zombie(pid) {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            sent_kill = true;
        }
    }
    if sent_kill {
        let kill_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < kill_deadline {
            if alive.iter().all(|&pid| !is_pid_alive_non_zombie(pid)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    alive.len()
}

/// Finds running `rusty-vpnclient` PIDs matching `matcher` (excluding the current process and its
/// ancestors), optionally restricted to processes owned by `uid_filter`.
pub fn find_rusty_pids(uid_filter: Option<u32>, matcher: fn(&[String]) -> bool) -> Vec<u32> {
    let excluded = ancestor_pids(std::process::id());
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
        if excluded.contains(&pid) {
            continue;
        }
        if let Some(uid) = uid_filter {
            if pid_owner_uid(pid).ok() != Some(uid) {
                continue;
            }
        }
        let Ok(bytes) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<String> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if matcher(&args) {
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

    let pids = find_rusty_pids(Some(uid), is_tray_cmdline);
    let _ = terminate_pids_gracefully(&pids, Duration::from_millis(1500));
}

/// Closes any running `rusty-vpnclient ui` window owned by `uid`.
pub fn stop_user_ui_sessions(uid: u32) -> usize {
    let pids = find_rusty_pids(Some(uid), is_ui_cmdline);
    terminate_pids_gracefully(&pids, Duration::from_millis(1500))
}

/// Returns `true` when at least one `rusty-vpnclient tray` process owned by `uid` is running.
pub fn is_user_tray_running(uid: u32) -> bool {
    !find_rusty_pids(Some(uid), is_tray_cmdline).is_empty()
}

/// Terminates user-owned `rusty-vpnclient` processes (`ui`, `run`, and any other `tray` instances),
/// excluding the caller and its ancestors.
pub fn stop_user_app_processes_for_quit(uid: u32) -> usize {
    let pids = find_rusty_pids(Some(uid), is_user_app_quit_cmdline);
    terminate_pids_gracefully(&pids, Duration::from_millis(1500))
}

/// Starts `rusty-vpnclient tray` inside the current user's graphical session if it is not already
/// running, using `systemd-run --user` when a user D-Bus session exists and falling back to a
/// detached child process. Returns `Ok(true)` if a new tray instance was launched.
pub fn ensure_user_tray_started(exe_path: &Path, config_path: Option<&Path>) -> Result<bool> {
    let uid = unsafe { libc::getuid() };
    if unsafe { libc::geteuid() } == 0 {
        return Ok(false);
    }
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Ok(false);
    }
    if is_user_tray_running(uid) {
        return Ok(false);
    }

    let mut tray_args: Vec<String> = Vec::new();
    if let Some(cfg) = config_path.filter(|p| !p.as_os_str().is_empty()) {
        tray_args.push("--config".to_string());
        tray_args.push(cfg.to_string_lossy().into_owned());
    }
    tray_args.push("tray".to_string());

    let bus_path = format!("/run/user/{uid}/bus");
    if Path::new(&bus_path).exists() {
        let _ = Command::new("systemctl")
            .args(["--user", "reset-failed", "rusty-vpnclient-tray.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();

        let exe_str = exe_path.to_string_lossy().into_owned();
        let mut sd_args = vec![
            "--user".to_string(),
            "--unit=rusty-vpnclient-tray".to_string(),
            "--collect".to_string(),
            "--property=KillMode=process".to_string(),
            "--description=Rusty VPNClient GNOME top-bar widget".to_string(),
            "--".to_string(),
            exe_str,
        ];
        sd_args.extend(tray_args.iter().cloned());

        if let Ok(out) = Command::new("systemd-run")
            .args(&sd_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                return Ok(true);
            }
        }
    }

    let _child = Command::new(exe_path)
        .args(&tray_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("failed spawning `{} tray`", exe_path.display()))?;
    Ok(true)
}

/// Best-effort starts or restarts `rusty-vpnclient tray` inside the user's active graphical session
/// via `systemd-run --user` so it inherits `DISPLAY`, `WAYLAND_DISPLAY`, and D-Bus env vars.
pub fn restart_user_tray_session(exe_path: &Path, uid: u32, gid: u32, home: &Path) -> Result<bool> {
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
            "--property=KillMode=process",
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
        assert!(ui_plain.contains("StartupNotify=true\n"));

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

        let (desktop_path, icon_path) = install_desktop_entry_for(&home, uid, gid, bin).unwrap();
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

        // System /etc/xdg/autostart override uses Hidden=true
        assert!(is_tray_autostart_enabled_in(&home, true));
        assert!(uninstall_tray_autostart_in(&home, uid, gid, true).unwrap());
        assert!(!is_tray_autostart_enabled_in(&home, true));
        assert!(!uninstall_tray_autostart_in(&home, uid, gid, true).unwrap());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn test_is_tray_cmdline_exact_subcommand() {
        assert_eq!(
            rusty_subcommand(&["/usr/local/bin/rusty-vpnclient".into(), "ui".into()]),
            Some("ui")
        );
        assert!(is_tray_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "tray".into()
        ]));
        assert!(is_tray_cmdline(&[
            "rusty-vpnclient".into(),
            "--config".into(),
            "/tmp/cfg.toml".into(),
            "-v".into(),
            "tray".into()
        ]));
        assert!(is_ui_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "--config".into(),
            "/home/user/.config/rusty-vpnclient/config.toml".into(),
            "ui".into()
        ]));
        assert!(!is_tray_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "--profile".into(),
            "tray".into(),
            "ui".into()
        ]));
        assert!(is_ui_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "--profile".into(),
            "ui".into(),
            "ui".into()
        ]));
        assert!(!is_ui_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "--profile".into(),
            "ui".into(),
            "tray".into()
        ]));
        assert!(!is_tray_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "run".into(),
            "--".into(),
            "echo".into(),
            "tray".into()
        ]));
        assert!(!is_ui_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "run".into(),
            "--".into(),
            "echo".into(),
            "ui".into()
        ]));
        assert!(is_daemon_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "daemon".into(),
            "--allowed-uid".into(),
            "1000".into()
        ]));
        assert!(is_daemon_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "up".into(),
            "--host".into(),
            "vpn.example.com:443".into()
        ]));
        assert!(!is_daemon_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "status".into()
        ]));
        assert!(is_run_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "run".into(),
            "--socket".into(),
            "/run/rusty-vpnclient/control.sock".into(),
            "--".into(),
            "firefox".into()
        ]));
        assert!(is_user_app_quit_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "run".into(),
            "--".into(),
            "firefox".into()
        ]));
        assert!(is_user_app_quit_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "ui".into()
        ]));
        assert!(is_user_app_quit_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "tray".into()
        ]));
        assert!(!is_user_app_quit_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "daemon".into()
        ]));
        assert!(!is_user_app_quit_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "status".into()
        ]));
    }

    #[test]
    fn test_ancestor_pids_includes_self_and_parent() {
        let me = std::process::id();
        let ancestors = ancestor_pids(me);
        assert!(ancestors.contains(&me));
        let ppid = unsafe { libc::getppid() };
        if ppid > 0 {
            assert!(ancestors.contains(&(ppid as u32)));
        }
    }

    #[test]
    fn test_write_file_owned_rejects_symlink() {
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-symlink-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.txt");
        let link = dir.join("link.txt");
        fs::write(&target, "original").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        assert!(write_file_owned(&link, "overwritten", uid, gid).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");

        let _ = fs::remove_dir_all(&dir);
    }
}
