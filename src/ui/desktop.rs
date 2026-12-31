use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rand::RngCore;

use crate::config::{invoking_user_identity, username_for_uid};
use crate::net::cgroup::pid_owner_uid;
use crate::ui::apps::current_exe_sanitized;
use crate::ui::common::{
    ensure_dir_chain_with_anchor, fstat_fd, open_existing_dir_chain_with_anchor,
    resolve_system_bin, validate_bare_filename,
};

const SVG_ICON: &str = include_str!("../../assets/logo.svg");
const SYSTEM_TRAY_AUTOSTART: &str = "/etc/xdg/autostart/rusty-vpnclient-tray.desktop";
const DESKTOP_ENTRY_REL_DIR: &str = ".local/share/applications";
const DESKTOP_ICON_REL_DIR: &str = ".local/share/icons/hicolor/scalable/apps";
const AUTOSTART_REL_DIR: &str = ".config/autostart";
const DESKTOP_ENTRY_NAME: &str = "rusty-vpnclient.desktop";
const DESKTOP_ICON_NAME: &str = "rusty-vpnclient.svg";
const TRAY_AUTOSTART_NAME: &str = "rusty-vpnclient-tray.desktop";
const MAX_AUTOSTART_READ_BYTES: usize = 64 * 1024;
const SYSTEMCTL_CANDIDATES: &[&str] = &["/usr/bin/systemctl", "/bin/systemctl"];
const SYSTEMD_RUN_CANDIDATES: &[&str] = &["/usr/bin/systemd-run", "/bin/systemd-run"];
const MINIMAL_USER_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

fn create_dir_all_owned(dir: &Path, stop_at: &Path, uid: u32, gid: u32) -> Result<OwnedFd> {
    let rel = dir.strip_prefix(stop_at).with_context(|| {
        format!(
            "refusing to create directory {} outside {}",
            dir.display(),
            stop_at.display()
        )
    })?;
    ensure_dir_chain_with_anchor(stop_at, rel, 0o755, Some((uid, gid)))
}

fn write_file_owned_in_dir(
    dirfd: &OwnedFd,
    filename: &str,
    content: &str,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let c_name = validate_bare_filename(filename)?;

    // Reject existing symlink or non-regular target before replacing.
    let mut existing_st: libc::stat = unsafe { std::mem::zeroed() };
    let st_rc = unsafe {
        libc::fstatat(
            dirfd.as_raw_fd(),
            c_name.as_ptr(),
            &mut existing_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if st_rc == 0 {
        if (existing_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            bail!("refusing to overwrite non-regular file or symlink '{filename}'");
        }
    } else {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::NotFound {
            return Err(err).with_context(|| format!("fstatat failed for '{filename}'"));
        }
    }

    let mut suffix = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut suffix);
    let tmp_name = format!(".{filename}.tmp.{}", hex::encode(suffix));
    let c_tmp = CString::new(tmp_name.as_str()).context("invalid temp filename")?;

    let fd = unsafe {
        libc::openat(
            dirfd.as_raw_fd(),
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed creating temp file '{tmp_name}'"));
    }
    let mut file = File::from(unsafe { OwnedFd::from_raw_fd(fd) });

    let write_res: Result<()> = (|| {
        file.write_all(content.as_bytes())
            .and_then(|()| file.flush())
            .and_then(|()| file.sync_all())
            .with_context(|| format!("failed writing '{filename}'"))?;
        if unsafe { libc::geteuid() } == 0
            && uid != 0
            && unsafe { libc::fchown(file.as_raw_fd(), uid, gid) } != 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("fchown failed for '{filename}'"));
        }
        drop(file);
        if unsafe {
            libc::renameat(
                dirfd.as_raw_fd(),
                c_tmp.as_ptr(),
                dirfd.as_raw_fd(),
                c_name.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("renameat failed for '{filename}'"));
        }
        Ok(())
    })();

    if write_res.is_err() {
        unsafe {
            libc::unlinkat(dirfd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
    }
    write_res
}

fn unlink_in_dir_nofollow(base: &Path, rel_dir: &str, filename: &str) -> Result<bool> {
    let Some(dirfd) = open_existing_dir_chain_with_anchor(base, Path::new(rel_dir))? else {
        return Ok(false);
    };
    let c_name = validate_bare_filename(filename)?;
    let rc = unsafe { libc::unlinkat(dirfd.as_raw_fd(), c_name.as_ptr(), 0) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if err.kind() == io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(err).with_context(|| {
            format!(
                "failed removing {}/{rel_dir}/{filename}",
                base.display()
            )
        })
    }
}

fn escape_exec_arg(raw: &str) -> Result<String> {
    if raw.is_empty() {
        bail!("executable path cannot be empty");
    }
    if raw.chars().any(|c| c.is_control() || c == '\0') {
        bail!("executable path contains forbidden control characters");
    }

    let needs_quotes = raw.chars().any(|c| {
        matches!(
            c,
            ' ' | '\t'
                | '"'
                | '\''
                | '\\'
                | '>'
                | '<'
                | '~'
                | '|'
                | '&'
                | ';'
                | '$'
                | '*'
                | '?'
                | '#'
                | '('
                | ')'
                | '`'
        )
    });

    // Apply Freedesktop Exec quoting first, then desktop-entry string backslash escaping.
    let mut exec_layer = String::with_capacity(raw.len() + 4);
    if needs_quotes {
        exec_layer.push('"');
    }
    for ch in raw.chars() {
        match ch {
            '%' => exec_layer.push_str("%%"),
            '"' | '`' | '$' | '\\' if needs_quotes => {
                exec_layer.push('\\');
                exec_layer.push(ch);
            }
            other => exec_layer.push(other),
        }
    }
    if needs_quotes {
        exec_layer.push('"');
    }

    let mut desktop_escaped = String::with_capacity(exec_layer.len());
    for ch in exec_layer.chars() {
        if ch == '\\' {
            desktop_escaped.push_str("\\\\");
        } else {
            desktop_escaped.push(ch);
        }
    }
    Ok(desktop_escaped)
}

fn format_exec_cmd(exe_path: &Path, subcommand: &str) -> Result<String> {
    if subcommand.is_empty() || subcommand.chars().any(|c| c.is_control() || c == '\0') {
        bail!("invalid .desktop Exec subcommand");
    }
    let exec_str = exe_path
        .to_str()
        .context("executable path is not valid UTF-8")?;
    let quoted_exe = escape_exec_arg(exec_str)?;
    let quoted_sub = escape_exec_arg(subcommand)?;
    Ok(format!("{quoted_exe} {quoted_sub}"))
}

pub fn render_desktop_entry(exe_path: &Path) -> Result<String> {
    let quoted_exec = format_exec_cmd(exe_path, "ui")?;
    Ok(format!(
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
    ))
}

pub fn install_desktop_entry_for(
    home: &Path,
    uid: u32,
    gid: u32,
    exe_path: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let desktop = render_desktop_entry(exe_path)?;
    let icon_dir = home.join(DESKTOP_ICON_REL_DIR);
    let app_dir = home.join(DESKTOP_ENTRY_REL_DIR);
    let icon_dirfd = create_dir_all_owned(&icon_dir, home, uid, gid)?;
    let app_dirfd = create_dir_all_owned(&app_dir, home, uid, gid)?;

    write_file_owned_in_dir(&icon_dirfd, DESKTOP_ICON_NAME, SVG_ICON, uid, gid)?;
    write_file_owned_in_dir(&app_dirfd, DESKTOP_ENTRY_NAME, &desktop, uid, gid)?;

    Ok((app_dir.join(DESKTOP_ENTRY_NAME), icon_dir.join(DESKTOP_ICON_NAME)))
}

pub fn install_desktop_entry() -> Result<(PathBuf, PathBuf)> {
    let (uid, gid, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    let exe = current_exe_sanitized()?;
    install_desktop_entry_for(&home, uid, gid, &exe)
}

pub fn uninstall_desktop_entry_for(home: &Path) -> Result<bool> {
    let removed_desktop = unlink_in_dir_nofollow(home, DESKTOP_ENTRY_REL_DIR, DESKTOP_ENTRY_NAME)?;
    let removed_icon = unlink_in_dir_nofollow(home, DESKTOP_ICON_REL_DIR, DESKTOP_ICON_NAME)?;
    Ok(removed_desktop || removed_icon)
}

pub fn tray_autostart_path() -> Result<PathBuf> {
    let (_, _, user_home) = invoking_user_identity();
    let home = user_home.context("could not resolve user home directory")?;
    Ok(home.join(AUTOSTART_REL_DIR).join(TRAY_AUTOSTART_NAME))
}

fn read_autostart_hidden_in_dir(dirfd: &OwnedFd, filename: &str) -> Result<Option<bool>> {
    let c_name = validate_bare_filename(filename)?;
    let fd = unsafe {
        libc::openat(
            dirfd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err).with_context(|| format!("failed opening '{filename}' (O_NOFOLLOW)"));
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let st = fstat_fd(&owned)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        bail!("autostart entry '{filename}' is not a regular file");
    }
    let mut file = File::from(owned);
    let mut buf = Vec::new();
    (&mut file)
        .take(MAX_AUTOSTART_READ_BYTES as u64)
        .read_to_end(&mut buf)?;
    let raw = String::from_utf8_lossy(&buf);
    let hidden = raw.lines().any(|l| {
        let t = l.trim();
        t.eq_ignore_ascii_case("Hidden=true")
            || t.eq_ignore_ascii_case("X-GNOME-Autostart-enabled=false")
    });
    Ok(Some(hidden))
}

pub fn is_tray_autostart_enabled_in(home: &Path, system_autostart_exists: bool) -> bool {
    if let Ok(Some(dirfd)) = open_existing_dir_chain_with_anchor(home, Path::new(AUTOSTART_REL_DIR)) {
        if let Ok(Some(hidden)) = read_autostart_hidden_in_dir(&dirfd, TRAY_AUTOSTART_NAME) {
            return !hidden;
        }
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

pub fn render_tray_autostart_entry(exe_path: &Path) -> Result<String> {
    let quoted_exec = format_exec_cmd(exe_path, "tray")?;
    Ok(format!(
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
    ))
}

pub fn install_tray_autostart_for(
    home: &Path,
    uid: u32,
    gid: u32,
    exe_path: &Path,
) -> Result<PathBuf> {
    let content = render_tray_autostart_entry(exe_path)?;
    let autostart_dir = home.join(AUTOSTART_REL_DIR);
    let dirfd = create_dir_all_owned(&autostart_dir, home, uid, gid)?;
    write_file_owned_in_dir(&dirfd, TRAY_AUTOSTART_NAME, &content, uid, gid)?;
    Ok(autostart_dir.join(TRAY_AUTOSTART_NAME))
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
    if system_autostart_exists {
        if let Some(dirfd) = open_existing_dir_chain_with_anchor(home, Path::new(AUTOSTART_REL_DIR))? {
            if read_autostart_hidden_in_dir(&dirfd, TRAY_AUTOSTART_NAME)? == Some(true) {
                return Ok(false);
            }
        }
        let autostart_dir = home.join(AUTOSTART_REL_DIR);
        let dirfd = create_dir_all_owned(&autostart_dir, home, uid, gid)?;
        let content = "[Desktop Entry]\nType=Application\nName=Rusty VPNClient Tray\nHidden=true\nX-GNOME-Autostart-enabled=false\n";
        write_file_owned_in_dir(&dirfd, TRAY_AUTOSTART_NAME, content, uid, gid)?;
        return Ok(true);
    }
    unlink_in_dir_nofollow(home, AUTOSTART_REL_DIR, TRAY_AUTOSTART_NAME)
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
    cmd.env_clear()
        .env("PATH", MINIMAL_USER_PATH)
        .env("XDG_RUNTIME_DIR", format!("/run/user/{uid}"))
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path=/run/user/{uid}/bus"),
        )
        .env("HOME", home);
    if let Some(username) = username_for_uid(uid) {
        cmd.env("USER", &username).env("LOGNAME", &username);
    }
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        // Call setgroups(0, NULL) while still root before dropping gid/uid.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setgroups(0, std::ptr::null()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setgid(gid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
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

/// Extracts `--config <PATH>` or `--config=<PATH>` before `--` from `rusty-vpnclient` argv tokens.
fn extract_config_arg_from_cmdline(args: &[String]) -> Option<PathBuf> {
    let mut i = 1usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            break;
        }
        let val = if a == "--config" {
            i += 1;
            args.get(i).map(String::as_str)
        } else if let Some(v) = a.strip_prefix("--config=") {
            Some(v)
        } else {
            if matches!(a.as_str(), "-p" | "--profile" | "--socket") {
                i += 1;
            }
            None
        };
        if let Some(raw) = val {
            if !raw.is_empty() && !raw.chars().any(|c| c.is_control() || c == '\0') {
                return Some(PathBuf::from(raw));
            }
        }
        i += 1;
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

fn parse_proc_stat(stat: &str) -> Option<(char, u32, u64)> {
    let rparen = stat.rfind(')')?;
    let after = stat[rparen + 1..].trim_start();
    let mut fields = after.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    // `starttime` is field 22 in proc(5); after state (3) and ppid (4), skip 17 fields (5..=21).
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((state, ppid, starttime))
}

fn proc_stat_info(pid: u32) -> Option<(char, u32, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat(&stat)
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
        match proc_stat_info(cur) {
            Some((_, ppid, _)) if ppid > 0 && ppid != cur => {
                cur = ppid;
            }
            _ => break,
        }
    }
    ancestors
}

struct ProcTarget {
    pid: u32,
    starttime: u64,
    pidfd: Option<OwnedFd>,
}

fn pidfd_open_allows_kill_fallback(raw_os_error: Option<i32>) -> bool {
    raw_os_error == Some(libc::ENOSYS)
}

fn try_open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn capture_proc_target(pid: u32) -> Option<ProcTarget> {
    let (state, _, starttime) = proc_stat_info(pid)?;
    if matches!(state, 'Z' | 'X') {
        return None;
    }
    let pidfd = match try_open_pidfd(pid) {
        Ok(fd) => {
            // Re-verify starttime after pidfd_open to avoid PID reuse between stat and open.
            let (state2, _, starttime2) = proc_stat_info(pid)?;
            if matches!(state2, 'Z' | 'X') || starttime2 != starttime {
                return None;
            }
            Some(fd)
        }
        Err(e) if pidfd_open_allows_kill_fallback(e.raw_os_error()) => None,
        Err(_) => return None,
    };
    Some(ProcTarget {
        pid,
        starttime,
        pidfd,
    })
}

fn target_is_alive(target: &ProcTarget) -> bool {
    match proc_stat_info(target.pid) {
        Some((state, _, st)) => st == target.starttime && !matches!(state, 'Z' | 'X'),
        None => false,
    }
}

fn send_signal_to_target(target: &ProcTarget, sig: i32) {
    if let Some(ref pidfd) = target.pidfd {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if rc == 0 {
            return;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOSYS) {
            return;
        }
    }
    if target_is_alive(target) {
        unsafe {
            libc::kill(target.pid as libc::pid_t, sig);
        }
    }
}

fn verify_root_exe_fallback(
    euid: u32,
    uid_filter: Option<u32>,
    owner_uid: Option<u32>,
    comm: &str,
    is_daemon_cmd: bool,
) -> bool {
    euid != 0
        && uid_filter.is_none()
        && owner_uid == Some(0)
        && is_daemon_cmd
        && comm.trim() == "rusty-vpnclient"
}

fn verify_exe_is_rusty(pid: u32, uid_filter: Option<u32>, args: &[String]) -> bool {
    match fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(exe_path) => {
            let raw = exe_path.to_string_lossy();
            let clean = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
            Path::new(clean)
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n == "rusty-vpnclient")
                .unwrap_or(false)
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            // Non-root tray checking whether a root daemon exists cannot read /proc/<pid>/exe;
            // require root owner, daemon argv, and exact /proc/<pid>/comm match.
            let euid = unsafe { libc::geteuid() };
            let owner_uid = pid_owner_uid(pid).ok();
            let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
            verify_root_exe_fallback(euid, uid_filter, owner_uid, &comm, is_daemon_cmdline(args))
        }
        Err(_) => false,
    }
}

fn terminate_targets(targets: &[ProcTarget], grace: Duration, force_kill: bool) -> usize {
    if targets.is_empty() {
        return 0;
    }

    for target in targets {
        send_signal_to_target(target, libc::SIGTERM);
    }

    let deadline = Instant::now() + grace;
    while Instant::now() < deadline {
        if targets.iter().all(|t| !target_is_alive(t)) {
            return targets.len();
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if force_kill {
        let mut sent_kill = false;
        for target in targets {
            if target_is_alive(target) {
                send_signal_to_target(target, libc::SIGKILL);
                sent_kill = true;
            }
        }
        if sent_kill {
            let kill_deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < kill_deadline {
                if targets.iter().all(|t| !target_is_alive(t)) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    targets.len()
}

/// Gracefully terminates `pids` with `SIGTERM`, waits up to `grace`, and sends `SIGKILL` to any
/// stragglers still alive while guarding against PID reuse via `pidfd` + start time.
pub fn terminate_pids_gracefully(pids: &[u32], grace: Duration) -> usize {
    let targets: Vec<ProcTarget> = pids
        .iter()
        .copied()
        .filter_map(capture_proc_target)
        .collect();
    terminate_targets(&targets, grace, true)
}

fn read_proc_cmdline(proc_path: &Path) -> Option<Vec<String>> {
    let bytes = fs::read(proc_path.join("cmdline")).ok()?;
    Some(
        bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect(),
    )
}

fn find_rusty_matches(
    uid_filter: Option<u32>,
    matcher: fn(&[String]) -> bool,
) -> Vec<(u32, Vec<String>)> {
    let excluded = ancestor_pids(std::process::id());
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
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
        let Some(args) = read_proc_cmdline(&entry.path()) else {
            continue;
        };
        if matcher(&args) && verify_exe_is_rusty(pid, uid_filter, &args) {
            out.push((pid, args));
        }
    }
    out
}

fn find_rusty_targets(
    uid_filter: Option<u32>,
    matcher: fn(&[String]) -> bool,
) -> Vec<(ProcTarget, Vec<String>)> {
    let excluded = ancestor_pids(std::process::id());
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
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
        let Some(args) = read_proc_cmdline(&entry.path()) else {
            continue;
        };
        if !matcher(&args) {
            continue;
        }
        let Some(target) = capture_proc_target(pid) else {
            continue;
        };
        // Re-verify identity while holding pidfd to eliminate PID-reuse TOCTOU.
        if let Some(uid) = uid_filter {
            if pid_owner_uid(pid).ok() != Some(uid) {
                continue;
            }
        }
        let Some(args2) = read_proc_cmdline(&entry.path()) else {
            continue;
        };
        if !matcher(&args2)
            || !verify_exe_is_rusty(pid, uid_filter, &args2)
            || !target_is_alive(&target)
        {
            continue;
        }
        out.push((target, args2));
    }
    out
}

/// Finds running `rusty-vpnclient` PIDs matching `matcher` (verifying `/proc/<pid>/exe` and
/// excluding the current process and its ancestors), optionally restricted to `uid_filter`.
pub fn find_rusty_pids(uid_filter: Option<u32>, matcher: fn(&[String]) -> bool) -> Vec<u32> {
    find_rusty_matches(uid_filter, matcher)
        .into_iter()
        .map(|(pid, _)| pid)
        .collect()
}

/// Stops any active `rusty-vpnclient tray` process or user systemd transient unit for `uid`.
pub fn stop_user_tray_session(uid: u32, gid: u32, home: &Path) {
    let bus_path = format!("/run/user/{uid}/bus");
    if Path::new(&bus_path).exists() {
        let systemctl = resolve_system_bin(SYSTEMCTL_CANDIDATES);
        let _ = run_as_user_cmd(systemctl, uid, gid, home)
            .args(["--user", "stop", "rusty-vpnclient-tray.service"])
            .output();
        let _ = run_as_user_cmd(systemctl, uid, gid, home)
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

/// Terminates user-owned `rusty-vpnclient` processes (`ui`, `tray`, and `run`), excluding the
/// caller and its ancestors. Sends `SIGTERM` without `SIGKILL` to `run` wrappers so active child
/// apps are not violently severed while busy shutting down.
pub fn stop_user_app_processes_for_quit(uid: u32) -> usize {
    let matches = find_rusty_targets(Some(uid), is_user_app_quit_cmdline);
    let mut ui_tray_targets = Vec::new();
    let mut run_targets = Vec::new();
    for (target, args) in matches {
        if is_run_cmdline(&args) {
            run_targets.push(target);
        } else {
            ui_tray_targets.push(target);
        }
    }
    let count_ui_tray = terminate_targets(&ui_tray_targets, Duration::from_millis(1500), true);
    let count_run = terminate_targets(&run_targets, Duration::from_millis(1500), false);
    count_ui_tray + count_run
}

fn build_tray_args(config_path: Option<&Path>) -> Vec<String> {
    let mut tray_args = Vec::new();
    if let Some(cfg) = config_path.filter(|p| !p.as_os_str().is_empty()) {
        tray_args.push("--config".to_string());
        tray_args.push(cfg.to_string_lossy().into_owned());
    }
    tray_args.push("tray".to_string());
    tray_args
}

/// Starts `rusty-vpnclient tray` inside the current user's graphical session if it is not already
/// running, using `/usr/bin/systemd-run --user` when a user D-Bus session exists and falling back
/// to a detached child process. Returns `Ok(true)` if a new tray instance was launched.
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

    let tray_args = build_tray_args(config_path);

    let bus_path = format!("/run/user/{uid}/bus");
    if Path::new(&bus_path).exists() {
        let systemctl = resolve_system_bin(SYSTEMCTL_CANDIDATES);
        let systemd_run = resolve_system_bin(SYSTEMD_RUN_CANDIDATES);
        let _ = Command::new(systemctl)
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

        if let Ok(out) = Command::new(systemd_run)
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

/// Restarts `rusty-vpnclient tray` with an explicit optional `--config` path inside the user's
/// active graphical session via `/usr/bin/systemd-run --user`.
pub fn restart_user_tray_session_with_config(
    exe_path: &Path,
    uid: u32,
    gid: u32,
    home: &Path,
    config_path: Option<&Path>,
) -> Result<bool> {
    let bus_path = format!("/run/user/{uid}/bus");
    if !Path::new(&bus_path).exists() {
        return Ok(false);
    }

    let preserved_config = config_path.map(Path::to_path_buf).or_else(|| {
        find_rusty_matches(Some(uid), is_tray_cmdline)
            .into_iter()
            .find_map(|(_, args)| extract_config_arg_from_cmdline(&args))
    });

    stop_user_tray_session(uid, gid, home);

    let exe_str = exe_path.to_string_lossy().into_owned();
    let mut args = vec![
        "--user".to_string(),
        "--unit=rusty-vpnclient-tray".to_string(),
        "--collect".to_string(),
        "--property=KillMode=process".to_string(),
        "--description=Rusty VPNClient GNOME top-bar widget".to_string(),
        "--".to_string(),
        exe_str,
    ];
    args.extend(build_tray_args(preserved_config.as_deref()));

    let systemd_run = resolve_system_bin(SYSTEMD_RUN_CANDIDATES);
    let out = run_as_user_cmd(systemd_run, uid, gid, home)
        .args(&args)
        .output();

    Ok(matches!(out, Ok(o) if o.status.success()))
}

/// Best-effort starts or restarts `rusty-vpnclient tray` inside the user's active graphical session,
/// preserving any `--config` flag from the currently running tray process.
pub fn restart_user_tray_session(exe_path: &Path, uid: u32, gid: u32, home: &Path) -> Result<bool> {
    restart_user_tray_session_with_config(exe_path, uid, gid, home, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::common::tests::TestTempDir;

    #[test]
    fn test_format_exec_cmd_escapes_and_rejects_control_chars() {
        assert_eq!(
            format_exec_cmd(Path::new("/usr/local/bin/rusty-vpnclient"), "ui").unwrap(),
            "/usr/local/bin/rusty-vpnclient ui"
        );
        assert_eq!(
            format_exec_cmd(Path::new("/opt/my tools/rusty-vpnclient"), "ui").unwrap(),
            "\"/opt/my tools/rusty-vpnclient\" ui"
        );

        let tricky = Path::new("/opt/a\"b`c$d\\e/100%/rusty-vpnclient");
        let formatted = format_exec_cmd(tricky, "tray").unwrap();
        assert_eq!(
            formatted,
            "\"/opt/a\\\\\"b\\\\`c\\\\$d\\\\\\\\e/100%%/rusty-vpnclient\" tray"
        );

        let pct = format_exec_cmd(Path::new("/opt/100%/rusty-vpnclient"), "ui").unwrap();
        assert_eq!(pct, "/opt/100%%/rusty-vpnclient ui");

        assert!(format_exec_cmd(Path::new("/tmp/bad\nExec=evil"), "ui").is_err());
        assert!(format_exec_cmd(Path::new("/tmp/bad\rpath"), "ui").is_err());
        assert!(format_exec_cmd(Path::new("/tmp/bad\x07bell"), "ui").is_err());
        assert!(format_exec_cmd(Path::new("/usr/bin/rusty-vpnclient"), "ui\nExec=evil").is_err());
    }

    #[test]
    fn test_render_desktop_and_tray_autostart_entries() {
        let ui_plain = render_desktop_entry(Path::new("/usr/local/bin/rusty-vpnclient")).unwrap();
        assert!(ui_plain.contains("Name=Rusty VPNClient\n"));
        assert!(ui_plain.contains("Exec=/usr/local/bin/rusty-vpnclient ui\n"));
        assert!(ui_plain.contains("Icon=rusty-vpnclient\n"));
        assert!(ui_plain.contains("StartupNotify=true\n"));

        let ui_spaces = render_desktop_entry(Path::new("/opt/my tools/rusty-vpnclient")).unwrap();
        assert!(ui_spaces.contains("Exec=\"/opt/my tools/rusty-vpnclient\" ui\n"));

        let plain =
            render_tray_autostart_entry(Path::new("/usr/local/bin/rusty-vpnclient")).unwrap();
        assert!(plain.contains("Name=Rusty VPNClient Tray\n"));
        assert!(plain.contains("Exec=/usr/local/bin/rusty-vpnclient tray\n"));
        assert!(plain.contains("X-GNOME-Autostart-enabled=true\n"));
        assert!(plain.contains("X-GNOME-Autostart-Delay=2\n"));

        let with_spaces =
            render_tray_autostart_entry(Path::new("/opt/my tools/rusty-vpnclient")).unwrap();
        assert!(with_spaces.contains("Exec=\"/opt/my tools/rusty-vpnclient\" tray\n"));
    }

    #[test]
    fn test_install_and_uninstall_desktop_and_autostart_roundtrip() {
        let tmp = TestTempDir::new("desktop-roundtrip");
        let home = &tmp.0;
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let bin = Path::new("/usr/local/bin/rusty-vpnclient");

        let (desktop_path, icon_path) = install_desktop_entry_for(home, uid, gid, bin).unwrap();
        assert!(desktop_path.exists());
        assert!(icon_path.exists());
        assert!(fs::read_to_string(&desktop_path)
            .unwrap()
            .contains("Exec=/usr/local/bin/rusty-vpnclient ui"));

        let autostart_path = install_tray_autostart_for(home, uid, gid, bin).unwrap();
        assert!(autostart_path.exists());
        assert!(fs::read_to_string(&autostart_path)
            .unwrap()
            .contains("Exec=/usr/local/bin/rusty-vpnclient tray"));

        assert!(uninstall_tray_autostart_for(home).unwrap());
        assert!(!autostart_path.exists());
        assert!(!uninstall_tray_autostart_for(home).unwrap());

        assert!(uninstall_desktop_entry_for(home).unwrap());
        assert!(!desktop_path.exists());
        assert!(!icon_path.exists());
        assert!(!uninstall_desktop_entry_for(home).unwrap());

        // System /etc/xdg/autostart override uses Hidden=true
        assert!(is_tray_autostart_enabled_in(home, true));
        assert!(uninstall_tray_autostart_in(home, uid, gid, true).unwrap());
        assert!(!is_tray_autostart_enabled_in(home, true));
        assert!(!uninstall_tray_autostart_in(home, uid, gid, true).unwrap());
    }

    #[test]
    fn test_install_and_uninstall_reject_symlinked_parent_dirs() {
        let tmp = TestTempDir::new("desktop-symlink-parents");
        let victim = TestTempDir::new("desktop-victim");
        let home = &tmp.0;
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let bin = Path::new("/usr/local/bin/rusty-vpnclient");

        let victim_desktop = victim.0.join(DESKTOP_ENTRY_NAME);
        fs::write(&victim_desktop, "do-not-touch").unwrap();

        fs::create_dir_all(home.join(".local/share")).unwrap();
        std::os::unix::fs::symlink(&victim.0, home.join(".local/share/applications")).unwrap();
        assert!(install_desktop_entry_for(home, uid, gid, bin).is_err());
        assert!(uninstall_desktop_entry_for(home).is_err());
        assert_eq!(fs::read_to_string(&victim_desktop).unwrap(), "do-not-touch");

        let victim_autostart = victim.0.join(TRAY_AUTOSTART_NAME);
        fs::write(&victim_autostart, "do-not-touch").unwrap();
        fs::create_dir_all(home.join(".config")).unwrap();
        std::os::unix::fs::symlink(&victim.0, home.join(".config/autostart")).unwrap();
        assert!(install_tray_autostart_for(home, uid, gid, bin).is_err());
        assert!(uninstall_tray_autostart_in(home, uid, gid, false).is_err());
        assert!(uninstall_tray_autostart_in(home, uid, gid, true).is_err());
        assert_eq!(
            fs::read_to_string(&victim_autostart).unwrap(),
            "do-not-touch"
        );
    }

    #[test]
    fn test_write_file_owned_rejects_symlink() {
        let tmp = TestTempDir::new("desktop-symlink-leaf");
        let target = tmp.0.join("target.txt");
        let link = tmp.0.join("link.txt");
        fs::write(&target, "original").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let dirfd = crate::ui::common::open_dir_nofollow(&tmp.0).unwrap();
        assert!(write_file_owned_in_dir(&dirfd, "link.txt", "overwritten", uid, gid).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
    }

    #[test]
    fn test_is_tray_cmdline_and_config_extraction() {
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
        assert_eq!(
            extract_config_arg_from_cmdline(&[
                "rusty-vpnclient".into(),
                "--config".into(),
                "/etc/custom.toml".into(),
                "tray".into()
            ]),
            Some(PathBuf::from("/etc/custom.toml"))
        );
        assert_eq!(
            extract_config_arg_from_cmdline(&[
                "rusty-vpnclient".into(),
                "--config=/etc/alt.toml".into(),
                "tray".into()
            ]),
            Some(PathBuf::from("/etc/alt.toml"))
        );
        assert_eq!(
            extract_config_arg_from_cmdline(&[
                "rusty-vpnclient".into(),
                "run".into(),
                "--".into(),
                "--config".into(),
                "/not-ours.toml".into()
            ]),
            None
        );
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
        assert!(!is_tray_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "run".into(),
            "--".into(),
            "echo".into(),
            "tray".into()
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
        assert!(!is_user_app_quit_cmdline(&[
            "/usr/local/bin/rusty-vpnclient".into(),
            "daemon".into()
        ]));
    }

    #[test]
    fn test_parse_proc_stat_handles_parens_and_spaces_in_comm() {
        let synthetic =
            "42 (weird (proc) name) S 1 42 42 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 98765 0 0";
        assert_eq!(parse_proc_stat(synthetic), Some(('S', 1, 98765)));

        let me = std::process::id();
        let (state, ppid, starttime) = proc_stat_info(me).unwrap();
        assert!(!matches!(state, 'Z' | 'X'));
        assert!(ppid > 0);
        assert!(starttime > 0);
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
    fn test_run_as_user_cmd_clears_inherited_env() {
        let cmd = run_as_user_cmd("/usr/bin/systemctl", 1000, 1000, Path::new("/home/alice"));
        let envs: Vec<_> = cmd
            .get_envs()
            .filter_map(|(k, v)| Some((k.to_str()?.to_string(), v?.to_str()?.to_string())))
            .collect();
        assert!(envs.iter().any(|(k, v)| k == "PATH" && v == MINIMAL_USER_PATH));
        assert!(envs
            .iter()
            .any(|(k, v)| k == "HOME" && v == "/home/alice"));
        assert!(!envs.iter().any(|(k, _)| k.starts_with("SUDO_")));
        assert_eq!(cmd.get_program(), "/usr/bin/systemctl");
    }

    #[test]
    fn test_pidfd_open_fallback_only_allows_enosys() {
        assert!(pidfd_open_allows_kill_fallback(Some(libc::ENOSYS)));
        assert!(!pidfd_open_allows_kill_fallback(Some(libc::ESRCH)));
        assert!(!pidfd_open_allows_kill_fallback(Some(libc::EPERM)));
        assert!(!pidfd_open_allows_kill_fallback(Some(libc::EMFILE)));
        assert!(!pidfd_open_allows_kill_fallback(Some(libc::EINVAL)));
        assert!(!pidfd_open_allows_kill_fallback(None));
    }

    #[test]
    fn test_verify_root_exe_fallback_is_tightened() {
        assert!(verify_root_exe_fallback(
            1000,
            None,
            Some(0),
            "rusty-vpnclient\n",
            true
        ));
        assert!(!verify_root_exe_fallback(
            0,
            None,
            Some(0),
            "rusty-vpnclient",
            true
        ));
        assert!(!verify_root_exe_fallback(
            1000,
            Some(1000),
            Some(0),
            "rusty-vpnclient",
            true
        ));
        assert!(!verify_root_exe_fallback(
            1000,
            None,
            Some(1000),
            "rusty-vpnclient",
            true
        ));
        assert!(!verify_root_exe_fallback(
            1000,
            None,
            Some(0),
            "python3",
            true
        ));
        assert!(!verify_root_exe_fallback(
            1000,
            None,
            Some(0),
            "rusty-vpnclient",
            false
        ));
    }

    #[test]
    fn test_desktop_and_autostart_support_symlinked_home() {
        let tmp = TestTempDir::new("desktop-symlink-home");
        let real_home = tmp.0.join("real-home");
        fs::create_dir(&real_home).unwrap();
        let sym_home = tmp.0.join("sym-home");
        std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let bin = Path::new("/usr/local/bin/rusty-vpnclient");

        let (desktop_path, icon_path) = install_desktop_entry_for(&sym_home, uid, gid, bin).unwrap();
        assert!(desktop_path.exists() && icon_path.exists());
        let autostart_path = install_tray_autostart_for(&sym_home, uid, gid, bin).unwrap();
        assert!(autostart_path.exists());
        assert!(is_tray_autostart_enabled_in(&sym_home, false));
        assert!(uninstall_tray_autostart_in(&sym_home, uid, gid, false).unwrap());
        assert!(uninstall_desktop_entry_for(&sym_home).unwrap());

        // Child symlink below symlinked home must still be rejected.
        let victim = TestTempDir::new("desktop-symlink-home-victim");
        let apps_dir = real_home.join(".local/share/applications");
        let _ = fs::remove_dir_all(&apps_dir);
        fs::create_dir_all(real_home.join(".local/share")).unwrap();
        std::os::unix::fs::symlink(&victim.0, &apps_dir).unwrap();
        assert!(install_desktop_entry_for(&sym_home, uid, gid, bin).is_err());
        assert!(!victim.0.join(DESKTOP_ENTRY_NAME).exists());
    }
}
