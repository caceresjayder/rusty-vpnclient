#[cfg(target_os = "linux")]
mod linux_desktop {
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
                            return Err(e)
                                .with_context(|| format!("failed creating {}", cur.display()))
                        }
                    }
                }
            }
        } else {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed creating {}", dir.display()))?;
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
        let exe =
            std::env::current_exe().context("failed finding rusty-vpnclient executable path")?;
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
        tray_autostart_path().map(|p| p.exists()).unwrap_or(false)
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
        let exe =
            std::env::current_exe().context("failed finding rusty-vpnclient executable path")?;
        let canonical_exe = fs::canonicalize(&exe).unwrap_or(exe);
        install_tray_autostart_for(&home, uid, gid, &canonical_exe)
    }

    pub fn uninstall_tray_autostart_for(home: &Path) -> Result<bool> {
        let autostart_path = home.join(".config/autostart/rusty-vpnclient-tray.desktop");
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
}

#[cfg(target_os = "linux")]
pub use linux_desktop::{
    install_desktop_entry, install_desktop_entry_for, install_tray_autostart,
    install_tray_autostart_for, is_tray_autostart_enabled, render_desktop_entry,
    render_tray_autostart_entry, restart_user_tray_session, stop_user_tray_session,
    uninstall_desktop_entry_for, uninstall_tray_autostart, uninstall_tray_autostart_for,
};

#[cfg(windows)]
mod windows_desktop {
    use std::fs;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    use anyhow::{Context, Result};
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE,
        REG_SZ,
    };
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    use crate::platform::to_wide_nul;

    const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const RUN_VALUE: &str = "RustyVPNClientTray";

    fn escape_ps_single_quoted(s: &str) -> String {
        s.replace('\'', "''")
    }

    fn start_menu_shortcut_path(home: &Path) -> PathBuf {
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData").join("Roaming"));
        appdata
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Rusty VPNClient.lnk")
    }

    pub fn install_desktop_entry_for(
        home: &Path,
        _uid: u32,
        _gid: u32,
        exe_path: &Path,
    ) -> Result<(PathBuf, PathBuf)> {
        let lnk = start_menu_shortcut_path(home);
        if let Some(parent) = lnk.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating {}", parent.display()))?;
        }
        let exe_s = escape_ps_single_quoted(&exe_path.to_string_lossy());
        let lnk_s = escape_ps_single_quoted(&lnk.to_string_lossy());
        let work_s = escape_ps_single_quoted(
            &exe_path
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        let script = format!(
            "$ws = New-Object -ComObject WScript.Shell; \
             $sc = $ws.CreateShortcut('{lnk_s}'); \
             $sc.TargetPath = '{exe_s}'; \
             $sc.Arguments = 'ui'; \
             $sc.WorkingDirectory = '{work_s}'; \
             $sc.Description = 'Rusty VPNClient'; \
             $sc.Save()"
        );
        let _ = Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        Ok((lnk, exe_path.to_path_buf()))
    }

    pub fn install_desktop_entry() -> Result<(PathBuf, PathBuf)> {
        let exe = std::env::current_exe().context("failed locating rusty-vpnclient.exe")?;
        let canonical = fs::canonicalize(&exe).unwrap_or(exe);
        let home = std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"));
        install_desktop_entry_for(&home, 0, 0, &canonical)
    }

    pub fn uninstall_desktop_entry_for(home: &Path) -> Result<bool> {
        let lnk = start_menu_shortcut_path(home);
        if lnk.exists() {
            fs::remove_file(&lnk).with_context(|| format!("failed removing {}", lnk.display()))?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn install_tray_autostart_for(
        _home: &Path,
        _uid: u32,
        _gid: u32,
        exe_path: &Path,
    ) -> Result<PathBuf> {
        let subkey_w = to_wide_nul(RUN_SUBKEY);
        let val_w = to_wide_nul(RUN_VALUE);
        let cmd_str = format!("\"{}\" tray", exe_path.display());
        let cmd_w = to_wide_nul(&cmd_str);

        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32))
                .context("RegCreateKeyExW(HKCU Run) failed");
        }
        let byte_len = (cmd_w.len() * 2) as u32;
        let set_rc = unsafe {
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                cmd_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if set_rc != 0 {
            return Err(std::io::Error::from_raw_os_error(set_rc as i32))
                .context("RegSetValueExW(RustyVPNClientTray) failed");
        }
        Ok(PathBuf::from(format!(r"HKCU\{RUN_SUBKEY}\{RUN_VALUE}")))
    }

    pub fn install_tray_autostart() -> Result<PathBuf> {
        let exe = std::env::current_exe().context("failed locating rusty-vpnclient.exe")?;
        let canonical = fs::canonicalize(&exe).unwrap_or(exe);
        install_tray_autostart_for(Path::new(""), 0, 0, &canonical)
    }

    pub fn uninstall_tray_autostart_for(_home: &Path) -> Result<bool> {
        let subkey_w = to_wide_nul(RUN_SUBKEY);
        let val_w = to_wide_nul(RUN_VALUE);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32))
                .context("RegOpenKeyExW(HKCU Run) failed");
        }
        let del_rc = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        if del_rc == ERROR_FILE_NOT_FOUND {
            Ok(false)
        } else if del_rc != 0 {
            Err(std::io::Error::from_raw_os_error(del_rc as i32))
                .context("RegDeleteValueW(RustyVPNClientTray) failed")
        } else {
            Ok(true)
        }
    }

    pub fn uninstall_tray_autostart() -> Result<bool> {
        uninstall_tray_autostart_for(Path::new(""))
    }

    pub fn is_tray_autostart_enabled() -> bool {
        let subkey_w = to_wide_nul(RUN_SUBKEY);
        let val_w = to_wide_nul(RUN_VALUE);
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return false;
        }
        let q_rc = unsafe {
            RegQueryValueExW(
                hkey,
                val_w.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        q_rc == 0
    }

    pub fn stop_user_tray_session(_uid: u32, _gid: u32, _home: &Path) {}

    pub fn restart_user_tray_session(
        exe_path: &Path,
        _uid: u32,
        _gid: u32,
        _home: &Path,
    ) -> Result<bool> {
        if matches!(std::env::var("SESSIONNAME").as_deref(), Ok("Services")) {
            return Ok(false);
        }
        let ok = Command::new(exe_path)
            .creation_flags(CREATE_NO_WINDOW)
            .arg("tray")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok();
        Ok(ok)
    }
}

#[cfg(windows)]
pub use windows_desktop::{
    install_desktop_entry, install_desktop_entry_for, install_tray_autostart,
    install_tray_autostart_for, is_tray_autostart_enabled, restart_user_tray_session,
    stop_user_tray_session, uninstall_desktop_entry_for, uninstall_tray_autostart,
    uninstall_tray_autostart_for,
};

#[cfg(all(not(target_os = "linux"), not(windows)))]
mod fallback_desktop {
    use anyhow::{bail, Result};
    use std::path::{Path, PathBuf};
    pub fn install_desktop_entry() -> Result<(PathBuf, PathBuf)> {
        bail!("desktop entry install is not supported on this platform")
    }
    pub fn install_tray_autostart() -> Result<PathBuf> {
        bail!("tray autostart is not supported on this platform")
    }
    pub fn uninstall_tray_autostart() -> Result<bool> {
        Ok(false)
    }
    pub fn is_tray_autostart_enabled() -> bool {
        false
    }
    pub fn install_desktop_entry_for(
        _: &Path,
        _: u32,
        _: u32,
        _: &Path,
    ) -> Result<(PathBuf, PathBuf)> {
        bail!("not supported")
    }
    pub fn install_tray_autostart_for(_: &Path, _: u32, _: u32, _: &Path) -> Result<PathBuf> {
        bail!("not supported")
    }
    pub fn uninstall_desktop_entry_for(_: &Path) -> Result<bool> {
        Ok(false)
    }
    pub fn uninstall_tray_autostart_for(_: &Path) -> Result<bool> {
        Ok(false)
    }
    pub fn stop_user_tray_session(_: u32, _: u32, _: &Path) {}
    pub fn restart_user_tray_session(_: &Path, _: u32, _: u32, _: &Path) -> Result<bool> {
        Ok(false)
    }
}

#[cfg(all(not(target_os = "linux"), not(windows)))]
pub use fallback_desktop::*;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::path::Path;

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

        let _ = fs::remove_dir_all(&home);
    }
}
