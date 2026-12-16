use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::config::SavedApp;
use crate::net::cgroup::pid_owner_uid;

#[derive(Debug, Clone)]
pub struct UserProcess {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

/// Resolves `prog` (either a path containing `/` or a binary name in `PATH`) to an executable file.
pub fn resolve_executable_path(prog: &str) -> Option<PathBuf> {
    let prog = prog.trim();
    if prog.is_empty() {
        return None;
    }
    if prog.contains('/') {
        let p = PathBuf::from(prog);
        return is_executable_file(&p).then_some(p);
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(prog);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

pub fn command_exists_in_path(prog: &str) -> bool {
    resolve_executable_path(prog).is_some()
}

/// Returns true if executing `prog` goes through Ubuntu Snap (`snap run` / `/snap/bin/...`),
/// which moves the launched application into a `snap.<app>.<uuid>.scope` cgroup v2 unit.
pub fn is_snap_command(prog: &str) -> bool {
    let prog_trim = prog.trim();
    if prog_trim == "snap" {
        return true;
    }
    let Some(resolved) = resolve_executable_path(prog_trim) else {
        return false;
    };
    if resolved.starts_with("/snap/bin/") {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(&resolved) {
        if canon.file_name().and_then(|s| s.to_str()) == Some("snap") {
            return true;
        }
    }
    if let Ok(meta) = fs::metadata(&resolved) {
        if meta.len() <= 16_384 {
            if let Ok(mut file) = fs::File::open(&resolved) {
                let mut buf = [0u8; 4096];
                if let Ok(n) = file.read(&mut buf) {
                    let head = String::from_utf8_lossy(&buf[..n]);
                    if head.contains("/snap/bin/") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Returns true if `prog` delegates window creation over D-Bus to an external server
/// (e.g. `gnome-terminal-server` or Ubuntu's `x-terminal-emulator` -> `gnome-terminal.wrapper`)
/// rather than keeping child processes directly under the caller's cgroup.
pub fn is_dbus_delegating_terminal(prog: &str) -> bool {
    const DBUS_TERMINALS: &[&str] = &[
        "gnome-terminal",
        "gnome-terminal.wrapper",
        "gnome-terminal.real",
    ];
    let raw_name = Path::new(prog.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if DBUS_TERMINALS.contains(&raw_name) {
        return true;
    }
    if let Some(resolved) = resolve_executable_path(prog) {
        if let Some(name) = resolved.file_name().and_then(|s| s.to_str()) {
            if DBUS_TERMINALS.contains(&name) {
                return true;
            }
        }
        if let Ok(canon) = fs::canonicalize(&resolved) {
            if let Some(name) = canon.file_name().and_then(|s| s.to_str()) {
                if DBUS_TERMINALS.contains(&name) {
                    return true;
                }
            }
        }
    }
    false
}

/// Rewrites a `gnome-terminal` / `x-terminal-emulator` command so `gnome-terminal-server` launches
/// `rusty-vpnclient run --socket <socket_path> -- <inner_cmd...>` inside the new terminal tab/window.
pub fn rewrite_dbus_terminal_argv(
    argv: &[String],
    exe: &Path,
    socket_path: &Path,
    shell: &str,
) -> Option<Vec<String>> {
    let first = argv.first()?;
    if !is_dbus_delegating_terminal(first) {
        return None;
    }

    let term_bin = resolve_executable_path("gnome-terminal")
        .unwrap_or_else(|| PathBuf::from(first))
        .to_string_lossy()
        .into_owned();
    let exe_str = exe.to_string_lossy().into_owned();
    let sock_str = socket_path.to_string_lossy().into_owned();

    let rest = &argv[1..];
    let mut out = Vec::new();
    out.push(term_bin);

    if let Some(dash_pos) = rest.iter().position(|a| a == "--") {
        out.extend_from_slice(&rest[..dash_pos]);
        out.push("--".to_string());
        out.push(exe_str);
        out.push("run".to_string());
        out.push("--socket".to_string());
        out.push(sock_str);
        out.push("--".to_string());
        let after = &rest[dash_pos + 1..];
        if after.is_empty() {
            out.push(shell.to_string());
            out.push("-i".to_string());
        } else {
            out.extend_from_slice(after);
        }
    } else if let Some(e_pos) = rest.iter().position(|a| a == "-e" || a == "--command") {
        out.extend_from_slice(&rest[..e_pos]);
        out.push("--".to_string());
        out.push(exe_str);
        out.push("run".to_string());
        out.push("--socket".to_string());
        out.push(sock_str);
        out.push("--".to_string());
        let after = &rest[e_pos + 1..];
        if after.is_empty() {
            out.push(shell.to_string());
            out.push("-i".to_string());
        } else if after.len() == 1 {
            if let Ok(parsed) = split_command_line(&after[0]) {
                out.extend(parsed);
            } else {
                out.push(after[0].clone());
            }
        } else {
            out.extend_from_slice(after);
        }
    } else {
        out.extend_from_slice(rest);
        out.push("--".to_string());
        out.push(exe_str);
        out.push("run".to_string());
        out.push("--socket".to_string());
        out.push(sock_str);
        out.push("--".to_string());
        out.push(shell.to_string());
        out.push("-i".to_string());
    }

    Some(out)
}

pub fn default_saved_apps() -> Vec<SavedApp> {
    let mut apps = Vec::new();

    if command_exists_in_path("firefox") {
        let cmd = if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let profile_dir = if is_snap_command("firefox") {
                home.join("snap/firefox/common/.mozilla/firefox/rusty-vpn")
            } else {
                home.join(".mozilla/firefox/rusty-vpn")
            };
            format!(
                "firefox --no-remote --new-instance --profile \"{}\"",
                profile_dir.display()
            )
        } else {
            "firefox --no-remote -P vpn".to_string()
        };
        apps.push(SavedApp {
            name: "Firefox (VPN profile)".to_string(),
            command: cmd,
        });
    }

    if command_exists_in_path("google-chrome") {
        apps.push(SavedApp {
            name: "Chrome (VPN profile)".to_string(),
            command: "google-chrome --user-data-dir=/tmp/chrome-vpn".to_string(),
        });
    } else if command_exists_in_path("chromium") {
        apps.push(SavedApp {
            name: "Chromium (VPN profile)".to_string(),
            command: "chromium --user-data-dir=/tmp/chromium-vpn".to_string(),
        });
    } else if command_exists_in_path("chromium-browser") {
        apps.push(SavedApp {
            name: "Chromium (VPN profile)".to_string(),
            command: "chromium-browser --user-data-dir=/tmp/chromium-vpn".to_string(),
        });
    }

    if command_exists_in_path("brave-browser") {
        apps.push(SavedApp {
            name: "Brave (VPN profile)".to_string(),
            command: "brave-browser --user-data-dir=/tmp/brave-vpn".to_string(),
        });
    }

    for term in [
        "x-terminal-emulator",
        "gnome-terminal",
        "konsole",
        "xfce4-terminal",
        "xterm",
    ] {
        if command_exists_in_path(term) {
            apps.push(SavedApp {
                name: "Terminal Shell".to_string(),
                command: term.to_string(),
            });
            break;
        }
    }

    if command_exists_in_path("curl") {
        apps.push(SavedApp {
            name: "Check VPN IP".to_string(),
            command: "sh -c 'curl -fsS --max-time 8 https://ifconfig.me && echo'".to_string(),
        });
    }

    apps
}

/// Splits a shell-like command line into argv tokens, handling single quotes, double quotes, and backslash escapes.
pub fn split_command_line(input: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut token_started = false;

    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            token_started = true;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            token_started = true;
            continue;
        }
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => escaped = true,
                other => current.push(other),
            }
            token_started = true;
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                token_started = true;
            }
            '"' => {
                in_double = true;
                token_started = true;
            }
            '\\' => {
                escaped = true;
                token_started = true;
            }
            c if c.is_whitespace() => {
                if token_started {
                    args.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            other => {
                current.push(other);
                token_started = true;
            }
        }
    }

    if escaped {
        bail!("trailing backslash in command line");
    }
    if in_single || in_double {
        bail!("unmatched quote in command line");
    }
    if token_started {
        args.push(current);
    }
    if args.is_empty() {
        bail!("command cannot be empty");
    }
    Ok(args)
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

pub fn launch_command_in_vpn(socket_path: &Path, command_line: &str) -> Result<()> {
    let argv = split_command_line(command_line)?;
    if !command_exists_in_path(&argv[0]) {
        bail!(
            "application '{}' is not installed (not found in PATH)",
            argv[0]
        );
    }
    let exe =
        std::env::current_exe().context("failed resolving current rusty-vpnclient executable")?;

    let mut cmd = Command::new(exe);
    cmd.arg("run")
        .arg("--socket")
        .arg(socket_path)
        .arg("--")
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed spawning `{}` inside VPN cgroup", argv[0]))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_command_line_quotes_and_escapes() {
        assert_eq!(
            split_command_line(r#"firefox --no-remote -P "my vpn""#).unwrap(),
            vec!["firefox", "--no-remote", "-P", "my vpn"]
        );
        assert_eq!(
            split_command_line(r#"sh -c 'echo hello\ world' foo\ bar"#).unwrap(),
            vec!["sh", "-c", "echo hello\\ world", "foo bar"]
        );
        assert_eq!(
            split_command_line(r#"cmd "" ''"#).unwrap(),
            vec!["cmd", "", ""]
        );
        assert!(split_command_line("   ").is_err());
        assert!(split_command_line("firefox \"unclosed").is_err());
        assert!(split_command_line("echo trailing\\").is_err());
    }

    #[test]
    fn test_list_attachable_user_processes_runs_cleanly() {
        let procs = list_attachable_user_processes(&[]);
        // Current test process itself should be excluded
        let me = std::process::id();
        assert!(!procs.iter().any(|p| p.pid == me));
    }

    #[test]
    fn test_command_exists_and_is_snap_script_detection() {
        let dir =
            std::env::temp_dir().join(format!("rusty-vpnclient-apps-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let snap_wrapper = dir.join("fake-firefox");
        fs::write(&snap_wrapper, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
        fs::set_permissions(&snap_wrapper, fs::Permissions::from_mode(0o755)).unwrap();

        let normal_script = dir.join("fake-curl");
        fs::write(&normal_script, "#!/bin/sh\necho ok\n").unwrap();
        fs::set_permissions(&normal_script, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(command_exists_in_path(snap_wrapper.to_str().unwrap()));
        assert!(is_snap_command(snap_wrapper.to_str().unwrap()));
        assert!(command_exists_in_path(normal_script.to_str().unwrap()));
        assert!(!is_snap_command(normal_script.to_str().unwrap()));
        assert!(!command_exists_in_path("/nonexistent/binary/rusty-test"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_rewrite_dbus_terminal_argv() {
        let exe = Path::new("/usr/local/bin/rusty-vpnclient");
        let sock = Path::new("/run/rusty-vpnclient/control.sock");

        let plain = vec!["gnome-terminal".to_string()];
        let out_plain = rewrite_dbus_terminal_argv(&plain, exe, sock, "/bin/bash").unwrap();
        assert_eq!(
            out_plain[1..],
            [
                "--",
                "/usr/local/bin/rusty-vpnclient",
                "run",
                "--socket",
                "/run/rusty-vpnclient/control.sock",
                "--",
                "/bin/bash",
                "-i"
            ]
        );

        let with_cmd = vec![
            "gnome-terminal".to_string(),
            "--title".to_string(),
            "VPN".to_string(),
            "--".to_string(),
            "curl".to_string(),
            "https://ifconfig.me".to_string(),
        ];
        let out_cmd = rewrite_dbus_terminal_argv(&with_cmd, exe, sock, "/bin/bash").unwrap();
        assert_eq!(
            out_cmd[1..],
            [
                "--title",
                "VPN",
                "--",
                "/usr/local/bin/rusty-vpnclient",
                "run",
                "--socket",
                "/run/rusty-vpnclient/control.sock",
                "--",
                "curl",
                "https://ifconfig.me"
            ]
        );

        let with_e = vec![
            "gnome-terminal".to_string(),
            "-e".to_string(),
            "sh -c 'echo hi'".to_string(),
        ];
        let out_e = rewrite_dbus_terminal_argv(&with_e, exe, sock, "/bin/bash").unwrap();
        assert_eq!(
            out_e[1..],
            [
                "--",
                "/usr/local/bin/rusty-vpnclient",
                "run",
                "--socket",
                "/run/rusty-vpnclient/control.sock",
                "--",
                "sh",
                "-c",
                "echo hi"
            ]
        );

        assert!(
            rewrite_dbus_terminal_argv(&["curl".to_string()], exe, sock, "/bin/bash").is_none()
        );
    }
}
