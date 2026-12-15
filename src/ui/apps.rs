#[cfg(target_os = "linux")]
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::config::SavedApp;
#[cfg(target_os = "linux")]
use crate::net::cgroup::pid_owner_uid;

#[derive(Debug, Clone)]
pub struct UserProcess {
    pub pid: u32,
    pub comm: String,
    pub cmdline: String,
}

#[cfg(not(windows))]
pub fn default_saved_apps() -> Vec<SavedApp> {
    vec![
        SavedApp {
            name: "Firefox (VPN profile)".to_string(),
            command: "firefox --no-remote -P vpn".to_string(),
        },
        SavedApp {
            name: "Chrome (VPN profile)".to_string(),
            command: "google-chrome --user-data-dir=/tmp/chrome-vpn".to_string(),
        },
        SavedApp {
            name: "Terminal Shell".to_string(),
            command: "x-terminal-emulator".to_string(),
        },
        SavedApp {
            name: "Check VPN IP".to_string(),
            command: "sh -c 'curl -s https://ifconfig.me && echo'".to_string(),
        },
    ]
}

#[cfg(windows)]
pub fn default_saved_apps() -> Vec<SavedApp> {
    vec![
        SavedApp {
            name: "Microsoft Edge".to_string(),
            command: "msedge".to_string(),
        },
        SavedApp {
            name: "Google Chrome".to_string(),
            command: "chrome".to_string(),
        },
        SavedApp {
            name: "PowerShell".to_string(),
            command: "powershell".to_string(),
        },
        SavedApp {
            name: "Check VPN IP".to_string(),
            command: "powershell -NoExit -Command \"Invoke-RestMethod https://ifconfig.me\""
                .to_string(),
        },
    ]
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
#[cfg(target_os = "linux")]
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

#[cfg(not(target_os = "linux"))]
pub fn list_attachable_user_processes(_exclude_pids: &[u32]) -> Vec<UserProcess> {
    Vec::new()
}

pub fn launch_command_in_vpn(socket_path: &Path, command_line: &str) -> Result<()> {
    let argv = split_command_line(command_line)?;
    #[cfg(target_os = "linux")]
    {
        let exe = std::env::current_exe()
            .context("failed resolving current rusty-vpnclient executable")?;

        let mut cmd = Command::new(exe);
        cmd.arg("run")
            .arg("--socket")
            .arg(socket_path)
            .arg("--")
            .args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        cmd.spawn()
            .with_context(|| format!("failed spawning `{}` inside VPN cgroup", argv[0]))?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket_path;
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn()
            .with_context(|| format!("failed launching `{}`", argv[0]))?;
        Ok(())
    }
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
}
