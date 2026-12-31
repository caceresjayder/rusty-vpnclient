use std::fs;
use std::path::{Path, PathBuf};

use crate::ui::apps::cmdline::{is_executable_file, resolve_executable_path, split_command_line};
use crate::ui::apps::is_snap_shim_target;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalKind {
    Ptyxis,
    GnomeTerminal,
    Kgx,
    Konsole,
    Xfce4Terminal,
    Tilix,
    Terminator,
    MateTerminal,
    Ghostty,
    WezTerm,
    Kitty,
    FootClient,
    Alacritty,
}

fn terminal_kind_from_name(name: &str) -> Option<TerminalKind> {
    match name {
        "ptyxis" => Some(TerminalKind::Ptyxis),
        "gnome-terminal" | "gnome-terminal.wrapper" | "gnome-terminal.real" => {
            Some(TerminalKind::GnomeTerminal)
        }
        "kgx" => Some(TerminalKind::Kgx),
        "konsole" => Some(TerminalKind::Konsole),
        "xfce4-terminal" | "xfce4-terminal.wrapper" => Some(TerminalKind::Xfce4Terminal),
        "tilix" | "tilix.wrapper" => Some(TerminalKind::Tilix),
        "terminator" => Some(TerminalKind::Terminator),
        "mate-terminal" | "mate-terminal.wrapper" => Some(TerminalKind::MateTerminal),
        "ghostty" => Some(TerminalKind::Ghostty),
        "wezterm" | "wezterm-gui" => Some(TerminalKind::WezTerm),
        "kitty" => Some(TerminalKind::Kitty),
        "footclient" => Some(TerminalKind::FootClient),
        "alacritty" => Some(TerminalKind::Alacritty),
        _ => None,
    }
}

fn unwrap_debian_terminal_wrapper(path: &Path) -> PathBuf {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return path.to_path_buf();
    };
    let Some(base) = name.strip_suffix(".wrapper") else {
        return path.to_path_buf();
    };
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());

    if let Some(dir) = parent {
        let sibling = dir.join(base);
        if is_executable_file(&sibling) {
            return sibling;
        }
    }
    if let Some(resolved) = resolve_executable_path(base) {
        return resolved;
    }
    if base == "gnome-terminal" {
        if let Some(dir) = parent {
            let real_sibling = dir.join("gnome-terminal.real");
            if is_executable_file(&real_sibling) {
                return real_sibling;
            }
        }
        if let Some(resolved_real) = resolve_executable_path("gnome-terminal.real") {
            return resolved_real;
        }
    }
    match parent {
        Some(dir) => dir.join(base),
        None => PathBuf::from(base),
    }
}

/// Detects D-Bus/server-delegating or transient-cgroup-spawning Linux terminals,
/// resolving symlinks such as `/usr/bin/x-terminal-emulator -> /usr/bin/ptyxis`
/// and unwrapping Debian `*.wrapper` scripts to the underlying terminal binary.
pub fn detect_terminal_kind(prog: &str) -> Option<(TerminalKind, PathBuf)> {
    let trimmed = prog.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw_name = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let resolved = resolve_executable_path(trimmed);

    if let Some(kind) = terminal_kind_from_name(raw_name) {
        let bin = match resolved {
            Some(ref res) => {
                if let Ok(canon) = fs::canonicalize(res) {
                    if !is_snap_shim_target(&canon)
                        && canon
                            .file_name()
                            .and_then(|s| s.to_str())
                            .and_then(terminal_kind_from_name)
                            .is_some()
                    {
                        canon
                    } else {
                        res.clone()
                    }
                } else {
                    res.clone()
                }
            }
            None => PathBuf::from(trimmed),
        };
        return Some((kind, unwrap_debian_terminal_wrapper(&bin)));
    }

    if let Some(res) = resolved {
        if let Some(kind) = res
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(terminal_kind_from_name)
        {
            return Some((kind, unwrap_debian_terminal_wrapper(&res)));
        }
        if let Ok(canon) = fs::canonicalize(&res) {
            if !is_snap_shim_target(&canon) {
                if let Some(kind) = canon
                    .file_name()
                    .and_then(|s| s.to_str())
                    .and_then(terminal_kind_from_name)
                {
                    return Some((kind, unwrap_debian_terminal_wrapper(&canon)));
                }
            }
        }
    }
    None
}

/// Returns true if `prog` delegates window creation over D-Bus/IPC or spawns shells into
/// transient systemd scopes (`ptyxis`, `gnome-terminal`, `kgx`, `ghostty`, `konsole`, etc.).
pub fn is_dbus_delegating_terminal(prog: &str) -> bool {
    detect_terminal_kind(prog).is_some()
}

fn default_shell_argv(shell: &str) -> Vec<String> {
    let sh = if shell.trim().is_empty() {
        "/bin/bash"
    } else {
        shell.trim()
    };
    let name = Path::new(sh)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches!(
        name,
        "sh" | "bash" | "zsh" | "fish" | "dash" | "ash" | "ksh" | "mksh"
    ) {
        vec![sh.to_string(), "-i".to_string()]
    } else {
        vec![sh.to_string()]
    }
}

fn shell_quote_arg(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'=')
        })
    {
        return s.to_string();
    }
    let mut out = String::from("'");
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn shell_join_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|a| shell_quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_already_vpn_run(inner: &[String]) -> bool {
    let Some(first) = inner.first() else {
        return false;
    };
    let name = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    name == "rusty-vpnclient" && inner.get(1).map(String::as_str) == Some("run")
}

fn flag_takes_value(kind: TerminalKind, opt: &str) -> bool {
    if opt.contains('=') {
        return false;
    }
    match opt {
        "-d"
        | "--working-directory"
        | "-T"
        | "-t"
        | "-title"
        | "--title"
        | "--profile"
        | "--tab-with-profile"
        | "--role"
        | "--geometry"
        | "--window-with-profile"
        | "--working-directory-fd"
        | "--class"
        | "--name"
        | "--config"
        | "--config-file"
        | "--hold" => opt != "--hold",
        "--app-id" | "--listen-on" | "--session" | "--directory" | "-o" | "--option" => true,
        "-x" | "--execute" if kind == TerminalKind::Ptyxis => false,
        _ => false,
    }
}

/// Extracts `(terminal_opts, inner_cmd)` for argv-style terminals supporting `--`, `-x`, `--execute`, `-e`, `--command`.
fn split_terminal_opts_and_cmd(
    kind: TerminalKind,
    rest: &[String],
    from_xterm_wrapper: bool,
) -> (Vec<String>, Vec<String>) {
    let mut opts = Vec::new();
    let mut i = 0usize;
    while i < rest.len() {
        let arg = &rest[i];
        if arg == "--" {
            return (opts, rest[i + 1..].to_vec());
        }
        if (arg == "-x" || arg == "--execute")
            && matches!(
                kind,
                TerminalKind::Ptyxis
                    | TerminalKind::GnomeTerminal
                    | TerminalKind::MateTerminal
                    | TerminalKind::Xfce4Terminal
                    | TerminalKind::Terminator
            )
        {
            let tail = &rest[i + 1..];
            if kind == TerminalKind::Ptyxis && tail.len() == 1 {
                if let Ok(parsed) = split_command_line(&tail[0]) {
                    return (opts, parsed);
                }
            }
            return (opts, tail.to_vec());
        }
        if let Some(cmd_str) = arg
            .strip_prefix("--execute=")
            .or_else(|| arg.strip_prefix("--command="))
            .or_else(|| arg.strip_prefix("--initial-command="))
        {
            if let Ok(parsed) = split_command_line(cmd_str) {
                opts.extend_from_slice(&rest[i + 1..]);
                return (opts, parsed);
            }
        }
        if arg == "-e" || arg == "--command" {
            if from_xterm_wrapper && arg == "-e" && i + 2 < rest.len() {
                return (opts, rest[i + 1..].to_vec());
            }
            if matches!(
                kind,
                TerminalKind::GnomeTerminal
                    | TerminalKind::Xfce4Terminal
                    | TerminalKind::Tilix
                    | TerminalKind::Terminator
                    | TerminalKind::MateTerminal
            ) {
                let mut inner = Vec::new();
                if let Some(val) = rest.get(i + 1) {
                    if let Ok(parsed) = split_command_line(val) {
                        inner = parsed;
                    } else {
                        inner.push(val.clone());
                    }
                    opts.extend_from_slice(&rest[i + 2..]);
                }
                return (opts, inner);
            }
            return (opts, rest[i + 1..].to_vec());
        }

        opts.push(arg.clone());
        if flag_takes_value(kind, arg) {
            if let Some(val) = rest.get(i + 1) {
                opts.push(val.clone());
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    (opts, Vec::new())
}

fn has_non_launch_terminal_flags(kind: TerminalKind, rest: &[String]) -> bool {
    for a in rest {
        if a == "--" {
            break;
        }
        if matches!(
            a.as_str(),
            "-h" | "--help"
                | "--help-all"
                | "--help-gapplication"
                | "-v"
                | "--version"
                | "--preferences"
                | "--list-actions"
        ) {
            return true;
        }
        if kind == TerminalKind::Ghostty && a.starts_with('+') {
            return true;
        }
    }
    false
}

/// Rewrites a D-Bus/scope-delegating terminal command so the spawned terminal invokes
/// `rusty-vpnclient run --socket <socket_path> -- <inner_cmd...>` inside its new shell/window.
pub fn rewrite_dbus_terminal_argv(
    argv: &[String],
    exe: &Path,
    socket_path: &Path,
    shell: &str,
) -> Option<Vec<String>> {
    let first = argv.first()?;
    let (kind, bin_path) = detect_terminal_kind(first)?;
    let rest = &argv[1..];

    if has_non_launch_terminal_flags(kind, rest) {
        return None;
    }

    match kind {
        TerminalKind::Kitty if !rest.iter().any(|a| a == "-1" || a == "--single-instance") => {
            return None;
        }
        TerminalKind::WezTerm
            if rest
                .first()
                .is_some_and(|s| !s.starts_with('-') && s != "start") =>
        {
            return None;
        }
        TerminalKind::Alacritty
            if !(rest.first().map(String::as_str) == Some("msg")
                && rest.get(1).map(String::as_str) == Some("create-window")) =>
        {
            return None;
        }
        _ => {}
    }

    let raw_prog_name = Path::new(first.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let from_xterm_wrapper =
        raw_prog_name == "x-terminal-emulator" || raw_prog_name.ends_with(".wrapper");

    let term_bin = bin_path.to_string_lossy().into_owned();
    let exe_str = exe.to_string_lossy().into_owned();
    let sock_str = socket_path.to_string_lossy().into_owned();

    let (mut opts, inner_raw) = match kind {
        TerminalKind::WezTerm => {
            let sub = if rest.first().map(String::as_str) == Some("start") {
                &rest[1..]
            } else {
                rest
            };
            split_terminal_opts_and_cmd(kind, sub, from_xterm_wrapper)
        }
        TerminalKind::Alacritty => {
            split_terminal_opts_and_cmd(kind, &rest[2..], from_xterm_wrapper)
        }
        _ => split_terminal_opts_and_cmd(kind, rest, from_xterm_wrapper),
    };

    if from_xterm_wrapper
        && matches!(
            kind,
            TerminalKind::GnomeTerminal | TerminalKind::MateTerminal
        )
    {
        let mut i = 0usize;
        while i < opts.len() {
            let takes_val = flag_takes_value(kind, &opts[i]);
            if opts[i] == "-T" || opts[i] == "-title" {
                opts[i] = "-t".to_string();
            }
            i += if takes_val { 2 } else { 1 };
        }
    }

    if is_already_vpn_run(&inner_raw) {
        return None;
    }

    let inner_cmd = if inner_raw.is_empty() {
        default_shell_argv(shell)
    } else {
        inner_raw
    };

    let mut wrapped = vec![
        exe_str,
        "run".to_string(),
        "--socket".to_string(),
        sock_str,
        "--".to_string(),
    ];
    wrapped.extend(inner_cmd);

    let mut out = vec![term_bin];
    match kind {
        TerminalKind::Ptyxis | TerminalKind::GnomeTerminal | TerminalKind::MateTerminal => {
            out.extend(opts);
            out.push("--".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Kgx => {
            out.extend(opts);
            out.push("-e".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Konsole => {
            if !opts.iter().any(|o| o == "--separate") {
                out.push("--separate".to_string());
            }
            out.extend(opts);
            out.push("-e".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Xfce4Terminal => {
            if !opts.iter().any(|o| o == "--disable-server") {
                out.push("--disable-server".to_string());
            }
            out.extend(opts);
            out.push("-x".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Terminator => {
            if !opts.iter().any(|o| o == "--no-dbus" || o == "-u") {
                out.push("--no-dbus".to_string());
            }
            out.extend(opts);
            out.push("-x".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Tilix => {
            if !opts.iter().any(|o| o == "--new-process") {
                out.push("--new-process".to_string());
            }
            out.extend(opts);
            out.push("-e".to_string());
            out.push(shell_join_argv(&wrapped));
        }
        TerminalKind::Ghostty => {
            if !opts.iter().any(|o| o.starts_with("--gtk-single-instance")) {
                out.push("--gtk-single-instance=false".to_string());
            }
            if !opts.iter().any(|o| o.starts_with("--linux-cgroup")) {
                out.push("--linux-cgroup=never".to_string());
            }
            out.extend(opts);
            out.push("-e".to_string());
            out.extend(wrapped);
        }
        TerminalKind::WezTerm => {
            out.push("start".to_string());
            if !opts.iter().any(|o| o == "--always-new-process") {
                out.push("--always-new-process".to_string());
            }
            out.extend(opts);
            out.push("--".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Kitty | TerminalKind::FootClient => {
            out.extend(opts);
            out.push("--".to_string());
            out.extend(wrapped);
        }
        TerminalKind::Alacritty => {
            out.push("msg".to_string());
            out.push("create-window".to_string());
            out.extend(opts);
            out.push("-e".to_string());
            out.extend(wrapped);
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use crate::ui::common::tests::TestTempDir;

    #[test]
    fn test_rewrite_dbus_terminal_argv() {
        let exe = Path::new("/usr/local/bin/rusty-vpnclient");
        let sock = Path::new("/run/rusty-vpnclient/control.sock");

        let plain = vec!["gnome-terminal".to_string()];
        let out_plain = rewrite_dbus_terminal_argv(&plain, exe, sock, "/bin/bash").unwrap();
        assert!(out_plain[1..].ends_with(&[
            "--".to_string(),
            "/usr/local/bin/rusty-vpnclient".to_string(),
            "run".to_string(),
            "--socket".to_string(),
            "/run/rusty-vpnclient/control.sock".to_string(),
            "--".to_string(),
            "/bin/bash".to_string(),
            "-i".to_string()
        ]));

        let ptyxis_plain = vec!["ptyxis".into(), "--title".into(), "--".into()];
        let out_ptyxis = rewrite_dbus_terminal_argv(&ptyxis_plain, exe, sock, "").unwrap();
        assert_eq!(
            out_ptyxis[1..],
            [
                "--title",
                "--",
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
        let ptyxis_x = vec![
            "ptyxis".into(),
            "-x".into(),
            "curl https://ifconfig.me".into(),
        ];
        let out_px = rewrite_dbus_terminal_argv(&ptyxis_x, exe, sock, "pwsh").unwrap();
        assert_eq!(
            out_px[1..],
            [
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
        assert!(rewrite_dbus_terminal_argv(
            &["ptyxis".into(), "--help".into()],
            exe,
            sock,
            "/bin/bash"
        )
        .is_none());

        let ghostty = rewrite_dbus_terminal_argv(&["ghostty".into()], exe, sock, "pwsh").unwrap();
        assert!(ghostty.contains(&"--gtk-single-instance=false".into()));
        assert!(ghostty.contains(&"--linux-cgroup=never".into()));
        assert_eq!(ghostty.last().map(String::as_str), Some("pwsh"));
        assert!(rewrite_dbus_terminal_argv(
            &["ghostty".into(), "+list-themes".into()],
            exe,
            sock,
            "bash"
        )
        .is_none());

        let kgx = rewrite_dbus_terminal_argv(&["kgx".into()], exe, sock, "/bin/bash").unwrap();
        assert_eq!(
            kgx[1..],
            [
                "-e",
                "/usr/local/bin/rusty-vpnclient",
                "run",
                "--socket",
                "/run/rusty-vpnclient/control.sock",
                "--",
                "/bin/bash",
                "-i"
            ]
        );

        let konsole =
            rewrite_dbus_terminal_argv(&["konsole".into()], exe, sock, "/bin/bash").unwrap();
        assert!(konsole.contains(&"--separate".into()));
        assert!(konsole.contains(&"-e".into()));

        let xfce =
            rewrite_dbus_terminal_argv(&["xfce4-terminal".into()], exe, sock, "/bin/bash").unwrap();
        assert!(xfce.contains(&"--disable-server".into()));
        assert!(xfce.contains(&"-x".into()));

        let tilix = rewrite_dbus_terminal_argv(&["tilix".into()], exe, sock, "/bin/bash").unwrap();
        assert!(tilix.contains(&"--new-process".into()));
        assert_eq!(tilix[tilix.len() - 2], "-e");
        assert!(tilix.last().unwrap().contains(
            "/usr/local/bin/rusty-vpnclient run --socket /run/rusty-vpnclient/control.sock -- /bin/bash -i"
        ));

        assert!(rewrite_dbus_terminal_argv(&["kitty".into()], exe, sock, "/bin/bash").is_none());
        assert!(
            rewrite_dbus_terminal_argv(&["kitty".into(), "-1".into()], exe, sock, "/bin/bash")
                .is_some()
        );
        assert!(
            rewrite_dbus_terminal_argv(&["alacritty".into()], exe, sock, "/bin/bash").is_none()
        );
        assert!(rewrite_dbus_terminal_argv(
            &["alacritty".into(), "msg".into(), "create-window".into()],
            exe,
            sock,
            "/bin/bash"
        )
        .is_some());

        let with_cmd = vec![
            "gnome-terminal".into(),
            "--title".into(),
            "VPN".into(),
            "--".into(),
            "curl".into(),
            "https://ifconfig.me".into(),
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
            "gnome-terminal".into(),
            "-e".into(),
            "sh -c 'echo hi'".into(),
            "--title".into(),
            "T1".into(),
        ];
        let out_e = rewrite_dbus_terminal_argv(&with_e, exe, sock, "/bin/bash").unwrap();
        assert_eq!(
            out_e[1..],
            [
                "--title",
                "T1",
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

        assert!(rewrite_dbus_terminal_argv(&["curl".into()], exe, sock, "/bin/bash").is_none());

        let tmp = TestTempDir::new("term-wrap");
        let make_exec = |name: &str| {
            let p = tmp.0.join(name);
            fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let real_gt = make_exec("gnome-terminal");
        let wrap_gt = make_exec("gnome-terminal.wrapper");
        let xterm_emu = tmp.0.join("x-terminal-emulator");
        std::os::unix::fs::symlink(&wrap_gt, &xterm_emu).unwrap();

        let (det_kind, det_path) = detect_terminal_kind(xterm_emu.to_str().unwrap()).unwrap();
        assert_eq!(det_kind, TerminalKind::GnomeTerminal);
        assert_eq!(det_path, real_gt);

        let out_xte_cmd = rewrite_dbus_terminal_argv(
            &[
                xterm_emu.to_string_lossy().into_owned(),
                "-T".into(),
                "VPN Shell".into(),
                "-e".into(),
                "curl".into(),
                "https://ifconfig.me".into(),
            ],
            exe,
            sock,
            "/bin/bash",
        )
        .unwrap();
        assert_eq!(out_xte_cmd[0], real_gt.to_string_lossy());
        assert_eq!(
            out_xte_cmd[1..],
            [
                "-t",
                "VPN Shell",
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

        for (wrap_name, real_name, expected_kind) in [
            (
                "mate-terminal.wrapper",
                "mate-terminal",
                TerminalKind::MateTerminal,
            ),
            (
                "xfce4-terminal.wrapper",
                "xfce4-terminal",
                TerminalKind::Xfce4Terminal,
            ),
            ("tilix.wrapper", "tilix", TerminalKind::Tilix),
        ] {
            let real_bin = make_exec(real_name);
            let wrap_bin = make_exec(wrap_name);
            let (kind, resolved_bin) = detect_terminal_kind(wrap_bin.to_str().unwrap()).unwrap();
            assert_eq!(kind, expected_kind);
            assert_eq!(resolved_bin, real_bin);
            assert!(!resolved_bin.to_string_lossy().ends_with(".wrapper"));
        }
    }
}
