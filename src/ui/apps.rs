use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::config::{invoking_user_identity, SavedApp};
use crate::net::cgroup::pid_owner_uid;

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

/// Expands a leading `~` or `~/` to the active user's home directory.
pub fn expand_tilde(path: &str) -> PathBuf {
    let trimmed = path.trim();
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            return home.join(rest);
        }
    } else if trimmed == "~" {
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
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

fn is_snap_shim_target(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    name == "snap" || name == "snapd"
}

fn read_script_prefix(path: &Path, limit: usize) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > limit as u64 {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(limit.min(meta.len() as usize + 1));
    file.take(limit as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Returns true if executing `prog` goes through Ubuntu Snap (`snap run` / `/snap/bin/...`),
/// which moves the launched application into a `snap.<app>.<uuid>.scope` cgroup v2 unit.
pub fn is_snap_command(prog: &str) -> bool {
    let prog_trim = prog.trim();
    if prog_trim == "snap" || prog_trim == "/usr/bin/snap" {
        return true;
    }
    let Some(resolved) = resolve_executable_path(prog_trim) else {
        return false;
    };
    if resolved.starts_with("/snap/bin/") || resolved.starts_with("/var/lib/snapd/snap/bin/") {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(&resolved) {
        if canon == Path::new("/usr/bin/snap")
            || canon.starts_with("/usr/lib/snapd/")
            || canon.starts_with("/usr/libexec/snapd/")
        {
            return true;
        }
    }
    if let Some(head) = read_script_prefix(&resolved, 16_384) {
        if head.contains("/snap/bin/")
            || head.contains("/var/lib/snapd/snap/bin/")
            || head.contains("snap run ")
        {
            return true;
        }
    }
    false
}

/// Returns true if `argv` launches a Flatpak app (`flatpak run ...` or exported Flatpak wrapper),
/// which moves processes into an `app-flatpak-<id>-<pid>.scope` cgroup v2 unit.
pub fn is_flatpak_command(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let raw_name = Path::new(first.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if raw_name == "flatpak" {
        return argv.iter().skip(1).any(|a| a == "run");
    }
    let Some(resolved) = resolve_executable_path(first) else {
        return false;
    };
    let res_str = resolved.to_string_lossy();
    if res_str.starts_with("/var/lib/flatpak/exports/bin/")
        || res_str.contains("/.local/share/flatpak/exports/bin/")
    {
        return true;
    }
    if let Some(head) = read_script_prefix(&resolved, 16_384) {
        if head.contains("flatpak run ") || head.contains("/flatpak/exports/bin/") {
            return true;
        }
    }
    false
}

fn matches_self_scoping_app_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "google-chrome"
            | "google-chrome-stable"
            | "google-chrome-beta"
            | "google-chrome-unstable"
            | "chrome"
            | "chromium"
            | "chromium-browser"
            | "ungoogled-chromium"
            | "brave"
            | "brave-browser"
            | "brave-browser-stable"
            | "brave-browser-beta"
            | "brave-browser-nightly"
            | "microsoft-edge"
            | "microsoft-edge-stable"
            | "microsoft-edge-beta"
            | "microsoft-edge-dev"
            | "vivaldi"
            | "vivaldi-stable"
            | "vivaldi-snapshot"
            | "opera"
            | "thorium-browser"
            | "firefox"
            | "firefox-esr"
            | "firefox-bin"
            | "librewolf"
            | "waterfox"
            | "zen"
            | "zen-browser"
            | "thunderbird"
            | "code"
            | "code-insiders"
            | "codium"
            | "cursor"
            | "windsurf"
            | "slack"
            | "discord"
            | "vesktop"
            | "obsidian"
            | "spotify"
            | "signal-desktop"
            | "bitwarden"
            | "element-desktop"
            | "teams-for-linux"
            | "postman"
            | "insomnia"
            | "telegram-desktop"
    )
}

/// Returns true if `argv` launches a Chromium/Electron/desktop browser app that calls
/// `systemd --user`'s `StartTransientUnit` to move itself into a transient `app-*.scope`.
pub fn is_self_scoping_app_command(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let trimmed = first.trim();
    if trimmed.is_empty() {
        return false;
    }
    let raw_name = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if matches_self_scoping_app_name(raw_name) {
        return true;
    }
    if let Some(resolved) = resolve_executable_path(trimmed) {
        let res_name = resolved.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches_self_scoping_app_name(res_name) {
            return true;
        }
        if let Ok(canon) = fs::canonicalize(&resolved) {
            if !is_snap_shim_target(&canon) {
                let canon_name = canon.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if matches_self_scoping_app_name(canon_name) {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns true if `prog` delegates desktop launches over session D-Bus/portals (cannot isolate reliably).
pub fn is_portal_launcher(prog: &str) -> bool {
    let name = Path::new(prog.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(name, "xdg-open" | "gio" | "gtk-launch")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedCommand {
    pub env_vars: Vec<(String, String)>,
    pub argv: Vec<String>,
}

fn parse_env_assignment(tok: &str) -> Option<(String, String)> {
    let (k, v) = tok.split_once('=')?;
    let mut chars = k.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    Some((k.to_string(), v.to_string()))
}

/// Peels leading `KEY=VAL` assignments and simple `env [KEY=VAL ...]` wrappers so terminal,
/// Snap, Flatpak, and Firefox profile handling still work when users set env vars inline.
pub fn unwrap_command_prefixes(argv: &[String]) -> UnwrappedCommand {
    let mut env_vars = Vec::new();
    let mut idx = 0usize;

    while idx < argv.len() {
        if let Some(kv) = parse_env_assignment(&argv[idx]) {
            env_vars.push(kv);
            idx += 1;
            continue;
        }
        let prog_name = Path::new(argv[idx].trim())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if prog_name == "env" {
            let mut j = idx + 1;
            let mut saw_unsupported_flag = false;
            let mut local_envs = Vec::new();
            while j < argv.len() {
                if argv[j] == "--" {
                    j += 1;
                    break;
                }
                if argv[j].starts_with('-') {
                    saw_unsupported_flag = true;
                    break;
                }
                if let Some(kv) = parse_env_assignment(&argv[j]) {
                    local_envs.push(kv);
                    j += 1;
                } else {
                    break;
                }
            }
            if !saw_unsupported_flag && j < argv.len() {
                env_vars.extend(local_envs);
                idx = j;
                continue;
            }
        }
        break;
    }

    UnwrappedCommand {
        env_vars,
        argv: argv[idx..].to_vec(),
    }
}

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
                // Debian `x-terminal-emulator -e cmd arg1 ...` passes all remaining tokens as argv.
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
                // In VTE terminals `-e`/`--command` consumes a single string argument.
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
            // Konsole, kgx, ghostty: `-e` takes all remaining tokens as argv.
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

/// Ensures isolated browser `--profile` / `--user-data-dir` directories exist with mode `0700`
/// before launching Firefox/Chromium/Brave inside the VPN cgroup.
pub fn ensure_browser_profile_dir(argv: &[String]) {
    let Some(first) = argv.first() else {
        return;
    };
    let name = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_browser = matches!(
        name,
        "firefox"
            | "firefox-esr"
            | "google-chrome"
            | "google-chrome-stable"
            | "chromium"
            | "chromium-browser"
            | "brave"
            | "brave-browser"
            | "microsoft-edge"
            | "vivaldi"
    );
    if !is_browser && !is_snap_command(first) && !is_flatpak_command(argv) {
        return;
    }

    let mut dirs = Vec::new();
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--profile" || a == "-profile" || a == "--user-data-dir" {
            if let Some(d) = argv.get(i + 1) {
                dirs.push(expand_tilde(d));
                i += 2;
                continue;
            }
        } else if let Some(d) = a
            .strip_prefix("--profile=")
            .or_else(|| a.strip_prefix("--user-data-dir="))
        {
            dirs.push(expand_tilde(d));
        }
        i += 1;
    }

    for dir in dirs {
        if fs::create_dir_all(&dir).is_ok() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
    }
}

/// Heuristic to identify long-lived GUI desktop apps whose stdout/stderr should not stay piped
/// to the UI or Tray (avoiding Chrome/Brave `>(exec cat)` pipe hangs and `SIGPIPE` on UI/Tray exit).
pub fn is_likely_long_lived_gui_app(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    if detect_terminal_kind(first).is_some() || is_snap_command(first) || is_flatpak_command(argv) {
        return true;
    }
    let name = Path::new(first.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    matches!(
        name,
        "firefox"
            | "firefox-esr"
            | "google-chrome"
            | "google-chrome-stable"
            | "chromium"
            | "chromium-browser"
            | "brave"
            | "brave-browser"
            | "microsoft-edge"
            | "vivaldi"
            | "code"
            | "slack"
            | "discord"
            | "dbeaver"
            | "dbeaver-ce"
            | "postman"
            | "insomnia"
            | "obsidian"
            | "xterm"
            | "foot"
            | "wezterm-gui"
    )
}

fn user_home_dir() -> Option<PathBuf> {
    if let Some(h) = std::env::var_os("HOME").map(PathBuf::from) {
        if !h.as_os_str().is_empty() {
            return Some(h);
        }
    }
    invoking_user_identity().2
}

fn isolated_firefox_command() -> String {
    if let Some(home) = user_home_dir() {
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
        "firefox --no-remote --new-instance --profile /tmp/rusty-vpn-firefox".to_string()
    }
}

fn isolated_chromium_profile_arg(bin: &str, snap_pkg: &str, native_subdir: &str) -> String {
    if let Some(home) = user_home_dir() {
        let dir = if is_snap_command(bin) {
            home.join(format!("snap/{snap_pkg}/common/rusty-vpn"))
        } else {
            home.join(".config/rusty-vpnclient").join(native_subdir)
        };
        format!("\"--user-data-dir={}\"", dir.display())
    } else {
        format!("\"--user-data-dir=/tmp/{native_subdir}\"")
    }
}

pub fn default_saved_apps() -> Vec<SavedApp> {
    let mut apps = Vec::new();

    if command_exists_in_path("firefox") {
        apps.push(SavedApp {
            name: "Firefox (VPN profile)".to_string(),
            command: isolated_firefox_command(),
        });
    }

    if command_exists_in_path("google-chrome") {
        apps.push(SavedApp {
            name: "Chrome (VPN profile)".to_string(),
            command: format!(
                "google-chrome {}",
                isolated_chromium_profile_arg("google-chrome", "chrome", "chrome-vpn")
            ),
        });
    } else if command_exists_in_path("chromium") {
        apps.push(SavedApp {
            name: "Chromium (VPN profile)".to_string(),
            command: format!(
                "chromium {}",
                isolated_chromium_profile_arg("chromium", "chromium", "chromium-vpn")
            ),
        });
    } else if command_exists_in_path("chromium-browser") {
        apps.push(SavedApp {
            name: "Chromium (VPN profile)".to_string(),
            command: format!(
                "chromium-browser {}",
                isolated_chromium_profile_arg("chromium-browser", "chromium", "chromium-vpn")
            ),
        });
    }

    if command_exists_in_path("brave-browser") {
        apps.push(SavedApp {
            name: "Brave (VPN profile)".to_string(),
            command: format!(
                "brave-browser {}",
                isolated_chromium_profile_arg("brave-browser", "brave", "brave-vpn")
            ),
        });
    } else if command_exists_in_path("brave") {
        apps.push(SavedApp {
            name: "Brave (VPN profile)".to_string(),
            command: format!(
                "brave {}",
                isolated_chromium_profile_arg("brave", "brave", "brave-vpn")
            ),
        });
    }

    for term in [
        "x-terminal-emulator",
        "ptyxis",
        "gnome-terminal",
        "kgx",
        "konsole",
        "xfce4-terminal",
        "ghostty",
        "kitty",
        "alacritty",
        "wezterm",
        "foot",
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

/// Upgrades exact legacy default favorite-app commands from pre-v0.1.4 releases without
/// altering any user-customized commands. Returns true if any entries were updated.
pub fn migrate_legacy_saved_apps(apps: &mut [SavedApp]) -> bool {
    let mut changed = false;
    for app in apps.iter_mut() {
        let cmd = app.command.trim();
        let replacement = match cmd {
            "firefox --no-remote -P vpn" => Some(isolated_firefox_command()),
            "sh -c 'curl -s https://ifconfig.me && echo'" => {
                Some("sh -c 'curl -fsS --max-time 8 https://ifconfig.me && echo'".to_string())
            }
            "google-chrome --user-data-dir=/tmp/chrome-vpn" => Some(format!(
                "google-chrome {}",
                isolated_chromium_profile_arg("google-chrome", "chrome", "chrome-vpn")
            )),
            "chromium --user-data-dir=/tmp/chromium-vpn" => Some(format!(
                "chromium {}",
                isolated_chromium_profile_arg("chromium", "chromium", "chromium-vpn")
            )),
            "chromium-browser --user-data-dir=/tmp/chromium-vpn" => Some(format!(
                "chromium-browser {}",
                isolated_chromium_profile_arg("chromium-browser", "chromium", "chromium-vpn")
            )),
            "brave-browser --user-data-dir=/tmp/brave-vpn" => Some(format!(
                "brave-browser {}",
                isolated_chromium_profile_arg("brave-browser", "brave", "brave-vpn")
            )),
            _ => None,
        };
        if let Some(new_cmd) = replacement {
            if app.command != new_cmd {
                app.command = new_cmd;
                changed = true;
            }
        }
    }
    changed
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

        // >4KB wrapper script ending with `/snap/bin/...` must still be detected (previously truncated at 4096B)
        let big_snap_wrapper = dir.join("big-firefox-wrapper");
        let padding = "# padding line\n".repeat(400);
        fs::write(
            &big_snap_wrapper,
            format!("#!/bin/sh\n{padding}exec /snap/bin/firefox \"$@\"\n"),
        )
        .unwrap();
        fs::set_permissions(&big_snap_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_snap_command(big_snap_wrapper.to_str().unwrap()));

        // Flatpak wrapper detection
        let flatpak_wrapper = dir.join("fake-flatpak-app");
        fs::write(
            &flatpak_wrapper,
            "#!/bin/sh\nexec flatpak run org.mozilla.firefox \"$@\"\n",
        )
        .unwrap();
        fs::set_permissions(&flatpak_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_flatpak_command(&[flatpak_wrapper
            .to_string_lossy()
            .into_owned()]));
        assert!(is_flatpak_command(&[
            "flatpak".into(),
            "run".into(),
            "org.mozilla.firefox".into()
        ]));
        assert!(!is_flatpak_command(&["flatpak".into(), "list".into()]));

        let _ = fs::remove_dir_all(&dir);
    }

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

        // Ptyxis (Ubuntu 26.04 default terminal)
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

        // Ghostty, kgx, konsole, xfce4-terminal, tilix, kitty, alacritty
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
        assert!(tilix
            .last()
            .unwrap()
            .contains("/usr/local/bin/rusty-vpnclient run --socket /run/rusty-vpnclient/control.sock -- /bin/bash -i"));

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
            "--title".to_string(),
            "T1".to_string(),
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

        assert!(
            rewrite_dbus_terminal_argv(&["curl".to_string()], exe, sock, "/bin/bash").is_none()
        );

        // Debian/Ubuntu x-terminal-emulator -> *.wrapper unwrapping
        let dir =
            std::env::temp_dir().join(format!("rusty-vpnclient-term-wrap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let make_exec = |name: &str| {
            let p = dir.join(name);
            fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let real_gt = make_exec("gnome-terminal");
        let wrap_gt = make_exec("gnome-terminal.wrapper");
        let xterm_emu = dir.join("x-terminal-emulator");
        std::os::unix::fs::symlink(&wrap_gt, &xterm_emu).unwrap();

        let (det_kind, det_path) = detect_terminal_kind(xterm_emu.to_str().unwrap()).unwrap();
        assert_eq!(det_kind, TerminalKind::GnomeTerminal);
        assert_eq!(det_path, real_gt);

        let out_xte = rewrite_dbus_terminal_argv(
            &[xterm_emu.to_string_lossy().into_owned()],
            exe,
            sock,
            "/bin/bash",
        )
        .unwrap();
        assert_eq!(out_xte[0], real_gt.to_string_lossy());
        assert_eq!(
            out_xte[1..],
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

        let out_xte_cmd = rewrite_dbus_terminal_argv(
            &[
                xterm_emu.to_string_lossy().into_owned(),
                "-T".to_string(),
                "VPN Shell".to_string(),
                "-e".to_string(),
                "curl".to_string(),
                "https://ifconfig.me".to_string(),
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

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_unwrap_migrate_and_gui_heuristics() {
        let u = unwrap_command_prefixes(&[
            "FOO=bar".into(),
            "env".into(),
            "BAZ=1".into(),
            "ptyxis".into(),
            "--".into(),
            "bash".into(),
        ]);
        assert_eq!(
            u.env_vars,
            vec![("FOO".into(), "bar".into()), ("BAZ".into(), "1".into())]
        );
        assert_eq!(u.argv, vec!["ptyxis", "--", "bash"]);

        let mut apps = vec![
            SavedApp {
                name: "FF".into(),
                command: "firefox --no-remote -P vpn".into(),
            },
            SavedApp {
                name: "Curl".into(),
                command: "sh -c 'curl -s https://ifconfig.me && echo'".into(),
            },
            SavedApp {
                name: "Custom".into(),
                command: "ssh my-host".into(),
            },
        ];
        assert!(migrate_legacy_saved_apps(&mut apps));
        assert!(apps[0].command.contains("--new-instance --profile"));
        assert!(apps[1].command.contains("--max-time 8"));
        assert_eq!(apps[2].command, "ssh my-host");
        assert!(!migrate_legacy_saved_apps(&mut apps));

        assert!(is_likely_long_lived_gui_app(&["google-chrome".into()]));
        assert!(!is_likely_long_lived_gui_app(&["curl".into()]));
        assert!(is_portal_launcher("xdg-open"));
        assert!(!is_portal_launcher("curl"));

        assert!(is_self_scoping_app_command(&["google-chrome".into()]));
        assert!(is_self_scoping_app_command(&[
            "/usr/bin/google-chrome".into()
        ]));
        assert!(is_self_scoping_app_command(&["brave-browser".into()]));
        assert!(is_self_scoping_app_command(&["code".into()]));
        assert!(!is_self_scoping_app_command(&["curl".into()]));
        assert!(!is_self_scoping_app_command(&["/bin/bash".into()]));
        assert!(!is_self_scoping_app_command(&["ssh".into()]));
    }
}
