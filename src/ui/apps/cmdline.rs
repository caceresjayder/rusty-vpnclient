use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
}

/// Resolves `prog` (either a path containing `/` or a binary name in `PATH`) to an executable file,
/// honoring any `PATH=...` override supplied in `env_vars`.
pub fn resolve_executable_path_with_env(
    prog: &str,
    env_vars: &[(String, String)],
) -> Option<PathBuf> {
    let prog = prog.trim();
    if prog.is_empty() {
        return None;
    }
    if prog.contains('/') {
        let p = PathBuf::from(prog);
        return is_executable_file(&p).then_some(p);
    }
    let override_path = env_vars
        .iter()
        .rev()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| OsString::from(v));
    let path_var = override_path.or_else(|| std::env::var_os("PATH"))?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(prog);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Resolves `prog` using the process environment's `PATH`.
pub fn resolve_executable_path(prog: &str) -> Option<PathBuf> {
    resolve_executable_path_with_env(prog, &[])
}

pub fn command_exists_in_path_with_env(prog: &str, env_vars: &[(String, String)]) -> bool {
    resolve_executable_path_with_env(prog, env_vars).is_some()
}

pub fn command_exists_in_path(prog: &str) -> bool {
    resolve_executable_path(prog).is_some()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::common::tests::TestTempDir;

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
    fn test_command_exists_honors_env_path_override() {
        let tmp = TestTempDir::new("env-path");
        let bin = tmp.0.join("custom-vpn-tool");
        fs::write(&bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(!command_exists_in_path("custom-vpn-tool"));
        let env_vars = vec![("PATH".to_string(), tmp.0.to_string_lossy().into_owned())];
        assert!(command_exists_in_path_with_env(
            "custom-vpn-tool",
            &env_vars
        ));
        assert_eq!(
            resolve_executable_path_with_env("custom-vpn-tool", &env_vars),
            Some(bin)
        );
    }

    #[test]
    fn test_unwrap_command_prefixes() {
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
    }
}
