use std::fs;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};

use crate::ui::apps::cmdline::resolve_executable_path;
use crate::ui::apps::terminals::detect_terminal_kind;
use crate::ui::apps::{expand_tilde, is_snap_shim_target, user_home_dir};
use crate::ui::common::{ensure_dir_chain_nofollow, ensure_dir_chain_with_anchor, fstat_fd};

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

/// Checks whether any non-comment line in a wrapper script contains one of `patterns`.
fn script_contains_non_comment(head: &str, patterns: &[&str]) -> bool {
    for line in head.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if patterns.iter().any(|p| trimmed.contains(p)) {
            return true;
        }
    }
    false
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
        if script_contains_non_comment(
            &head,
            &["/snap/bin/", "/var/lib/snapd/snap/bin/", "snap run "],
        ) {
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
        return argv
            .iter()
            .skip(1)
            .take_while(|a| a.as_str() != "--")
            .any(|a| a == "run");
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
        if script_contains_non_comment(&head, &["flatpak run ", "/flatpak/exports/bin/"]) {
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

fn is_browser_bin_name(name: &str) -> bool {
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
    )
}

fn is_browser_launch(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return false;
    };
    let name = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if is_browser_bin_name(name) {
        return true;
    }
    let before_dashdash = argv.iter().take_while(|a| a.as_str() != "--");
    if is_snap_command(first) || is_flatpak_command(argv) {
        return before_dashdash.skip(1).any(|tok| {
            let lower = tok.to_ascii_lowercase();
            lower == "firefox"
                || lower == "chromium"
                || lower == "brave"
                || lower == "chrome"
                || lower.contains("org.mozilla.firefox")
                || lower.contains("org.chromium.chromium")
                || lower.contains("com.google.chrome")
                || lower.contains("com.brave.browser")
                || lower.contains("com.microsoft.edge")
                || lower.contains("com.vivaldi.vivaldi")
        });
    }
    false
}

fn is_refused_dir_under_home(rel: &Path) -> bool {
    let mut comps = rel.components();
    match (comps.next(), comps.next()) {
        (None, _) => true,
        (Some(Component::Normal(p)), None) if p == ".config" => true,
        _ => false,
    }
}

fn has_only_normal_components(rel: &Path) -> bool {
    rel.components().all(|c| matches!(c, Component::Normal(_)))
}

fn ensure_dir_0700_nofollow_with_home(dir: &Path, home_opt: Option<&Path>) -> bool {
    let euid = unsafe { libc::geteuid() };
    let home_match = home_opt.and_then(|home| {
        if let Ok(rel) = dir.strip_prefix(home) {
            return Some((home.to_path_buf(), rel.to_path_buf(), true));
        }
        let canon_home = fs::canonicalize(home).ok()?;
        if let Ok(rel) = dir.strip_prefix(&canon_home) {
            return Some((canon_home, rel.to_path_buf(), false));
        }
        None
    });

    let tmp = std::env::temp_dir();
    let (base, rel, trusted_home_anchor) = if let Some((home_base, rel, is_anchor)) = home_match {
        if !has_only_normal_components(&rel) || is_refused_dir_under_home(&rel) {
            return false;
        }
        (home_base, rel, is_anchor)
    } else if dir.is_absolute() {
        let (base, rel) = if let Ok(rel) = dir.strip_prefix(&tmp) {
            (tmp.clone(), rel.to_path_buf())
        } else if let Ok(rel) = dir.strip_prefix("/") {
            (PathBuf::from("/"), rel.to_path_buf())
        } else {
            return false;
        };
        if rel.components().next().is_none() || !has_only_normal_components(&rel) {
            return false;
        }
        (base, rel, false)
    } else {
        return false;
    };

    let dirfd_res = if trusted_home_anchor {
        ensure_dir_chain_with_anchor(&base, &rel, 0o700, None)
    } else {
        ensure_dir_chain_nofollow(&base, &rel, 0o700, None)
    };
    let Ok(dirfd) = dirfd_res else {
        return false;
    };
    let Ok(st) = fstat_fd(&dirfd) else {
        return false;
    };
    if st.st_uid != euid {
        return false;
    }
    if (st.st_mode & 0o777) != 0o700 {
        return unsafe { libc::fchmod(dirfd.as_raw_fd(), 0o700) } == 0;
    }
    true
}

fn ensure_dir_0700_nofollow(dir: &Path) -> bool {
    let home = user_home_dir();
    ensure_dir_0700_nofollow_with_home(dir, home.as_deref())
}

/// Ensures isolated browser `--profile` / `--user-data-dir` directories exist with mode `0700`
/// without following symlinks and stopping option parsing at `--`.
pub fn ensure_browser_profile_dir(argv: &[String]) {
    if !is_browser_launch(argv) {
        return;
    }

    let mut dirs = Vec::new();
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            break;
        }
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
        let _ = ensure_dir_0700_nofollow(&dir);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use crate::ui::common::tests::TestTempDir;

    #[test]
    fn test_is_snap_and_flatpak_ignore_comment_lines() {
        let tmp = TestTempDir::new("scoping-comments");

        let snap_comment_only = tmp.0.join("not-snap");
        fs::write(
            &snap_comment_only,
            "#!/bin/sh\n# do not run snap run foo or /snap/bin/firefox here\necho ok\n",
        )
        .unwrap();
        fs::set_permissions(&snap_comment_only, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_snap_command(snap_comment_only.to_str().unwrap()));

        let flatpak_comment_only = tmp.0.join("not-flatpak");
        fs::write(
            &flatpak_comment_only,
            "#!/bin/sh\n# flatpak run org.mozilla.firefox\necho ok\n",
        )
        .unwrap();
        fs::set_permissions(&flatpak_comment_only, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_flatpak_command(&[flatpak_comment_only
            .to_string_lossy()
            .into_owned()]));

        let snap_wrapper = tmp.0.join("fake-firefox");
        fs::write(&snap_wrapper, "#!/bin/sh\nexec /snap/bin/firefox \"$@\"\n").unwrap();
        fs::set_permissions(&snap_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_snap_command(snap_wrapper.to_str().unwrap()));

        // >4KB wrapper script ending with `/snap/bin/...` must still be detected
        let big_snap_wrapper = tmp.0.join("big-firefox-wrapper");
        let padding = "# padding line\n".repeat(400);
        fs::write(
            &big_snap_wrapper,
            format!("#!/bin/sh\n{padding}exec /snap/bin/firefox \"$@\"\n"),
        )
        .unwrap();
        fs::set_permissions(&big_snap_wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_snap_command(big_snap_wrapper.to_str().unwrap()));

        let flatpak_wrapper = tmp.0.join("fake-flatpak-app");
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
    }

    #[test]
    fn test_ensure_browser_profile_dir_0700_nofollow_and_dashdash() {
        let tmp = TestTempDir::new("browser-prof");
        let prof_dir = tmp.0.join("nested/firefox-prof");
        let after_dashdash = tmp.0.join("should-not-exist");

        ensure_browser_profile_dir(&[
            "firefox".into(),
            "--profile".into(),
            prof_dir.to_string_lossy().into_owned(),
            "--".into(),
            "--profile".into(),
            after_dashdash.to_string_lossy().into_owned(),
        ]);

        assert!(prof_dir.is_dir());
        assert_eq!(
            fs::metadata(&prof_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert!(!after_dashdash.exists());

        // Symlink target permissions must NOT be modified
        let victim = tmp.0.join("victim-dir");
        fs::create_dir(&victim).unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();
        let link = tmp.0.join("symlink-prof");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        ensure_browser_profile_dir(&[
            "google-chrome".into(),
            format!("--user-data-dir={}", link.display()),
        ]);
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }

    #[test]
    fn test_gui_and_self_scoping_heuristics() {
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

    #[test]
    fn test_ensure_dir_0700_refuses_home_and_dot_config_and_allows_subdir() {
        let tmp = TestTempDir::new("scoping-protected-home");
        let real_home = tmp.0.join("real-home");
        let dot_config = real_home.join(".config");
        let sub_prof = dot_config.join("browser-vpn");
        fs::create_dir_all(&dot_config).unwrap();
        fs::set_permissions(&real_home, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&dot_config, fs::Permissions::from_mode(0o755)).unwrap();

        let sym_home = tmp.0.join("sym-home");
        std::os::unix::fs::symlink(&real_home, &sym_home).unwrap();

        // Refuse $HOME and $HOME/.config via symlinked or canonical paths.
        assert!(!ensure_dir_0700_nofollow_with_home(
            &sym_home,
            Some(&sym_home)
        ));
        assert!(!ensure_dir_0700_nofollow_with_home(
            &sym_home.join(".config"),
            Some(&sym_home)
        ));
        assert!(!ensure_dir_0700_nofollow_with_home(
            &real_home,
            Some(&sym_home)
        ));
        assert!(!ensure_dir_0700_nofollow_with_home(
            &dot_config,
            Some(&sym_home)
        ));
        assert!(!ensure_dir_0700_nofollow_with_home(
            Path::new("/"),
            Some(&sym_home)
        ));
        assert_eq!(
            fs::metadata(&real_home).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            fs::metadata(&dot_config).unwrap().permissions().mode() & 0o777,
            0o755
        );

        // Allow subdir under symlinked $HOME and chmod only that subdir to 0700.
        assert!(ensure_dir_0700_nofollow_with_home(
            &sym_home.join(".config/browser-vpn"),
            Some(&sym_home),
        ));
        assert!(sub_prof.is_dir());
        assert_eq!(
            fs::metadata(&sub_prof).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&dot_config).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
}
