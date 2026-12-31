use std::path::Path;

use crate::config::SavedApp;
use crate::ui::apps::cmdline::command_exists_in_path;
use crate::ui::apps::scoping::is_snap_command;
use crate::ui::apps::user_home_dir;

fn isolated_firefox_command_for_home(home: Option<&Path>) -> Option<String> {
    let home = home?;
    let profile_dir = if is_snap_command("firefox") {
        home.join("snap/firefox/common/.mozilla/firefox/rusty-vpn")
    } else {
        home.join(".mozilla/firefox/rusty-vpn")
    };
    Some(format!(
        "firefox --no-remote --new-instance --profile \"{}\"",
        profile_dir.display()
    ))
}

fn isolated_chromium_profile_arg_for_home(
    home: Option<&Path>,
    bin: &str,
    snap_pkg: &str,
    native_subdir: &str,
) -> Option<String> {
    let home = home?;
    let dir = if is_snap_command(bin) {
        home.join(format!("snap/{snap_pkg}/common/rusty-vpn"))
    } else {
        home.join(".config/rusty-vpnclient").join(native_subdir)
    };
    Some(format!("\"--user-data-dir={}\"", dir.display()))
}

pub fn default_saved_apps() -> Vec<SavedApp> {
    let home = user_home_dir();
    default_saved_apps_for_home(home.as_deref())
}

pub(crate) fn default_saved_apps_for_home(home: Option<&Path>) -> Vec<SavedApp> {
    let mut apps = Vec::new();

    if command_exists_in_path("firefox") {
        if let Some(cmd) = isolated_firefox_command_for_home(home) {
            apps.push(SavedApp {
                name: "Firefox (VPN profile)".to_string(),
                command: cmd,
            });
        }
    }

    if command_exists_in_path("google-chrome") {
        if let Some(arg) =
            isolated_chromium_profile_arg_for_home(home, "google-chrome", "chrome", "chrome-vpn")
        {
            apps.push(SavedApp {
                name: "Chrome (VPN profile)".to_string(),
                command: format!("google-chrome {arg}"),
            });
        }
    } else if command_exists_in_path("chromium") {
        if let Some(arg) =
            isolated_chromium_profile_arg_for_home(home, "chromium", "chromium", "chromium-vpn")
        {
            apps.push(SavedApp {
                name: "Chromium (VPN profile)".to_string(),
                command: format!("chromium {arg}"),
            });
        }
    } else if command_exists_in_path("chromium-browser") {
        if let Some(arg) = isolated_chromium_profile_arg_for_home(
            home,
            "chromium-browser",
            "chromium",
            "chromium-vpn",
        ) {
            apps.push(SavedApp {
                name: "Chromium (VPN profile)".to_string(),
                command: format!("chromium-browser {arg}"),
            });
        }
    }

    if command_exists_in_path("brave-browser") {
        if let Some(arg) =
            isolated_chromium_profile_arg_for_home(home, "brave-browser", "brave", "brave-vpn")
        {
            apps.push(SavedApp {
                name: "Brave (VPN profile)".to_string(),
                command: format!("brave-browser {arg}"),
            });
        }
    } else if command_exists_in_path("brave") {
        if let Some(arg) =
            isolated_chromium_profile_arg_for_home(home, "brave", "brave", "brave-vpn")
        {
            apps.push(SavedApp {
                name: "Brave (VPN profile)".to_string(),
                command: format!("brave {arg}"),
            });
        }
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
    let home = user_home_dir();
    migrate_legacy_saved_apps_for_home(apps, home.as_deref())
}

pub(crate) fn migrate_legacy_saved_apps_for_home(
    apps: &mut [SavedApp],
    home: Option<&Path>,
) -> bool {
    let mut changed = false;
    for app in apps.iter_mut() {
        let cmd = app.command.trim();
        let replacement = match cmd {
            "firefox --no-remote -P vpn" => isolated_firefox_command_for_home(home),
            "sh -c 'curl -s https://ifconfig.me && echo'" => {
                Some("sh -c 'curl -fsS --max-time 8 https://ifconfig.me && echo'".to_string())
            }
            "google-chrome --user-data-dir=/tmp/chrome-vpn" => {
                isolated_chromium_profile_arg_for_home(
                    home,
                    "google-chrome",
                    "chrome",
                    "chrome-vpn",
                )
                .map(|arg| format!("google-chrome {arg}"))
            }
            "chromium --user-data-dir=/tmp/chromium-vpn" => {
                isolated_chromium_profile_arg_for_home(home, "chromium", "chromium", "chromium-vpn")
                    .map(|arg| format!("chromium {arg}"))
            }
            "chromium-browser --user-data-dir=/tmp/chromium-vpn" => {
                isolated_chromium_profile_arg_for_home(
                    home,
                    "chromium-browser",
                    "chromium",
                    "chromium-vpn",
                )
                .map(|arg| format!("chromium-browser {arg}"))
            }
            "brave-browser --user-data-dir=/tmp/brave-vpn" => {
                isolated_chromium_profile_arg_for_home(home, "brave-browser", "brave", "brave-vpn")
                    .map(|arg| format!("brave-browser {arg}"))
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_no_tmp_fallback_when_home_missing() {
        assert!(isolated_firefox_command_for_home(None).is_none());
        assert!(isolated_chromium_profile_arg_for_home(
            None,
            "google-chrome",
            "chrome",
            "chrome-vpn"
        )
        .is_none());
        let apps = default_saved_apps_for_home(None);
        for app in &apps {
            assert!(!app.command.contains("/tmp/"));
        }
    }

    #[test]
    fn test_migrate_legacy_saved_apps() {
        let home = Path::new("/home/alice");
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
        assert!(migrate_legacy_saved_apps_for_home(&mut apps, Some(home)));
        assert!(apps[0].command.contains("--new-instance --profile"));
        assert!(apps[0].command.contains("/home/alice/"));
        assert!(apps[1].command.contains("--max-time 8"));
        assert_eq!(apps[2].command, "ssh my-host");
        assert!(!migrate_legacy_saved_apps_for_home(&mut apps, Some(home)));
    }
}
