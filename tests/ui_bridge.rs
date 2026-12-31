use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusty_vpnclient::config::{
    load_config, save_config, AppConfig, ProfileConfig, SavedApp, VpnProvider,
};
use rusty_vpnclient::daemon::{UiBridgeEvent, UiBridgeInbound};
use rusty_vpnclient::providers::tls::extract_untrusted_cert_fingerprint;
use rusty_vpnclient::secret::SecretString;
use rusty_vpnclient::ui::apps::split_command_line;
use rusty_vpnclient::ui::common::{
    is_allowed_release_url, read_file_capped_nofollow, validate_ipc_socket_path,
};
use rusty_vpnclient::ui::controller::{
    build_pkexec_up_args, spawn_controller, SecretAction, UiCommand, UiEvent,
};
use rusty_vpnclient::ui::desktop::{
    install_desktop_entry_for, render_desktop_entry, uninstall_desktop_entry_for,
};
use rusty_vpnclient::ui::tray::lock::acquire_single_instance_lock_in;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "rusty-vpnclient-{prefix}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn test_ui_bridge_json_roundtrips() {
    let inbound_cases = vec![
        UiBridgeInbound::Credentials {
            password: Some("p@ss&word".into()),
            otp: None,
            cookie: None,
            wg_private_key: Some("priv-secret".into()),
            wg_preshared_key: None,
        },
        UiBridgeInbound::Otp {
            code: "123456".into(),
        },
        UiBridgeInbound::Cancel,
    ];

    for msg in inbound_cases {
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: UiBridgeInbound = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, msg);
    }

    let event_cases = vec![
        UiBridgeEvent::Connecting {
            gateway: "vpn.corp.com:10443".into(),
        },
        UiBridgeEvent::OtpRequired {
            prompt: "Enter OTP".into(),
            tokeninfo: "alice@corp.com".into(),
        },
        UiBridgeEvent::CertUntrusted {
            fingerprint: "aa".repeat(32),
            message: "untrusted".into(),
        },
        UiBridgeEvent::Connected {
            profile_name: "corp".into(),
            provider: "FortiGate".into(),
            gateway: "vpn.corp.com:10443".into(),
            iface: "rvpn0".into(),
            local_ip: "10.212.134.10".into(),
            peer_ip: "10.212.134.1".into(),
            mtu: 1354,
            dns_servers: vec!["172.16.1.38".into()],
            dns_port: 53531,
            cgroup: "rusty-vpnclient".into(),
            mode: "full-tunnel".into(),
            route_all_host: false,
            mapped_cidrs: vec!["10.10.0.0/16".into()],
        },
        UiBridgeEvent::Error {
            message: "bad creds".into(),
        },
        UiBridgeEvent::Disconnected {
            reason: "clean exit".into(),
        },
    ];

    for ev in event_cases {
        let json = serde_json::to_string(&ev).unwrap();
        let parsed: UiBridgeEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, ev);
    }
}

#[test]
fn test_save_config_never_writes_passwords_and_persists_apps() {
    let dir = TempDirGuard::new("ui-bridge-config");
    let path = dir.0.join("config.toml");

    let prof = ProfileConfig {
        provider: VpnProvider::GlobalProtect,
        host: Some("vpn.corp.com".into()),
        port: 10443,
        username: Some("alice".into()),
        password: Some("do-not-save-me".into()),
        trusted_cert: Some("ab".repeat(32)),
        route_all_host: true,
        mapped_cidrs: vec!["10.10.0.0/16".into()],
        ..Default::default()
    };

    let mut profiles = HashMap::new();
    profiles.insert("corp".into(), prof);

    let cfg = AppConfig {
        default_profile: Some("corp".into()),
        profiles,
        saved_apps: vec![SavedApp {
            name: "Firefox VPN".into(),
            command: "firefox --no-remote -P vpn".into(),
        }],
        ..Default::default()
    };

    save_config(&path, &cfg).unwrap();
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("do-not-save-me"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let reloaded = load_config(&path).unwrap();
    assert_eq!(reloaded.saved_apps.len(), 1);
    assert_eq!(reloaded.saved_apps[0].name, "Firefox VPN");
    assert_eq!(
        reloaded.profiles["corp"].provider,
        VpnProvider::GlobalProtect
    );
    assert!(reloaded.profiles["corp"].route_all_host);
    assert_eq!(reloaded.profiles["corp"].mapped_cidrs, vec!["10.10.0.0/16"]);
    assert!(reloaded.profiles["corp"].password.is_none());
}

#[test]
fn test_tls_fingerprint_extraction_and_command_splitting() {
    let fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let err =
        format!("gateway TLS certificate verification failed; retry with --trusted-cert {fp}");
    assert_eq!(
        extract_untrusted_cert_fingerprint(&err).as_deref(),
        Some(fp)
    );

    let argv = split_command_line(r#"google-chrome --user-data-dir="/tmp/my chrome" --incognito"#)
        .unwrap();
    assert_eq!(
        argv,
        vec![
            "google-chrome",
            "--user-data-dir=/tmp/my chrome",
            "--incognito"
        ]
    );
}

#[test]
fn test_pkexec_args_and_security_validators() {
    let exe = Path::new("/usr/local/bin/rusty-vpnclient");
    let prof = ProfileConfig {
        host: Some("vpn.corp.com".into()),
        port: 443,
        username: Some("alice".into()),
        bypass_tailscale: false,
        ..Default::default()
    };
    let args = build_pkexec_up_args(exe, &prof);
    assert!(args.contains(&"--no-bypass-tailscale".to_string()));
    assert!(!args.contains(&"--bypass-tailscale".to_string()));

    assert!(validate_ipc_socket_path(Path::new("/run/rusty-vpnclient/control.sock")).is_ok());
    assert!(validate_ipc_socket_path(Path::new("/run/../tmp/bad.sock")).is_err());

    assert!(is_allowed_release_url(
        "https://github.com/caceresjayder/rusty-vpnclient/releases/tag/v0.2.0"
    ));
    assert!(!is_allowed_release_url("https://evil.example/release"));

    assert!(render_desktop_entry(Path::new("/opt/bad\nExec=sh")).is_err());
    let rendered = render_desktop_entry(Path::new("/opt/a$b/100%/rusty-vpnclient")).unwrap();
    assert!(rendered.contains("100%%"));
    assert!(rendered.contains("\\\\$"));

    let tmp = TempDirGuard::new("ui-bridge-file-cap");
    let small = tmp.0.join("small.conf");
    fs::write(&small, "[Interface]\n").unwrap();
    assert!(read_file_capped_nofollow(&small, 1024).is_ok());
    let big = tmp.0.join("big.conf");
    fs::write(&big, vec![b'x'; 2048]).unwrap();
    assert!(read_file_capped_nofollow(&big, 1024).is_err());

    let home = TempDirGuard::new("ui-bridge-home");
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let (desktop, icon) = install_desktop_entry_for(&home.0, uid, gid, exe).unwrap();
    assert!(desktop.exists() && icon.exists());
    assert!(uninstall_desktop_entry_for(&home.0).unwrap());

    let lock_dir = TempDirGuard::new("ui-bridge-lock");
    fs::set_permissions(&lock_dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    let dirfd = rusty_vpnclient::ui::common::open_dir_nofollow(&lock_dir.0).unwrap();
    let _g = acquire_single_instance_lock_in(&dirfd, "tray.lock")
        .unwrap()
        .unwrap();
    assert!(acquire_single_instance_lock_in(&dirfd, "tray.lock")
        .unwrap()
        .is_none());
}

#[test]
fn test_serialized_controller_command_ordering() {
    let dir = TempDirGuard::new("ui-bridge-actor");
    let cfg_path = dir.0.join("config.toml");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let (handle, ev_rx) = spawn_controller(rt.handle().clone(), eframe::egui::Context::default());
    handle.send(UiCommand::LoadInitial {
        config_path: cfg_path.clone(),
    });

    let p1 = ProfileConfig {
        host: Some("first.example.com".into()),
        port: 443,
        username: Some("alice".into()),
        ..Default::default()
    };
    let p2 = ProfileConfig {
        host: Some("second.example.com".into()),
        port: 8443,
        username: Some("bob".into()),
        ..Default::default()
    };

    handle.send(UiCommand::SaveProfile {
        name: "work".into(),
        profile: p1,
        password_action: SecretAction::KeepExisting,
        wg_private_key_action: SecretAction::KeepExisting,
        wg_preshared_key_action: SecretAction::KeepExisting,
        set_default: true,
    });
    handle.send(UiCommand::SaveProfile {
        name: "work".into(),
        profile: p2,
        password_action: SecretAction::KeepExisting,
        wg_private_key_action: SecretAction::KeepExisting,
        wg_preshared_key_action: SecretAction::KeepExisting,
        set_default: true,
    });
    // Also queue a Connect with port 0 check (must fail cleanly after SaveProfile) + DeleteProfile
    handle.send(UiCommand::Connect {
        profile_name: "work".into(),
        profile: ProfileConfig {
            host: Some("bad.example.com".into()),
            port: 0,
            ..Default::default()
        },
        override_password: Some(SecretString::from("never-logged")),
        override_wg_private_key: None,
        override_wg_preshared_key: None,
    });

    let mut saved_hosts = Vec::new();
    let mut saw_port_error = false;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline && (saved_hosts.len() < 2 || !saw_port_error) {
        if let Ok(ev) = ev_rx.recv_timeout(std::time::Duration::from_millis(200)) {
            match ev {
                UiEvent::ProfileSaved { profile, .. } => {
                    saved_hosts.push(profile.host.unwrap_or_default());
                }
                UiEvent::Notice {
                    is_error: true,
                    text,
                } if text.contains("port") || text.contains("Port") => {
                    saw_port_error = true;
                }
                _ => {}
            }
        }
    }

    assert_eq!(saved_hosts, vec!["first.example.com", "second.example.com"]);
    assert!(saw_port_error);
    let persisted = load_config(&cfg_path).unwrap();
    assert_eq!(
        persisted.profiles["work"].host.as_deref(),
        Some("second.example.com")
    );
    assert_eq!(persisted.profiles["work"].port, 8443);

    handle.send(UiCommand::DeleteProfile {
        name: "work".into(),
    });
    let mut saw_deleted = false;
    let del_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < del_deadline && !saw_deleted {
        if let Ok(UiEvent::ProfileDeleted { name, .. }) =
            ev_rx.recv_timeout(std::time::Duration::from_millis(200))
        {
            if name == "work" {
                saw_deleted = true;
            }
        }
    }
    assert!(saw_deleted);
    let after_del = load_config(&cfg_path).unwrap();
    assert!(!after_del.profiles.contains_key("work"));

    rt.shutdown_timeout(std::time::Duration::from_secs(1));
}
