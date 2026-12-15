use std::collections::HashMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rusty_vpnclient::config::{
    load_config, save_config, AppConfig, ProfileConfig, SavedApp, VpnProvider,
};
use rusty_vpnclient::daemon::{UiBridgeEvent, UiBridgeInbound};
use rusty_vpnclient::providers::tls::extract_untrusted_cert_fingerprint;
use rusty_vpnclient::ui::apps::split_command_line;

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
    let dir = std::env::temp_dir().join(format!(
        "rusty-vpnclient-ui-bridge-test-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");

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
    };

    save_config(&path, &cfg).unwrap();
    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.contains("do-not-save-me"));
    #[cfg(unix)]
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

    let _ = fs::remove_dir_all(&dir);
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
