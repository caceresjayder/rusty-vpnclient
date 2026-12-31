use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use rusty_vpnclient::config::{
    ProfileConfig, DEFAULT_CGROUP, DEFAULT_FWMARK, DEFAULT_IFACE, DEFAULT_TABLE,
};
use rusty_vpnclient::ipc::{
    bind_control_socket, detach_pid_checked, is_authorized_server_uid, remove_socket_if_socket,
    send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse, PeerCred,
};
use rusty_vpnclient::net::dns::{start_dns_forwarder, DnsForwarderConfig};
use rusty_vpnclient::service::{
    is_retryable_connect_error, reconnect_backoff_secs, run_service_ipc_loop, ReconnectState,
    ServiceManager,
};
use rusty_vpnclient::systemd::render_systemd_unit;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[tokio::test]
async fn test_persistent_ipc_daemon_lifecycle() {
    let dir = TempDir::new("rusty-vpnclient-service-test");
    let sock_path = dir.path.join("control.sock");

    let my_uid = unsafe { libc::getuid() };
    let my_gid = unsafe { libc::getgid() };
    let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgr = Arc::new(ServiceManager::new(
        my_uid,
        my_gid,
        shutdown_tx.clone(),
        false,
    ));
    let srv = tokio::spawn(run_service_ipc_loop(
        listener,
        Arc::clone(&mgr),
        shutdown_rx,
    ));

    // Ping -> Pong { persistent: true }
    let pong = send_ipc_request(&sock_path, &IpcRequest::Ping)
        .await
        .unwrap();
    assert!(matches!(pong, IpcResponse::Pong { persistent: true }));

    // Initial DaemonState -> Idle
    let state_resp = send_ipc_request(&sock_path, &IpcRequest::DaemonState)
        .await
        .unwrap();
    match state_resp {
        IpcResponse::DaemonState(snap) => {
            assert!(snap.persistent);
            assert_eq!(snap.phase, ConnectionPhase::Idle);
            assert_eq!(snap.reconnect_count, 0);
        }
        other => panic!("expected DaemonState, got {other:?}"),
    }

    // SubmitOtp when idle -> Error
    let otp_resp = send_ipc_request(
        &sock_path,
        &IpcRequest::SubmitOtp {
            code: "123456".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(otp_resp, IpcResponse::Error { .. }));

    // ReconnectNow when idle -> Error (must not store permit)
    let rnow_resp = send_ipc_request(&sock_path, &IpcRequest::ReconnectNow)
        .await
        .unwrap();
    assert!(matches!(rnow_resp, IpcResponse::Error { .. }));

    // Disconnect when idle -> Ok
    let disc_resp = send_ipc_request(&sock_path, &IpcRequest::Disconnect)
        .await
        .unwrap();
    assert!(matches!(disc_resp, IpcResponse::Ok));

    // JoinCgroup, Attach, AttachScope must fail closed when daemon is Idle, and ListProcs must be empty
    let join_idle = send_ipc_request(&sock_path, &IpcRequest::JoinCgroup)
        .await
        .unwrap();
    assert!(matches!(join_idle, IpcResponse::Error { .. }));

    let attach_idle = send_ipc_request(
        &sock_path,
        &IpcRequest::Attach {
            pid: std::process::id(),
            tree: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(attach_idle, IpcResponse::Error { .. }));

    let scope_idle = send_ipc_request(
        &sock_path,
        &IpcRequest::AttachScope {
            scope_cgroup: "user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-1.scope".into(),
        },
    )
    .await
    .unwrap();
    assert!(matches!(scope_idle, IpcResponse::Error { .. }));

    let procs_idle = send_ipc_request(&sock_path, &IpcRequest::ListProcs)
        .await
        .unwrap();
    match procs_idle {
        IpcResponse::Procs { procs } => assert!(procs.is_empty()),
        other => panic!("expected empty Procs when idle, got {other:?}"),
    }

    // Status when idle -> Error
    let status_idle = send_ipc_request(&sock_path, &IpcRequest::Status)
        .await
        .unwrap();
    assert!(matches!(status_idle, IpcResponse::Error { .. }));

    // Shutdown daemon cleanly
    let shut_resp = send_ipc_request(&sock_path, &IpcRequest::Shutdown)
        .await
        .unwrap();
    assert!(matches!(shut_resp, IpcResponse::Ok));

    let _ = srv.await;
}

#[tokio::test]
async fn test_dns_forwarder_hot_config_update() {
    let handle = start_dns_forwarder(DnsForwarderConfig {
        upstreams: vec![Ipv4Addr::new(10, 0, 0, 1)],
        dns_suffix: Some("old.internal".into()),
        allow_ipv6: false,
        bind_to_iface: None,
        fwmark: None,
        fallback_on_nxdomain: false,
        fallback_bypass_mark: None,
        tailscale_dns: None,
    })
    .await
    .unwrap();

    handle
        .update_config(DnsForwarderConfig {
            upstreams: vec![],
            dns_suffix: Some("new.internal".into()),
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: false,
            fallback_bypass_mark: None,
            tailscale_dns: None,
        })
        .await;

    handle.shutdown();
}

#[tokio::test]
async fn test_concurrent_disconnect_and_cancel_auth_serialize_to_idle() {
    let dir = TempDir::new("rusty-vpnclient-race-test");
    let sock_path = dir.path.join("control.sock");

    let my_uid = unsafe { libc::getuid() };
    let my_gid = unsafe { libc::getgid() };
    let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgr = Arc::new(ServiceManager::new(
        my_uid,
        my_gid,
        shutdown_tx.clone(),
        false,
    ));
    let srv = tokio::spawn(run_service_ipc_loop(
        listener,
        Arc::clone(&mgr),
        shutdown_rx,
    ));

    let req_disc = IpcRequest::Disconnect;
    let req_cancel = IpcRequest::CancelAuth;
    let req_state = IpcRequest::DaemonState;
    let (r1, r2, r3) = tokio::join!(
        send_ipc_request(&sock_path, &req_disc),
        send_ipc_request(&sock_path, &req_cancel),
        send_ipc_request(&sock_path, &req_state),
    );
    assert!(matches!(r1.unwrap(), IpcResponse::Ok));
    assert!(matches!(r2.unwrap(), IpcResponse::Ok));
    assert!(matches!(r3.unwrap(), IpcResponse::DaemonState(_)));

    let final_state = send_ipc_request(&sock_path, &IpcRequest::DaemonState)
        .await
        .unwrap();
    match final_state {
        IpcResponse::DaemonState(snap) => assert_eq!(snap.phase, ConnectionPhase::Idle),
        other => panic!("expected DaemonState, got {other:?}"),
    }

    let _ = send_ipc_request(&sock_path, &IpcRequest::Shutdown).await;
    let _ = srv.await;
}

#[tokio::test]
async fn test_shutdown_racing_connect_and_cleanup() {
    let dir = TempDir::new("rusty-vpnclient-shutdown-race");
    let sock_path = dir.path.join("control.sock");

    let my_uid = unsafe { libc::getuid() };
    let my_gid = unsafe { libc::getgid() };
    let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgr = Arc::new(ServiceManager::new(
        my_uid,
        my_gid,
        shutdown_tx.clone(),
        false,
    ));
    let srv = tokio::spawn(run_service_ipc_loop(
        listener,
        Arc::clone(&mgr),
        shutdown_rx,
    ));

    let bad_prof = ProfileConfig {
        host: Some("127.0.0.1".into()),
        port: 1,
        username: Some("u".into()),
        ..Default::default()
    };
    let req_conn = IpcRequest::Connect {
        profile_name: "race".into(),
        profile: Box::new(bad_prof),
        password: Some("pw".into()),
        otp: None,
        cookie: None,
        wg_private_key: None,
        wg_preshared_key: None,
        auto_reconnect: false,
    };
    let req_clean = IpcRequest::Cleanup {
        iface: "unmanaged0".into(),
        cgroup: "unmanaged-cg".into(),
        table: 300,
        fwmark: 0x1234,
    };
    let req_shut = IpcRequest::Shutdown;
    let (r_conn, r_clean, r_shut) = tokio::join!(
        send_ipc_request(&sock_path, &req_conn),
        send_ipc_request(&sock_path, &req_clean),
        send_ipc_request(&sock_path, &req_shut),
    );
    assert!(matches!(r_shut.unwrap(), IpcResponse::Ok));
    // Connect/Cleanup either return Error (shutting down / rejected) or Ok, never hang.
    let _ = r_conn;
    let _ = r_clean;

    let _ = tokio::time::timeout(Duration::from_secs(3), srv)
        .await
        .expect("server must shut down promptly without deadlock");
}

#[test]
fn test_retry_policy_backoff_and_systemd_unit() {
    assert!(!is_retryable_connect_error(
        "FortiGate authentication rejected (ret=0): invalid credentials"
    ));
    assert!(is_retryable_connect_error("TCP connect timed out"));
    assert!(is_retryable_connect_error(
        "WireGuard UDP send error: Message too long (os error 90)"
    ));
    assert!(is_retryable_connect_error(
        "GlobalProtect keepalive timed out (no gateway traffic for 35s)"
    ));
    assert!(is_retryable_connect_error(
        "Host route to VPN gateway changed (now dev=surfshark_wg)"
    ));
    assert!(is_retryable_connect_error(
        "FortiGate keepalive control queue saturated"
    ));
    assert_eq!(reconnect_backoff_secs(1), 2);
    assert_eq!(reconnect_backoff_secs(5), 30);

    let mut st = ReconnectState::default();
    let t0 = std::time::Instant::now();
    st.mark_connected(t0);
    assert_eq!(
        st.next_delay_after_drop(t0 + Duration::from_secs(5), false),
        (1, 2)
    );
    st.mark_connected(t0 + Duration::from_secs(6));
    assert_eq!(
        st.next_delay_after_drop(t0 + Duration::from_secs(10), false),
        (2, 4)
    );
    st.mark_connected(t0 + Duration::from_secs(12));
    assert_eq!(
        st.next_delay_after_drop(t0 + Duration::from_secs(80), false),
        (1, 2)
    );

    let unit = render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/run/rusty-vpnclient/control.sock",
    )
    .unwrap();
    assert!(unit.contains("ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000 --allowed-gid 1000 --socket /run/rusty-vpnclient/control.sock"));
    assert!(unit.contains("KillMode=process"));
    assert!(unit.contains("LimitNOFILE=65536"));
    assert!(unit.contains("RuntimeDirectoryPreserve=yes"));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("RestrictNamespaces=yes"));
    assert!(unit.contains("RestrictRealtime=yes"));
    assert!(unit.contains("AmbientCapabilities=\n"));
    assert!(unit.contains("SystemCallFilter=@system-service"));

    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient\nExecStart=/bin/sh"),
        1000,
        1000,
        "/run/rusty-vpnclient/control.sock",
    )
    .is_err());
    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/etc/control.sock",
    )
    .is_err());
    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/run/$X/control.sock",
    )
    .is_err());
    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/run/./rusty-vpnclient/control.sock",
    )
    .is_err());
    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/home/alice/control.sock",
    )
    .is_err());
    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/run/user/1000/control.sock",
    )
    .is_err());
    assert!(render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/run/user/1000/rusty-vpnclient/control.sock",
    )
    .is_ok());
}

#[tokio::test]
async fn test_cleanup_ipc_rejects_invalid_and_unmanaged_inputs() {
    let dir = TempDir::new("rusty-vpnclient-cleanup-sec-test");
    let sock_path = dir.path.join("control.sock");

    let my_uid = unsafe { libc::getuid() };
    let my_gid = unsafe { libc::getgid() };
    let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mgr = Arc::new(ServiceManager::new(
        my_uid,
        my_gid,
        shutdown_tx.clone(),
        false,
    ));
    let srv = tokio::spawn(run_service_ipc_loop(
        listener,
        Arc::clone(&mgr),
        shutdown_rx,
    ));

    let bad_cases = [
        (DEFAULT_IFACE, DEFAULT_CGROUP, 254, DEFAULT_FWMARK),
        (DEFAULT_IFACE, DEFAULT_CGROUP, 255, DEFAULT_FWMARK),
        (DEFAULT_IFACE, DEFAULT_CGROUP, 0, DEFAULT_FWMARK),
        (DEFAULT_IFACE, DEFAULT_CGROUP, DEFAULT_TABLE, 0),
        (DEFAULT_IFACE, DEFAULT_CGROUP, DEFAULT_TABLE, 0x0008_0000),
        (DEFAULT_IFACE, DEFAULT_CGROUP, DEFAULT_TABLE, 0x0004_93e0),
        ("-bad", DEFAULT_CGROUP, DEFAULT_TABLE, DEFAULT_FWMARK),
        ("lo", DEFAULT_CGROUP, DEFAULT_TABLE, DEFAULT_FWMARK),
        ("../bad", DEFAULT_CGROUP, DEFAULT_TABLE, DEFAULT_FWMARK),
        (DEFAULT_IFACE, "system.slice", DEFAULT_TABLE, DEFAULT_FWMARK),
        (DEFAULT_IFACE, "../bad", DEFAULT_TABLE, DEFAULT_FWMARK),
    ];

    for (iface, cgroup, table, fwmark) in bad_cases {
        let resp = send_ipc_request(
            &sock_path,
            &IpcRequest::Cleanup {
                iface: iface.into(),
                cgroup: cgroup.into(),
                table,
                fwmark,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(resp, IpcResponse::Error { .. }),
            "expected error for Cleanup({iface}, {cgroup}, {table}, 0x{fwmark:x}), got {resp:?}"
        );
    }

    if my_uid != 0 {
        // Non-root must also reject unmanaged cgroups, unmanaged rvpn* ifaces, unmanaged tables,
        // and unmanaged fwmarks even when syntactically valid.
        let unmanaged_cases = [
            (
                DEFAULT_IFACE,
                "foreign-app",
                DEFAULT_TABLE,
                DEFAULT_FWMARK,
                "cgroup",
            ),
            (
                "rvpn99",
                DEFAULT_CGROUP,
                DEFAULT_TABLE,
                DEFAULT_FWMARK,
                "interface",
            ),
            (
                DEFAULT_IFACE,
                DEFAULT_CGROUP,
                221,
                DEFAULT_FWMARK,
                "routing table",
            ),
            (
                DEFAULT_IFACE,
                DEFAULT_CGROUP,
                DEFAULT_TABLE,
                0x9999,
                "fwmark",
            ),
        ];
        for (iface, cgroup, table, fwmark, label) in unmanaged_cases {
            let resp = send_ipc_request(
                &sock_path,
                &IpcRequest::Cleanup {
                    iface: iface.into(),
                    cgroup: cgroup.into(),
                    table,
                    fwmark,
                },
            )
            .await
            .unwrap();
            match resp {
                IpcResponse::Error { message } => {
                    assert!(
                        message.contains("not managed by rusty-vpnclient")
                            && message.contains(label),
                        "unexpected error for unmanaged {label}: {message}"
                    );
                }
                other => panic!("expected Error for unmanaged {label}, got {other:?}"),
            }
        }

        // Invalid Connect must NOT register managed_* entries.
        let invalid_connect = IpcRequest::Connect {
            profile_name: "bad".into(),
            profile: Box::new(ProfileConfig {
                host: Some("vpn.example.com".into()),
                port: 0,
                iface: "rvpn77".into(),
                cgroup: "evil-cg".into(),
                table: 333,
                fwmark: 0x7777,
                ..Default::default()
            }),
            password: Some("secret".into()),
            otp: None,
            cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            auto_reconnect: false,
        };
        let conn_resp = send_ipc_request(&sock_path, &invalid_connect)
            .await
            .unwrap();
        assert!(matches!(conn_resp, IpcResponse::Error { .. }));

        let cleanup_evil = send_ipc_request(
            &sock_path,
            &IpcRequest::Cleanup {
                iface: "rvpn77".into(),
                cgroup: "evil-cg".into(),
                table: 333,
                fwmark: 0x7777,
            },
        )
        .await
        .unwrap();
        assert!(matches!(cleanup_evil, IpcResponse::Error { .. }));

        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            let non_tun = entries.flatten().find_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name == "lo" || e.path().join("tun_flags").exists() {
                    None
                } else if rusty_vpnclient::config::validate_iface_name(&name).is_ok() {
                    Some(name)
                } else {
                    None
                }
            });
            if let Some(foreign_iface) = non_tun {
                let resp = send_ipc_request(
                    &sock_path,
                    &IpcRequest::Cleanup {
                        iface: foreign_iface.clone(),
                        cgroup: DEFAULT_CGROUP.into(),
                        table: DEFAULT_TABLE,
                        fwmark: DEFAULT_FWMARK,
                    },
                )
                .await
                .unwrap();
                match resp {
                    IpcResponse::Error { message } => {
                        assert!(
                            message.contains("not managed by rusty-vpnclient"),
                            "unexpected error for {foreign_iface}: {message}"
                        );
                    }
                    other => panic!("expected Error for {foreign_iface}, got {other:?}"),
                }
            }
        }
    }

    let _ = send_ipc_request(&sock_path, &IpcRequest::Shutdown).await;
    let _ = srv.await;
}

#[test]
fn test_detach_rejects_pid_outside_vpn_cgroup() {
    let my_pid = std::process::id();
    let my_uid = unsafe { libc::getuid() };
    let my_gid = unsafe { libc::getgid() };
    let cred = PeerCred {
        pid: my_pid,
        uid: my_uid,
        gid: my_gid,
    };
    let fake_vpn_cg = format!("rusty-vpnclient-nonexistent-cg-{}", my_pid);
    let resp = detach_pid_checked(
        &fake_vpn_cg,
        None,
        cred,
        my_pid,
        false,
        "",
        None,
        my_uid,
        true,
    );
    match resp {
        IpcResponse::Error { message } => {
            assert!(
                message.contains("not inside VPN cgroup"),
                "unexpected error message: {message}"
            );
        }
        other => panic!("expected Error detaching PID outside VPN cgroup, got {other:?}"),
    }

    let resp_ino = detach_pid_checked(
        &fake_vpn_cg,
        Some(12345),
        cred,
        my_pid,
        false,
        "",
        None,
        my_uid,
        true,
    );
    match resp_ino {
        IpcResponse::Error { message } => {
            assert!(
                !message.contains("not inside VPN cgroup"),
                "expected inode check before membership check, got: {message}"
            );
        }
        other => panic!("expected Error from cgroup_ino check, got {other:?}"),
    }
}

#[tokio::test]
async fn test_bind_control_socket_preserves_parent_mode_and_refuses_non_socket() {
    let dir = TempDir::new("rusty-vpnclient-sock-sec");
    fs::set_permissions(&dir.path, fs::Permissions::from_mode(0o700)).unwrap();

    // Non-socket regular file must be refused and left intact.
    let regular = dir.path.join("not-a-socket");
    fs::write(&regular, b"keep-me").unwrap();
    assert!(
        bind_control_socket(&regular, unsafe { libc::getuid() }, unsafe {
            libc::getgid()
        })
        .is_err()
    );
    assert!(regular.exists());
    assert_eq!(fs::read(&regular).unwrap(), b"keep-me");
    assert!(remove_socket_if_socket(&regular).is_err());
    assert!(regular.exists());

    // Symlink must be refused and left intact.
    let link = dir.path.join("link-sock");
    std::os::unix::fs::symlink(&regular, &link).unwrap();
    assert!(
        bind_control_socket(&link, unsafe { libc::getuid() }, unsafe { libc::getgid() }).is_err()
    );
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(regular.exists());

    // Symlinked parent directory must be refused.
    let real_parent = dir.path.join("real");
    fs::create_dir(&real_parent).unwrap();
    let sym_parent = dir.path.join("symparent");
    std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
    assert!(bind_control_socket(
        &sym_parent.join("control.sock"),
        unsafe { libc::getuid() },
        unsafe { libc::getgid() }
    )
    .is_err());

    // Valid socket bind creates 0600 socket without widening 0700 parent dir.
    let sock_path = dir.path.join("control.sock");
    let listener = bind_control_socket(&sock_path, unsafe { libc::getuid() }, unsafe {
        libc::getgid()
    })
    .unwrap();
    assert_eq!(
        fs::metadata(&dir.path).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(listener);
    remove_socket_if_socket(&sock_path).unwrap();
    assert!(!sock_path.exists());
}

#[test]
fn test_client_server_peer_cred_policy_and_ipc_redaction() {
    assert!(is_authorized_server_uid(0, 1000));
    assert!(is_authorized_server_uid(1000, 1000));
    assert!(!is_authorized_server_uid(1001, 1000));

    // Verify UnixStream roundtrip succeeds for same-UID pair.
    let (a, b) = StdUnixStream::pair().unwrap();
    drop(b);
    let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    use std::os::fd::AsRawFd;
    let rc = unsafe {
        libc::getsockopt(
            a.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut ucred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    assert_eq!(rc, 0);
    assert!(is_authorized_server_uid(ucred.uid, unsafe {
        libc::geteuid()
    }));

    let req = IpcRequest::Connect {
        profile_name: "corp".into(),
        profile: Box::new(ProfileConfig::default()),
        password: Some("my-secret-pw".into()),
        otp: Some("654321".into()),
        cookie: Some("tok-secret".into()),
        wg_private_key: Some("priv-secret".into()),
        wg_preshared_key: Some("psk-secret".into()),
        auto_reconnect: true,
    };
    let dbg = format!("{req:?}");
    for s in [
        "my-secret-pw",
        "654321",
        "tok-secret",
        "priv-secret",
        "psk-secret",
    ] {
        assert!(!dbg.contains(s), "IpcRequest Debug leaked {s}");
    }
    assert!(dbg.contains("[REDACTED]"));
}
