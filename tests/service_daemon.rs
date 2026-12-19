use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use tokio::sync::watch;

use rusty_vpnclient::ipc::{
    bind_control_socket, send_ipc_request, ConnectionPhase, IpcRequest, IpcResponse,
};
use rusty_vpnclient::net::dns::{start_dns_forwarder, DnsForwarderConfig};
use rusty_vpnclient::service::{
    is_retryable_connect_error, reconnect_backoff_secs, run_service_ipc_loop, ServiceManager,
};
use rusty_vpnclient::systemd::render_systemd_unit;

#[tokio::test]
async fn test_persistent_ipc_daemon_lifecycle() {
    let dir = std::env::temp_dir().join(format!(
        "rusty-vpnclient-service-test-{}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("control.sock");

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

    // Shutdown daemon cleanly
    let shut_resp = send_ipc_request(&sock_path, &IpcRequest::Shutdown)
        .await
        .unwrap();
    assert!(matches!(shut_resp, IpcResponse::Ok));

    let _ = srv.await;
    let _ = fs::remove_dir_all(&dir);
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
    let dir =
        std::env::temp_dir().join(format!("rusty-vpnclient-race-test-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("control.sock");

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

    let (r1, r2, r3) = tokio::join!(
        send_ipc_request(&sock_path, &IpcRequest::Disconnect),
        send_ipc_request(&sock_path, &IpcRequest::CancelAuth),
        send_ipc_request(&sock_path, &IpcRequest::DaemonState),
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
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_retry_policy_and_systemd_unit() {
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

    let unit = render_systemd_unit(
        Path::new("/usr/local/bin/rusty-vpnclient"),
        1000,
        1000,
        "/run/rusty-vpnclient/control.sock",
    );
    assert!(unit.contains("ExecStart=/usr/local/bin/rusty-vpnclient daemon --allowed-uid 1000 --allowed-gid 1000 --socket /run/rusty-vpnclient/control.sock"));
    assert!(unit.contains("KillMode=process"));
    assert!(unit.contains("LimitNOFILE=65536"));
    assert!(unit.contains("RuntimeDirectoryPreserve=yes"));
    assert!(unit.contains("Restart=on-failure"));
}

#[tokio::test]
async fn test_cleanup_ipc_rejects_invalid_and_unmanaged_inputs() {
    let dir = std::env::temp_dir().join(format!(
        "rusty-vpnclient-cleanup-sec-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let sock_path = dir.join("control.sock");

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
        ("rvpn0", "rusty-vpnclient", 254, 0x5650),
        ("rvpn0", "rusty-vpnclient", 255, 0x5650),
        ("rvpn0", "rusty-vpnclient", 0, 0x5650),
        ("rvpn0", "rusty-vpnclient", 220, 0),
        ("rvpn0", "rusty-vpnclient", 220, 0x0008_0000),
        ("rvpn0", "rusty-vpnclient", 220, 0x0004_93e0),
        ("-bad", "rusty-vpnclient", 220, 0x5650),
        ("lo", "rusty-vpnclient", 220, 0x5650),
        ("../bad", "rusty-vpnclient", 220, 0x5650),
        ("rvpn0", "system.slice", 220, 0x5650),
        ("rvpn0", "../bad", 220, 0x5650),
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
                        cgroup: "rusty-vpnclient".into(),
                        table: 220,
                        fwmark: 0x5650,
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
    let _ = fs::remove_dir_all(&dir);
}
