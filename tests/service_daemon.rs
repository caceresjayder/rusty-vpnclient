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
        })
        .await;

    handle.shutdown();
}

#[test]
fn test_retry_policy_and_systemd_unit() {
    assert!(!is_retryable_connect_error(
        "FortiGate authentication rejected (ret=0): invalid credentials"
    ));
    assert!(is_retryable_connect_error("TCP connect timed out"));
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
    assert!(unit.contains("Restart=on-failure"));
}
