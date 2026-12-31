pub mod cgroup_auth;
pub mod protocol;
pub mod server;
pub mod transport;

use std::path::PathBuf;

pub use cgroup_auth::{
    attach_pid_checked, attach_scope_checked, detach_pid_checked, is_pid_in_vpn_cgroup,
    join_cgroup_checked, sanitize_detach_target_for_peer, validate_attachable_scope,
};
pub use protocol::{
    format_mode_label, ConnectionPhase, DaemonMetrics, DaemonStateSnapshot, IpcRequest,
    IpcResponse, IpcServerContext, PeerCred, StatusInfo, IPC_IO_TIMEOUT, IPC_UNAUTH_WRITE_TIMEOUT,
    MAX_CONCURRENT_IPC_CLIENTS, MAX_IPC_REQUEST_BYTES, MAX_IPC_RESPONSE_BYTES,
};
pub use server::{run_ipc_server, run_unix_ipc_loop};
pub use transport::{
    bind_control_socket, get_peer_cred, is_authorized_server_uid, read_ipc_request_line,
    read_ipc_response_line, remove_socket_if_socket, send_ipc_request, verify_server_peer_cred,
    write_ipc_response, write_ipc_response_with_timeout,
};

pub fn default_socket_path_buf(s: &str) -> PathBuf {
    PathBuf::from(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixStream;
    use tokio::sync::watch;

    use crate::config::{ProfileConfig, DEFAULT_MTU};
    use crate::net::cgroup::ProcInfo;

    fn test_ctx(allowed_uid: u32, shutdown_tx: watch::Sender<bool>) -> IpcServerContext {
        IpcServerContext {
            profile_name: "work".into(),
            provider: "FortiGate".into(),
            cgroup: "rusty-vpnclient".into(),
            cgroup_ino: None,
            allowed_uid,
            fallback_cgroup: None,
            gateway: "vpn.test:443".into(),
            iface: "rvpn0".into(),
            local_ip: "10.212.134.10".into(),
            peer_ip: "10.212.134.1".into(),
            mtu: DEFAULT_MTU,
            dns_servers: vec!["172.16.1.38".into()],
            dns_port: 53531,
            mode: "full-tunnel".into(),
            route_all_host: false,
            mapped_cidrs: vec![],
            dns_capture: "resolv".into(),
            split_tunnel: false,
            allow_ipv6: false,
            metrics: Arc::new(DaemonMetrics::default()),
            shutdown_tx,
            allow_cgroup_ops: false,
        }
    }

    #[tokio::test]
    async fn test_ipc_roundtrip_and_so_peercred_auth() {
        let dir =
            std::env::temp_dir().join(format!("rusty-vpnclient-ipc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = test_ctx(my_uid, shutdown_tx);
        ctx.metrics.tx_bytes.store(1234, Ordering::Relaxed);

        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        let resp = send_ipc_request(&sock_path, &IpcRequest::Status)
            .await
            .unwrap();
        match resp {
            IpcResponse::Status(s) => {
                assert_eq!(s.local_ip, "10.212.134.10");
                assert_eq!(s.tx_bytes, 1234);
                assert_eq!(s.mtu, DEFAULT_MTU);
            }
            other => panic!("expected Status, got {other:?}"),
        }

        let resp_join = send_ipc_request(&sock_path, &IpcRequest::JoinCgroup)
            .await
            .unwrap();
        assert!(matches!(resp_join, IpcResponse::Ok));

        let resp_procs = send_ipc_request(&sock_path, &IpcRequest::ListProcs)
            .await
            .unwrap();
        assert!(matches!(resp_procs, IpcResponse::Procs { .. }));

        let resp_down = send_ipc_request(&sock_path, &IpcRequest::Shutdown)
            .await
            .unwrap();
        assert!(matches!(resp_down, IpcResponse::Ok));

        let _ = srv.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_ipc_rejects_unauthorized_uid() {
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-ipc-auth-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = test_ctx(my_uid.wrapping_add(1), shutdown_tx.clone());
        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        if my_uid != 0 {
            let resp = send_ipc_request(&sock_path, &IpcRequest::Status)
                .await
                .unwrap();
            match resp {
                IpcResponse::Error { message } => assert!(message.contains("permission denied")),
                other => panic!("expected Error, got {other:?}"),
            }
        }

        let _ = shutdown_tx.send(true);
        let _ = srv.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ipc_request_debug_redacts_secrets_and_zeroizes() {
        use zeroize::Zeroize;

        let mut req = IpcRequest::Connect {
            profile_name: "work".into(),
            profile: Box::new(ProfileConfig::default()),
            password: Some("super-secret-pass".into()),
            otp: Some("987654".into()),
            cookie: Some("session-cookie-val".into()),
            wg_private_key: Some("wg-priv-secret".into()),
            wg_preshared_key: Some("wg-psk-secret".into()),
            auto_reconnect: true,
        };
        let dbg = format!("{req:?}");
        for leak in [
            "super-secret-pass",
            "987654",
            "session-cookie-val",
            "wg-priv-secret",
            "wg-psk-secret",
        ] {
            assert!(!dbg.contains(leak), "Debug leaked {leak}: {dbg}");
        }
        assert!(dbg.contains("[REDACTED]"));

        req.zeroize();
        if let IpcRequest::Connect {
            password,
            otp,
            cookie,
            wg_private_key,
            wg_preshared_key,
            ..
        } = &req
        {
            for field in [password, otp, cookie, wg_private_key, wg_preshared_key] {
                assert_eq!(field.as_deref(), Some(""));
            }
        } else {
            panic!("expected Connect variant");
        }

        let mut otp_req = IpcRequest::SubmitOtp {
            code: "112233".into(),
        };
        let otp_dbg = format!("{otp_req:?}");
        assert!(!otp_dbg.contains("112233"));
        assert!(otp_dbg.contains("[REDACTED]"));
        otp_req.zeroize();
        if let IpcRequest::SubmitOtp { code } = &otp_req {
            assert!(code.is_empty());
        }
    }

    #[test]
    fn test_ipc_response_procs_roundtrip() {
        let resp = IpcResponse::Procs {
            procs: vec![ProcInfo {
                pid: 4242,
                comm: "curl".into(),
                cmdline: "curl https://ifconfig.me".into(),
            }],
        };
        let json = serde_json::to_string(&resp).unwrap();
        let back: IpcResponse = serde_json::from_str(&json).unwrap();
        match back {
            IpcResponse::Procs { procs } => {
                assert_eq!(procs.len(), 1);
                assert_eq!(procs[0].pid, 4242);
                assert_eq!(procs[0].comm, "curl");
            }
            other => panic!("expected Procs, got {other:?}"),
        }
    }

    #[test]
    fn test_attach_scope_validation_and_request_roundtrip() {
        let req = IpcRequest::AttachScope {
            scope_cgroup: "user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-123.scope".into(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: IpcRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(parsed, IpcRequest::AttachScope { .. }));

        assert!(validate_attachable_scope(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/snap.firefox.firefox-123.scope",
            1000
        )
        .is_ok());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-org.mozilla.firefox-456.scope",
            1000
        )
        .is_ok());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-677702.scope",
            1000
        )
        .is_ok());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-677702.scope",
            1001
        )
        .is_err());

        assert!(validate_attachable_scope("system.slice/foo.scope", 1000).is_err());
        assert!(
            validate_attachable_scope("user.slice/user-1000.slice/session-2.scope", 1000).is_err()
        );
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/init.scope",
            1000
        )
        .is_err());
        assert!(
            validate_attachable_scope("user.slice/user-0.slice/snap.foo.bar.scope", 1000).is_err()
        );
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/user@1000.service/app.slice/rusty-vpnclient-tray.service",
            1000
        )
        .is_err());
        assert!(validate_attachable_scope(
            "user.slice/user-1000.slice/../snap.firefox.firefox-1.scope",
            1000
        )
        .is_err());

        assert_eq!(
            sanitize_detach_target_for_peer(
                "/user.slice/user-1000.slice/session-3.scope",
                "rusty-vpnclient",
                1000
            ),
            Some("user.slice/user-1000.slice/session-3.scope")
        );
        assert_eq!(
            sanitize_detach_target_for_peer("rusty-vpnclient", "rusty-vpnclient", 1000),
            None
        );
        assert_eq!(
            sanitize_detach_target_for_peer(
                "user.slice/user-1000.slice/user@1000.service/app.slice/rusty-vpnclient-tray.service",
                "rusty-vpnclient",
                1000
            ),
            None
        );
        assert_eq!(
            sanitize_detach_target_for_peer(
                "user.slice/user-0.slice/session-1.scope",
                "rusty-vpnclient",
                1000
            ),
            None
        );
    }

    #[tokio::test]
    async fn test_ipc_rejects_oversized_request_and_stays_healthy() {
        let dir = std::env::temp_dir().join(format!(
            "rusty-vpnclient-ipc-oversize-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("control.sock");

        let my_uid = unsafe { libc::getuid() };
        let my_gid = unsafe { libc::getgid() };
        let listener = bind_control_socket(&sock_path, my_uid, my_gid).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = test_ctx(my_uid, shutdown_tx);
        let srv = tokio::spawn(run_ipc_server(listener, ctx, shutdown_rx));

        let stream = UnixStream::connect(&sock_path).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut payload = vec![b'A'; MAX_IPC_REQUEST_BYTES + 128];
        payload.push(b'\n');
        let _ = write_half.write_all(&payload).await;
        let _ = write_half.flush().await;
        let _ = write_half.shutdown().await;

        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).await.unwrap();
        assert!(n > 0);
        let resp: IpcResponse = serde_json::from_str(&resp_line).unwrap();
        match resp {
            IpcResponse::Error { message } => assert!(message.contains("exceeds maximum size")),
            other => panic!("expected Error for oversized request, got {other:?}"),
        }

        let pong = send_ipc_request(&sock_path, &IpcRequest::Ping)
            .await
            .unwrap();
        assert!(matches!(pong, IpcResponse::Pong { persistent: false }));

        let _ = send_ipc_request(&sock_path, &IpcRequest::Shutdown).await;
        let _ = srv.await;
        let _ = fs::remove_dir_all(&dir);
    }
}
