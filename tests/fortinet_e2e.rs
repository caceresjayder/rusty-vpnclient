use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch, Mutex};
use tokio_rustls::TlsAcceptor;

use rusty_vpnclient::ipc::DaemonMetrics;
use rusty_vpnclient::providers::fortinet::framing::{read_frame, write_frame};
use rusty_vpnclient::providers::fortinet::{FortiConnectOptions, FortiSession};
use rusty_vpnclient::providers::ppp::{
    decode_ppp_frame, encode_ppp_frame, PPP_IP, PPP_IPCP, PPP_LCP,
};
use rusty_vpnclient::providers::stream_tunnel::PacketIo;
use rusty_vpnclient::providers::tls::{ring_provider, TlsVerifyMode};
use rusty_vpnclient::providers::SplitTunnelRoute;

struct ChannelTun {
    to_tun_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    from_tun_tx: mpsc::Sender<Vec<u8>>,
}

impl ChannelTun {
    fn pair() -> (Arc<Self>, mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        let (to_tun_tx, to_tun_rx) = mpsc::channel(64);
        let (from_tun_tx, from_tun_rx) = mpsc::channel(64);
        (
            Arc::new(Self {
                to_tun_rx: Mutex::new(to_tun_rx),
                from_tun_tx,
            }),
            to_tun_tx,
            from_tun_rx,
        )
    }
}

impl PacketIo for ChannelTun {
    async fn read_packet<'a>(&'a self, buf: &'a mut [u8]) -> io::Result<usize> {
        let mut rx = self.to_tun_rx.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(buf.len());
                buf[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tun closed")),
        }
    }

    async fn write_packet<'a>(&'a self, pkt: &'a [u8]) -> io::Result<usize> {
        self.from_tun_tx
            .send(pkt.to_vec())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "tun reader dropped"))?;
        Ok(pkt.len())
    }
}

struct MockState {
    require_2fa: bool,
    saw_2fa_magic_last: AtomicBool,
    saw_step1_cookie_on_step2: AtomicBool,
    saw_logout: AtomicBool,
    saw_ip_echo: AtomicBool,
    login_http_error: Option<u16>,
    return_deleted_cookie: bool,
    comma_chal_msg: bool,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            require_2fa: false,
            saw_2fa_magic_last: AtomicBool::new(false),
            saw_step1_cookie_on_step2: AtomicBool::new(false),
            saw_logout: AtomicBool::new(false),
            saw_ip_echo: AtomicBool::new(false),
            login_http_error: None,
            return_deleted_cookie: false,
            comma_chal_msg: false,
        }
    }
}

fn create_self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let der = cert.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&Sha256::digest(der.as_ref()));
    (der, key, fp)
}

async fn start_mock_fortigate(
    state: Arc<MockState>,
) -> (u16, [u8; 32], tokio::task::JoinHandle<()>) {
    let (cert, key, fp) = create_self_signed();
    let provider = ring_provider();
    let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                handle_mock_conn(&mut tls, st).await;
            });
        }
    });

    (port, fp, handle)
}

async fn handle_mock_conn<S>(stream: &mut S, state: Arc<MockState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let mut content_len = 0usize;
    let mut cookie_hdr = String::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("cookie") {
                cookie_hdr = v.trim().to_string();
            }
        }
    }

    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let body_str = String::from_utf8_lossy(&body[..content_len.min(body.len())]).to_string();

    if req_line.starts_with("GET /remote/login") {
        let resp =
            "HTTP/1.1 200 OK\r\nSet-Cookie: pre_sess=step1cookie; Path=/\r\nContent-Length: 2\r\n\r\nok";
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    if req_line.starts_with("POST /remote/logincheck") {
        if let Some(code) = state.login_http_error {
            let err_body = "ret=0,msg=blocked, contact IT";
            let resp = format!(
                "HTTP/1.1 {code} Error\r\nContent-Length: {}\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }

        if state.return_deleted_cookie {
            let payload = "ret=0,msg=denied";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=deleted; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }

        if state.require_2fa
            && body_str.contains("credential=super%26secret%2B1")
            && !body_str.contains("code=")
        {
            let chal_msg = if state.comma_chal_msg {
                "Enter OTP, or tap approve=yes"
            } else {
                "Enter Token"
            };
            let payload = format!(
                "ret=3,reqid=4242,polid=1-2-abc,grp=VPNUsers,portal=full,chal_msg={chal_msg},magic=mag-777,tokeninfo=alice@corp.local"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: step1_tok=mid; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }

        if state.require_2fa && body_str.contains("code=123456") {
            assert!(
                body_str.ends_with("&magic=mag-777"),
                "expected magic as final param, got: {body_str}"
            );
            state.saw_2fa_magic_last.store(true, Ordering::SeqCst);
            if cookie_hdr.contains("pre_sess=step1cookie") && cookie_hdr.contains("step1_tok=mid") {
                state
                    .saw_step1_cookie_on_step2
                    .store(true, Ordering::SeqCst);
            }
            let payload = "ret=1,redir=/remote/index";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=cookie-2fa-ok; Path=/; HttpOnly\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }

        if !state.require_2fa && body_str.contains("credential=plainpass") {
            let payload = "ret=1,redir=/remote/index";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=cookie-plain-ok; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                payload.len(),
                payload
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.shutdown().await;
            return;
        }

        let err_body = "ret=0,msg=bad credentials";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            err_body.len(),
            err_body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    if req_line.starts_with("GET /remote/fortisslvpn_xml") {
        if !cookie_hdr.contains("SVPNCOOKIE=cookie-") {
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
            return;
        }
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<sslvpn-tunnel ver="2">
  <ipv4>
    <assigned-addr ipv4="10.212.134.200"/>
    <dns ip="172.16.1.38"/>
    <dns domain="corp.internal"/>
  </ipv4>
  <auth-ses tun-user-ses-timeout="300"/>
  <split-tunnel-info>
    <addr ip="10.20.0.0" mask="255.255.0.0"/>
    <route><dest>192.168.50.0</dest><mask>255.255.255.0</mask></route>
  </split-tunnel-info>
</sslvpn-tunnel>"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            xml.len(),
            xml
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.shutdown().await;
        return;
    }

    if req_line.starts_with("GET /remote/logout") {
        state.saw_logout.store(true, Ordering::SeqCst);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = stream.shutdown().await;
        return;
    }

    if req_line.starts_with("GET /remote/sslvpn-tunnel") {
        if !cookie_hdr.contains("SVPNCOOKIE=cookie-") {
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
                .await;
            let _ = stream.shutdown().await;
            return;
        }
        run_mock_ppp_peer(stream, state).await;
    }
}

fn build_ctrl(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let len = (4 + data.len()) as u16;
    let mut out = Vec::with_capacity(2 + len as usize);
    out.extend_from_slice(&proto.to_be_bytes());
    out.push(code);
    out.push(id);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    out
}

async fn run_mock_ppp_peer<S>(stream: &mut S, state: Arc<MockState>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut fbuf = Vec::new();

    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let (_, req_body) = decode_ppp_frame(&fbuf).unwrap();
    let client_lcp_id = req_body[1];
    let client_lcp_opts = req_body[4..].to_vec();

    let peer_lcp_bad = build_ctrl(PPP_LCP, 1, 50, &[1, 4, 0x05, 0x4a, 7, 2]);
    let _ = write_frame(stream, &peer_lcp_bad).await;
    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let (p, rb) = decode_ppp_frame(&fbuf).unwrap();
    assert_eq!(p, PPP_LCP);
    assert_eq!(rb[0], 4); // Conf-Reject

    let peer_lcp_ok = build_ctrl(
        PPP_LCP,
        1,
        51,
        &[1, 4, 0x05, 0x4a, 5, 6, 0x99, 0x88, 0x77, 0x66],
    );
    let _ = write_frame(stream, &peer_lcp_ok).await;
    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let ack_client_lcp = build_ctrl(PPP_LCP, 2, client_lcp_id, &client_lcp_opts);
    let _ = write_frame(stream, &ack_client_lcp).await;

    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let (p, ibody) = decode_ppp_frame(&fbuf).unwrap();
    assert_eq!(p, PPP_IPCP);
    let ipcp_id1 = ibody[1];

    let nak = build_ctrl(
        PPP_IPCP,
        3,
        ipcp_id1,
        &[3, 6, 10, 212, 134, 200, 129, 6, 172, 16, 1, 38],
    );
    let _ = write_frame(stream, &nak).await;

    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let (_, ibody2) = decode_ppp_frame(&fbuf).unwrap();
    let ipcp_id2 = ibody2[1];
    let iopts2 = ibody2[4..].to_vec();

    let peer_ipcp_vj = build_ctrl(
        PPP_IPCP,
        1,
        60,
        &[2, 6, 0, 0x2d, 15, 0, 3, 6, 10, 212, 134, 1],
    );
    let _ = write_frame(stream, &peer_ipcp_vj).await;
    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let (_, vj_rej) = decode_ppp_frame(&fbuf).unwrap();
    assert_eq!(vj_rej[0], 4);

    let peer_ipcp_ok = build_ctrl(PPP_IPCP, 1, 61, &[3, 6, 10, 212, 134, 1]);
    let _ = write_frame(stream, &peer_ipcp_ok).await;
    if read_frame(stream, &mut fbuf).await.is_err() {
        return;
    }
    let ack_ipcp = build_ctrl(PPP_IPCP, 2, ipcp_id2, &iopts2);
    let _ = write_frame(stream, &ack_ipcp).await;

    let echo_req = build_ctrl(PPP_LCP, 9, 77, &[0x99, 0x88, 0x77, 0x66, b'h', b'i']);
    let _ = write_frame(stream, &echo_req).await;

    while read_frame(stream, &mut fbuf).await.is_ok() {
        let Some((proto, payload)) = decode_ppp_frame(&fbuf) else {
            continue;
        };
        match proto {
            PPP_LCP if payload.first() == Some(&10) => {}
            PPP_LCP if payload.first() == Some(&5) => {
                let tack = build_ctrl(PPP_LCP, 6, payload[1], &[]);
                let _ = write_frame(stream, &tack).await;
                break;
            }
            PPP_IP => {
                state.saw_ip_echo.store(true, Ordering::SeqCst);
                let out = encode_ppp_frame(PPP_IP, payload);
                let _ = write_frame(stream, &out).await;
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn test_fortigate_e2e_plain_and_2fa_and_ppp_pump() {
    let state = Arc::new(MockState {
        require_2fa: true,
        comma_chal_msg: true,
        ..Default::default()
    });
    let (port, fp, srv) = start_mock_fortigate(Arc::clone(&state)).await;

    // 1. Mismatched cert fingerprint fails cleanly
    let bad_fp = [0x11u8; 32];
    let err = FortiSession::connect(
        FortiConnectOptions {
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(bad_fp),
            username: "alice".into(),
            password: "super&secret+1".into(),
            realm: None,
            pre_cookie: None,
            requested_mtu: 1354,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { Ok("123456".into()) },
    )
    .await
    .err()
    .expect("mismatched fingerprint must fail");
    assert!(format!("{err:#}").contains(&hex::encode(fp)));

    // 2. Full 2FA (verifying step-1 cookie jar propagation & comma-containing chal_msg) + pump_io
    let mut session = FortiSession::connect(
        FortiConnectOptions {
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "alice".into(),
            password: "super&secret+1".into(),
            realm: Some("corp".into()),
            pre_cookie: None,
            requested_mtu: 1354,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |chal| async move {
            assert_eq!(chal.reqid, "4242");
            assert_eq!(chal.magic, "mag-777");
            assert_eq!(chal.tokeninfo, "alice@corp.local");
            assert_eq!(chal.chal_msg, "Enter OTP, or tap approve=yes");
            Ok("123456".into())
        },
    )
    .await
    .unwrap();

    assert!(state.saw_2fa_magic_last.load(Ordering::SeqCst));
    assert!(state.saw_step1_cookie_on_step2.load(Ordering::SeqCst));
    assert_eq!(
        session.tunnel_config.local_ip,
        Ipv4Addr::new(10, 212, 134, 200)
    );
    assert_eq!(
        session.tunnel_config.peer_ip,
        Ipv4Addr::new(10, 212, 134, 1)
    );
    assert_eq!(
        session.tunnel_config.dns_servers,
        vec![Ipv4Addr::new(172, 16, 1, 38)]
    );
    assert_eq!(
        session.tunnel_config.dns_suffix.as_deref(),
        Some("corp.internal")
    );
    assert_eq!(
        session.tunnel_config.split_routes,
        vec![
            SplitTunnelRoute {
                network: Ipv4Addr::new(10, 20, 0, 0),
                prefix: 16
            },
            SplitTunnelRoute {
                network: Ipv4Addr::new(192, 168, 50, 0),
                prefix: 24
            },
        ]
    );

    // Exercise the shared run_stream_tunnel event loop via pump_io
    let (tun, to_tun_tx, mut from_tun_rx) = ChannelTun::pair();
    let metrics = Arc::new(DaemonMetrics::default());
    let (disc_tx, mut disc_rx) = watch::channel(false);
    let dummy_ipv4 = vec![
        0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 1, 0, 0, 10, 212, 134, 200, 10, 20, 0, 1,
    ];
    let expected = dummy_ipv4.clone();
    to_tun_tx.send(dummy_ipv4).await.unwrap();

    let metrics_c = Arc::clone(&metrics);
    let pump_task = tokio::spawn(async move {
        let initial_rx = std::mem::take(&mut session.initial_rx);
        let reason = FortiSession::pump_io(
            &mut session.stream,
            &mut session.ppp,
            session.tunnel_config.mtu,
            initial_rx,
            tun,
            metrics_c,
            &mut disc_rx,
        )
        .await;
        if reason == "disconnected by user" {
            session.logout().await;
        }
        reason
    });

    let echoed = tokio::time::timeout(std::time::Duration::from_secs(5), from_tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, expected);
    assert!(state.saw_ip_echo.load(Ordering::SeqCst));
    assert_eq!(metrics.tx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.tx_bytes.load(Ordering::Relaxed), 20);
    assert_eq!(metrics.rx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.rx_bytes.load(Ordering::Relaxed), 20);

    disc_tx.send(true).unwrap();
    let reason = pump_task.await.unwrap();
    assert_eq!(reason, "disconnected by user");
    assert!(state.saw_logout.load(Ordering::SeqCst));

    // 3. Single-step plain login without 2FA
    let state_plain = Arc::new(MockState::default());
    let (port2, fp2, srv2) = start_mock_fortigate(Arc::clone(&state_plain)).await;
    let session2 = FortiSession::connect(
        FortiConnectOptions {
            host: "127.0.0.1".into(),
            port: port2,
            host_header: format!("127.0.0.1:{port2}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp2),
            username: "bob".into(),
            password: "plainpass".into(),
            realm: None,
            pre_cookie: None,
            requested_mtu: 1354,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("2FA callback should not be invoked for plain login") },
    )
    .await
    .unwrap();
    assert_eq!(
        session2.tunnel_config.local_ip,
        Ipv4Addr::new(10, 212, 134, 200)
    );

    srv.abort();
    srv2.abort();
}

#[tokio::test]
async fn test_fortigate_http_errors_deleted_cookie_and_crlf_pre_cookie() {
    for code in [401u16, 403, 405, 429] {
        let state = Arc::new(MockState {
            login_http_error: Some(code),
            ..Default::default()
        });
        let (port, fp, srv) = start_mock_fortigate(state).await;
        let err = FortiSession::connect(
            FortiConnectOptions {
                host: "127.0.0.1".into(),
                port,
                host_header: format!("127.0.0.1:{port}"),
                tls_mode: TlsVerifyMode::PinnedSha256(fp),
                username: "alice".into(),
                password: "pw".into(),
                realm: None,
                pre_cookie: None,
                requested_mtu: 1354,
                bypass_mark: None,
                fallback_addr: None,
                prefer_fallback_addr: false,
            },
            |_| async { panic!("unexpected 2FA") },
        )
        .await
        .err()
        .expect("HTTP error must fail");
        let msg = format!("{err:#}");
        assert!(msg.contains(&format!("HTTP {code}")), "unexpected: {msg}");
        assert!(msg.contains("blocked, contact IT"), "unexpected: {msg}");
        srv.abort();
    }

    // Deleted SVPNCOOKIE rejected
    let state_del = Arc::new(MockState {
        return_deleted_cookie: true,
        ..Default::default()
    });
    let (port_d, fp_d, srv_d) = start_mock_fortigate(state_del).await;
    assert!(FortiSession::connect(
        FortiConnectOptions {
            host: "127.0.0.1".into(),
            port: port_d,
            host_header: format!("127.0.0.1:{port_d}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp_d),
            username: "alice".into(),
            password: "pw".into(),
            realm: None,
            pre_cookie: None,
            requested_mtu: 1354,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("unexpected 2FA") },
    )
    .await
    .is_err());

    // CRLF pre_cookie rejected before opening tunnel
    let crlf_err = FortiSession::connect(
        FortiConnectOptions {
            host: "127.0.0.1".into(),
            port: port_d,
            host_header: format!("127.0.0.1:{port_d}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp_d),
            username: "alice".into(),
            password: String::new(),
            realm: None,
            pre_cookie: Some("tok\r\nX-Injected: 1".into()),
            requested_mtu: 1354,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("unexpected 2FA") },
    )
    .await
    .err()
    .expect("CRLF pre_cookie must fail");
    assert!(format!("{crlf_err:#}").contains("CR, LF, or NUL"));

    srv_d.abort();
}

#[tokio::test]
async fn test_fortigate_pump_io_drains_initial_rx() {
    use rusty_vpnclient::providers::fortinet::framing::encode_frame;
    use rusty_vpnclient::providers::ppp::{PppConfig, PppEngine, PppOutcome};

    let mut ppp = PppEngine::new(PppConfig {
        mru: 1354,
        initial_ip: Some(Ipv4Addr::new(10, 212, 134, 200)),
        initial_dns1: None,
        initial_dns2: None,
    });
    let start = ppp.start();
    let (_, lcp_body) = decode_ppp_frame(&start[0]).unwrap();
    let _ = ppp
        .handle_frame(&build_ctrl(PPP_LCP, 1, 10, &[1, 4, 0x05, 0x4a]))
        .unwrap();
    let PppOutcome::Send(ipcp_out) = ppp
        .handle_frame(&build_ctrl(PPP_LCP, 2, lcp_body[1], &lcp_body[4..]))
        .unwrap()
    else {
        panic!("expected IPCP Conf-Req");
    };
    let (_, ipcp_body) = decode_ppp_frame(&ipcp_out[0]).unwrap();
    let _ = ppp
        .handle_frame(&build_ctrl(PPP_IPCP, 1, 20, &[3, 6, 10, 212, 134, 1]))
        .unwrap();
    let _ = ppp
        .handle_frame(&build_ctrl(PPP_IPCP, 2, ipcp_body[1], &ipcp_body[4..]))
        .unwrap();
    assert!(ppp.is_up());

    let pkt = vec![
        0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 1, 0, 0, 10, 212, 134, 1, 10, 212, 134, 200,
    ];
    let initial_rx = encode_frame(&encode_ppp_frame(PPP_IP, &pkt)).unwrap();

    let (mut client, _server) = tokio::io::duplex(4096);
    let (tun, _to_tun_tx, mut from_tun_rx) = ChannelTun::pair();
    let metrics = Arc::new(DaemonMetrics::default());
    let (disc_tx, mut disc_rx) = watch::channel(false);

    let metrics_c = Arc::clone(&metrics);
    let pump_task = tokio::spawn(async move {
        FortiSession::pump_io(
            &mut client,
            &mut ppp,
            1354,
            initial_rx,
            tun,
            metrics_c,
            &mut disc_rx,
        )
        .await
    });

    let got = tokio::time::timeout(std::time::Duration::from_secs(5), from_tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, pkt);
    assert_eq!(metrics.rx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.rx_bytes.load(Ordering::Relaxed), 20);

    disc_tx.send(true).unwrap();
    assert_eq!(pump_task.await.unwrap(), "disconnected by user");
}
