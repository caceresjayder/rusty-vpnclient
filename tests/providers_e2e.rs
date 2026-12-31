use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch, Mutex};
use tokio_rustls::TlsAcceptor;

use rusty_vpnclient::config::{ProfileConfig, VpnProvider, WireGuardProfileConfig};
use rusty_vpnclient::ipc::DaemonMetrics;
use rusty_vpnclient::providers::anyconnect::cstp::{
    read_cstp_frame, write_cstp_frame, CSTP_DATA, CSTP_DISCONN, CSTP_DPD_REQ, CSTP_DPD_RESP,
};
use rusty_vpnclient::providers::anyconnect::AnyConnectSession;
use rusty_vpnclient::providers::f5::framing::{
    encode_f5_frame, read_f5_frame, write_f5_frame, F5FramingMode,
};
use rusty_vpnclient::providers::f5::F5Session;
use rusty_vpnclient::providers::globalprotect::framing::{
    consume_start_tunnel_preamble, read_gp_frame, write_gp_frame, GP_ETHERTYPE_IPV4,
    GP_ETHERTYPE_KEEPALIVE,
};
use rusty_vpnclient::providers::globalprotect::GlobalProtectSession;
use rusty_vpnclient::providers::http_util::{read_http_response_from, validate_http_request_parts};
use rusty_vpnclient::providers::ppp::{
    decode_ppp_frame, encode_ppp_frame, PPP_IP, PPP_IPCP, PPP_LCP,
};
use rusty_vpnclient::providers::stream_tunnel::PacketIo;
use rusty_vpnclient::providers::tls::{ring_provider, TlsVerifyMode};
use rusty_vpnclient::providers::wireguard::config_parser::parse_wireguard_conf;
use rusty_vpnclient::providers::wireguard::WireGuardSession;
use rusty_vpnclient::providers::{ConnectContext, SplitTunnelRoute, VpnSession};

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

async fn read_http_request<S>(stream: &mut S) -> (String, Vec<(String, String)>, String)
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF reading mock HTTP request");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().unwrap_or("").to_string();
    let mut content_len = 0usize;
    let mut hdrs = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
            hdrs.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    let body_s = String::from_utf8_lossy(&body[..content_len.min(body.len())]).to_string();
    (req_line, hdrs, body_s)
}

#[tokio::test]
async fn test_wireguard_e2e_pump_and_keepalive_default_and_ipv6_allowed_ips() {
    let client_priv = [0x11u8; 32];
    let server_priv = [0x22u8; 32];
    let psk = [0x33u8; 32];

    let client_sec = StaticSecret::from(client_priv);
    let client_pub = PublicKey::from(&client_sec);
    let server_sec = StaticSecret::from(server_priv);
    let server_pub = PublicKey::from(&server_sec);

    let srv_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let srv_port = srv_udp.local_addr().unwrap().port();

    let srv_echo_task = tokio::spawn(async move {
        let mut srv_tunn = Tunn::new(server_sec, client_pub, Some(psk), None, 7, None);
        let mut rx_buf = vec![0u8; 65536];
        let mut out_buf = vec![0u8; 65536];

        for _ in 0..8 {
            let (n, src) = srv_udp.recv_from(&mut rx_buf).await.unwrap();
            match srv_tunn.decapsulate(Some(src.ip()), &rx_buf[..n], &mut out_buf) {
                TunnResult::WriteToNetwork(pkt) => {
                    srv_udp.send_to(pkt, src).await.unwrap();
                }
                TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                    let echo_pkt = ip_pkt.to_vec();
                    if let TunnResult::WriteToNetwork(enc) =
                        srv_tunn.encapsulate(&echo_pkt, &mut out_buf)
                    {
                        srv_udp.send_to(enc, src).await.unwrap();
                    }
                    break;
                }
                _ => {}
            }
        }
    });

    let b64 = base64::engine::general_purpose::STANDARD;
    let prof = ProfileConfig {
        provider: VpnProvider::WireGuard,
        host: Some("127.0.0.1".into()),
        port: srv_port,
        mtu: 1420,
        wireguard: WireGuardProfileConfig {
            address: Some("10.66.0.2/32".into()),
            peer_public_key: Some(b64.encode(server_pub.as_bytes())),
            allowed_ips: vec!["10.66.0.0/16".into()],
            dns_servers: vec!["10.64.0.1".into(), "127.0.0.1".into()],
            persistent_keepalive: None,
            private_key: None,
            preshared_key: None,
        },
        ..Default::default()
    };

    let sess = VpnSession::connect(
        ConnectContext {
            profile: prof,
            host: "127.0.0.1".into(),
            port: srv_port,
            host_header: format!("127.0.0.1:{srv_port}"),
            tls_mode: TlsVerifyMode::SystemRoots,
            username: String::new(),
            password: String::new(),
            pre_cookie: None,
            wg_private_key: Some(b64.encode(client_priv)),
            wg_preshared_key: Some(b64.encode(psk)),
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { unreachable!("WireGuard must not trigger OTP callback") },
    )
    .await
    .unwrap();

    assert_eq!(sess.provider(), VpnProvider::WireGuard);
    assert!(sess.gateway_is_udp());
    assert_eq!(sess.tunnel_config().local_ip, Ipv4Addr::new(10, 66, 0, 2));
    assert_eq!(
        sess.tunnel_config().dns_servers,
        vec![Ipv4Addr::new(10, 64, 0, 1)]
    );
    assert_eq!(
        sess.tunnel_config().split_routes,
        vec![SplitTunnelRoute {
            network: Ipv4Addr::new(10, 66, 0, 0),
            prefix: 16
        }]
    );

    let VpnSession::WireGuard(mut wg) = sess else {
        panic!("expected WireGuard variant");
    };
    // Keepalive must remain disabled (0) when None, not forced to 25.
    assert_eq!(wg.persistent_keepalive, 0);

    let (tun, to_tun_tx, mut from_tun_rx) = ChannelTun::pair();
    let metrics = Arc::new(DaemonMetrics::default());
    let (disc_tx, mut disc_rx) = watch::channel(false);
    let dummy_ipv4 = vec![
        0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 66, 0, 2, 10, 66, 0, 1,
    ];
    let expected = dummy_ipv4.clone();
    to_tun_tx.send(dummy_ipv4).await.unwrap();

    let metrics_c = Arc::clone(&metrics);
    let pump_task = tokio::spawn(async move {
        WireGuardSession::pump_io(&mut wg, tun, metrics_c, &mut disc_rx).await
    });

    let echoed = tokio::time::timeout(std::time::Duration::from_secs(5), from_tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, expected);
    assert_eq!(metrics.tx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.rx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.tx_bytes.load(Ordering::Relaxed), 20);
    assert_eq!(metrics.rx_bytes.load(Ordering::Relaxed), 20);

    disc_tx.send(true).unwrap();
    assert_eq!(pump_task.await.unwrap(), "disconnected by user");
    srv_echo_task.await.unwrap();

    // IPv6-only AllowedIPs must error instead of silently turning into 0.0.0.0/0
    let v6_conf = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.66.0.2/32\n[Peer]\nPublicKey = {}\nAllowedIPs = ::/0\nEndpoint = 198.51.100.1:51820\n",
        b64.encode(client_priv),
        b64.encode(server_pub.as_bytes()),
    );
    assert!(parse_wireguard_conf(&v6_conf).is_err());
}

#[tokio::test]
async fn test_anyconnect_e2e_xml_2fa_pump_lockout_and_injection() {
    let (cert, key, fp) = create_self_signed();
    let server_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let saw_disconn = Arc::new(AtomicBool::new(false));
    let saw_logout = Arc::new(AtomicBool::new(false));
    let bad_pw_attempts = Arc::new(AtomicUsize::new(0));
    let saw_disconn_srv = Arc::clone(&saw_disconn);
    let saw_logout_srv = Arc::clone(&saw_logout);
    let bad_pw_srv = Arc::clone(&bad_pw_attempts);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let sd = Arc::clone(&saw_disconn_srv);
            let sl = Arc::clone(&saw_logout_srv);
            let bp = Arc::clone(&bad_pw_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, hdrs, body) = read_http_request(&mut tls).await;
                if req_line.starts_with("POST /") {
                    let resp_xml = if body.contains("type=\"init\"") {
                        if body.contains("inject-tag") {
                            r#"<config-auth client="vpn" type="auth-request">
<form><input type="text" name="x&gt;&lt;evil"/></form>
</config-auth>"#
                        } else if body.contains("crlf-tok") {
                            "<config-auth client=\"vpn\" type=\"complete\"><session-token>tok&#x0d;&#x0a;Evil: 1</session-token></config-auth>"
                        } else {
                            r#"<config-auth client="vpn" type="auth-request">
<form><input type="text" name="username"/><input type="password" name="password"/></form>
</config-auth>"#
                        }
                    } else if body.contains("<password>wrong-pw</password>") {
                        bp.fetch_add(1, Ordering::SeqCst);
                        // Re-prompt password form with <message> (no <error>)
                        r#"<config-auth client="vpn" type="auth-request">
<auth><message>Invalid password, try again</message>
<form><input type="text" name="username"/><input type="password" name="password"/></form></auth>
</config-auth>"#
                    } else if body.contains("<password>secret&amp;1</password>") {
                        r#"<config-auth client="vpn" type="auth-request">
<opaque is-for="sg"><tunnel-group>Corp</tunnel-group></opaque>
<auth><message>Enter OTP code:</message><form><input type="text" name="answer"/></form></auth>
</config-auth>"#
                    } else if body.contains("<answer>654321</answer>")
                        && body.contains("<tunnel-group>Corp</tunnel-group>")
                    {
                        r#"<config-auth client="vpn" type="complete">
<session-token>ac-tok-777</session-token>
</config-auth>"#
                    } else {
                        r#"<config-auth client="vpn" type="auth-request"><error>bad credentials</error></config-auth>"#
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        resp_xml.len(),
                        resp_xml
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("CONNECT /CSCOSSLC/tunnel") {
                    assert!(
                        hdrs.iter()
                            .any(|(k, v)| k.eq_ignore_ascii_case("cookie")
                                && v.contains("ac-tok-777"))
                    );
                    let resp_hdr = "HTTP/1.1 200 CONNECTED\r\n\
                        X-CSTP-Address: 10.55.0.22\r\n\
                        X-CSTP-DNS: 10.55.0.10\r\n\
                        X-CSTP-Split-Include: 10.55.0.0/255.255.0.0\r\n\
                        X-CSTP-MTU: 1320\r\n\
                        X-CSTP-DPD: 30\r\n\
                        X-CSTP-Default-Domain: anyconnect.local\r\n\r\n";
                    let _ = tls.write_all(resp_hdr.as_bytes()).await;
                    let _ = tls.flush().await;

                    while let Ok(f) = read_cstp_frame(&mut tls).await {
                        match f.pkt_type {
                            CSTP_DPD_REQ => {
                                let _ = write_cstp_frame(&mut tls, CSTP_DPD_RESP, &f.payload).await;
                            }
                            CSTP_DATA => {
                                let _ = write_cstp_frame(&mut tls, CSTP_DATA, &f.payload).await;
                            }
                            CSTP_DISCONN => {
                                sd.store(true, Ordering::SeqCst);
                                break;
                            }
                            _ => {}
                        }
                    }
                } else if req_line.starts_with("GET /+webvpn+/logout.html") {
                    sl.store(true, Ordering::SeqCst);
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    // 1. Happy path + pump_io + disconnect + logout
    let prof = ProfileConfig {
        provider: VpnProvider::AnyConnect,
        host: Some("127.0.0.1".into()),
        port,
        username: Some("alice".into()),
        realm: Some("Corp".into()),
        mtu: 1354,
        ..Default::default()
    };
    let sess = VpnSession::connect(
        ConnectContext {
            profile: prof.clone(),
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "alice".into(),
            password: "secret&1".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |chal| async move {
            assert!(chal.prompt.contains("OTP"));
            Ok("654321".into())
        },
    )
    .await
    .unwrap();

    assert_eq!(sess.provider(), VpnProvider::AnyConnect);
    assert_eq!(sess.tunnel_config().local_ip, Ipv4Addr::new(10, 55, 0, 22));
    assert_eq!(sess.tunnel_config().mtu, 1320);

    let VpnSession::AnyConnect(mut ac) = sess else {
        panic!("expected AnyConnect variant");
    };
    let (tun, to_tun_tx, mut from_tun_rx) = ChannelTun::pair();
    let metrics = Arc::new(DaemonMetrics::default());
    let (disc_tx, mut disc_rx) = watch::channel(false);
    let dummy = vec![0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4];
    let expected = dummy.clone();
    to_tun_tx.send(dummy).await.unwrap();

    let metrics_c = Arc::clone(&metrics);
    let pump_task = tokio::spawn(async move {
        let initial = std::mem::take(&mut ac.initial_rx);
        let reason = AnyConnectSession::pump_io(
            &mut ac.stream,
            ac.dpd_interval_secs,
            ac.tunnel_config.mtu,
            initial,
            tun,
            metrics_c,
            &mut disc_rx,
        )
        .await;
        if reason == "disconnected by user" {
            ac.logout().await;
        }
        reason
    });

    let echoed = tokio::time::timeout(std::time::Duration::from_secs(5), from_tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, expected);
    assert_eq!(metrics.tx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.rx_packets.load(Ordering::Relaxed), 1);

    disc_tx.send(true).unwrap();
    assert_eq!(pump_task.await.unwrap(), "disconnected by user");
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(saw_disconn.load(Ordering::SeqCst));
    assert!(saw_logout.load(Ordering::SeqCst));

    // 2. Wrong password re-prompt must NOT loop 6x (exactly 1 credential POST)
    let err_pw = AnyConnectSession::connect(
        ConnectContext {
            profile: prof.clone(),
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "alice".into(),
            password: "wrong-pw".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("should not prompt OTP on password rejection") },
    )
    .await
    .err()
    .expect("wrong password must fail");
    assert!(format!("{err_pw:#}").contains("Invalid password"));
    assert_eq!(bad_pw_attempts.load(Ordering::SeqCst), 1);

    // 3. XML tag injection field name rejected
    let mut prof_inj = prof.clone();
    prof_inj.realm = Some("inject-tag".into());
    assert!(AnyConnectSession::connect(
        ConnectContext {
            profile: prof_inj,
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "alice".into(),
            password: "pw".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { Ok("123456".into()) },
    )
    .await
    .is_err());

    // 4. CRLF inside server <session-token> rejected
    let mut prof_crlf = prof;
    prof_crlf.realm = Some("crlf-tok".into());
    let err_crlf = AnyConnectSession::connect(
        ConnectContext {
            profile: prof_crlf,
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "alice".into(),
            password: "pw".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("unexpected OTP") },
    )
    .await
    .err()
    .expect("CRLF session token must fail");
    assert!(format!("{err_crlf:#}").contains("CR, LF, or NUL"));

    srv.abort();
}

#[tokio::test]
async fn test_globalprotect_e2e_pump_portal_404_redirect_and_403_preamble() {
    let (cert, key, fp) = create_self_signed();
    let server_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    // Gateway server
    let gw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let saw_logout = Arc::new(AtomicBool::new(false));
    let saw_gw_host_step1 = Arc::new(AtomicBool::new(false));
    let saw_gw_host_step2 = Arc::new(AtomicBool::new(false));
    let sl_gw = Arc::clone(&saw_logout);
    let h1_gw = Arc::clone(&saw_gw_host_step1);
    let h2_gw = Arc::clone(&saw_gw_host_step2);
    let gw_acc = acceptor.clone();

    let gw_srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = gw_listener.accept().await else {
                break;
            };
            let acc = gw_acc.clone();
            let sl = Arc::clone(&sl_gw);
            let h1 = Arc::clone(&h1_gw);
            let h2 = Arc::clone(&h2_gw);
            let expected_host = format!("127.0.0.1:{gw_port}");
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, hdrs, body) = read_http_request(&mut tls).await;
                let host_hdr = hdrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                if req_line.starts_with("POST /ssl-vpn/login.esp") {
                    if body.contains("inputStr=112233") {
                        assert_eq!(host_hdr, expected_host);
                        h2.store(true, Ordering::SeqCst);
                        let xml = r#"<jnlp><application-desc>
<argument></argument>
<argument>gp-cookie-555</argument>
<argument></argument>
<argument>gp-portal</argument>
<argument>bob</argument>
<argument></argument>
<argument></argument>
<argument>CORP</argument>
</application-desc></jnlp>"#;
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            xml.len(),
                            xml
                        );
                        let _ = tls.write_all(http.as_bytes()).await;
                    } else {
                        assert_eq!(host_hdr, expected_host);
                        assert!(body.contains("server=127.0.0.1"));
                        h1.store(true, Ordering::SeqCst);
                        let xml = r#"<response><respStatus>Challenge</respStatus><challengeMsg>Enter GP Token</challengeMsg></response>"#;
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            xml.len(),
                            xml
                        );
                        let _ = tls.write_all(http.as_bytes()).await;
                    }
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("POST /ssl-vpn/getconfig.esp") {
                    let xml = r#"<response>
<ip-address>10.188.2.5</ip-address>
<gw-address>10.188.2.1</gw-address>
<mtu>1360</mtu>
<dns><member>10.188.0.53</member><member>127.0.0.1</member></dns>
<dns-suffix><member>gp.corp</member></dns-suffix>
<access-routes><member>10.188.0.0/16</member></access-routes>
</response>"#;
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("GET /ssl-tunnel-connect.sslvpn") {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\nSTART_TUNNEL").await;
                    let _ = tls.flush().await;
                    while let Ok(f) = read_gp_frame(&mut tls).await {
                        if f.ethertype == GP_ETHERTYPE_IPV4 {
                            let _ = write_gp_frame(&mut tls, GP_ETHERTYPE_KEEPALIVE, &[]).await;
                            let _ = write_gp_frame(&mut tls, GP_ETHERTYPE_IPV4, &f.payload).await;
                        }
                    }
                } else if req_line.starts_with("POST /ssl-vpn/logout.esp") {
                    sl.store(true, Ordering::SeqCst);
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    // Portal server returning 404 on /ssl-vpn/login.esp and redirecting to 127.0.0.1:<gw_port>
    let portal_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let portal_port = portal_listener.local_addr().unwrap().port();
    let evil_redirect = Arc::new(AtomicBool::new(false));
    let evil_srv = Arc::clone(&evil_redirect);
    let portal_srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = portal_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let ev = Arc::clone(&evil_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, _hdrs, _body) = read_http_request(&mut tls).await;
                if req_line.starts_with("POST /ssl-vpn/prelogin.esp") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n<prelogin/>")
                        .await;
                } else if req_line.starts_with("POST /ssl-vpn/login.esp") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                        .await;
                } else if req_line.starts_with("POST /global-protect/getconfig.esp") {
                    let target = if ev.load(Ordering::SeqCst) {
                        "evil.attacker.example:443".to_string()
                    } else {
                        format!("127.0.0.1:{gw_port}")
                    };
                    let xml = format!(
                        "<policy><gateways><external><list><entry name=\"{target}\"/></list></external></gateways></policy>"
                    );
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let prof = ProfileConfig {
        provider: VpnProvider::GlobalProtect,
        host: Some("127.0.0.1".into()),
        port: portal_port,
        username: Some("bob".into()),
        mtu: 1400,
        ..Default::default()
    };

    let sess = VpnSession::connect(
        ConnectContext {
            profile: prof.clone(),
            host: "127.0.0.1".into(),
            port: portal_port,
            host_header: format!("127.0.0.1:{portal_port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "bob".into(),
            password: "pw".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |chal| async move {
            assert_eq!(chal.prompt, "Enter GP Token");
            Ok("112233".into())
        },
    )
    .await
    .unwrap();

    assert!(saw_gw_host_step1.load(Ordering::SeqCst));
    assert!(saw_gw_host_step2.load(Ordering::SeqCst));
    assert_eq!(sess.provider(), VpnProvider::GlobalProtect);
    assert_eq!(sess.tunnel_config().local_ip, Ipv4Addr::new(10, 188, 2, 5));
    assert_eq!(
        sess.tunnel_config().dns_servers,
        vec![Ipv4Addr::new(10, 188, 0, 53)]
    );
    assert_eq!(sess.tunnel_config().mtu, 1360);

    let VpnSession::GlobalProtect(mut gp) = sess else {
        panic!("expected GlobalProtect variant");
    };
    let (tun, to_tun_tx, mut from_tun_rx) = ChannelTun::pair();
    let metrics = Arc::new(DaemonMetrics::default());
    let (disc_tx, mut disc_rx) = watch::channel(false);
    let pkt = vec![0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];
    let expected = pkt.clone();
    to_tun_tx.send(pkt).await.unwrap();

    let metrics_c = Arc::clone(&metrics);
    let pump_task = tokio::spawn(async move {
        let initial = std::mem::take(&mut gp.initial_rx);
        let reason = GlobalProtectSession::pump_io(
            &mut gp.stream,
            gp.tunnel_config.mtu,
            initial,
            tun,
            metrics_c,
            &mut disc_rx,
        )
        .await;
        if reason == "disconnected by user" {
            gp.logout().await;
        }
        reason
    });

    let echo = tokio::time::timeout(std::time::Duration::from_secs(5), from_tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echo, expected);
    assert_eq!(metrics.tx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.rx_packets.load(Ordering::Relaxed), 1);

    disc_tx.send(true).unwrap();
    assert_eq!(pump_task.await.unwrap(), "disconnected by user");
    assert!(saw_logout.load(Ordering::SeqCst));

    // Cross-origin portal redirect must be refused
    evil_redirect.store(true, Ordering::SeqCst);
    let err_redir = GlobalProtectSession::connect(
        ConnectContext {
            profile: prof,
            host: "127.0.0.1".into(),
            port: portal_port,
            host_header: format!("127.0.0.1:{portal_port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "bob".into(),
            password: "pw".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("unexpected OTP") },
    )
    .await
    .err()
    .expect("untrusted cross-origin redirect must fail");
    assert!(format!("{err_redir:#}").contains("untrusted gateway"));

    // HTTP 403 before START_TUNNEL rejected
    let (mut c403, mut s403) = tokio::io::duplex(256);
    s403.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\nSTART_TUNNEL")
        .await
        .unwrap();
    assert!(consume_start_tunnel_preamble(&mut c403).await.is_err());

    portal_srv.abort();
    gw_srv.abort();
}

#[tokio::test]
async fn test_f5_e2e_hdlc_pump_bad_fcs_and_2fa_stale_cookie() {
    let (cert, key, fp) = create_self_signed();
    let server_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let saw_hangup = Arc::new(AtomicBool::new(false));
    let saw_hangup_srv = Arc::clone(&saw_hangup);
    let mode_2fa_fail = Arc::new(AtomicBool::new(false));
    let m2f_srv = Arc::clone(&mode_2fa_fail);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let sh = Arc::clone(&saw_hangup_srv);
            let m2f = Arc::clone(&m2f_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, hdrs, body) = read_http_request(&mut tls).await;
                if req_line.starts_with("GET /my.policy") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=pre-auth-stale; Path=/\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("POST /my.policy") {
                    if m2f.load(Ordering::SeqCst) {
                        if body.contains("_F5_challenge=") {
                            // Step 2 HTTP 403 must NOT accept pre-auth-stale MRHSession
                            let _ = tls
                                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                                .await;
                        } else {
                            let html = "<form><input type=\"text\" name=\"_F5_challenge\"></form>";
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=pre-auth-stale; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                                html.len(),
                                html
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                        }
                    } else {
                        // Contains word "token" in non-2FA HTML -> must NOT trigger OTP callback
                        let html = "<p>CSRF token accepted</p>";
                        let resp = format!(
                            "HTTP/1.1 302 Found\r\nSet-Cookie: MRHSession=f5-sess-321\r\nContent-Length: {}\r\n\r\n{}",
                            html.len(),
                            html
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                    }
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("GET /vdesk/vpn/index.php3") {
                    assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("cookie")
                        && v.contains("MRHSession=f5-sess-321")));
                    let xml = r#"<favorites><favorite><object>
<DNS>10.99.0.5, 127.0.0.1</DNS>
<DNSSuffix>f5.internal</DNSSuffix>
<hdlc_framing>yes</hdlc_framing>
<client_IP>10.99.1.40</client_IP>
<LAN>10.99.0.0/16</LAN>
</object></favorite></favorites>"#;
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("GET /myvpn") {
                    let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    let _ = tls.flush().await;

                    let mode = F5FramingMode::Hdlc;
                    let mut buf = Vec::new();
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let (_, lcp_req) = decode_ppp_frame(&buf).unwrap();
                    let lcp_id = lcp_req[1];
                    let lcp_opts = lcp_req[4..].to_vec();

                    let peer_lcp = build_ctrl(PPP_LCP, 1, 10, &[1, 4, 0x05, 0x4a]);
                    write_f5_frame(&mut tls, mode, &peer_lcp).await.unwrap();
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let ack_lcp = build_ctrl(PPP_LCP, 2, lcp_id, &lcp_opts);
                    write_f5_frame(&mut tls, mode, &ack_lcp).await.unwrap();

                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let (_, ipcp_req) = decode_ppp_frame(&buf).unwrap();
                    let ipcp_id = ipcp_req[1];
                    let ipcp_opts = ipcp_req[4..].to_vec();
                    let peer_ipcp = build_ctrl(PPP_IPCP, 1, 20, &[3, 6, 10, 99, 1, 1]);
                    write_f5_frame(&mut tls, mode, &peer_ipcp).await.unwrap();
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let ack_ipcp = build_ctrl(PPP_IPCP, 2, ipcp_id, &ipcp_opts);
                    write_f5_frame(&mut tls, mode, &ack_ipcp).await.unwrap();

                    while read_f5_frame(&mut tls, mode, &mut buf).await.is_ok() {
                        let Some((proto, payload)) = decode_ppp_frame(&buf) else {
                            continue;
                        };
                        if proto == PPP_IP {
                            let _ =
                                write_f5_frame(&mut tls, mode, &encode_ppp_frame(PPP_IP, payload))
                                    .await;
                        } else if proto == PPP_LCP && payload.first() == Some(&5) {
                            let tack = build_ctrl(PPP_LCP, 6, payload[1], &[]);
                            let _ = write_f5_frame(&mut tls, mode, &tack).await;
                            break;
                        }
                    }
                } else if req_line.starts_with("GET /vdesk/hangup.php3") {
                    sh.store(true, Ordering::SeqCst);
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });

    let prof = ProfileConfig {
        provider: VpnProvider::F5,
        host: Some("127.0.0.1".into()),
        port,
        username: Some("carol".into()),
        ..Default::default()
    };

    // 1. HDLC mode + non-2FA "token" text + pump_io echo + loopback DNS filtered
    let sess = VpnSession::connect(
        ConnectContext {
            profile: prof.clone(),
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "carol".into(),
            password: "f5-password".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { panic!("CSRF token text must not trigger spurious 2FA") },
    )
    .await
    .unwrap();

    assert_eq!(sess.provider(), VpnProvider::F5);
    assert_eq!(sess.tunnel_config().local_ip, Ipv4Addr::new(10, 99, 1, 40));
    assert_eq!(sess.tunnel_config().peer_ip, Ipv4Addr::new(10, 99, 1, 1));
    assert_eq!(
        sess.tunnel_config().dns_servers,
        vec![Ipv4Addr::new(10, 99, 0, 5)]
    );

    let VpnSession::F5(mut f5) = sess else {
        panic!("expected F5 variant");
    };
    assert_eq!(f5.framing_mode, F5FramingMode::Hdlc);

    let (tun, to_tun_tx, mut from_tun_rx) = ChannelTun::pair();
    let metrics = Arc::new(DaemonMetrics::default());
    let (disc_tx, mut disc_rx) = watch::channel(false);
    let pkt = vec![0x45, 0x00, 0x00, 0x14, 0x7e, 0x7d, 0x03, 0x04];
    let expected = pkt.clone();
    to_tun_tx.send(pkt).await.unwrap();

    let metrics_c = Arc::clone(&metrics);
    let pump_task = tokio::spawn(async move {
        let initial = std::mem::take(&mut f5.initial_rx);
        let reason = F5Session::pump_io(
            &mut f5.stream,
            &mut f5.ppp,
            f5.framing_mode,
            f5.tunnel_config.mtu,
            initial,
            tun,
            metrics_c,
            &mut disc_rx,
        )
        .await;
        if reason == "disconnected by user" {
            f5.logout().await;
        }
        reason
    });

    let got = tokio::time::timeout(std::time::Duration::from_secs(5), from_tun_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, expected);
    assert_eq!(metrics.tx_packets.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.rx_packets.load(Ordering::Relaxed), 1);

    disc_tx.send(true).unwrap();
    assert_eq!(pump_task.await.unwrap(), "disconnected by user");
    assert!(saw_hangup.load(Ordering::SeqCst));

    // 2. Step-2 2FA HTTP 403 must NOT accept stale pre-auth MRHSession
    mode_2fa_fail.store(true, Ordering::SeqCst);
    let err_2fa = F5Session::connect(
        ConnectContext {
            profile: prof,
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
            tls_mode: TlsVerifyMode::PinnedSha256(fp),
            username: "carol".into(),
            password: "f5-password".into(),
            pre_cookie: None,
            wg_private_key: None,
            wg_preshared_key: None,
            bypass_mark: None,
            fallback_addr: None,
            prefer_fallback_addr: false,
        },
        |_| async { Ok("999999".into()) },
    )
    .await
    .err()
    .expect("F5 2FA HTTP 403 must fail");
    assert!(format!("{err_2fa:#}").contains("HTTP 403"));

    // 3. Corrupted HDLC FCS rejected
    let mut bad = encode_f5_frame(F5FramingMode::Hdlc, &[0x00, 0x21, 0x45, 0x00]).unwrap();
    let len = bad.len();
    bad[len - 2] ^= 0xaa;
    let (mut c, mut s) = tokio::io::duplex(256);
    s.write_all(&bad).await.unwrap();
    let mut out = Vec::new();
    assert!(read_f5_frame(&mut c, F5FramingMode::Hdlc, &mut out)
        .await
        .is_err());

    srv.abort();
}

#[tokio::test]
async fn test_f5_2fa_step2_rejects_reprompt_reecho_and_deleted_cookie() {
    use std::sync::atomic::AtomicU8;

    let (cert, key, fp) = create_self_signed();
    let server_cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mode = Arc::new(AtomicU8::new(1));
    let mode_srv = Arc::clone(&mode);
    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let m = Arc::clone(&mode_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, _hdrs, body) = read_http_request(&mut tls).await;
                if req_line.starts_with("GET /my.policy") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=pre-auth-get; Path=/\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                } else if req_line.starts_with("POST /my.policy") {
                    if !body.contains("_F5_challenge=") {
                        let html = "<form><input type=\"text\" name=\"_F5_challenge\"></form>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=pre-auth-step1; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                            html.len(),
                            html
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                    } else {
                        let resp = match m.load(Ordering::SeqCst) {
                            1 => {
                                let html =
                                    "<form><input type=\"text\" name=\"_F5_challenge\"></form>";
                                format!(
                                    "HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=f5-fresh-reprompt; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                                    html.len(),
                                    html
                                )
                            }
                            2 => "HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=pre-auth-step1; Path=/\r\nContent-Length: 2\r\n\r\nok".to_string(),
                            3 => "HTTP/1.1 302 Found\r\nSet-Cookie: MRHSession=f5-fresh; Path=/\r\nSet-Cookie: MRHSession=deleted; Path=/\r\nContent-Length: 0\r\n\r\n".to_string(),
                            _ => "HTTP/1.1 200 OK\r\nSet-Cookie: MRHSession=pre-auth-get; Path=/\r\nContent-Length: 2\r\n\r\nok".to_string(),
                        };
                        let _ = tls.write_all(resp.as_bytes()).await;
                    }
                }
                let _ = tls.shutdown().await;
            });
        }
    });

    let prof = ProfileConfig {
        provider: VpnProvider::F5,
        host: Some("127.0.0.1".into()),
        port,
        username: Some("carol".into()),
        ..Default::default()
    };

    for (m, expected_err) in [
        (1u8, "re-presented"),
        (2, "re-echoed"),
        (3, "did not issue MRHSession"),
        (4, "re-echoed"),
    ] {
        mode.store(m, Ordering::SeqCst);
        let err = F5Session::connect(
            ConnectContext {
                profile: prof.clone(),
                host: "127.0.0.1".into(),
                port,
                host_header: format!("127.0.0.1:{port}"),
                tls_mode: TlsVerifyMode::PinnedSha256(fp),
                username: "carol".into(),
                password: "f5-password".into(),
                pre_cookie: None,
                wg_private_key: None,
                wg_preshared_key: None,
                bypass_mark: None,
                fallback_addr: None,
                prefer_fallback_addr: false,
            },
            |_| async { Ok("123456".into()) },
        )
        .await
        .err()
        .unwrap_or_else(|| panic!("expected F5 step-2 failure for mode={m}"));
        let msg = format!("{err:#}");
        assert!(
            msg.contains(expected_err),
            "mode={m}: expected {expected_err:?} in {msg:?}"
        );
    }

    srv.abort();
}

#[tokio::test]
async fn test_http_util_caps_overflow_and_crlf_e2e() {
    let (mut c1, mut s1) = tokio::io::duplex(256);
    s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5000000\r\n\r\n")
        .await
        .unwrap();
    assert!(read_http_response_from(&mut c1).await.is_err());

    let (mut c2, mut s2) = tokio::io::duplex(256);
    s2.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n")
        .await
        .unwrap();
    assert!(read_http_response_from(&mut c2).await.is_err());

    assert!(validate_http_request_parts(
        "GET",
        "/",
        "vpn.local\r\nX-Evil: 1",
        "UA",
        None,
        None,
        &[]
    )
    .is_err());
    assert!(validate_http_request_parts(
        "GET",
        "/",
        "vpn.local",
        "UA",
        Some("webvpn=abc\r\nInject: yes"),
        None,
        &[]
    )
    .is_err());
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
