use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::TlsAcceptor;

use rusty_vpnclient::config::{ProfileConfig, VpnProvider, WireGuardProfileConfig};
use rusty_vpnclient::providers::anyconnect::cstp::{
    read_cstp_frame, write_cstp_frame, CSTP_DATA, CSTP_DISCONN, CSTP_DPD_REQ, CSTP_DPD_RESP,
};
use rusty_vpnclient::providers::f5::framing::{read_f5_frame, write_f5_frame, F5FramingMode};
use rusty_vpnclient::providers::globalprotect::framing::{
    read_gp_frame, write_gp_frame, GP_ETHERTYPE_IPV4, GP_ETHERTYPE_KEEPALIVE,
};
use rusty_vpnclient::providers::ppp::{
    decode_ppp_frame, encode_ppp_frame, PppEngine, PPP_IP, PPP_IPCP, PPP_LCP,
};
use rusty_vpnclient::providers::tls::{ring_provider, TlsVerifyMode};
use rusty_vpnclient::providers::{ConnectContext, SplitTunnelRoute, VpnSession};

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
async fn test_wireguard_e2e_noise_handshake_and_encrypted_echo() {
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
            dns_servers: vec!["10.64.0.1".into()],
            persistent_keepalive: Some(25),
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

    // Valid IPv4 header (len=20, 10.66.0.2 -> 10.66.0.1)
    let dummy_ipv4 = vec![
        0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 66, 0, 2, 10, 66, 0, 1,
    ];
    let mut out_buf = vec![0u8; 65536];
    let mut rx_buf = vec![0u8; 65536];
    match wg.tunn.encapsulate(&dummy_ipv4, &mut out_buf) {
        TunnResult::WriteToNetwork(enc) => {
            wg.udp.send_to(enc, wg.resolved_addr).await.unwrap();
        }
        other => panic!("expected WriteToNetwork, got {other:?}"),
    }

    let echoed = loop {
        let (n, src) = wg.udp.recv_from(&mut rx_buf).await.unwrap();
        if src != wg.resolved_addr {
            continue;
        }
        if let TunnResult::WriteToTunnelV4(pkt, _) =
            wg.tunn.decapsulate(None, &rx_buf[..n], &mut out_buf)
        {
            break pkt.to_vec();
        }
    };
    assert_eq!(echoed, dummy_ipv4);
    srv_echo_task.await.unwrap();
}

#[tokio::test]
async fn test_anyconnect_e2e_xml_2fa_and_cstp_tunnel() {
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
    let saw_disconn_srv = Arc::clone(&saw_disconn);
    let saw_logout_srv = Arc::clone(&saw_logout);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let sd = Arc::clone(&saw_disconn_srv);
            let sl = Arc::clone(&saw_logout_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, hdrs, body) = read_http_request(&mut tls).await;
                if req_line.starts_with("POST /") {
                    let resp_xml = if body.contains("type=\"init\"") {
                        r#"<config-auth client="vpn" type="auth-request">
<form><input type="text" name="username"/><input type="password" name="password"/></form>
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

                    let f = read_cstp_frame(&mut tls).await.unwrap();
                    assert_eq!(f.pkt_type, CSTP_DPD_REQ);
                    write_cstp_frame(&mut tls, CSTP_DPD_RESP, &f.payload)
                        .await
                        .unwrap();

                    let f_data = read_cstp_frame(&mut tls).await.unwrap();
                    assert_eq!(f_data.pkt_type, CSTP_DATA);
                    write_cstp_frame(&mut tls, CSTP_DATA, &f_data.payload)
                        .await
                        .unwrap();

                    if let Ok(f_end) = read_cstp_frame(&mut tls).await {
                        if f_end.pkt_type == CSTP_DISCONN {
                            sd.store(true, Ordering::SeqCst);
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
            profile: prof,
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
    assert_eq!(
        sess.tunnel_config().dns_suffix.as_deref(),
        Some("anyconnect.local")
    );

    let VpnSession::AnyConnect(mut ac) = sess else {
        panic!("expected AnyConnect variant");
    };
    write_cstp_frame(&mut ac.stream, CSTP_DPD_REQ, b"ping")
        .await
        .unwrap();
    let r1 = read_cstp_frame(&mut ac.stream).await.unwrap();
    assert_eq!(r1.pkt_type, CSTP_DPD_RESP);

    let dummy = vec![0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4];
    write_cstp_frame(&mut ac.stream, CSTP_DATA, &dummy)
        .await
        .unwrap();
    let r2 = read_cstp_frame(&mut ac.stream).await.unwrap();
    assert_eq!(r2.pkt_type, CSTP_DATA);
    assert_eq!(r2.payload, dummy);

    write_cstp_frame(&mut ac.stream, CSTP_DISCONN, &[])
        .await
        .unwrap();
    ac.logout().await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(saw_disconn.load(Ordering::SeqCst));
    assert!(saw_logout.load(Ordering::SeqCst));
    srv.abort();
}

#[tokio::test]
async fn test_globalprotect_e2e_portal_2fa_jnlp_and_framing() {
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

    let saw_logout = Arc::new(AtomicBool::new(false));
    let saw_logout_srv = Arc::clone(&saw_logout);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let sl = Arc::clone(&saw_logout_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, _hdrs, body) = read_http_request(&mut tls).await;
                if req_line.starts_with("POST /ssl-vpn/prelogin.esp") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n<prelogin/>")
                        .await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("POST /ssl-vpn/login.esp") {
                    let xml = if body.contains("inputStr=112233") {
                        r#"<jnlp><application-desc>
<argument></argument>
<argument>gp-cookie-555</argument>
<argument></argument>
<argument>gp-portal</argument>
<argument>bob</argument>
<argument></argument>
<argument></argument>
<argument>CORP</argument>
</application-desc></jnlp>"#
                    } else {
                        r#"<response><respStatus>Challenge</respStatus><challengeMsg>Enter GP Token</challengeMsg></response>"#
                    };
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        xml.len(),
                        xml
                    );
                    let _ = tls.write_all(http.as_bytes()).await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("POST /ssl-vpn/getconfig.esp") {
                    assert!(body.contains("authcookie=gp-cookie-555"));
                    let xml = r#"<response>
<ip-address>10.188.2.5</ip-address>
<gw-address>10.188.2.1</gw-address>
<mtu>1360</mtu>
<dns><member>10.188.0.53</member></dns>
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
                    assert!(req_line.contains("authcookie=gp-cookie-555"));
                    let _ = tls.write_all(b"START_TUNNEL").await;
                    let _ = tls.flush().await;
                    let f = read_gp_frame(&mut tls).await.unwrap();
                    assert_eq!(f.ethertype, GP_ETHERTYPE_IPV4);
                    write_gp_frame(&mut tls, GP_ETHERTYPE_KEEPALIVE, &[])
                        .await
                        .unwrap();
                    write_gp_frame(&mut tls, GP_ETHERTYPE_IPV4, &f.payload)
                        .await
                        .unwrap();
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

    let prof = ProfileConfig {
        provider: VpnProvider::GlobalProtect,
        host: Some("127.0.0.1".into()),
        port,
        username: Some("bob".into()),
        mtu: 1400,
        ..Default::default()
    };

    let sess = VpnSession::connect(
        ConnectContext {
            profile: prof,
            host: "127.0.0.1".into(),
            port,
            host_header: format!("127.0.0.1:{port}"),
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

    assert_eq!(sess.provider(), VpnProvider::GlobalProtect);
    assert_eq!(sess.tunnel_config().local_ip, Ipv4Addr::new(10, 188, 2, 5));
    assert_eq!(sess.tunnel_config().mtu, 1360);

    let VpnSession::GlobalProtect(mut gp) = sess else {
        panic!("expected GlobalProtect variant");
    };
    let pkt = vec![0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];
    write_gp_frame(&mut gp.stream, GP_ETHERTYPE_IPV4, &pkt)
        .await
        .unwrap();
    let ka = read_gp_frame(&mut gp.stream).await.unwrap();
    assert_eq!(ka.ethertype, GP_ETHERTYPE_KEEPALIVE);
    let echo = read_gp_frame(&mut gp.stream).await.unwrap();
    assert_eq!(echo.payload, pkt);

    gp.logout().await;
    assert!(saw_logout.load(Ordering::SeqCst));
    srv.abort();
}

#[tokio::test]
async fn test_f5_e2e_login_xml_and_ppp_tunnel() {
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

    let srv = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            let sh = Arc::clone(&saw_hangup_srv);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let (req_line, hdrs, _body) = read_http_request(&mut tls).await;
                if req_line.starts_with("GET /my.policy") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: LastMRH_Session=pre\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("POST /my.policy") {
                    let _ = tls
                        .write_all(b"HTTP/1.1 302 Found\r\nSet-Cookie: MRHSession=f5-sess-321\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    let _ = tls.shutdown().await;
                } else if req_line.starts_with("GET /vdesk/vpn/index.php3") {
                    assert!(hdrs.iter().any(|(k, v)| k.eq_ignore_ascii_case("cookie")
                        && v.contains("MRHSession=f5-sess-321")));
                    let xml = r#"<favorites><favorite><object>
<DNS>10.99.0.5</DNS>
<DNSSuffix>f5.internal</DNSSuffix>
<hdlc_framing>no</hdlc_framing>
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

                    let mode = F5FramingMode::LengthPrefixed;
                    let mut buf = Vec::new();
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let (_, lcp_req) = decode_ppp_frame(&buf).unwrap();
                    let lcp_id = lcp_req[1];
                    let lcp_opts = lcp_req[4..].to_vec();

                    // Send peer LCP Conf-Req + Ack client LCP Conf-Req
                    let peer_lcp = build_ctrl(PPP_LCP, 1, 10, &[1, 4, 0x05, 0x4a]);
                    write_f5_frame(&mut tls, mode, &peer_lcp).await.unwrap();
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let ack_lcp = build_ctrl(PPP_LCP, 2, lcp_id, &lcp_opts);
                    write_f5_frame(&mut tls, mode, &ack_lcp).await.unwrap();

                    // IPCP handshake
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let (_, ipcp_req) = decode_ppp_frame(&buf).unwrap();
                    let ipcp_id = ipcp_req[1];
                    let ipcp_opts = ipcp_req[4..].to_vec();
                    let peer_ipcp = build_ctrl(PPP_IPCP, 1, 20, &[3, 6, 10, 99, 1, 1]);
                    write_f5_frame(&mut tls, mode, &peer_ipcp).await.unwrap();
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let ack_ipcp = build_ctrl(PPP_IPCP, 2, ipcp_id, &ipcp_opts);
                    write_f5_frame(&mut tls, mode, &ack_ipcp).await.unwrap();

                    // Echo IPv4 packet
                    read_f5_frame(&mut tls, mode, &mut buf).await.unwrap();
                    let (proto, payload) = decode_ppp_frame(&buf).unwrap();
                    assert_eq!(proto, PPP_IP);
                    write_f5_frame(&mut tls, mode, &encode_ppp_frame(PPP_IP, payload))
                        .await
                        .unwrap();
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

    let sess = VpnSession::connect(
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
        |_| async { panic!("unexpected 2FA") },
    )
    .await
    .unwrap();

    assert_eq!(sess.provider(), VpnProvider::F5);
    assert_eq!(sess.tunnel_config().local_ip, Ipv4Addr::new(10, 99, 1, 40));
    assert_eq!(sess.tunnel_config().peer_ip, Ipv4Addr::new(10, 99, 1, 1));

    let VpnSession::F5(mut f5) = sess else {
        panic!("expected F5 variant");
    };
    let pkt = vec![0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4];
    write_f5_frame(
        &mut f5.stream,
        f5.framing_mode,
        &PppEngine::encode_ip_packet(&pkt),
    )
    .await
    .unwrap();

    let mut rbuf = Vec::new();
    read_f5_frame(&mut f5.stream, f5.framing_mode, &mut rbuf)
        .await
        .unwrap();
    match f5.ppp.handle_frame(&rbuf).unwrap() {
        rusty_vpnclient::providers::ppp::PppOutcome::IpPacket(got) => assert_eq!(got, pkt),
        other => panic!("expected IpPacket, got {other:?}"),
    }

    f5.logout().await;
    assert!(saw_hangup.load(Ordering::SeqCst));
    srv.abort();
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
