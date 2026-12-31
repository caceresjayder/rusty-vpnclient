mod forwarder;
mod policy;
mod wire;

pub use forwarder::{
    handle_dns_query, start_dns_forwarder, start_dns_forwarder_with_domains, DnsForwarderConfig,
    DnsForwarderHandle,
};
pub use policy::{
    effective_dns_upstreams, is_doh_canary_domain, is_public_fallback_eligible,
    is_public_fallback_eligible_with_exclusions, is_tailscale_domain,
};
pub use wire::{
    parse_first_question, rewrite_query_name, rewrite_suffix_response, synthesize_nodata_reply,
    synthesize_nxdomain_reply, synthesize_servfail_reply, DnsQuestion,
};

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    use super::forwarder::{
        handle_dns_query_internal, start_dns_forwarder_with_overrides, DnsForwarderState,
    };
    use super::wire::{
        client_edns_udp_payload_size, encode_qname, read_qname, read_qname_wire,
        rewrite_suffix_response_with_limit, MAX_DNS_TCP_MSG_LEN,
    };
    use super::*;

    fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        pkt.extend_from_slice(&encode_qname(name));
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt
    }

    fn build_a_answer(query: &[u8], qend: usize, ip: [u8; 4]) -> Vec<u8> {
        let mut resp = query[..qend].to_vec();
        resp[2] = (query[2] & 0x01) | 0x84; // QR=1, AA=1, preserve RD
        resp[3] = 0x80; // RA=1, NOERROR
        resp[6..8].copy_from_slice(&1u16.to_be_bytes());
        resp[8..12].fill(0);
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&ip);
        resp
    }

    fn build_rcode_reply(query: &[u8], qend: usize, rcode: u8) -> Vec<u8> {
        let mut resp = query[..qend].to_vec();
        resp[2] = (query[2] & 0x01) | 0x80;
        resp[3] = 0x80 | (rcode & 0x0f);
        resp[6..12].fill(0);
        resp
    }

    #[test]
    fn test_parse_question_and_aaaa_nodata() {
        let q = build_dns_query(0x1234, "intranet.corp.local", 28);
        let parsed = parse_first_question(&q).unwrap();
        assert_eq!(parsed.qname, "intranet.corp.local");
        assert_eq!(parsed.qtype, 28);
        assert_eq!(parsed.qclass, 1);

        let nodata = synthesize_nodata_reply(&q, parsed.question_end);
        assert_eq!(&nodata[0..2], &[0x12, 0x34]);
        assert_eq!(nodata[2] & 0x80, 0x80); // QR=1
        assert_eq!(nodata[3] & 0x0f, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([nodata[6], nodata[7]]), 0);
    }

    #[test]
    fn test_compression_pointer_loops_forward_and_wire_cap() {
        // 1. Self-loop pointer at offset 12 -> 12
        let mut self_loop = vec![0u8; 12];
        self_loop[5] = 1;
        self_loop.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(parse_first_question(&self_loop).is_none());

        // 2. Forward pointer at offset 12 -> 20
        let mut fwd = vec![0u8; 12];
        fwd[5] = 1;
        fwd.extend_from_slice(&[0xc0, 0x14, 0, 1, 0, 1, 0, 0]);
        fwd.extend_from_slice(&[3, b'f', b'o', b'o', 0]);
        assert!(parse_first_question(&fwd).is_none());

        // 3. Pointer pointing into header (< 12)
        let mut hdr_ptr = vec![0u8; 12];
        hdr_ptr[5] = 1;
        hdr_ptr.extend_from_slice(&[0xc0, 0x00, 0, 1, 0, 1]);
        assert!(parse_first_question(&hdr_ptr).is_none());

        // 4. Nested backwards-jump amplification attempt exceeding 255-byte name cap
        let mut big = vec![0u8; 12];
        big[5] = 1;
        // 4 labels of 60 bytes each (244 bytes + root = 245 bytes)
        let base_off = big.len();
        big.push(60);
        big.extend(std::iter::repeat_n(b'a', 60));
        big.push(0);
        let seg1_off = big.len();
        big.push(60);
        big.extend(std::iter::repeat_n(b'b', 60));
        big.extend_from_slice(&[0xc0, base_off as u8]);
        let seg2_off = big.len();
        big.push(60);
        big.extend(std::iter::repeat_n(b'c', 60));
        big.extend_from_slice(&[0xc0, seg1_off as u8]);
        let seg3_off = big.len();
        big.push(60);
        big.extend(std::iter::repeat_n(b'd', 60));
        big.extend_from_slice(&[0xc0, seg2_off as u8]);
        let seg4_off = big.len();
        big.push(60);
        big.extend(std::iter::repeat_n(b'e', 60));
        big.extend_from_slice(&[0xc0, seg3_off as u8]);
        assert!(read_qname_wire(&big, seg4_off).is_none());

        // 5. Raw non-UTF8 label byte preserved verbatim in rewrite_suffix_response
        let orig_q_pkt = build_dns_query(0x7777, "host", 1);
        let orig_q = parse_first_question(&orig_q_pkt).unwrap();
        let mut up = orig_q_pkt[..12].to_vec();
        up[2] = 0x81;
        up[3] = 0x80;
        up[7] = 1; // ANCOUNT=1
                   // QNAME with raw 0xff byte label
        up.extend_from_slice(&[4, b'h', b'o', 0xff, b't', 0, 0, 1, 0, 1]);
        // Answer with pointer to QNAME -> A 10.0.0.5
        up.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 5]);
        let rewritten =
            rewrite_suffix_response(&orig_q_pkt, &orig_q, "host.corp.internal", &up).unwrap();
        // Verify raw 0xff byte survived in the answer RR owner name.
        assert!(rewritten
            .windows(6)
            .any(|w| w == [4, b'h', b'o', 0xff, b't', 0]));

        // 6. Amplification past 65535-byte TCP cap returns None instead of expanding/truncating
        let mut amp = build_dns_query(0x8888, "a.b", 16);
        amp[2] = 0x81;
        amp[3] = 0x80;
        // Build a 240-byte uncompressed name at offset 12 (question is replaced with a long name)
        let mut amp_pkt = vec![0u8; 12];
        amp_pkt[2] = 0x81;
        amp_pkt[3] = 0x80;
        amp_pkt[5] = 1;
        let long_name_off = amp_pkt.len();
        for _ in 0..3 {
            amp_pkt.push(60);
            amp_pkt.extend(std::iter::repeat_n(b'x', 60));
        }
        amp_pkt.push(50);
        amp_pkt.extend(std::iter::repeat_n(b'y', 50));
        amp_pkt.push(0); // 235 bytes total
        amp_pkt.extend_from_slice(&[0, 5, 0, 1]); // QTYPE=CNAME, IN
        let n_answers: u16 = 200; // 200 * (235 + 10 + 235) = 96,000 bytes > 65535
        amp_pkt[6..8].copy_from_slice(&n_answers.to_be_bytes());
        for _ in 0..n_answers {
            amp_pkt.extend_from_slice(&[0xc0, long_name_off as u8]); // owner ptr
            amp_pkt.extend_from_slice(&5u16.to_be_bytes()); // CNAME
            amp_pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
            amp_pkt.extend_from_slice(&60u32.to_be_bytes());
            amp_pkt.extend_from_slice(&2u16.to_be_bytes()); // rdlen = 2 (ptr)
            amp_pkt.extend_from_slice(&[0xc0, long_name_off as u8]); // target ptr
        }
        assert!(amp_pkt.len() < MAX_DNS_TCP_MSG_LEN);
        assert!(
            rewrite_suffix_response(&orig_q_pkt, &orig_q, "host.corp.internal", &amp_pkt).is_none()
        );
    }

    #[test]
    fn test_single_label_suffix_rewrite_response() {
        let orig_q_pkt = build_dns_query(0xabcd, "gitlab", 1);
        let orig_q = parse_first_question(&orig_q_pkt).unwrap();

        let mut up = build_dns_query(0xabcd, "gitlab.corp.internal", 1);
        up[2] = 0x81;
        up[3] = 0x80;
        up[6] = 0;
        up[7] = 1; // ANCOUNT=1
        up.extend_from_slice(&[0xc0, 0x0c]);
        up.extend_from_slice(&1u16.to_be_bytes()); // A
        up.extend_from_slice(&1u16.to_be_bytes()); // IN
        up.extend_from_slice(&300u32.to_be_bytes());
        up.extend_from_slice(&4u16.to_be_bytes());
        up.extend_from_slice(&[10, 20, 30, 40]);

        let rewritten =
            rewrite_suffix_response(&orig_q_pkt, &orig_q, "gitlab.corp.internal", &up).unwrap();
        assert_eq!(u16::from_be_bytes([rewritten[6], rewritten[7]]), 2); // CNAME + A
        let rq = parse_first_question(&rewritten).unwrap();
        assert_eq!(rq.qname, "gitlab");
    }

    #[tokio::test]
    async fn test_live_forwarder_udp_and_tcp_against_local_mock() {
        let cfg = DnsForwarderConfig {
            upstreams: vec![Ipv4Addr::LOCALHOST],
            dns_suffix: Some("corp.local".into()),
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: false,
            fallback_bypass_mark: None,
            tailscale_dns: None,
        };
        let handle = start_dns_forwarder(cfg).await.unwrap();

        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp
            .connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, handle.port))
            .await
            .unwrap();
        let aaaa_q = build_dns_query(0x2222, "example.com", 28);
        client_udp.send(&aaaa_q).await.unwrap();
        let mut buf = [0u8; 512];
        let n = client_udp.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[0..2], &[0x22, 0x22]);
        assert_eq!(buf[3] & 0x0f, 0);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0);
        assert!(n >= 12);

        let mut client_tcp =
            TcpStream::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, handle.port))
                .await
                .unwrap();
        let len_b = (aaaa_q.len() as u16).to_be_bytes();
        client_tcp.write_all(&len_b).await.unwrap();
        client_tcp.write_all(&aaaa_q).await.unwrap();
        let mut rlen_b = [0u8; 2];
        client_tcp.read_exact(&mut rlen_b).await.unwrap();
        let rlen = u16::from_be_bytes(rlen_b) as usize;
        let mut rbuf = vec![0u8; rlen];
        client_tcp.read_exact(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[0..2], &[0x22, 0x22]);
        assert_eq!(rbuf[3] & 0x0f, 0);

        handle.shutdown();
    }

    #[tokio::test]
    async fn test_forward_tcp_rejects_bad_txid_and_qr() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for mode in [0u8, 1u8] {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut lbuf = [0u8; 2];
                    let _ = stream.read_exact(&mut lbuf).await;
                    let qlen = u16::from_be_bytes(lbuf) as usize;
                    let mut q = vec![0u8; qlen];
                    let _ = stream.read_exact(&mut q).await;
                    if mode == 0 {
                        // Wrong TXID
                        q[0] ^= 0xff;
                        q[2] |= 0x80;
                    } else {
                        // QR == 0
                        q[2] &= 0x7f;
                    }
                    let _ = stream.write_all(&(q.len() as u16).to_be_bytes()).await;
                    let _ = stream.write_all(&q).await;
                }
            }
        });

        let cfg = DnsForwarderConfig {
            upstreams: vec![Ipv4Addr::new(10, 99, 0, 53)],
            dns_suffix: None,
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: false,
            fallback_bypass_mark: None,
            tailscale_dns: None,
        };
        let state = DnsForwarderState::new(cfg.clone(), Vec::new(), Some(vec![addr]), None, None);
        let q = build_dns_query(0x5555, "example.com", 1);
        let r1 = handle_dns_query_internal(&q, &cfg, &[], true, Some(&state), &[addr])
            .await
            .unwrap();
        assert_eq!(r1[3] & 0x0f, 2); // SERVFAIL because wrong TXID rejected
        let r2 = handle_dns_query_internal(&q, &cfg, &[], true, Some(&state), &[addr])
            .await
            .unwrap();
        assert_eq!(r2[3] & 0x0f, 2); // SERVFAIL because QR==0 rejected
        srv.abort();
    }

    #[test]
    fn test_effective_upstreams_and_servfail_truncates_edns0_opt() {
        assert_eq!(
            effective_dns_upstreams(&[
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::new(224, 0, 0, 1),
                Ipv4Addr::BROADCAST,
                Ipv4Addr::new(169, 254, 1, 1),
                Ipv4Addr::new(100, 100, 100, 100),
                Ipv4Addr::new(10, 99, 0, 53),
                Ipv4Addr::new(10, 99, 0, 53),
            ]),
            vec![Ipv4Addr::new(10, 99, 0, 53)]
        );
        assert_eq!(
            effective_dns_upstreams(&[Ipv4Addr::LOCALHOST]),
            vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)]
        );

        let mut q = build_dns_query(0x4242, "example.com", 1);
        let q_parsed = parse_first_question(&q).unwrap();
        q[11] = 1;
        q.extend_from_slice(&[
            0x00, 0x00, 41, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(
            client_edns_udp_payload_size(&q, q_parsed.question_end),
            1232
        );

        let sf = synthesize_servfail_reply(&q);
        assert_eq!(sf.len(), q_parsed.question_end);
        assert_eq!(sf[3] & 0x0f, 2);
        assert_eq!(u16::from_be_bytes([sf[10], sf[11]]), 0);
    }

    #[test]
    fn test_doh_canary_and_suffix_rewrite_mx_soa_srv_and_truncation() {
        assert!(is_doh_canary_domain("use-application-dns.net."));
        assert!(is_doh_canary_domain("_dns.resolver.arpa"));
        assert!(is_doh_canary_domain("sub.mask.icloud.com"));
        assert!(is_doh_canary_domain("mask-h2.icloud.com"));
        assert!(!is_doh_canary_domain("evil-use-application-dns.net"));

        let orig = build_dns_query(0x9999, "mail", 15);
        let orig_q = parse_first_question(&orig).unwrap();
        let mut up = build_dns_query(0x9999, "mail.corp.internal", 15);
        up[2] = 0x85;
        up[3] = 0xa0;
        up[7] = 1;
        up.extend_from_slice(&[0xc0, 0x0c]);
        up.extend_from_slice(&15u16.to_be_bytes());
        up.extend_from_slice(&1u16.to_be_bytes());
        up.extend_from_slice(&120u32.to_be_bytes());
        up.extend_from_slice(&4u16.to_be_bytes());
        up.extend_from_slice(&10u16.to_be_bytes());
        up.extend_from_slice(&[0xc0, 0x0c]);

        let rewritten = rewrite_suffix_response(&orig, &orig_q, "mail.corp.internal", &up).unwrap();
        assert_eq!(rewritten[2] & 0x04, 0);
        assert_eq!(rewritten[3] & 0x20, 0);
        let rq = parse_first_question(&rewritten).unwrap();
        let (_, cname_next) = read_qname(&rewritten, rq.question_end).unwrap();
        let cname_rdlen =
            u16::from_be_bytes([rewritten[cname_next + 8], rewritten[cname_next + 9]]) as usize;
        let mx_offset = cname_next + 10 + cname_rdlen;
        let (_, mx_next) = read_qname(&rewritten, mx_offset).unwrap();
        let (mx_exch, _) = read_qname(&rewritten, mx_next + 10 + 2).unwrap();
        assert_eq!(mx_exch, "mail.corp.internal");

        let trunc =
            rewrite_suffix_response_with_limit(&orig, &orig_q, "mail.corp.internal", &up, Some(50))
                .unwrap();
        assert_eq!(trunc.len(), orig_q.question_end);
        assert_ne!(trunc[2] & 0x02, 0);
        assert_eq!(u16::from_be_bytes([trunc[6], trunc[7]]), 0);
    }

    #[tokio::test]
    async fn test_hedged_failover_records_failure_on_silent_primary() {
        let dead_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();

        let live_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let live_addr = live_sock.local_addr().unwrap();
        let live_srv = Arc::clone(&live_sock);
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = live_srv.recv_from(&mut buf).await {
                if let Some(q) = parse_first_question(&buf[..n]) {
                    let mut resp = buf[..q.question_end].to_vec();
                    resp[2] = (buf[2] & 0x01) | 0x80;
                    if q.qname == "truncated.test" {
                        resp[2] |= 0x02;
                    }
                    resp[3] = 0x80;
                    resp[6..12].fill(0);
                    let _ = live_srv.send_to(&resp, peer).await;
                }
            }
        });

        let cfg = DnsForwarderConfig {
            upstreams: vec![Ipv4Addr::new(10, 99, 0, 53), Ipv4Addr::new(10, 99, 0, 54)],
            dns_suffix: Some("corp.local".into()),
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: false,
            fallback_bypass_mark: None,
            tailscale_dns: None,
        };
        let handle = start_dns_forwarder_with_overrides(
            cfg,
            Vec::new(),
            Some(vec![dead_addr, live_addr]),
            None,
        )
        .await
        .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, handle.port))
            .await
            .unwrap();

        let t0 = Instant::now();
        let q1 = build_dns_query(0x1001, "api.corp.local", 1);
        client.send(&q1).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = client.recv(&mut buf).await.unwrap();
        assert!(
            t0.elapsed() < Duration::from_millis(1200),
            "hedged failover took {:?}",
            t0.elapsed()
        );
        assert_eq!(&buf[0..2], &[0x10, 0x01]);
        assert_eq!(buf[3] & 0x0f, 0);
        assert!(n >= 12);
        assert_eq!(
            handle.upstream_failure_count(dead_addr),
            1,
            "silent primary must be recorded as failed when secondary wins the hedge"
        );
        assert_eq!(handle.upstream_failure_count(live_addr), 0);

        let q_tc = build_dns_query(0x1002, "truncated.test", 1);
        client.send(&q_tc).await.unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_ne!(buf[2] & 0x02, 0);
        assert_eq!(
            handle.upstream_failure_count(dead_addr),
            2,
            "second hedged loss should put dead primary into cooldown"
        );

        let q_doh = build_dns_query(0x1003, "use-application-dns.net", 1);
        client.send(&q_doh).await.unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0f, 3);

        handle.set_tunnel_ready(false);
        let t_down = Instant::now();
        let q_aaaa = build_dns_query(0x1004, "example.com", 28);
        client.send(&q_aaaa).await.unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0f, 2);
        assert!(t_down.elapsed() < Duration::from_millis(150));

        let q_a = build_dns_query(0x1005, "example.com", 1);
        client.send(&q_a).await.unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0f, 2);

        srv_task.abort();
        handle.shutdown();
    }

    #[test]
    fn test_is_public_fallback_eligible_and_vpn_domain_exclusion() {
        assert!(is_public_fallback_eligible("admin.auth.example.com."));
        assert!(is_public_fallback_eligible("api.github.com"));
        assert!(!is_public_fallback_eligible("gitlab"));
        assert!(!is_public_fallback_eligible("printer.local"));
        assert!(!is_public_fallback_eligible("db.corp.internal."));
        assert!(!is_public_fallback_eligible("router.lan"));
        assert!(!is_public_fallback_eligible("app.corp"));
        assert!(!is_public_fallback_eligible("laptop.example.ts.net"));
        assert!(!is_public_fallback_eligible("1.1.10.10.in-addr.arpa"));

        let vpn_domains = vec!["mycorp.com".to_string(), ".partner.io.".to_string()];
        assert!(!is_public_fallback_eligible_with_exclusions(
            "secret.mycorp.com",
            Some("corp.net"),
            &vpn_domains
        ));
        assert!(!is_public_fallback_eligible_with_exclusions(
            "db.corp.net",
            Some("corp.net"),
            &vpn_domains
        ));
        assert!(!is_public_fallback_eligible_with_exclusions(
            "partner.io",
            Some("corp.net"),
            &vpn_domains
        ));
        assert!(is_public_fallback_eligible_with_exclusions(
            "notmycorp.com",
            Some("corp.net"),
            &vpn_domains
        ));
        assert!(is_public_fallback_eligible_with_exclusions(
            "api.github.com",
            Some("corp.net"),
            &vpn_domains
        ));
    }

    #[tokio::test]
    async fn test_split_horizon_nxdomain_fallback_excludes_vpn_domains() {
        let vpn_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let vpn_addr = vpn_sock.local_addr().unwrap();
        let vpn_srv = Arc::clone(&vpn_sock);
        let vpn_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = vpn_srv.recv_from(&mut buf).await {
                if let Some(q) = parse_first_question(&buf[..n]) {
                    let resp = match q.qname.as_str() {
                        "app.example.com" => {
                            build_a_answer(&buf[..n], q.question_end, [10, 10, 1, 100])
                        }
                        "servfail.example.com" => build_rcode_reply(&buf[..n], q.question_end, 2),
                        _ => build_rcode_reply(&buf[..n], q.question_end, 3),
                    };
                    let _ = vpn_srv.send_to(&resp, peer).await;
                }
            }
        });

        let vpn2_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let vpn2_addr = vpn2_sock.local_addr().unwrap();
        let vpn2_srv = Arc::clone(&vpn2_sock);
        let vpn2_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = vpn2_srv.recv_from(&mut buf).await {
                if let Some(q) = parse_first_question(&buf[..n]) {
                    let resp = match q.qname.as_str() {
                        "servfail.example.com" => {
                            build_a_answer(&buf[..n], q.question_end, [10, 10, 1, 100])
                        }
                        _ => build_rcode_reply(&buf[..n], q.question_end, 3),
                    };
                    let _ = vpn2_srv.send_to(&resp, peer).await;
                }
            }
        });

        let pub_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let pub_addr = pub_sock.local_addr().unwrap();
        let pub_srv = Arc::clone(&pub_sock);
        let pub_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = pub_srv.recv_from(&mut buf).await {
                if let Some(q) = parse_first_question(&buf[..n]) {
                    let resp = match q.qname.as_str() {
                        "admin.auth.example.com" => {
                            build_a_answer(&buf[..n], q.question_end, [198, 51, 100, 150])
                        }
                        "secret.internal" | "hidden.acme.com" | "portal.corp.org" => {
                            build_a_answer(&buf[..n], q.question_end, [1, 2, 3, 4])
                        }
                        _ => build_rcode_reply(&buf[..n], q.question_end, 3),
                    };
                    let _ = pub_srv.send_to(&resp, peer).await;
                }
            }
        });

        let cfg_on = DnsForwarderConfig {
            upstreams: vec![Ipv4Addr::new(10, 99, 0, 53), Ipv4Addr::new(10, 99, 0, 54)],
            dns_suffix: Some("acme.com".into()),
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: true,
            fallback_bypass_mark: None,
            tailscale_dns: None,
        };
        let handle = start_dns_forwarder_with_overrides(
            cfg_on.clone(),
            vec!["corp.org".into()],
            Some(vec![vpn_addr, vpn2_addr]),
            Some(vec![pub_addr]),
        )
        .await
        .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, handle.port))
            .await
            .unwrap();
        let mut rbuf = [0u8; 512];

        client
            .send(&build_dns_query(0x3001, "app.example.com", 1))
            .await
            .unwrap();
        let n = client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 0);
        assert_eq!(&rbuf[n - 4..n], &[10, 10, 1, 100]);

        client
            .send(&build_dns_query(0x3002, "admin.auth.example.com", 1))
            .await
            .unwrap();
        let n = client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 0);
        assert_eq!(&rbuf[n - 4..n], &[198, 51, 100, 150]);

        // Private suffix (.internal) and VPN suffix/domains (acme.com, corp.org) stay NXDOMAIN.
        for (id, host) in [
            (0x3003, "secret.internal"),
            (0x3006, "hidden.acme.com"),
            (0x3007, "portal.corp.org"),
        ] {
            client.send(&build_dns_query(id, host, 1)).await.unwrap();
            client.recv(&mut rbuf).await.unwrap();
            assert_eq!(rbuf[3] & 0x0f, 3, "{host} must not fall back on NXDOMAIN");
        }

        client
            .send(&build_dns_query(0x3004, "servfail.example.com", 1))
            .await
            .unwrap();
        let n = client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 0);
        assert_eq!(&rbuf[n - 4..n], &[10, 10, 1, 100]);

        handle
            .update_config(DnsForwarderConfig {
                fallback_on_nxdomain: false,
                ..cfg_on
            })
            .await;
        client
            .send(&build_dns_query(0x3005, "admin.auth.example.com", 1))
            .await
            .unwrap();
        client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 3);

        vpn_task.abort();
        vpn2_task.abort();
        pub_task.abort();
        handle.shutdown();
    }

    #[tokio::test]
    async fn test_tailscale_magicdns_routing_bypasses_vpn_tunnel() {
        assert!(is_tailscale_domain("laptop.example.ts.net."));
        assert!(is_tailscale_domain("TS.NET"));
        assert!(!is_tailscale_domain("not-ts.net"));

        let vpn_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let vpn_addr = vpn_sock.local_addr().unwrap();
        let vpn_srv = Arc::clone(&vpn_sock);
        let vpn_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = vpn_srv.recv_from(&mut buf).await {
                if let Some(q) = parse_first_question(&buf[..n]) {
                    let resp = build_rcode_reply(&buf[..n], q.question_end, 3);
                    let _ = vpn_srv.send_to(&resp, peer).await;
                }
            }
        });

        let ts_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let ts_addr = ts_sock.local_addr().unwrap();
        let ts_srv = Arc::clone(&ts_sock);
        let ts_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = ts_srv.recv_from(&mut buf).await {
                if let Some(q) = parse_first_question(&buf[..n]) {
                    let resp = build_a_answer(&buf[..n], q.question_end, [100, 64, 100, 115]);
                    let _ = ts_srv.send_to(&resp, peer).await;
                }
            }
        });

        let cfg = DnsForwarderConfig {
            upstreams: vec![Ipv4Addr::new(10, 99, 0, 53)],
            dns_suffix: None,
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: false,
            fallback_bypass_mark: None,
            tailscale_dns: Some(Ipv4Addr::new(100, 100, 100, 100)),
        };
        let state = DnsForwarderState::new(
            cfg.clone(),
            Vec::new(),
            Some(vec![vpn_addr]),
            None,
            Some(ts_addr),
        );
        state.tunnel_ready.store(false, Ordering::SeqCst);
        let q = build_dns_query(0x7001, "box.example.ts.net", 1);
        let resp = handle_dns_query_internal(&q, &cfg, &[], false, Some(&state), &[vpn_addr])
            .await
            .unwrap();
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 100, 115]);

        vpn_task.abort();
        ts_task.abort();
    }
}
