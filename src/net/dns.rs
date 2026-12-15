#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub struct DnsForwarderConfig {
    pub upstreams: Vec<Ipv4Addr>,
    pub dns_suffix: Option<String>,
    pub allow_ipv6: bool,
    pub bind_to_iface: Option<String>,
    pub fwmark: Option<u32>,
}

pub struct DnsForwarderHandle {
    pub port: u16,
    shared_cfg: Arc<RwLock<DnsForwarderConfig>>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl DnsForwarderHandle {
    pub async fn update_config(&self, mut cfg: DnsForwarderConfig) {
        if cfg.upstreams.is_empty() {
            cfg.upstreams = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
        }
        *self.shared_cfg.write().await = cfg;
    }

    pub fn shutdown(self) {
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

pub async fn start_dns_forwarder(mut cfg: DnsForwarderConfig) -> Result<DnsForwarderHandle> {
    if cfg.upstreams.is_empty() {
        cfg.upstreams = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
    }

    // Bind UDP and TCP on the same ephemeral localhost port
    let mut bound = None;
    for _ in 0..16 {
        let udp = UdpSocket::bind("127.0.0.1:0")
            .await
            .context("failed binding local DNS UDP socket")?;
        let port = udp.local_addr()?.port();
        match TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)).await {
            Ok(tcp) => {
                bound = Some((port, udp, tcp));
                break;
            }
            Err(_) => continue,
        }
    }

    let (port, udp_listener, tcp_listener) =
        bound.context("failed binding UDP+TCP DNS forwarder on same port")?;

    let shared = Arc::new(RwLock::new(cfg));
    let udp_arc = Arc::new(udp_listener);

    let udp_cfg = Arc::clone(&shared);
    let udp_sock = Arc::clone(&udp_arc);
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            match udp_sock.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    let pkt = buf[..len].to_vec();
                    let cfg_c = Arc::clone(&udp_cfg);
                    let sock_c = Arc::clone(&udp_sock);
                    tokio::spawn(async move {
                        let snapshot = cfg_c.read().await.clone();
                        if let Ok(reply) = handle_dns_query(&pkt, &snapshot, false).await {
                            let _ = sock_c.send_to(&reply, peer).await;
                        }
                    });
                }
                Err(e) => {
                    warn!("DNS UDP recv error: {e}");
                }
            }
        }
    });

    let tcp_cfg = Arc::clone(&shared);
    let tcp_task = tokio::spawn(async move {
        loop {
            match tcp_listener.accept().await {
                Ok((stream, _peer)) => {
                    let cfg_c = Arc::clone(&tcp_cfg);
                    tokio::spawn(async move {
                        let _ = handle_tcp_client(stream, &cfg_c).await;
                    });
                }
                Err(e) => {
                    warn!("DNS TCP accept error: {e}");
                }
            }
        }
    });

    Ok(DnsForwarderHandle {
        port,
        shared_cfg: shared,
        udp_task,
        tcp_task,
    })
}

async fn handle_tcp_client(mut stream: TcpStream, cfg: &RwLock<DnsForwarderConfig>) -> Result<()> {
    let mut len_buf = [0u8; 2];
    while stream.read_exact(&mut len_buf).await.is_ok() {
        let len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=4096).contains(&len) {
            break;
        }
        let mut req = vec![0u8; len];
        stream.read_exact(&mut req).await?;
        let snapshot = cfg.read().await.clone();
        let reply = handle_dns_query(&req, &snapshot, true).await?;
        let reply_len = (reply.len() as u16).to_be_bytes();
        stream.write_all(&reply_len).await?;
        stream.write_all(&reply).await?;
        stream.flush().await?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

pub fn parse_first_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, next) = read_qname(pkt, 12)?;
    if next + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
    let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
    Some(DnsQuestion {
        qname,
        qtype,
        qclass,
        question_end: next + 4,
    })
}

fn read_qname(pkt: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut after_first = 0usize;
    let mut steps = 0usize;

    loop {
        if offset >= pkt.len() || steps > 64 {
            return None;
        }
        steps += 1;
        let len = pkt[offset];
        if len == 0 {
            if !jumped {
                after_first = offset + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                after_first = offset + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[offset + 1] as usize);
            offset = ptr;
            continue;
        }
        if len > 63 {
            return None;
        }
        let l = len as usize;
        if offset + 1 + l > pkt.len() {
            return None;
        }
        let label = String::from_utf8_lossy(&pkt[offset + 1..offset + 1 + l]).into_owned();
        labels.push(label);
        offset += 1 + l;
    }

    Some((labels.join("."), after_first))
}

fn encode_qname(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let b = label.as_bytes();
        out.push(b.len().min(63) as u8);
        out.extend_from_slice(&b[..b.len().min(63)]);
    }
    out.push(0);
    out
}

pub fn synthesize_nodata_reply(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end.min(query.len()));
    resp.extend_from_slice(&query[..question_end.min(query.len())]);
    if resp.len() >= 12 {
        resp[2] = (query[2] & 0x01) | 0x80; // QR=1, preserve RD
        resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0;
        resp[5] = 1; // QDCOUNT=1
        resp[6] = 0;
        resp[7] = 0; // ANCOUNT=0
        resp[8] = 0;
        resp[9] = 0; // NSCOUNT=0
        resp[10] = 0;
        resp[11] = 0; // ARCOUNT=0
    }
    resp
}

pub fn synthesize_servfail_reply(query: &[u8]) -> Vec<u8> {
    let mut resp = query.to_vec();
    if resp.len() >= 12 {
        resp[2] = (query[2] & 0x01) | 0x80;
        resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
        resp[6..12].fill(0);
    }
    resp
}

/// Builds a modified query replacing the single-label QNAME with `<label>.<suffix>`,
/// preserving header flags, ID, and any trailing OPT/EDNS records.
pub fn rewrite_query_name(query: &[u8], q: &DnsQuestion, new_qname: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.len() + new_qname.len());
    out.extend_from_slice(&query[..12]);
    out.extend_from_slice(&encode_qname(new_qname));
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    if q.question_end < query.len() {
        out.extend_from_slice(&query[q.question_end..]);
    }
    out
}

/// Rewrites an upstream answer for `<label>.<suffix>` back to the client's original `<label>`
/// by updating the Question section to `<label>` and prepending a synthetic CNAME RR
/// `<label> -> <label>.<suffix>`, expanding compressed owner/rdata names from the upstream packet.
pub fn rewrite_suffix_response(
    orig_query: &[u8],
    orig_q: &DnsQuestion,
    expanded_qname: &str,
    upstream_resp: &[u8],
) -> Option<Vec<u8>> {
    if upstream_resp.len() < 12 {
        return None;
    }
    let up_q = parse_first_question(upstream_resp)?;
    let ancount = u16::from_be_bytes([upstream_resp[6], upstream_resp[7]]);
    let nscount = u16::from_be_bytes([upstream_resp[8], upstream_resp[9]]);
    let arcount = u16::from_be_bytes([upstream_resp[10], upstream_resp[11]]);

    let mut out = Vec::with_capacity(upstream_resp.len() + 64);
    // Header
    out.extend_from_slice(&orig_query[0..2]); // ID
    out.extend_from_slice(&upstream_resp[2..4]); // Flags
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&(ancount + 1).to_be_bytes()); // +1 synthetic CNAME
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0 (avoid stale pointer offsets)
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    // Original Question
    out.extend_from_slice(&orig_query[12..orig_q.question_end]);

    // Synthetic CNAME: <orig_q.qname> -> <expanded_qname>
    let target_wire = encode_qname(expanded_qname);
    out.extend_from_slice(&orig_query[12..orig_q.question_end - 4]); // orig QNAME
    out.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
    out.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
    out.extend_from_slice(&target_wire);

    // Copy upstream Answer RRs with decompressed owner & domain-bearing RDATA so pointers stay valid
    let mut cursor = up_q.question_end;
    let total_to_copy = ancount;
    let _ = (nscount, arcount);
    for _ in 0..total_to_copy {
        let (owner, next) = read_qname(upstream_resp, cursor)?;
        if next + 10 > upstream_resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([upstream_resp[next], upstream_resp[next + 1]]);
        let rclass = u16::from_be_bytes([upstream_resp[next + 2], upstream_resp[next + 3]]);
        let ttl = &upstream_resp[next + 4..next + 8];
        let rdlen = u16::from_be_bytes([upstream_resp[next + 8], upstream_resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > upstream_resp.len() {
            return None;
        }

        out.extend_from_slice(&encode_qname(&owner));
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&rclass.to_be_bytes());
        out.extend_from_slice(ttl);

        // Decompress CNAME(5), NS(2), PTR(12) RDATA names if needed
        if matches!(rtype, 2 | 5 | 12) {
            if let Some((target, _)) = read_qname(upstream_resp, rdata_start) {
                let enc = encode_qname(&target);
                out.extend_from_slice(&(enc.len() as u16).to_be_bytes());
                out.extend_from_slice(&enc);
            } else {
                out.extend_from_slice(&(rdlen as u16).to_be_bytes());
                out.extend_from_slice(&upstream_resp[rdata_start..rdata_end]);
            }
        } else {
            out.extend_from_slice(&(rdlen as u16).to_be_bytes());
            out.extend_from_slice(&upstream_resp[rdata_start..rdata_end]);
        }
        cursor = rdata_end;
    }

    Some(out)
}

pub async fn handle_dns_query(
    query: &[u8],
    cfg: &DnsForwarderConfig,
    use_tcp: bool,
) -> Result<Vec<u8>> {
    let Some(q) = parse_first_question(query) else {
        return Ok(synthesize_servfail_reply(query));
    };

    // Block IPv6 AAAA DNS leaks when IPv4-only
    if !cfg.allow_ipv6 && q.qtype == 28 && q.qclass == 1 {
        debug!("synthesizing NODATA for AAAA query {}", q.qname);
        return Ok(synthesize_nodata_reply(query, q.question_end));
    }

    // Single-label suffix expansion if configured
    if !q.qname.is_empty() && !q.qname.contains('.') {
        if let Some(suffix) = cfg.dns_suffix.as_deref().filter(|s| !s.is_empty()) {
            let expanded = format!("{}.{}", q.qname, suffix.trim_start_matches('.'));
            let expanded_q = rewrite_query_name(query, &q, &expanded);
            if let Ok(resp) = forward_to_upstreams(&expanded_q, cfg, use_tcp).await {
                let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(2);
                let ancount = if resp.len() >= 8 {
                    u16::from_be_bytes([resp[6], resp[7]])
                } else {
                    0
                };
                if rcode == 0 && ancount > 0 {
                    if let Some(rewritten) = rewrite_suffix_response(query, &q, &expanded, &resp) {
                        return Ok(rewritten);
                    }
                }
            }
        }
    }

    match forward_to_upstreams(query, cfg, use_tcp).await {
        Ok(resp) => Ok(resp),
        Err(e) => {
            warn!("upstream DNS forward failed for {}: {e:#}", q.qname);
            Ok(synthesize_servfail_reply(query))
        }
    }
}

async fn forward_to_upstreams(
    query: &[u8],
    cfg: &DnsForwarderConfig,
    use_tcp: bool,
) -> Result<Vec<u8>> {
    let mut last_err = None;
    for &upstream in &cfg.upstreams {
        let target = SocketAddr::V4(SocketAddrV4::new(upstream, 53));
        let res = if use_tcp {
            forward_tcp(query, target, cfg).await
        } else {
            forward_udp(query, target, cfg).await
        };
        match res {
            Ok(resp) => {
                // If UDP truncated (TC bit set), transparently retry via TCP
                if !use_tcp && resp.len() >= 3 && (resp[2] & 0x02) != 0 {
                    if let Ok(tcp_resp) = forward_tcp(query, target, cfg).await {
                        return Ok(tcp_resp);
                    }
                }
                return Ok(resp);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no upstream DNS servers configured")))
}

async fn forward_udp(
    query: &[u8],
    target: SocketAddr,
    cfg: &DnsForwarderConfig,
) -> Result<Vec<u8>> {
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    std_sock.set_nonblocking(true)?;
    #[cfg(target_os = "linux")]
    apply_socket_binding(
        std_sock.as_raw_fd(),
        cfg.bind_to_iface.as_deref(),
        cfg.fwmark,
    )?;
    #[cfg(not(target_os = "linux"))]
    let _ = (&cfg.bind_to_iface, &cfg.fwmark);
    let sock = UdpSocket::from_std(std_sock)?;
    sock.connect(target).await?;
    sock.send(query).await?;

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_millis(2500), sock.recv(&mut buf))
        .await
        .with_context(|| format!("UDP DNS timeout talking to {target}"))??;
    buf.truncate(n);
    Ok(buf)
}

async fn forward_tcp(
    query: &[u8],
    target: SocketAddr,
    cfg: &DnsForwarderConfig,
) -> Result<Vec<u8>> {
    let sock = TcpSocket::new_v4()?;
    #[cfg(target_os = "linux")]
    apply_socket_binding(sock.as_raw_fd(), cfg.bind_to_iface.as_deref(), cfg.fwmark)?;
    #[cfg(not(target_os = "linux"))]
    let _ = (&cfg.bind_to_iface, &cfg.fwmark);
    let mut stream = tokio::time::timeout(Duration::from_millis(2500), sock.connect(target))
        .await
        .with_context(|| format!("TCP DNS connect timeout talking to {target}"))??;

    let len_bytes = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_bytes).await?;
    stream.write_all(query).await?;
    stream.flush().await?;

    let mut rlen_buf = [0u8; 2];
    tokio::time::timeout(
        Duration::from_millis(2500),
        stream.read_exact(&mut rlen_buf),
    )
    .await
    .with_context(|| format!("TCP DNS read timeout talking to {target}"))??;
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    if !(12..=65535).contains(&rlen) {
        bail!("invalid TCP DNS response length {rlen}");
    }
    let mut resp = vec![0u8; rlen];
    tokio::time::timeout(Duration::from_millis(2500), stream.read_exact(&mut resp))
        .await
        .with_context(|| format!("TCP DNS payload timeout talking to {target}"))??;
    Ok(resp)
}

#[cfg(target_os = "linux")]
fn apply_socket_binding(
    fd: std::os::fd::RawFd,
    iface: Option<&str>,
    fwmark: Option<u32>,
) -> Result<()> {
    if let Some(mark) = fwmark {
        let val = mark as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            bail!("setsockopt(SO_MARK=0x{mark:x}) failed: {err}");
        }
    }
    if let Some(dev) = iface {
        let c_dev = CString::new(dev)?;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_dev.as_ptr() as *const libc::c_void,
                c_dev.as_bytes_with_nul().len() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            bail!("setsockopt(SO_BINDTODEVICE={dev}) failed: {err}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
    fn test_single_label_suffix_rewrite_response() {
        let orig_q_pkt = build_dns_query(0xabcd, "gitlab", 1);
        let orig_q = parse_first_question(&orig_q_pkt).unwrap();

        // Build upstream response for gitlab.corp.internal -> 10.20.30.40
        let mut up = build_dns_query(0xabcd, "gitlab.corp.internal", 1);
        up[2] = 0x81;
        up[3] = 0x80;
        up[6] = 0;
        up[7] = 1; // ANCOUNT=1
                   // Answer using compressed pointer 0xc00c to QNAME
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
        // Test handle_dns_query logic + local listener UDP & TCP roundtrip using direct local sockets
        let cfg = DnsForwarderConfig {
            upstreams: vec![Ipv4Addr::LOCALHOST],
            dns_suffix: Some("corp.local".into()),
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
        };
        let handle = start_dns_forwarder(cfg.clone()).await.unwrap();

        // Test AAAA interception directly through live UDP listener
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
        assert_eq!(buf[3] & 0x0f, 0); // NOERROR
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0); // ANCOUNT=0
        assert!(n >= 12);

        // Test AAAA interception over live TCP listener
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
}
