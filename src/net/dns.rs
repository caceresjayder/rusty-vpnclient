use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{RwLock, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, warn};

const TOTAL_FORWARD_DEADLINE: Duration = Duration::from_millis(2500);
const HEDGE_STAGGER: Duration = Duration::from_millis(350);
const MAX_INFLIGHT_UDP: usize = 256;
const MAX_TCP_CLIENTS: usize = 64;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);

const PUBLIC_FALLBACK_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
const VPN_FALLBACK_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
pub struct DnsForwarderConfig {
    pub upstreams: Vec<Ipv4Addr>,
    pub dns_suffix: Option<String>,
    pub allow_ipv6: bool,
    pub bind_to_iface: Option<String>,
    pub fwmark: Option<u32>,
    pub fallback_on_nxdomain: bool,
    pub fallback_bypass_mark: Option<u32>,
    pub tailscale_dns: Option<Ipv4Addr>,
}

/// Normalizes VPN DNS upstream servers by filtering unspecified/loopback addresses,
/// deduplicating while preserving order, and falling back to `[1.1.1.1, 8.8.8.8]`.
pub fn effective_dns_upstreams(raw: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for &ip in raw {
        if !ip.is_unspecified() && !ip.is_loopback() && !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        out.push(Ipv4Addr::new(1, 1, 1, 1));
        out.push(Ipv4Addr::new(8, 8, 8, 8));
    }
    out
}

#[derive(Debug, Clone, Default)]
struct UpstreamHealth {
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
}

struct DnsForwarderState {
    cfg: RwLock<Arc<DnsForwarderConfig>>,
    target_override: Option<Vec<SocketAddr>>,
    fallback_target_override: Option<Vec<SocketAddr>>,
    tailscale_target_override: Option<SocketAddr>,
    tunnel_ready: AtomicBool,
    health: std::sync::Mutex<HashMap<SocketAddr, UpstreamHealth>>,
    vpn_fallback_cooldown: std::sync::Mutex<Option<Instant>>,
}

impl DnsForwarderState {
    fn new(
        cfg: DnsForwarderConfig,
        target_override: Option<Vec<SocketAddr>>,
        fallback_target_override: Option<Vec<SocketAddr>>,
        tailscale_target_override: Option<SocketAddr>,
    ) -> Self {
        Self {
            cfg: RwLock::new(Arc::new(cfg)),
            target_override,
            fallback_target_override,
            tailscale_target_override,
            tunnel_ready: AtomicBool::new(true),
            health: std::sync::Mutex::new(HashMap::new()),
            vpn_fallback_cooldown: std::sync::Mutex::new(None),
        }
    }

    fn resolve_targets(&self, cfg: &DnsForwarderConfig) -> Vec<SocketAddr> {
        if let Some(ref ov) = self.target_override {
            return ov.clone();
        }
        cfg.upstreams
            .iter()
            .map(|ip| SocketAddr::V4(SocketAddrV4::new(*ip, 53)))
            .collect()
    }

    fn clear_health(&self) {
        if let Ok(mut guard) = self.health.lock() {
            guard.clear();
        }
        if let Ok(mut guard) = self.vpn_fallback_cooldown.lock() {
            *guard = None;
        }
    }

    fn is_vpn_fallback_cooled_down(&self) -> bool {
        self.vpn_fallback_cooldown
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| until > Instant::now())
    }

    fn set_vpn_fallback_cooldown(&self) {
        if let Ok(mut guard) = self.vpn_fallback_cooldown.lock() {
            *guard = Some(Instant::now() + VPN_FALLBACK_COOLDOWN);
        }
    }

    fn record_success(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.health.lock() {
            guard.remove(&addr);
        }
    }

    fn record_failure(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.health.lock() {
            let entry = guard.entry(addr).or_default();
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
            if entry.consecutive_failures >= 2 {
                let backoff_secs =
                    u64::from(15u32.saturating_mul(entry.consecutive_failures - 1).min(30));
                entry.cooldown_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
            }
        }
    }

    fn is_tunnel_ready(&self) -> bool {
        self.tunnel_ready.load(Ordering::SeqCst)
    }

    fn all_degraded(&self, targets: &[SocketAddr]) -> bool {
        if !self.is_tunnel_ready() || targets.is_empty() {
            return true;
        }
        let Ok(guard) = self.health.lock() else {
            return false;
        };
        let now = Instant::now();
        targets.iter().all(|addr| {
            guard
                .get(addr)
                .and_then(|u| u.cooldown_until)
                .is_some_and(|until| until > now)
        })
    }

    fn order_targets(&self, targets: &[SocketAddr]) -> Vec<SocketAddr> {
        let Ok(guard) = self.health.lock() else {
            return targets.to_vec();
        };
        let now = Instant::now();
        let mut healthy = Vec::with_capacity(targets.len());
        let mut cooled = Vec::new();
        for &addr in targets {
            let in_cooldown = guard
                .get(&addr)
                .and_then(|u| u.cooldown_until)
                .is_some_and(|until| until > now);
            if in_cooldown {
                cooled.push(addr);
            } else {
                healthy.push(addr);
            }
        }
        healthy.extend(cooled);
        healthy
    }
}

pub struct DnsForwarderHandle {
    pub port: u16,
    state: Arc<DnsForwarderState>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
}

impl DnsForwarderHandle {
    pub async fn current_config(&self) -> Arc<DnsForwarderConfig> {
        Arc::clone(&*self.state.cfg.read().await)
    }

    pub async fn update_config(&self, mut cfg: DnsForwarderConfig) {
        cfg.upstreams = effective_dns_upstreams(&cfg.upstreams);
        *self.state.cfg.write().await = Arc::new(cfg);
        self.state.clear_health();
    }

    pub fn set_tunnel_ready(&self, ready: bool) {
        self.state.tunnel_ready.store(ready, Ordering::SeqCst);
        if ready {
            self.state.clear_health();
        }
    }

    pub fn shutdown(self) {
        self.udp_task.abort();
        self.tcp_task.abort();
    }
}

pub async fn start_dns_forwarder(cfg: DnsForwarderConfig) -> Result<DnsForwarderHandle> {
    start_dns_forwarder_with_overrides(cfg, None, None).await
}

async fn start_dns_forwarder_with_overrides(
    mut cfg: DnsForwarderConfig,
    target_override: Option<Vec<SocketAddr>>,
    fallback_target_override: Option<Vec<SocketAddr>>,
) -> Result<DnsForwarderHandle> {
    cfg.upstreams = effective_dns_upstreams(&cfg.upstreams);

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

    let state = Arc::new(DnsForwarderState::new(
        cfg,
        target_override,
        fallback_target_override,
        None,
    ));
    let udp_arc = Arc::new(udp_listener);

    let udp_state = Arc::clone(&state);
    let udp_sock = Arc::clone(&udp_arc);
    let udp_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_UDP));
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            match udp_sock.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    let pkt = buf[..len].to_vec();
                    let Ok(permit) = Arc::clone(&udp_sem).try_acquire_owned() else {
                        let reply = synthesize_servfail_reply(&pkt);
                        let _ = udp_sock.send_to(&reply, peer).await;
                        continue;
                    };
                    let st = Arc::clone(&udp_state);
                    let sock_c = Arc::clone(&udp_sock);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let snapshot = Arc::clone(&*st.cfg.read().await);
                        let targets = st.resolve_targets(&snapshot);
                        if let Ok(reply) =
                            handle_dns_query_internal(&pkt, &snapshot, false, Some(&st), &targets)
                                .await
                        {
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

    let tcp_state = Arc::clone(&state);
    let tcp_sem = Arc::new(Semaphore::new(MAX_TCP_CLIENTS));
    let tcp_task = tokio::spawn(async move {
        loop {
            match tcp_listener.accept().await {
                Ok((stream, _peer)) => {
                    let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = Arc::clone(&tcp_state);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_tcp_client(stream, &st).await;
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
        state,
        udp_task,
        tcp_task,
    })
}

async fn handle_tcp_client(mut stream: TcpStream, state: &DnsForwarderState) -> Result<()> {
    let mut len_buf = [0u8; 2];
    loop {
        match tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) | Err(_) => break,
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if !(12..=4096).contains(&len) {
            break;
        }
        let mut req = vec![0u8; len];
        tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut req)).await??;
        let snapshot = Arc::clone(&*state.cfg.read().await);
        let targets = state.resolve_targets(&snapshot);
        let reply = handle_dns_query_internal(&req, &snapshot, true, Some(state), &targets).await?;
        let reply_len = (reply.len() as u16).to_be_bytes();
        tokio::time::timeout(TCP_IO_TIMEOUT, async {
            stream.write_all(&reply_len).await?;
            stream.write_all(&reply).await?;
            stream.flush().await?;
            anyhow::Ok(())
        })
        .await??;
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

pub fn synthesize_nxdomain_reply(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end.min(query.len()));
    resp.extend_from_slice(&query[..question_end.min(query.len())]);
    if resp.len() >= 12 {
        resp[2] = (query[2] & 0x79) | 0x80; // QR=1, preserve opcode + RD, clear AA/TC
        resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        resp[4] = 0;
        resp[5] = 1; // QDCOUNT=1
        resp[6..12].fill(0);
    }
    resp
}

pub fn synthesize_servfail_reply(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return query.to_vec();
    }
    let (end, qdcount) = if let Some(q) = parse_first_question(query) {
        (q.question_end.min(query.len()), 1u16)
    } else {
        (12, 0u16)
    };
    let mut resp = Vec::with_capacity(end);
    resp.extend_from_slice(&query[..end]);
    resp[2] = (query[2] & 0x79) | 0x80; // QR=1, preserve opcode + RD, clear AA/TC
    resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
    resp[4..6].copy_from_slice(&qdcount.to_be_bytes());
    resp[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp
}

/// Returns `true` when `qname` is `ts.net` or a subdomain (`*.ts.net`).
pub fn is_tailscale_domain(qname: &str) -> bool {
    let normalized = qname.trim_end_matches('.').to_ascii_lowercase();
    normalized == "ts.net" || (normalized.len() > 6 && normalized.ends_with(".ts.net"))
}

pub fn is_doh_canary_domain(qname: &str) -> bool {
    let normalized = qname.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    const CANARIES: [&str; 4] = [
        "use-application-dns.net",
        "_dns.resolver.arpa",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    ];
    CANARIES.iter().any(|&c| {
        normalized == c
            || (normalized.len() > c.len()
                && normalized.ends_with(c)
                && normalized.as_bytes()[normalized.len() - c.len() - 1] == b'.')
    })
}

/// Returns `true` when `qname` is a multi-label domain eligible for split-horizon
/// `NXDOMAIN` public fallback (never single-label names or private/internal suffixes).
pub fn is_public_fallback_eligible(qname: &str) -> bool {
    let name = qname.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || !name.contains('.') {
        return false;
    }
    const PRIVATE_SUFFIXES: [&str; 15] = [
        "local",
        "localhost",
        "internal",
        "lan",
        "home",
        "home.arpa",
        "corp",
        "localdomain",
        "intranet",
        "private",
        "invalid",
        "test",
        "example",
        "arpa",
        "ts.net",
    ];
    !PRIVATE_SUFFIXES.iter().any(|&sfx| {
        name == sfx
            || (name.len() > sfx.len()
                && name.ends_with(sfx)
                && name.as_bytes()[name.len() - sfx.len() - 1] == b'.')
    })
}

fn has_positive_answer(resp: &[u8]) -> bool {
    resp.len() >= 12 && (resp[3] & 0x0f) == 0 && u16::from_be_bytes([resp[6], resp[7]]) > 0
}

fn is_already_public_fallback_only(upstreams: &[Ipv4Addr]) -> bool {
    !upstreams.is_empty() && upstreams.iter().all(|ip| PUBLIC_FALLBACK_DNS.contains(ip))
}

fn client_edns_udp_payload_size(query: &[u8], question_end: usize) -> usize {
    if query.len() < 12 {
        return 512;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let ancount = u16::from_be_bytes([query[6], query[7]]);
    let nscount = u16::from_be_bytes([query[8], query[9]]);
    let arcount = u16::from_be_bytes([query[10], query[11]]);
    if arcount == 0 || qdcount != 1 || ancount != 0 || nscount != 0 {
        return 512;
    }
    let mut cursor = question_end;
    for _ in 0..arcount {
        let Some((_, next)) = read_qname(query, cursor) else {
            return 512;
        };
        if next + 10 > query.len() {
            return 512;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rclass = u16::from_be_bytes([query[next + 2], query[next + 3]]);
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        let rdata_end = next + 10 + rdlen;
        if rdata_end > query.len() {
            return 512;
        }
        if rtype == 41 {
            return (rclass as usize).clamp(512, 4096);
        }
        cursor = rdata_end;
    }
    512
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
    rewrite_suffix_response_with_limit(orig_query, orig_q, expanded_qname, upstream_resp, None)
}

fn rewrite_suffix_response_with_limit(
    orig_query: &[u8],
    orig_q: &DnsQuestion,
    expanded_qname: &str,
    upstream_resp: &[u8],
    max_udp_size: Option<usize>,
) -> Option<Vec<u8>> {
    if upstream_resp.len() < 12
        || orig_q.question_end < 17
        || orig_q.question_end > orig_query.len()
    {
        return None;
    }
    let up_q = parse_first_question(upstream_resp)?;
    let ancount = u16::from_be_bytes([upstream_resp[6], upstream_resp[7]]);
    let new_ancount = ancount.checked_add(1)?;
    let nscount = u16::from_be_bytes([upstream_resp[8], upstream_resp[9]]);
    let arcount = u16::from_be_bytes([upstream_resp[10], upstream_resp[11]]);

    let mut out = Vec::with_capacity(upstream_resp.len() + 64);
    // Header: clear AA (0x04) and AD (0x20) since we inject an unsigned synthetic CNAME
    out.extend_from_slice(&orig_query[0..2]); // ID
    out.push(upstream_resp[2] & !0x04);
    out.push(upstream_resp[3] & !0x20);
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&new_ancount.to_be_bytes()); // +1 synthetic CNAME
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0 (avoid stale pointer offsets)
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    // Original Question
    out.extend_from_slice(&orig_query[12..orig_q.question_end]);

    // Synthetic CNAME: <orig_q.qname> -> <expanded_qname>
    let target_wire = encode_qname(expanded_qname);
    let target_len = u16::try_from(target_wire.len()).ok()?;
    out.extend_from_slice(&orig_query[12..orig_q.question_end - 4]); // orig QNAME
    out.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
    out.extend_from_slice(&target_len.to_be_bytes());
    out.extend_from_slice(&target_wire);

    // Copy upstream Answer RRs with decompressed owner & domain-bearing RDATA so pointers stay valid
    let mut cursor = up_q.question_end;
    let _ = (nscount, arcount);
    for _ in 0..ancount {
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

        let decompressed_rdata: Option<Vec<u8>> = match rtype {
            // NS(2), CNAME(5), PTR(12), DNAME(39)
            2 | 5 | 12 | 39 => {
                read_qname(upstream_resp, rdata_start).map(|(t, _)| encode_qname(&t))
            }
            // MX(15): preference(2) + exchange
            15 if rdlen >= 3 => read_qname(upstream_resp, rdata_start + 2).map(|(exch, _)| {
                let enc = encode_qname(&exch);
                let mut buf = Vec::with_capacity(2 + enc.len());
                buf.extend_from_slice(&upstream_resp[rdata_start..rdata_start + 2]);
                buf.extend_from_slice(&enc);
                buf
            }),
            // SOA(6): mname + rname + 5x u32 (20 bytes)
            6 => read_qname(upstream_resp, rdata_start).and_then(|(mname, after_mname)| {
                read_qname(upstream_resp, after_mname).and_then(|(rname, after_rname)| {
                    if after_rname + 20 > rdata_end {
                        return None;
                    }
                    let enc_m = encode_qname(&mname);
                    let enc_r = encode_qname(&rname);
                    let mut buf = Vec::with_capacity(enc_m.len() + enc_r.len() + 20);
                    buf.extend_from_slice(&enc_m);
                    buf.extend_from_slice(&enc_r);
                    buf.extend_from_slice(&upstream_resp[after_rname..after_rname + 20]);
                    Some(buf)
                })
            }),
            // SRV(33): priority(2) + weight(2) + port(2) + target
            33 if rdlen >= 7 => read_qname(upstream_resp, rdata_start + 6).map(|(target, _)| {
                let enc = encode_qname(&target);
                let mut buf = Vec::with_capacity(6 + enc.len());
                buf.extend_from_slice(&upstream_resp[rdata_start..rdata_start + 6]);
                buf.extend_from_slice(&enc);
                buf
            }),
            _ => None,
        };

        if let Some(rdata_bytes) = decompressed_rdata {
            let new_rdlen = u16::try_from(rdata_bytes.len()).ok()?;
            out.extend_from_slice(&new_rdlen.to_be_bytes());
            out.extend_from_slice(&rdata_bytes);
        } else {
            out.extend_from_slice(&(rdlen as u16).to_be_bytes());
            out.extend_from_slice(&upstream_resp[rdata_start..rdata_end]);
        }
        cursor = rdata_end;
    }

    if let Some(max_udp) = max_udp_size {
        if out.len() > max_udp {
            out.truncate(orig_q.question_end);
            out[2] |= 0x02; // TC=1 so stub client retries cleanly over TCP
            out[4..6].copy_from_slice(&1u16.to_be_bytes());
            out[6..12].fill(0);
        }
    }

    Some(out)
}

pub async fn handle_dns_query(
    query: &[u8],
    cfg: &DnsForwarderConfig,
    use_tcp: bool,
) -> Result<Vec<u8>> {
    let targets: Vec<SocketAddr> = cfg
        .upstreams
        .iter()
        .map(|ip| SocketAddr::V4(SocketAddrV4::new(*ip, 53)))
        .collect();
    handle_dns_query_internal(query, cfg, use_tcp, None, &targets).await
}

async fn handle_dns_query_internal(
    query: &[u8],
    cfg: &DnsForwarderConfig,
    use_tcp: bool,
    state: Option<&DnsForwarderState>,
    targets: &[SocketAddr],
) -> Result<Vec<u8>> {
    let Some(q) = parse_first_question(query) else {
        return Ok(synthesize_servfail_reply(query));
    };

    if let Some(ts_ip) = cfg.tailscale_dns {
        if is_tailscale_domain(&q.qname) {
            let target = state
                .and_then(|st| st.tailscale_target_override)
                .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(ts_ip, 53)));
            let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
            let res = if use_tcp {
                forward_tcp(query, target, None, cfg.fallback_bypass_mark, deadline).await
            } else {
                forward_udp(query, target, None, cfg.fallback_bypass_mark, deadline).await
            };
            if let Ok(resp) = res {
                return Ok(resp);
            }
            debug!(
                "Tailscale MagicDNS forward failed for {}; continuing to VPN DNS",
                q.qname
            );
        }
    }

    if let Some(st) = state {
        if !st.is_tunnel_ready() {
            debug!("fast-failing DNS query for {} (tunnel not ready)", q.qname);
            return Ok(synthesize_servfail_reply(query));
        }
    }

    if is_doh_canary_domain(&q.qname) {
        debug!("synthesizing NXDOMAIN for DoH canary {}", q.qname);
        return Ok(synthesize_nxdomain_reply(query, q.question_end));
    }

    // Block IPv6 AAAA DNS leaks when IPv4-only, but return SERVFAIL while upstreams/tunnel are down
    // so glibc reports EAI_AGAIN instead of EAI_NODATA.
    if !cfg.allow_ipv6 && q.qtype == 28 && q.qclass == 1 {
        if state.is_some_and(|st| st.all_degraded(targets)) {
            debug!(
                "synthesizing SERVFAIL for AAAA query {} (upstreams degraded)",
                q.qname
            );
            return Ok(synthesize_servfail_reply(query));
        }
        debug!("synthesizing NODATA for AAAA query {}", q.qname);
        return Ok(synthesize_nodata_reply(query, q.question_end));
    }

    // Single-label suffix expansion if configured (never rewrite `localhost`)
    if !q.qname.is_empty() && !q.qname.contains('.') && !q.qname.eq_ignore_ascii_case("localhost") {
        if let Some(suffix) = cfg.dns_suffix.as_deref().filter(|s| !s.is_empty()) {
            let expanded = format!("{}.{}", q.qname, suffix.trim_start_matches('.'));
            let expanded_q = rewrite_query_name(query, &q, &expanded);
            match forward_to_upstreams_hedged(&expanded_q, cfg, use_tcp, state, targets).await {
                Ok(resp) => {
                    let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(2);
                    let ancount = if resp.len() >= 8 {
                        u16::from_be_bytes([resp[6], resp[7]])
                    } else {
                        0
                    };
                    if rcode == 0 && ancount > 0 {
                        let max_udp = if use_tcp {
                            None
                        } else {
                            Some(client_edns_udp_payload_size(query, q.question_end))
                        };
                        if let Some(rewritten) =
                            rewrite_suffix_response_with_limit(query, &q, &expanded, &resp, max_udp)
                        {
                            return Ok(rewritten);
                        }
                    }
                }
                Err(e) => {
                    warn!(
                        "upstream DNS forward failed for expanded {}: {e:#}",
                        expanded
                    );
                    return Ok(synthesize_servfail_reply(query));
                }
            }
        }
    }

    match forward_to_upstreams_hedged(query, cfg, use_tcp, state, targets).await {
        Ok(resp) => {
            let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(0);
            let fallback_override_present =
                state.is_some_and(|st| st.fallback_target_override.is_some());
            if cfg.fallback_on_nxdomain
                && rcode == 3
                && is_public_fallback_eligible(&q.qname)
                && (fallback_override_present || !is_already_public_fallback_only(&cfg.upstreams))
            {
                if let Some(fb_resp) =
                    try_public_nxdomain_fallback(query, &q.qname, cfg, use_tcp, state).await
                {
                    return Ok(fb_resp);
                }
            }
            Ok(resp)
        }
        Err(e) => {
            warn!("upstream DNS forward failed for {}: {e:#}", q.qname);
            Ok(synthesize_servfail_reply(query))
        }
    }
}

async fn try_public_nxdomain_fallback(
    query: &[u8],
    qname: &str,
    cfg: &DnsForwarderConfig,
    use_tcp: bool,
    state: Option<&DnsForwarderState>,
) -> Option<Vec<u8>> {
    let fb_targets: Vec<SocketAddr> = state
        .and_then(|st| st.fallback_target_override.clone())
        .unwrap_or_else(|| {
            PUBLIC_FALLBACK_DNS
                .iter()
                .map(|ip| SocketAddr::V4(SocketAddrV4::new(*ip, 53)))
                .collect()
        });

    let cooled_down = state.is_some_and(|st| st.is_vpn_fallback_cooled_down());
    if !cooled_down {
        match forward_hedged(
            query,
            &fb_targets,
            cfg.bind_to_iface.as_deref(),
            cfg.fwmark,
            use_tcp,
            None,
            Duration::from_millis(1200),
            Duration::from_millis(250),
        )
        .await
        {
            Ok(fb_resp) => {
                if has_positive_answer(&fb_resp) {
                    debug!("split-horizon DNS fallback (via VPN) resolved {qname}");
                    return Some(fb_resp);
                }
                return None;
            }
            Err(_) => {
                if let Some(st) = state {
                    st.set_vpn_fallback_cooldown();
                }
            }
        }
    }

    if let Some(bypass_mark) = cfg.fallback_bypass_mark {
        if let Ok(fb_resp) = forward_hedged(
            query,
            &fb_targets,
            None,
            Some(bypass_mark),
            use_tcp,
            None,
            Duration::from_millis(1500),
            Duration::from_millis(250),
        )
        .await
        {
            if has_positive_answer(&fb_resp) {
                debug!("split-horizon DNS fallback (via bypass) resolved {qname}");
                return Some(fb_resp);
            }
        }
    }

    None
}

async fn forward_to_upstreams_hedged(
    query: &[u8],
    cfg: &DnsForwarderConfig,
    use_tcp: bool,
    state: Option<&DnsForwarderState>,
    targets: &[SocketAddr],
) -> Result<Vec<u8>> {
    forward_hedged(
        query,
        targets,
        cfg.bind_to_iface.as_deref(),
        cfg.fwmark,
        use_tcp,
        state,
        TOTAL_FORWARD_DEADLINE,
        HEDGE_STAGGER,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_hedged(
    query: &[u8],
    targets: &[SocketAddr],
    bind_to_iface: Option<&str>,
    fwmark: Option<u32>,
    use_tcp: bool,
    state: Option<&DnsForwarderState>,
    total_deadline: Duration,
    hedge_stagger: Duration,
) -> Result<Vec<u8>> {
    let ordered = state
        .map(|s| s.order_targets(targets))
        .unwrap_or_else(|| targets.to_vec());
    if ordered.is_empty() {
        bail!("no upstream DNS servers configured");
    }

    let deadline = tokio::time::Instant::now() + total_deadline;
    let mut join_set: JoinSet<(SocketAddr, Result<Vec<u8>>)> = JoinSet::new();
    let mut launched: Vec<SocketAddr> = Vec::with_capacity(ordered.len());
    let mut completed: HashSet<SocketAddr> = HashSet::with_capacity(ordered.len());
    let mut errors: Vec<String> = Vec::with_capacity(ordered.len());
    let mut error_rcode_resp: Option<Vec<u8>> = None;

    let spawn_target = |join_set: &mut JoinSet<(SocketAddr, Result<Vec<u8>>)>,
                        launched: &mut Vec<SocketAddr>,
                        target: SocketAddr| {
        launched.push(target);
        let q_vec = query.to_vec();
        let bind_iface = bind_to_iface.map(str::to_string);
        join_set.spawn(async move {
            let res = if use_tcp {
                forward_tcp(&q_vec, target, bind_iface.as_deref(), fwmark, deadline).await
            } else {
                forward_udp(&q_vec, target, bind_iface.as_deref(), fwmark, deadline).await
            };
            (target, res)
        });
    };

    let mut next_idx = 0usize;
    spawn_target(&mut join_set, &mut launched, ordered[next_idx]);
    next_idx += 1;

    while !join_set.is_empty() || next_idx < ordered.len() {
        if next_idx < ordered.len() {
            let hedge_at = tokio::time::Instant::now() + hedge_stagger;
            let wait_until = hedge_at.min(deadline);
            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok((addr, Ok(resp)))) => {
                            let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(0);
                            if matches!(rcode, 2 | 5) {
                                completed.insert(addr);
                                errors.push(format!("{addr}: returned RCODE {rcode}"));
                                error_rcode_resp.get_or_insert(resp);
                                if next_idx < ordered.len() && tokio::time::Instant::now() < deadline {
                                    spawn_target(&mut join_set, &mut launched, ordered[next_idx]);
                                    next_idx += 1;
                                }
                            } else {
                                if let Some(st) = state {
                                    st.record_success(addr);
                                }
                                join_set.abort_all();
                                return Ok(resp);
                            }
                        }
                        Some(Ok((addr, Err(e)))) => {
                            completed.insert(addr);
                            if let Some(st) = state {
                                st.record_failure(addr);
                            }
                            errors.push(format!("{addr}: {e:#}"));
                            if next_idx < ordered.len() && tokio::time::Instant::now() < deadline {
                                spawn_target(&mut join_set, &mut launched, ordered[next_idx]);
                                next_idx += 1;
                            }
                        }
                        Some(Err(join_err)) => {
                            errors.push(format!("task error: {join_err}"));
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(wait_until) => {
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    if next_idx < ordered.len() {
                        spawn_target(&mut join_set, &mut launched, ordered[next_idx]);
                        next_idx += 1;
                    }
                }
            }
        } else {
            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok((addr, Ok(resp)))) => {
                            let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(0);
                            if matches!(rcode, 2 | 5) {
                                completed.insert(addr);
                                errors.push(format!("{addr}: returned RCODE {rcode}"));
                                error_rcode_resp.get_or_insert(resp);
                            } else {
                                if let Some(st) = state {
                                    st.record_success(addr);
                                }
                                join_set.abort_all();
                                return Ok(resp);
                            }
                        }
                        Some(Ok((addr, Err(e)))) => {
                            completed.insert(addr);
                            if let Some(st) = state {
                                st.record_failure(addr);
                            }
                            errors.push(format!("{addr}: {e:#}"));
                        }
                        Some(Err(join_err)) => {
                            errors.push(format!("task error: {join_err}"));
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    break;
                }
            }
        }
    }

    join_set.abort_all();
    if let Some(resp) = error_rcode_resp {
        return Ok(resp);
    }
    for addr in launched {
        if !completed.contains(&addr) {
            if let Some(st) = state {
                st.record_failure(addr);
            }
            errors.push(format!("{addr}: deadline elapsed"));
        }
    }

    bail!("all upstream DNS attempts failed: [{}]", errors.join("; "))
}

async fn forward_udp(
    query: &[u8],
    target: SocketAddr,
    bind_to_iface: Option<&str>,
    fwmark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>> {
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    std_sock.set_nonblocking(true)?;
    apply_socket_binding(std_sock.as_raw_fd(), bind_to_iface, fwmark)?;
    let sock = UdpSocket::from_std(std_sock)?;
    sock.connect(target).await?;
    sock.send(query).await?;

    let mut buf = vec![0u8; 4096];
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .with_context(|| format!("UDP DNS timeout talking to {target}"))??;
        if n >= 12 && buf[0] == query[0] && buf[1] == query[1] && (buf[2] & 0x80) != 0 {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

async fn forward_tcp(
    query: &[u8],
    target: SocketAddr,
    bind_to_iface: Option<&str>,
    fwmark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>> {
    tokio::time::timeout_at(deadline, async {
        let sock = TcpSocket::new_v4()?;
        apply_socket_binding(sock.as_raw_fd(), bind_to_iface, fwmark)?;
        let mut stream = sock.connect(target).await?;

        let len_bytes = (query.len() as u16).to_be_bytes();
        stream.write_all(&len_bytes).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if !(12..=65535).contains(&rlen) {
            bail!("invalid TCP DNS response length {rlen}");
        }
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).await?;
        anyhow::Ok(resp)
    })
    .await
    .with_context(|| format!("TCP DNS timeout talking to {target}"))?
}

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
            fallback_on_nxdomain: false,
            fallback_bypass_mark: None,
            tailscale_dns: None,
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

    #[test]
    fn test_effective_upstreams_and_servfail_truncates_edns0_opt() {
        assert_eq!(
            effective_dns_upstreams(&[
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::LOCALHOST,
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
        // Append an EDNS0 OPT record (ARCOUNT=1)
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
        assert_eq!(sf[3] & 0x0f, 2); // SERVFAIL
        assert_eq!(u16::from_be_bytes([sf[10], sf[11]]), 0); // ARCOUNT=0
    }

    #[test]
    fn test_doh_canary_and_suffix_rewrite_mx_soa_srv_and_truncation() {
        assert!(is_doh_canary_domain("use-application-dns.net."));
        assert!(is_doh_canary_domain("_dns.resolver.arpa"));
        assert!(is_doh_canary_domain("sub.mask.icloud.com"));
        assert!(is_doh_canary_domain("mask-h2.icloud.com"));
        assert!(!is_doh_canary_domain("evil-use-application-dns.net"));

        // Build upstream MX(15) response with compressed exchange pointer 0xc00c
        let orig = build_dns_query(0x9999, "mail", 15);
        let orig_q = parse_first_question(&orig).unwrap();
        let mut up = build_dns_query(0x9999, "mail.corp.internal", 15);
        up[2] = 0x85; // QR=1, AA=1, RD=1
        up[3] = 0xa0; // RA=1, AD=1, NOERROR
        up[7] = 1; // ANCOUNT=1
        up.extend_from_slice(&[0xc0, 0x0c]); // owner ptr -> mail.corp.internal
        up.extend_from_slice(&15u16.to_be_bytes()); // MX
        up.extend_from_slice(&1u16.to_be_bytes()); // IN
        up.extend_from_slice(&120u32.to_be_bytes());
        up.extend_from_slice(&4u16.to_be_bytes()); // rdlen: pref(2) + ptr(2)
        up.extend_from_slice(&10u16.to_be_bytes()); // preference 10
        up.extend_from_slice(&[0xc0, 0x0c]); // exchange ptr -> mail.corp.internal

        let rewritten = rewrite_suffix_response(&orig, &orig_q, "mail.corp.internal", &up).unwrap();
        // AA (0x04) and AD (0x20) cleared
        assert_eq!(rewritten[2] & 0x04, 0);
        assert_eq!(rewritten[3] & 0x20, 0);
        // Verify rewritten MX exchange can be parsed without invalid pointers
        let rq = parse_first_question(&rewritten).unwrap();
        let (_, cname_next) = read_qname(&rewritten, rq.question_end).unwrap();
        let cname_rdlen =
            u16::from_be_bytes([rewritten[cname_next + 8], rewritten[cname_next + 9]]) as usize;
        let mx_offset = cname_next + 10 + cname_rdlen;
        let (_, mx_next) = read_qname(&rewritten, mx_offset).unwrap();
        let (mx_exch, _) = read_qname(&rewritten, mx_next + 10 + 2).unwrap();
        assert_eq!(mx_exch, "mail.corp.internal");

        // UDP limit > 512 should return TC=1 truncated header+question
        let trunc =
            rewrite_suffix_response_with_limit(&orig, &orig_q, "mail.corp.internal", &up, Some(50))
                .unwrap();
        assert_eq!(trunc.len(), orig_q.question_end);
        assert_ne!(trunc[2] & 0x02, 0);
        assert_eq!(u16::from_be_bytes([trunc[6], trunc[7]]), 0);
    }

    #[tokio::test]
    async fn test_hedged_failover_tunnel_ready_canary_and_tc_passthrough() {
        // Silent primary UDP socket (drops everything) + working secondary UDP socket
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
                        resp[2] |= 0x02; // TC=1
                    }
                    resp[3] = 0x80; // NOERROR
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
        let handle =
            start_dns_forwarder_with_overrides(cfg, Some(vec![dead_addr, live_addr]), None)
                .await
                .unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, handle.port))
            .await
            .unwrap();

        // 1. Hedged parallel failover must succeed < 1s despite silent primary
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

        // 2. UDP TC=1 passthrough must preserve TC bit for client TCP retry
        let q_tc = build_dns_query(0x1002, "truncated.test", 1);
        client.send(&q_tc).await.unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_ne!(buf[2] & 0x02, 0);

        // 3. DoH canary returns immediate NXDOMAIN (RCODE=3)
        let q_doh = build_dns_query(0x1003, "use-application-dns.net", 1);
        client.send(&q_doh).await.unwrap();
        let _ = client.recv(&mut buf).await.unwrap();
        assert_eq!(buf[3] & 0x0f, 3);

        // 4. tunnel_ready = false fast-fails both A and AAAA with SERVFAIL (< 100ms)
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
    fn test_is_public_fallback_eligible() {
        assert!(is_public_fallback_eligible("admin.auth.example.com."));
        assert!(is_public_fallback_eligible("api.github.com"));
        assert!(!is_public_fallback_eligible("gitlab"));
        assert!(!is_public_fallback_eligible("printer.local"));
        assert!(!is_public_fallback_eligible("db.corp.internal."));
        assert!(!is_public_fallback_eligible("router.lan"));
        assert!(!is_public_fallback_eligible("app.corp"));
        assert!(!is_public_fallback_eligible("laptop.tail123456.ts.net"));
        assert!(!is_public_fallback_eligible("1.1.10.10.in-addr.arpa"));
    }

    #[tokio::test]
    async fn test_split_horizon_nxdomain_fallback_and_servfail_failover() {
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
                        _ => build_rcode_reply(&buf[..n], q.question_end, 3), // NXDOMAIN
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
                        "secret.internal" => {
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
            dns_suffix: None,
            allow_ipv6: false,
            bind_to_iface: None,
            fwmark: None,
            fallback_on_nxdomain: true,
            fallback_bypass_mark: None,
            tailscale_dns: None,
        };
        let handle = start_dns_forwarder_with_overrides(
            cfg_on.clone(),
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

        // 1. Internal VPN record uses VPN answer (10.10.1.100)
        client
            .send(&build_dns_query(0x3001, "app.example.com", 1))
            .await
            .unwrap();
        let n = client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 0);
        assert_eq!(&rbuf[n - 4..n], &[10, 10, 1, 100]);

        // 2. Split-horizon public subdomain NXDOMAIN falls back to public DNS (198.51.100.150)
        client
            .send(&build_dns_query(0x3002, "admin.auth.example.com", 1))
            .await
            .unwrap();
        let n = client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 0);
        assert_eq!(&rbuf[n - 4..n], &[198, 51, 100, 150]);

        // 3. Private suffix (.internal) must NOT fall back to public DNS -> stays NXDOMAIN
        client
            .send(&build_dns_query(0x3003, "secret.internal", 1))
            .await
            .unwrap();
        client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 3);

        // 4. SERVFAIL from primary VPN upstream fails over to secondary VPN upstream
        client
            .send(&build_dns_query(0x3004, "servfail.example.com", 1))
            .await
            .unwrap();
        let n = client.recv(&mut rbuf).await.unwrap();
        assert_eq!(rbuf[3] & 0x0f, 0);
        assert_eq!(&rbuf[n - 4..n], &[10, 10, 1, 100]);

        // 5. With fallback_on_nxdomain = false, public subdomain returns VPN NXDOMAIN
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
        assert!(is_tailscale_domain("laptop.tail123456.ts.net."));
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
        let state = DnsForwarderState::new(cfg.clone(), Some(vec![vpn_addr]), None, Some(ts_addr));
        state.tunnel_ready.store(false, Ordering::SeqCst); // Even when VPN tunnel is momentarily down, *.ts.net still resolves!
        let q = build_dns_query(0x7001, "box.tail123456.ts.net", 1);
        let resp = handle_dns_query_internal(&q, &cfg, false, Some(&state), &[vpn_addr])
            .await
            .unwrap();
        assert_eq!(resp[3] & 0x0f, 0);
        assert_eq!(&resp[resp.len() - 4..], &[100, 64, 100, 115]);

        vpn_task.abort();
        ts_task.abort();
    }
}
