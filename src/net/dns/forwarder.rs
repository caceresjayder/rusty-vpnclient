use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, RwLock, Semaphore};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tracing::{debug, warn};

use super::policy::{
    effective_dns_upstreams, has_positive_answer, is_already_public_fallback_only,
    is_doh_canary_domain, is_public_fallback_eligible_with_exclusions, is_tailscale_domain,
    HealthTracker, PUBLIC_FALLBACK_DNS,
};
use super::wire::{
    client_edns_udp_payload_size, parse_first_question, rewrite_query_name,
    rewrite_suffix_response_with_limit, synthesize_nodata_reply, synthesize_nxdomain_reply,
    synthesize_servfail_reply, DNS_HEADER_LEN, MAX_DNS_TCP_MSG_LEN,
};

const TOTAL_FORWARD_DEADLINE: Duration = Duration::from_millis(2500);
const HEDGE_STAGGER: Duration = Duration::from_millis(350);
const MAX_INFLIGHT_UDP: usize = 256;
const MAX_TCP_CLIENTS: usize = 64;
const MAX_UPSTREAM_SOCKETS: usize = 256;
const MAX_BACKPRESSURE_QUEUE: usize = 64;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_IO_TIMEOUT: Duration = Duration::from_secs(5);
const LISTENER_ERROR_BACKOFF_MIN: Duration = Duration::from_millis(20);
const LISTENER_ERROR_BACKOFF_MAX: Duration = Duration::from_millis(250);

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

struct TaskRegistry {
    next_id: AtomicU64,
    tasks: std::sync::Mutex<TaskRegistryInner>,
}

struct TaskRegistryInner {
    shutdown: bool,
    map: HashMap<u64, Option<AbortHandle>>,
}

impl TaskRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            tasks: std::sync::Mutex::new(TaskRegistryInner {
                shutdown: false,
                map: HashMap::new(),
            }),
        }
    }

    fn spawn<F>(self: &Arc<Self>, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut inner) = self.tasks.lock() {
            if inner.shutdown {
                return;
            }
            inner.map.insert(id, None);
        }
        let reg = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let _guard = TaskGuard { reg, id };
            fut.await;
        });
        let abort_immediately = if let Ok(mut inner) = self.tasks.lock() {
            if inner.shutdown {
                inner.map.remove(&id);
                true
            } else if let Some(slot) = inner.map.get_mut(&id) {
                *slot = Some(handle.abort_handle());
                false
            } else {
                false
            }
        } else {
            false
        };
        if abort_immediately {
            handle.abort();
        }
    }

    fn abort_all(&self) {
        if let Ok(mut inner) = self.tasks.lock() {
            inner.shutdown = true;
            for (_, handle) in inner.map.drain() {
                if let Some(h) = handle {
                    h.abort();
                }
            }
        }
    }
}

struct TaskGuard {
    reg: Arc<TaskRegistry>,
    id: u64,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.reg.tasks.lock() {
            inner.map.remove(&self.id);
        }
    }
}

#[derive(Clone)]
struct RuntimeSnapshot {
    cfg: Arc<DnsForwarderConfig>,
    vpn_domains: Arc<[String]>,
}

pub(crate) struct DnsForwarderState {
    runtime: RwLock<RuntimeSnapshot>,
    target_override: Option<Vec<SocketAddr>>,
    fallback_target_override: Option<Vec<SocketAddr>>,
    tailscale_target_override: Option<SocketAddr>,
    pub(crate) tunnel_ready: AtomicBool,
    pub(crate) health: std::sync::Mutex<HealthTracker>,
    upstream_sem: Arc<Semaphore>,
    registry: Arc<TaskRegistry>,
}

impl DnsForwarderState {
    pub(crate) fn new(
        cfg: DnsForwarderConfig,
        vpn_domains: Vec<String>,
        target_override: Option<Vec<SocketAddr>>,
        fallback_target_override: Option<Vec<SocketAddr>>,
        tailscale_target_override: Option<SocketAddr>,
    ) -> Self {
        Self {
            runtime: RwLock::new(RuntimeSnapshot {
                cfg: Arc::new(cfg),
                vpn_domains: vpn_domains.into(),
            }),
            target_override,
            fallback_target_override,
            tailscale_target_override,
            tunnel_ready: AtomicBool::new(true),
            health: std::sync::Mutex::new(HealthTracker::default()),
            upstream_sem: Arc::new(Semaphore::new(MAX_UPSTREAM_SOCKETS)),
            registry: Arc::new(TaskRegistry::new()),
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
    }

    fn is_vpn_fallback_cooled_down(&self) -> bool {
        self.health
            .lock()
            .ok()
            .is_some_and(|g| g.is_vpn_fallback_cooled_down())
    }

    fn record_vpn_fallback_success(&self) {
        if let Ok(mut guard) = self.health.lock() {
            guard.record_vpn_fallback_success();
        }
    }

    fn record_vpn_fallback_failure(&self) {
        if let Ok(mut guard) = self.health.lock() {
            guard.record_vpn_fallback_failure();
        }
    }

    fn record_success(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.health.lock() {
            guard.record_success(addr);
        }
    }

    fn record_failure(&self, addr: SocketAddr) {
        if let Ok(mut guard) = self.health.lock() {
            guard.record_failure(addr);
        }
    }

    fn is_tunnel_ready(&self) -> bool {
        self.tunnel_ready.load(Ordering::SeqCst)
    }

    fn all_degraded(&self, targets: &[SocketAddr]) -> bool {
        if !self.is_tunnel_ready() || targets.is_empty() {
            return true;
        }
        self.health
            .lock()
            .ok()
            .is_some_and(|g| g.all_cooled_down(targets))
    }

    fn order_targets(&self, targets: &[SocketAddr]) -> Vec<SocketAddr> {
        self.health
            .lock()
            .ok()
            .map(|g| g.order_targets(targets))
            .unwrap_or_else(|| targets.to_vec())
    }
}

pub struct DnsForwarderHandle {
    pub port: u16,
    state: Arc<DnsForwarderState>,
    udp_task: JoinHandle<()>,
    tcp_task: JoinHandle<()>,
    servfail_task: JoinHandle<()>,
}

impl DnsForwarderHandle {
    pub async fn current_config(&self) -> Arc<DnsForwarderConfig> {
        Arc::clone(&self.state.runtime.read().await.cfg)
    }

    pub async fn current_vpn_domains(&self) -> Arc<[String]> {
        Arc::clone(&self.state.runtime.read().await.vpn_domains)
    }

    pub async fn update_config(&self, mut cfg: DnsForwarderConfig) {
        cfg.upstreams = effective_dns_upstreams(&cfg.upstreams);
        let mut guard = self.state.runtime.write().await;
        guard.cfg = Arc::new(cfg);
        drop(guard);
        self.state.clear_health();
    }

    pub async fn update_config_with_domains(
        &self,
        mut cfg: DnsForwarderConfig,
        vpn_domains: Vec<String>,
    ) {
        cfg.upstreams = effective_dns_upstreams(&cfg.upstreams);
        let mut guard = self.state.runtime.write().await;
        guard.cfg = Arc::new(cfg);
        guard.vpn_domains = vpn_domains.into();
        drop(guard);
        self.state.clear_health();
    }

    pub async fn set_vpn_domains(&self, vpn_domains: Vec<String>) {
        let mut guard = self.state.runtime.write().await;
        guard.vpn_domains = vpn_domains.into();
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
        self.servfail_task.abort();
        self.state.registry.abort_all();
    }

    #[cfg(test)]
    pub(crate) fn upstream_failure_count(&self, addr: SocketAddr) -> u32 {
        self.state
            .health
            .lock()
            .ok()
            .map(|g| g.failure_count(addr))
            .unwrap_or(0)
    }
}

pub async fn start_dns_forwarder(cfg: DnsForwarderConfig) -> Result<DnsForwarderHandle> {
    start_dns_forwarder_with_overrides(cfg, Vec::new(), None, None).await
}

pub async fn start_dns_forwarder_with_domains(
    cfg: DnsForwarderConfig,
    vpn_domains: Vec<String>,
) -> Result<DnsForwarderHandle> {
    start_dns_forwarder_with_overrides(cfg, vpn_domains, None, None).await
}

pub(crate) async fn start_dns_forwarder_with_overrides(
    mut cfg: DnsForwarderConfig,
    vpn_domains: Vec<String>,
    target_override: Option<Vec<SocketAddr>>,
    fallback_target_override: Option<Vec<SocketAddr>>,
) -> Result<DnsForwarderHandle> {
    cfg.upstreams = effective_dns_upstreams(&cfg.upstreams);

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
        vpn_domains,
        target_override,
        fallback_target_override,
        None,
    ));
    let udp_arc = Arc::new(udp_listener);

    // Dedicated bounded task to offload backpressure SERVFAIL responses without blocking recv_from.
    let (sf_tx, mut sf_rx) = mpsc::channel::<(Vec<u8>, SocketAddr)>(MAX_BACKPRESSURE_QUEUE);
    let sf_sock = Arc::clone(&udp_arc);
    let servfail_task = tokio::spawn(async move {
        while let Some((pkt, peer)) = sf_rx.recv().await {
            let reply = synthesize_servfail_reply(&pkt);
            let _ = sf_sock.send_to(&reply, peer).await;
        }
    });

    let udp_state = Arc::clone(&state);
    let udp_sock = Arc::clone(&udp_arc);
    let udp_sem = Arc::new(Semaphore::new(MAX_INFLIGHT_UDP));
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        let mut err_backoff = LISTENER_ERROR_BACKOFF_MIN;
        loop {
            match udp_sock.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    err_backoff = LISTENER_ERROR_BACKOFF_MIN;
                    // Acquire permit before copying the packet buffer.
                    let Ok(permit) = Arc::clone(&udp_sem).try_acquire_owned() else {
                        let copy_len = len.min(512);
                        let _ = sf_tx.try_send((buf[..copy_len].to_vec(), peer));
                        continue;
                    };
                    let pkt = buf[..len].to_vec();
                    let st = Arc::clone(&udp_state);
                    let sock_c = Arc::clone(&udp_sock);
                    udp_state.registry.spawn(async move {
                        let _permit = permit;
                        let snap = st.runtime.read().await.clone();
                        let targets = st.resolve_targets(&snap.cfg);
                        if let Ok(reply) = handle_dns_query_internal(
                            &pkt,
                            &snap.cfg,
                            &snap.vpn_domains,
                            false,
                            Some(&st),
                            &targets,
                        )
                        .await
                        {
                            let _ = sock_c.send_to(&reply, peer).await;
                        }
                    });
                }
                Err(e) => {
                    warn!("DNS UDP recv error: {e}");
                    let is_fd_exhausted = matches!(
                        e.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
                    );
                    let sleep_dur = if is_fd_exhausted {
                        err_backoff
                    } else {
                        LISTENER_ERROR_BACKOFF_MIN
                    };
                    tokio::time::sleep(sleep_dur).await;
                    if is_fd_exhausted {
                        err_backoff = (err_backoff * 2).min(LISTENER_ERROR_BACKOFF_MAX);
                    }
                }
            }
        }
    });

    let tcp_state = Arc::clone(&state);
    let tcp_sem = Arc::new(Semaphore::new(MAX_TCP_CLIENTS));
    let tcp_task = tokio::spawn(async move {
        let mut err_backoff = LISTENER_ERROR_BACKOFF_MIN;
        loop {
            match tcp_listener.accept().await {
                Ok((stream, _peer)) => {
                    err_backoff = LISTENER_ERROR_BACKOFF_MIN;
                    let Ok(permit) = Arc::clone(&tcp_sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = Arc::clone(&tcp_state);
                    tcp_state.registry.spawn(async move {
                        let _permit = permit;
                        let _ = handle_tcp_client(stream, &st).await;
                    });
                }
                Err(e) => {
                    warn!("DNS TCP accept error: {e}");
                    let is_fd_exhausted = matches!(
                        e.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS)
                    );
                    let sleep_dur = if is_fd_exhausted {
                        err_backoff
                    } else {
                        LISTENER_ERROR_BACKOFF_MIN
                    };
                    tokio::time::sleep(sleep_dur).await;
                    if is_fd_exhausted {
                        err_backoff = (err_backoff * 2).min(LISTENER_ERROR_BACKOFF_MAX);
                    }
                }
            }
        }
    });

    Ok(DnsForwarderHandle {
        port,
        state,
        udp_task,
        tcp_task,
        servfail_task,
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
        if !(DNS_HEADER_LEN..=4096).contains(&len) {
            break;
        }
        let mut req = vec![0u8; len];
        tokio::time::timeout(TCP_IO_TIMEOUT, stream.read_exact(&mut req)).await??;
        let snap = state.runtime.read().await.clone();
        let targets = state.resolve_targets(&snap.cfg);
        let reply = handle_dns_query_internal(
            &req,
            &snap.cfg,
            &snap.vpn_domains,
            true,
            Some(state),
            &targets,
        )
        .await?;
        let (final_reply, reply_len_u16) = match u16::try_from(reply.len()) {
            Ok(l) => (reply, l),
            Err(_) => {
                warn!(
                    "DNS TCP reply exceeded 65535 bytes ({}); returning SERVFAIL",
                    reply.len()
                );
                let sf = synthesize_servfail_reply(&req);
                let sf_len = u16::try_from(sf.len()).context("SERVFAIL reply exceeded u16")?;
                (sf, sf_len)
            }
        };
        let reply_len = reply_len_u16.to_be_bytes();
        tokio::time::timeout(TCP_IO_TIMEOUT, async {
            stream.write_all(&reply_len).await?;
            stream.write_all(&final_reply).await?;
            stream.flush().await?;
            anyhow::Ok(())
        })
        .await??;
    }
    Ok(())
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
    handle_dns_query_internal(query, cfg, &[], use_tcp, None, &targets).await
}

pub(crate) async fn handle_dns_query_internal(
    query: &[u8],
    cfg: &DnsForwarderConfig,
    vpn_domains: &[String],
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
            let res = {
                let _permit = acquire_upstream_permit(state, deadline).await;
                if _permit.is_none() && state.is_some() {
                    Err(anyhow::anyhow!("upstream socket limit reached"))
                } else if use_tcp {
                    forward_tcp(query, target, None, cfg.fallback_bypass_mark, deadline).await
                } else {
                    forward_udp(query, target, None, cfg.fallback_bypass_mark, deadline).await
                }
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
            if let Some(expanded_bytes) = rewrite_query_name(query, &q, &expanded) {
                let expanded_q: Arc<[u8]> = expanded_bytes.into();
                match forward_to_upstreams_hedged(expanded_q, cfg, use_tcp, state, targets).await {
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
                            if let Some(rewritten) = rewrite_suffix_response_with_limit(
                                query, &q, &expanded, &resp, max_udp,
                            ) {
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
    }

    let query_arc: Arc<[u8]> = query.into();
    match forward_to_upstreams_hedged(Arc::clone(&query_arc), cfg, use_tcp, state, targets).await {
        Ok(resp) => {
            let rcode = resp.get(3).map(|b| b & 0x0f).unwrap_or(0);
            let fallback_override_present =
                state.is_some_and(|st| st.fallback_target_override.is_some());
            if cfg.fallback_on_nxdomain
                && rcode == 3
                && is_public_fallback_eligible_with_exclusions(
                    &q.qname,
                    cfg.dns_suffix.as_deref(),
                    vpn_domains,
                )
                && (fallback_override_present || !is_already_public_fallback_only(&cfg.upstreams))
            {
                if let Some(fb_resp) = try_public_nxdomain_fallback(
                    query_arc,
                    &q.qname,
                    cfg,
                    vpn_domains,
                    use_tcp,
                    state,
                )
                .await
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

async fn acquire_upstream_permit(
    state: Option<&DnsForwarderState>,
    deadline: tokio::time::Instant,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    let sem = Arc::clone(&state?.upstream_sem);
    tokio::time::timeout_at(deadline, sem.acquire_owned())
        .await
        .ok()?
        .ok()
}

async fn try_public_nxdomain_fallback(
    query: Arc<[u8]>,
    qname: &str,
    cfg: &DnsForwarderConfig,
    vpn_domains: &[String],
    use_tcp: bool,
    state: Option<&DnsForwarderState>,
) -> Option<Vec<u8>> {
    // Defense-in-depth: never leak corporate/VPN domains to public DNS or bypass.
    if !is_public_fallback_eligible_with_exclusions(qname, cfg.dns_suffix.as_deref(), vpn_domains) {
        return None;
    }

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
            Arc::clone(&query),
            &fb_targets,
            cfg.bind_to_iface.as_deref(),
            cfg.fwmark,
            use_tcp,
            None,
            state.map(|s| &s.upstream_sem),
            Duration::from_millis(1200),
            Duration::from_millis(250),
        )
        .await
        {
            Ok(fb_resp) => {
                if let Some(st) = state {
                    st.record_vpn_fallback_success();
                }
                if has_positive_answer(&fb_resp) {
                    debug!("split-horizon DNS fallback (via VPN) resolved {qname}");
                    return Some(fb_resp);
                }
                return None;
            }
            Err(_) => {
                if let Some(st) = state {
                    st.record_vpn_fallback_failure();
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
            state.map(|s| &s.upstream_sem),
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
    query: Arc<[u8]>,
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
        state.map(|s| &s.upstream_sem),
        TOTAL_FORWARD_DEADLINE,
        HEDGE_STAGGER,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn forward_hedged(
    query: Arc<[u8]>,
    targets: &[SocketAddr],
    bind_to_iface: Option<&str>,
    fwmark: Option<u32>,
    use_tcp: bool,
    state: Option<&DnsForwarderState>,
    upstream_sem: Option<&Arc<Semaphore>>,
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
                        target: SocketAddr,
                        is_hedge: bool|
     -> bool {
        let permit = match upstream_sem {
            Some(sem) => match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => return false,
            },
            None => None,
        };
        let _ = is_hedge;
        launched.push(target);
        let q_arc = Arc::clone(&query);
        let bind_iface = bind_to_iface.map(str::to_string);
        join_set.spawn(async move {
            let _permit = permit;
            let res = if use_tcp {
                forward_tcp(&q_arc, target, bind_iface.as_deref(), fwmark, deadline).await
            } else {
                forward_udp(&q_arc, target, bind_iface.as_deref(), fwmark, deadline).await
            };
            (target, res)
        });
        true
    };

    let mut next_idx = 0usize;
    if !spawn_target(&mut join_set, &mut launched, ordered[next_idx], false) {
        bail!("upstream socket concurrency limit reached");
    }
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
                                    let _ = spawn_target(&mut join_set, &mut launched, ordered[next_idx], true);
                                    next_idx += 1;
                                }
                            } else {
                                record_hedge_winner(state, &launched, &completed, addr);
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
                                let _ = spawn_target(&mut join_set, &mut launched, ordered[next_idx], true);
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
                        let _ = spawn_target(&mut join_set, &mut launched, ordered[next_idx], true);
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
                                record_hedge_winner(state, &launched, &completed, addr);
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

fn record_hedge_winner(
    state: Option<&DnsForwarderState>,
    launched: &[SocketAddr],
    completed: &HashSet<SocketAddr>,
    winner: SocketAddr,
) {
    let Some(st) = state else {
        return;
    };
    st.record_success(winner);
    // Record failure on any earlier-launched upstream still pending when a backup won,
    // so a silently-dropping primary enters cooldown instead of incurring permanent hedge delay.
    if let Some(win_pos) = launched.iter().position(|&a| a == winner) {
        for &earlier in &launched[..win_pos] {
            if !completed.contains(&earlier) {
                st.record_failure(earlier);
            }
        }
    }
}

async fn forward_udp(
    query: &[u8],
    target: SocketAddr,
    bind_to_iface: Option<&str>,
    fwmark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        bail!("DNS query shorter than header");
    }
    let std_sock = std::net::UdpSocket::bind("0.0.0.0:0")?;
    std_sock.set_nonblocking(true)?;
    apply_socket_binding(std_sock.as_raw_fd(), bind_to_iface, fwmark)?;
    let sock = UdpSocket::from_std(std_sock)?;
    sock.connect(target).await?;
    sock.send(query).await?;

    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .with_context(|| format!("UDP DNS timeout talking to {target}"))??;
        if n >= DNS_HEADER_LEN
            && buf[0] == query[0]
            && buf[1] == query[1]
            && (buf[2] & 0x80) != 0
        {
            return Ok(buf[..n].to_vec());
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
    if query.len() < DNS_HEADER_LEN {
        bail!("DNS query shorter than header");
    }
    let qlen = u16::try_from(query.len()).context("DNS TCP query exceeds 65535 bytes")?;
    tokio::time::timeout_at(deadline, async {
        let sock = TcpSocket::new_v4()?;
        apply_socket_binding(sock.as_raw_fd(), bind_to_iface, fwmark)?;
        let mut stream = sock.connect(target).await?;

        stream.write_all(&qlen.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if !(DNS_HEADER_LEN..=MAX_DNS_TCP_MSG_LEN).contains(&rlen) {
            bail!("invalid TCP DNS response length {rlen}");
        }
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).await?;
        if resp[0] != query[0] || resp[1] != query[1] || (resp[2] & 0x80) == 0 {
            bail!("invalid TCP DNS response header (TXID mismatch or QR != 1) from {target}");
        }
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
