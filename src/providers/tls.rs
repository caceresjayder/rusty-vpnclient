use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

#[derive(Debug, Clone)]
pub enum TlsVerifyMode {
    SystemRoots,
    PinnedSha256([u8; 32]),
    Insecure,
}

#[derive(Debug)]
struct GatewayCertVerifier {
    mode: InnerVerifyMode,
    provider: Arc<CryptoProvider>,
}

#[derive(Debug)]
enum InnerVerifyMode {
    SystemRoots(Arc<WebPkiServerVerifier>),
    PinnedSha256([u8; 32]),
    Insecure,
}

#[allow(deprecated)]
pub fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

impl GatewayCertVerifier {
    fn new(mode: &TlsVerifyMode) -> Result<Self> {
        let provider = ring_provider();
        let inner = match mode {
            TlsVerifyMode::PinnedSha256(fp) => InnerVerifyMode::PinnedSha256(*fp),
            TlsVerifyMode::Insecure => InnerVerifyMode::Insecure,
            TlsVerifyMode::SystemRoots => {
                let mut roots = RootCertStore::empty();
                let native = rustls_native_certs::load_native_certs();
                for cert in native.certs {
                    let _ = roots.add(cert);
                }
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let webpki = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .context("failed building WebPkiServerVerifier")?;
                InnerVerifyMode::SystemRoots(webpki)
            }
        };

        Ok(Self {
            mode: inner,
            provider,
        })
    }
}

pub fn sha256_fingerprint_hex(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    hex::encode(digest)
}

/// Extracts a 64-char SHA-256 hex digest from a TLS verification error message
/// (e.g. `--trusted-cert <64hex>` or `got <64hex>`).
pub fn extract_untrusted_cert_fingerprint(err_text: &str) -> Option<String> {
    for marker in ["--trusted-cert ", "got "] {
        if let Some(idx) = err_text.find(marker) {
            let rest = &err_text[idx + marker.len()..];
            let candidate: String = rest
                .chars()
                .take_while(|c| c.is_ascii_hexdigit())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if candidate.len() == 64 {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn format_fingerprint_colons(hex64: &str) -> String {
    let upper = hex64.trim().to_ascii_uppercase();
    upper
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

impl ServerCertVerifier for GatewayCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        match &self.mode {
            InnerVerifyMode::Insecure => Ok(ServerCertVerified::assertion()),
            InnerVerifyMode::PinnedSha256(expected) => {
                let actual = Sha256::digest(end_entity.as_ref());
                if actual.as_slice() == expected.as_slice() {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(RustlsError::General(format!(
                        "gateway certificate SHA-256 mismatch: expected {}, got {}",
                        hex::encode(expected),
                        hex::encode(actual)
                    )))
                }
            }
            InnerVerifyMode::SystemRoots(webpki) => {
                match webpki.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                ) {
                    Ok(v) => Ok(v),
                    Err(err) => {
                        let actual = sha256_fingerprint_hex(end_entity.as_ref());
                        Err(RustlsError::General(format!(
                            "gateway TLS certificate verification failed ({err}); if this gateway uses a self-signed or private CA cert, retry with --trusted-cert {actual}"
                        )))
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_client_config(mode: &TlsVerifyMode) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(GatewayCertVerifier::new(mode)?);
    let provider = ring_provider();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("failed configuring TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// Applies Linux `SO_MARK` to a socket descriptor so daemon-originated traffic bypasses VPN routing loops.
pub fn set_socket_mark(fd: RawFd, mark: u32) -> Result<()> {
    if mark == 0 {
        return Ok(());
    }
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("setsockopt(SO_MARK=0x{mark:x}) on gateway socket failed: {err}");
    }
    Ok(())
}

pub async fn resolve_gateway_addr(host: &str, port: u16) -> Result<SocketAddr> {
    let target = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .with_context(|| format!("DNS lookup for {target} timed out"))?
    .with_context(|| format!("DNS lookup for {target} failed"))?
    .collect();

    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .copied()
        .or_else(|| addrs.into_iter().next())
        .with_context(|| format!("DNS lookup for {target} returned no addresses"))
}

/// Resolves `host` from `/etc/hosts`-style text, preferring IPv4 over IPv6.
pub fn lookup_etc_hosts_from(contents: &str, host: &str) -> Option<IpAddr> {
    let target = host.trim().trim_end_matches('.');
    if target.is_empty() {
        return None;
    }
    let mut first_v6: Option<IpAddr> = None;
    for line in contents.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if parts.any(|alias| alias.trim_end_matches('.').eq_ignore_ascii_case(target)) {
            if ip.is_ipv4() {
                return Some(ip);
            }
            if first_v6.is_none() {
                first_v6 = Some(ip);
            }
        }
    }
    first_v6
}

fn lookup_etc_hosts(host: &str) -> Option<IpAddr> {
    fs::read_to_string("/etc/hosts")
        .ok()
        .and_then(|s| lookup_etc_hosts_from(&s, host))
}

/// Collects non-loopback IPv4 nameservers from the given `resolv.conf`-formatted paths
/// (e.g. `/run/systemd/resolve/resolv.conf` and `/etc/resolv.conf`), followed by `1.1.1.1`
/// and `8.8.8.8` fallbacks.
pub fn collect_bypass_dns_servers(paths: &[&str]) -> Vec<Ipv4Addr> {
    let mut servers = Vec::new();
    for path in paths {
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let stripped = line.split('#').next().unwrap_or("").trim();
                let mut parts = stripped.split_whitespace();
                if parts.next() == Some("nameserver") {
                    if let Some(ip_s) = parts.next() {
                        if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                            if !ip.is_unspecified() && !ip.is_loopback() && !servers.contains(&ip) {
                                servers.push(ip);
                            }
                        }
                    }
                }
            }
        }
    }
    for fb in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        if !servers.contains(&fb) {
            servers.push(fb);
        }
    }
    servers
}

pub fn build_a_query(id: u16, host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + host.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let b = label.as_bytes();
        let len = b.len().min(63);
        out.push(len as u8);
        out.extend_from_slice(&b[..len]);
    }
    out.push(0);
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE=A
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    out
}

fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    for _ in 0..64 {
        let len = *pkt.get(offset)?;
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xc0 == 0xc0 {
            return if offset + 1 < pkt.len() {
                Some(offset + 2)
            } else {
                None
            };
        }
        if len > 63 {
            return None;
        }
        offset = offset.checked_add(1 + len as usize)?;
        if offset > pkt.len() {
            return None;
        }
    }
    None
}

pub fn parse_a_records(resp: &[u8], expected_id: u16) -> Result<Vec<Ipv4Addr>> {
    if resp.len() < 12 {
        bail!("truncated DNS response ({} bytes)", resp.len());
    }
    let id = u16::from_be_bytes([resp[0], resp[1]]);
    if id != expected_id {
        bail!("DNS response ID mismatch (expected {expected_id}, got {id})");
    }
    if (resp[2] & 0x80) == 0 {
        bail!("DNS packet is not a response");
    }
    let rcode = resp[3] & 0x0f;
    if rcode != 0 {
        bail!("upstream DNS returned RCODE {rcode}");
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]);
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);

    let mut cursor = 12usize;
    for _ in 0..qdcount {
        cursor = skip_dns_name(resp, cursor).context("malformed DNS question name")?;
        if cursor + 4 > resp.len() {
            bail!("truncated DNS question");
        }
        cursor += 4;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let next = skip_dns_name(resp, cursor).context("malformed DNS answer owner")?;
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            if !ip.is_unspecified() && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        cursor = rdata_end;
    }

    if ips.is_empty() {
        bail!("no IPv4 A records in DNS response");
    }
    Ok(ips)
}

async fn query_server_a_records(
    query: &[u8],
    query_id: u16,
    server: SocketAddr,
    so_mark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<Ipv4Addr>> {
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    if let Some(mark) = so_mark.filter(|&m| m != 0) {
        set_socket_mark(std_sock.as_raw_fd(), mark)?;
    }
    let sock = UdpSocket::from_std(std_sock)?;
    sock.connect(server).await?;
    sock.send(query).await?;

    let mut buf = [0u8; 2048];
    let n = loop {
        let n = tokio::time::timeout_at(deadline, sock.recv(&mut buf))
            .await
            .with_context(|| format!("UDP gateway DNS timeout talking to {server}"))??;
        if n >= 12 && u16::from_be_bytes([buf[0], buf[1]]) == query_id && (buf[2] & 0x80) != 0 {
            break n;
        }
    };

    if (buf[2] & 0x02) != 0 {
        return query_server_tcp_a_records(query, query_id, server, so_mark, deadline).await;
    }
    parse_a_records(&buf[..n], query_id)
}

async fn query_server_tcp_a_records(
    query: &[u8],
    query_id: u16,
    server: SocketAddr,
    so_mark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<Ipv4Addr>> {
    tokio::time::timeout_at(deadline, async {
        let sock = if server.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if let Some(mark) = so_mark.filter(|&m| m != 0) {
            set_socket_mark(sock.as_raw_fd(), mark)?;
        }
        let mut stream = sock.connect(server).await?;
        let qlen = (query.len() as u16).to_be_bytes();
        stream.write_all(&qlen).await?;
        stream.write_all(query).await?;
        stream.flush().await?;

        let mut rlen_b = [0u8; 2];
        stream.read_exact(&mut rlen_b).await?;
        let rlen = u16::from_be_bytes(rlen_b) as usize;
        if !(12..=65535).contains(&rlen) {
            bail!("invalid TCP DNS length {rlen}");
        }
        let mut resp = vec![0u8; rlen];
        stream.read_exact(&mut resp).await?;
        parse_a_records(&resp, query_id)
    })
    .await
    .with_context(|| format!("TCP gateway DNS timeout talking to {server}"))?
}

/// Resolves `host:port` using staggered parallel A-record queries directly against
/// `servers`, marking sockets with `so_mark` so lookups bypass VPN routing & DNS capture.
pub async fn resolve_via_dns_servers(
    host: &str,
    port: u16,
    servers: &[SocketAddr],
    so_mark: Option<u32>,
) -> Result<SocketAddr> {
    if servers.is_empty() {
        bail!("no DNS servers provided for {host}:{port}");
    }
    let query_id: u16 = rand::random();
    let query = build_a_query(query_id, host);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let hedge_stagger = Duration::from_millis(350);

    let mut join_set: JoinSet<(SocketAddr, Result<Vec<Ipv4Addr>>)> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut errors = Vec::new();

    let spawn_srv = |join_set: &mut JoinSet<(SocketAddr, Result<Vec<Ipv4Addr>>)>,
                     srv: SocketAddr| {
        let q = query.clone();
        join_set.spawn(async move {
            let res = query_server_a_records(&q, query_id, srv, so_mark, deadline).await;
            (srv, res)
        });
    };

    spawn_srv(&mut join_set, servers[next_idx]);
    next_idx += 1;

    while !join_set.is_empty() || next_idx < servers.len() {
        if next_idx < servers.len() {
            let wait_until = (tokio::time::Instant::now() + hedge_stagger).min(deadline);
            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok((_srv, Ok(ips)))) => {
                            join_set.abort_all();
                            return Ok(SocketAddr::V4(SocketAddrV4::new(ips[0], port)));
                        }
                        Some(Ok((srv, Err(e)))) => {
                            errors.push(format!("{srv}: {e:#}"));
                            if next_idx < servers.len() && tokio::time::Instant::now() < deadline {
                                spawn_srv(&mut join_set, servers[next_idx]);
                                next_idx += 1;
                            }
                        }
                        Some(Err(je)) => errors.push(format!("task error: {je}")),
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(wait_until) => {
                    if tokio::time::Instant::now() >= deadline {
                        break;
                    }
                    if next_idx < servers.len() {
                        spawn_srv(&mut join_set, servers[next_idx]);
                        next_idx += 1;
                    }
                }
            }
        } else {
            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok((_srv, Ok(ips)))) => {
                            join_set.abort_all();
                            return Ok(SocketAddr::V4(SocketAddrV4::new(ips[0], port)));
                        }
                        Some(Ok((srv, Err(e)))) => errors.push(format!("{srv}: {e:#}")),
                        Some(Err(je)) => errors.push(format!("task error: {je}")),
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
    }

    join_set.abort_all();
    bail!(
        "marked DNS lookup for {host}:{port} failed: [{}]",
        errors.join("; ")
    )
}

/// Resolves a VPN gateway address safely, bypassing VPN `output_nat` and `rvpn0` routing
/// via `SO_MARK = bypass_mark` when active.
pub async fn resolve_gateway_addr_marked(
    host: &str,
    port: u16,
    bypass_mark: Option<u32>,
) -> Result<SocketAddr> {
    let clean_host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Some(ip) = lookup_etc_hosts(clean_host) {
        return Ok(SocketAddr::new(ip, port));
    }

    if let Some(mark) = bypass_mark.filter(|&m| m != 0) {
        let targets: Vec<SocketAddr> =
            collect_bypass_dns_servers(&["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"])
                .into_iter()
                .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 53)))
                .collect();

        match resolve_via_dns_servers(clean_host, port, &targets, Some(mark)).await {
            Ok(addr) => return Ok(addr),
            Err(e) => {
                debug!(
                    "marked gateway DNS lookup for {host}:{port} failed ({e:#}); falling back to system resolver"
                );
            }
        }
    }

    resolve_gateway_addr(host, port).await
}

/// Resolves the gateway address, preferring `fallback_addr` immediately when `prefer_fallback`
/// is set (e.g. fast reconnect attempt #1 or cookie-expiry retry), and falling back to
/// `fallback_addr` if DNS resolution fails.
pub async fn resolve_gateway_with_fallback(
    host: &str,
    port: u16,
    bypass_mark: Option<u32>,
    fallback_addr: Option<SocketAddr>,
    prefer_fallback: bool,
) -> Result<SocketAddr> {
    if prefer_fallback {
        if let Some(fb) = fallback_addr {
            debug!("Reusing cached gateway IP {fb} for {host}:{port}");
            return Ok(fb);
        }
    }

    match resolve_gateway_addr_marked(host, port, bypass_mark).await {
        Ok(addr) => Ok(addr),
        Err(dns_err) => {
            if let Some(fb) = fallback_addr {
                warn!(
                    "DNS lookup for {host}:{port} failed ({dns_err:#}); reusing cached gateway IP {fb}"
                );
                Ok(fb)
            } else {
                Err(dns_err)
            }
        }
    }
}

/// Applies Linux `TCP_USER_TIMEOUT` and `SO_KEEPALIVE` probe timers on long-lived
/// tunnel TCP sockets so black-holed routes fail within ~15s instead of ~15m (`tcp_retries2`).
pub fn configure_tunnel_tcp_socket(fd: RawFd) {
    let set_i32 = |level: libc::c_int, opt: libc::c_int, val: libc::c_int, name: &str| {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                opt,
                &val as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            debug!(
                "setsockopt({name}={val}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    };
    let user_timeout_ms: u32 = 15_000;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            &user_timeout_ms as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        debug!(
            "setsockopt(TCP_USER_TIMEOUT={user_timeout_ms}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    set_i32(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1, "SO_KEEPALIVE");
    set_i32(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 10, "TCP_KEEPIDLE");
    set_i32(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5, "TCP_KEEPINTVL");
    set_i32(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3, "TCP_KEEPCNT");
}

pub async fn connect_tls_addr(
    addr: SocketAddr,
    sni_host: &str,
    mode: &TlsVerifyMode,
) -> Result<TlsStream<TcpStream>> {
    connect_tls_addr_marked(addr, sni_host, mode, None).await
}

pub async fn connect_tls_addr_marked(
    addr: SocketAddr,
    sni_host: &str,
    mode: &TlsVerifyMode,
    so_mark: Option<u32>,
) -> Result<TlsStream<TcpStream>> {
    connect_tls_addr_with_timeouts(
        addr,
        sni_host,
        mode,
        so_mark,
        Duration::from_secs(15),
        Duration::from_secs(15),
        false,
    )
    .await
}

pub async fn connect_tunnel_tls_addr_marked(
    addr: SocketAddr,
    sni_host: &str,
    mode: &TlsVerifyMode,
    so_mark: Option<u32>,
) -> Result<TlsStream<TcpStream>> {
    connect_tls_addr_with_timeouts(
        addr,
        sni_host,
        mode,
        so_mark,
        Duration::from_secs(15),
        Duration::from_secs(15),
        true,
    )
    .await
}

pub async fn connect_tls_addr_with_timeouts(
    addr: SocketAddr,
    sni_host: &str,
    mode: &TlsVerifyMode,
    so_mark: Option<u32>,
    connect_timeout: Duration,
    handshake_timeout: Duration,
    tunnel_keepalive: bool,
) -> Result<TlsStream<TcpStream>> {
    let tcp = if let Some(mark) = so_mark.filter(|&m| m != 0) {
        let sock = if addr.is_ipv4() {
            TcpSocket::new_v4().context("failed creating IPv4 TCP socket")?
        } else {
            TcpSocket::new_v6().context("failed creating IPv6 TCP socket")?
        };
        set_socket_mark(sock.as_raw_fd(), mark)?;
        tokio::time::timeout(connect_timeout, sock.connect(addr))
            .await
            .with_context(|| format!("TCP connect to {addr} timed out"))?
            .with_context(|| format!("TCP connect to {addr} failed"))?
    } else {
        tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
            .await
            .with_context(|| format!("TCP connect to {addr} timed out"))?
            .with_context(|| format!("TCP connect to {addr} failed"))?
    };

    tcp.set_nodelay(true)
        .context("failed setting TCP_NODELAY on gateway socket")?;
    if tunnel_keepalive {
        configure_tunnel_tcp_socket(tcp.as_raw_fd());
    }

    let server_name = ServerName::try_from(sni_host.to_string())
        .with_context(|| format!("invalid TLS server name '{sni_host}'"))?;

    let client_cfg = build_client_config(mode)?;
    let connector = TlsConnector::from(client_cfg);

    let tls = tokio::time::timeout(handshake_timeout, connector.connect(server_name, tcp))
        .await
        .with_context(|| format!("TLS handshake with {addr} timed out"))?
        .with_context(|| format!("TLS handshake with {addr} failed"))?;

    Ok(tls)
}

pub async fn connect_tls(
    host: &str,
    port: u16,
    mode: &TlsVerifyMode,
) -> Result<TlsStream<TcpStream>> {
    let addr = resolve_gateway_addr(host, port).await?;
    connect_tls_addr(addr, host, mode).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn make_test_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = cert.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
        let mut fp = [0u8; 32];
        fp.copy_from_slice(&Sha256::digest(der.as_ref()));
        (der, key, fp)
    }

    #[tokio::test]
    async fn test_pinned_and_system_roots_verification() {
        let (cert, key, fp) = make_test_cert();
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

        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let acc = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acc.accept(tcp).await {
                            let _ = tls.write_all(b"ok").await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        // 1. SystemRoots should fail on self-signed cert and mention fingerprint
        let err = connect_tls("127.0.0.1", port, &TlsVerifyMode::SystemRoots)
            .await
            .unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(&hex::encode(fp)), "unexpected error: {msg}");

        // 2. Wrong pin should fail
        let wrong_fp = [0u8; 32];
        let err_pin = connect_tls("127.0.0.1", port, &TlsVerifyMode::PinnedSha256(wrong_fp))
            .await
            .unwrap_err();
        assert!(format!("{err_pin:#}").contains(&hex::encode(fp)));

        // 3. Correct pin should succeed
        let mut stream = connect_tls("127.0.0.1", port, &TlsVerifyMode::PinnedSha256(fp))
            .await
            .unwrap();
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ok");

        server_task.abort();
    }

    #[test]
    fn test_extract_and_format_untrusted_fingerprint() {
        let hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let msg1 = format!(
            "gateway TLS certificate verification failed (UnknownIssuer); retry with --trusted-cert {hex64}"
        );
        assert_eq!(
            extract_untrusted_cert_fingerprint(&msg1).as_deref(),
            Some(hex64)
        );

        let msg2 = format!(
            "gateway certificate SHA-256 mismatch: expected {}, got {}",
            "00".repeat(32),
            hex64
        );
        assert_eq!(
            extract_untrusted_cert_fingerprint(&msg2).as_deref(),
            Some(hex64)
        );

        assert_eq!(extract_untrusted_cert_fingerprint("some other error"), None);
        assert!(format_fingerprint_colons(hex64).starts_with("01:23:45:67:"));
    }

    #[test]
    fn test_lookup_etc_hosts_and_collect_bypass_dns_servers() {
        let hosts = "\
127.0.0.1 localhost
::1 localhost ip6-localhost
10.20.30.40 VPN.Example.Local # comment
fe80::1 vpn.example.local
";
        assert_eq!(
            lookup_etc_hosts_from(hosts, "vpn.example.local"),
            Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)))
        );
        assert_eq!(lookup_etc_hosts_from(hosts, "missing.local"), None);

        let dir = std::env::temp_dir().join(format!("rvpn-bypass-dns-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p1 = dir.join("resolved.conf");
        let p2 = dir.join("resolv.conf");
        fs::write(&p1, "nameserver 192.168.50.250\nnameserver 127.0.0.53\n").unwrap();
        fs::write(
            &p2,
            "nameserver 127.0.0.54\nnameserver 0.0.0.0\nnameserver 9.9.9.9\n",
        )
        .unwrap();
        let servers = collect_bypass_dns_servers(&[p1.to_str().unwrap(), p2.to_str().unwrap()]);
        let _ = fs::remove_dir_all(&dir);

        assert_eq!(
            servers,
            vec![
                Ipv4Addr::new(192, 168, 50, 250),
                Ipv4Addr::new(9, 9, 9, 9),
                Ipv4Addr::new(1, 1, 1, 1),
                Ipv4Addr::new(8, 8, 8, 8),
            ]
        );
    }

    #[tokio::test]
    async fn test_resolve_via_dns_servers_and_fallback() {
        // Mock UDP DNS server returning CNAME + A record (compressed pointers)
        let srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let srv_addr = srv.local_addr().unwrap();
        let srv_c = Arc::clone(&srv);
        let srv_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = srv_c.recv_from(&mut buf).await {
                if n >= 12 {
                    let mut resp = buf[..n].to_vec();
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
                                                                     // Answer 1: CNAME -> alias.example.com
                    resp.extend_from_slice(&[0xc0, 0x0c]);
                    resp.extend_from_slice(&5u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    let alias = [5, b'a', b'l', b'i', b'a', b's', 0xc0, 0x10];
                    resp.extend_from_slice(&(alias.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&alias);
                    // Answer 2: A -> 203.0.113.42
                    resp.extend_from_slice(&[0xc0, 0x0c]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[203, 0, 113, 42]);
                    let _ = srv_c.send_to(&resp, peer).await;
                }
            }
        });

        let got = resolve_via_dns_servers("vpn.example.com", 443, &[srv_addr], None)
            .await
            .unwrap();
        assert_eq!(got, SocketAddr::from(([203, 0, 113, 42], 443)));

        let fb = SocketAddr::from(([198, 51, 100, 9], 443));
        let cached =
            resolve_gateway_with_fallback("unresolvable.invalid", 443, None, Some(fb), true)
                .await
                .unwrap();
        assert_eq!(cached, fb);

        srv_task.abort();
    }

    #[tokio::test]
    async fn test_configure_tunnel_tcp_socket_succeeds() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        configure_tunnel_tcp_socket(stream.as_raw_fd());
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &mut val as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(val, 0);
    }
}
