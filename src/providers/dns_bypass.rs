use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};
use tokio::task::JoinSet;
use tracing::{debug, warn};

use crate::providers::tls::set_socket_mark;

const PUBLIC_FALLBACK_DNS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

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

/// Collects non-loopback, non-unspecified IPv4 nameservers from the given `resolv.conf`-formatted
/// paths (e.g. `/run/systemd/resolve/resolv.conf` and `/etc/resolv.conf`).
/// Does NOT unconditionally append public resolvers such as `1.1.1.1` or `8.8.8.8`.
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
    servers
}

fn build_dns_query(id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        bail!("DNS hostname cannot be empty");
    }
    let mut out = Vec::with_capacity(32 + trimmed.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let mut wire_name_len = 1usize; // terminating zero byte
    for label in trimmed.split('.') {
        if label.is_empty() {
            bail!("invalid DNS hostname '{host}': empty label");
        }
        let b = label.as_bytes();
        if b.len() > 63 {
            bail!(
                "invalid DNS hostname '{host}': label exceeds 63 bytes ({} bytes)",
                b.len()
            );
        }
        wire_name_len = wire_name_len
            .checked_add(1 + b.len())
            .context("DNS hostname length overflow")?;
        if wire_name_len > 255 {
            bail!("invalid DNS hostname '{host}': wire-format name exceeds 255 bytes");
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    if out.len() > u16::MAX as usize {
        bail!(
            "DNS query length {} exceeds maximum {}",
            out.len(),
            u16::MAX
        );
    }
    Ok(out)
}

pub fn build_a_query(id: u16, host: &str) -> Result<Vec<u8>> {
    build_dns_query(id, host, 1)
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

fn parse_ip_records(resp: &[u8], expected_id: u16, want_v6: bool) -> Result<Vec<IpAddr>> {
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
        let next = cursor
            .checked_add(4)
            .context("DNS question length overflow")?;
        if next > resp.len() {
            bail!("truncated DNS question");
        }
        cursor = next;
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let next = skip_dns_name(resp, cursor).context("malformed DNS answer owner")?;
        let rdata_start = next
            .checked_add(10)
            .context("DNS answer header overflow")?;
        if rdata_start > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        if rdata_end > resp.len() {
            break;
        }
        if !want_v6 && rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            );
            let addr = IpAddr::V4(ip);
            if !ip.is_unspecified() && !ips.contains(&addr) {
                ips.push(addr);
            }
        } else if want_v6 && rtype == 28 && rclass == 1 && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[rdata_start..rdata_end]);
            let ip = Ipv6Addr::from(octets);
            let addr = IpAddr::V6(ip);
            if !ip.is_unspecified() && !ips.contains(&addr) {
                ips.push(addr);
            }
        }
        cursor = rdata_end;
    }

    if ips.is_empty() {
        let kind = if want_v6 { "IPv6 AAAA" } else { "IPv4 A" };
        bail!("no {kind} records in DNS response");
    }
    Ok(ips)
}

pub fn parse_a_records(resp: &[u8], expected_id: u16) -> Result<Vec<Ipv4Addr>> {
    let ips = parse_ip_records(resp, expected_id, false)?;
    Ok(ips
        .into_iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        })
        .collect())
}

async fn query_server_records(
    query: &[u8],
    query_id: u16,
    want_v6: bool,
    server: SocketAddr,
    so_mark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<IpAddr>> {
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
        return query_server_tcp_records(query, query_id, want_v6, server, so_mark, deadline).await;
    }
    parse_ip_records(&buf[..n], query_id, want_v6)
}

async fn query_server_tcp_records(
    query: &[u8],
    query_id: u16,
    want_v6: bool,
    server: SocketAddr,
    so_mark: Option<u32>,
    deadline: tokio::time::Instant,
) -> Result<Vec<IpAddr>> {
    let qlen_u16 = u16::try_from(query.len()).context("DNS query exceeds u16 maximum length")?;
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
        stream.write_all(&qlen_u16.to_be_bytes()).await?;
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
        parse_ip_records(&resp, query_id, want_v6)
    })
    .await
    .with_context(|| format!("TCP gateway DNS timeout talking to {server}"))?
}

async fn resolve_via_dns_servers_qtype(
    host: &str,
    port: u16,
    servers: &[SocketAddr],
    so_mark: Option<u32>,
    want_v6: bool,
) -> Result<(SocketAddr, bool)> {
    if servers.is_empty() {
        bail!("no DNS servers provided for {host}:{port}");
    }
    let query_id: u16 = rand::random();
    let qtype = if want_v6 { 28 } else { 1 };
    let query = build_dns_query(query_id, host, qtype)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let hedge_stagger = Duration::from_millis(350);

    let mut join_set: JoinSet<(SocketAddr, Result<Vec<IpAddr>>)> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut errors = Vec::new();
    let mut saw_nxdomain = false;

    let spawn_srv = |join_set: &mut JoinSet<(SocketAddr, Result<Vec<IpAddr>>)>,
                     srv: SocketAddr| {
        let q = query.clone();
        join_set.spawn(async move {
            let res = query_server_records(&q, query_id, want_v6, srv, so_mark, deadline).await;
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
                            let addr = match ips[0] {
                                IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
                                IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0)),
                            };
                            return Ok((addr, false));
                        }
                        Some(Ok((srv, Err(e)))) => {
                            let msg = format!("{e:#}");
                            if msg.contains("RCODE 3") {
                                saw_nxdomain = true;
                            }
                            errors.push(format!("{srv}: {msg}"));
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
                            let addr = match ips[0] {
                                IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
                                IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0)),
                            };
                            return Ok((addr, false));
                        }
                        Some(Ok((srv, Err(e)))) => {
                            let msg = format!("{e:#}");
                            if msg.contains("RCODE 3") {
                                saw_nxdomain = true;
                            }
                            errors.push(format!("{srv}: {msg}"));
                        }
                        Some(Err(je)) => errors.push(format!("task error: {je}")),
                        None => break,
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
    }

    join_set.abort_all();
    Ok((
        SocketAddr::from(([0, 0, 0, 0], 0)),
        saw_nxdomain && !errors.is_empty(),
    ))
    .and_then(|(_, nx)| {
        if nx {
            bail!(
                "marked DNS lookup for {host}:{port} returned NXDOMAIN: [{}]",
                errors.join("; ")
            );
        }
        bail!(
            "marked DNS lookup for {host}:{port} failed: [{}]",
            errors.join("; ")
        );
    })
}

/// Resolves `host:port` using staggered parallel A-record queries directly against
/// `servers` (falling back to AAAA if no A records exist), marking sockets with `so_mark`
/// so lookups bypass VPN routing & DNS capture.
pub async fn resolve_via_dns_servers(
    host: &str,
    port: u16,
    servers: &[SocketAddr],
    so_mark: Option<u32>,
) -> Result<SocketAddr> {
    match resolve_via_dns_servers_qtype(host, port, servers, so_mark, false).await {
        Ok((addr, _)) => Ok(addr),
        Err(a_err) => {
            let msg = format!("{a_err:#}");
            if msg.contains("no IPv4 A records") {
                resolve_via_dns_servers_qtype(host, port, servers, so_mark, true)
                    .await
                    .map(|(addr, _)| addr)
            } else {
                Err(a_err)
            }
        }
    }
}

async fn resolve_marked_with_host_policy(
    host: &str,
    port: u16,
    host_targets: &[SocketAddr],
    public_targets: &[SocketAddr],
    so_mark: Option<u32>,
) -> Result<SocketAddr> {
    if !host_targets.is_empty() {
        return resolve_via_dns_servers(host, port, host_targets, so_mark)
            .await
            .with_context(|| match so_mark {
                Some(mark) => format!(
                    "marked DNS lookup failed for {host}:{port} against configured host resolvers (refusing public DNS or unmarked fallback while bypass_mark=0x{mark:x} is active)"
                ),
                None => format!(
                    "DNS lookup failed for {host}:{port} against configured host resolvers (refusing public DNS fallback)"
                ),
            });
    }

    debug!(
        "no non-loopback host DNS servers available for {host}:{port}; trying public fallback resolvers"
    );
    resolve_via_dns_servers(host, port, public_targets, so_mark)
        .await
        .with_context(|| match so_mark {
            Some(mark) => format!(
                "marked DNS lookup failed for {host}:{port} (refusing unmarked fallback while bypass_mark=0x{mark:x} is active)"
            ),
            None => format!("DNS lookup failed for {host}:{port}"),
        })
}

/// Resolves a VPN gateway address safely, bypassing VPN `output_nat` and `rvpn0` routing
/// via `SO_MARK = bypass_mark` when active.
///
/// Queries host resolvers first; only falls back to `1.1.1.1`/`8.8.8.8` when no non-loopback
/// host resolvers are configured. Never falls back to public DNS when host resolvers exist
/// (avoiding leaking internal/split-horizon gateway hostnames on NODATA, SERVFAIL, REFUSED,
/// NXDOMAIN, or timeouts), and never falls back to an unmarked system resolver when
/// `bypass_mark` is active (`Some(m)` with `m != 0`), preventing tunnel capture/routing loops.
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
        let host_targets: Vec<SocketAddr> =
            collect_bypass_dns_servers(&["/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"])
                .into_iter()
                .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 53)))
                .collect();

        let public_targets: Vec<SocketAddr> = PUBLIC_FALLBACK_DNS
            .into_iter()
            .map(|ip| SocketAddr::V4(SocketAddrV4::new(ip, 53)))
            .collect();

        return resolve_marked_with_host_policy(
            clean_host,
            port,
            &host_targets,
            &public_targets,
            Some(mark),
        )
        .await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_lookup_etc_hosts_and_collect_bypass_dns_servers_no_public_defaults() {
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
            vec![Ipv4Addr::new(192, 168, 50, 250), Ipv4Addr::new(9, 9, 9, 9)]
        );
    }

    #[test]
    fn test_build_a_query_rejects_oversized_labels_and_empty_labels() {
        let label64 = "a".repeat(64);
        assert!(build_a_query(1, &format!("{label64}.example.com")).is_err());
        assert!(build_a_query(1, "").is_err());
        assert!(build_a_query(1, "vpn..example.com").is_err());
        assert!(build_a_query(1, "vpn.example.com").is_ok());

        let long_host = format!(
            "{}.{}.{}.{}.{}",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(20)
        );
        assert!(build_a_query(1, &long_host).is_err());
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
                    resp[6..8].copy_from_slice(&2u16.to_be_bytes());
                    resp.extend_from_slice(&[0xc0, 0x0c]);
                    resp.extend_from_slice(&5u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    let alias = [5, b'a', b'l', b'i', b'a', b's', 0xc0, 0x10];
                    resp.extend_from_slice(&(alias.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&alias);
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
    async fn test_host_resolver_errors_never_fall_back_to_public_dns() {
        use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

        let host_rcode = Arc::new(AtomicU8::new(0));
        let host_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let host_addr = host_srv.local_addr().unwrap();
        let host_srv_c = Arc::clone(&host_srv);
        let host_rcode_c = Arc::clone(&host_rcode);
        let host_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = host_srv_c.recv_from(&mut buf).await {
                if n >= 12 {
                    let mut resp = buf[..n].to_vec();
                    resp[2] = 0x81;
                    resp[3] = 0x80 | (host_rcode_c.load(Ordering::SeqCst) & 0x0f);
                    resp[6..8].copy_from_slice(&0u16.to_be_bytes());
                    let _ = host_srv_c.send_to(&resp, peer).await;
                }
            }
        });

        let saw_public = Arc::new(AtomicBool::new(false));
        let pub_srv = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let pub_addr = pub_srv.local_addr().unwrap();
        let pub_srv_c = Arc::clone(&pub_srv);
        let saw_public_c = Arc::clone(&saw_public);
        let pub_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = pub_srv_c.recv_from(&mut buf).await {
                if n >= 12 {
                    saw_public_c.store(true, Ordering::SeqCst);
                    let mut resp = buf[..n].to_vec();
                    resp[2] = 0x81;
                    resp[3] = 0x80;
                    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&[0xc0, 0x0c]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[203, 0, 113, 55]);
                    let _ = pub_srv_c.send_to(&resp, peer).await;
                }
            }
        });

        // NODATA (0), SERVFAIL (2), NXDOMAIN (3), REFUSED (5) must all fail without querying public fallback.
        for rcode in [0u8, 2, 3, 5] {
            host_rcode.store(rcode, Ordering::SeqCst);
            let res = resolve_marked_with_host_policy(
                "gw.corp.internal",
                443,
                &[host_addr],
                &[pub_addr],
                None,
            )
            .await;
            assert!(res.is_err(), "expected error for rcode={rcode}");
            assert!(
                !saw_public.load(Ordering::SeqCst),
                "public fallback must not be queried on host resolver rcode={rcode}"
            );
        }

        // Only when no host resolvers are configured should public fallback be used.
        let got = resolve_marked_with_host_policy(
            "gw.corp.internal",
            443,
            &[],
            &[pub_addr],
            None,
        )
        .await
        .unwrap();
        assert_eq!(got, SocketAddr::from(([203, 0, 113, 55], 443)));
        assert!(saw_public.load(Ordering::SeqCst));

        host_task.abort();
        pub_task.abort();
    }
}
