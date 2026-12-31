use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

pub const PUBLIC_FALLBACK_DNS: [Ipv4Addr; 2] =
    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];
pub const VPN_FALLBACK_COOLDOWN: Duration = Duration::from_secs(60);
const TAILSCALE_MAGICDNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// Normalizes VPN DNS upstream servers by filtering unspecified, loopback, multicast,
/// broadcast, link-local, and Tailscale MagicDNS (`100.100.100.100`) addresses,
/// deduplicating while preserving order, and falling back to `[1.1.1.1, 8.8.8.8]`.
pub fn effective_dns_upstreams(raw: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    for &ip in raw {
        if !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ip.is_broadcast()
            && !ip.is_link_local()
            && ip != TAILSCALE_MAGICDNS_IP
            && !out.contains(&ip)
        {
            out.push(ip);
        }
    }
    if out.is_empty() {
        out.extend_from_slice(&PUBLIC_FALLBACK_DNS);
    }
    out
}

pub fn normalize_domain_suffix(raw: &str) -> Option<String> {
    let s = raw
        .trim()
        .trim_start_matches('~')
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if s.is_empty() || s.contains(char::is_whitespace) || s.chars().any(char::is_control) {
        return None;
    }
    Some(s)
}

fn domain_matches_suffix(qname_lower: &str, suffix_lower: &str) -> bool {
    qname_lower == suffix_lower
        || (qname_lower.len() > suffix_lower.len()
            && qname_lower.ends_with(suffix_lower)
            && qname_lower.as_bytes()[qname_lower.len() - suffix_lower.len() - 1] == b'.')
}

/// Returns `true` when `qname` is `ts.net` or a subdomain (`*.ts.net`).
pub fn is_tailscale_domain(qname: &str) -> bool {
    let normalized = qname.trim_end_matches('.').to_ascii_lowercase();
    domain_matches_suffix(&normalized, "ts.net")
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
    CANARIES
        .iter()
        .any(|&c| domain_matches_suffix(&normalized, c))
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
    !PRIVATE_SUFFIXES
        .iter()
        .any(|&sfx| domain_matches_suffix(&name, sfx))
}

/// Returns `true` only when `qname` is eligible for split-horizon `NXDOMAIN` fallback
/// AND does not match any VPN-configured `dns_suffix` or `dns_domains`.
pub fn is_public_fallback_eligible_with_exclusions(
    qname: &str,
    vpn_suffix: Option<&str>,
    vpn_domains: &[String],
) -> bool {
    if !is_public_fallback_eligible(qname) {
        return false;
    }
    let name = qname.trim_end_matches('.').to_ascii_lowercase();
    for raw in vpn_suffix
        .into_iter()
        .chain(vpn_domains.iter().map(String::as_str))
    {
        if let Some(sfx) = normalize_domain_suffix(raw) {
            if domain_matches_suffix(&name, &sfx) {
                return false;
            }
        }
    }
    true
}

pub fn has_positive_answer(resp: &[u8]) -> bool {
    resp.len() >= 12 && (resp[3] & 0x0f) == 0 && u16::from_be_bytes([resp[6], resp[7]]) > 0
}

pub fn is_already_public_fallback_only(upstreams: &[Ipv4Addr]) -> bool {
    !upstreams.is_empty() && upstreams.iter().all(|ip| PUBLIC_FALLBACK_DNS.contains(ip))
}

#[derive(Debug, Clone, Default)]
pub struct UpstreamHealth {
    pub consecutive_failures: u32,
    pub cooldown_until: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct HealthTracker {
    entries: HashMap<SocketAddr, UpstreamHealth>,
    vpn_fallback_failures: u32,
    vpn_fallback_cooldown: Option<Instant>,
}

impl HealthTracker {
    pub fn clear(&mut self) {
        self.entries.clear();
        self.vpn_fallback_failures = 0;
        self.vpn_fallback_cooldown = None;
    }

    pub fn is_vpn_fallback_cooled_down(&self) -> bool {
        self.vpn_fallback_cooldown
            .is_some_and(|until| until > Instant::now())
    }

    pub fn record_vpn_fallback_success(&mut self) {
        self.vpn_fallback_failures = 0;
        self.vpn_fallback_cooldown = None;
    }

    pub fn record_vpn_fallback_failure(&mut self) {
        self.vpn_fallback_failures = self.vpn_fallback_failures.saturating_add(1);
        if self.vpn_fallback_failures >= 2 {
            self.vpn_fallback_cooldown = Some(Instant::now() + VPN_FALLBACK_COOLDOWN);
        }
    }

    pub fn record_success(&mut self, addr: SocketAddr) {
        self.entries.remove(&addr);
    }

    pub fn record_failure(&mut self, addr: SocketAddr) {
        let entry = self.entries.entry(addr).or_default();
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        if entry.consecutive_failures >= 2 {
            let backoff_secs =
                u64::from(15u32.saturating_mul(entry.consecutive_failures - 1).min(30));
            entry.cooldown_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
        }
    }

    pub fn all_cooled_down(&self, targets: &[SocketAddr]) -> bool {
        let now = Instant::now();
        targets.iter().all(|addr| {
            self.entries
                .get(addr)
                .and_then(|u| u.cooldown_until)
                .is_some_and(|until| until > now)
        })
    }

    pub fn order_targets(&self, targets: &[SocketAddr]) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut healthy = Vec::with_capacity(targets.len());
        let mut cooled = Vec::new();
        for &addr in targets {
            let in_cooldown = self
                .entries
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

    #[cfg(test)]
    pub fn failure_count(&self, addr: SocketAddr) -> u32 {
        self.entries
            .get(&addr)
            .map(|e| e.consecutive_failures)
            .unwrap_or(0)
    }
}
