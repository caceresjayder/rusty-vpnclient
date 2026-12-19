use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use tracing::{debug, warn};

use crate::config::{
    bypass_fwmark, canonicalize_mapped_cidrs, fwmark_mask, normalize_ipv4_cidr,
    validate_cgroup_name, validate_iface_name, validate_ipv4_cidr, DnsCaptureMode, DEFAULT_IFACE,
};

pub const NFT_TABLE_NAME: &str = "rusty_vpnclient";

/// Returns a per-instance nftables table name, keeping `rusty_vpnclient` for the default
/// `rvpn0` interface so upgrades cleanly replace legacy tables without affecting other instances.
pub fn nft_table_name(iface: &str) -> String {
    if iface == DEFAULT_IFACE || iface.trim().is_empty() {
        return NFT_TABLE_NAME.to_string();
    }
    let sanitized: String = iface
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("{NFT_TABLE_NAME}_{sanitized}")
}

#[derive(Debug, Clone)]
pub struct NftConfig {
    pub cgroup: String,
    pub iface: String,
    pub fwmark: u32,
    pub dns_port: u16,
    pub dns_capture: DnsCaptureMode,
    pub captured_dns_ips: Vec<Ipv4Addr>,
    pub split_tunnel: bool,
    pub route_all_host: bool,
    pub mapped_cidrs: Vec<String>,
    pub local_lan_cidrs: Vec<String>,
    pub local_ip: Option<Ipv4Addr>,
    pub gateway_ip: Option<IpAddr>,
    pub gateway_port: u16,
    pub gateway_is_udp: bool,
    pub bypass_tailscale: bool,
    pub allow_ipv6: bool,
}

/// Parses `/etc/resolv.conf` for IPv4 nameservers and merges `127.0.0.53` and `127.0.0.54`
/// when `dns_capture == DnsCaptureMode::Resolv`.
pub fn collect_captured_dns_ips(mode: DnsCaptureMode, resolv_conf_path: &str) -> Vec<Ipv4Addr> {
    if mode != DnsCaptureMode::Resolv {
        return Vec::new();
    }
    let mut ips = vec![Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)];
    if let Ok(content) = fs::read_to_string(resolv_conf_path) {
        for line in content.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            let mut parts = trimmed.split_whitespace();
            if parts.next() == Some("nameserver") {
                if let Some(ip_s) = parts.next() {
                    if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                        if !ip.is_unspecified() && !ips.contains(&ip) {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
    }
    ips
}

fn cidr_is_strictly_inside(inner: &str, outer: &str) -> bool {
    let Ok((ip_a, pfx_a)) = validate_ipv4_cidr(inner) else {
        return false;
    };
    let Ok((ip_b, pfx_b)) = validate_ipv4_cidr(outer) else {
        return false;
    };
    if pfx_a <= pfx_b {
        return false;
    }
    let mask_b = if pfx_b == 0 {
        0u32
    } else {
        !0u32 << (32 - pfx_b)
    };
    (u32::from(ip_a) & mask_b) == u32::from(ip_b)
}

struct MarkExprs {
    mask: u32,
    inv_mask: u32,
}

impl MarkExprs {
    fn new(fwmark: u32) -> Self {
        let mask = fwmark_mask(fwmark);
        Self {
            mask,
            inv_mask: !mask,
        }
    }

    fn match_meta(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("meta mark 0x{val:x}")
        } else {
            format!("meta mark & 0x{:08x} == 0x{:x}", self.mask, val & self.mask)
        }
    }

    fn match_ct(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("ct mark 0x{val:x}")
        } else {
            format!("ct mark & 0x{:08x} == 0x{:x}", self.mask, val & self.mask)
        }
    }

    fn not_match_ct(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("ct mark != 0x{val:x}")
        } else {
            format!("ct mark & 0x{:08x} != 0x{:x}", self.mask, val & self.mask)
        }
    }

    fn set_meta(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("meta mark set 0x{val:x}")
        } else {
            format!(
                "meta mark set meta mark & 0x{:08x} | 0x{:x}",
                self.inv_mask,
                val & self.mask
            )
        }
    }

    fn set_ct(&self, val: u32) -> String {
        if self.mask == 0xffff_ffff {
            format!("ct mark set 0x{val:x}")
        } else {
            format!(
                "ct mark set ct mark & 0x{:08x} | 0x{:x}",
                self.inv_mask,
                val & self.mask
            )
        }
    }
}

pub fn render_ruleset(cfg: &NftConfig) -> Result<String> {
    render_ruleset_with_options(cfg, true)
}

pub fn render_ruleset_with_options(cfg: &NftConfig, use_ct_zone: bool) -> Result<String> {
    validate_cgroup_name(&cfg.cgroup)?;
    validate_iface_name(&cfg.iface)?;
    if cfg.fwmark == 0 {
        bail!("nftables fwmark must be non-zero");
    }
    let mapped = canonicalize_mapped_cidrs(&cfg.mapped_cidrs)?;
    let mut local_lans = Vec::new();
    for raw in &cfg.local_lan_cidrs {
        if let Ok(c) = normalize_ipv4_cidr(raw) {
            if !local_lans.contains(&c) {
                local_lans.push(c);
            }
        }
    }

    let table_name = nft_table_name(&cfg.iface);
    let bypass = bypass_fwmark(cfg.fwmark);
    let me = MarkExprs::new(cfg.fwmark);
    let m_vpn = me.match_meta(cfg.fwmark);
    let m_bypass = me.match_meta(bypass);
    let ct_vpn = me.match_ct(cfg.fwmark);
    let ct_not_vpn = me.not_match_ct(cfg.fwmark);
    let ct_bypass = me.match_ct(bypass);
    let ct_not_bypass = me.not_match_ct(bypass);
    let set_m_vpn = me.set_meta(cfg.fwmark);
    let set_m_bypass = me.set_meta(bypass);
    let set_ct_vpn = me.set_ct(cfg.fwmark);
    let set_ct_bypass = me.set_ct(bypass);

    let ct_zone: u16 = ((cfg.fwmark & 0xffff) as u16).max(1);
    let dns_active = match cfg.dns_capture {
        DnsCaptureMode::Resolv => !cfg.captured_dns_ips.is_empty(),
        DnsCaptureMode::All => true,
        DnsCaptureMode::None => false,
    };
    let mut out = String::new();

    // Atomic idempotent replacement: declare empty table first so delete always succeeds
    out.push_str(&format!(
        "table inet {table_name}\n\
         delete table inet {table_name}\n\
         table inet {table_name} {{\n"
    ));

    // 0. Raw conntrack-zone isolation for per-app UDP/TCP DNS loopback DNAT:
    //    prevents cross-cgroup ephemeral port reuse from leaking VPN DNS or hijacking host DNS.
    if use_ct_zone && !cfg.route_all_host && dns_active {
        out.push_str("    chain output_raw {\n");
        out.push_str("        type filter hook output priority -300; policy accept;\n");
        out.push_str(&format!("        {m_vpn} return\n"));
        out.push_str(&format!("        {m_bypass} return\n"));
        match cfg.dns_capture {
            DnsCaptureMode::Resolv if !cfg.captured_dns_ips.is_empty() => {
                let ip_set = format_ip_set(&cfg.captured_dns_ips);
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} udp dport 53 ct zone set {ct_zone}\n",
                    cfg.cgroup
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} tcp dport 53 ct zone set {ct_zone}\n",
                    cfg.cgroup
                ));
            }
            DnsCaptureMode::All => {
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 udp dport 53 ct zone set {ct_zone}\n",
                    cfg.cgroup
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 tcp dport 53 ct zone set {ct_zone}\n",
                    cfg.cgroup
                ));
            }
            _ => {}
        }
        out.push_str(&format!(
            "        ip saddr 127.0.0.1 udp sport {} ct zone set {ct_zone}\n",
            cfg.dns_port
        ));
        out.push_str(&format!(
            "        ip saddr 127.0.0.1 tcp sport {} ct zone set {ct_zone}\n",
            cfg.dns_port
        ));
        out.push_str("    }\n\n");

        out.push_str("    chain prerouting_raw {\n");
        out.push_str("        type filter hook prerouting priority -300; policy accept;\n");
        out.push_str(&format!(
            "        iifname \"lo\" ip daddr 127.0.0.1 udp dport {} ct zone set {ct_zone}\n",
            cfg.dns_port
        ));
        out.push_str(&format!(
            "        iifname \"lo\" ip daddr 127.0.0.1 tcp dport {} ct zone set {ct_zone}\n",
            cfg.dns_port
        ));
        out.push_str(&format!(
            "        iifname \"lo\" ip saddr 127.0.0.1 udp sport {} ct zone set {ct_zone}\n",
            cfg.dns_port
        ));
        out.push_str(&format!(
            "        iifname \"lo\" ip saddr 127.0.0.1 tcp sport {} ct zone set {ct_zone}\n",
            cfg.dns_port
        ));
        out.push_str("    }\n\n");
    }

    // 1. output_route: mark cgroup v2 / mapped / full-PC traffic + persist ct mark
    out.push_str("    chain output_route {\n");
    out.push_str("        type route hook output priority -150; policy accept;\n");

    // Daemon-originated gateway TLS/HTTP sockets carry bypass mark so they always use host routing
    out.push_str(&format!("        {m_bypass} {set_ct_bypass} return\n"));
    out.push_str(&format!("        {ct_bypass} {set_m_bypass} return\n"));

    // Daemon upstream DNS sockets carry SO_MARK; mirror to ct mark before DNS-capture returns
    out.push_str(&format!(
        "        meta nfproto ipv4 {m_vpn} {set_ct_vpn} return\n"
    ));
    // Sockets explicitly bound to the VPN interface (e.g. systemd-resolved per-link DNS) must
    // carry fwmark and return before dns_capture or LAN bypass rules.
    out.push_str(&format!(
        "        meta nfproto ipv4 oifname \"{}\" {set_m_vpn} {set_ct_vpn} return\n",
        cfg.iface
    ));

    // Skip marking Tailscale MagicDNS when Tailscale coexistence is enabled in Full-PC mode
    if cfg.route_all_host && cfg.bypass_tailscale {
        out.push_str("        ip daddr 100.100.100.100 udp dport 53 return\n");
        out.push_str("        ip daddr 100.100.100.100 tcp dport 53 return\n");
    }

    // Skip marking local DNS queries that will be DNATed to 127.0.0.1:<dns_port>
    match cfg.dns_capture {
        DnsCaptureMode::Resolv if !cfg.captured_dns_ips.is_empty() => {
            let ip_set = format_ip_set(&cfg.captured_dns_ips);
            if cfg.route_all_host {
                out.push_str(&format!("        ip daddr {ip_set} udp dport 53 return\n"));
                out.push_str(&format!("        ip daddr {ip_set} tcp dport 53 return\n"));
            } else {
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} udp dport 53 return\n",
                    cfg.cgroup
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} tcp dport 53 return\n",
                    cfg.cgroup
                ));
            }
        }
        DnsCaptureMode::All => {
            if cfg.route_all_host {
                out.push_str("        meta nfproto ipv4 udp dport 53 return\n");
                out.push_str("        meta nfproto ipv4 tcp dport 53 return\n");
            } else {
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 udp dport 53 return\n",
                    cfg.cgroup
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 tcp dport 53 return\n",
                    cfg.cgroup
                ));
            }
        }
        _ => {}
    }

    // Preserve localhost / loopback access
    out.push_str("        ip daddr 127.0.0.0/8 return\n");
    out.push_str("        ip6 daddr ::1 return\n");
    out.push_str("        oifname \"lo\" return\n");

    // Selected app sockets in cgroup v2 (new flows only so pre-existing flows never exit rvpn0 un-masqueraded)
    out.push_str(&format!(
        "        meta nfproto ipv4 ct state new socket cgroupv2 level 1 \"{}\" {set_m_vpn} {set_ct_vpn} return\n",
        cfg.cgroup
    ));
    // Established VPN flows & TIME_WAIT / FIN / RST packets whose socket already closed
    out.push_str(&format!(
        "        meta nfproto ipv4 {ct_vpn} {set_m_vpn} return\n"
    ));

    // Never tunnel traffic to the VPN gateway IP:port in host-wide modes
    if cfg.route_all_host || !mapped.is_empty() {
        if let Some(IpAddr::V4(gw_ip)) = cfg.gateway_ip {
            if cfg.gateway_port > 0 {
                let l4_proto = if cfg.gateway_is_udp { "udp" } else { "tcp" };
                out.push_str(&format!(
                    "        meta nfproto ipv4 ip daddr {gw_ip} {l4_proto} dport {} return\n",
                    cfg.gateway_port
                ));
            }
        }

        // Local/link-local/DHCP/multicast/broadcast ALWAYS stay direct ahead of mapped_cidrs & route_all_host
        out.push_str("        meta nfproto ipv4 fib daddr type local return\n");
        out.push_str("        ip daddr 169.254.0.0/16 return\n");
        out.push_str("        ip daddr 224.0.0.0/4 return\n");
        out.push_str("        ip daddr 255.255.255.255 return\n");
        out.push_str("        udp sport 68 udp dport 67 return\n");

        let (specific_mapped, general_mapped): (Vec<&String>, Vec<&String>) = mapped
            .iter()
            .partition(|m| local_lans.iter().any(|lan| cidr_is_strictly_inside(m, lan)));

        // Longest-prefix mapped CIDRs narrower than a local LAN route go via VPN first
        for cidr in specific_mapped {
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state new meta mark 0 ip daddr {cidr} {set_m_vpn} {set_ct_vpn} return\n"
            ));
        }

        // Keep host LAN, Docker bridges, and static non-VPN subnets direct
        for lan in &local_lans {
            out.push_str(&format!("        ip daddr {lan} return\n"));
        }

        // Host-wide mapped VPN CIDRs that don't shadow a narrower local LAN
        for cidr in general_mapped {
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state new meta mark 0 ip daddr {cidr} {set_m_vpn} {set_ct_vpn} return\n"
            ));
        }

        if cfg.route_all_host {
            if cfg.bypass_tailscale {
                out.push_str("        ip daddr 100.64.0.0/10 return\n");
            }
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state new meta mark 0 {set_m_vpn} {set_ct_vpn} return\n"
            ));
        }
    }
    out.push_str("    }\n\n");

    // 2. output_nat: intercept DNS for VPN apps (or entire host) and DNAT to local forwarder.
    // Numeric priority -105 precedes standard -100 dstnat chains (e.g. Surfshark/Mullvad) while staying Ubuntu 22.04 compatible.
    out.push_str("    chain output_nat {\n");
    out.push_str("        type nat hook output priority -105; policy accept;\n");
    out.push_str(&format!("        {m_vpn} return\n"));
    out.push_str(&format!("        {m_bypass} return\n"));
    if cfg.route_all_host && cfg.bypass_tailscale {
        out.push_str("        ip daddr 100.100.100.100 udp dport 53 return\n");
        out.push_str("        ip daddr 100.100.100.100 tcp dport 53 return\n");
    }
    match cfg.dns_capture {
        DnsCaptureMode::Resolv if !cfg.captured_dns_ips.is_empty() => {
            let ip_set = format_ip_set(&cfg.captured_dns_ips);
            if cfg.route_all_host {
                out.push_str(&format!(
                    "        ip daddr {ip_set} udp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.dns_port
                ));
                out.push_str(&format!(
                    "        ip daddr {ip_set} tcp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.dns_port
                ));
            } else {
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} udp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.cgroup, cfg.dns_port
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} tcp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.cgroup, cfg.dns_port
                ));
            }
        }
        DnsCaptureMode::All => {
            if cfg.route_all_host {
                out.push_str(&format!(
                    "        meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.dns_port
                ));
                out.push_str(&format!(
                    "        meta nfproto ipv4 tcp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.dns_port
                ));
            } else {
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.cgroup, cfg.dns_port
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 tcp dport 53 dnat ip to 127.0.0.1:{}\n",
                    cfg.cgroup, cfg.dns_port
                ));
            }
        }
        _ => {}
    }
    out.push_str("    }\n\n");

    // 3. output_filter: daemon mark bypasses, IPv6 DNS & DoT/DoQ blocking, loopback preservation,
    //    established un-marked flow reset, and IPv6 leak blocking.
    out.push_str("    chain output_filter {\n");
    out.push_str("        type filter hook output priority 0; policy accept;\n");
    out.push_str(&format!("        {m_vpn} accept\n"));
    out.push_str(&format!("        {m_bypass} accept\n"));
    if cfg.dns_capture != DnsCaptureMode::None {
        if cfg.route_all_host {
            out.push_str("        meta nfproto ipv6 udp dport 53 reject\n");
            out.push_str("        meta nfproto ipv6 tcp dport 53 reject with tcp reset\n");
            out.push_str("        udp dport 853 reject\n");
            out.push_str("        tcp dport 853 reject with tcp reset\n");
        } else {
            out.push_str(&format!(
                "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv6 udp dport 53 reject\n",
                cfg.cgroup
            ));
            out.push_str(&format!(
                "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv6 tcp dport 53 reject with tcp reset\n",
                cfg.cgroup
            ));
            out.push_str(&format!(
                "        socket cgroupv2 level 1 \"{}\" udp dport 853 reject\n",
                cfg.cgroup
            ));
            out.push_str(&format!(
                "        socket cgroupv2 level 1 \"{}\" tcp dport 853 reject with tcp reset\n",
                cfg.cgroup
            ));
        }
    }
    out.push_str(&format!(
        "        socket cgroupv2 level 1 \"{}\" oifname \"lo\" accept\n",
        cfg.cgroup
    ));
    out.push_str(&format!(
        "        socket cgroupv2 level 1 \"{}\" ip daddr 127.0.0.0/8 accept\n",
        cfg.cgroup
    ));
    if !cfg.split_tunnel {
        // Keep captured local DNS packets safe before resetting pre-existing un-marked flows
        match cfg.dns_capture {
            DnsCaptureMode::Resolv if !cfg.captured_dns_ips.is_empty() => {
                let ip_set = format_ip_set(&cfg.captured_dns_ips);
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} udp dport 53 accept\n",
                    cfg.cgroup
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" ip daddr {ip_set} tcp dport 53 accept\n",
                    cfg.cgroup
                ));
            }
            DnsCaptureMode::All => {
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 udp dport 53 accept\n",
                    cfg.cgroup
                ));
                out.push_str(&format!(
                    "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 tcp dport 53 accept\n",
                    cfg.cgroup
                ));
            }
            _ => {}
        }
        // Reset pre-existing un-marked sockets inside the VPN cgroup (e.g. from `attach <pid>` / reconnect reattach)
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 ct state established,related {ct_not_vpn} meta l4proto tcp reject with tcp reset\n",
            cfg.cgroup
        ));
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 ct state established,related {ct_not_vpn} reject with icmp admin-prohibited\n",
            cfg.cgroup
        ));
    }
    if cfg.route_all_host {
        out.push_str("        oifname \"lo\" accept\n");
        out.push_str("        ip daddr 127.0.0.0/8 accept\n");
        if !cfg.split_tunnel {
            out.push_str("        meta nfproto ipv4 fib daddr type local accept\n");
            out.push_str("        ip daddr 169.254.0.0/16 accept\n");
            out.push_str("        ip daddr 224.0.0.0/4 accept\n");
            out.push_str("        ip daddr 255.255.255.255 accept\n");
            out.push_str("        udp sport 68 udp dport 67 accept\n");
            for lan in &local_lans {
                out.push_str(&format!("        ip daddr {lan} accept\n"));
            }
            if cfg.bypass_tailscale {
                out.push_str("        ip daddr 100.64.0.0/10 accept\n");
            }
            if let Some(IpAddr::V4(gw_ip)) = cfg.gateway_ip {
                if cfg.gateway_port > 0 {
                    let l4_proto = if cfg.gateway_is_udp { "udp" } else { "tcp" };
                    out.push_str(&format!(
                        "        meta nfproto ipv4 ip daddr {gw_ip} {l4_proto} dport {} accept\n",
                        cfg.gateway_port
                    ));
                }
            }
            // Reject pre-existing un-marked host internet sockets when entering Full-PC mode so they reconnect via VPN
            out.push_str(&format!(
                "        meta nfproto ipv4 meta mark 0 ct state established,related {ct_not_vpn} {ct_not_bypass} meta l4proto tcp reject with tcp reset\n"
            ));
            out.push_str(&format!(
                "        meta nfproto ipv4 meta mark 0 ct state established,related {ct_not_vpn} {ct_not_bypass} reject with icmp admin-prohibited\n"
            ));
        }
    }
    if !cfg.allow_ipv6 {
        if cfg.route_all_host {
            out.push_str("        ip6 daddr ::1 accept\n");
            out.push_str("        ip6 daddr fe80::/10 accept\n");
            out.push_str("        ip6 daddr ff00::/8 accept\n");
            if let Some(IpAddr::V6(gw_ip)) = cfg.gateway_ip {
                if cfg.gateway_port > 0 {
                    let l4_proto = if cfg.gateway_is_udp { "udp" } else { "tcp" };
                    out.push_str(&format!(
                        "        ip6 daddr {gw_ip} {l4_proto} dport {} accept\n",
                        cfg.gateway_port
                    ));
                }
            }
            if cfg.bypass_tailscale {
                out.push_str("        ip6 daddr fd7a:115c:a1e0::/48 accept\n");
            }
            // Preserve marked underlay sockets of coexisting VPN daemons (e.g. Tailscale 0x80000, Surfshark 0x493e0)
            out.push_str("        meta nfproto ipv6 meta mark != 0 accept\n");
            out.push_str("        meta nfproto ipv6 reject with icmpv6 admin-prohibited\n");
        } else {
            out.push_str(&format!(
                "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv6 ip6 daddr != ::1 reject with icmpv6 admin-prohibited\n",
                cfg.cgroup
            ));
        }
    }
    out.push_str("    }\n\n");

    // 4. postrouting_mangle: TCP MSS clamping on VPN tunnel
    out.push_str("    chain postrouting_mangle {\n");
    out.push_str("        type filter hook postrouting priority -150; policy accept;\n");
    out.push_str(&format!(
        "        oifname \"{}\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
        cfg.iface
    ));
    out.push_str("    }\n\n");

    // 5. postrouting_filter: fail-closed kill-switch using true post-reroute oifname
    if !cfg.split_tunnel {
        out.push_str("    chain postrouting_filter {\n");
        out.push_str("        type filter hook postrouting priority 0; policy accept;\n");
        out.push_str(&format!(
            "        {m_vpn} oifname != {{ \"lo\", \"{}\" }} drop\n",
            cfg.iface
        ));
        out.push_str(&format!(
            "        {ct_vpn} oifname != {{ \"lo\", \"{}\" }} drop\n",
            cfg.iface
        ));
        out.push_str("    }\n\n");
    } else if !mapped.is_empty() {
        let mapped_set = format!("{{ {} }}", mapped.join(", "));
        out.push_str("    chain postrouting_filter {\n");
        out.push_str("        type filter hook postrouting priority 0; policy accept;\n");
        out.push_str(&format!(
            "        ip daddr {mapped_set} {m_vpn} oifname != {{ \"lo\", \"{}\" }} drop\n",
            cfg.iface
        ));
        out.push_str(&format!(
            "        ip daddr {mapped_set} {ct_vpn} oifname != {{ \"lo\", \"{}\" }} drop\n",
            cfg.iface
        ));
        out.push_str("    }\n\n");
    }

    // 6. postrouting_nat: masquerade non-tunnel source traffic exiting VPN interface
    out.push_str("    chain postrouting_nat {\n");
    out.push_str("        type nat hook postrouting priority 100; policy accept;\n");
    if let Some(local_ip) = cfg.local_ip {
        out.push_str(&format!(
            "        meta nfproto ipv4 oifname \"{}\" ip saddr != {local_ip} masquerade\n",
            cfg.iface
        ));
    } else {
        out.push_str(&format!(
            "        meta nfproto ipv4 oifname \"{}\" masquerade\n",
            cfg.iface
        ));
    }
    out.push_str("    }\n\n");

    // 7. prerouting_mangle: mark unsolicited inbound VPN flows and restore ct mark for strict rp_filter
    out.push_str("    chain prerouting_mangle {\n");
    out.push_str("        type filter hook prerouting priority -150; policy accept;\n");
    out.push_str(&format!(
        "        meta nfproto ipv4 iifname \"{}\" ct state new {set_ct_vpn}\n",
        cfg.iface
    ));
    out.push_str(&format!(
        "        meta nfproto ipv4 iifname \"{}\" {ct_vpn} {set_m_vpn}\n",
        cfg.iface
    ));
    out.push_str("    }\n");

    out.push_str("}\n");
    Ok(out)
}

fn format_ip_set(ips: &[Ipv4Addr]) -> String {
    let parts: Vec<String> = ips.iter().map(ToString::to_string).collect();
    format!("{{ {} }}", parts.join(", "))
}

fn nft_bin() -> &'static str {
    if std::path::Path::new("/usr/sbin/nft").exists() {
        "/usr/sbin/nft"
    } else if std::path::Path::new("/sbin/nft").exists() {
        "/sbin/nft"
    } else {
        "nft"
    }
}

pub fn apply_ruleset(cfg: &NftConfig) -> Result<()> {
    let script = render_ruleset_with_options(cfg, true)?;
    if let Err(err) = apply_script(&script) {
        let msg = format!("{err:#}");
        if msg.contains("zone")
            || msg.contains("Operation not supported")
            || msg.contains("not supported")
        {
            warn!("nftables ct zone rules unsupported by kernel ({msg}); retrying without ct zone isolation");
            let fallback_script = render_ruleset_with_options(cfg, false)?;
            return apply_script(&fallback_script);
        }
        return Err(err);
    }
    Ok(())
}

fn apply_script(script: &str) -> Result<()> {
    debug!("applying nftables ruleset:\n{script}");

    let mut child = Command::new(nft_bin())
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed spawning `{}`", nft_bin()))?;

    let write_res = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())
    } else {
        Ok(())
    };

    let out = child.wait_with_output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("nftables failed ({}): {}", out.status, stderr.trim());
    }
    write_res.context("failed writing ruleset to nft stdin")?;
    Ok(())
}

pub fn nft_table_exists_for_iface(iface: &str) -> bool {
    let table = nft_table_name(iface);
    Command::new(nft_bin())
        .args(["list", "table", "inet", &table])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn delete_table() {
    delete_table_for_iface(DEFAULT_IFACE);
}

pub fn delete_table_for_iface(iface: &str) {
    let table = nft_table_name(iface);
    let _ = Command::new(nft_bin())
        .args(["delete", "table", "inet", &table])
        .output();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_full_tunnel_resolv_ruleset() {
        let cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53531,
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53), Ipv4Addr::new(127, 0, 0, 54)],
            split_tunnel: false,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: Some(Ipv4Addr::new(10, 200, 0, 2)),
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(s.contains("delete table inet rusty_vpnclient"));
        assert!(s.contains("socket cgroupv2 level 1 \"rusty-vpnclient\" ip daddr { 127.0.0.53, 127.0.0.54 } udp dport 53 dnat ip to 127.0.0.1:53531"));
        assert!(
            s.contains("meta nfproto ipv6 ip6 daddr != ::1 reject with icmpv6 admin-prohibited")
        );
        assert!(!s.contains("reject with icmp host-unreachable"));
        assert!(
            s.contains("meta mark & 0x0000ffff == 0x5650 oifname != { \"lo\", \"rvpn0\" } drop")
        );
        assert!(s.contains("ct mark & 0x0000ffff == 0x5650 oifname != { \"lo\", \"rvpn0\" } drop"));
        assert!(s.contains("meta nfproto ipv4 ct mark & 0x0000ffff == 0x5650 meta mark set meta mark & 0xffff0000 | 0x5650 return"));
        assert!(s.contains("meta nfproto ipv4 oifname \"rvpn0\" ip saddr != 10.200.0.2 masquerade"));
        assert!(s.contains("tcp option maxseg size set rt mtu"));
    }

    #[test]
    fn test_render_split_tunnel_all_dns_allow_ipv6() {
        let cfg = NftConfig {
            cgroup: "workvpn".into(),
            iface: "vpn1".into(),
            fwmark: 0x5651,
            dns_port: 40053,
            dns_capture: DnsCaptureMode::All,
            captured_dns_ips: vec![],
            split_tunnel: true,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: None,
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: true,
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(s.contains("table inet rusty_vpnclient_vpn1"));
        assert!(s.contains("meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:40053"));
        assert!(!s.contains("icmpv6 admin-prohibited"));
        assert!(!s.contains("postrouting_filter"));
    }

    #[test]
    fn test_render_dns_none() {
        let cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53000,
            dns_capture: DnsCaptureMode::None,
            captured_dns_ips: vec![],
            split_tunnel: false,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: None,
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(!s.contains("dnat ip to"));
    }

    #[test]
    fn test_render_mapped_cidrs_ruleset() {
        let cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53000,
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![],
            split_tunnel: false,
            route_all_host: false,
            mapped_cidrs: vec!["10.10.1.0/16".into(), "10.10.1.100".into()],
            local_lan_cidrs: vec![],
            local_ip: None,
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100))),
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        };
        let s = render_ruleset(&cfg).unwrap();
        let lo_pos = s.find("ip daddr 127.0.0.0/8 return").unwrap();
        let gw_rule = "meta nfproto ipv4 ip daddr 198.51.100.100 tcp dport 443 return";
        let cidr_rule = "meta nfproto ipv4 ct state new meta mark 0 ip daddr 10.10.0.0/16 meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return";
        let host_rule = "meta nfproto ipv4 ct state new meta mark 0 ip daddr 10.10.1.100/32 meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return";

        let gw_pos = s.find(gw_rule).unwrap();
        let cidr_pos = s.find(cidr_rule).unwrap();
        let host_pos = s.find(host_rule).unwrap();
        assert!(lo_pos < gw_pos);
        assert!(gw_pos < cidr_pos);
        assert!(cidr_pos < host_pos);

        let mut bad_cfg = cfg;
        bad_cfg.mapped_cidrs = vec!["0.0.0.0/0".into()];
        assert!(render_ruleset(&bad_cfg).is_err());
    }

    #[test]
    fn test_render_route_all_host_ruleset() {
        let cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53531,
            dns_capture: DnsCaptureMode::All,
            captured_dns_ips: vec![],
            split_tunnel: false,
            route_all_host: true,
            mapped_cidrs: vec!["10.10.0.0/16".into()],
            local_lan_cidrs: vec!["192.168.50.0/24".into()],
            local_ip: Some(Ipv4Addr::new(10, 99, 0, 20)),
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 100))),
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: true,
            allow_ipv6: false,
        };
        let s = render_ruleset(&cfg).unwrap();

        let bypass_pos = s
            .find(
                "meta mark & 0x0000ffff == 0x5651 ct mark set ct mark & 0xffff0000 | 0x5651 return",
            )
            .unwrap();
        let dns_mark_pos = s
            .find("meta nfproto ipv4 meta mark & 0x0000ffff == 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return")
            .unwrap();
        let dns_skip_pos = s.find("meta nfproto ipv4 udp dport 53 return").unwrap();
        let lan_pos = s.find("ip daddr 192.168.50.0/24 return").unwrap();
        let ts_pos = s.find("ip daddr 100.64.0.0/10 return").unwrap();
        let catchall_pos = s
            .find("meta nfproto ipv4 ct state new meta mark 0 meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return")
            .unwrap();

        assert!(bypass_pos < dns_mark_pos);
        assert!(dns_mark_pos < dns_skip_pos);
        assert!(dns_skip_pos < lan_pos);
        assert!(lan_pos < ts_pos);
        assert!(ts_pos < catchall_pos);

        let nat_section = s.split("chain output_nat").nth(1).unwrap();
        let nat_mark_pos = nat_section
            .find("meta mark & 0x0000ffff == 0x5650 return")
            .unwrap();
        let nat_dnat_pos = nat_section
            .find("meta nfproto ipv4 udp dport 53 dnat ip to 127.0.0.1:53531")
            .unwrap();
        assert!(nat_mark_pos < nat_dnat_pos);
        assert!(nat_section.contains("ip daddr 100.100.100.100 udp dport 53 return"));

        assert!(s.contains("ip6 daddr fe80::/10 accept"));
        assert!(s.contains("ip6 daddr fd7a:115c:a1e0::/48 accept"));
        assert!(s.contains("meta nfproto ipv6 meta mark != 0 accept"));
        assert!(s.contains("meta mark & 0x0000ffff == 0x5651 accept"));
        assert!(s.contains("        meta nfproto ipv6 reject with icmpv6 admin-prohibited\n"));

        // UDP gateway (WireGuard) bypasses UDP dport instead of TCP
        let wg_cfg = NftConfig {
            gateway_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
            gateway_port: 51820,
            gateway_is_udp: true,
            ..cfg
        };
        let wg_s = render_ruleset(&wg_cfg).unwrap();
        assert!(wg_s.contains("meta nfproto ipv4 ip daddr 198.51.100.10 udp dport 51820 return"));
    }

    #[test]
    fn test_render_uses_numeric_chain_priorities_for_older_nftables() {
        let cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53531,
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53)],
            split_tunnel: false,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: None,
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        };
        let s = render_ruleset(&cfg).unwrap();
        assert!(s.contains("type filter hook output priority -300; policy accept;"));
        assert!(s.contains("type filter hook prerouting priority -300; policy accept;"));
        assert!(s.contains("type route hook output priority -150; policy accept;"));
        assert!(s.contains("type nat hook output priority -105; policy accept;"));
        assert!(s.contains("type filter hook output priority 0; policy accept;"));
        assert!(s.contains("type filter hook postrouting priority -150; policy accept;"));
        assert!(s.contains("type filter hook postrouting priority 0; policy accept;"));
        assert!(s.contains("type nat hook postrouting priority 100; policy accept;"));
        assert!(s.contains("type filter hook prerouting priority -150; policy accept;"));

        for forbidden in [
            "priority raw",
            "priority dstnat",
            "priority srcnat",
            "priority mangle",
            "priority filter",
        ] {
            assert!(
                !s.contains(forbidden),
                "unexpected symbolic priority `{forbidden}` in ruleset:\n{s}"
            );
        }
    }

    #[test]
    fn test_collect_captured_dns_ips_requires_whitespace_after_nameserver() {
        let dir = std::env::temp_dir().join(format!("rvpn-resolv-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("resolv.conf");
        fs::write(
            &path,
            "nameserver1.2.3.4\n# nameserver 9.9.9.9\nnameserver\t192.168.1.1 # home\nnameserver 10.10.0.2\n",
        )
        .unwrap();
        let ips = collect_captured_dns_ips(DnsCaptureMode::Resolv, path.to_str().unwrap());
        let _ = fs::remove_dir_all(&dir);
        assert!(ips.contains(&Ipv4Addr::new(127, 0, 0, 53)));
        assert!(ips.contains(&Ipv4Addr::new(127, 0, 0, 54)));
        assert!(ips.contains(&Ipv4Addr::new(192, 168, 1, 1)));
        assert!(ips.contains(&Ipv4Addr::new(10, 10, 0, 2)));
        assert!(!ips.contains(&Ipv4Addr::new(1, 2, 3, 4)));
        assert!(!ips.contains(&Ipv4Addr::new(9, 9, 9, 9)));
    }

    #[test]
    fn test_ct_zone_unconditional_nat_oifname_and_ipv6_dot_blocking() {
        let base_cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53531,
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![Ipv4Addr::new(127, 0, 0, 53)],
            split_tunnel: false,
            route_all_host: false,
            mapped_cidrs: vec![],
            local_lan_cidrs: vec![],
            local_ip: None,
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        };
        let per_app = render_ruleset(&base_cfg).unwrap();
        assert!(per_app.contains("chain output_raw"));
        assert!(per_app.contains("chain prerouting_raw"));
        assert!(per_app.contains("ct zone set 22096"));
        assert!(per_app.contains("ip saddr 127.0.0.1 udp sport 53531 ct zone set 22096"));
        assert!(
            per_app.contains("iifname \"lo\" ip daddr 127.0.0.1 udp dport 53531 ct zone set 22096")
        );

        let nat_sec = per_app.split("chain output_nat").nth(1).unwrap();
        assert!(nat_sec.contains("meta mark & 0x0000ffff == 0x5650 return"));
        assert!(nat_sec.contains("meta mark & 0x0000ffff == 0x5651 return"));

        let route_sec = per_app.split("chain output_route").nth(1).unwrap();
        let oif_pos = route_sec
            .find("meta nfproto ipv4 oifname \"rvpn0\" meta mark set meta mark & 0xffff0000 | 0x5650 ct mark set ct mark & 0xffff0000 | 0x5650 return")
            .unwrap();
        let dns_ret_pos = route_sec.find("udp dport 53 return").unwrap();
        assert!(oif_pos < dns_ret_pos);
        assert!(route_sec.contains("ct state new socket cgroupv2 level 1 \"rusty-vpnclient\""));

        let filter_sec = per_app.split("chain output_filter").nth(1).unwrap();
        let mark_accept_pos = filter_sec
            .find("meta mark & 0x0000ffff == 0x5650 accept")
            .unwrap();
        let ipv6_dns_pos = filter_sec
            .find(
                "socket cgroupv2 level 1 \"rusty-vpnclient\" meta nfproto ipv6 udp dport 53 reject",
            )
            .unwrap();
        let dot_pos = filter_sec
            .find("socket cgroupv2 level 1 \"rusty-vpnclient\" tcp dport 853 reject with tcp reset")
            .unwrap();
        let lo_accept_pos = filter_sec.find("oifname \"lo\" accept").unwrap();
        assert!(mark_accept_pos < ipv6_dns_pos);
        assert!(ipv6_dns_pos < dot_pos);
        assert!(dot_pos < lo_accept_pos);
        assert!(filter_sec.contains("ct state established,related ct mark & 0x0000ffff != 0x5650 meta l4proto tcp reject with tcp reset"));

        // Omitted in route_all_host=true, DnsCaptureMode::None, or use_ct_zone=false
        let host_cfg = NftConfig {
            route_all_host: true,
            ..base_cfg.clone()
        };
        let host_s = render_ruleset(&host_cfg).unwrap();
        assert!(!host_s.contains("chain output_raw"));
        assert!(!host_s.contains("chain prerouting_raw"));
        let host_filter = host_s.split("chain output_filter").nth(1).unwrap();
        let h_v6_dns = host_filter
            .find("meta nfproto ipv6 udp dport 53 reject")
            .unwrap();
        let h_dot = host_filter.find("udp dport 853 reject").unwrap();
        let h_lo = host_filter.find("oifname \"lo\" accept").unwrap();
        let h_v6_lo = host_filter.find("ip6 daddr ::1 accept").unwrap();
        let h_v6_ll = host_filter.find("ip6 daddr fe80::/10 accept").unwrap();
        assert!(h_v6_dns < h_lo && h_dot < h_lo && h_lo < h_v6_lo && h_v6_lo < h_v6_ll);

        let none_cfg = NftConfig {
            dns_capture: DnsCaptureMode::None,
            ..base_cfg.clone()
        };
        let none_s = render_ruleset(&none_cfg).unwrap();
        assert!(!none_s.contains("chain output_raw"));
        assert!(!none_s.contains("dport 853"));

        let no_zone_s = render_ruleset_with_options(&base_cfg, false).unwrap();
        assert!(!no_zone_s.contains("chain output_raw"));
    }

    #[test]
    fn test_mapped_cidrs_ordering_split_killswitch_and_ipv6_gateway() {
        let cfg = NftConfig {
            cgroup: "rusty-vpnclient".into(),
            iface: "rvpn0".into(),
            fwmark: 0x5650,
            dns_port: 53531,
            dns_capture: DnsCaptureMode::Resolv,
            captured_dns_ips: vec![],
            split_tunnel: true,
            route_all_host: false,
            mapped_cidrs: vec!["192.168.0.0/16".into(), "192.168.50.50/32".into()],
            local_lan_cidrs: vec!["192.168.50.0/24".into()],
            local_ip: Some(Ipv4Addr::new(10, 200, 0, 5)),
            gateway_ip: None,
            gateway_port: 443,
            gateway_is_udp: false,
            bypass_tailscale: false,
            allow_ipv6: false,
        };
        let s = render_ruleset(&cfg).unwrap();
        let route_sec = s.split("chain output_route").nth(1).unwrap();
        let dhcp_pos = route_sec.find("udp sport 68 udp dport 67 return").unwrap();
        let host_pos = route_sec.find("ip daddr 192.168.50.50/32").unwrap();
        let lan_pos = route_sec.find("ip daddr 192.168.50.0/24 return").unwrap();
        let wide_pos = route_sec.find("ip daddr 192.168.0.0/16").unwrap();
        assert!(dhcp_pos < host_pos && host_pos < lan_pos && lan_pos < wide_pos);

        // Split-tunnel + mapped_cidrs enables scoped postrouting_filter
        assert!(s.contains("chain postrouting_filter"));
        assert!(s.contains("ip daddr { 192.168.0.0/16, 192.168.50.50/32 }"));

        // Full-PC with IPv6 gateway bypass
        let v6_cfg = NftConfig {
            route_all_host: true,
            split_tunnel: false,
            gateway_ip: Some("2001:db8::1".parse().unwrap()),
            gateway_port: 51820,
            gateway_is_udp: true,
            ..cfg
        };
        let v6_s = render_ruleset(&v6_cfg).unwrap();
        assert!(v6_s.contains("ip6 daddr 2001:db8::1 udp dport 51820 accept"));
    }
}
