use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use tracing::{debug, warn};

use crate::config::{DnsCaptureMode, DEFAULT_IFACE};

use super::policy::{cidr_is_strictly_inside, nft_table_name, NftConfig, NftPolicy, TAILSCALE_MARK_MATCH};

pub fn render_ruleset(cfg: &NftConfig) -> Result<String> {
    render_ruleset_with_options(cfg, true)
}

pub fn render_ruleset_with_options(cfg: &NftConfig, use_ct_zone: bool) -> Result<String> {
    let policy = NftPolicy::from_config(cfg, use_ct_zone)?;
    let cfg = policy.cfg;
    let table_name = &policy.table_name;
    let me = &policy.marks;
    let m_vpn = me.match_meta(cfg.fwmark);
    let m_bypass = me.match_meta(policy.bypass_mark);
    let ct_vpn = me.match_ct(cfg.fwmark);
    let ct_not_vpn = me.not_match_ct(cfg.fwmark);
    let ct_bypass = me.match_ct(policy.bypass_mark);
    let ct_not_bypass = me.not_match_ct(policy.bypass_mark);
    let set_m_vpn = me.set_meta(cfg.fwmark);
    let set_m_bypass = me.set_meta(policy.bypass_mark);
    let set_ct_vpn = me.set_ct(cfg.fwmark);
    let set_ct_bypass = me.set_ct(policy.bypass_mark);
    let ct_zone = policy.ct_zone;
    let captured_dns_ips = &policy.captured_dns_ips;
    let dns_active = policy.dns_active;
    let mapped = &policy.mapped;
    let local_lans = &policy.local_lans;

    let mut out = String::new();

    // Atomic idempotent replacement: declare empty table first so delete always succeeds.
    out.push_str(&format!(
        "table inet {table_name}\n\
         delete table inet {table_name}\n\
         table inet {table_name} {{\n"
    ));

    // 0. Raw conntrack-zone isolation for per-app UDP/TCP DNS loopback DNAT.
    if policy.use_ct_zone && !cfg.route_all_host && dns_active {
        out.push_str("    chain output_raw {\n");
        out.push_str("        type filter hook output priority -300; policy accept;\n");
        out.push_str(&format!("        {m_vpn} return\n"));
        out.push_str(&format!("        {m_bypass} return\n"));
        match cfg.dns_capture {
            DnsCaptureMode::Resolv if !captured_dns_ips.is_empty() => {
                let ip_set = format_ip_set(captured_dns_ips);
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

    // 1. output_route: mark cgroup v2 / mapped / full-PC traffic + persist ct mark.
    out.push_str("    chain output_route {\n");
    out.push_str("        type route hook output priority -150; policy accept;\n");

    // Daemon-originated gateway / Tailscale-MagicDNS bypass sockets.
    out.push_str(&format!("        {m_bypass} {set_ct_bypass} return\n"));
    out.push_str(&format!("        {ct_bypass} {set_m_bypass} return\n"));
    if cfg.bypass_tailscale {
        out.push_str(&format!("        {TAILSCALE_MARK_MATCH} return\n"));
    }

    // Daemon upstream DNS sockets carry SO_MARK; mirror to ct mark before DNS-capture returns.
    out.push_str(&format!(
        "        meta nfproto ipv4 {m_vpn} {set_ct_vpn} return\n"
    ));
    // Sockets explicitly bound to the VPN interface must carry fwmark ahead of DNS/LAN rules.
    out.push_str(&format!(
        "        meta nfproto ipv4 oifname \"{}\" {set_m_vpn} {set_ct_vpn} return\n",
        cfg.iface
    ));

    // Skip marking local DNS queries that will be DNATed to 127.0.0.1:<dns_port>.
    match cfg.dns_capture {
        DnsCaptureMode::Resolv if !captured_dns_ips.is_empty() => {
            let ip_set = format_ip_set(captured_dns_ips);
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

    // Preserve localhost / loopback access.
    out.push_str("        ip daddr 127.0.0.0/8 return\n");
    out.push_str("        ip6 daddr ::1 return\n");
    out.push_str("        oifname \"lo\" return\n");

    // Selected app sockets in cgroup v2 (new flows only).
    out.push_str(&format!(
        "        meta nfproto ipv4 ct state new socket cgroupv2 level 1 \"{}\" {set_m_vpn} {set_ct_vpn} return\n",
        cfg.cgroup
    ));
    // Established VPN flows & TIME_WAIT / FIN / RST packets whose socket already closed.
    out.push_str(&format!(
        "        meta nfproto ipv4 {ct_vpn} {set_m_vpn} return\n"
    ));

    if cfg.route_all_host || !mapped.is_empty() {
        // Restrict gateway IP:port bypass strictly to daemon sockets carrying bypass_fwmark.
        if let Some(IpAddr::V4(gw_ip)) = cfg.gateway_ip {
            if cfg.gateway_port > 0 {
                let l4_proto = if cfg.gateway_is_udp { "udp" } else { "tcp" };
                out.push_str(&format!(
                    "        meta nfproto ipv4 {m_bypass} ip daddr {gw_ip} {l4_proto} dport {} return\n",
                    cfg.gateway_port
                ));
            }
        }

        // Local/link-local/DHCP/multicast/broadcast stay direct ahead of mapped_cidrs & route_all_host.
        out.push_str("        meta nfproto ipv4 fib daddr type local return\n");
        out.push_str("        ip daddr 169.254.0.0/16 return\n");
        out.push_str("        ip daddr 224.0.0.0/4 return\n");
        out.push_str("        ip daddr 255.255.255.255 return\n");
        out.push_str("        udp sport 68 udp dport 67 return\n");

        let (specific_mapped, general_mapped): (Vec<&String>, Vec<&String>) = mapped
            .iter()
            .partition(|m| local_lans.iter().any(|lan| cidr_is_strictly_inside(m, lan)));

        // Do not filter on `meta mark 0`: unrelated non-zero marks must not bypass VPN routing.
        for cidr in specific_mapped {
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state new ip daddr {cidr} {set_m_vpn} {set_ct_vpn} return\n"
            ));
        }

        for lan in local_lans {
            out.push_str(&format!("        ip daddr {lan} return\n"));
        }

        for cidr in general_mapped {
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state new ip daddr {cidr} {set_m_vpn} {set_ct_vpn} return\n"
            ));
        }

        if cfg.route_all_host {
            if cfg.bypass_tailscale {
                out.push_str("        ip daddr 100.64.0.0/10 return\n");
            }
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state new {set_m_vpn} {set_ct_vpn} return\n"
            ));
        }
    }
    out.push_str("    }\n\n");

    // 2. output_nat: intercept DNS for VPN apps (or entire host) and DNAT to local forwarder.
    out.push_str("    chain output_nat {\n");
    out.push_str("        type nat hook output priority -105; policy accept;\n");
    out.push_str(&format!("        {m_vpn} return\n"));
    out.push_str(&format!("        {m_bypass} return\n"));
    if cfg.bypass_tailscale {
        out.push_str(&format!("        {TAILSCALE_MARK_MATCH} return\n"));
    }
    match cfg.dns_capture {
        DnsCaptureMode::Resolv if !captured_dns_ips.is_empty() => {
            let ip_set = format_ip_set(captured_dns_ips);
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

    // 3. output_filter: daemon mark bypasses, IPv6 DNS & DoT/DoQ blocking, local DNS port ACL,
    //    invalid/untracked drop, established un-marked flow reset, and IPv6 leak blocking.
    out.push_str("    chain output_filter {\n");
    out.push_str("        type filter hook output priority 0; policy accept;\n");
    out.push_str(&format!("        {m_vpn} accept\n"));
    out.push_str(&format!("        {m_bypass} accept\n"));
    if cfg.bypass_tailscale {
        out.push_str(&format!("        {TAILSCALE_MARK_MATCH} accept\n"));
    }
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

    // Restrict direct connections to the local DNS forwarder (127.0.0.1:<dns_port>).
    // In per-app mode, only sockets inside the VPN cgroup may reach it.
    // In Full-PC mode, DNATed DNS flows from output_nat (ct status dnat) and the VPN cgroup are allowed.
    if cfg.dns_port > 0 {
        if cfg.route_all_host {
            out.push_str(&format!(
                "        ct status dnat ip daddr 127.0.0.1 udp dport {} accept\n",
                cfg.dns_port
            ));
            out.push_str(&format!(
                "        ct status dnat ip daddr 127.0.0.1 tcp dport {} accept\n",
                cfg.dns_port
            ));
        }
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" ip daddr 127.0.0.1 udp dport {} accept\n",
            cfg.cgroup, cfg.dns_port
        ));
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" ip daddr 127.0.0.1 tcp dport {} accept\n",
            cfg.cgroup, cfg.dns_port
        ));
        out.push_str(&format!(
            "        ip daddr 127.0.0.1 udp dport {} reject\n",
            cfg.dns_port
        ));
        out.push_str(&format!(
            "        ip daddr 127.0.0.1 tcp dport {} reject with tcp reset\n",
            cfg.dns_port
        ));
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
        match cfg.dns_capture {
            DnsCaptureMode::Resolv if !captured_dns_ips.is_empty() => {
                let ip_set = format_ip_set(captured_dns_ips);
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
        // Fail closed on invalid/untracked packets inside the VPN cgroup outside loopback/bypass.
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" ct state invalid,untracked drop\n",
            cfg.cgroup
        ));
        // Reset pre-existing un-marked sockets inside the VPN cgroup.
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 ct state established,related {ct_not_vpn} meta l4proto tcp reject with tcp reset\n",
            cfg.cgroup
        ));
        out.push_str(&format!(
            "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv4 ct state established,related {ct_not_vpn} reject with icmp admin-prohibited\n",
            cfg.cgroup
        ));
    } else if !mapped.is_empty() {
        let mapped_set = format!("{{ {} }}", mapped.join(", "));
        out.push_str(&format!(
            "        ip daddr {mapped_set} ct state invalid,untracked drop\n"
        ));
    }

    if cfg.route_all_host {
        out.push_str("        oifname \"lo\" accept\n");
        out.push_str("        ip daddr 127.0.0.0/8 accept\n");
        if !cfg.split_tunnel {
            // Fail closed on invalid/untracked host egress outside explicit loopback/bypass rules.
            out.push_str("        ct state invalid,untracked drop\n");
            out.push_str("        meta nfproto ipv4 fib daddr type local accept\n");
            out.push_str("        ip daddr 169.254.0.0/16 accept\n");
            out.push_str("        ip daddr 224.0.0.0/4 accept\n");
            out.push_str("        ip daddr 255.255.255.255 accept\n");
            out.push_str("        udp sport 68 udp dport 67 accept\n");
            for lan in local_lans {
                out.push_str(&format!("        ip daddr {lan} accept\n"));
            }
            if cfg.bypass_tailscale {
                out.push_str("        ip daddr 100.64.0.0/10 accept\n");
            }
            if let Some(IpAddr::V4(gw_ip)) = cfg.gateway_ip {
                if cfg.gateway_port > 0 {
                    let l4_proto = if cfg.gateway_is_udp { "udp" } else { "tcp" };
                    out.push_str(&format!(
                        "        meta nfproto ipv4 {m_bypass} ip daddr {gw_ip} {l4_proto} dport {} accept\n",
                        cfg.gateway_port
                    ));
                }
            }
            // Reject pre-existing un-marked host internet sockets regardless of unrelated marks.
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state established,related {ct_not_vpn} {ct_not_bypass} meta l4proto tcp reject with tcp reset\n"
            ));
            out.push_str(&format!(
                "        meta nfproto ipv4 ct state established,related {ct_not_vpn} {ct_not_bypass} reject with icmp admin-prohibited\n"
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
                        "        ip6 daddr {gw_ip} {m_bypass} {l4_proto} dport {} accept\n",
                        cfg.gateway_port
                    ));
                }
            }
            if cfg.bypass_tailscale {
                out.push_str("        ip6 daddr fd7a:115c:a1e0::/48 accept\n");
                out.push_str(&format!(
                    "        meta nfproto ipv6 {TAILSCALE_MARK_MATCH} accept\n"
                ));
            }
            out.push_str("        meta nfproto ipv6 reject with icmpv6 admin-prohibited\n");
        } else {
            out.push_str(&format!(
                "        socket cgroupv2 level 1 \"{}\" meta nfproto ipv6 ip6 daddr != ::1 reject with icmpv6 admin-prohibited\n",
                cfg.cgroup
            ));
        }
    }
    out.push_str("    }\n\n");

    // 4. postrouting_mangle: TCP MSS clamping on VPN tunnel.
    out.push_str("    chain postrouting_mangle {\n");
    out.push_str("        type filter hook postrouting priority -150; policy accept;\n");
    out.push_str(&format!(
        "        oifname \"{}\" tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n",
        cfg.iface
    ));
    out.push_str("    }\n\n");

    // 5. postrouting_filter: fail-closed kill-switch using true post-reroute oifname.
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
        if cfg.route_all_host {
            out.push_str(&format!("        {m_bypass} return\n"));
            if cfg.bypass_tailscale {
                out.push_str(&format!("        {TAILSCALE_MARK_MATCH} return\n"));
            }
            out.push_str(&format!(
                "        oifname != {{ \"lo\", \"{}\" }} ct state invalid,untracked drop\n",
                cfg.iface
            ));
        }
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
        out.push_str(&format!(
            "        ip daddr {mapped_set} oifname != {{ \"lo\", \"{}\" }} ct state invalid,untracked drop\n",
            cfg.iface
        ));
        out.push_str("    }\n\n");
    }

    // 6. postrouting_nat: masquerade non-tunnel source traffic exiting VPN interface.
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

    // 7. prerouting_mangle: mark unsolicited inbound VPN flows and restore ct mark for strict rp_filter.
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

pub(crate) fn is_ct_zone_unsupported_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    let mentions_zone = lower.contains("ct zone") || lower.contains("unexpected zone");
    let mentions_unsupported = lower.contains("operation not supported")
        || lower.contains("not supported")
        || lower.contains("unsupported")
        || lower.contains("syntax error")
        || lower.contains("unknown");
    mentions_zone && mentions_unsupported
}

pub fn apply_ruleset(cfg: &NftConfig) -> Result<()> {
    let script = render_ruleset_with_options(cfg, true)?;
    if let Err(err) = apply_script(&script) {
        let msg = format!("{err:#}");
        if is_ct_zone_unsupported_error(&msg) {
            warn!("nftables ct zone rules unsupported by kernel ({msg}); retrying without ct zone isolation");
            let fallback_script = render_ruleset_with_options(cfg, false)?;
            return apply_script(&fallback_script);
        }
        return Err(err);
    }
    Ok(())
}

/// Runs a subprocess feeding `input` on stdin concurrently while draining stdout and stderr
/// on separate threads so large scripts or verbose stderr cannot deadlock on full OS pipes.
pub(crate) fn run_command_with_stdin(
    bin: &str,
    args: &[&str],
    input: &str,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed spawning `{bin}`"))?;

    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let payload = input.as_bytes().to_vec();
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        if let Some(mut s) = stdin {
            s.write_all(&payload)?;
            s.flush()?;
        }
        Ok(())
    });

    let out_reader = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout {
            s.read_to_end(&mut buf)?;
        }
        Ok(buf)
    });

    let mut err_buf = Vec::new();
    let err_res = if let Some(mut s) = stderr {
        s.read_to_end(&mut err_buf)
    } else {
        Ok(0)
    };

    let status = child
        .wait()
        .with_context(|| format!("failed waiting for `{bin}`"))?;
    let write_res = writer
        .join()
        .map_err(|_| anyhow::anyhow!("stdin writer thread panicked for `{bin}`"))?;
    let out_buf = out_reader
        .join()
        .map_err(|_| anyhow::anyhow!("stdout reader thread panicked for `{bin}`"))?
        .with_context(|| format!("failed reading stdout from `{bin}`"))?;
    err_res.with_context(|| format!("failed reading stderr from `{bin}`"))?;

    if !status.success() {
        return Ok((status, out_buf, err_buf));
    }
    write_res.with_context(|| format!("failed writing stdin to `{bin}`"))?;
    Ok((status, out_buf, err_buf))
}

fn apply_script(script: &str) -> Result<()> {
    debug!("applying nftables ruleset:\n{script}");
    let (status, _stdout, stderr) = run_command_with_stdin(nft_bin(), &["-f", "-"], script)?;
    if !status.success() {
        let stderr_s = String::from_utf8_lossy(&stderr);
        bail!("nftables failed ({status}): {}", stderr_s.trim());
    }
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
