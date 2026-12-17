use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

use anyhow::{bail, Context, Result};
use tracing::{debug, warn};

use crate::config::{canonicalize_mapped_cidrs, normalize_ipv4_cidr, validate_ipv4_cidr};
use crate::providers::SplitTunnelRoute;

#[derive(Debug, Clone)]
pub struct RoutingParams {
    pub iface: String,
    pub local_ip: Ipv4Addr,
    pub peer_ip: Ipv4Addr,
    pub mtu: u16,
    pub table_id: u32,
    pub fwmark: u32,
    pub rule_prio: u32,
    pub split_tunnel: bool,
    pub split_routes: Vec<SplitTunnelRoute>,
    pub extra_routes: Vec<String>,
    pub mapped_cidrs: Vec<String>,
    pub dns_servers: Vec<Ipv4Addr>,
}

fn ip_bin() -> &'static str {
    if std::path::Path::new("/usr/sbin/ip").exists() {
        "/usr/sbin/ip"
    } else if std::path::Path::new("/sbin/ip").exists() {
        "/sbin/ip"
    } else {
        "ip"
    }
}

fn run_ip(args: &[&str]) -> Result<()> {
    debug!("running: {} {}", ip_bin(), args.join(" "));
    let out = Command::new(ip_bin())
        .args(args)
        .output()
        .with_context(|| format!("failed executing {} {}", ip_bin(), args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "`ip {}` failed ({}): {}",
            args.join(" "),
            out.status,
            stderr.trim()
        );
    }
    Ok(())
}

fn run_ip_ignore_err(args: &[&str]) -> bool {
    match Command::new(ip_bin()).args(args).output() {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}

pub fn setup_routing(params: &RoutingParams) -> Result<()> {
    let mtu_str = params.mtu.to_string();
    let table_str = params.table_id.to_string();
    let prio_str = params.rule_prio.to_string();
    let fwmark_str = format!("0x{:x}", params.fwmark);
    let local_str = params.local_ip.to_string();

    // 1. Bring interface up with negotiated MTU
    run_ip(&["link", "set", "dev", &params.iface, "mtu", &mtu_str, "up"])?;

    // 2. Flush stale IPv4 addresses (e.g. from prior reconnect) and assign ONLY local /32 with noprefixroute
    //    so Linux NEVER injects peer_ip into the host `main` routing table.
    let _ = run_ip_ignore_err(&["addr", "flush", "dev", &params.iface]);
    let local_cidr = format!("{}/32", params.local_ip);
    run_ip(&[
        "addr",
        "replace",
        &local_cidr,
        "dev",
        &params.iface,
        "noprefixroute",
    ])?;

    // 3. Loose reverse-path filtering on the VPN TUN interface
    let rp_filter_path = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", params.iface);
    if let Err(e) = fs::write(&rp_filter_path, b"2\n") {
        warn!("could not set {rp_filter_path}=2: {e}");
    }

    // 4. Populate ONLY the dedicated routing table (never touch main!)
    let _ = run_ip_ignore_err(&["route", "flush", "table", &table_str]);

    if !params.split_tunnel {
        run_ip(&[
            "route",
            "replace",
            "default",
            "dev",
            &params.iface,
            "src",
            &local_str,
            "table",
            &table_str,
            "metric",
            "10",
        ])?;
        run_ip(&[
            "route",
            "replace",
            "blackhole",
            "default",
            "table",
            &table_str,
            "metric",
            "1000",
        ])?;
    } else {
        let mut cidrs = Vec::new();
        for r in &params.split_routes {
            let c = r.to_cidr();
            if !cidrs.contains(&c) {
                cidrs.push(c);
            }
        }
        for extra in &params.extra_routes {
            let (ip, prefix) = validate_ipv4_cidr(extra)?;
            let c = format!("{ip}/{prefix}");
            if !cidrs.contains(&c) {
                cidrs.push(c);
            }
        }
        for c in canonicalize_mapped_cidrs(&params.mapped_cidrs)? {
            if !cidrs.contains(&c) {
                cidrs.push(c);
            }
        }
        for dns in &params.dns_servers {
            if !dns.is_unspecified() && !dns.is_loopback() {
                let c = format!("{dns}/32");
                if !cidrs.contains(&c) {
                    cidrs.push(c);
                }
            }
        }
        for cidr in &cidrs {
            run_ip(&[
                "route",
                "replace",
                cidr,
                "dev",
                &params.iface,
                "src",
                &local_str,
                "table",
                &table_str,
            ])?;
        }
    }

    // 5. Idempotently install high-priority fwmark & oif policy rules
    let oif_prio_str = params.rule_prio.saturating_add(1).to_string();
    for _ in 0..16 {
        if !run_ip_ignore_err(&["rule", "del", "fwmark", &fwmark_str, "lookup", &table_str]) {
            break;
        }
    }
    for _ in 0..16 {
        if !run_ip_ignore_err(&["rule", "del", "oif", &params.iface, "lookup", &table_str]) {
            break;
        }
    }
    run_ip(&[
        "rule",
        "add",
        "pref",
        &prio_str,
        "fwmark",
        &fwmark_str,
        "lookup",
        &table_str,
    ])?;
    run_ip(&[
        "rule",
        "add",
        "pref",
        &oif_prio_str,
        "oif",
        &params.iface,
        "lookup",
        &table_str,
    ])?;

    Ok(())
}

pub fn teardown_routing(table_id: u32, fwmark: u32, iface: &str) {
    let table_str = table_id.to_string();
    let fwmark_str = format!("0x{:x}", fwmark);

    for _ in 0..16 {
        if !run_ip_ignore_err(&["rule", "del", "fwmark", &fwmark_str, "lookup", &table_str]) {
            break;
        }
    }
    for _ in 0..16 {
        if !run_ip_ignore_err(&["rule", "del", "oif", iface, "lookup", &table_str]) {
            break;
        }
    }
    let _ = run_ip_ignore_err(&["route", "flush", "table", &table_str]);
    let _ = run_ip_ignore_err(&["link", "delete", "dev", iface]);
}

/// Parses `ip -4 route show table main scope link` output for local LAN / bridge CIDRs
/// to keep directly reachable when `route_all_host` is enabled, excluding tunnel/VPN devices.
pub fn parse_local_lan_cidrs(ip_route_output: &str, exclude_iface: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in ip_route_output.lines() {
        let mut tokens = line.split_whitespace();
        let Some(dst) = tokens.next() else {
            continue;
        };
        if dst == "default" || dst == "blackhole" || dst == "unreachable" || dst == "prohibit" {
            continue;
        }
        let mut iface: Option<&str> = None;
        while let Some(tok) = tokens.next() {
            if tok == "dev" {
                iface = tokens.next();
                break;
            }
        }
        let Some(dev) = iface else {
            continue;
        };
        if dev == exclude_iface || dev == "lo" || is_tunnel_iface(dev) {
            continue;
        }
        if let Ok((ip, prefix)) = validate_ipv4_cidr(dst) {
            if prefix == 0 {
                continue;
            }
            if let Ok(cidr) = normalize_ipv4_cidr(&format!("{ip}/{prefix}")) {
                if !out.contains(&cidr) {
                    out.push(cidr);
                }
            }
        }
    }
    out
}

fn is_tunnel_iface(dev: &str) -> bool {
    let d = dev.to_ascii_lowercase();
    d.starts_with("surfshark")
        || d.starts_with("wg")
        || d.starts_with("tun")
        || d.starts_with("tap")
        || d.starts_with("ppp")
        || d.starts_with("tailscale")
        || d.starts_with("nordlynx")
        || d.starts_with("proton")
        || d.starts_with("mullvad")
        || d.starts_with("rvpn")
}

/// Collects local LAN/Docker link-scoped IPv4 subnets from `table main` on the live host.
pub fn collect_local_lan_cidrs(exclude_iface: &str) -> Vec<String> {
    let Ok(out) = Command::new(ip_bin())
        .args(["-4", "route", "show", "table", "main", "scope", "link"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_local_lan_cidrs(&text, exclude_iface)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_local_lan_cidrs_excludes_vpns_and_keeps_lan_and_docker() {
        let sample = "\
default via 192.168.50.1 dev enp5s0 proto dhcp src 192.168.50.100 metric 100
10.14.0.0/16 dev surfshark_wg proto kernel scope link src 10.14.0.2 metric 50
10.100.0.10 dev wg0 scope link
10.99.0.200 dev rvpn0 scope link
100.64.100.100 dev tailscale0 scope link
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
172.25.0.0/16 dev br-0123456789ab proto kernel scope link src 172.25.0.1 linkdown
192.168.50.0/24 dev enp5s0 proto kernel scope link src 192.168.50.100 metric 100
";
        let cidrs = parse_local_lan_cidrs(sample, "rvpn0");
        assert_eq!(
            cidrs,
            vec!["172.17.0.0/16", "172.25.0.0/16", "192.168.50.0/24"]
        );
    }
}
