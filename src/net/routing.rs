use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use anyhow::{bail, Context, Result};
use tracing::{debug, warn};

use crate::config::{
    canonicalize_mapped_cidrs, fwmark_mask, normalize_ipv4_cidr, validate_iface_name,
    validate_ipv4_cidr,
};
use crate::providers::SplitTunnelRoute;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayRouteInfo {
    pub dev: String,
    pub src: Option<IpAddr>,
    pub mtu: Option<u16>,
}

/// Parses `ip [-4|-6] route get ...` output into interface, source IP, and optional path MTU.
pub fn parse_route_get_info(output: &str) -> Option<GatewayRouteInfo> {
    let mut dev: Option<String> = None;
    let mut src: Option<IpAddr> = None;
    let mut mtu: Option<u16> = None;
    let mut tokens = output.split_whitespace();
    while let Some(tok) = tokens.next() {
        match tok {
            "dev" => {
                if let Some(d) = tokens.next() {
                    dev = Some(d.to_string());
                }
            }
            "src" => {
                if let Some(s) = tokens.next() {
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        src = Some(ip);
                    }
                }
            }
            "mtu" => {
                if let Some(m) = tokens.next() {
                    if let Ok(val) = m.parse::<u16>() {
                        mtu = Some(val);
                    }
                }
            }
            _ => {}
        }
    }
    dev.map(|d| GatewayRouteInfo { dev: d, src, mtu })
}

/// Queries the Linux routing table for the outer path used to reach `gateway_ip`
/// with optional `bypass_mark`.
pub fn probe_gateway_route(gateway_ip: IpAddr, bypass_mark: u32) -> Option<GatewayRouteInfo> {
    let fam = if gateway_ip.is_ipv4() { "-4" } else { "-6" };
    let ip_str = gateway_ip.to_string();
    let mark_str = format!("0x{bypass_mark:x}");
    let mut args = vec![fam, "route", "get", &ip_str];
    if bypass_mark != 0 {
        args.push("mark");
        args.push(&mark_str);
    }
    let out = Command::new(ip_bin()).args(&args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut info = parse_route_get_info(&stdout)?;
    if info.mtu.is_none() {
        let sys_mtu = format!("/sys/class/net/{}/mtu", info.dev);
        if let Ok(raw) = fs::read_to_string(&sys_mtu) {
            if let Ok(val) = raw.trim().parse::<u16>() {
                info.mtu = Some(val);
            }
        }
    }
    Some(info)
}

/// Clamps the inner VPN MTU when nested over a smaller outer path MTU (e.g. MTU 1280).
pub fn clamp_tunnel_mtu(
    configured_mtu: u16,
    outer_mtu: Option<u16>,
    is_udp_wireguard: bool,
    gateway_is_ipv6: bool,
) -> u16 {
    let overhead: u16 = match (is_udp_wireguard, gateway_is_ipv6) {
        (true, true) => 80,
        (true, false) => 60,
        (false, _) => 80,
    };
    if let Some(outer) = outer_mtu {
        if outer > overhead {
            let max_inner = outer.saturating_sub(overhead).max(576);
            return configured_mtu.min(max_inner);
        }
    }
    configured_mtu
}

pub fn set_iface_mtu(iface: &str, mtu: u16) -> Result<()> {
    let mtu_str = mtu.to_string();
    run_ip(&["link", "set", "dev", iface, "mtu", &mtu_str])
}

pub fn detect_tailscale_from_rules(ip_rule_output: &str) -> bool {
    for line in ip_rule_output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for w in tokens.windows(2) {
            if (w[0] == "lookup" && w[1] == "52")
                || (w[0] == "fwmark" && w[1].starts_with("0x80000/"))
            {
                return true;
            }
        }
    }
    false
}

pub fn tailscale_is_present() -> bool {
    if std::path::Path::new("/sys/class/net/tailscale0").exists() {
        return true;
    }
    let Ok(out) = Command::new(ip_bin()).args(["-4", "rule", "show"]).output() else {
        return false;
    };
    out.status.success() && detect_tailscale_from_rules(&String::from_utf8_lossy(&out.stdout))
}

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

fn fwmark_rule_spec(fwmark: u32) -> String {
    let mask = fwmark_mask(fwmark);
    if mask == 0xffff_ffff {
        format!("0x{fwmark:x}")
    } else {
        format!("0x{fwmark:x}/0x{mask:08x}")
    }
}

fn delete_fwmark_rules(fwmark: u32, table_str: &str) {
    let masked = fwmark_rule_spec(fwmark);
    let legacy = format!("0x{fwmark:x}");
    for spec in [masked.as_str(), legacy.as_str()] {
        for _ in 0..16 {
            if !run_ip_ignore_err(&["rule", "del", "fwmark", spec, "lookup", table_str]) {
                break;
            }
        }
    }
}

fn prune_stale_table_routes(table_str: &str, keep_routes: &[String], keep_blackholes: &[String]) {
    let Ok(out) = Command::new(ip_bin())
        .args(["-4", "route", "show", "table", table_str])
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first == "blackhole" {
            let Some(dst) = tokens.next() else {
                continue;
            };
            let norm = if dst == "default" {
                "default".to_string()
            } else {
                normalize_ipv4_cidr(dst).unwrap_or_else(|_| dst.to_string())
            };
            if !keep_blackholes.iter().any(|k| k == &norm) {
                let _ = run_ip_ignore_err(&["route", "del", "blackhole", dst, "table", table_str]);
            }
            continue;
        }
        let norm = if first == "default" {
            "default".to_string()
        } else {
            normalize_ipv4_cidr(first).unwrap_or_else(|_| first.to_string())
        };
        if !keep_routes.iter().any(|k| k == &norm) {
            let _ = run_ip_ignore_err(&["route", "del", first, "table", table_str]);
        }
    }
}

pub fn setup_routing(params: &RoutingParams) -> Result<()> {
    let mtu_str = params.mtu.to_string();
    let table_str = params.table_id.to_string();
    let prio_str = params.rule_prio.to_string();
    let fwmark_spec = fwmark_rule_spec(params.fwmark);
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

    // 3. Loose reverse-path filtering + src_valid_mark=1 so fwmark ct-mark restore works with strict rp_filter
    let rp_filter_path = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", params.iface);
    if let Err(e) = fs::write(&rp_filter_path, b"2\n") {
        warn!("could not set {rp_filter_path}=2: {e}");
    }
    let src_valid_path = format!("/proc/sys/net/ipv4/conf/{}/src_valid_mark", params.iface);
    if let Err(e) = fs::write(&src_valid_path, b"1\n") {
        warn!("could not set {src_valid_path}=1: {e}");
    }

    // 4. Atomically update ONLY the dedicated routing table (never touch main, and avoid flush leak windows!)
    if !params.split_tunnel {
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
        prune_stale_table_routes(
            &table_str,
            &["default".to_string()],
            &["default".to_string()],
        );
    } else {
        let mut cidrs = Vec::new();
        for r in &params.split_routes {
            if r.prefix == 0 {
                continue;
            }
            let c = r.to_cidr();
            if !cidrs.contains(&c) {
                cidrs.push(c);
            }
        }
        for extra in &params.extra_routes {
            let (ip, prefix) = validate_ipv4_cidr(extra)?;
            if prefix == 0 {
                continue;
            }
            let c = format!("{ip}/{prefix}");
            if !cidrs.contains(&c) {
                cidrs.push(c);
            }
        }
        let canonical_mapped = canonicalize_mapped_cidrs(&params.mapped_cidrs)?;
        for c in &canonical_mapped {
            if !cidrs.contains(c) {
                cidrs.push(c.clone());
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
        for mapped_cidr in &canonical_mapped {
            run_ip(&[
                "route",
                "replace",
                "blackhole",
                mapped_cidr,
                "table",
                &table_str,
                "metric",
                "1000",
            ])?;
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
                "metric",
                "10",
            ])?;
        }
        prune_stale_table_routes(&table_str, &cidrs, &canonical_mapped);
    }

    // 5. Idempotently install high-priority masked fwmark & oif policy rules
    let oif_prio_str = params.rule_prio.saturating_add(1).to_string();
    delete_fwmark_rules(params.fwmark, &table_str);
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
        &fwmark_spec,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableRouteOwnership {
    Empty,
    OwnedByIface,
    BlackholeOnly,
    ForeignDevice(String),
}

/// Parses `/sys/class/net/<iface>/tun_flags` and returns true when `IFF_TUN` (`0x0001`) is set.
pub fn parse_tun_flags_is_tun(raw: &str) -> bool {
    let trimmed = raw.trim();
    let val = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    };
    val.is_some_and(|flags| (flags & 0x0001) != 0)
}

/// Returns true only when `iface` is a valid interface name backed by a Linux TUN device.
pub fn is_tun_interface(iface: &str) -> bool {
    if validate_iface_name(iface).is_err() {
        return false;
    }
    let path = format!("/sys/class/net/{iface}/tun_flags");
    fs::read_to_string(path)
        .map(|raw| parse_tun_flags_is_tun(&raw))
        .unwrap_or(false)
}

/// Classifies `ip -4 route show table <id>` output to determine whether flushing the table
/// would affect routes owned by a device other than `iface`.
pub fn classify_table_routes(ip_route_output: &str, iface: &str) -> TableRouteOwnership {
    let mut saw_iface = false;
    let mut saw_blackhole = false;
    for raw_line in ip_route_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let first = tokens.next();
        let mut dev: Option<&str> = None;
        while let Some(tok) = tokens.next() {
            if tok == "dev" {
                dev = tokens.next();
                break;
            }
        }
        if let Some(d) = dev {
            if d != iface {
                return TableRouteOwnership::ForeignDevice(d.to_string());
            }
            saw_iface = true;
        } else if first == Some("blackhole") {
            saw_blackhole = true;
        } else {
            return TableRouteOwnership::ForeignDevice(line.to_string());
        }
    }
    if saw_iface {
        TableRouteOwnership::OwnedByIface
    } else if saw_blackhole {
        TableRouteOwnership::BlackholeOnly
    } else {
        TableRouteOwnership::Empty
    }
}

/// Inspects live `ip -4 route show table <table_id>` ownership relative to `iface`.
pub fn inspect_table_routes(table_id: u32, iface: &str) -> TableRouteOwnership {
    let table_str = table_id.to_string();
    let Ok(out) = Command::new(ip_bin())
        .args(["-4", "route", "show", "table", &table_str])
        .output()
    else {
        return TableRouteOwnership::Empty;
    };
    if !out.status.success() {
        return TableRouteOwnership::Empty;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    classify_table_routes(&text, iface)
}

/// Returns true if `ip -4 rule show` contains a policy rule targeting `lookup <table_id>`
/// scoped to either `oif <iface>` or `fwmark 0x<fwmark:x>[/mask]`.
pub fn has_policy_rule_for_table(fwmark: u32, iface: &str, table_id: u32) -> bool {
    let Ok(out) = Command::new(ip_bin()).args(["-4", "rule", "show"]).output() else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let table_str = table_id.to_string();
    let mark_hex = format!("0x{fwmark:x}");
    let mark_prefix = format!("{mark_hex}/");
    let oif_needle = format!("oif {iface}");
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let has_lookup = tokens
            .windows(2)
            .any(|w| w[0] == "lookup" && w[1] == table_str);
        if !has_lookup {
            continue;
        }
        let has_oif = line.contains(&oif_needle);
        let has_fwmark = tokens
            .windows(2)
            .any(|w| w[0] == "fwmark" && (w[1] == mark_hex || w[1].starts_with(&mark_prefix)));
        if has_oif || has_fwmark {
            return true;
        }
    }
    false
}

pub fn teardown_routing(table_id: u32, fwmark: u32, iface: &str) {
    let table_str = table_id.to_string();

    delete_fwmark_rules(fwmark, &table_str);
    for _ in 0..16 {
        if !run_ip_ignore_err(&["rule", "del", "oif", iface, "lookup", &table_str]) {
            break;
        }
    }
    if let TableRouteOwnership::ForeignDevice(other) = inspect_table_routes(table_id, iface) {
        warn!(
            "skipping `ip route flush table {table_str}` during teardown: table contains foreign route for '{other}'"
        );
    } else {
        let _ = run_ip_ignore_err(&["route", "flush", "table", &table_str]);
    }
    if is_tun_interface(iface) {
        let _ = run_ip_ignore_err(&["link", "delete", "dev", iface]);
    }
}

/// Parses `ip -4 route show table main` output for local LAN / bridge / static CIDRs
/// to keep directly reachable, excluding `/0`, `/1`, and tunnel/VPN devices.
pub fn parse_local_lan_cidrs(ip_route_output: &str, exclude_iface: &str) -> Vec<String> {
    parse_local_lan_cidrs_with(ip_route_output, exclude_iface, is_tunnel_iface)
}

fn parse_local_lan_cidrs_with<F>(
    ip_route_output: &str,
    exclude_iface: &str,
    dev_is_tunnel: F,
) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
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
        if dev == exclude_iface || dev == "lo" || dev_is_tunnel(dev) {
            continue;
        }
        if let Ok((ip, prefix)) = validate_ipv4_cidr(dst) {
            if prefix <= 1 {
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
        || d.starts_with("gpd")
        || d.starts_with("cscotun")
        || d.starts_with("wt")
        || d.starts_with("zt")
        || d.starts_with("nebula")
        || d.starts_with("cloudflarewarp")
        || d.starts_with("xfrm")
        || d.starts_with("vti")
        || d.starts_with("ovpn")
        || d.starts_with("vpn")
        || d.starts_with("utun")
        || d.starts_with("ipsec")
        || d.starts_with("gre")
        || d.starts_with("sit")
}

fn is_sysfs_tunnel_iface(dev: &str) -> bool {
    if is_tunnel_iface(dev) {
        return true;
    }
    // ARPHRD_ETHER == 1 covers Ethernet, Wi-Fi, bridges (`docker0`, `br-*`), and veths;
    // L3 TUN/WireGuard/GRE interfaces use ARPHRD_NONE (65534), ARPHRD_PPP (512), etc.
    let type_path = format!("/sys/class/net/{dev}/type");
    if let Ok(raw) = fs::read_to_string(&type_path) {
        if let Ok(arp_type) = raw.trim().parse::<u32>() {
            if arp_type != 1 {
                return true;
            }
        }
    }
    // Also exclude explicit point-to-point links (IFF_POINTOPOINT = 0x10).
    let flags_path = format!("/sys/class/net/{dev}/flags");
    if let Ok(raw) = fs::read_to_string(&flags_path) {
        let hex = raw.trim().trim_start_matches("0x");
        if let Ok(flags) = u32::from_str_radix(hex, 16) {
            if (flags & (libc::IFF_POINTOPOINT as u32)) != 0 {
                return true;
            }
        }
    }
    false
}

/// Collects local LAN/Docker/static IPv4 subnets from `table main` on the live host,
/// excluding VPN/tunnel interfaces via both name and `/sys/class/net` metadata.
pub fn collect_local_lan_cidrs(exclude_iface: &str) -> Vec<String> {
    let Ok(out) = Command::new(ip_bin())
        .args(["-4", "route", "show", "table", "main"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_local_lan_cidrs_with(&text, exclude_iface, is_sysfs_tunnel_iface)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_local_lan_cidrs_excludes_vpns_and_keeps_lan_docker_and_static() {
        let sample = "\
default via 192.168.50.1 dev enp5s0 proto dhcp src 192.168.50.100 metric 100
0.0.0.0/1 via 10.8.0.1 dev tun0
128.0.0.0/1 via 10.8.0.1 dev enp5s0
10.14.0.0/16 dev surfshark_wg proto kernel scope link src 10.14.0.2 metric 50
10.100.0.10 dev wg0 scope link
10.99.0.200 dev rvpn0 scope link
10.30.0.0/16 dev gpd0 scope link
10.40.0.0/16 via 192.168.50.2 dev enp5s0 proto static
100.64.100.100 dev tailscale0 scope link
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
172.25.0.0/16 dev br-0123456789ab proto kernel scope link src 172.25.0.1 linkdown
192.168.50.0/24 dev enp5s0 proto kernel scope link src 192.168.50.100 metric 100
";
        let cidrs = parse_local_lan_cidrs(sample, "rvpn0");
        assert_eq!(
            cidrs,
            vec![
                "10.40.0.0/16",
                "172.17.0.0/16",
                "172.25.0.0/16",
                "192.168.50.0/24"
            ]
        );
    }

    #[test]
    fn test_route_get_parser_mtu_clamp_and_tailscale_detection() {
        let line =
            "198.51.100.42 dev surfshark_wg table 300000 src 10.14.0.2 uid 0 \n    cache mtu 1280";
        let info = parse_route_get_info(line).unwrap();
        assert_eq!(info.dev, "surfshark_wg");
        assert_eq!(info.src, Some(IpAddr::V4(Ipv4Addr::new(10, 14, 0, 2))));
        assert_eq!(info.mtu, Some(1280));

        assert_eq!(clamp_tunnel_mtu(1420, Some(1280), true, false), 1220);
        assert_eq!(clamp_tunnel_mtu(1420, Some(1280), true, true), 1200);
        assert_eq!(clamp_tunnel_mtu(1354, Some(1280), false, false), 1200);
        assert_eq!(clamp_tunnel_mtu(1354, Some(1500), false, false), 1354);
        assert_eq!(clamp_tunnel_mtu(1354, None, false, false), 1354);

        let rules_ts = "\
0:\tfrom all lookup local
5210:\tfrom all fwmark 0x80000/0xff0000 lookup main
5270:\tfrom all lookup 52
32766:\tfrom all lookup main
";
        assert!(detect_tailscale_from_rules(rules_ts));
        let rules_plain = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n";
        assert!(!detect_tailscale_from_rules(rules_plain));
    }

    #[test]
    fn test_tun_flags_and_table_route_ownership() {
        assert!(parse_tun_flags_is_tun("0x1001\n"));
        assert!(parse_tun_flags_is_tun("0x1\n"));
        assert!(!parse_tun_flags_is_tun("0x5102\n"));
        assert!(!parse_tun_flags_is_tun("0x1002\n"));
        assert!(!parse_tun_flags_is_tun("invalid"));

        assert_eq!(
            classify_table_routes("", "rvpn0"),
            TableRouteOwnership::Empty
        );
        assert_eq!(
            classify_table_routes(
                "default dev rvpn0 scope link src 10.200.0.2 metric 10\nblackhole default metric 1000\n",
                "rvpn0"
            ),
            TableRouteOwnership::OwnedByIface
        );
        assert_eq!(
            classify_table_routes("blackhole default metric 1000\n", "rvpn0"),
            TableRouteOwnership::BlackholeOnly
        );
        assert_eq!(
            classify_table_routes("100.64.0.1 dev tailscale0 scope link\n", "rvpn0"),
            TableRouteOwnership::ForeignDevice("tailscale0".into())
        );
    }
}
