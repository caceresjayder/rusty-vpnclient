use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;

use anyhow::{bail, Context, Result};
use tracing::{debug, warn};

use crate::config::{
    canonicalize_mapped_cidrs, fwmark_mask, normalize_ipv4_cidr, validate_iface_name,
    validate_ipv4_cidr, MAX_RULE_PRIO,
};
use crate::net::nft::run_command_with_stdin;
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
    if info.mtu.is_none() && validate_iface_name(&info.dev).is_ok() {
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
/// Never forces a floor above `outer - overhead`.
pub fn clamp_tunnel_mtu(
    configured_mtu: u16,
    outer_mtu: Option<u16>,
    is_udp_wireguard: bool,
    gateway_is_ipv6: bool,
) -> u16 {
    let overhead: u16 = match (is_udp_wireguard, gateway_is_ipv6) {
        (true, true) => 80,
        (true, false) => 60,
        (false, true) => 100,
        (false, false) => 80,
    };
    if let Some(outer) = outer_mtu {
        if outer > overhead {
            let max_inner = outer.saturating_sub(overhead);
            return configured_mtu.min(max_inner);
        }
    }
    configured_mtu
}

pub fn set_iface_mtu(iface: &str, mtu: u16) -> Result<()> {
    validate_iface_name(iface)?;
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

fn run_ip_batch(commands: &[String], force: bool) -> Result<()> {
    if commands.is_empty() {
        return Ok(());
    }
    let mut script = String::new();
    for cmd in commands {
        script.push_str(cmd);
        script.push('\n');
    }
    debug!("running ip batch (force={force}):\n{script}");
    let args: &[&str] = if force {
        &["-force", "-batch", "-"]
    } else {
        &["-batch", "-"]
    };
    let (status, _stdout, stderr) = run_command_with_stdin(ip_bin(), args, &script)?;
    if !status.success() && !force {
        let stderr_s = String::from_utf8_lossy(&stderr);
        bail!("`ip -batch -` failed ({status}): {}", stderr_s.trim());
    }
    Ok(())
}

fn fwmark_rule_spec(fwmark: u32) -> String {
    let mask = fwmark_mask(fwmark);
    if mask == 0xffff_ffff {
        format!("0x{fwmark:x}")
    } else {
        format!("0x{fwmark:x}/0x{mask:08x}")
    }
}

fn parse_hex_or_dec_u32(s: &str) -> Option<u32> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_fwmark_spec(spec: &str) -> Option<(u32, u32)> {
    if let Some((m, k)) = spec.split_once('/') {
        Some((parse_hex_or_dec_u32(m)?, parse_hex_or_dec_u32(k)?))
    } else {
        Some((parse_hex_or_dec_u32(spec)?, 0xffff_ffff))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExistingTableRule {
    pref: Option<u32>,
    fwmark_raw: Option<String>,
    fwmark_parsed: Option<(u32, u32)>,
    oif: Option<String>,
}

fn collect_existing_table_rules(ip_rule_output: &str, table_id: u32, fwmark: u32, iface: &str) -> Vec<ExistingTableRule> {
    let table_str = table_id.to_string();
    let mut out = Vec::new();
    for line in ip_rule_output.lines() {
        let trimmed = line.trim();
        let pref = trimmed
            .split(':')
            .next()
            .and_then(|s| s.trim().parse::<u32>().ok());
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let has_lookup = tokens
            .windows(2)
            .any(|w| w[0] == "lookup" && w[1] == table_str);
        if !has_lookup {
            continue;
        }
        let fwmark_raw = tokens
            .windows(2)
            .find(|w| w[0] == "fwmark")
            .map(|w| w[1].to_string());
        let fwmark_parsed = fwmark_raw.as_deref().and_then(parse_fwmark_spec);
        let oif = tokens
            .windows(2)
            .find(|w| w[0] == "oif")
            .map(|w| w[1].to_string());
        let matches_fwmark = fwmark_parsed.is_some_and(|(m, _)| m == fwmark);
        let matches_oif = oif.as_deref() == Some(iface);
        if matches_fwmark || matches_oif {
            out.push(ExistingTableRule {
                pref,
                fwmark_raw,
                fwmark_parsed,
                oif,
            });
        }
    }
    out
}

fn cidr_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    }
}

fn cidrs_overlap(ip_a: Ipv4Addr, pfx_a: u8, ip_b: Ipv4Addr, pfx_b: u8) -> bool {
    let common_mask = cidr_prefix_mask(pfx_a.min(pfx_b));
    (u32::from(ip_a) & common_mask) == (u32::from(ip_b) & common_mask)
}

fn cidr_contains_ipv4(net_ip: Ipv4Addr, prefix: u8, target: Ipv4Addr) -> bool {
    let mask = cidr_prefix_mask(prefix);
    (u32::from(net_ip) & mask) == (u32::from(target) & mask)
}

fn is_disallowed_dns_route_ip(ip: Ipv4Addr) -> bool {
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
}

/// Validates a server-pushed or extra split-tunnel IPv4 route, rejecting default/half-space
/// routes (`0.0.0.0/0`, `0.0.0.0/1`, `128.0.0.0/1`), `gateway_ip`, unspecified, loopback,
/// link-local, multicast, and broadcast ranges.
pub fn validate_split_route_cidr(
    ip: Ipv4Addr,
    prefix: u8,
    gateway_ip: Option<IpAddr>,
) -> Result<String> {
    if prefix <= 1 || prefix > 32 {
        bail!("rejected split-tunnel route {ip}/{prefix}: prefix must be in 2..=32");
    }
    let norm = normalize_ipv4_cidr(&format!("{ip}/{prefix}"))?;
    let (net_ip, net_pfx) = validate_ipv4_cidr(&norm)?;

    let forbidden: &[(Ipv4Addr, u8, &str)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8, "unspecified"),
        (Ipv4Addr::new(127, 0, 0, 0), 8, "loopback"),
        (Ipv4Addr::new(169, 254, 0, 0), 16, "link-local"),
        (Ipv4Addr::new(224, 0, 0, 0), 4, "multicast"),
        (Ipv4Addr::new(255, 255, 255, 255), 32, "broadcast"),
    ];
    for &(bad_ip, bad_pfx, label) in forbidden {
        if cidrs_overlap(net_ip, net_pfx, bad_ip, bad_pfx) {
            bail!("rejected split-tunnel route {norm}: overlaps {label} range {bad_ip}/{bad_pfx}");
        }
    }
    if let Some(IpAddr::V4(gw)) = gateway_ip {
        if cidr_contains_ipv4(net_ip, net_pfx, gw) {
            bail!("rejected split-tunnel route {norm}: contains VPN gateway IP {gw}");
        }
    }
    Ok(norm)
}

fn build_prune_route_commands(
    ip_route_output: &str,
    table_str: &str,
    keep_routes: &[String],
    keep_blackholes: &[String],
) -> Vec<String> {
    let mut cmds = Vec::new();
    for line in ip_route_output.lines() {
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
                cmds.push(format!("route del blackhole {dst} table {table_str}"));
            }
            continue;
        }
        let norm = if first == "default" {
            "default".to_string()
        } else {
            normalize_ipv4_cidr(first).unwrap_or_else(|_| first.to_string())
        };
        if !keep_routes.iter().any(|k| k == &norm) {
            cmds.push(format!("route del {first} table {table_str}"));
        }
    }
    cmds
}

pub fn setup_routing(params: &RoutingParams) -> Result<()> {
    setup_routing_with_gateway(params, None)
}

pub fn setup_routing_with_gateway(
    params: &RoutingParams,
    gateway_ip: Option<IpAddr>,
) -> Result<()> {
    validate_iface_name(&params.iface)?;
    if params.rule_prio > MAX_RULE_PRIO {
        bail!(
            "rule_prio {} exceeds maximum allowed {MAX_RULE_PRIO} (would collide with main table priority 32766)",
            params.rule_prio
        );
    }

    let mtu_str = params.mtu.to_string();
    let table_str = params.table_id.to_string();
    let fwmark_spec = fwmark_rule_spec(params.fwmark);
    let desired_mark_mask = fwmark_mask(params.fwmark);
    let oif_prio = params.rule_prio.saturating_add(1);
    let local_str = params.local_ip.to_string();

    // 1. Validate all split routes & mapped CIDRs BEFORE mutating kernel state.
    let mut route_cmds = Vec::new();
    let (keep_routes, keep_blackholes) = if !params.split_tunnel {
        route_cmds.push(format!(
            "route replace blackhole default table {table_str} metric 1000"
        ));
        route_cmds.push(format!(
            "route replace default dev {} src {local_str} table {table_str} metric 10",
            params.iface
        ));
        (vec!["default".to_string()], vec!["default".to_string()])
    } else {
        let mut cidrs = Vec::new();
        for r in &params.split_routes {
            let c = validate_split_route_cidr(r.network, r.prefix, gateway_ip)?;
            if !cidrs.contains(&c) {
                cidrs.push(c);
            }
        }
        for extra in &params.extra_routes {
            let (ip, prefix) = validate_ipv4_cidr(extra)?;
            let c = validate_split_route_cidr(ip, prefix, gateway_ip)?;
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
            if !is_disallowed_dns_route_ip(*dns) {
                let c = format!("{dns}/32");
                if !cidrs.contains(&c) {
                    cidrs.push(c);
                }
            }
        }
        for mapped_cidr in &canonical_mapped {
            route_cmds.push(format!(
                "route replace blackhole {mapped_cidr} table {table_str} metric 1000"
            ));
        }
        for cidr in &cidrs {
            route_cmds.push(format!(
                "route replace {cidr} dev {} src {local_str} table {table_str} metric 10",
                params.iface
            ));
        }
        (cidrs, canonical_mapped)
    };

    // 2. Bring interface up with negotiated MTU and assign ONLY local /32 with noprefixroute.
    let link_cmds = vec![
        format!("link set dev {} mtu {mtu_str} up", params.iface),
        format!("addr flush dev {}", params.iface),
        format!(
            "addr replace {local_str}/32 dev {} noprefixroute",
            params.iface
        ),
    ];
    run_ip_batch(&link_cmds, false)?;

    // 3. Loose reverse-path filtering + src_valid_mark=1 so fwmark ct-mark restore works with strict rp_filter.
    let rp_filter_path = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", params.iface);
    if let Err(e) = fs::write(&rp_filter_path, b"2\n") {
        warn!("could not set {rp_filter_path}=2: {e}");
    }
    let src_valid_path = format!("/proc/sys/net/ipv4/conf/{}/src_valid_mark", params.iface);
    if let Err(e) = fs::write(&src_valid_path, b"1\n") {
        warn!("could not set {src_valid_path}=1: {e}");
    }

    // 4. Atomically replace routes in the dedicated table via `ip -batch -`, then prune stale entries.
    run_ip_batch(&route_cmds, false)?;
    if let Ok(out) = Command::new(ip_bin())
        .args(["-4", "route", "show", "table", &table_str])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let prune_cmds =
                build_prune_route_commands(&text, &table_str, &keep_routes, &keep_blackholes);
            let _ = run_ip_batch(&prune_cmds, true);
        }
    }

    // 5. Add desired policy rules BEFORE removing stale ones so there is never a leak/blackhole window.
    let existing_rules = Command::new(ip_bin())
        .args(["-4", "rule", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            collect_existing_table_rules(
                &String::from_utf8_lossy(&o.stdout),
                params.table_id,
                params.fwmark,
                &params.iface,
            )
        })
        .unwrap_or_default();

    let has_desired_fwmark = existing_rules.iter().any(|r| {
        r.pref == Some(params.rule_prio)
            && r.fwmark_parsed == Some((params.fwmark, desired_mark_mask))
            && r.oif.is_none()
    });
    let has_desired_oif = existing_rules.iter().any(|r| {
        r.pref == Some(oif_prio)
            && r.oif.as_deref() == Some(params.iface.as_str())
            && r.fwmark_parsed.is_none()
    });

    let mut add_rule_cmds = Vec::new();
    if !has_desired_fwmark {
        add_rule_cmds.push(format!(
            "rule add pref {} fwmark {fwmark_spec} lookup {table_str}",
            params.rule_prio
        ));
    }
    if !has_desired_oif {
        add_rule_cmds.push(format!(
            "rule add pref {oif_prio} oif {} lookup {table_str}",
            params.iface
        ));
    }
    run_ip_batch(&add_rule_cmds, false)?;

    let mut del_rule_cmds = Vec::new();
    for r in existing_rules {
        let is_desired_fwmark = r.pref == Some(params.rule_prio)
            && r.fwmark_parsed == Some((params.fwmark, desired_mark_mask))
            && r.oif.is_none();
        let is_desired_oif = r.pref == Some(oif_prio)
            && r.oif.as_deref() == Some(params.iface.as_str())
            && r.fwmark_parsed.is_none();
        if is_desired_fwmark || is_desired_oif {
            continue;
        }
        let pref_part = r
            .pref
            .map(|p| format!("pref {p} "))
            .unwrap_or_default();
        if let Some(ref raw_fwmark) = r.fwmark_raw {
            del_rule_cmds.push(format!(
                "rule del {pref_part}fwmark {raw_fwmark} lookup {table_str}"
            ));
        } else if r.oif.as_deref() == Some(params.iface.as_str()) {
            del_rule_cmds.push(format!(
                "rule del {pref_part}oif {} lookup {table_str}",
                params.iface
            ));
        }
    }
    let _ = run_ip_batch(&del_rule_cmds, true);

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
/// Fails closed (returns `ForeignDevice`) if `ip route show` cannot be executed or fails.
pub fn inspect_table_routes(table_id: u32, iface: &str) -> TableRouteOwnership {
    let table_str = table_id.to_string();
    let out = match Command::new(ip_bin())
        .args(["-4", "route", "show", "table", &table_str])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            return TableRouteOwnership::ForeignDevice(format!(
                "<unknown: failed running ip route show: {e}>"
            ));
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return TableRouteOwnership::ForeignDevice(format!(
            "<unknown: ip route show exited {}: {}>",
            out.status,
            stderr.trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    classify_table_routes(&text, iface)
}

/// Pure parser checking whether `ip -4 rule show` output contains a policy rule targeting
/// `lookup <table_id>` scoped to either exact token `oif <iface>` or `fwmark 0x<fwmark:x>[/mask]`.
pub fn has_policy_rule_in_output(
    ip_rule_output: &str,
    fwmark: u32,
    iface: &str,
    table_id: u32,
) -> bool {
    let table_str = table_id.to_string();
    for line in ip_rule_output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let has_lookup = tokens
            .windows(2)
            .any(|w| w[0] == "lookup" && w[1] == table_str);
        if !has_lookup {
            continue;
        }
        let has_oif = tokens
            .windows(2)
            .any(|w| w[0] == "oif" && w[1] == iface);
        let has_fwmark = tokens
            .windows(2)
            .any(|w| w[0] == "fwmark" && parse_fwmark_spec(w[1]).is_some_and(|(m, _)| m == fwmark));
        if has_oif || has_fwmark {
            return true;
        }
    }
    false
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
    let text = String::from_utf8_lossy(&out.stdout);
    has_policy_rule_in_output(&text, fwmark, iface, table_id)
}

fn build_teardown_rule_del_commands(
    ip_rule_output: Option<&str>,
    table_id: u32,
    fwmark: u32,
    iface: &str,
) -> Vec<String> {
    let table_str = table_id.to_string();
    let mut del_cmds = Vec::new();
    if let Some(text) = ip_rule_output {
        for r in collect_existing_table_rules(text, table_id, fwmark, iface) {
            let pref_part = r.pref.map(|p| format!("pref {p} ")).unwrap_or_default();
            if let Some(raw_fwmark) = r.fwmark_raw {
                del_cmds.push(format!(
                    "rule del {pref_part}fwmark {raw_fwmark} lookup {table_str}"
                ));
            } else if r.oif.as_deref() == Some(iface) {
                del_cmds.push(format!("rule del {pref_part}oif {iface} lookup {table_str}"));
            }
        }
    } else {
        // Fallback only when `ip -4 rule show` failed: emit a single best-effort delete per form.
        let masked = fwmark_rule_spec(fwmark);
        let legacy = format!("0x{fwmark:x}");
        del_cmds.push(format!("rule del fwmark {masked} lookup {table_str}"));
        if legacy != masked {
            del_cmds.push(format!("rule del fwmark {legacy} lookup {table_str}"));
        }
        del_cmds.push(format!("rule del oif {iface} lookup {table_str}"));
    }
    del_cmds
}

pub fn teardown_routing(table_id: u32, fwmark: u32, iface: &str) {
    if validate_iface_name(iface).is_err() {
        warn!("skipping teardown_routing for invalid interface name '{iface}'");
        return;
    }
    let table_str = table_id.to_string();
    let rule_output = Command::new(ip_bin())
        .args(["-4", "rule", "show"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let del_cmds =
        build_teardown_rule_del_commands(rule_output.as_deref(), table_id, fwmark, iface);
    let _ = run_ip_batch(&del_cmds, true);

    if let TableRouteOwnership::ForeignDevice(other) = inspect_table_routes(table_id, iface) {
        warn!(
            "skipping `ip route flush table {table_str}` during teardown: table contains foreign or unverified route for '{other}'"
        );
    } else {
        let _ = run_ip_ignore_err(&["route", "flush", "table", &table_str]);
    }
    if is_tun_interface(iface) {
        let _ = run_ip_ignore_err(&["link", "delete", "dev", iface]);
    }
}

/// Returns `true` only when the entire CIDR lies within RFC1918, CGNAT (`100.64.0.0/10`),
/// or link-local (`169.254.0.0/16`) and has prefix length `>= 8`.
fn is_allowed_local_lan_cidr(ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix < 8 {
        return false;
    }
    let allowed: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
    ];
    allowed
        .iter()
        .any(|&(base, base_pfx)| prefix >= base_pfx && cidr_contains_ipv4(base, base_pfx, ip))
}

/// Parses `ip -4 route show table main` output for local LAN / bridge / static CIDRs
/// strictly inside RFC1918, CGNAT, or link-local (`>= /8`), excluding tunnel/VPN devices.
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
            if !is_allowed_local_lan_cidr(ip, prefix) {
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

/// Checks `/sys/class/net/<dev>/{type,flags}` to detect tunnel/point-to-point devices.
/// Fails closed (`true`) whenever interface name or sysfs metadata is unreadable/invalid.
fn is_sysfs_tunnel_iface(dev: &str) -> bool {
    if validate_iface_name(dev).is_err() || is_tunnel_iface(dev) {
        return true;
    }
    // ARPHRD_ETHER == 1 covers Ethernet, Wi-Fi, bridges (`docker0`, `br-*`), and veths.
    let type_path = format!("/sys/class/net/{dev}/type");
    let Ok(type_raw) = fs::read_to_string(&type_path) else {
        return true;
    };
    let Ok(arp_type) = type_raw.trim().parse::<u32>() else {
        return true;
    };
    if arp_type != 1 {
        return true;
    }
    // Exclude explicit point-to-point links (IFF_POINTOPOINT = 0x10).
    let flags_path = format!("/sys/class/net/{dev}/flags");
    let Ok(flags_raw) = fs::read_to_string(&flags_path) else {
        return true;
    };
    let hex = flags_raw.trim().trim_start_matches("0x");
    let Ok(flags) = u32::from_str_radix(hex, 16) else {
        return true;
    };
    (flags & (libc::IFF_POINTOPOINT as u32)) != 0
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
    fn test_parse_local_lan_cidrs_restricts_to_rfc1918_cgnat_link_local() {
        let sample = "\
default via 192.168.50.1 dev enp5s0 proto dhcp src 192.168.50.100 metric 100
0.0.0.0/1 via 10.8.0.1 dev tun0
128.0.0.0/1 via 10.8.0.1 dev enp5s0
128.0.0.0/2 via 10.8.0.1 dev enp5s0
10.0.0.0/7 via 10.8.0.1 dev enp5s0
198.51.100.0/24 via 192.168.50.1 dev enp5s0
172.0.0.0/8 via 192.168.50.1 dev enp5s0
10.14.0.0/16 dev surfshark_wg proto kernel scope link src 10.14.0.2 metric 50
10.100.0.10 dev wg0 scope link
10.99.0.200 dev rvpn0 scope link
10.30.0.0/16 dev gpd0 scope link
10.40.0.0/16 via 192.168.50.2 dev enp5s0 proto static
100.64.100.100 dev tailscale0 scope link
100.64.0.0/16 dev enp5s0 scope link
169.254.0.0/16 dev enp5s0 scope link
172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1 linkdown
172.25.0.0/16 dev br-0123456789ab proto kernel scope link src 172.25.0.1 linkdown
192.168.50.0/24 dev enp5s0 proto kernel scope link src 192.168.50.100 metric 100
";
        let cidrs = parse_local_lan_cidrs(sample, "rvpn0");
        assert_eq!(
            cidrs,
            vec![
                "10.40.0.0/16",
                "100.64.0.0/16",
                "169.254.0.0/16",
                "172.17.0.0/16",
                "172.25.0.0/16",
                "192.168.50.0/24"
            ]
        );
    }

    #[test]
    fn test_validate_split_route_cidr_rejects_malicious_routes() {
        let gw = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
        assert!(validate_split_route_cidr(Ipv4Addr::new(10, 20, 0, 0), 16, gw).is_ok());
        assert!(validate_split_route_cidr(Ipv4Addr::new(192, 168, 1, 0), 24, gw).is_ok());

        for (ip, pfx) in [
            (Ipv4Addr::new(0, 0, 0, 0), 0),
            (Ipv4Addr::new(0, 0, 0, 0), 1),
            (Ipv4Addr::new(128, 0, 0, 0), 1),
            (Ipv4Addr::new(198, 51, 100, 0), 24),
            (Ipv4Addr::new(198, 51, 100, 10), 32),
            (Ipv4Addr::new(127, 0, 0, 0), 8),
            (Ipv4Addr::new(169, 254, 1, 0), 24),
            (Ipv4Addr::new(224, 0, 0, 0), 4),
            (Ipv4Addr::new(255, 255, 255, 255), 32),
            (Ipv4Addr::new(0, 10, 0, 0), 16),
        ] {
            assert!(
                validate_split_route_cidr(ip, pfx, gw).is_err(),
                "expected {ip}/{pfx} to be rejected"
            );
        }
    }

    #[test]
    fn test_has_policy_rule_in_output_uses_token_boundaries() {
        let rules = "\
0:\tfrom all lookup local
101:\tfrom all oif rvpn01 lookup 200
32766:\tfrom all lookup main
";
        assert!(!has_policy_rule_in_output(rules, 0x5650, "rvpn0", 200));
        assert!(has_policy_rule_in_output(rules, 0x5650, "rvpn01", 200));

        let mark_rules = "100:\tfrom all fwmark 0x5650/0xffff lookup 200\n";
        assert!(has_policy_rule_in_output(mark_rules, 0x5650, "rvpn0", 200));
        assert!(!has_policy_rule_in_output(mark_rules, 0x5651, "rvpn0", 200));
    }

    #[test]
    fn test_is_sysfs_tunnel_iface_fails_closed() {
        assert!(is_sysfs_tunnel_iface("nonexistent99"));
        assert!(is_sysfs_tunnel_iface("../bad"));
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
        assert_eq!(clamp_tunnel_mtu(1354, Some(1280), false, true), 1180);
        assert_eq!(clamp_tunnel_mtu(1354, Some(600), false, false), 520);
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
                "default dev rvpn0 scope link src 10.0.0.2 metric 10\nblackhole default metric 1000\n",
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

    #[test]
    fn test_build_teardown_rule_del_commands_no_redundant_blind_deletes() {
        let rules = "\
0:\tfrom all lookup local
100:\tfrom all fwmark 0x5650/0xffff lookup 200
101:\tfrom all oif rvpn0 lookup 200
102:\tfrom all fwmark 0x5650 lookup 200
103:\tfrom all fwmark 0x5651/0xffff lookup 200
104:\tfrom all oif rvpn01 lookup 200
105:\tfrom all fwmark 0x5650/0xffff lookup 201
32766:\tfrom all lookup main
";
        assert_eq!(
            build_teardown_rule_del_commands(Some(rules), 200, 0x5650, "rvpn0"),
            vec![
                "rule del pref 100 fwmark 0x5650/0xffff lookup 200",
                "rule del pref 101 oif rvpn0 lookup 200",
                "rule del pref 102 fwmark 0x5650 lookup 200",
            ]
        );
        assert!(build_teardown_rule_del_commands(Some(""), 200, 0x5650, "rvpn0").is_empty());

        // Only emit single best-effort deletes when `ip -4 rule show` was unavailable.
        assert_eq!(
            build_teardown_rule_del_commands(None, 200, 0x5650, "rvpn0"),
            vec![
                "rule del fwmark 0x5650/0x0000ffff lookup 200",
                "rule del fwmark 0x5650 lookup 200",
                "rule del oif rvpn0 lookup 200",
            ]
        );
    }
}
