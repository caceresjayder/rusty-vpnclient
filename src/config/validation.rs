use std::net::Ipv4Addr;

use anyhow::{bail, Context, Result};
use base64::Engine as _;

/// Maximum allowed `rule_prio` so that `rule_prio + 1` stays below Linux's `main` table rule (32766).
pub const MAX_RULE_PRIO: u32 = 32764;

pub fn validate_base64_key32(raw: &str, label: &str) -> Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("{label} cannot be empty");
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .with_context(|| format!("{label} is not valid Base64"))?;
    if decoded.len() != 32 {
        bail!(
            "{label} must decode to 32 bytes (got {} bytes)",
            decoded.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Validates an IPv4 address or IPv4 CIDR string (e.g. `10.2.0.2/32` or `10.2.0.2`),
/// returning the host IPv4 address and prefix length.
pub fn parse_ipv4_interface_addr(raw: &str) -> Result<(Ipv4Addr, u8)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("WireGuard interface address cannot be empty");
    }
    if let Some((ip_s, prefix_s)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_s
            .trim()
            .parse()
            .with_context(|| format!("invalid IPv4 address '{trimmed}'"))?;
        let prefix: u8 = prefix_s
            .trim()
            .parse()
            .with_context(|| format!("invalid CIDR prefix in '{trimmed}'"))?;
        if prefix > 32 {
            bail!("invalid IPv4 prefix /{prefix} in '{trimmed}'");
        }
        Ok((ip, prefix))
    } else {
        let ip: Ipv4Addr = trimmed
            .parse()
            .with_context(|| format!("invalid IPv4 address '{trimmed}'"))?;
        Ok((ip, 32))
    }
}

pub fn fwmark_mask(fwmark: u32) -> u32 {
    if fwmark <= 0xffff && bypass_fwmark(fwmark) <= 0xffff {
        0x0000_ffff
    } else {
        0xffff_ffff
    }
}

/// Derives a distinct non-zero bypass fwmark for daemon-originated gateway sockets
/// so they never loop into the VPN tunnel when `route_all_host` is enabled.
pub fn bypass_fwmark(fwmark: u32) -> u32 {
    let m = fwmark ^ 1;
    if m == 0 {
        2
    } else {
        m
    }
}

/// Validates a custom Linux policy routing table ID (rejects system tables 0, 253, 254, 255).
pub fn validate_routing_table(table: u32) -> Result<()> {
    if matches!(table, 0 | 253 | 254 | 255) {
        bail!("invalid routing table {table}: must not use system tables (0, 253, 254, 255)");
    }
    Ok(())
}

/// Validates a non-zero fwmark and ensures neither it nor its derived bypass mark collide
/// with Tailscale (`0x40000`/`0x80000`) or Surfshark (`0x493e0`).
pub fn validate_fwmark(fwmark: u32) -> Result<()> {
    if fwmark == 0 {
        bail!("fwmark must be non-zero");
    }
    let bypass = bypass_fwmark(fwmark);
    for (label, m) in [("fwmark", fwmark), ("bypass_fwmark", bypass)] {
        if (m & 0x00ff_0000) == 0x0008_0000 || (m & 0x00ff_0000) == 0x0004_0000 {
            bail!(
                "{label} 0x{m:x} collides with Tailscale fwmark mask 0x00ff0000 (0x40000/0x80000)"
            );
        }
        if m == 0x0004_93e0 {
            bail!("{label} 0x{m:x} collides with Surfshark fwmark 0x493e0");
        }
    }
    Ok(())
}

/// Validates a Linux network interface name (`1..=15` ASCII chars, `[a-zA-Z0-9_-]`,
/// not starting with `-`, and not `lo`).
pub fn validate_iface_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 15 {
        bail!("interface name '{name}' must be 1..=15 characters");
    }
    if name.starts_with('-') {
        bail!("interface name '{name}' must not start with '-'");
    }
    if name == "lo" {
        bail!("interface name cannot be 'lo'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("interface name '{name}' contains invalid characters (allowed: a-zA-Z0-9_-)");
    }
    Ok(())
}

/// Validates a single-level cgroup v2 directory name (`1..=64` ASCII chars, `[a-zA-Z0-9_.-]`, no `/` or `..`).
/// Rejects reserved system/systemd unit names (`.slice`, `.scope`, `.service`, `init`, etc.).
pub fn validate_cgroup_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("cgroup name '{name}' must be 1..=64 characters");
    }
    if name.contains('/') || name == "." || name == ".." || name.contains("..") {
        bail!("cgroup name '{name}' must be a single safe cgroup name without '/' or '..'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        bail!("cgroup name '{name}' contains invalid characters (allowed: a-zA-Z0-9_.-)");
    }
    let lower = name.to_ascii_lowercase();
    const RESERVED_SUFFIXES: &[&str] = &[
        ".slice",
        ".scope",
        ".service",
        ".mount",
        ".automount",
        ".swap",
        ".socket",
        ".target",
        ".device",
        ".path",
        ".timer",
    ];
    if RESERVED_SUFFIXES.iter().any(|suf| lower.ends_with(suf)) {
        bail!("cgroup name '{name}' cannot end with a reserved systemd unit suffix");
    }
    const RESERVED_NAMES: &[&str] = &[
        "init", "system", "user", "machine", "kubepods", "docker", "cgroup",
    ];
    if RESERVED_NAMES.contains(&lower.as_str()) {
        bail!("cgroup name '{name}' is reserved and cannot be used as a VPN cgroup");
    }
    Ok(())
}

/// Validates an absolute Unix socket path safe for systemd unit directives and filesystem operations.
pub fn validate_socket_path(path: &str) -> Result<()> {
    if path.is_empty() {
        bail!("socket path cannot be empty");
    }
    if !path.starts_with('/') {
        bail!("socket path '{path}' must be absolute");
    }
    if path == "/" {
        bail!("socket path cannot be '/'");
    }
    if path.ends_with('/') {
        bail!("socket path '{path}' must not end with '/'");
    }
    if path.contains("..") {
        bail!("socket path '{path}' must not contain '..'");
    }
    for ch in path.chars() {
        if ch == '\0'
            || ch == '\r'
            || ch == '\n'
            || ch.is_whitespace()
            || ch.is_control()
            || matches!(ch, '"' | '\'' | '\\' | '%')
        {
            bail!("socket path '{path}' contains forbidden character");
        }
    }
    Ok(())
}

/// Validates an HTTP header value, rejecting CR, LF, and NUL bytes to prevent CRLF/header injection.
pub fn validate_http_header_value(val: &str, field: &str) -> Result<()> {
    if val.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
        bail!("invalid {field}: must not contain CR, LF, or NUL bytes");
    }
    Ok(())
}

/// Validates a gateway hostname or IP literal string (rejecting empty strings, CR/LF/NUL, control chars, and whitespace).
pub fn validate_host_str(host: &str) -> Result<()> {
    if host.is_empty() {
        bail!("gateway host cannot be empty");
    }
    if host
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_whitespace() || c.is_control())
    {
        bail!("gateway host contains forbidden whitespace or control characters");
    }
    Ok(())
}

/// Normalizes a SHA-256 certificate fingerprint (strips `:` and whitespace, lowercases) and decodes to 32 bytes.
pub fn normalize_cert_fingerprint(raw: &str) -> Result<[u8; 32]> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if cleaned.len() != 64 {
        bail!(
            "SHA-256 fingerprint must be 64 hex characters (got {})",
            cleaned.len()
        );
    }

    let bytes = hex::decode(&cleaned).context("SHA-256 fingerprint contains non-hex characters")?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Parses `host`, `host:port`, `[ipv6]`, or `[ipv6]:port` (using `default_port` if omitted).
/// Rejects `http://`, port 0, CR/LF/NUL, control chars, and whitespace.
pub fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    if input
        .chars()
        .any(|c| c == '\r' || c == '\n' || c == '\0' || c.is_control())
    {
        bail!("gateway host contains forbidden control characters");
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("gateway host cannot be empty");
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        bail!("insecure http:// URL is not allowed in gateway host '{trimmed}'");
    }
    let stripped = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else {
        trimmed
    };
    let stripped = stripped.split('/').next().unwrap_or(stripped);

    let (host, port) = if let Some(rest) = stripped.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            if addr.is_empty() {
                bail!("empty IPv6 host in '{input}'");
            }
            if after.is_empty() {
                (addr.to_string(), default_port)
            } else if let Some(port_str) = after.strip_prefix(':') {
                let port: u16 = port_str
                    .parse()
                    .with_context(|| format!("invalid port '{port_str}' in '{input}'"))?;
                (addr.to_string(), port)
            } else {
                bail!("invalid host:port syntax '{input}'");
            }
        } else {
            bail!("unclosed '[' in host '{input}'");
        }
    } else {
        let colon_count = stripped.bytes().filter(|&b| b == b':').count();
        if colon_count == 1 {
            let (host, port_str) = stripped.split_once(':').unwrap();
            if host.is_empty() {
                bail!("empty host in '{input}'");
            }
            let port: u16 = port_str
                .parse()
                .with_context(|| format!("invalid port '{port_str}' in '{input}'"))?;
            (host.to_string(), port)
        } else {
            (stripped.to_string(), default_port)
        }
    };

    validate_host_str(&host)?;
    if port == 0 {
        bail!("invalid port 0 in '{input}' (expected 1..=65535)");
    }
    Ok((host, port))
}

pub fn validate_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let trimmed = cidr.trim();
    if trimmed.is_empty() {
        bail!("IPv4 CIDR cannot be empty");
    }
    if let Some((ip_str, prefix_str)) = trimmed.split_once('/') {
        let ip: Ipv4Addr = ip_str
            .trim()
            .parse()
            .with_context(|| format!("invalid IPv4 address in CIDR '{trimmed}'"))?;
        let prefix: u8 = prefix_str
            .trim()
            .parse()
            .with_context(|| format!("invalid prefix length in CIDR '{trimmed}'"))?;
        if prefix > 32 {
            bail!("invalid IPv4 prefix length /{prefix} in '{trimmed}'");
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        let network = Ipv4Addr::from(u32::from(ip) & mask);
        Ok((network, prefix))
    } else {
        let ip: Ipv4Addr = trimmed.parse().with_context(|| {
            format!("expected IPv4 CIDR (e.g. 10.10.0.0/16) or IPv4 address, got '{trimmed}'")
        })?;
        Ok((ip, 32))
    }
}

/// Normalizes an IPv4 CIDR or bare IPv4 address into canonical `network/prefix` notation.
pub fn normalize_ipv4_cidr(cidr: &str) -> Result<String> {
    let (ip, prefix) = validate_ipv4_cidr(cidr)?;
    Ok(format!("{ip}/{prefix}"))
}

/// Validates a host-wide mapped VPN CIDR (disallowing `0.0.0.0/0` so host default traffic stays off the VPN).
pub fn validate_mapped_cidr(cidr: &str) -> Result<String> {
    let (ip, prefix) = validate_ipv4_cidr(cidr)?;
    if prefix == 0 {
        bail!("mapped_cidrs cannot include /0 (0.0.0.0/0); specify concrete subnets like 10.10.0.0/16");
    }
    Ok(format!("{ip}/{prefix}"))
}

/// Normalizes and deduplicates a list of host-wide mapped VPN CIDRs while preserving order.
pub fn canonicalize_mapped_cidrs(raw: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in raw {
        let c = validate_mapped_cidr(item)?;
        if !out.contains(&c) {
            out.push(c);
        }
    }
    if out.iter().any(|c| c == "0.0.0.0/1") && out.iter().any(|c| c == "128.0.0.0/1") {
        bail!(
            "mapped_cidrs cannot combine 0.0.0.0/1 and 128.0.0.0/1 (covers entire IPv4 space); use `route_all_host = true` (--all-traffic) instead"
        );
    }
    Ok(out)
}

/// Validates a profile name (`1..=64` ASCII chars, `[a-zA-Z0-9_.-]`, no `/` or `..`).
pub fn validate_profile_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 {
        bail!("profile name '{name}' must be 1..=64 characters");
    }
    if name.contains('/') || name == "." || name == ".." || name.contains("..") {
        bail!("profile name '{name}' must not contain '/' or '..'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        bail!("profile name '{name}' contains invalid characters (allowed: a-zA-Z0-9_.-)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_host_port() {
        assert_eq!(
            parse_host_port("vpn.corp.com", 443).unwrap(),
            ("vpn.corp.com".to_string(), 443)
        );
        assert_eq!(
            parse_host_port("vpn.corp.com:10443", 443).unwrap(),
            ("vpn.corp.com".to_string(), 10443)
        );
        assert_eq!(
            parse_host_port("https://vpn.corp.com:8443/remote/login", 443).unwrap(),
            ("vpn.corp.com".to_string(), 8443)
        );
        assert_eq!(
            parse_host_port("[::1]:10443", 443).unwrap(),
            ("::1".to_string(), 10443)
        );
        assert_eq!(
            parse_host_port("[2001:db8::1]", 443).unwrap(),
            ("2001:db8::1".to_string(), 443)
        );
        assert!(parse_host_port("", 443).is_err());
        assert!(parse_host_port("host:notaport", 443).is_err());
        assert!(parse_host_port("http://vpn.corp.com", 443).is_err());
        assert!(parse_host_port("HTTP://vpn.corp.com:8443", 443).is_err());
        assert!(parse_host_port("vpn.corp.com:0", 443).is_err());
        assert!(parse_host_port("[::1]:0", 443).is_err());
        assert!(parse_host_port("vpn.corp.com", 0).is_err());
        assert!(parse_host_port("vpn.corp.com\r\nX: 1", 443).is_err());
        assert!(parse_host_port("vpn.corp.com\n", 443).is_err());
        assert!(parse_host_port("vpn.corp.com\0", 443).is_err());
        assert!(parse_host_port("vpn corp.com", 443).is_err());
    }

    #[test]
    fn test_validate_socket_path_and_headers_and_host() {
        assert!(validate_socket_path("/run/rusty-vpnclient/control.sock").is_ok());
        for bad in [
            "",
            "/",
            "relative.sock",
            "/run/dir/",
            "/run/../etc/sock",
            "/run/bad space.sock",
            "/run/bad\"quote.sock",
            "/run/bad'quote.sock",
            "/run/bad\\slash.sock",
            "/run/bad%pct.sock",
            "/run/bad\nsock",
            "/run/bad\rsock",
            "/run/bad\0sock",
            "/run/bad\tsock",
        ] {
            assert!(
                validate_socket_path(bad).is_err(),
                "expected err for {bad:?}"
            );
        }

        assert!(validate_http_header_value("session=abc123; path=/", "cookie").is_ok());
        assert!(validate_http_header_value("a\rb", "cookie").is_err());
        assert!(validate_http_header_value("a\nb", "cookie").is_err());
        assert!(validate_http_header_value("a\0b", "cookie").is_err());

        assert!(validate_host_str("vpn.example.com").is_ok());
        assert!(validate_host_str("").is_err());
        assert!(validate_host_str("vpn.example.com\r\n").is_err());
        assert!(validate_host_str("vpn.example.com\0").is_err());
        assert!(validate_host_str("vpn example.com").is_err());
        assert!(validate_host_str(" ").is_err());
    }

    #[test]
    fn test_normalize_cert_fingerprint() {
        let raw = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
        let bytes = normalize_cert_fingerprint(raw).unwrap();
        assert_eq!(bytes[0], 0xaa);
        assert_eq!(bytes[31], 0x99);

        assert!(normalize_cert_fingerprint("abcd").is_err());
        assert!(normalize_cert_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn test_validation_helpers() {
        assert!(validate_iface_name("rvpn0").is_ok());
        assert!(validate_iface_name("vpn_map-1").is_ok());
        assert!(validate_iface_name("vpn1").is_ok());
        assert!(validate_iface_name("").is_err());
        assert!(validate_iface_name("-x").is_err());
        assert!(validate_iface_name("--help").is_err());
        assert!(validate_iface_name("lo").is_err());
        assert!(validate_iface_name("toolonginterfacename").is_err());
        assert!(validate_iface_name("bad/name").is_err());

        assert!(validate_routing_table(220).is_ok());
        for bad_tbl in [0, 253, 254, 255] {
            assert!(validate_routing_table(bad_tbl).is_err());
        }

        assert!(validate_fwmark(0x5650).is_ok());
        for bad_mark in [0, 0x0008_0000, 0x0004_0000, 0x0004_93e0, 0x0004_93e1] {
            assert!(validate_fwmark(bad_mark).is_err());
        }

        assert!(validate_cgroup_name("rusty-vpnclient").is_ok());
        assert!(validate_cgroup_name("vpn.work_1").is_ok());
        assert!(validate_cgroup_name("work-vpn_1").is_ok());
        assert!(validate_cgroup_name("a/b").is_err());
        assert!(validate_cgroup_name(".").is_err());
        assert!(validate_cgroup_name("..").is_err());
        assert!(validate_cgroup_name("bad space").is_err());
        assert!(validate_cgroup_name("init.scope").is_err());
        assert!(validate_cgroup_name("system.slice").is_err());
        assert!(validate_cgroup_name("user.slice").is_err());
        assert!(validate_cgroup_name("machine.slice").is_err());
        assert!(validate_cgroup_name("foo.service").is_err());
        assert!(validate_cgroup_name("init").is_err());
        assert!(validate_cgroup_name("USER.SLICE").is_err());

        assert!(validate_profile_name("work").is_ok());
        assert!(validate_profile_name("corp-prod_1.eu").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../bad").is_err());
        assert!(validate_profile_name("has space").is_err());
    }

    #[test]
    fn test_cidr_normalization_and_fwmark_helpers() {
        assert_eq!(normalize_ipv4_cidr("10.10.1.0/16").unwrap(), "10.10.0.0/16");
        assert_eq!(
            normalize_ipv4_cidr("10.10.1.100").unwrap(),
            "10.10.1.100/32"
        );
        assert!(validate_mapped_cidr("0.0.0.0/0").is_err());
        assert!(validate_mapped_cidr("10.10.1.0/33").is_err());
        assert!(validate_mapped_cidr("not-an-ip").is_err());

        let deduped = canonicalize_mapped_cidrs(&[
            "10.10.1.0/16".into(),
            "10.10.0.0/16".into(),
            "10.10.1.100".into(),
        ])
        .unwrap();
        assert_eq!(deduped, vec!["10.10.0.0/16", "10.10.1.100/32"]);
        assert!(canonicalize_mapped_cidrs(&["0.0.0.0/1".into(), "128.0.0.0/1".into()]).is_err());

        assert_eq!(bypass_fwmark(0x5650), 0x5651);
        assert_ne!(bypass_fwmark(1), 0);
        assert_ne!(bypass_fwmark(1), 1);
        assert_eq!(fwmark_mask(0x5650), 0x0000_ffff);
        assert_eq!(fwmark_mask(0x1_5650), 0xffff_ffff);
    }
}
