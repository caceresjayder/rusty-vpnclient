use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

pub const CURRENT_CONFIG_VERSION: u32 = 2;
pub const DEFAULT_IFACE: &str = "rvpn0";
pub const DEFAULT_CGROUP: &str = "rusty-vpnclient";
pub const DEFAULT_TABLE: u32 = 220;
pub const DEFAULT_FWMARK: u32 = 0x5650;
pub const DEFAULT_RULE_PRIO: u32 = 100;
pub const DEFAULT_MTU: u16 = 1354;
pub const DEFAULT_WG_MTU: u16 = 1420;
pub const DEFAULT_SOCKET_PATH: &str = "/run/rusty-vpnclient/control.sock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VpnProvider {
    #[default]
    Fortinet,
    WireGuard,
    AnyConnect,
    GlobalProtect,
    F5,
}

impl VpnProvider {
    pub fn all() -> &'static [VpnProvider] {
        &[
            VpnProvider::Fortinet,
            VpnProvider::WireGuard,
            VpnProvider::AnyConnect,
            VpnProvider::GlobalProtect,
            VpnProvider::F5,
        ]
    }

    pub fn display_name(self) -> &'static str {
        match self {
            VpnProvider::Fortinet => "FortiGate SSL-VPN",
            VpnProvider::WireGuard => "WireGuard (Proton/Mullvad/Surfshark/Custom)",
            VpnProvider::AnyConnect => "Cisco AnyConnect / OpenConnect (CSTP)",
            VpnProvider::GlobalProtect => "Palo Alto GlobalProtect",
            VpnProvider::F5 => "F5 BIG-IP APM",
        }
    }

    pub fn short_name(self) -> &'static str {
        match self {
            VpnProvider::Fortinet => "FortiGate",
            VpnProvider::WireGuard => "WireGuard",
            VpnProvider::AnyConnect => "AnyConnect",
            VpnProvider::GlobalProtect => "GlobalProtect",
            VpnProvider::F5 => "F5 BIG-IP",
        }
    }

    pub fn cli_slug(self) -> &'static str {
        match self {
            VpnProvider::Fortinet => "fortinet",
            VpnProvider::WireGuard => "wireguard",
            VpnProvider::AnyConnect => "anyconnect",
            VpnProvider::GlobalProtect => "globalprotect",
            VpnProvider::F5 => "f5",
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            VpnProvider::WireGuard => 51820,
            _ => 443,
        }
    }

    pub fn default_mtu(self) -> u16 {
        match self {
            VpnProvider::WireGuard => DEFAULT_WG_MTU,
            _ => DEFAULT_MTU,
        }
    }

    pub fn uses_udp(self) -> bool {
        matches!(self, VpnProvider::WireGuard)
    }

    pub fn uses_tls(self) -> bool {
        !self.uses_udp()
    }

    pub fn uses_username_password(self) -> bool {
        !self.uses_udp()
    }

    pub fn supports_realm(self) -> bool {
        matches!(
            self,
            VpnProvider::Fortinet | VpnProvider::AnyConnect | VpnProvider::GlobalProtect
        )
    }

    pub fn realm_label(self) -> &'static str {
        match self {
            VpnProvider::Fortinet => "Realm (optional):",
            VpnProvider::AnyConnect => "Group / Authgroup (optional):",
            VpnProvider::GlobalProtect => "Portal / Domain (optional):",
            VpnProvider::WireGuard | VpnProvider::F5 => "Realm (unused):",
        }
    }
}

impl std::fmt::Display for VpnProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.cli_slug())
    }
}

impl std::str::FromStr for VpnProvider {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fortinet" | "fortigate" | "fortivpn" => Ok(VpnProvider::Fortinet),
            "wireguard" | "wg" => Ok(VpnProvider::WireGuard),
            "anyconnect" | "cisco" | "openconnect" | "ocserv" | "cstp" => {
                Ok(VpnProvider::AnyConnect)
            }
            "globalprotect" | "gp" | "paloalto" | "pan" => Ok(VpnProvider::GlobalProtect),
            "f5" | "bigip" | "big-ip" | "apm" => Ok(VpnProvider::F5),
            other => bail!(
                "invalid VPN provider '{other}' (expected fortinet, wireguard, anyconnect, globalprotect, or f5)"
            ),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardProfileConfig {
    pub address: Option<String>,
    pub peer_public_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub dns_servers: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
}

impl WireGuardProfileConfig {
    pub fn is_empty(&self) -> bool {
        self.address
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
            && self
                .peer_public_key
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            && self.allowed_ips.is_empty()
            && self.dns_servers.is_empty()
            && self.persistent_keepalive.is_none()
            && self.private_key.is_none()
            && self.preshared_key.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsCaptureMode {
    #[default]
    Resolv,
    All,
    None,
}

impl std::fmt::Display for DnsCaptureMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsCaptureMode::Resolv => write!(f, "resolv"),
            DnsCaptureMode::All => write!(f, "all"),
            DnsCaptureMode::None => write!(f, "none"),
        }
    }
}

impl std::str::FromStr for DnsCaptureMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "resolv" => Ok(DnsCaptureMode::Resolv),
            "all" => Ok(DnsCaptureMode::All),
            "none" => Ok(DnsCaptureMode::None),
            other => bail!("invalid dns_capture mode '{other}' (expected resolv, all, or none)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedApp {
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub config_version: u32,
    #[serde(default)]
    pub default_profile: Option<String>,
    #[serde(default)]
    pub profiles: HashMap<String, ProfileConfig>,
    #[serde(default)]
    pub saved_apps: Vec<SavedApp>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    #[serde(default)]
    pub provider: VpnProvider,
    pub host: Option<String>,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub realm: Option<String>,
    pub trusted_cert: Option<String>,
    pub insecure: bool,
    #[serde(default, skip_serializing_if = "WireGuardProfileConfig::is_empty")]
    pub wireguard: WireGuardProfileConfig,
    pub iface: String,
    pub cgroup: String,
    pub table: u32,
    pub fwmark: u32,
    pub rule_prio: u32,
    pub dns_capture: DnsCaptureMode,
    #[serde(default = "default_true")]
    pub dns_fallback_on_nxdomain: bool,
    #[serde(default = "default_true")]
    pub bypass_tailscale: bool,
    #[serde(default)]
    pub route_all_host: bool,
    pub split_tunnel: bool,
    pub extra_routes: Vec<String>,
    #[serde(default)]
    pub mapped_cidrs: Vec<String>,
    pub allow_ipv6: bool,
    pub mtu: u16,
    pub socket_path: String,
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self {
            provider: VpnProvider::Fortinet,
            host: None,
            port: 443,
            username: None,
            password: None,
            realm: None,
            trusted_cert: None,
            insecure: false,
            wireguard: WireGuardProfileConfig::default(),
            iface: DEFAULT_IFACE.to_string(),
            cgroup: DEFAULT_CGROUP.to_string(),
            table: DEFAULT_TABLE,
            fwmark: DEFAULT_FWMARK,
            rule_prio: DEFAULT_RULE_PRIO,
            dns_capture: DnsCaptureMode::Resolv,
            dns_fallback_on_nxdomain: true,
            bypass_tailscale: true,
            route_all_host: false,
            split_tunnel: false,
            extra_routes: Vec::new(),
            mapped_cidrs: Vec::new(),
            allow_ipv6: false,
            mtu: DEFAULT_MTU,
            socket_path: DEFAULT_SOCKET_PATH.to_string(),
            auto_reconnect: true,
        }
    }
}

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

impl ProfileConfig {
    pub fn validate(&self) -> Result<()> {
        validate_iface_name(&self.iface)?;
        validate_cgroup_name(&self.cgroup)?;
        if let Some(ref cert) = self.trusted_cert {
            normalize_cert_fingerprint(cert)?;
        }
        validate_routing_table(self.table)?;
        validate_fwmark(self.fwmark)?;
        if self.rule_prio == 0 || self.rule_prio >= 32766 {
            bail!(
                "invalid rule_prio {}: expected 1..=32000 (must precede Linux `main` table rule at priority 32766)",
                self.rule_prio
            );
        }
        if self.mtu < 576 || self.mtu > 9000 {
            bail!("invalid mtu {}: expected 576..=9000", self.mtu);
        }
        for route in &self.extra_routes {
            validate_ipv4_cidr(route)?;
        }
        canonicalize_mapped_cidrs(&self.mapped_cidrs)?;
        if self.provider == VpnProvider::WireGuard {
            if let Some(ref addr) = self.wireguard.address {
                if !addr.trim().is_empty() {
                    parse_ipv4_interface_addr(addr)?;
                }
            }
            if let Some(ref pubkey) = self.wireguard.peer_public_key {
                if !pubkey.trim().is_empty() {
                    validate_base64_key32(pubkey, "WireGuard peer public key")?;
                }
            }
            if let Some(ref privkey) = self.wireguard.private_key {
                if !privkey.trim().is_empty() {
                    validate_base64_key32(privkey, "WireGuard private key")?;
                }
            }
            if let Some(ref psk) = self.wireguard.preshared_key {
                if !psk.trim().is_empty() {
                    validate_base64_key32(psk, "WireGuard preshared key")?;
                }
            }
            for dns in &self.wireguard.dns_servers {
                let _: Ipv4Addr = dns
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid WireGuard DNS IPv4 address '{dns}'"))?;
            }
            for cidr in &self.wireguard.allowed_ips {
                validate_ipv4_cidr(cidr)?;
            }
        }
        Ok(())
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
pub fn parse_host_port(input: &str, default_port: u16) -> Result<(String, u16)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("gateway host cannot be empty");
    }
    // Strip accidental https:// prefix if user passed a URL
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let stripped = stripped.split('/').next().unwrap_or(stripped);

    if let Some(rest) = stripped.strip_prefix('[') {
        if let Some((addr, after)) = rest.split_once(']') {
            if addr.is_empty() {
                bail!("empty IPv6 host in '{input}'");
            }
            if after.is_empty() {
                return Ok((addr.to_string(), default_port));
            }
            if let Some(port_str) = after.strip_prefix(':') {
                let port: u16 = port_str
                    .parse()
                    .with_context(|| format!("invalid port '{port_str}' in '{input}'"))?;
                return Ok((addr.to_string(), port));
            }
            bail!("invalid host:port syntax '{input}'");
        }
        bail!("unclosed '[' in host '{input}'");
    }

    // Count colons: if more than one colon, treat as bare IPv6 literal without port
    let colon_count = stripped.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        let (host, port_str) = stripped.split_once(':').unwrap();
        if host.is_empty() {
            bail!("empty host in '{input}'");
        }
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port '{port_str}' in '{input}'"))?;
        Ok((host.to_string(), port))
    } else {
        Ok((stripped.to_string(), default_port))
    }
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

/// Resolves the invoking user's (UID, GID, home directory), inspecting `SUDO_UID` then `PKEXEC_UID`.
pub fn invoking_user_identity() -> (u32, u32, Option<PathBuf>) {
    let env_uid = std::env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| {
            std::env::var("PKEXEC_UID")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
        });
    let sudo_gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());

    let uid = env_uid.unwrap_or_else(|| unsafe { libc::getuid() });
    let (gid_from_pw, home_from_pw) = passwd_info_for_uid(uid)
        .map(|(g, h)| (Some(g), h))
        .unwrap_or((None, None));

    let gid = sudo_gid
        .or(gid_from_pw)
        .unwrap_or_else(|| unsafe { libc::getgid() });

    let home = home_from_pw.or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    (uid, gid, home)
}

pub fn uid_gid_for_username(username: &str) -> Result<(u32, u32)> {
    let c_user = std::ffi::CString::new(username).context("username contains invalid NUL byte")?;
    unsafe {
        let pw = libc::getpwnam(c_user.as_ptr());
        if pw.is_null() {
            bail!("user '{username}' not found");
        }
        Ok(((*pw).pw_uid, (*pw).pw_gid))
    }
}

pub fn user_home_for_uid(uid: u32) -> Option<PathBuf> {
    passwd_info_for_uid(uid).and_then(|(_, home)| home)
}

pub fn username_for_uid(uid: u32) -> Option<String> {
    unsafe {
        let pw = libc::getpwuid(uid as libc::uid_t);
        if pw.is_null() || (*pw).pw_name.is_null() {
            return None;
        }
        CStr::from_ptr((*pw).pw_name)
            .to_str()
            .ok()
            .map(str::to_string)
    }
}

fn passwd_info_for_uid(uid: u32) -> Option<(u32, Option<PathBuf>)> {
    unsafe {
        let pw = libc::getpwuid(uid as libc::uid_t);
        if pw.is_null() {
            return None;
        }
        let gid = (*pw).pw_gid;
        let home = if (*pw).pw_dir.is_null() {
            None
        } else {
            CStr::from_ptr((*pw).pw_dir)
                .to_str()
                .ok()
                .map(PathBuf::from)
        };
        Some((gid, home))
    }
}

/// Finds the configuration file path, checking explicit path, invoking user's `~/.config/rusty-vpnclient/config.toml`, and `/etc/rusty-vpnclient/config.toml`.
pub fn resolve_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }

    let (_, _, user_home) = invoking_user_identity();
    if let Some(home) = user_home {
        let user_cfg = home.join(".config/rusty-vpnclient/config.toml");
        if user_cfg.exists() {
            return Some(user_cfg);
        }
    }

    if let Some(dirs) = directories::ProjectDirs::from("", "", "rusty-vpnclient") {
        let proj_cfg = dirs.config_dir().join("config.toml");
        if proj_cfg.exists() {
            return Some(proj_cfg);
        }
    }

    let etc_cfg = PathBuf::from("/etc/rusty-vpnclient/config.toml");
    if etc_cfg.exists() {
        return Some(etc_cfg);
    }

    None
}

pub fn default_user_config_path() -> Result<PathBuf> {
    let (_, _, user_home) = invoking_user_identity();
    if let Some(home) = user_home {
        return Ok(home.join(".config/rusty-vpnclient/config.toml"));
    }
    if let Some(dirs) = directories::ProjectDirs::from("", "", "rusty-vpnclient") {
        return Ok(dirs.config_dir().join("config.toml"));
    }
    bail!("could not determine user home directory for config file")
}

pub fn load_config(path: &Path) -> Result<AppConfig> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed reading config file {}", path.display()))?;
    let cfg: AppConfig = toml::from_str(&content)
        .with_context(|| format!("failed parsing TOML config {}", path.display()))?;
    Ok(cfg)
}

/// Atomically saves `AppConfig` to `path` with `0600` permissions, stripping all secrets.
pub fn save_config(path: &Path, cfg: &AppConfig) -> Result<()> {
    let mut sanitized = cfg.clone();
    for (name, prof) in sanitized.profiles.iter_mut() {
        validate_profile_name(name)?;
        prof.password = None;
        prof.wireguard.private_key = None;
        prof.wireguard.preshared_key = None;
    }

    let serialized =
        toml::to_string_pretty(&sanitized).context("failed serializing config to TOML")?;
    let content = format!(
        "# Managed by rusty-vpnclient (secrets are stored in the system keyring, never here)\n{serialized}"
    );

    let parent = path
        .parent()
        .context("config path has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating directory {}", parent.display()))?;

    static SAVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SAVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config.toml");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    fs::write(&tmp_path, content)
        .with_context(|| format!("failed writing temp config {}", tmp_path.display()))?;
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed setting 0600 permissions on {}", tmp_path.display()))?;

    let (uid, gid, _) = invoking_user_identity();
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        if let Ok(c_path) = std::ffi::CString::new(tmp_path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(c_path.as_ptr(), uid, gid);
            }
        }
    }

    fs::rename(&tmp_path, path)
        .with_context(|| format!("failed atomically replacing {}", path.display()))?;
    Ok(())
}

pub fn select_profile(cfg: &AppConfig, requested: Option<&str>) -> Result<ProfileConfig> {
    let name = requested.or(cfg.default_profile.as_deref());
    match name {
        Some(n) => cfg
            .profiles
            .get(n)
            .cloned()
            .with_context(|| format!("profile '{n}' not found in config")),
        None => Ok(ProfileConfig::default()),
    }
}

pub fn init_config_file(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "config file {} already exists (use --force to overwrite)",
            path.display()
        );
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed creating directory {}", parent.display()))?;
    }

    let template = r#"# Rusty VPNClient configuration
# Supported providers: "fortinet" | "wireguard" | "anyconnect" | "globalprotect" | "f5"
# Permissions remain 0600; secrets are stored securely in the System Keyring.
default_profile = "work"

[profiles.work]
provider = "fortinet"
host = "vpn.example.com"
port = 443
username = "your-username"
# password = "optional-or-use-keyring"
# realm = "optional-realm-or-group"
# trusted_cert = "sha256-hex-fingerprint-of-gateway-cert"
insecure = false

# Per-app isolation networking (leave defaults unless you need multiple instances)
iface = "rvpn0"
cgroup = "rusty-vpnclient"
table = 220
fwmark = 22096         # 0x5650
rule_prio = 100
dns_capture = "resolv" # "resolv" | "all" | "none"
dns_fallback_on_nxdomain = true # retry NXDOMAIN against 1.1.1.1 / 8.8.8.8 for split-horizon public subdomains
route_all_host = false # false = selected apps + mapped_cidrs; true = entire PC via VPN
split_tunnel = false   # false = full tunnel for selected apps, true = VPN subnets only
extra_routes = []
mapped_cidrs = []      # IPv4 subnets/IPs routed via VPN for ALL host apps (e.g. ["10.10.0.0/16"])
allow_ipv6 = false
mtu = 1354
socket_path = "/run/rusty-vpnclient/control.sock"

# Example WireGuard profile (ProtonVPN / Mullvad / Surfshark / custom .conf):
# [profiles.mullvad]
# provider = "wireguard"
# host = "198.51.100.10"
# port = 51820
# mtu = 1420
# [profiles.mullvad.wireguard]
# address = "10.66.0.2/32"
# peer_public_key = "Base64ServerPublicKeyHere="
# dns_servers = ["10.64.0.1"]
# allowed_ips = ["0.0.0.0/0"]
# persistent_keepalive = 25
"#;

    fs::write(path, template)
        .with_context(|| format!("failed writing config file {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed setting 0600 permissions on {}", path.display()))?;

    // If created under sudo, chown to invoking user
    let (uid, gid, _) = invoking_user_identity();
    if unsafe { libc::geteuid() } == 0 && uid != 0 {
        if let Ok(c_path) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(c_path.as_ptr(), uid, gid);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_vpn_provider_parsing_and_defaults() {
        assert_eq!(VpnProvider::default(), VpnProvider::Fortinet);
        assert_eq!(
            VpnProvider::from_str("fortigate").unwrap(),
            VpnProvider::Fortinet
        );
        assert_eq!(VpnProvider::from_str("wg").unwrap(), VpnProvider::WireGuard);
        assert_eq!(
            VpnProvider::from_str("cisco").unwrap(),
            VpnProvider::AnyConnect
        );
        assert_eq!(
            VpnProvider::from_str("gp").unwrap(),
            VpnProvider::GlobalProtect
        );
        assert_eq!(VpnProvider::from_str("big-ip").unwrap(), VpnProvider::F5);
        assert!(VpnProvider::from_str("unknown").is_err());

        assert_eq!(VpnProvider::WireGuard.default_port(), 51820);
        assert_eq!(VpnProvider::WireGuard.default_mtu(), 1420);
        assert!(VpnProvider::WireGuard.uses_udp());
        assert!(!VpnProvider::Fortinet.uses_udp());
        assert_eq!(VpnProvider::AnyConnect.default_port(), 443);
        assert!(VpnProvider::AnyConnect.supports_realm());
    }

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
    }

    #[test]
    fn test_load_and_select_profile() {
        let toml_str = r#"
default_profile = "corp"

[profiles.corp]
host = "vpn.corp.example"
port = 10443
username = "alice"
dns_capture = "all"
split_tunnel = true
extra_routes = ["10.20.0.0/16"]
"#;
        let cfg: AppConfig = toml::from_str(toml_str).unwrap();
        let prof = select_profile(&cfg, None).unwrap();
        assert_eq!(prof.provider, VpnProvider::Fortinet);
        assert_eq!(prof.host.as_deref(), Some("vpn.corp.example"));
        assert_eq!(prof.port, 10443);
        assert_eq!(prof.dns_capture, DnsCaptureMode::All);
        assert!(prof.dns_fallback_on_nxdomain);
        assert!(prof.split_tunnel);
        assert!(prof.validate().is_ok());

        let toml_fb = r#"
[profiles.split]
host = "vpn.corp.example"
dns_fallback_on_nxdomain = false
"#;
        let cfg_fb: AppConfig = toml::from_str(toml_fb).unwrap();
        let prof_fb = select_profile(&cfg_fb, Some("split")).unwrap();
        assert!(!prof_fb.dns_fallback_on_nxdomain);
    }

    #[test]
    fn test_validate_profile_name_and_save_strips_all_secrets() {
        assert!(validate_profile_name("work").is_ok());
        assert!(validate_profile_name("corp-prod_1.eu").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../bad").is_err());
        assert!(validate_profile_name("has space").is_err());

        let dir =
            std::env::temp_dir().join(format!("rusty-vpnclient-cfg-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");

        let valid_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);

        let prof = ProfileConfig {
            provider: VpnProvider::Fortinet,
            host: Some("vpn.example.org".into()),
            port: 10443,
            username: Some("alice".into()),
            password: Some("super-secret-should-not-hit-disk".into()),
            ..Default::default()
        };

        let wg_priv_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [13u8; 32]);
        let wg_psk_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [29u8; 32]);
        let wg_prof = ProfileConfig {
            provider: VpnProvider::WireGuard,
            host: Some("198.51.100.10".into()),
            port: 51820,
            mtu: 1420,
            wireguard: WireGuardProfileConfig {
                address: Some("10.66.0.2/32".into()),
                peer_public_key: Some(valid_b64.clone()),
                allowed_ips: vec!["0.0.0.0/0".into()],
                dns_servers: vec!["10.64.0.1".into()],
                persistent_keepalive: Some(25),
                private_key: Some(wg_priv_b64.clone()),
                preshared_key: Some(wg_psk_b64.clone()),
            },
            ..Default::default()
        };
        assert!(wg_prof.validate().is_ok());

        let mut cfg = AppConfig {
            config_version: CURRENT_CONFIG_VERSION,
            default_profile: Some("work".into()),
            profiles: HashMap::new(),
            saved_apps: vec![SavedApp {
                name: "Firefox VPN".into(),
                command: "firefox --no-remote -P vpn".into(),
            }],
        };
        cfg.profiles.insert("work".into(), prof);
        cfg.profiles.insert("wg".into(), wg_prof);

        save_config(&cfg_path, &cfg).unwrap();
        let raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(!raw.contains("super-secret-should-not-hit-disk"));
        assert!(!raw.contains(&wg_priv_b64));
        assert!(!raw.contains(&wg_psk_b64));

        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let reloaded = load_config(&cfg_path).unwrap();
        assert_eq!(reloaded.default_profile.as_deref(), Some("work"));
        assert_eq!(reloaded.saved_apps.len(), 1);
        assert!(reloaded.profiles["work"].password.is_none());
        assert_eq!(reloaded.profiles["wg"].provider, VpnProvider::WireGuard);
        assert!(reloaded.profiles["wg"].wireguard.private_key.is_none());
        assert!(reloaded.profiles["wg"].wireguard.preshared_key.is_none());
        assert_eq!(
            reloaded.profiles["wg"].wireguard.peer_public_key.as_deref(),
            Some(valid_b64.as_str())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wireguard_profile_validation_rejects_bad_keys() {
        let mut prof = ProfileConfig {
            provider: VpnProvider::WireGuard,
            ..Default::default()
        };
        prof.wireguard.peer_public_key = Some("not-base64!!!".into());
        assert!(prof.validate().is_err());

        prof.wireguard.peer_public_key =
            Some(base64::engine::general_purpose::STANDARD.encode([1u8; 32]));
        prof.wireguard.address = Some("999.0.0.1/32".into());
        assert!(prof.validate().is_err());
    }

    #[test]
    fn test_cidr_normalization_and_mapped_cidrs() {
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

        let toml_with = r#"
[profiles.work]
host = "vpn.example.com"
mapped_cidrs = ["10.10.1.0/16"]
"#;
        let cfg_with: AppConfig = toml::from_str(toml_with).unwrap();
        assert_eq!(cfg_with.profiles["work"].mapped_cidrs, vec!["10.10.1.0/16"]);
        assert!(cfg_with.profiles["work"].validate().is_ok());

        let toml_without = r#"
[profiles.work]
host = "vpn.example.com"
"#;
        let cfg_without: AppConfig = toml::from_str(toml_without).unwrap();
        assert!(cfg_without.profiles["work"].mapped_cidrs.is_empty());
        assert!(!cfg_without.profiles["work"].route_all_host);

        assert_eq!(bypass_fwmark(0x5650), 0x5651);
        assert_ne!(bypass_fwmark(1), 0);
        assert_ne!(bypass_fwmark(1), 1);
        assert_eq!(fwmark_mask(0x5650), 0x0000_ffff);
        assert_eq!(fwmark_mask(0x1_5650), 0xffff_ffff);

        assert!(canonicalize_mapped_cidrs(&["0.0.0.0/1".into(), "128.0.0.0/1".into()]).is_err());

        let mut bad_prio = ProfileConfig {
            rule_prio: 0,
            ..Default::default()
        };
        assert!(bad_prio.validate().is_err());
        bad_prio.rule_prio = 32766;
        assert!(bad_prio.validate().is_err());
        bad_prio.rule_prio = 100;
        assert!(bad_prio.validate().is_ok());
        assert!(bad_prio.bypass_tailscale);

        let mut bad_mark = ProfileConfig {
            fwmark: 0x80000,
            ..Default::default()
        };
        assert!(bad_mark.validate().is_err());
        bad_mark.fwmark = 0x493e0;
        assert!(bad_mark.validate().is_err());
        bad_mark.fwmark = 0x493e1;
        assert!(bad_mark.validate().is_err());

        let toml_all = r#"
[profiles.work]
host = "vpn.example.com"
route_all_host = true
"#;
        let cfg_all: AppConfig = toml::from_str(toml_all).unwrap();
        assert!(cfg_all.profiles["work"].route_all_host);

        let cur_user = username_for_uid(unsafe { libc::getuid() });
        assert!(cur_user.as_deref().is_some_and(|u| !u.is_empty()));
    }
}
