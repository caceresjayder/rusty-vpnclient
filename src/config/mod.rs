use std::collections::HashMap;
use std::fmt;
use std::net::Ipv4Addr;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

pub mod persistence;
pub mod user;
pub mod validation;

pub use persistence::*;
pub use user::*;
pub use validation::*;

pub const CURRENT_CONFIG_VERSION: u32 = 2;
pub const DEFAULT_IFACE: &str = "rvpn0";
pub const DEFAULT_CGROUP: &str = "rusty-vpnclient";
pub const DEFAULT_TABLE: u32 = 220;
pub const DEFAULT_FWMARK: u32 = 0x5650;
pub const DEFAULT_RULE_PRIO: u32 = 100;
pub const DEFAULT_MTU: u16 = 1354;
pub const DEFAULT_WG_MTU: u16 = 1420;
pub const DEFAULT_SOCKET_PATH: &str = "/run/rusty-vpnclient/control.sock";

fn redact_opt(val: &Option<String>) -> Option<&'static str> {
    val.as_ref().map(|_| "[REDACTED]")
}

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

impl fmt::Display for VpnProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardProfileConfig {
    pub address: Option<String>,
    pub peer_public_key: Option<String>,
    pub allowed_ips: Vec<String>,
    pub dns_servers: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    #[serde(skip_serializing)]
    pub private_key: Option<String>,
    #[serde(skip_serializing)]
    pub preshared_key: Option<String>,
}

impl fmt::Debug for WireGuardProfileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireGuardProfileConfig")
            .field("address", &self.address)
            .field("peer_public_key", &self.peer_public_key)
            .field("allowed_ips", &self.allowed_ips)
            .field("dns_servers", &self.dns_servers)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("private_key", &redact_opt(&self.private_key))
            .field("preshared_key", &redact_opt(&self.preshared_key))
            .finish()
    }
}

impl Zeroize for WireGuardProfileConfig {
    fn zeroize(&mut self) {
        if let Some(ref mut k) = self.private_key {
            k.zeroize();
        }
        if let Some(ref mut k) = self.preshared_key {
            k.zeroize();
        }
    }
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

impl fmt::Display for DnsCaptureMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    #[serde(default)]
    pub provider: VpnProvider,
    pub host: Option<String>,
    pub port: u16,
    pub username: Option<String>,
    #[serde(skip_serializing)]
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
    #[serde(default)]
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

impl fmt::Debug for ProfileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileConfig")
            .field("provider", &self.provider)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &redact_opt(&self.password))
            .field("realm", &self.realm)
            .field("trusted_cert", &self.trusted_cert)
            .field("insecure", &self.insecure)
            .field("wireguard", &self.wireguard)
            .field("iface", &self.iface)
            .field("cgroup", &self.cgroup)
            .field("table", &self.table)
            .field("fwmark", &self.fwmark)
            .field("rule_prio", &self.rule_prio)
            .field("dns_capture", &self.dns_capture)
            .field("dns_fallback_on_nxdomain", &self.dns_fallback_on_nxdomain)
            .field("bypass_tailscale", &self.bypass_tailscale)
            .field("route_all_host", &self.route_all_host)
            .field("split_tunnel", &self.split_tunnel)
            .field("extra_routes", &self.extra_routes)
            .field("mapped_cidrs", &self.mapped_cidrs)
            .field("allow_ipv6", &self.allow_ipv6)
            .field("mtu", &self.mtu)
            .field("socket_path", &self.socket_path)
            .field("auto_reconnect", &self.auto_reconnect)
            .finish()
    }
}

impl Zeroize for ProfileConfig {
    fn zeroize(&mut self) {
        if let Some(ref mut p) = self.password {
            p.zeroize();
        }
        self.wireguard.zeroize();
    }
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
            dns_fallback_on_nxdomain: false,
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

impl ProfileConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(ref host) = self.host {
            if !host.is_empty() {
                validate_host_str(host)?;
            }
        }
        if self.port == 0 {
            bail!("invalid port 0: expected 1..=65535");
        }
        validate_socket_path(&self.socket_path)?;
        validate_iface_name(&self.iface)?;
        validate_cgroup_name(&self.cgroup)?;
        if let Some(ref cert) = self.trusted_cert {
            normalize_cert_fingerprint(cert)?;
        }
        validate_routing_table(self.table)?;
        validate_fwmark(self.fwmark)?;
        if self.rule_prio == 0 || self.rule_prio > MAX_RULE_PRIO {
            bail!(
                "invalid rule_prio {}: expected 1..={MAX_RULE_PRIO} (rule_prio + 1 must precede Linux `main` table rule at priority 32766)",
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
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
    fn test_profile_debug_redacts_secrets() {
        let mut prof = ProfileConfig {
            password: Some("top-secret-pw".into()),
            wireguard: WireGuardProfileConfig {
                private_key: Some("wg-secret-priv".into()),
                preshared_key: Some("wg-secret-psk".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let dbg = format!("{prof:?}");
        assert!(!dbg.contains("top-secret-pw"));
        assert!(!dbg.contains("wg-secret-priv"));
        assert!(!dbg.contains("wg-secret-psk"));
        assert!(dbg.contains("[REDACTED]"));

        prof.zeroize();
        assert_eq!(prof.password.as_deref(), Some(""));
        assert_eq!(prof.wireguard.private_key.as_deref(), Some(""));
        assert_eq!(prof.wireguard.preshared_key.as_deref(), Some(""));

        let empty_prof = ProfileConfig::default();
        assert!(format!("{empty_prof:?}").contains("password: None"));

        // Direct TOML/JSON serialization must never emit plaintext secrets.
        let populated = ProfileConfig {
            password: Some("direct-ser-pw".into()),
            wireguard: WireGuardProfileConfig {
                private_key: Some("direct-ser-priv".into()),
                preshared_key: Some("direct-ser-psk".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let toml_out = toml::to_string(&populated).unwrap();
        assert!(!toml_out.contains("direct-ser-pw"));
        assert!(!toml_out.contains("direct-ser-priv"));
        assert!(!toml_out.contains("direct-ser-psk"));
        let json_out = serde_json::to_string(&populated).unwrap();
        assert!(!json_out.contains("direct-ser-pw"));
        assert!(!json_out.contains("direct-ser-priv"));
        assert!(!json_out.contains("direct-ser-psk"));
    }

    #[test]
    fn test_load_and_select_profile_defaults() {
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
        assert!(!prof.dns_fallback_on_nxdomain);
        assert!(prof.split_tunnel);
        assert!(prof.validate().is_ok());

        let toml_fb = r#"
[profiles.split]
host = "vpn.corp.example"
dns_fallback_on_nxdomain = true
"#;
        let cfg_fb: AppConfig = toml::from_str(toml_fb).unwrap();
        let prof_fb = select_profile(&cfg_fb, Some("split")).unwrap();
        assert!(prof_fb.dns_fallback_on_nxdomain);
    }

    #[test]
    fn test_profile_validate_hardened_fields() {
        let mut prof = ProfileConfig {
            port: 0,
            ..Default::default()
        };
        assert!(prof.validate().is_err());

        prof.port = 443;
        prof.host = Some("vpn.example.com\r\nInjected: 1".into());
        assert!(prof.validate().is_err());

        prof.host = Some("vpn.example.com".into());
        prof.socket_path = "relative/control.sock".into();
        assert!(prof.validate().is_err());

        prof.socket_path = "/run/../tmp/control.sock".into();
        assert!(prof.validate().is_err());

        prof.socket_path = DEFAULT_SOCKET_PATH.to_string();
        prof.rule_prio = 0;
        assert!(prof.validate().is_err());
        prof.rule_prio = 32765;
        assert!(prof.validate().is_err());
        prof.rule_prio = 32766;
        assert!(prof.validate().is_err());
        prof.rule_prio = 32764;
        assert!(prof.validate().is_ok());
        assert!(prof.bypass_tailscale);
        assert!(!prof.dns_fallback_on_nxdomain);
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
    fn test_cidr_and_save_strips_all_secrets() {
        let dir =
            std::env::temp_dir().join(format!("rusty-vpnclient-cfg-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");

        let valid_b64 = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let wg_priv_b64 = base64::engine::general_purpose::STANDARD.encode([13u8; 32]);
        let wg_psk_b64 = base64::engine::general_purpose::STANDARD.encode([29u8; 32]);

        let prof = ProfileConfig {
            provider: VpnProvider::Fortinet,
            host: Some("vpn.example.org".into()),
            port: 10443,
            username: Some("alice".into()),
            password: Some("super-secret-should-not-hit-disk".into()),
            ..Default::default()
        };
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

        let toml_all = r#"
[profiles.work]
host = "vpn.example.com"
route_all_host = true
"#;
        let cfg_all: AppConfig = toml::from_str(toml_all).unwrap();
        assert!(cfg_all.profiles["work"].route_all_host);

        let _ = fs::remove_dir_all(&dir);
    }
}
