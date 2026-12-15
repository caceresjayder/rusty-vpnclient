use std::net::Ipv4Addr;

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use boringtun::x25519::{PublicKey, StaticSecret};

use crate::config::{
    parse_host_port, parse_ipv4_interface_addr, validate_base64_key32, validate_ipv4_cidr,
    ProfileConfig, VpnProvider, WireGuardProfileConfig, DEFAULT_WG_MTU,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWireGuardConf {
    pub private_key: String,
    pub address: String,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u16>,
    pub peer_public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

/// Derives the X25519 public key (Base64) from a Base64-encoded 32-byte WireGuard private key.
pub fn derive_public_key_b64(private_b64: &str) -> Result<String> {
    let bytes = validate_base64_key32(private_b64, "WireGuard private key")?;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(base64::engine::general_purpose::STANDARD.encode(public.as_bytes()))
}

/// Parses a standard `wg-quick` / `.conf` file (ProtonVPN, Mullvad, Surfshark, IVPN, custom).
pub fn parse_wireguard_conf(text: &str) -> Result<ParsedWireGuardConf> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    let mut section = Section::None;
    let mut peer_count = 0usize;

    let mut private_key: Option<String> = None;
    let mut addresses: Vec<String> = Vec::new();
    let mut dns_servers: Vec<String> = Vec::new();
    let mut mtu: Option<u16> = None;

    let mut peer_public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut endpoint: Option<(String, u16)> = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;

    for (line_no, raw_line) in text.lines().enumerate() {
        let stripped = raw_line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            let sec_name = stripped[1..stripped.len() - 1].trim().to_ascii_lowercase();
            match sec_name.as_str() {
                "interface" => section = Section::Interface,
                "peer" => {
                    peer_count += 1;
                    if peer_count > 1 {
                        bail!("multiple [Peer] sections are not supported in a single profile (line {})", line_no + 1);
                    }
                    section = Section::Peer;
                }
                other => bail!(
                    "unknown section '[{other}]' in WireGuard config (line {})",
                    line_no + 1
                ),
            }
            continue;
        }

        let Some((k_raw, v_raw)) = stripped.split_once('=') else {
            bail!(
                "malformed line {} in WireGuard config: '{stripped}'",
                line_no + 1
            );
        };
        let key = k_raw.trim().to_ascii_lowercase();
        let val = v_raw.trim();

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" => {
                    validate_base64_key32(val, "WireGuard PrivateKey")?;
                    private_key = Some(val.to_string());
                }
                "address" => {
                    for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Ok((ip, prefix)) = parse_ipv4_interface_addr(part) {
                            addresses.push(format!("{ip}/{prefix}"));
                        }
                    }
                }
                "dns" => {
                    for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Ok(ip) = part.parse::<Ipv4Addr>() {
                            let s = ip.to_string();
                            if !dns_servers.contains(&s) {
                                dns_servers.push(s);
                            }
                        }
                    }
                }
                "mtu" => {
                    let parsed: u16 = val
                        .parse()
                        .with_context(|| format!("invalid MTU '{val}' in WireGuard config"))?;
                    if !(576..=9000).contains(&parsed) {
                        bail!("WireGuard MTU {parsed} out of range (576..=9000)");
                    }
                    mtu = Some(parsed);
                }
                // Ignore wg-quick desktop hooks like ListenPort, PostUp, PostDown, Table
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" => {
                    validate_base64_key32(val, "WireGuard Peer PublicKey")?;
                    peer_public_key = Some(val.to_string());
                }
                "presharedkey" => {
                    if !val.is_empty() {
                        validate_base64_key32(val, "WireGuard PresharedKey")?;
                        preshared_key = Some(val.to_string());
                    }
                }
                "endpoint" => {
                    endpoint = Some(parse_host_port(val, 51820)?);
                }
                "allowedips" => {
                    for part in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Ok((net, prefix)) = validate_ipv4_cidr(part) {
                            let canonical = format!("{net}/{prefix}");
                            if !allowed_ips.contains(&canonical) {
                                allowed_ips.push(canonical);
                            }
                        }
                    }
                }
                "persistentkeepalive" => {
                    let secs: u16 = val.parse().with_context(|| {
                        format!("invalid PersistentKeepalive '{val}' in WireGuard config")
                    })?;
                    if secs > 0 {
                        persistent_keepalive = Some(secs);
                    }
                }
                _ => {}
            },
            Section::None => {
                bail!(
                    "key '{key}' appears before any [Interface] section (line {})",
                    line_no + 1
                );
            }
        }
    }

    let private_key =
        private_key.context("WireGuard config missing required [Interface] PrivateKey")?;
    let address = addresses
        .into_iter()
        .next()
        .context("WireGuard config missing an IPv4 [Interface] Address")?;
    let peer_public_key =
        peer_public_key.context("WireGuard config missing required [Peer] PublicKey")?;
    let (endpoint_host, endpoint_port) =
        endpoint.context("WireGuard config missing required [Peer] Endpoint")?;

    if allowed_ips.is_empty() {
        allowed_ips.push("0.0.0.0/0".to_string());
    }

    Ok(ParsedWireGuardConf {
        private_key,
        address,
        dns_servers,
        mtu,
        peer_public_key,
        preshared_key,
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive,
    })
}

/// Applies non-secret WireGuard settings from a parsed `.conf` onto `ProfileConfig`.
/// Secrets (`private_key`, `preshared_key`) remain in memory only unless saved into System Keyring.
pub fn apply_parsed_conf_to_profile(parsed: &ParsedWireGuardConf, profile: &mut ProfileConfig) {
    profile.provider = VpnProvider::WireGuard;
    profile.host = Some(parsed.endpoint_host.clone());
    profile.port = parsed.endpoint_port;
    profile.mtu = parsed.mtu.unwrap_or(DEFAULT_WG_MTU);
    profile.wireguard = WireGuardProfileConfig {
        address: Some(parsed.address.clone()),
        peer_public_key: Some(parsed.peer_public_key.clone()),
        allowed_ips: parsed.allowed_ips.clone(),
        dns_servers: parsed.dns_servers.clone(),
        persistent_keepalive: parsed.persistent_keepalive,
        private_key: None,
        preshared_key: None,
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_wireguard_conf_dual_stack_with_psk() {
        let priv_b64 = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let pub_b64 = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        let psk_b64 = base64::engine::general_purpose::STANDARD.encode([5u8; 32]);

        let conf = format!(
            r#"
# Mullvad / Proton style config
[Interface]
PrivateKey = {priv_b64}
Address = 10.66.12.34/32, fc00:bbbb:bbbb:bb01::1/128
DNS = 10.64.0.1, 2606:4700:4700::1111, 1.1.1.1
MTU = 1380

[Peer]
PublicKey = {pub_b64}
PresharedKey = {psk_b64}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.42:51820
PersistentKeepalive = 25
"#
        );

        let parsed = parse_wireguard_conf(&conf).unwrap();
        assert_eq!(parsed.private_key, priv_b64);
        assert_eq!(parsed.address, "10.66.12.34/32");
        assert_eq!(parsed.dns_servers, vec!["10.64.0.1", "1.1.1.1"]);
        assert_eq!(parsed.mtu, Some(1380));
        assert_eq!(parsed.peer_public_key, pub_b64);
        assert_eq!(parsed.preshared_key.as_deref(), Some(psk_b64.as_str()));
        assert_eq!(parsed.endpoint_host, "198.51.100.42");
        assert_eq!(parsed.endpoint_port, 51820);
        assert_eq!(parsed.allowed_ips, vec!["0.0.0.0/0"]);
        assert_eq!(parsed.persistent_keepalive, Some(25));

        let mut prof = ProfileConfig::default();
        apply_parsed_conf_to_profile(&parsed, &mut prof);
        assert_eq!(prof.provider, VpnProvider::WireGuard);
        assert_eq!(prof.host.as_deref(), Some("198.51.100.42"));
        assert_eq!(prof.port, 51820);
        assert_eq!(prof.mtu, 1380);
        assert!(prof.wireguard.private_key.is_none());
        assert!(prof.validate().is_ok());
    }

    #[test]
    fn test_derive_public_key_and_reject_invalid_conf() {
        let priv_b64 = base64::engine::general_purpose::STANDARD.encode([11u8; 32]);
        let pub_b64 = derive_public_key_b64(&priv_b64).unwrap();
        assert_eq!(validate_base64_key32(&pub_b64, "pub").unwrap().len(), 32);

        let bad_conf = "[Interface]\nPrivateKey = invalid\n";
        assert!(parse_wireguard_conf(bad_conf).is_err());

        let missing_endpoint = format!(
            "[Interface]\nPrivateKey = {priv_b64}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {pub_b64}\n"
        );
        assert!(parse_wireguard_conf(&missing_endpoint).is_err());
    }
}
