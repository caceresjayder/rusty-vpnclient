use std::net::Ipv4Addr;

use anyhow::{bail, Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::providers::http_util::decode_xml_general_ref;
pub use crate::providers::{netmask_to_prefix, SplitTunnelRoute};

#[derive(Debug, Clone, Default)]
pub struct VpnXmlConfig {
    pub assigned_ip: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_domains: Vec<String>,
    pub split_dns_domains: Vec<String>,
    pub split_dns_servers: Vec<Ipv4Addr>,
    pub split_routes: Vec<SplitTunnelRoute>,
    pub session_timeout_secs: Option<u64>,
}

pub fn parse_vpn_xml(xml: &str) -> Result<VpnXmlConfig> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut cfg = VpnXmlConfig::default();
    let mut in_ipv4 = false;
    let mut in_split_tunnel = false;
    let mut in_route = false;
    let mut current_tag: Option<String> = None;
    let mut text_buf = String::new();
    let mut pending_dest: Option<String> = None;
    let mut pending_mask: Option<String> = None;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match name.as_str() {
                    "ipv4" => in_ipv4 = true,
                    "split-tunnel-info" => in_split_tunnel = true,
                    "route" if in_split_tunnel => {
                        in_route = true;
                        pending_dest = None;
                        pending_mask = None;
                    }
                    _ => {}
                }
                handle_element_attrs(e, in_ipv4, in_split_tunnel, &mut cfg)?;
                text_buf.clear();
                current_tag = Some(name);
            }
            Ok(Event::Empty(ref e)) => {
                handle_element_attrs(e, in_ipv4, in_split_tunnel, &mut cfg)?;
            }
            Ok(Event::Text(ref e)) => {
                if in_route {
                    let text = e.xml10_content().context("invalid XML text")?;
                    text_buf.push_str(&text);
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                if in_route {
                    text_buf.push_str(&decode_xml_general_ref(e));
                }
            }
            Ok(Event::End(ref e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if in_route {
                    let trimmed = text_buf.trim().to_string();
                    if !trimmed.is_empty() {
                        match current_tag.as_deref() {
                            Some("dest") => pending_dest = Some(trimmed),
                            Some("mask") => pending_mask = Some(trimmed),
                            _ => {}
                        }
                    }
                }
                text_buf.clear();
                match name.as_str() {
                    "ipv4" => in_ipv4 = false,
                    "split-tunnel-info" => in_split_tunnel = false,
                    "route" if in_route => {
                        in_route = false;
                        if let (Some(dest_s), Some(mask_s)) =
                            (pending_dest.take(), pending_mask.take())
                        {
                            add_route_from_strs(&dest_s, &mask_s, &mut cfg)?;
                        }
                    }
                    _ => {}
                }
                current_tag = None;
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!(
                "XML parse error at position {}: {e}",
                reader.error_position()
            ),
            _ => {}
        }
        buf.clear();
    }

    Ok(cfg)
}

fn handle_element_attrs(
    e: &quick_xml::events::BytesStart<'_>,
    in_ipv4: bool,
    in_split_tunnel: bool,
    cfg: &mut VpnXmlConfig,
) -> Result<()> {
    let name = String::from_utf8_lossy(e.name().as_ref()).to_string();
    let mut attrs = Vec::new();
    for a in e.attributes() {
        let a = a.context("invalid XML attribute")?;
        let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
        let v = a
            .normalized_value(quick_xml::XmlVersion::Implicit1_0)
            .context("invalid XML attr value")?
            .to_string();
        attrs.push((k, v));
    }

    let get = |key: &str| -> Option<&str> {
        attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };

    match name.as_str() {
        "assigned-addr" if in_ipv4 => {
            if let Some(ip_s) = get("ipv4") {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    cfg.assigned_ip = Some(ip);
                }
            }
        }
        "dns" if in_ipv4 => {
            if let Some(ip_s) = get("ip") {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    if !cfg.dns_servers.contains(&ip) {
                        cfg.dns_servers.push(ip);
                    }
                }
            }
            if let Some(dom) = get("domain") {
                let d = dom.trim();
                if !d.is_empty() && !cfg.dns_domains.iter().any(|x| x == d) {
                    cfg.dns_domains.push(d.to_string());
                }
            }
        }
        "split-dns" => {
            if let Some(domains) = get("domains") {
                for dom in domains.split([',', ';', ' ']) {
                    let d = dom.trim();
                    if !d.is_empty() && !cfg.split_dns_domains.iter().any(|x| x == d) {
                        cfg.split_dns_domains.push(d.to_string());
                    }
                }
            }
            for key in ["dnsserver1", "dnsserver2"] {
                if let Some(ip_s) = get(key) {
                    if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                        if !cfg.split_dns_servers.contains(&ip) {
                            cfg.split_dns_servers.push(ip);
                        }
                    }
                }
            }
        }
        "addr" if in_split_tunnel => {
            if let (Some(ip_s), Some(mask_s)) = (get("ip"), get("mask")) {
                add_route_from_strs(ip_s, mask_s, cfg)?;
            }
        }
        "auth-ses" => {
            if let Some(t) = get("tun-user-ses-timeout") {
                if let Ok(secs) = t.parse::<u64>() {
                    cfg.session_timeout_secs = Some(secs);
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn add_route_from_strs(ip_s: &str, mask_s: &str, cfg: &mut VpnXmlConfig) -> Result<()> {
    let route = SplitTunnelRoute::from_ip_mask(ip_s, mask_s)?;
    if route.prefix > 0 && !cfg.split_routes.contains(&route) {
        cfg.split_routes.push(route);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_fortisslvpn_xml_both_route_formats() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<sslvpn-tunnel ver="2" dtls="1" patch="1">
  <ipv4>
    <assigned-addr ipv4="10.212.134.200"/>
    <dns ip="172.16.1.38"/>
    <dns ip="172.16.1.20"/>
    <dns domain="corp.internal"/>
  </ipv4>
  <split-dns domains="corp.internal,dev.internal" dnsserver1="172.16.1.38" dnsserver2="172.16.1.20"/>
  <auth-ses check-src-ip="1" tun-connect-without-reauth="1" tun-user-ses-timeout="240"/>
  <split-tunnel-info>
    <addr ip="10.20.0.0" mask="255.255.0.0"/>
    <route>
      <dest>192.168.10.0</dest>
      <mask>255.255.255.0</mask>
    </route>
  </split-tunnel-info>
</sslvpn-tunnel>"#;

        let parsed = parse_vpn_xml(xml).unwrap();
        assert_eq!(parsed.assigned_ip, Some(Ipv4Addr::new(10, 212, 134, 200)));
        assert_eq!(
            parsed.dns_servers,
            vec![Ipv4Addr::new(172, 16, 1, 38), Ipv4Addr::new(172, 16, 1, 20)]
        );
        assert_eq!(parsed.dns_domains, vec!["corp.internal"]);
        assert_eq!(
            parsed.split_dns_domains,
            vec!["corp.internal", "dev.internal"]
        );
        assert_eq!(parsed.session_timeout_secs, Some(240));
        assert_eq!(
            parsed.split_routes,
            vec![
                SplitTunnelRoute {
                    network: Ipv4Addr::new(10, 20, 0, 0),
                    prefix: 16
                },
                SplitTunnelRoute {
                    network: Ipv4Addr::new(192, 168, 10, 0),
                    prefix: 24
                },
            ]
        );
    }

    #[test]
    fn test_netmask_to_prefix_rejects_non_contiguous() {
        assert_eq!(
            netmask_to_prefix(Ipv4Addr::new(255, 255, 240, 0)).unwrap(),
            20
        );
        assert_eq!(netmask_to_prefix(Ipv4Addr::new(0, 0, 0, 0)).unwrap(), 0);
        assert!(netmask_to_prefix(Ipv4Addr::new(255, 0, 255, 0)).is_err());
    }
}
