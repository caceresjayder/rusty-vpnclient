use std::net::Ipv4Addr;

use anyhow::{bail, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::providers::http_util::decode_xml_general_ref;
use crate::providers::SplitTunnelRoute;

#[derive(Debug, Clone, Default)]
pub struct F5VpnConfig {
    pub assigned_ip: Option<Ipv4Addr>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_suffix: Option<String>,
    pub split_routes: Vec<SplitTunnelRoute>,
    pub hdlc_framing: bool,
    pub resource_name: Option<String>,
}

pub fn parse_f5_vpn_xml(xml: &str) -> Result<F5VpnConfig> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut cfg = F5VpnConfig::default();
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                text_buf.clear();
                stack.push(String::from_utf8_lossy(e.name().as_ref()).to_string());
            }
            Ok(Event::Text(ref e)) => {
                if let Ok(t) = e.xml10_content() {
                    text_buf.push_str(&t);
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                text_buf.push_str(&decode_xml_general_ref(e));
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let text = text_buf.trim().to_string();
                text_buf.clear();
                if !text.is_empty() {
                    match tag.as_str() {
                        "DNS" | "DNS_PRIMARY" | "DNS_SECONDARY" => {
                            for part in text
                                .split([',', ' ', ';'])
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if let Ok(ip) = part.parse::<Ipv4Addr>() {
                                    if !ip.is_unspecified()
                                        && !ip.is_loopback()
                                        && !cfg.dns_servers.contains(&ip)
                                    {
                                        cfg.dns_servers.push(ip);
                                    }
                                }
                            }
                        }
                        "DNSSuffix" => {
                            if cfg.dns_suffix.is_none() {
                                cfg.dns_suffix = Some(text);
                            }
                        }
                        "hdlc_framing" => {
                            let lower = text.to_ascii_lowercase();
                            cfg.hdlc_framing = matches!(lower.as_str(), "yes" | "1" | "true");
                        }
                        "client_IP" => {
                            if let Ok(ip) = text.parse::<Ipv4Addr>() {
                                cfg.assigned_ip = Some(ip);
                            }
                        }
                        "LAN" | "split_tunneling" => {
                            for token in text
                                .split([',', ' ', ';'])
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if let Some((ip_s, mask_s)) = token.split_once('/') {
                                    if let Ok(r) = SplitTunnelRoute::from_ip_mask(ip_s, mask_s) {
                                        if r.prefix > 0 && !cfg.split_routes.contains(&r) {
                                            cfg.split_routes.push(r);
                                        }
                                    }
                                } else if let Ok(r) = SplitTunnelRoute::from_cidr_str(token) {
                                    if r.prefix > 0 && !cfg.split_routes.contains(&r) {
                                        cfg.split_routes.push(r);
                                    }
                                }
                            }
                        }
                        "name"
                            if stack.iter().any(|s| s == "favorite")
                                && cfg.resource_name.is_none() =>
                        {
                            cfg.resource_name = Some(text);
                        }
                        _ => {}
                    }
                }
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("F5 XML parse error: {e}"),
            _ => {}
        }
        buf.clear();
    }

    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_f5_vpn_xml() {
        let xml = r#"
<favorites>
  <favorite>
    <name>/Common/corp&amp;na</name>
    <object>
      <DNS>10.1.1.10, 127.0.0.1, 10.1.1.11</DNS>
      <DNSSuffix>corp.internal</DNSSuffix>
      <hdlc_framing>no</hdlc_framing>
      <client_IP>10.90.0.50</client_IP>
      <LAN>10.90.0.0/255.255.0.0 192.168.40.0/24</LAN>
    </object>
  </favorite>
</favorites>"#;
        let parsed = parse_f5_vpn_xml(xml).unwrap();
        assert_eq!(parsed.resource_name.as_deref(), Some("/Common/corp&na"));
        assert_eq!(
            parsed.dns_servers,
            vec![Ipv4Addr::new(10, 1, 1, 10), Ipv4Addr::new(10, 1, 1, 11)]
        );
        assert_eq!(parsed.dns_suffix.as_deref(), Some("corp.internal"));
        assert!(!parsed.hdlc_framing);
        assert_eq!(parsed.assigned_ip, Some(Ipv4Addr::new(10, 90, 0, 50)));
        assert_eq!(parsed.split_routes.len(), 2);
    }
}
