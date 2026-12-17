use std::net::Ipv4Addr;

use anyhow::{bail, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::providers::http_util::decode_xml_general_ref;
use crate::providers::SplitTunnelRoute;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpLoginTokens {
    pub authcookie: String,
    pub portal: String,
    pub user: String,
    pub domain: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GpLoginOutcome {
    Authenticated(GpLoginTokens),
    Challenge { prompt: String, input_field: String },
}

#[derive(Debug, Clone, Default)]
pub struct GpConfig {
    pub assigned_ip: Option<Ipv4Addr>,
    pub gw_address: Option<Ipv4Addr>,
    pub mtu: Option<u16>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_suffix: Option<String>,
    pub split_routes: Vec<SplitTunnelRoute>,
}

pub fn parse_gp_portal_gateways(xml: &str) -> Vec<String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut out = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut buf = Vec::new();

    while let Ok(ev) = reader.read_event_into(&mut buf) {
        match ev {
            Event::Start(ref e) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "entry" && stack.iter().any(|s| s == "gateways") {
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == b"name" {
                            if let Ok(v) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                                let trimmed = v.trim().to_string();
                                if !trimmed.is_empty() && !out.contains(&trimmed) {
                                    out.push(trimmed);
                                }
                            }
                        }
                    }
                }
                stack.push(tag);
            }
            Event::Empty(ref e) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "entry" && stack.iter().any(|s| s == "gateways") {
                    for a in e.attributes().flatten() {
                        if a.key.as_ref() == b"name" {
                            if let Ok(v) = a.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
                                let trimmed = v.trim().to_string();
                                if !trimmed.is_empty() && !out.contains(&trimmed) {
                                    out.push(trimmed);
                                }
                            }
                        }
                    }
                }
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    out
}

pub fn parse_gp_login_response(xml: &str) -> Result<GpLoginOutcome> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut stack: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    let mut resp_status = String::new();
    let mut challenge_msg = String::new();
    let mut error_msg = String::new();
    let mut current_arg = String::new();
    let mut in_arg = false;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "argument" {
                    in_arg = true;
                    current_arg.clear();
                }
                stack.push(tag);
            }
            Ok(Event::Empty(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "argument" {
                    args.push(String::new());
                }
            }
            Ok(Event::Text(ref e)) => {
                let text = e.xml10_content().unwrap_or_default().to_string();
                if in_arg {
                    current_arg.push_str(&text);
                } else if let Some(top) = stack.last() {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        match top.as_str() {
                            "respStatus" => resp_status = trimmed.to_string(),
                            "challengeMsg" | "respMsg" => challenge_msg = trimmed.to_string(),
                            "error" => error_msg = trimmed.to_string(),
                            _ => {}
                        }
                    }
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                if in_arg {
                    current_arg.push_str(&decode_xml_general_ref(e));
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "argument" && in_arg {
                    in_arg = false;
                    args.push(current_arg.trim().to_string());
                    current_arg.clear();
                }
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("GlobalProtect XML parse error: {e}"),
            _ => {}
        }
        buf.clear();
    }

    if !error_msg.is_empty() {
        bail!("GlobalProtect authentication rejected: {error_msg}");
    }

    if resp_status.eq_ignore_ascii_case("Challenge")
        || (!challenge_msg.is_empty() && args.get(1).map(|s| s.is_empty()).unwrap_or(true))
    {
        return Ok(GpLoginOutcome::Challenge {
            prompt: if challenge_msg.is_empty() {
                "Enter 2FA/OTP code for GlobalProtect:".to_string()
            } else {
                challenge_msg
            },
            input_field: "inputStr".to_string(),
        });
    }

    if let Some(authcookie) = args.get(1).filter(|s| !s.is_empty()) {
        return Ok(GpLoginOutcome::Authenticated(GpLoginTokens {
            authcookie: authcookie.clone(),
            portal: args.get(3).cloned().unwrap_or_default(),
            user: args.get(4).cloned().unwrap_or_default(),
            domain: args
                .get(7)
                .filter(|s| s.as_str() != "(empty_domain)" && s.as_str() != "(empty-domain)")
                .cloned()
                .unwrap_or_default(),
        }));
    }

    if !challenge_msg.is_empty() {
        bail!("GlobalProtect login failed: {challenge_msg}");
    }
    bail!("GlobalProtect login response missing <jnlp> authcookie")
}

pub fn parse_gp_getconfig_xml(xml: &str) -> Result<GpConfig> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut cfg = GpConfig::default();
    let mut stack: Vec<String> = Vec::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                stack.push(String::from_utf8_lossy(e.name().as_ref()).to_string());
            }
            Ok(Event::Text(ref e)) => {
                let text = e.xml10_content().unwrap_or_default().trim().to_string();
                if text.is_empty() {
                    buf.clear();
                    continue;
                }
                let parent = stack.iter().rev().nth(1).map(String::as_str);
                let leaf = stack.last().map(String::as_str);
                match leaf {
                    Some("ip-address") => {
                        if let Ok(ip) = text.parse::<Ipv4Addr>() {
                            cfg.assigned_ip = Some(ip);
                        }
                    }
                    Some("gw-address") => {
                        if let Ok(ip) = text.parse::<Ipv4Addr>() {
                            cfg.gw_address = Some(ip);
                        }
                    }
                    Some("mtu") => {
                        if let Ok(m) = text.parse::<u16>() {
                            cfg.mtu = Some(m);
                        }
                    }
                    Some("member") if matches!(parent, Some("dns" | "dns-v4")) => {
                        if let Ok(ip) = text.parse::<Ipv4Addr>() {
                            if !ip.is_unspecified() && !cfg.dns_servers.contains(&ip) {
                                cfg.dns_servers.push(ip);
                            }
                        }
                    }
                    Some("member") if parent == Some("dns-suffix") => {
                        if cfg.dns_suffix.is_none() {
                            cfg.dns_suffix = Some(text);
                        }
                    }
                    Some("member") if parent == Some("access-routes") => {
                        if let Ok(r) = SplitTunnelRoute::from_cidr_str(&text) {
                            if r.prefix > 0 && !cfg.split_routes.contains(&r) {
                                cfg.split_routes.push(r);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(_)) => {
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("GlobalProtect getconfig XML error: {e}"),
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
    fn test_parse_gp_portal_login_and_getconfig() {
        let portal = r#"
<policy>
  <gateways>
    <external>
      <list>
        <entry name="gw-us.example.com"/>
        <entry name="gw-eu.example.com"/>
      </list>
    </external>
  </gateways>
</policy>"#;
        assert_eq!(
            parse_gp_portal_gateways(portal),
            vec!["gw-us.example.com", "gw-eu.example.com"]
        );

        let jnlp = r#"
<jnlp>
  <application-desc>
    <argument></argument>
    <argument>cookie-gp-999</argument>
    <argument></argument>
    <argument>corp-portal</argument>
    <argument>alice</argument>
    <argument></argument>
    <argument></argument>
    <argument>CORP</argument>
  </application-desc>
</jnlp>"#;
        match parse_gp_login_response(jnlp).unwrap() {
            GpLoginOutcome::Authenticated(t) => {
                assert_eq!(t.authcookie, "cookie-gp-999");
                assert_eq!(t.portal, "corp-portal");
                assert_eq!(t.user, "alice");
                assert_eq!(t.domain, "CORP");
            }
            other => panic!("expected Authenticated, got {other:?}"),
        }

        let cfg_xml = r#"
<response status="success">
  <ip-address>10.199.1.45</ip-address>
  <gw-address>10.199.1.1</gw-address>
  <mtu>1380</mtu>
  <dns><member>10.199.0.10</member></dns>
  <dns-suffix><member>corp.internal</member></dns-suffix>
  <access-routes><member>10.199.0.0/16</member></access-routes>
</response>"#;
        let cfg = parse_gp_getconfig_xml(cfg_xml).unwrap();
        assert_eq!(cfg.assigned_ip, Some(Ipv4Addr::new(10, 199, 1, 45)));
        assert_eq!(cfg.gw_address, Some(Ipv4Addr::new(10, 199, 1, 1)));
        assert_eq!(cfg.mtu, Some(1380));
        assert_eq!(cfg.dns_servers, vec![Ipv4Addr::new(10, 199, 0, 10)]);
        assert_eq!(cfg.dns_suffix.as_deref(), Some("corp.internal"));
        assert_eq!(
            cfg.split_routes,
            vec![SplitTunnelRoute {
                network: Ipv4Addr::new(10, 199, 0, 0),
                prefix: 16
            }]
        );
    }
}
