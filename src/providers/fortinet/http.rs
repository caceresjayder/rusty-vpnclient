use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::providers::fortinet::xml::{parse_vpn_xml, VpnXmlConfig};
pub use crate::providers::http_util::percent_encode_form;
use crate::providers::http_util::{
    build_cookie_header, send_http_logout_request, send_http_request, HttpEndpoint,
};
use crate::providers::tls::{connect_tunnel_tls_addr_marked, TlsVerifyMode};

const USER_AGENT: &str = "Mozilla/5.0 SV1";

#[derive(Debug, Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub realm: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OtpChallenge {
    pub reqid: String,
    pub polid: String,
    pub grp: String,
    pub portal: String,
    pub magic: String,
    pub tokeninfo: String,
    pub chal_msg: String,
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Authenticated(String),
    Challenge(OtpChallenge),
}

pub fn build_login_step1_body(creds: &Credentials) -> String {
    let realm = creds.realm.as_deref().unwrap_or("");
    format!(
        "ajax=1&username={}&realm={}&credential={}",
        percent_encode_form(&creds.username),
        percent_encode_form(realm),
        percent_encode_form(&creds.password),
    )
}

pub fn build_login_step2_body(creds: &Credentials, chal: &OtpChallenge, code: &str) -> String {
    let realm = creds.realm.as_deref().unwrap_or("");
    // Keep `magic` as the final parameter for FortiGate push/token workflows
    format!(
        "ajax=1&username={}&realm={}&reqid={}&polid={}&grp={}&portal={}&peer=&code={}&code2=&magic={}",
        percent_encode_form(&creds.username),
        percent_encode_form(realm),
        percent_encode_form(&chal.reqid),
        percent_encode_form(&chal.polid),
        percent_encode_form(&chal.grp),
        percent_encode_form(&chal.portal),
        percent_encode_form(code.trim()),
        percent_encode_form(&chal.magic),
    )
}

/// Parses FortiGate `/remote/logincheck` key=value pairs (`ret=...,reqid=...,magic=...`).
pub fn parse_logincheck_fields(body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in body.lines() {
        for part in line.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn extract_svpn_cookie(cookies: &[(String, String)]) -> Option<String> {
    let mut found = None;
    for (k, v) in cookies {
        if k == "SVPNCOOKIE" && !v.is_empty() && v != "\"\"" && v != "null" {
            found = Some(v.clone());
        }
    }
    found
}

fn format_fortigate_http_error(stage: &str, status: u16, body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let fields = parse_logincheck_fields(&text);
    let detail: String = fields
        .get("msg")
        .or_else(|| fields.get("err"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(200).collect())
        .unwrap_or_default();

    match status {
        401 | 403 | 405 => {
            if detail.is_empty() {
                format!(
                    "FortiGate {stage} authentication rejected (HTTP {status}): invalid credentials, login denied, or account/IP temporarily blocked"
                )
            } else {
                format!("FortiGate {stage} authentication rejected (HTTP {status}): {detail}")
            }
        }
        429 => {
            if detail.is_empty() {
                format!("FortiGate {stage} authentication blocked / too many attempts (HTTP 429)")
            } else {
                format!(
                    "FortiGate {stage} authentication blocked / too many attempts (HTTP 429): {detail}"
                )
            }
        }
        400..=499 => {
            if detail.is_empty() {
                format!("FortiGate {stage} login rejected (HTTP {status})")
            } else {
                format!("FortiGate {stage} login rejected (HTTP {status}): {detail}")
            }
        }
        _ => format!("FortiGate {stage} server error (HTTP {status})"),
    }
}

pub async fn login_step1(
    tls_mode: &TlsVerifyMode,
    resolved_addr: SocketAddr,
    host: &str,
    host_header: &str,
    creds: &Credentials,
    bypass_mark: Option<u32>,
) -> Result<LoginOutcome> {
    let ep = HttpEndpoint {
        tls_mode,
        resolved_addr,
        host,
        host_header,
        bypass_mark,
        user_agent: USER_AGENT,
    };
    let login_path = match creds.realm.as_deref().filter(|r| !r.is_empty()) {
        Some(r) => format!("/remote/login?realm={}", percent_encode_form(r)),
        None => "/remote/login".to_string(),
    };
    let mut cookie_jar = Vec::new();
    if let Ok(pre_resp) = send_http_request(
        &ep,
        "GET",
        &login_path,
        None,
        None,
        &[],
        None,
        Duration::from_secs(15),
    )
    .await
    {
        cookie_jar.extend(pre_resp.set_cookies());
    }

    let cookie_hdr = build_cookie_header(&cookie_jar);
    let body = build_login_step1_body(creds);
    let resp = send_http_request(
        &ep,
        "POST",
        "/remote/logincheck",
        Some(&cookie_hdr),
        Some("application/x-www-form-urlencoded"),
        &[],
        Some(&body),
        Duration::from_secs(20),
    )
    .await?;

    if resp.status >= 400 {
        bail!(
            "{}",
            format_fortigate_http_error("login", resp.status, &resp.body)
        );
    }

    let resp_cookies = resp.set_cookies();
    if let Some(svpn) = extract_svpn_cookie(&resp_cookies) {
        return Ok(LoginOutcome::Authenticated(svpn));
    }

    let text = String::from_utf8_lossy(&resp.body);
    let fields = parse_logincheck_fields(&text);

    let ret = fields.get("ret").map(String::as_str).unwrap_or("");
    let has_challenge = matches!(ret, "2" | "3" | "4" | "6")
        || fields.contains_key("reqid")
        || fields.contains_key("tokeninfo")
        || fields.contains_key("magic");

    if has_challenge && ret != "0" {
        return Ok(LoginOutcome::Challenge(OtpChallenge {
            reqid: fields.get("reqid").cloned().unwrap_or_default(),
            polid: fields.get("polid").cloned().unwrap_or_default(),
            grp: fields.get("grp").cloned().unwrap_or_default(),
            portal: fields.get("portal").cloned().unwrap_or_default(),
            magic: fields.get("magic").cloned().unwrap_or_default(),
            tokeninfo: fields.get("tokeninfo").cloned().unwrap_or_default(),
            chal_msg: fields.get("chal_msg").cloned().unwrap_or_default(),
        }));
    }

    let err_detail = fields
        .get("msg")
        .or_else(|| fields.get("err"))
        .map(String::as_str)
        .unwrap_or("invalid credentials or portal denied tunnel login");
    bail!("FortiGate authentication rejected (ret={ret}): {err_detail}");
}

#[allow(clippy::too_many_arguments)]
pub async fn login_step2_otp(
    tls_mode: &TlsVerifyMode,
    resolved_addr: SocketAddr,
    host: &str,
    host_header: &str,
    creds: &Credentials,
    chal: &OtpChallenge,
    code: &str,
    bypass_mark: Option<u32>,
) -> Result<String> {
    let ep = HttpEndpoint {
        tls_mode,
        resolved_addr,
        host,
        host_header,
        bypass_mark,
        user_agent: USER_AGENT,
    };
    let body = build_login_step2_body(creds, chal, code);
    let resp = send_http_request(
        &ep,
        "POST",
        "/remote/logincheck",
        None,
        Some("application/x-www-form-urlencoded"),
        &[],
        Some(&body),
        Duration::from_secs(90),
    )
    .await?;

    if resp.status >= 400 {
        bail!(
            "{}",
            format_fortigate_http_error("2FA", resp.status, &resp.body)
        );
    }

    let resp_cookies = resp.set_cookies();
    if let Some(svpn) = extract_svpn_cookie(&resp_cookies) {
        return Ok(svpn);
    }

    let text = String::from_utf8_lossy(&resp.body);
    let fields = parse_logincheck_fields(&text);
    let ret = fields.get("ret").map(String::as_str).unwrap_or("");
    let err_detail = fields
        .get("msg")
        .or_else(|| fields.get("err"))
        .map(String::as_str)
        .unwrap_or("2FA code rejected or push timed out");
    bail!("FortiGate 2FA failed (ret={ret}): {err_detail}");
}

pub async fn fetch_vpn_xml(
    tls_mode: &TlsVerifyMode,
    resolved_addr: SocketAddr,
    host: &str,
    host_header: &str,
    cookie: &str,
    bypass_mark: Option<u32>,
) -> Result<VpnXmlConfig> {
    let ep = HttpEndpoint {
        tls_mode,
        resolved_addr,
        host,
        host_header,
        bypass_mark,
        user_agent: USER_AGENT,
    };
    let cookie_hdr = format!("SVPNCOOKIE={cookie}");
    let resp = send_http_request(
        &ep,
        "GET",
        "/remote/fortisslvpn_xml",
        Some(&cookie_hdr),
        None,
        &[],
        None,
        Duration::from_secs(15),
    )
    .await?;

    if resp.status == 302 || resp.status == 401 || resp.status == 403 {
        let loc = resp.header("location").unwrap_or("");
        bail!(
            "FortiGate rejected /remote/fortisslvpn_xml (HTTP {}, location={loc}); session invalid or tunnel mode disabled",
            resp.status
        );
    }
    if resp.status >= 400 {
        bail!(
            "FortiGate /remote/fortisslvpn_xml returned HTTP {}",
            resp.status
        );
    }

    let xml_str = String::from_utf8_lossy(&resp.body);
    parse_vpn_xml(&xml_str)
}

pub async fn open_tunnel_stream(
    tls_mode: &TlsVerifyMode,
    resolved_addr: SocketAddr,
    host: &str,
    host_header: &str,
    cookie: &str,
    bypass_mark: Option<u32>,
) -> Result<TlsStream<TcpStream>> {
    let mut stream =
        connect_tunnel_tls_addr_marked(resolved_addr, host, tls_mode, bypass_mark).await?;
    let req = format!(
        "GET /remote/sslvpn-tunnel HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: {USER_AGENT}\r\n\
         Accept: */*\r\n\
         Pragma: no-cache\r\n\
         Cache-Control: no-store, no-cache, must-revalidate\r\n\
         Cookie: SVPNCOOKIE={cookie}\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .context("failed sending /remote/sslvpn-tunnel upgrade request")?;
    stream.flush().await.ok();
    Ok(stream)
}

pub async fn logout(
    tls_mode: &TlsVerifyMode,
    resolved_addr: SocketAddr,
    host: &str,
    host_header: &str,
    cookie: &str,
    bypass_mark: Option<u32>,
) -> Result<()> {
    let ep = HttpEndpoint {
        tls_mode,
        resolved_addr,
        host,
        host_header,
        bypass_mark,
        user_agent: USER_AGENT,
    };
    let cookie_hdr = format!("SVPNCOOKIE={cookie}");
    let _ = send_http_logout_request(
        &ep,
        "GET",
        "/remote/logout",
        Some(&cookie_hdr),
        None,
        &[],
        None,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_percent_encode_form_special_chars() {
        assert_eq!(
            percent_encode_form("p@ss&w+o=r%d 1!"),
            "p%40ss%26w%2Bo%3Dr%25d+1%21"
        );
    }

    #[test]
    fn test_parse_logincheck_2fa_response() {
        let body = "ret=3,reqid=123456789,polid=1-3-0000abcd,grp=VPN_Default,portal=users,magic=3-0000abcd,tokeninfo=alice@corp.com,chal_msg=Enter OTP";
        let fields = parse_logincheck_fields(body);
        assert_eq!(fields.get("ret").unwrap(), "3");
        assert_eq!(fields.get("reqid").unwrap(), "123456789");
        assert_eq!(fields.get("magic").unwrap(), "3-0000abcd");
        assert_eq!(fields.get("tokeninfo").unwrap(), "alice@corp.com");
    }

    #[test]
    fn test_step2_body_has_magic_last() {
        let creds = Credentials {
            username: "alice".into(),
            password: "secret".into(),
            realm: Some("emp".into()),
        };
        let chal = OtpChallenge {
            reqid: "123".into(),
            polid: "p1".into(),
            grp: "g1".into(),
            portal: "tun".into(),
            magic: "mag-999".into(),
            tokeninfo: "".into(),
            chal_msg: "".into(),
        };
        let body = build_login_step2_body(&creds, &chal, "654321");
        assert!(body.ends_with("&magic=mag-999"));
        assert!(body.contains("&code=654321&"));
    }

    #[test]
    fn test_extract_svpn_cookie_ignores_empty() {
        let cookies = vec![
            ("SVPNCOOKIE".into(), "".into()),
            ("OTHER".into(), "foo".into()),
            ("SVPNCOOKIE".into(), "abc123token".into()),
        ];
        assert_eq!(
            extract_svpn_cookie(&cookies).as_deref(),
            Some("abc123token")
        );
    }

    #[test]
    fn test_format_fortigate_http_error() {
        let m405_body = format_fortigate_http_error("login", 405, b"ret=0,msg=Permission denied");
        assert!(m405_body.contains("authentication rejected (HTTP 405)"));
        assert!(m405_body.contains("Permission denied"));

        let m405_empty = format_fortigate_http_error("login", 405, b"");
        assert!(m405_empty.contains("authentication rejected (HTTP 405)"));
        assert!(m405_empty.contains("temporarily blocked"));

        let m429 = format_fortigate_http_error("2FA", 429, b"");
        assert!(m429.contains("too many attempts (HTTP 429)"));

        let m401 = format_fortigate_http_error("login", 401, b"err=Invalid username or password");
        assert!(m401.contains("HTTP 401"));
        assert!(m401.contains("Invalid username or password"));

        let m503 = format_fortigate_http_error("login", 503, b"service unavailable");
        assert!(m503.contains("server error (HTTP 503)"));
    }
}
