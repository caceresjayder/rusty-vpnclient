use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use zeroize::{Zeroize, Zeroizing};

use crate::config::validate_http_header_value;
use crate::providers::fortinet::xml::{parse_vpn_xml, VpnXmlConfig};
pub use crate::providers::http_util::percent_encode_form;
use crate::providers::http_util::{
    build_cookie_header, merge_cookies, send_http_logout_request, send_http_request,
    send_http_upgrade_request, HttpEndpoint,
};

pub const USER_AGENT: &str = "Mozilla/5.0 SV1";

#[derive(Clone)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    pub realm: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("realm", &self.realm)
            .finish()
    }
}

impl Zeroize for Credentials {
    fn zeroize(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for Credentials {
    fn drop(&mut self) {
        self.zeroize();
    }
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
    pub cookie_jar: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub enum LoginOutcome {
    Authenticated(String),
    Challenge(OtpChallenge),
}

pub fn build_login_step1_body(creds: &Credentials) -> Zeroizing<String> {
    let realm = creds.realm.as_deref().unwrap_or("");
    Zeroizing::new(format!(
        "ajax=1&username={}&realm={}&credential={}",
        percent_encode_form(&creds.username),
        percent_encode_form(realm),
        percent_encode_form(&creds.password),
    ))
}

pub fn build_login_step2_body(
    creds: &Credentials,
    chal: &OtpChallenge,
    code: &str,
) -> Zeroizing<String> {
    let realm = creds.realm.as_deref().unwrap_or("");
    // Keep `magic` as the final parameter for FortiGate push/token workflows
    Zeroizing::new(format!(
        "ajax=1&username={}&realm={}&reqid={}&polid={}&grp={}&portal={}&peer=&code={}&code2=&magic={}",
        percent_encode_form(&creds.username),
        percent_encode_form(realm),
        percent_encode_form(&chal.reqid),
        percent_encode_form(&chal.polid),
        percent_encode_form(&chal.grp),
        percent_encode_form(&chal.portal),
        percent_encode_form(code.trim()),
        percent_encode_form(&chal.magic),
    ))
}

fn is_known_logincheck_key(k: &str) -> bool {
    matches!(
        k,
        "ret"
            | "reqid"
            | "polid"
            | "grp"
            | "portal"
            | "magic"
            | "tokeninfo"
            | "chal_msg"
            | "msg"
            | "err"
            | "redir"
            | "status"
            | "err_code"
            | "peer"
            | "realm"
            | "url"
            | "error"
            | "reason"
            | "saml"
            | "sid"
            | "fgt_auth"
            | "redir_url"
            | "groups"
    )
}

fn is_free_text_logincheck_key(k: &str) -> bool {
    matches!(k, "msg" | "chal_msg" | "err" | "error" | "reason")
}

/// Parses FortiGate `/remote/logincheck` key=value pairs (`ret=...,reqid=...,magic=...`),
/// preserving commas and embedded `=` text inside free-text fields like `msg` and `chal_msg`.
pub fn parse_logincheck_fields(body: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for line in body.lines() {
        let mut current_key: Option<String> = None;
        for part in line.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let starts_new_field = if let Some((k_raw, v_raw)) = trimmed.split_once('=') {
                let k = k_raw.trim();
                let valid_ident = !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
                let accept = valid_ident
                    && match current_key.as_deref() {
                        Some(prev) if is_free_text_logincheck_key(prev) => {
                            is_known_logincheck_key(k)
                        }
                        _ => true,
                    };
                if accept {
                    Some((k.to_string(), v_raw.trim().to_string()))
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((k, v)) = starts_new_field {
                current_key = Some(k.clone());
                map.insert(k, v);
            } else if let Some(ref key) = current_key {
                if let Some(existing) = map.get_mut(key) {
                    existing.push_str(", ");
                    existing.push_str(trimmed);
                }
            }
        }
    }
    map
}

fn extract_svpn_cookie(cookies: &[(String, String)]) -> Option<String> {
    let (_, val) = cookies.iter().rev().find(|(k, _)| k == "SVPNCOOKIE")?;
    let trimmed = val.trim();
    (!trimmed.is_empty()
        && trimmed != "\"\""
        && !trimmed.eq_ignore_ascii_case("null")
        && !trimmed.eq_ignore_ascii_case("deleted"))
    .then(|| val.clone())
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

pub async fn login_step1(ep: &HttpEndpoint<'_>, creds: &Credentials) -> Result<LoginOutcome> {
    let login_path = match creds.realm.as_deref().filter(|r| !r.is_empty()) {
        Some(r) => format!("/remote/login?realm={}", percent_encode_form(r)),
        None => "/remote/login".to_string(),
    };
    let mut cookie_jar = Vec::new();
    if let Ok(pre_resp) = send_http_request(
        ep,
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
        merge_cookies(&mut cookie_jar, pre_resp.set_cookies());
    }

    let cookie_hdr = build_cookie_header(&cookie_jar);
    let body = build_login_step1_body(creds);
    let resp = send_http_request(
        ep,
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
        validate_http_header_value(&svpn, "FortiGate SVPNCOOKIE")?;
        return Ok(LoginOutcome::Authenticated(svpn));
    }
    merge_cookies(&mut cookie_jar, resp_cookies);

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
            cookie_jar,
        }));
    }

    let err_detail = fields
        .get("msg")
        .or_else(|| fields.get("err"))
        .map(String::as_str)
        .unwrap_or("invalid credentials or portal denied tunnel login");
    bail!("FortiGate authentication rejected (ret={ret}): {err_detail}");
}

pub async fn login_step2_otp(
    ep: &HttpEndpoint<'_>,
    creds: &Credentials,
    chal: &OtpChallenge,
    code: &str,
) -> Result<String> {
    let cookie_hdr = build_cookie_header(&chal.cookie_jar);
    let cookie_opt = if cookie_hdr.is_empty() {
        None
    } else {
        Some(cookie_hdr.as_str())
    };
    let body = build_login_step2_body(creds, chal, code);
    let resp = send_http_request(
        ep,
        "POST",
        "/remote/logincheck",
        cookie_opt,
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
        validate_http_header_value(&svpn, "FortiGate SVPNCOOKIE")?;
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

pub async fn fetch_vpn_xml(ep: &HttpEndpoint<'_>, cookie: &str) -> Result<VpnXmlConfig> {
    let cookie_hdr = Zeroizing::new(format!("SVPNCOOKIE={cookie}"));
    let resp = send_http_request(
        ep,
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
    ep: &HttpEndpoint<'_>,
    cookie: &str,
) -> Result<TlsStream<TcpStream>> {
    validate_http_header_value(cookie, "FortiGate SVPNCOOKIE")?;
    let cookie_hdr = Zeroizing::new(format!("SVPNCOOKIE={cookie}"));
    send_http_upgrade_request(
        ep,
        "GET",
        "/remote/sslvpn-tunnel",
        Some(&cookie_hdr),
        &[
            ("Accept", "*/*"),
            ("Pragma", "no-cache"),
            ("Cache-Control", "no-store, no-cache, must-revalidate"),
        ],
    )
    .await
}

pub async fn logout(ep: &HttpEndpoint<'_>, cookie: &str) -> Result<()> {
    let cookie_hdr = Zeroizing::new(format!("SVPNCOOKIE={cookie}"));
    let _ = send_http_logout_request(
        ep,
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
    fn test_parse_logincheck_2fa_and_commas_in_messages() {
        let body = "ret=3,reqid=123456789,polid=1-3-0000abcd,grp=VPN_Default,portal=users,chal_msg=Enter OTP, or approve push (foo=bar),magic=3-0000abcd,tokeninfo=alice@corp.com";
        let fields = parse_logincheck_fields(body);
        assert_eq!(fields.get("ret").unwrap(), "3");
        assert_eq!(fields.get("reqid").unwrap(), "123456789");
        assert_eq!(
            fields.get("chal_msg").unwrap(),
            "Enter OTP, or approve push (foo=bar)"
        );
        assert!(!fields.contains_key("foo"));
        assert_eq!(fields.get("magic").unwrap(), "3-0000abcd");
        assert_eq!(fields.get("tokeninfo").unwrap(), "alice@corp.com");
    }

    #[test]
    fn test_step2_body_has_magic_last_and_creds_redacted() {
        let creds = Credentials {
            username: "alice".into(),
            password: "secret".into(),
            realm: Some("emp".into()),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("secret"));
        assert!(dbg.contains("[REDACTED]"));

        let chal = OtpChallenge {
            reqid: "123".into(),
            polid: "p1".into(),
            grp: "g1".into(),
            portal: "tun".into(),
            magic: "mag-999".into(),
            tokeninfo: "".into(),
            chal_msg: "".into(),
            cookie_jar: vec![],
        };
        let body = build_login_step2_body(&creds, &chal, "654321");
        assert!(body.ends_with("&magic=mag-999"));
        assert!(body.contains("&code=654321&"));
    }

    #[test]
    fn test_parse_logincheck_unknown_key_after_ret_preserves_ret() {
        let body = "ret=3,new_flag=1,reqid=99,chal_msg=Enter OTP, approve=yes,magic=3-abcd";
        let fields = parse_logincheck_fields(body);
        assert_eq!(fields.get("ret").unwrap(), "3");
        assert_eq!(fields.get("new_flag").unwrap(), "1");
        assert_eq!(fields.get("reqid").unwrap(), "99");
        assert_eq!(
            fields.get("chal_msg").unwrap(),
            "Enter OTP, approve=yes"
        );
        assert!(!fields.contains_key("approve"));
        assert_eq!(fields.get("magic").unwrap(), "3-abcd");
    }

    #[test]
    fn test_extract_svpn_cookie_ignores_empty_and_deleted() {
        let cookies = vec![
            ("SVPNCOOKIE".into(), "".into()),
            ("SVPNCOOKIE".into(), "deleted".into()),
            ("OTHER".into(), "foo".into()),
            ("SVPNCOOKIE".into(), "abc123token".into()),
        ];
        assert_eq!(
            extract_svpn_cookie(&cookies).as_deref(),
            Some("abc123token")
        );

        let only_deleted = vec![("SVPNCOOKIE".into(), "deleted".into())];
        assert_eq!(extract_svpn_cookie(&only_deleted), None);

        for clearing in ["", "\"\"", "null", "NULL", "deleted", "DELETED"] {
            let valid_then_cleared = vec![
                ("SVPNCOOKIE".into(), "abc123token".into()),
                ("SVPNCOOKIE".into(), clearing.into()),
            ];
            assert_eq!(
                extract_svpn_cookie(&valid_then_cleared),
                None,
                "expected SVPNCOOKIE cleared by {clearing:?} to be rejected"
            );
        }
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
