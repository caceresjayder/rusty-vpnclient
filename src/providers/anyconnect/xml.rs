use anyhow::{bail, Context, Result};
use quick_xml::events::Event;
use quick_xml::Reader;

use crate::providers::http_util::{decode_xml_general_ref, xml_escape};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormField {
    pub name: String,
    pub field_type: String,
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct ConfigAuthResponse {
    pub auth_type: String,
    pub session_token: Option<String>,
    pub message: Option<String>,
    pub error: Option<String>,
    pub fields: Vec<FormField>,
    pub opaque_inner: Option<String>,
}

impl ConfigAuthResponse {
    pub fn has_username_and_password(&self) -> bool {
        let has_pw = self.fields.iter().any(|f| f.field_type == "password");
        let has_user = self
            .fields
            .iter()
            .any(|f| f.field_type == "text" || f.name.eq_ignore_ascii_case("username"));
        has_pw && has_user
    }

    pub fn challenge_field_name(&self) -> Option<&str> {
        self.fields
            .iter()
            .find(|f| {
                f.field_type != "hidden" && f.field_type != "submit" && f.field_type != "select"
            })
            .map(|f| f.name.as_str())
    }
}

/// Validates an XML element tag name or attribute key (ASCII subset of XML Name).
pub fn is_valid_xml_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_' || first == b':') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

pub fn build_init_xml(group: Option<&str>) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\">\n\
           <version who=\"vpn\">4.10.07061</version>\n\
           <device-id>linux-64</device-id>\n\
           <group-access>/</group-access>\n",
    );
    if let Some(g) = group.map(str::trim).filter(|s| !s.is_empty()) {
        xml.push_str(&format!(
            "  <group-select>{}</group-select>\n",
            xml_escape(g)
        ));
    }
    xml.push_str("</config-auth>\n");
    xml
}

pub fn build_auth_reply_xml(
    inputs: &[(&str, &str)],
    group: Option<&str>,
    opaque_inner: Option<&str>,
) -> Result<String> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <config-auth client=\"vpn\" type=\"auth-reply\" aggregate-auth-version=\"2\">\n\
           <version who=\"vpn\">4.10.07061</version>\n\
           <device-id>linux-64</device-id>\n",
    );
    if let Some(g) = group.map(str::trim).filter(|s| !s.is_empty()) {
        xml.push_str(&format!(
            "  <group-select>{}</group-select>\n",
            xml_escape(g)
        ));
    }
    if let Some(op) = opaque_inner.filter(|s| !s.trim().is_empty()) {
        xml.push_str(&format!("  <opaque is-for=\"sg\">{op}</opaque>\n"));
    }
    xml.push_str("  <auth>\n");
    for (k, v) in inputs {
        if !is_valid_xml_name(k) {
            bail!("AnyConnect auth-reply contains invalid XML field name '{k}'");
        }
        xml.push_str(&format!("    <{}>{}</{}>\n", k, xml_escape(v), k));
    }
    xml.push_str("  </auth>\n</config-auth>\n");
    Ok(xml)
}

pub fn parse_config_auth(xml: &str) -> Result<ConfigAuthResponse> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(false);

    let mut out = ConfigAuthResponse::default();
    let mut stack: Vec<String> = Vec::new();
    let mut in_form = false;
    let mut current_field: Option<FormField> = None;
    let mut opaque_buf = String::new();
    let mut in_opaque = false;
    let mut text_buf = String::new();
    let mut capture_first_message = false;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let mut attrs = Vec::new();
                for a in e.attributes() {
                    let a = a.context("invalid XML attribute")?;
                    let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .context("invalid attr value")?
                        .to_string();
                    attrs.push((k, v));
                }
                let get = |k: &str| {
                    attrs
                        .iter()
                        .find(|(ak, _)| ak == k)
                        .map(|(_, av)| av.clone())
                };

                if tag == "config-auth" {
                    if let Some(t) = get("type") {
                        out.auth_type = t;
                    }
                } else if tag == "form" {
                    in_form = true;
                } else if tag == "opaque" {
                    in_opaque = true;
                    opaque_buf.clear();
                } else if in_form && tag == "input" {
                    current_field = Some(FormField {
                        name: get("name").unwrap_or_default(),
                        field_type: get("type").unwrap_or_else(|| "text".to_string()),
                        label: get("label").unwrap_or_default(),
                        value: get("value").unwrap_or_default(),
                    });
                } else if in_opaque {
                    if !is_valid_xml_name(&tag) {
                        bail!("AnyConnect opaque XML contains invalid element name '{tag}'");
                    }
                    opaque_buf.push('<');
                    opaque_buf.push_str(&tag);
                    for (k, v) in &attrs {
                        if !is_valid_xml_name(k) {
                            bail!("AnyConnect opaque XML contains invalid attribute name '{k}'");
                        }
                        opaque_buf.push_str(&format!(" {k}=\"{}\"", xml_escape(v)));
                    }
                    opaque_buf.push('>');
                } else {
                    text_buf.clear();
                    capture_first_message = tag == "message" && out.message.is_none();
                }
                stack.push(tag);
            }
            Ok(Event::Empty(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                let mut attrs = Vec::new();
                for a in e.attributes() {
                    let a = a.context("invalid XML attribute")?;
                    let k = String::from_utf8_lossy(a.key.as_ref()).to_string();
                    let v = a
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                        .context("invalid attr value")?
                        .to_string();
                    attrs.push((k, v));
                }
                let get = |k: &str| {
                    attrs
                        .iter()
                        .find(|(ak, _)| ak == k)
                        .map(|(_, av)| av.clone())
                };
                if in_form && tag == "input" {
                    out.fields.push(FormField {
                        name: get("name").unwrap_or_default(),
                        field_type: get("type").unwrap_or_else(|| "text".to_string()),
                        label: get("label").unwrap_or_default(),
                        value: get("value").unwrap_or_default(),
                    });
                } else if in_opaque {
                    if !is_valid_xml_name(&tag) {
                        bail!("AnyConnect opaque XML contains invalid element name '{tag}'");
                    }
                    opaque_buf.push('<');
                    opaque_buf.push_str(&tag);
                    for (k, v) in &attrs {
                        if !is_valid_xml_name(k) {
                            bail!("AnyConnect opaque XML contains invalid attribute name '{k}'");
                        }
                        opaque_buf.push_str(&format!(" {k}=\"{}\"", xml_escape(v)));
                    }
                    opaque_buf.push_str("/>");
                }
            }
            Ok(Event::Text(ref e)) => {
                let text = e.xml10_content().context("invalid XML text")?.to_string();
                if in_opaque {
                    opaque_buf.push_str(&xml_escape(&text));
                } else {
                    text_buf.push_str(&text);
                }
            }
            Ok(Event::GeneralRef(ref e)) => {
                let resolved = decode_xml_general_ref(e);
                if in_opaque {
                    opaque_buf.push_str(&xml_escape(&resolved));
                } else {
                    text_buf.push_str(&resolved);
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if tag == "opaque" && in_opaque {
                    in_opaque = false;
                    if !opaque_buf.is_empty() {
                        out.opaque_inner = Some(std::mem::take(&mut opaque_buf));
                    }
                } else if in_opaque {
                    if !is_valid_xml_name(&tag) {
                        bail!("AnyConnect opaque XML contains invalid closing tag '{tag}'");
                    }
                    opaque_buf.push_str(&format!("</{tag}>"));
                } else {
                    let trimmed = text_buf.trim();
                    if !trimmed.is_empty() {
                        match tag.as_str() {
                            "session-token" => out.session_token = Some(trimmed.to_string()),
                            "message" if capture_first_message => {
                                out.message = Some(trimmed.to_string());
                            }
                            "error" => out.error = Some(trimmed.to_string()),
                            "label" if current_field.is_some() => {
                                if let Some(ref mut f) = current_field {
                                    f.label = trimmed.to_string();
                                }
                            }
                            _ => {}
                        }
                    }
                    text_buf.clear();
                    if tag == "message" {
                        capture_first_message = false;
                    } else if tag == "form" {
                        in_form = false;
                    } else if tag == "input" {
                        if let Some(f) = current_field.take() {
                            out.fields.push(f);
                        }
                    }
                }
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => bail!("AnyConnect XML parse error: {e}"),
            _ => {}
        }
        buf.clear();
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anyconnect_xml_init_challenge_and_complete() {
        let init = build_init_xml(Some("Employees"));
        assert!(init.contains("<group-select>Employees</group-select>"));

        let chal_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
  <opaque is-for="sg"><tunnel-group>Employees</tunnel-group></opaque>
  <auth id="main">
    <message>Enter OTP &amp; PIN:</message>
    <form method="post" action="/+webvpn+/index.html">
      <input type="text" name="answer" label="OTP:"/>
    </form>
  </auth>
</config-auth>"#;
        let parsed = parse_config_auth(chal_xml).unwrap();
        assert_eq!(parsed.auth_type, "auth-request");
        assert_eq!(parsed.message.as_deref(), Some("Enter OTP & PIN:"));
        assert_eq!(parsed.challenge_field_name(), Some("answer"));
        assert!(!parsed.has_username_and_password());
        assert!(parsed.opaque_inner.is_some());

        let complete_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete">
  <session-token>tok&amp;abc&#x2d;123</session-token>
</config-auth>"#;
        let comp = parse_config_auth(complete_xml).unwrap();
        assert_eq!(comp.auth_type, "complete");
        assert_eq!(comp.session_token.as_deref(), Some("tok&abc-123"));

        // Reject XML tag injection in field names
        assert!(build_auth_reply_xml(&[("a><evil", "x")], None, None).is_err());
        assert!(build_auth_reply_xml(&[("answer", "123")], None, None).is_ok());
    }
}
