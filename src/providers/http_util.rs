use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::config::validate_http_header_value;
use crate::providers::tls::{
    connect_tls_addr_with_timeouts, connect_tunnel_tls_addr_marked, TlsVerifyMode,
};

pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_UPGRADE_HEADER_BYTES: usize = 32 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
const MAX_CHUNK_BUF_BYTES: usize = MAX_HTTP_BODY_BYTES + 64 * 1024;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn set_cookies(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (name, val) in &self.headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                if let Some(first_part) = val.split(';').next() {
                    if let Some((ck, cv)) = first_part.split_once('=') {
                        out.push((ck.trim().to_string(), cv.trim().to_string()));
                    }
                }
            }
        }
        out
    }

    pub fn header(&self, target: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, target: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

pub fn merge_cookies(jar: &mut Vec<(String, String)>, incoming: Vec<(String, String)>) {
    for (k, v) in incoming {
        if let Some(existing) = jar.iter_mut().find(|(ek, _)| ek == &k) {
            existing.1 = v;
        } else {
            jar.push((k, v));
        }
    }
}

pub fn build_cookie_header(cookies: &[(String, String)]) -> String {
    cookies
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Percent-encodes a string for `application/x-www-form-urlencoded` (RFC 3986 unreserved preserved).
pub fn percent_encode_form(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            b' ' => out.push('+'),
            b => {
                out.push('%');
                out.push(hex_nibble(b >> 4));
                out.push(hex_nibble(b & 0x0f));
            }
        }
    }
    out
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

pub fn decode_xml_general_ref(e: &quick_xml::events::BytesRef<'_>) -> String {
    if let Ok(Some(ch)) = e.resolve_char_ref() {
        return ch.to_string();
    }
    match e.decode().map(|s| s.into_owned()).as_deref() {
        Ok("amp") => "&".to_string(),
        Ok("lt") => "<".to_string(),
        Ok("gt") => ">".to_string(),
        Ok("quot") => "\"".to_string(),
        Ok("apos") => "'".to_string(),
        Ok(other) => format!("&{other};"),
        Err(_) => String::new(),
    }
}

/// Validates an HTTP token (RFC 9110 tchar) used for methods and header names.
fn validate_http_token(val: &str, field: &str) -> Result<()> {
    validate_http_header_value(val, field)?;
    if val.is_empty() {
        bail!("invalid {field}: cannot be empty");
    }
    if !val.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    }) {
        bail!("invalid {field}: contains disallowed HTTP token characters");
    }
    Ok(())
}

/// Validates all request-line and header fields before building raw HTTP/1.1 requests.
pub fn validate_http_request_parts(
    method: &str,
    path: &str,
    host_header: &str,
    user_agent: &str,
    cookie_header: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<()> {
    validate_http_token(method, "HTTP method")?;
    validate_http_header_value(path, "HTTP request path")?;
    if path.is_empty()
        || !path.starts_with('/')
        || path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        bail!("invalid HTTP request path: must start with '/' and contain no whitespace or control characters");
    }
    validate_http_header_value(host_header, "Host header")?;
    if host_header.is_empty() {
        bail!("invalid Host header: cannot be empty");
    }
    validate_http_header_value(user_agent, "User-Agent header")?;
    if let Some(c) = cookie_header {
        validate_http_header_value(c, "Cookie header")?;
    }
    if let Some(ct) = content_type {
        validate_http_header_value(ct, "Content-Type header")?;
    }
    for (k, v) in extra_headers {
        validate_http_token(k, "HTTP header name")?;
        validate_http_header_value(v, k)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct HttpEndpoint<'a> {
    pub tls_mode: &'a TlsVerifyMode,
    pub resolved_addr: SocketAddr,
    pub host: &'a str,
    pub host_header: &'a str,
    pub bypass_mark: Option<u32>,
    pub user_agent: &'a str,
}

#[allow(clippy::too_many_arguments)]
fn format_http_request(
    ep: &HttpEndpoint<'_>,
    method: &str,
    path: &str,
    cookie_header: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
    connection_close: bool,
) -> Result<String> {
    validate_http_request_parts(
        method,
        path,
        ep.host_header,
        ep.user_agent,
        cookie_header,
        content_type,
        extra_headers,
    )?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\n",
        ep.host_header, ep.user_agent
    );
    if connection_close {
        req.push_str("Accept: */*\r\nConnection: close\r\n");
    }
    if let Some(c) = cookie_header {
        if !c.is_empty() {
            req.push_str(&format!("Cookie: {c}\r\n"));
        }
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        let ct = content_type.unwrap_or("application/x-www-form-urlencoded");
        req.push_str(&format!("Content-Type: {ct}\r\n"));
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        req.push_str("\r\n");
        req.push_str(b);
    } else {
        req.push_str("\r\n");
    }
    Ok(req)
}

#[allow(clippy::too_many_arguments)]
pub async fn send_http_request(
    ep: &HttpEndpoint<'_>,
    method: &str,
    path: &str,
    cookie_header: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
    read_timeout: Duration,
) -> Result<HttpResponse> {
    send_http_request_with_connect_timeout(
        ep,
        method,
        path,
        cookie_header,
        content_type,
        extra_headers,
        body,
        Duration::from_secs(15),
        read_timeout,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn send_http_logout_request(
    ep: &HttpEndpoint<'_>,
    method: &str,
    path: &str,
    cookie_header: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse> {
    let dur = Duration::from_secs(2);
    tokio::time::timeout(
        dur,
        send_http_request_with_connect_timeout(
            ep,
            method,
            path,
            cookie_header,
            content_type,
            extra_headers,
            body,
            dur,
            dur,
        ),
    )
    .await
    .context("VPN logout request timed out after 2s")?
}

#[allow(clippy::too_many_arguments)]
pub async fn send_http_request_with_connect_timeout(
    ep: &HttpEndpoint<'_>,
    method: &str,
    path: &str,
    cookie_header: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<HttpResponse> {
    let req = format_http_request(
        ep,
        method,
        path,
        cookie_header,
        content_type,
        extra_headers,
        body,
        true,
    )?;

    let mut stream = connect_tls_addr_with_timeouts(
        ep.resolved_addr,
        ep.host,
        ep.tls_mode,
        ep.bypass_mark,
        connect_timeout,
        connect_timeout,
        false,
    )
    .await?;

    stream
        .write_all(req.as_bytes())
        .await
        .context("failed writing HTTP request to VPN gateway")?;
    stream.flush().await.ok();

    tokio::time::timeout(read_timeout, read_http_response(&mut stream))
        .await
        .context("timed out waiting for VPN gateway HTTP response")?
}

/// Validates and sends a raw HTTP/1.1 tunnel upgrade request over a keepalive-configured TLS stream,
/// returning the live stream ready for protocol-specific header/preamble/frame handling.
pub async fn send_http_upgrade_request(
    ep: &HttpEndpoint<'_>,
    method: &str,
    path: &str,
    cookie_header: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Result<TlsStream<TcpStream>> {
    let req = format_http_request(
        ep,
        method,
        path,
        cookie_header,
        None,
        extra_headers,
        None,
        false,
    )?;

    let mut stream =
        connect_tunnel_tls_addr_marked(ep.resolved_addr, ep.host, ep.tls_mode, ep.bypass_mark)
            .await?;

    stream
        .write_all(req.as_bytes())
        .await
        .with_context(|| format!("failed sending tunnel upgrade request {method} {path}"))?;
    stream.flush().await.ok();
    Ok(stream)
}

pub async fn read_http_response(stream: &mut TlsStream<TcpStream>) -> Result<HttpResponse> {
    read_http_response_from(stream).await
}

pub async fn read_http_response_from<R: AsyncRead + Unpin>(stream: &mut R) -> Result<HttpResponse> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let mut scan_from = 0usize;
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) => bail!("unexpected EOF before HTTP response headers completed"),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(rel) = find_header_end(&buf[scan_from..]) {
                    break scan_from + rel;
                }
                if buf.len() > MAX_HTTP_HEADER_BYTES {
                    bail!("HTTP response headers exceeded 64 KiB");
                }
                scan_from = buf.len().saturating_sub(3);
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                if let Some(rel) = find_header_end(&buf[scan_from..]) {
                    break scan_from + rel;
                }
                bail!("TLS unexpected EOF before HTTP headers completed");
            }
            Err(e) => return Err(e).context("error reading HTTP response headers"),
        }
    };

    let (status, headers) = parse_http_header_block(&buf[..header_end])?;
    let mut body_buf = buf[header_end + 4..].to_vec();

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length = if is_chunked {
        None
    } else {
        parse_content_length(&headers)?
    };

    let body = if is_chunked {
        read_chunked_body_from(stream, body_buf).await?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            bail!(
                "HTTP response Content-Length {len} exceeds {} byte limit",
                MAX_HTTP_BODY_BYTES
            );
        }
        while body_buf.len() < len {
            let remaining = len - body_buf.len();
            let read_cap = remaining.min(tmp.len());
            match stream.read(&mut tmp[..read_cap]).await {
                Ok(0) => break,
                Ok(n) => body_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("error reading HTTP body"),
            }
        }
        body_buf.truncate(len);
        body_buf
    } else {
        if body_buf.len() > MAX_HTTP_BODY_BYTES {
            bail!("HTTP response body exceeded 2 MiB limit");
        }
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    let next_len = body_buf
                        .len()
                        .checked_add(n)
                        .context("HTTP response body length overflow")?;
                    if next_len > MAX_HTTP_BODY_BYTES {
                        bail!("HTTP response body exceeded 2 MiB limit");
                    }
                    body_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("error reading HTTP EOF body"),
            }
        }
        body_buf
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn parse_http_header_block(header_bytes: &[u8]) -> Result<(u16, Vec<(String, String)>)> {
    let header_str = String::from_utf8_lossy(header_bytes);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("malformed HTTP status line: '{status_line}'"))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((status, headers))
}

fn parse_content_length(headers: &[(String, String)]) -> Result<Option<usize>> {
    let mut parsed: Option<usize> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let val = v
                .trim()
                .parse::<usize>()
                .with_context(|| format!("invalid Content-Length header '{v}'"))?;
            if let Some(prev) = parsed {
                if prev != val {
                    bail!("conflicting Content-Length headers ({prev} vs {val})");
                }
            }
            parsed = Some(val);
        }
    }
    Ok(parsed)
}

/// Reads HTTP response headers using buffered reads, returning any bytes read past `\r\n\r\n`
/// so callers preserve pipelined binary tunnel frames (CSTP / F5 / GP).
pub async fn read_http_upgrade_headers(
    stream: &mut TlsStream<TcpStream>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    read_http_upgrade_headers_from(stream).await
}

pub async fn read_http_upgrade_headers_from<R: AsyncRead + Unpin>(
    stream: &mut R,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let mut scan_from = 0usize;
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) => bail!("unexpected EOF before tunnel HTTP headers completed"),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(rel) = find_header_end(&buf[scan_from..]) {
                    break scan_from + rel;
                }
                if buf.len() > MAX_UPGRADE_HEADER_BYTES {
                    bail!("tunnel HTTP response headers exceeded 32 KiB");
                }
                scan_from = buf.len().saturating_sub(3);
            }
            Err(e) => return Err(e).context("error reading tunnel HTTP response headers"),
        }
    };

    let (status, headers) = parse_http_header_block(&buf[..header_end])?;
    let leftover = buf[header_end + 4..].to_vec();
    Ok((status, headers, leftover))
}

async fn read_chunked_body_from<R: AsyncRead + Unpin>(
    stream: &mut R,
    mut raw: Vec<u8>,
) -> Result<Vec<u8>> {
    if raw.len() > MAX_CHUNK_BUF_BYTES {
        bail!("chunked HTTP buffer exceeded size limit");
    }
    let mut tmp = [0u8; 2048];
    let mut decoded = Vec::new();

    loop {
        let mut scan_from = 0usize;
        let line_end = loop {
            if let Some(rel) = find_crlf(&raw[scan_from..]) {
                break scan_from + rel;
            }
            if raw.len() > MAX_CHUNK_LINE_BYTES {
                bail!("HTTP chunk size line exceeded {MAX_CHUNK_LINE_BYTES} bytes");
            }
            scan_from = raw.len().saturating_sub(1);
            match stream.read(&mut tmp).await {
                Ok(0) => return Ok(decoded),
                Ok(n) => {
                    let next_raw = raw
                        .len()
                        .checked_add(n)
                        .context("HTTP chunk buffer length overflow")?;
                    if next_raw > MAX_CHUNK_BUF_BYTES {
                        bail!("chunked HTTP buffer exceeded size limit");
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(decoded),
                Err(e) => return Err(e).context("error reading chunk size"),
            }
        };

        let size_line = String::from_utf8_lossy(&raw[..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid HTTP chunk size '{size_hex}'");
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid HTTP chunk size '{size_hex}'"))?;
        raw.drain(..line_end + 2);

        if chunk_len == 0 {
            break;
        }
        if chunk_len > MAX_HTTP_BODY_BYTES {
            bail!(
                "HTTP chunk size {chunk_len} exceeds {} byte limit",
                MAX_HTTP_BODY_BYTES
            );
        }
        let next_decoded = decoded
            .len()
            .checked_add(chunk_len)
            .context("chunked HTTP body length overflow")?;
        if next_decoded > MAX_HTTP_BODY_BYTES {
            bail!(
                "chunked HTTP response body exceeded {} byte limit",
                MAX_HTTP_BODY_BYTES
            );
        }
        let needed_with_crlf = chunk_len
            .checked_add(2)
            .context("HTTP chunk frame length overflow")?;

        let mut eof_after_payload = false;
        while raw.len() < needed_with_crlf {
            let remaining = needed_with_crlf - raw.len();
            let read_cap = remaining.min(tmp.len());
            match stream.read(&mut tmp[..read_cap]).await {
                Ok(0) => bail!("unexpected EOF inside HTTP chunk"),
                Ok(n) => {
                    let next_raw = raw
                        .len()
                        .checked_add(n)
                        .context("HTTP chunk buffer length overflow")?;
                    if next_raw > MAX_CHUNK_BUF_BYTES {
                        bail!("chunked HTTP buffer exceeded size limit");
                    }
                    raw.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    if raw.len() >= chunk_len {
                        eof_after_payload = true;
                        break;
                    }
                    bail!("TLS unexpected EOF inside HTTP chunk");
                }
                Err(e) => return Err(e).context("error reading HTTP chunk data"),
            }
        }

        decoded.extend_from_slice(&raw[..chunk_len]);
        if raw.len() >= needed_with_crlf {
            if &raw[chunk_len..needed_with_crlf] != b"\r\n" {
                bail!("malformed HTTP chunk terminator (expected CRLF)");
            }
            raw.drain(..needed_with_crlf);
        } else if eof_after_payload {
            raw.clear();
            break;
        }
    }

    Ok(decoded)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn test_percent_encode_and_xml_escape() {
        assert_eq!(
            percent_encode_form("p@ss&w+o=r%d 1!"),
            "p%40ss%26w%2Bo%3Dr%25d+1%21"
        );
        assert_eq!(
            xml_escape("<user&\"name'>"),
            "&lt;user&amp;&quot;name&apos;&gt;"
        );
    }

    #[test]
    fn test_validate_http_request_parts_rejects_crlf_and_nul() {
        assert!(validate_http_request_parts(
            "GET",
            "/remote/login?a=1",
            "vpn.example.com",
            "Agent/1.0",
            Some("SVPNCOOKIE=abc"),
            Some("application/xml"),
            &[("X-Test", "value")],
        )
        .is_ok());

        assert!(validate_http_request_parts(
            "GET\r\nX: 1",
            "/",
            "h",
            "ua",
            None,
            None,
            &[],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/ok\r\nInjected: 1",
            "h",
            "ua",
            None,
            None,
            &[],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/",
            "evil.com\r\nX: 1",
            "ua",
            None,
            None,
            &[],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/",
            "h",
            "ua\nX: 1",
            None,
            None,
            &[],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/",
            "h",
            "ua",
            Some("webvpn=tok\r\nEvil: 1"),
            None,
            &[],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/",
            "h",
            "ua",
            Some("webvpn=tok\0"),
            None,
            &[],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/",
            "h",
            "ua",
            None,
            None,
            &[("X-Bad\r\nName", "v")],
        )
        .is_err());
        assert!(validate_http_request_parts(
            "GET",
            "/",
            "h",
            "ua",
            None,
            None,
            &[("X-Ok", "v\nInjected")],
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_read_http_response_caps_content_length_and_chunked_overflow() {
        // Oversized Content-Length rejected
        let (mut c, mut s) = duplex(1024);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\n\r\n")
            .await
            .unwrap();
        s.shutdown().await.unwrap();
        let err = read_http_response_from(&mut c).await.unwrap_err();
        assert!(format!("{err:#}").contains("exceeds"));

        // Conflicting Content-Length rejected
        let (mut c2, mut s2) = duplex(1024);
        s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello")
            .await
            .unwrap();
        s2.shutdown().await.unwrap();
        assert!(read_http_response_from(&mut c2).await.is_err());

        // Huge hex chunk size (would overflow cursor + chunk_len + 2) rejected
        let (mut c3, mut s3) = duplex(1024);
        s3.write_all(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
        )
        .await
        .unwrap();
        s3.shutdown().await.unwrap();
        let err3 = read_http_response_from(&mut c3).await.unwrap_err();
        assert!(
            format!("{err3:#}").contains("exceeds") || format!("{err3:#}").contains("invalid"),
            "unexpected err: {err3:#}"
        );

        // Multi-chunk body exceeding 2 MiB rejected
        let (mut c4, mut s4) = duplex(65536);
        let chunk_data = vec![b'a'; 1024 * 1024 + 1];
        let writer = tokio::spawn(async move {
            let _ = s4
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            for _ in 0..2 {
                let hdr = format!("{:x}\r\n", chunk_data.len());
                if s4.write_all(hdr.as_bytes()).await.is_err() {
                    break;
                }
                if s4.write_all(&chunk_data).await.is_err() {
                    break;
                }
                if s4.write_all(b"\r\n").await.is_err() {
                    break;
                }
            }
            let _ = s4.write_all(b"0\r\n\r\n").await;
        });
        let err4 = read_http_response_from(&mut c4).await.unwrap_err();
        assert!(format!("{err4:#}").contains("exceeded"));
        writer.abort();
    }

    #[tokio::test]
    async fn test_read_http_upgrade_headers_preserves_leftover_bytes() {
        let (mut c, mut s) = duplex(1024);
        s.write_all(b"HTTP/1.1 200 OK\r\nX-Test: yes\r\n\r\nSTF\x01payload")
            .await
            .unwrap();
        let (status, hdrs, leftover) = read_http_upgrade_headers_from(&mut c).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(hdrs, vec![("X-Test".to_string(), "yes".to_string())]);
        assert_eq!(leftover, b"STF\x01payload");
    }
}
