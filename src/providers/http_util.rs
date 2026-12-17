use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::providers::tls::{connect_tls_addr_with_timeouts, TlsVerifyMode};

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

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n",
        ep.host_header, ep.user_agent
    );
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

    stream
        .write_all(req.as_bytes())
        .await
        .context("failed writing HTTP request to VPN gateway")?;
    stream.flush().await.ok();

    tokio::time::timeout(read_timeout, read_http_response(&mut stream))
        .await
        .context("timed out waiting for VPN gateway HTTP response")?
}

pub async fn read_http_response(stream: &mut TlsStream<TcpStream>) -> Result<HttpResponse> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        match stream.read(&mut tmp).await {
            Ok(0) => bail!("unexpected EOF before HTTP response headers completed"),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > 64 * 1024 {
                    bail!("HTTP response headers exceeded 64 KiB");
                }
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                bail!("TLS unexpected EOF before HTTP headers completed");
            }
            Err(e) => return Err(e).context("error reading HTTP response headers"),
        }
    };

    let header_bytes = &buf[..header_end];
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

    let mut body_buf = buf[header_end + 4..].to_vec();

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());

    let body = if is_chunked {
        read_chunked_body(stream, body_buf).await?
    } else if let Some(len) = content_length {
        while body_buf.len() < len {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => body_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e).context("error reading HTTP body"),
            }
        }
        body_buf.truncate(len);
        body_buf
    } else {
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    body_buf.extend_from_slice(&tmp[..n]);
                    if body_buf.len() > 2 * 1024 * 1024 {
                        bail!("HTTP response body exceeded 2 MiB limit");
                    }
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

/// Reads HTTP response headers only without consuming stream bytes beyond header terminator,
/// leaving the remainder of `stream` ready for binary tunnel framing (CSTP / F5 / GP).
pub async fn read_http_upgrade_headers(
    stream: &mut TlsStream<TcpStream>,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte).await {
            Ok(0) => bail!("unexpected EOF before tunnel HTTP headers completed"),
            Ok(_) => {
                buf.push(byte[0]);
                if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
                    break;
                }
                if buf.len() > 32 * 1024 {
                    bail!("tunnel HTTP response headers exceeded 32 KiB");
                }
            }
            Err(e) => return Err(e).context("error reading tunnel HTTP response headers"),
        }
    }

    let header_str = String::from_utf8_lossy(&buf[..buf.len() - 4]);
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

    Ok((status, headers, Vec::new()))
}

async fn read_chunked_body(stream: &mut TlsStream<TcpStream>, mut raw: Vec<u8>) -> Result<Vec<u8>> {
    let mut tmp = [0u8; 2048];
    let mut decoded = Vec::new();
    let mut cursor = 0usize;

    loop {
        let line_end = loop {
            if let Some(rel) = find_crlf(&raw[cursor..]) {
                break cursor + rel;
            }
            match stream.read(&mut tmp).await {
                Ok(0) => return Ok(decoded),
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(decoded),
                Err(e) => return Err(e).context("error reading chunk size"),
            }
        };

        let size_line = String::from_utf8_lossy(&raw[cursor..line_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid HTTP chunk size '{size_hex}'"))?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            break;
        }

        while raw.len() < cursor + chunk_len + 2 {
            match stream.read(&mut tmp).await {
                Ok(0) => bail!("unexpected EOF inside HTTP chunk"),
                Ok(n) => raw.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => {
                    if raw.len() >= cursor + chunk_len {
                        break;
                    }
                    bail!("TLS unexpected EOF inside HTTP chunk");
                }
                Err(e) => return Err(e).context("error reading HTTP chunk data"),
            }
        }

        decoded.extend_from_slice(&raw[cursor..cursor + chunk_len]);
        cursor += chunk_len;
        if raw.get(cursor..cursor + 2) == Some(b"\r\n") {
            cursor += 2;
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
}
