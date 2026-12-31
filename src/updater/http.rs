use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::providers::tls::{connect_tls_addr, TlsVerifyMode};
use crate::updater::CURRENT_VERSION;

pub const MAX_API_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 8;
const MAX_CHUNK_TRAILER_BYTES: usize = 16 * 1024;
const MAX_CHUNK_TRAILER_LINES: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedHttpsUrl {
    pub fn origin(&self) -> String {
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            format!("https://{host_disp}")
        } else {
            format!("https://{host_disp}:{}", self.port)
        }
    }

    pub(crate) fn host_header(&self) -> String {
        let host_disp = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host_disp
        } else {
            format!("{host_disp}:{}", self.port)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectPolicy {
    GithubOnly,
    #[cfg(test)]
    AllowExactOrigin {
        host: String,
        port: u16,
    },
}

impl RedirectPolicy {
    pub fn validate_url(&self, parsed: &ParsedHttpsUrl) -> Result<()> {
        match self {
            Self::GithubOnly => {
                if parsed.port != 443 {
                    bail!(
                        "refusing HTTPS port {} for host '{}' (only port 443 is allowed)",
                        parsed.port,
                        parsed.host
                    );
                }
                if !is_allowed_github_host(&parsed.host) {
                    bail!(
                        "refusing redirect or request to non-allowlisted host '{}'",
                        parsed.host
                    );
                }
                Ok(())
            }
            #[cfg(test)]
            Self::AllowExactOrigin { host, port } => {
                if parsed.host.eq_ignore_ascii_case(host) && parsed.port == *port {
                    Ok(())
                } else {
                    bail!(
                        "refusing redirect to unpermitted test origin {}:{}",
                        parsed.host,
                        parsed.port
                    );
                }
            }
        }
    }

    fn allows_private_ips(&self) -> bool {
        match self {
            Self::GithubOnly => false,
            #[cfg(test)]
            Self::AllowExactOrigin { .. } => true,
        }
    }
}

/// Returns `true` only for exact allowlisted GitHub release/API/CDN hostnames (never IP literals
/// or wildcard `*.githubusercontent.com` subdomains such as `raw.` or `gist.`).
pub fn is_allowed_github_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok() {
        return false;
    }
    matches!(
        lower.as_str(),
        "github.com"
            | "api.github.com"
            | "objects.githubusercontent.com"
            | "release-assets.githubusercontent.com"
    )
}

/// Returns `true` for loopback, private, link-local, unspecified, multicast, CGNAT, reserved, or
/// documentation IP addresses that updater connections must never reach.
pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_this_network = o[0] == 0;
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            let is_ietf_protocol = o[0] == 192 && o[1] == 0 && o[2] == 0;
            let is_benchmark = o[0] == 198 && (o[1] == 18 || o[1] == 19);
            let is_reserved_high = o[0] >= 240;
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_this_network
                || is_cgnat
                || is_ietf_protocol
                || is_benchmark
                || is_reserved_high
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            let is_ula = (s[0] & 0xfe00) == 0xfc00;
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            let is_doc = s[0] == 0x2001 && s[1] == 0x0db8;
            let is_teredo = s[0] == 0x2001 && s[1] == 0x0000;
            let is_6to4 = s[0] == 0x2002;
            let is_nat64_well_known = s[0] == 0x0064
                && s[1] == 0xff9b
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0;
            let is_nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1;
            let is_discard = s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0;
            let is_v4_compat =
                s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_doc
                || is_teredo
                || is_6to4
                || is_nat64_well_known
                || is_nat64_local
                || is_discard
                || is_v4_compat
        }
    }
}

pub fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl> {
    if url.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("URL contains disallowed control, whitespace, or non-ASCII characters");
    }
    if url.len() < 8 || !url[..8].eq_ignore_ascii_case("https://") {
        bail!("refusing non-HTTPS URL '{url}'");
    }
    let rest = &url[8..];
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (a, tail) = rest.split_at(idx);
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (a, pq)
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        bail!("invalid HTTPS authority in URL '{url}'");
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip6, tail) = after_bracket
            .split_once(']')
            .with_context(|| format!("unclosed IPv6 host in URL '{url}'"))?;
        if ip6.is_empty() || ip6.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("invalid IPv6 host '{ip6}' in URL '{url}'");
        }
        let port = if let Some(port_s) = tail.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .with_context(|| format!("invalid port '{port_s}' in URL '{url}'"))?
        } else if tail.is_empty() {
            443
        } else {
            bail!("unexpected suffix '{tail}' after IPv6 host in URL '{url}'");
        };
        (ip6.to_ascii_lowercase(), port)
    } else if let Some((h, port_s)) = authority.rsplit_once(':') {
        let port = port_s
            .parse::<u16>()
            .with_context(|| format!("invalid port '{port_s}' in URL '{url}'"))?;
        if h.is_empty() {
            bail!("empty host in URL '{url}'");
        }
        (h.to_ascii_lowercase(), port)
    } else {
        (authority.to_ascii_lowercase(), 443)
    };

    if port == 0 {
        bail!("invalid TCP port 0 in URL '{url}'");
    }
    if !host.contains(':')
        && (host.starts_with('.')
            || host.ends_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
    {
        bail!("invalid host '{host}' in URL '{url}'");
    }

    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query,
    })
}

fn leading_url_scheme(loc: &str) -> Option<&str> {
    let end = loc.find([':', '/', '?', '#'])?;
    if loc.as_bytes().get(end) != Some(&b':') || end == 0 {
        return None;
    }
    let scheme = &loc[..end];
    let mut bytes = scheme.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        Some(scheme)
    } else {
        None
    }
}

pub fn resolve_redirect_url(base: &ParsedHttpsUrl, location: &str) -> Result<String> {
    resolve_redirect_url_with_policy(base, location, &RedirectPolicy::GithubOnly)
}

pub fn resolve_redirect_url_with_policy(
    base: &ParsedHttpsUrl,
    location: &str,
    policy: &RedirectPolicy,
) -> Result<String> {
    let loc = location.trim();
    if loc.is_empty() {
        bail!("empty HTTP redirect Location header");
    }
    if loc.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        bail!("redirect Location contains disallowed control, whitespace, or non-ASCII characters");
    }

    let candidate = if let Some(scheme) = leading_url_scheme(loc) {
        if scheme.eq_ignore_ascii_case("http") {
            bail!("refusing insecure HTTP downgrade redirect to '{loc}'");
        }
        if !scheme.eq_ignore_ascii_case("https") {
            bail!("refusing non-HTTPS redirect scheme '{scheme}' in '{loc}'");
        }
        let rest = loc
            .get(scheme.len()..)
            .filter(|r| r.starts_with("://"))
            .with_context(|| format!("malformed HTTPS redirect URL '{loc}'"))?;
        format!("https{rest}")
    } else if loc.starts_with("//") {
        format!("https:{loc}")
    } else if loc.starts_with('/') {
        format!("{}{loc}", base.origin())
    } else {
        let base_dir = base
            .path_and_query
            .split('?')
            .next()
            .unwrap_or("/")
            .rsplit_once('/')
            .map(|(d, _)| d)
            .unwrap_or("");
        format!("{}{base_dir}/{loc}", base.origin())
    };

    let parsed = parse_https_url(&candidate)?;
    policy.validate_url(&parsed)?;
    Ok(candidate)
}

pub fn validate_release_html_url(
    raw_url: &str,
    web_base: &str,
    repo: &str,
    policy: &RedirectPolicy,
) -> Result<String> {
    let parsed = parse_https_url(raw_url)?;
    policy.validate_url(&parsed)?;
    let web_parsed = parse_https_url(web_base)?;
    if parsed.host != web_parsed.host || parsed.port != web_parsed.port {
        bail!(
            "release URL host '{}:{}' does not match expected '{}:{}'",
            parsed.host,
            parsed.port,
            web_parsed.host,
            web_parsed.port
        );
    }
    let expected_prefix = format!("/{}/releases/", repo.trim_matches('/'));
    if !parsed.path_and_query.starts_with(&expected_prefix)
        || parsed.path_and_query.contains("..")
    {
        bail!(
            "release URL path '{}' does not start with '{expected_prefix}'",
            parsed.path_and_query
        );
    }
    Ok(format!("{}{}", parsed.origin(), parsed.path_and_query))
}

fn validate_extra_headers(extra_headers: &[(&str, &str)]) -> Result<()> {
    for (k, v) in extra_headers {
        if k.is_empty()
            || k.bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || b == b':')
        {
            bail!("invalid HTTP header name '{k}'");
        }
        if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            bail!("HTTP header '{k}' value contains disallowed control characters");
        }
    }
    Ok(())
}

async fn connect_https(
    host: &str,
    port: u16,
    tls_mode: &TlsVerifyMode,
    policy: &RedirectPolicy,
) -> Result<TlsStream<TcpStream>> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .with_context(|| format!("DNS lookup for {host}:{port} timed out"))?
    .with_context(|| format!("DNS lookup for {host}:{port} failed"))?
    .collect();

    if addrs.is_empty() {
        bail!("DNS lookup for {host}:{port} returned no addresses");
    }

    let allow_private = policy.allows_private_ips();
    let mut ordered: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    for addr in addrs.iter().copied().filter(|a| a.is_ipv4()) {
        if allow_private || !is_disallowed_ip(addr.ip()) {
            ordered.push(addr);
        }
    }
    for addr in addrs.into_iter().filter(|a| a.is_ipv6()) {
        if allow_private || !is_disallowed_ip(addr.ip()) {
            ordered.push(addr);
        }
    }

    if ordered.is_empty() {
        bail!("refusing connection to disallowed/private IP address for {host}:{port}");
    }

    let mut last_err = None;
    for addr in ordered.into_iter().take(4) {
        match connect_tls_addr(addr, host, tls_mode).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed connecting to {host}:{port}")))
}

#[derive(Debug)]
pub struct HttpsRawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

async fn send_https_once(
    parsed: &ParsedHttpsUrl,
    tls_mode: &TlsVerifyMode,
    extra_headers: &[(&str, &str)],
    policy: &RedirectPolicy,
) -> Result<(u16, Vec<(String, String)>, TlsStream<TcpStream>, Vec<u8>)> {
    policy.validate_url(parsed)?;
    validate_extra_headers(extra_headers)?;

    let mut stream = connect_https(&parsed.host, parsed.port, tls_mode, policy).await?;
    let ua = format!("rusty-vpnclient/{CURRENT_VERSION}");

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {ua}\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .with_context(|| format!("failed writing HTTPS GET to {}", parsed.host))?;
    stream.flush().await.ok();

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
            .await
            .context("timed out reading HTTPS response headers")?
            .context("error reading HTTPS response headers")?;
        if n == 0 {
            bail!("unexpected EOF before HTTPS response headers completed");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            bail!("HTTPS response headers exceeded 64 KiB");
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .with_context(|| format!("malformed HTTP status line '{status_line}'"))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let initial_body = buf[header_end + 4..].to_vec();
    Ok((status, headers, stream, initial_body))
}

pub fn header_value<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

pub(crate) fn is_chunked_encoding(headers: &[(String, String)]) -> Result<bool> {
    let mut found_chunked = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if v.trim().eq_ignore_ascii_case("chunked") {
                found_chunked = true;
            } else {
                bail!("unsupported Transfer-Encoding header '{v}' (only exact 'chunked' is allowed)");
            }
        } else if k.eq_ignore_ascii_case("content-encoding")
            && !v.trim().is_empty()
            && !v.trim().eq_ignore_ascii_case("identity")
        {
            bail!("unsupported Content-Encoding header '{v}' (only 'identity' is allowed)");
        }
    }
    Ok(found_chunked)
}

pub(crate) fn parse_content_length(headers: &[(String, String)]) -> Result<Option<usize>> {
    let mut found: Option<usize> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid Content-Length header '{v}'");
            }
            let n = trimmed
                .parse::<usize>()
                .with_context(|| format!("invalid Content-Length header '{v}'"))?;
            if let Some(prev) = found {
                if prev != n {
                    bail!("conflicting Content-Length headers ({prev} vs {n})");
                }
            }
            found = Some(n);
        }
    }
    Ok(found)
}

/// Parses a single HTTP chunk-size line, rejecting empty values, leading `+`/`-`, or non-hex bytes.
pub(crate) fn parse_chunk_size_line(line: &str) -> Result<usize> {
    let size_hex = line.split(';').next().unwrap_or("").trim();
    if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid HTTP chunk size '{size_hex}'");
    }
    usize::from_str_radix(size_hex, 16)
        .with_context(|| format!("invalid HTTP chunk size '{size_hex}'"))
}

async fn consume_chunk_trailers(
    stream: &mut TlsStream<TcpStream>,
    raw: &mut Vec<u8>,
    cursor: &mut usize,
    tmp: &mut [u8],
) -> Result<()> {
    let mut total_bytes = 0usize;
    let mut lines = 0usize;
    loop {
        let line_end = loop {
            if let Some(rel) = raw[*cursor..].windows(2).position(|w| w == b"\r\n") {
                break *cursor + rel;
            }
            let n = tokio::time::timeout(READ_TIMEOUT, stream.read(tmp))
                .await
                .context("timed out reading HTTP chunk trailers")?
                .context("error reading HTTP chunk trailers")?;
            if n == 0 {
                bail!("unexpected EOF reading HTTP chunk trailers");
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.len().saturating_sub(*cursor) > MAX_CHUNK_TRAILER_BYTES {
                bail!("HTTP chunk trailers exceeded {MAX_CHUNK_TRAILER_BYTES} bytes");
            }
        };

        let line_len = line_end - *cursor;
        if line_len == 0 {
            *cursor = line_end + 2;
            return Ok(());
        }
        lines += 1;
        total_bytes = total_bytes.saturating_add(line_len + 2);
        if lines > MAX_CHUNK_TRAILER_LINES || total_bytes > MAX_CHUNK_TRAILER_BYTES {
            bail!("HTTP chunk trailers exceeded allowed limit");
        }
        *cursor = line_end + 2;
        if *cursor > 4096 {
            raw.drain(..*cursor);
            *cursor = 0;
        }
    }
}

async fn read_body_to_sink<W: Write>(
    headers: &[(String, String)],
    mut stream: TlsStream<TcpStream>,
    initial: Vec<u8>,
    max_bytes: usize,
    sink: &mut W,
) -> Result<usize> {
    let chunked = is_chunked_encoding(headers)?;
    let content_length = if chunked {
        None
    } else {
        parse_content_length(headers)?
    };

    if let Some(len) = content_length {
        if len > max_bytes {
            bail!("HTTP response size ({len} bytes) exceeds limit ({max_bytes} bytes)");
        }
    }

    let mut tmp = [0u8; 8192];
    let mut written: usize = 0;

    if chunked {
        let mut raw = initial;
        let mut cursor = 0usize;
        loop {
            let line_end = loop {
                if let Some(rel) = raw[cursor..].windows(2).position(|w| w == b"\r\n") {
                    break cursor + rel;
                }
                let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .context("timed out reading HTTP chunk header")?
                    .context("error reading HTTP chunk header")?;
                if n == 0 {
                    bail!("unexpected EOF inside HTTP chunked header");
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw.len().saturating_sub(cursor) > 16 * 1024 {
                    bail!("HTTP chunk size line exceeded 16 KiB");
                }
            };

            let size_line = String::from_utf8_lossy(&raw[cursor..line_end]);
            let chunk_len = parse_chunk_size_line(&size_line)?;
            cursor = line_end + 2;

            if chunk_len == 0 {
                consume_chunk_trailers(&mut stream, &mut raw, &mut cursor, &mut tmp).await?;
                break;
            }
            if written.saturating_add(chunk_len) > max_bytes {
                bail!("chunked response exceeded maximum size ({max_bytes} bytes)");
            }

            // Drain what's already buffered in `raw` first
            let avail = raw.len().saturating_sub(cursor).min(chunk_len);
            if avail > 0 {
                sink.write_all(&raw[cursor..cursor + avail])?;
                written += avail;
                cursor += avail;
            }
            let mut remaining = chunk_len - avail;
            while remaining > 0 {
                let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .context("timed out reading HTTP chunk payload")?
                    .context("error reading HTTP chunk payload")?;
                if n == 0 {
                    bail!("unexpected EOF inside HTTP chunk payload ({remaining} bytes short)");
                }
                let take = n.min(remaining);
                sink.write_all(&tmp[..take])?;
                written += take;
                remaining -= take;
                if n > take {
                    raw.clear();
                    raw.extend_from_slice(&tmp[take..n]);
                    cursor = 0;
                    break;
                }
            }
            if raw.len() == cursor {
                raw.clear();
                cursor = 0;
            }

            // Expect trailing CRLF after chunk payload
            while raw.len().saturating_sub(cursor) < 2 {
                let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                    .await
                    .context("timed out reading HTTP chunk trailer")?
                    .context("error reading HTTP chunk trailer")?;
                if n == 0 {
                    bail!("unexpected EOF before trailing CRLF of HTTP chunk");
                }
                raw.extend_from_slice(&tmp[..n]);
            }
            if &raw[cursor..cursor + 2] != b"\r\n" {
                bail!("malformed HTTP chunk delimiter");
            }
            cursor += 2;
            if cursor > 4096 {
                raw.drain(..cursor);
                cursor = 0;
            }
        }
    } else if let Some(expected_len) = content_length {
        let initial_take = initial.len().min(expected_len);
        if initial_take > 0 {
            sink.write_all(&initial[..initial_take])?;
            written += initial_take;
        }
        while written < expected_len {
            let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp))
                .await
                .context("timed out reading HTTPS response body")?
                .context("error reading HTTPS response body")?;
            if n == 0 {
                bail!(
                    "truncated HTTPS download: received {written} of {expected_len} expected bytes"
                );
            }
            let take = n.min(expected_len - written);
            sink.write_all(&tmp[..take])?;
            written += take;
        }
    } else {
        if initial.len() > max_bytes {
            bail!("HTTP response exceeded maximum size ({max_bytes} bytes)");
        }
        if !initial.is_empty() {
            sink.write_all(&initial)?;
            written += initial.len();
        }
        loop {
            match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if written.saturating_add(n) > max_bytes {
                        bail!("HTTP response exceeded maximum size ({max_bytes} bytes)");
                    }
                    sink.write_all(&tmp[..n])?;
                    written += n;
                }
                Ok(Err(e)) => {
                    return Err(e)
                        .context("error reading HTTPS response body (possible TLS truncation)");
                }
                Err(_) => bail!("timed out reading HTTPS response body"),
            }
        }
    }

    sink.flush()?;
    Ok(written)
}

pub(crate) async fn https_get_bytes_with_policy(
    url: &str,
    tls_mode: &TlsVerifyMode,
    initial_headers: &[(&str, &str)],
    follow_redirects: bool,
    max_bytes: usize,
    policy: &RedirectPolicy,
) -> Result<HttpsRawResponse> {
    tokio::time::timeout(TOTAL_DOWNLOAD_TIMEOUT, async {
        let mut current_url = url.to_string();
        for hop in 0..=MAX_REDIRECTS {
            let parsed = parse_https_url(&current_url)?;
            let hdrs = if hop == 0 { initial_headers } else { &[] };
            let (status, headers, stream, initial_body) =
                send_https_once(&parsed, tls_mode, hdrs, policy).await?;

            if follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = header_value(&headers, "location")
                    .with_context(|| format!("HTTP {status} redirect without Location header"))?;
                current_url = resolve_redirect_url_with_policy(&parsed, loc, policy)?;
                continue;
            }

            let mut body = Vec::new();
            read_body_to_sink(&headers, stream, initial_body, max_bytes, &mut body).await?;
            return Ok(HttpsRawResponse {
                status,
                headers,
                body,
            });
        }
        bail!("too many HTTPS redirects (exceeded {MAX_REDIRECTS} hops)")
    })
    .await
    .context("HTTPS request timed out after 300s")?
}

#[cfg(test)]
pub(crate) async fn https_get_bytes(
    url: &str,
    tls_mode: &TlsVerifyMode,
    initial_headers: &[(&str, &str)],
    follow_redirects: bool,
    max_bytes: usize,
) -> Result<HttpsRawResponse> {
    https_get_bytes_with_policy(
        url,
        tls_mode,
        initial_headers,
        follow_redirects,
        max_bytes,
        &RedirectPolicy::GithubOnly,
    )
    .await
}

struct HashingFileWriter {
    file: File,
    hasher: Sha256,
}

impl Write for HashingFileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

pub(crate) async fn https_get_to_file_with_policy(
    url: &str,
    tls_mode: &TlsVerifyMode,
    dest_path: &Path,
    max_bytes: usize,
    policy: &RedirectPolicy,
) -> Result<(usize, String)> {
    tokio::time::timeout(TOTAL_DOWNLOAD_TIMEOUT, async {
        let mut current_url = url.to_string();
        for _hop in 0..=MAX_REDIRECTS {
            let parsed = parse_https_url(&current_url)?;
            let (status, headers, stream, initial_body) =
                send_https_once(&parsed, tls_mode, &[], policy).await?;

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = header_value(&headers, "location")
                    .with_context(|| format!("HTTP {status} redirect without Location header"))?;
                current_url = resolve_redirect_url_with_policy(&parsed, loc, policy)?;
                continue;
            }

            if !(200..300).contains(&status) {
                bail!("download from {current_url} failed with HTTP {status}");
            }

            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dest_path)
                .with_context(|| format!("failed creating staging file {}", dest_path.display()))?;
            let mut writer = HashingFileWriter {
                file,
                hasher: Sha256::new(),
            };
            let n =
                read_body_to_sink(&headers, stream, initial_body, max_bytes, &mut writer).await?;
            writer
                .file
                .sync_all()
                .with_context(|| format!("failed fsyncing staged download {}", dest_path.display()))?;
            let digest = hex::encode(writer.hasher.finalize());
            return Ok((n, digest));
        }
        bail!("too many HTTPS redirects (exceeded {MAX_REDIRECTS} hops)")
    })
    .await
    .context("download timed out after 300s")?
}
