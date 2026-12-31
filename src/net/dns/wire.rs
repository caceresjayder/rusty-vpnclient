pub const DNS_HEADER_LEN: usize = 12;
pub const MAX_DNS_NAME_WIRE_LEN: usize = 255;
pub const MAX_DNS_LABEL_LEN: usize = 63;
pub const MAX_DNS_TCP_MSG_LEN: usize = 65535;
const MAX_COMPRESSION_STEPS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

/// Walks a DNS wire-format domain name starting at `start`, invoking `on_label` for each
/// raw label slice without allocating.
///
/// Enforces RFC 1035 backwards-only compression pointers (`12 <= ptr < offset` and strictly
/// decreasing jump target `ptr < jump_limit`), label length `<= 63`, reserved label-type
/// rejection (`0x40`/`0x80`), step cap, and total uncompressed wire length `<= 255` bytes.
fn visit_qname<F>(pkt: &[u8], start: usize, mut on_label: F) -> Option<usize>
where
    F: FnMut(&[u8]) -> bool,
{
    let mut offset = start;
    let mut jumped = false;
    let mut after_first = 0usize;
    let mut jump_limit = pkt.len();
    let mut wire_len = 0usize;
    let mut steps = 0usize;

    loop {
        if offset >= pkt.len() || steps >= MAX_COMPRESSION_STEPS {
            return None;
        }
        steps += 1;
        let len = pkt[offset];
        if len == 0 {
            if wire_len + 1 > MAX_DNS_NAME_WIRE_LEN {
                return None;
            }
            if !jumped {
                after_first = offset + 1;
            }
            return Some(after_first);
        }
        if len & 0xc0 == 0xc0 {
            if offset + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                after_first = offset + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[offset + 1] as usize);
            if ptr < DNS_HEADER_LEN || ptr >= offset || ptr >= jump_limit {
                return None;
            }
            jump_limit = ptr;
            offset = ptr;
            continue;
        }
        if len & 0xc0 != 0 || len as usize > MAX_DNS_LABEL_LEN {
            return None;
        }
        let l = len as usize;
        let end = offset.checked_add(1)?.checked_add(l)?;
        if end > pkt.len() {
            return None;
        }
        // Account for length byte + label bytes + eventual root terminator byte.
        wire_len = wire_len.checked_add(1)?.checked_add(l)?;
        if wire_len >= MAX_DNS_NAME_WIRE_LEN {
            return None;
        }
        if !on_label(&pkt[offset + 1..end]) {
            return None;
        }
        offset = end;
    }
}

/// Zero-allocation qname skipper returning the byte offset immediately after the name.
pub fn skip_qname(pkt: &[u8], start: usize) -> Option<usize> {
    visit_qname(pkt, start, |_| true)
}

/// Reads a DNS name into canonical uncompressed wire format, preserving raw label bytes verbatim.
pub fn read_qname_wire(pkt: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut wire = Vec::new();
    let after = visit_qname(pkt, start, |label| {
        if wire.len() + 1 + label.len() >= MAX_DNS_NAME_WIRE_LEN {
            return false;
        }
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
        true
    })?;
    wire.push(0);
    Some((wire, after))
}

/// Parses a DNS name into a printable string without lossy UTF-8 replacement.
/// Non-ASCII or dot/backslash bytes are escaped using RFC 1035 `\DDD` decimal notation
/// so raw bytes remain distinguishable.
pub fn read_qname(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut first = true;
    let after = visit_qname(pkt, start, |label| {
        if !first {
            out.push('.');
        }
        first = false;
        for &b in label {
            if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                out.push(b as char);
            } else {
                use std::fmt::Write;
                let _ = write!(out, "\\{b:03}");
            }
        }
        true
    })?;
    Some((out, after))
}

pub fn parse_first_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let (qname, next) = read_qname(pkt, DNS_HEADER_LEN)?;
    if next.checked_add(4)? > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
    let qclass = u16::from_be_bytes([pkt[next + 2], pkt[next + 3]]);
    Some(DnsQuestion {
        qname,
        qtype,
        qclass,
        question_end: next + 4,
    })
}

/// Encodes a dotted domain name into RFC 1035 wire format, rejecting empty labels,
/// labels > 63 bytes, or total wire length > 255 bytes.
#[cfg(test)]
pub fn encode_qname_checked(name: &str) -> Option<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return Some(vec![0]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
            return None;
        }
        if out.len() + 1 + label.len() >= MAX_DNS_NAME_WIRE_LEN {
            return None;
        }
        let b = label.as_bytes();
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Some(out)
}

#[cfg(test)]
pub fn encode_qname(name: &str) -> Vec<u8> {
    encode_qname_checked(name).unwrap_or_else(|| {
        let mut out = Vec::with_capacity(name.len() + 2);
        for label in name.trim_end_matches('.').split('.') {
            if label.is_empty() {
                continue;
            }
            let b = label.as_bytes();
            let take = b.len().min(MAX_DNS_LABEL_LEN);
            if out.len() + 1 + take >= MAX_DNS_NAME_WIRE_LEN {
                break;
            }
            out.push(take as u8);
            out.extend_from_slice(&b[..take]);
        }
        out.push(0);
        out
    })
}

pub fn synthesize_nodata_reply(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end.min(query.len()));
    resp.extend_from_slice(&query[..question_end.min(query.len())]);
    if resp.len() >= DNS_HEADER_LEN {
        resp[2] = (query[2] & 0x01) | 0x80; // QR=1, preserve RD
        resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0;
        resp[5] = 1; // QDCOUNT=1
        resp[6..12].fill(0);
    }
    resp
}

pub fn synthesize_nxdomain_reply(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question_end.min(query.len()));
    resp.extend_from_slice(&query[..question_end.min(query.len())]);
    if resp.len() >= DNS_HEADER_LEN {
        resp[2] = (query[2] & 0x79) | 0x80; // QR=1, preserve opcode + RD, clear AA/TC
        resp[3] = 0x83; // RA=1, RCODE=3 (NXDOMAIN)
        resp[4] = 0;
        resp[5] = 1; // QDCOUNT=1
        resp[6..12].fill(0);
    }
    resp
}

pub fn synthesize_servfail_reply(query: &[u8]) -> Vec<u8> {
    if query.len() < DNS_HEADER_LEN {
        return query.to_vec();
    }
    let (end, qdcount) = if let Some(q) = parse_first_question(query) {
        (q.question_end.min(query.len()), 1u16)
    } else {
        (DNS_HEADER_LEN, 0u16)
    };
    let mut resp = Vec::with_capacity(end);
    resp.extend_from_slice(&query[..end]);
    resp[2] = (query[2] & 0x79) | 0x80; // QR=1, preserve opcode + RD, clear AA/TC
    resp[3] = 0x82; // RA=1, RCODE=2 (SERVFAIL)
    resp[4..6].copy_from_slice(&qdcount.to_be_bytes());
    resp[6..12].fill(0); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    resp
}

pub fn client_edns_udp_payload_size(query: &[u8], question_end: usize) -> usize {
    if query.len() < DNS_HEADER_LEN {
        return 512;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let ancount = u16::from_be_bytes([query[6], query[7]]);
    let nscount = u16::from_be_bytes([query[8], query[9]]);
    let arcount = u16::from_be_bytes([query[10], query[11]]);
    if arcount == 0 || qdcount != 1 || ancount != 0 || nscount != 0 {
        return 512;
    }
    let mut cursor = question_end;
    for _ in 0..arcount {
        let Some(next) = skip_qname(query, cursor) else {
            return 512;
        };
        let Some(header_end) = next.checked_add(10) else {
            return 512;
        };
        if header_end > query.len() {
            return 512;
        }
        let rtype = u16::from_be_bytes([query[next], query[next + 1]]);
        let rclass = u16::from_be_bytes([query[next + 2], query[next + 3]]);
        let rdlen = u16::from_be_bytes([query[next + 8], query[next + 9]]) as usize;
        let Some(rdata_end) = header_end.checked_add(rdlen) else {
            return 512;
        };
        if rdata_end > query.len() {
            return 512;
        }
        if rtype == 41 {
            return (rclass as usize).clamp(512, 4096);
        }
        cursor = rdata_end;
    }
    512
}

/// Encodes a dotted domain name that may contain RFC 1035 `\DDD` decimal escapes
/// (as emitted by `read_qname`) directly into raw wire-format labels without truncation.
/// Rejects malformed escapes, empty labels, labels > 63 bytes, or wire length > 255 bytes.
pub(crate) fn encode_qname_unescaped_checked(name: &str) -> Option<Vec<u8>> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        return Some(vec![0]);
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() + 2);
    let mut i = 0usize;
    let mut label = Vec::with_capacity(MAX_DNS_LABEL_LEN);
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' {
            if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
                return None;
            }
            if out.len() + 1 + label.len() >= MAX_DNS_NAME_WIRE_LEN {
                return None;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(&label);
            label.clear();
            i += 1;
            continue;
        }
        let raw = if b == b'\\' {
            if i + 3 >= bytes.len() {
                return None;
            }
            let (d0, d1, d2) = (bytes[i + 1], bytes[i + 2], bytes[i + 3]);
            if !(d0.is_ascii_digit() && d1.is_ascii_digit() && d2.is_ascii_digit()) {
                return None;
            }
            let val = (d0 - b'0') as u16 * 100 + (d1 - b'0') as u16 * 10 + (d2 - b'0') as u16;
            if val > u8::MAX as u16 {
                return None;
            }
            i += 4;
            val as u8
        } else {
            i += 1;
            b
        };
        if label.len() >= MAX_DNS_LABEL_LEN {
            return None;
        }
        label.push(raw);
    }
    if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
        return None;
    }
    if out.len() + 1 + label.len() >= MAX_DNS_NAME_WIRE_LEN {
        return None;
    }
    out.push(label.len() as u8);
    out.extend_from_slice(&label);
    out.push(0);
    Some(out)
}

/// Builds a modified query replacing the single-label QNAME with `<label>.<suffix>`,
/// preserving raw escaped `\DDD` label bytes, header flags, ID, and trailing OPT/EDNS records.
/// Returns `None` if `q` bounds are invalid or `new_qname` fails checked RFC 1035 encoding.
pub fn rewrite_query_name(query: &[u8], q: &DnsQuestion, new_qname: &str) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN
        || q.question_end < DNS_HEADER_LEN + 5
        || q.question_end > query.len()
    {
        return None;
    }
    let encoded = encode_qname_unescaped_checked(new_qname)?;
    let mut out = Vec::with_capacity(
        DNS_HEADER_LEN + encoded.len() + 4 + query.len().saturating_sub(q.question_end),
    );
    out.extend_from_slice(&query[..DNS_HEADER_LEN]);
    out.extend_from_slice(&encoded);
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    if q.question_end < query.len() {
        out.extend_from_slice(&query[q.question_end..]);
    }
    Some(out)
}

fn build_truncated_reply(
    orig_query: &[u8],
    orig_q_wire: &[u8],
    orig_q: &DnsQuestion,
    up_flags: u8,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DNS_HEADER_LEN + orig_q_wire.len() + 4);
    out.extend_from_slice(&orig_query[0..2]);
    out.push((up_flags & !0x04) | 0x02); // clear AA, set TC=1
    out.push(0x80); // RA=1, NOERROR
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0u8; 6]);
    out.extend_from_slice(orig_q_wire);
    out.extend_from_slice(&orig_q.qtype.to_be_bytes());
    out.extend_from_slice(&orig_q.qclass.to_be_bytes());
    out
}

/// Rewrites an upstream answer for `<label>.<suffix>` back to the client's original `<label>`
/// by updating the Question section to `<label>` and prepending a synthetic CNAME RR
/// `<label> -> <label>.<suffix>`, expanding compressed owner/rdata names from the upstream packet
/// while preserving raw label bytes and enforcing RFC 1035 packet-size caps.
pub fn rewrite_suffix_response(
    orig_query: &[u8],
    orig_q: &DnsQuestion,
    expanded_qname: &str,
    upstream_resp: &[u8],
) -> Option<Vec<u8>> {
    rewrite_suffix_response_with_limit(orig_query, orig_q, expanded_qname, upstream_resp, None)
}

pub(crate) fn rewrite_suffix_response_with_limit(
    orig_query: &[u8],
    orig_q: &DnsQuestion,
    expanded_qname: &str,
    upstream_resp: &[u8],
    max_udp_size: Option<usize>,
) -> Option<Vec<u8>> {
    if upstream_resp.len() < DNS_HEADER_LEN
        || upstream_resp.len() > MAX_DNS_TCP_MSG_LEN
        || orig_q.question_end < DNS_HEADER_LEN + 5
        || orig_q.question_end > orig_query.len()
    {
        return None;
    }

    // Decompress original QNAME to valid raw wire bytes so synthetic CNAME owner never
    // contains dangling compression pointers or UTF-8 lossy corruption.
    let (orig_q_wire, _) = read_qname_wire(orig_query, DNS_HEADER_LEN)?;
    let up_q_end = {
        if u16::from_be_bytes([upstream_resp[4], upstream_resp[5]]) == 0 {
            return None;
        }
        let next = skip_qname(upstream_resp, DNS_HEADER_LEN)?;
        let qend = next.checked_add(4)?;
        if qend > upstream_resp.len() {
            return None;
        }
        qend
    };

    let ancount = u16::from_be_bytes([upstream_resp[6], upstream_resp[7]]);
    let new_ancount = ancount.checked_add(1)?;
    let target_wire = encode_qname_unescaped_checked(expanded_qname)?;
    let target_len = u16::try_from(target_wire.len()).ok()?;

    let packet_cap = max_udp_size
        .unwrap_or(MAX_DNS_TCP_MSG_LEN)
        .min(MAX_DNS_TCP_MSG_LEN);

    let mut out = Vec::with_capacity(upstream_resp.len().saturating_add(64).min(packet_cap));
    // Header: clear AA (0x04) and AD (0x20) since we inject an unsigned synthetic CNAME
    out.extend_from_slice(&orig_query[0..2]); // ID
    out.push(upstream_resp[2] & !0x04);
    out.push(upstream_resp[3] & !0x20);
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&new_ancount.to_be_bytes()); // +1 synthetic CNAME
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    // Original Question (uncompressed raw wire bytes)
    out.extend_from_slice(&orig_q_wire);
    out.extend_from_slice(&orig_q.qtype.to_be_bytes());
    out.extend_from_slice(&orig_q.qclass.to_be_bytes());

    // Synthetic CNAME: <orig_q_wire> -> <expanded_qname>
    let synth_len = orig_q_wire
        .len()
        .checked_add(10)?
        .checked_add(target_wire.len())?;
    if out.len().checked_add(synth_len)? > packet_cap {
        return max_udp_size
            .map(|_| build_truncated_reply(orig_query, &orig_q_wire, orig_q, upstream_resp[2]));
    }
    out.extend_from_slice(&orig_q_wire);
    out.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
    out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    out.extend_from_slice(&60u32.to_be_bytes()); // TTL 60
    out.extend_from_slice(&target_len.to_be_bytes());
    out.extend_from_slice(&target_wire);

    // Copy upstream Answer RRs with decompressed raw-byte owner & domain-bearing RDATA.
    let mut cursor = up_q_end;
    for _ in 0..ancount {
        let (owner_wire, next) = read_qname_wire(upstream_resp, cursor)?;
        let header_end = next.checked_add(10)?;
        if header_end > upstream_resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([upstream_resp[next], upstream_resp[next + 1]]);
        let rclass = u16::from_be_bytes([upstream_resp[next + 2], upstream_resp[next + 3]]);
        let ttl = &upstream_resp[next + 4..next + 8];
        let rdlen = u16::from_be_bytes([upstream_resp[next + 8], upstream_resp[next + 9]]) as usize;
        let rdata_start = header_end;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > upstream_resp.len() {
            return None;
        }

        let decompressed_rdata: Option<Vec<u8>> = match rtype {
            // NS(2), CNAME(5), PTR(12), DNAME(39)
            2 | 5 | 12 | 39 => read_qname_wire(upstream_resp, rdata_start).map(|(w, _)| w),
            // MX(15): preference(2) + exchange
            15 if rdlen >= 3 => read_qname_wire(upstream_resp, rdata_start + 2).map(|(w, _)| {
                let mut buf = Vec::with_capacity(2 + w.len());
                buf.extend_from_slice(&upstream_resp[rdata_start..rdata_start + 2]);
                buf.extend_from_slice(&w);
                buf
            }),
            // SOA(6): mname + rname + 5x u32 (20 bytes)
            6 => read_qname_wire(upstream_resp, rdata_start).and_then(|(m_w, after_m)| {
                read_qname_wire(upstream_resp, after_m).and_then(|(r_w, after_r)| {
                    if after_r.checked_add(20)? > rdata_end {
                        return None;
                    }
                    let mut buf = Vec::with_capacity(m_w.len() + r_w.len() + 20);
                    buf.extend_from_slice(&m_w);
                    buf.extend_from_slice(&r_w);
                    buf.extend_from_slice(&upstream_resp[after_r..after_r + 20]);
                    Some(buf)
                })
            }),
            // SRV(33): priority(2) + weight(2) + port(2) + target
            33 if rdlen >= 7 => read_qname_wire(upstream_resp, rdata_start + 6).map(|(w, _)| {
                let mut buf = Vec::with_capacity(6 + w.len());
                buf.extend_from_slice(&upstream_resp[rdata_start..rdata_start + 6]);
                buf.extend_from_slice(&w);
                buf
            }),
            _ => None,
        };

        let (rdata_slice, rdata_len_u16): (&[u8], u16) = match decompressed_rdata.as_deref() {
            Some(buf) => (buf, u16::try_from(buf.len()).ok()?),
            None => (
                &upstream_resp[rdata_start..rdata_end],
                u16::try_from(rdlen).ok()?,
            ),
        };

        let rr_total = owner_wire
            .len()
            .checked_add(10)?
            .checked_add(rdata_slice.len())?;
        if out.len().checked_add(rr_total)? > packet_cap {
            return max_udp_size.map(|_| {
                build_truncated_reply(orig_query, &orig_q_wire, orig_q, upstream_resp[2])
            });
        }

        out.extend_from_slice(&owner_wire);
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&rclass.to_be_bytes());
        out.extend_from_slice(ttl);
        out.extend_from_slice(&rdata_len_u16.to_be_bytes());
        out.extend_from_slice(rdata_slice);
        cursor = rdata_end;
    }

    if out.len() > MAX_DNS_TCP_MSG_LEN {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_query(id: u16, label: &[u8], qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label);
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt
    }

    #[test]
    fn test_rewrite_query_name_preserves_raw_bytes_and_trailing_edns() {
        // Non-ASCII 0xff, embedded dot '.', and backslash '\\' survive round-trip verbatim.
        let mut q = raw_query(0x1122, b"a.\xff\\b", 1);
        let opt = [
            0x00, 0x00, 41, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        q[11] = 1;
        q.extend_from_slice(&opt);
        let parsed = parse_first_question(&q).unwrap();
        assert_eq!(parsed.qname, "a\\046\\255\\092b");

        let expanded = format!("{}.corp.local", parsed.qname);
        let rewritten = rewrite_query_name(&q, &parsed, &expanded).unwrap();
        let (wire, after) = read_qname_wire(&rewritten, DNS_HEADER_LEN).unwrap();
        assert_eq!(
            wire,
            vec![
                5, b'a', b'.', 0xff, b'\\', b'b', 4, b'c', b'o', b'r', b'p', 5, b'l', b'o', b'c',
                b'a', b'l', 0
            ]
        );
        assert_eq!(&rewritten[after..after + 4], &[0, 1, 0, 1]);
        assert_eq!(&rewritten[after + 4..], &opt);

        // Synthetic CNAME target in rewrite_suffix_response matches the raw-byte query.
        let mut up = rewritten.clone();
        up[2] = 0x81;
        up[3] = 0x80;
        up[7] = 1;
        up[11] = 0;
        up.truncate(after + 4);
        up.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 7]);
        let resp = rewrite_suffix_response(&q, &parsed, &expanded, &up).unwrap();
        assert!(resp.windows(wire.len()).any(|w| w == wire.as_slice()));
    }

    #[test]
    fn test_rewrite_query_name_escaped_length_and_oversized_rejection() {
        // 20 raw 0xff bytes escape to 80 ASCII chars (>63), yet valid raw label length is 20.
        let raw_label = [0xffu8; 20];
        let q = raw_query(0x3344, &raw_label, 1);
        let parsed = parse_first_question(&q).unwrap();
        assert_eq!(parsed.qname.len(), 80);

        let expanded = format!("{}.corp.local", parsed.qname);
        let rewritten = rewrite_query_name(&q, &parsed, &expanded).unwrap();
        let (wire, _) = read_qname_wire(&rewritten, DNS_HEADER_LEN).unwrap();
        assert_eq!(wire[0], 20);
        assert_eq!(&wire[1..21], &raw_label);

        // Oversized label (>63 bytes) and oversized wire name (>255 bytes) return None.
        assert!(rewrite_query_name(&q, &parsed, &format!("{}.corp", "a".repeat(64))).is_none());
        let long_suffix = format!(
            "{}.{}.{}.{}",
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(60)
        );
        assert!(rewrite_query_name(&q, &parsed, &format!("longhostlabel.{long_suffix}")).is_none());

        // Malformed escapes, empty labels, and invalid question_end return None.
        for bad in ["a\\999.corp", "a\\12.corp", "a\\abc.corp", "a..b"] {
            assert!(
                rewrite_query_name(&q, &parsed, bad).is_none(),
                "expected '{bad}' to be rejected"
            );
        }
        let bad_q = DnsQuestion {
            question_end: q.len() + 1,
            ..parsed.clone()
        };
        assert!(rewrite_query_name(&q, &bad_q, "host.corp").is_none());
        let short_q = DnsQuestion {
            question_end: DNS_HEADER_LEN,
            ..parsed
        };
        assert!(rewrite_query_name(&q, &short_q, "host.corp").is_none());
    }
}
