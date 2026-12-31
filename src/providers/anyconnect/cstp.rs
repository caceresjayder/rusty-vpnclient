use std::net::{IpAddr, Ipv4Addr};

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::providers::{clamp_mtu_safe, SplitTunnelRoute, TunnelConfig};

pub const CSTP_MAGIC: [u8; 4] = *b"STF\x01";
pub const CSTP_HEADER_LEN: usize = 8;
pub const MAX_CSTP_PAYLOAD: usize = 16384;

pub const CSTP_DATA: u8 = 0x00;
pub const CSTP_DPD_REQ: u8 = 0x03;
pub const CSTP_DPD_RESP: u8 = 0x04;
pub const CSTP_DISCONN: u8 = 0x05;
pub const CSTP_KEEPALIVE: u8 = 0x07;
pub const CSTP_TERMINATE: u8 = 0x09;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CstpFrame {
    pub pkt_type: u8,
    pub payload: Vec<u8>,
}

pub fn encode_cstp_frame_into(pkt_type: u8, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if payload.len() > MAX_CSTP_PAYLOAD {
        bail!(
            "CSTP payload too large ({} > {MAX_CSTP_PAYLOAD})",
            payload.len()
        );
    }
    let len = payload.len() as u16;
    out.reserve(CSTP_HEADER_LEN + payload.len());
    out.extend_from_slice(&CSTP_MAGIC);
    out.extend_from_slice(&len.to_be_bytes());
    out.push(pkt_type);
    out.push(0x00);
    out.extend_from_slice(payload);
    Ok(())
}

pub fn encode_cstp_frame(pkt_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(CSTP_HEADER_LEN + payload.len());
    encode_cstp_frame_into(pkt_type, payload, &mut out)?;
    Ok(out)
}

/// Decodes one CSTP frame from `raw`, returning `(consumed_bytes, pkt_type)` and copying
/// the payload into `out_payload`. Returns `Ok(None)` if incomplete.
pub fn try_decode_cstp_frame(raw: &[u8], out_payload: &mut Vec<u8>) -> Result<Option<(usize, u8)>> {
    if raw.len() < CSTP_HEADER_LEN {
        return Ok(None);
    }
    if raw[0..4] != CSTP_MAGIC {
        bail!("invalid CSTP frame magic: {:02x?}", &raw[0..4]);
    }
    let len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
    if len > MAX_CSTP_PAYLOAD {
        bail!("CSTP frame length {len} exceeds {MAX_CSTP_PAYLOAD}");
    }
    let total = CSTP_HEADER_LEN + len;
    if raw.len() < total {
        return Ok(None);
    }
    let pkt_type = raw[6];
    out_payload.clear();
    out_payload.extend_from_slice(&raw[CSTP_HEADER_LEN..total]);
    Ok(Some((total, pkt_type)))
}

pub async fn write_cstp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt_type: u8,
    payload: &[u8],
) -> Result<()> {
    let encoded = encode_cstp_frame(pkt_type, payload)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_cstp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<CstpFrame> {
    let mut hdr = [0u8; CSTP_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    if hdr[0..4] != CSTP_MAGIC {
        bail!("invalid CSTP frame magic: {:02x?}", &hdr[0..4]);
    }
    let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    if len > MAX_CSTP_PAYLOAD {
        bail!("CSTP frame length {len} exceeds {MAX_CSTP_PAYLOAD}");
    }
    let pkt_type = hdr[6];
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(CstpFrame { pkt_type, payload })
}

pub fn parse_cstp_connect_headers(
    headers: &[(String, String)],
    resolved_ip: IpAddr,
    requested_mtu: u16,
) -> Result<(TunnelConfig, u64)> {
    let find_first = |name: &str| -> Option<&str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };

    let local_ip: Ipv4Addr = find_first("X-CSTP-Address")
        .context("AnyConnect server response missing X-CSTP-Address")?
        .trim()
        .parse()
        .context("invalid X-CSTP-Address IPv4")?;

    let peer_ip = match resolved_ip {
        IpAddr::V4(ip) => ip,
        IpAddr::V6(_) => local_ip,
    };

    let mtu = find_first("X-CSTP-MTU")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .map(|m| clamp_mtu_safe(m, requested_mtu))
        .unwrap_or(requested_mtu);

    let mut dns_servers = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("X-CSTP-DNS") {
            for part in v.split([',', ' ']).map(str::trim).filter(|s| !s.is_empty()) {
                if let Ok(ip) = part.parse::<Ipv4Addr>() {
                    if !ip.is_unspecified() && !ip.is_loopback() && !dns_servers.contains(&ip) {
                        dns_servers.push(ip);
                    }
                }
            }
        }
    }

    let dns_suffix = find_first("X-CSTP-Default-Domain")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut split_routes = Vec::new();
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("X-CSTP-Split-Include") {
            let trimmed = v.trim();
            if let Some((ip_s, mask_s)) = trimmed.split_once('/') {
                if let Ok(r) = SplitTunnelRoute::from_ip_mask(ip_s, mask_s) {
                    if r.prefix > 0 && !split_routes.contains(&r) {
                        split_routes.push(r);
                    }
                }
            } else if let Ok(r) = SplitTunnelRoute::from_cidr_str(trimmed) {
                if r.prefix > 0 && !split_routes.contains(&r) {
                    split_routes.push(r);
                }
            }
        }
    }

    let dpd_secs = find_first("X-CSTP-DPD")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| s.clamp(5, 30))
        .unwrap_or(20);

    Ok((
        TunnelConfig {
            local_ip,
            peer_ip,
            mtu,
            dns_servers,
            dns_domains: dns_suffix.iter().cloned().collect(),
            dns_suffix,
            split_routes,
            session_timeout_secs: None,
        },
        dpd_secs,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_cstp_frame_roundtrip_and_headers() {
        let (mut client, mut server) = duplex(1024);
        let pkt = vec![0x45, 0x00, 0x00, 0x14, 1, 2, 3, 4];
        write_cstp_frame(&mut client, CSTP_DATA, &pkt)
            .await
            .unwrap();
        write_cstp_frame(&mut client, CSTP_DPD_REQ, &[])
            .await
            .unwrap();

        let f1 = read_cstp_frame(&mut server).await.unwrap();
        assert_eq!(f1.pkt_type, CSTP_DATA);
        assert_eq!(f1.payload, pkt);

        let f2 = read_cstp_frame(&mut server).await.unwrap();
        assert_eq!(f2.pkt_type, CSTP_DPD_REQ);
        assert!(f2.payload.is_empty());

        let hdrs = vec![
            ("X-CSTP-Address".into(), "10.50.0.10".into()),
            ("X-CSTP-DNS".into(), "10.50.0.1, 127.0.0.1".into()),
            (
                "X-CSTP-Split-Include".into(),
                "10.50.0.0/255.255.0.0".into(),
            ),
            ("X-CSTP-MTU".into(), "1300".into()),
            ("X-CSTP-DPD".into(), "30".into()),
            ("X-CSTP-Default-Domain".into(), "corp.local".into()),
        ];
        let (tc, dpd) =
            parse_cstp_connect_headers(&hdrs, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 1354)
                .unwrap();
        assert_eq!(tc.local_ip, Ipv4Addr::new(10, 50, 0, 10));
        assert_eq!(tc.mtu, 1300);
        assert_eq!(dpd, 30);
        assert_eq!(tc.dns_servers, vec![Ipv4Addr::new(10, 50, 0, 1)]);
        assert_eq!(tc.dns_suffix.as_deref(), Some("corp.local"));
        assert_eq!(
            tc.split_routes,
            vec![SplitTunnelRoute {
                network: Ipv4Addr::new(10, 50, 0, 0),
                prefix: 16
            }]
        );

        // Safe MTU clamp when requested_mtu < 576
        let (tc_small, _) =
            parse_cstp_connect_headers(&hdrs, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 500)
                .unwrap();
        assert_eq!(tc_small.mtu, 500);
    }
}
