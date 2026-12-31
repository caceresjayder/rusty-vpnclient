use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const GP_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
pub const GP_HEADER_LEN: usize = 16;
pub const GP_ETHERTYPE_IPV4: u16 = 0x0800;
pub const GP_ETHERTYPE_KEEPALIVE: u16 = 0x0000;
pub const MAX_GP_PAYLOAD: usize = 16384;
pub const START_TUNNEL_MARKER: &[u8] = b"START_TUNNEL";
const MAX_PREAMBLE_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpFrame {
    pub ethertype: u16,
    pub payload: Vec<u8>,
}

pub fn encode_gp_frame_into(ethertype: u16, payload: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if payload.len() > MAX_GP_PAYLOAD {
        bail!(
            "GlobalProtect payload too large ({} > {MAX_GP_PAYLOAD})",
            payload.len()
        );
    }
    let len = payload.len() as u16;
    out.reserve(GP_HEADER_LEN + payload.len());
    out.extend_from_slice(&GP_MAGIC);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(payload);
    Ok(())
}

pub fn encode_gp_frame(ethertype: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(GP_HEADER_LEN + payload.len());
    encode_gp_frame_into(ethertype, payload, &mut out)?;
    Ok(out)
}

/// Decodes one GlobalProtect frame from `raw`, returning `Ok(Some((consumed_bytes, ethertype)))`
/// with payload copied into `out_payload`, or `Ok(None)` when incomplete.
pub fn try_decode_gp_frame(raw: &[u8], out_payload: &mut Vec<u8>) -> Result<Option<(usize, u16)>> {
    if raw.len() < GP_HEADER_LEN {
        return Ok(None);
    }
    if raw[0..4] != GP_MAGIC {
        bail!("invalid GlobalProtect magic header: {:02x?}", &raw[0..4]);
    }
    let ethertype = u16::from_be_bytes([raw[4], raw[5]]);
    let len = u16::from_be_bytes([raw[6], raw[7]]) as usize;
    if len > MAX_GP_PAYLOAD {
        bail!("GlobalProtect payload length {len} exceeds {MAX_GP_PAYLOAD}");
    }
    let total = GP_HEADER_LEN + len;
    if raw.len() < total {
        return Ok(None);
    }
    out_payload.clear();
    out_payload.extend_from_slice(&raw[GP_HEADER_LEN..total]);
    Ok(Some((total, ethertype)))
}

pub async fn write_gp_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ethertype: u16,
    payload: &[u8],
) -> Result<()> {
    let encoded = encode_gp_frame(ethertype, payload)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_gp_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<GpFrame> {
    let mut hdr = [0u8; GP_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    if hdr[0..4] != GP_MAGIC {
        bail!("invalid GlobalProtect magic header: {:02x?}", &hdr[0..4]);
    }
    let ethertype = u16::from_be_bytes([hdr[4], hdr[5]]);
    let len = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
    if len > MAX_GP_PAYLOAD {
        bail!("GlobalProtect payload length {len} exceeds {MAX_GP_PAYLOAD}");
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload).await?;
    }
    Ok(GpFrame { ethertype, payload })
}

/// Consumes the `START_TUNNEL` preamble returned by `/ssl-tunnel-connect.sslvpn` using buffered
/// reads (rejecting HTTP error statuses preceding the marker and returning any pipelined bytes
/// read past `START_TUNNEL`).
pub async fn consume_start_tunnel_preamble<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>> {
    let mut seen = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    let mut http_checked = false;

    loop {
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            bail!("unexpected EOF waiting for GlobalProtect START_TUNNEL preamble");
        }
        seen.extend_from_slice(&tmp[..n]);

        if !http_checked && seen.starts_with(b"HTTP/") {
            if let Some(hdr_end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                http_checked = true;
                let head = String::from_utf8_lossy(&seen[..hdr_end]);
                let status_line = head.split("\r\n").next().unwrap_or("");
                if let Some(status) = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                {
                    if status >= 400 || (status != 200 && status != 101) {
                        bail!(
                            "GlobalProtect /ssl-tunnel-connect.sslvpn rejected tunnel with HTTP {status}"
                        );
                    }
                }
            }
        }

        if let Some(pos) = seen
            .windows(START_TUNNEL_MARKER.len())
            .position(|w| w == START_TUNNEL_MARKER)
        {
            let after = pos + START_TUNNEL_MARKER.len();
            return Ok(seen[after..].to_vec());
        }

        if seen.len() > MAX_PREAMBLE_BYTES {
            bail!("GlobalProtect /ssl-tunnel-connect.sslvpn did not return START_TUNNEL preamble");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_gp_preamble_and_frame_roundtrip_and_http_error() {
        let (mut client, mut server) = duplex(1024);
        server
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nSTART_TUNNEL")
            .await
            .unwrap();
        let pkt = vec![0x45, 0x00, 0x00, 0x14, 10, 0, 0, 1];
        write_gp_frame(&mut server, GP_ETHERTYPE_IPV4, &pkt)
            .await
            .unwrap();
        write_gp_frame(&mut server, GP_ETHERTYPE_KEEPALIVE, &[])
            .await
            .unwrap();

        let leftover = consume_start_tunnel_preamble(&mut client).await.unwrap();
        let mut combined = leftover;
        let mut frame_buf = Vec::new();
        while try_decode_gp_frame(&combined, &mut frame_buf)
            .unwrap()
            .is_none()
        {
            let mut tmp = [0u8; 256];
            let n = client.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            combined.extend_from_slice(&tmp[..n]);
        }
        let (consumed, eth) = try_decode_gp_frame(&combined, &mut frame_buf)
            .unwrap()
            .unwrap();
        assert_eq!(eth, GP_ETHERTYPE_IPV4);
        assert_eq!(frame_buf, pkt);
        combined.drain(..consumed);

        while try_decode_gp_frame(&combined, &mut frame_buf)
            .unwrap()
            .is_none()
        {
            let mut tmp = [0u8; 256];
            let n = client.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            combined.extend_from_slice(&tmp[..n]);
        }
        let (_, eth2) = try_decode_gp_frame(&combined, &mut frame_buf)
            .unwrap()
            .unwrap();
        assert_eq!(eth2, GP_ETHERTYPE_KEEPALIVE);
        assert!(frame_buf.is_empty());

        // HTTP 403 before START_TUNNEL must be rejected
        let (mut c_err, mut s_err) = duplex(1024);
        s_err
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 12\r\n\r\nSTART_TUNNEL")
            .await
            .unwrap();
        let err = consume_start_tunnel_preamble(&mut c_err).await.unwrap_err();
        assert!(format!("{err:#}").contains("HTTP 403"));
    }
}
