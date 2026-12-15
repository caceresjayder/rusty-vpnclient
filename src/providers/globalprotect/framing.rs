use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const GP_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
pub const GP_HEADER_LEN: usize = 16;
pub const GP_ETHERTYPE_IPV4: u16 = 0x0800;
pub const GP_ETHERTYPE_KEEPALIVE: u16 = 0x0000;
pub const MAX_GP_PAYLOAD: usize = 16384;
pub const START_TUNNEL_MARKER: &[u8] = b"START_TUNNEL";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpFrame {
    pub ethertype: u16,
    pub payload: Vec<u8>,
}

pub fn encode_gp_frame(ethertype: u16, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_GP_PAYLOAD {
        bail!(
            "GlobalProtect payload too large ({} > {MAX_GP_PAYLOAD})",
            payload.len()
        );
    }
    let len = payload.len() as u16;
    let mut out = Vec::with_capacity(GP_HEADER_LEN + payload.len());
    out.extend_from_slice(&GP_MAGIC);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(payload);
    Ok(out)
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

/// Consumes the `START_TUNNEL` preamble returned by `/ssl-tunnel-connect.sslvpn`
/// (with or without an HTTP/1.1 header block preceding `START_TUNNEL`).
pub async fn consume_start_tunnel_preamble<R: AsyncRead + Unpin>(reader: &mut R) -> Result<()> {
    let mut seen = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        reader.read_exact(&mut byte).await?;
        seen.push(byte[0]);
        if seen.ends_with(START_TUNNEL_MARKER) {
            return Ok(());
        }
        if seen.len() > 8192 {
            bail!("GlobalProtect /ssl-tunnel-connect.sslvpn did not return START_TUNNEL preamble");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_gp_preamble_and_frame_roundtrip() {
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

        consume_start_tunnel_preamble(&mut client).await.unwrap();
        let f1 = read_gp_frame(&mut client).await.unwrap();
        assert_eq!(f1.ethertype, GP_ETHERTYPE_IPV4);
        assert_eq!(f1.payload, pkt);

        let f2 = read_gp_frame(&mut client).await.unwrap();
        assert_eq!(f2.ethertype, GP_ETHERTYPE_KEEPALIVE);
        assert!(f2.payload.is_empty());
    }
}
