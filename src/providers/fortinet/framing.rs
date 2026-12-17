use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FORTI_MAGIC: u16 = 0x5050;
pub const HEADER_LEN: usize = 6;
pub const MAX_FRAME_PAYLOAD: usize = 16384;

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("gateway returned HTTP error instead of SSL-VPN binary stream:\n{0}")]
    GatewayHttpError(String),
    #[error(
        "received bad frame header from gateway: total={total}, magic=0x{magic:04x}, size={size}"
    )]
    InvalidHeader { total: u16, magic: u16, size: u16 },
    #[error("outbound frame payload too large ({0} > {MAX_FRAME_PAYLOAD})")]
    PayloadTooLarge(usize),
    #[error("empty frame payload")]
    EmptyPayload,
    #[error("I/O error on tunnel stream: {0}")]
    Io(#[from] std::io::Error),
}

pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.is_empty() {
        return Err(FrameError::EmptyPayload);
    }
    if payload.len() > MAX_FRAME_PAYLOAD {
        return Err(FrameError::PayloadTooLarge(payload.len()));
    }
    let size = payload.len() as u16;
    let total = size + HEADER_LEN as u16;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&FORTI_MAGIC.to_be_bytes());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), FrameError> {
    let frame = encode_frame(payload)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<(), FrameError> {
    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr).await?;

    if hdr.starts_with(b"HTTP/") {
        let mut snippet = hdr.to_vec();
        let mut extra = [0u8; 2048];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(250), reader.read(&mut extra)).await
        {
            snippet.extend_from_slice(&extra[..n]);
        }
        let text = String::from_utf8_lossy(&snippet).trim().to_string();
        return Err(FrameError::GatewayHttpError(text));
    }

    let total = u16::from_be_bytes([hdr[0], hdr[1]]);
    let magic = u16::from_be_bytes([hdr[2], hdr[3]]);
    let size = u16::from_be_bytes([hdr[4], hdr[5]]);

    if magic != FORTI_MAGIC
        || size == 0
        || (size as usize) > MAX_FRAME_PAYLOAD
        || total != size.saturating_add(HEADER_LEN as u16)
    {
        return Err(FrameError::InvalidHeader { total, magic, size });
    }

    buf.resize(size as usize, 0);
    reader.read_exact(buf).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_frame_roundtrip_and_fragmented_read() {
        let (mut client, mut server) = duplex(1024);
        let payload = vec![0x00, 0x21, 0x45, 0x00, 0x00, 0x14, 0xde, 0xad, 0xbe, 0xef];

        let encoded = encode_frame(&payload).unwrap();
        assert_eq!(&encoded[0..2], &(payload.len() as u16 + 6).to_be_bytes());
        assert_eq!(&encoded[2..4], &0x5050u16.to_be_bytes());
        assert_eq!(&encoded[4..6], &(payload.len() as u16).to_be_bytes());

        // Write in two fragmented pieces
        let half = encoded.len() / 2;
        server.write_all(&encoded[..half]).await.unwrap();
        server.flush().await.unwrap();
        let write_rest = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            server.write_all(&encoded[half..]).await.unwrap();
            server.flush().await.unwrap();
        });

        let mut out = Vec::new();
        read_frame(&mut client, &mut out).await.unwrap();
        assert_eq!(out, payload);
        write_rest.await.unwrap();
    }

    #[tokio::test]
    async fn test_detects_http_error_from_gateway() {
        let (mut client, mut server) = duplex(1024);
        server
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        server.shutdown().await.unwrap();

        let mut out = Vec::new();
        let err = read_frame(&mut client, &mut out).await.unwrap_err();
        match err {
            FrameError::GatewayHttpError(s) => assert!(s.starts_with("HTTP/1.1 403 Forbidden")),
            other => panic!("expected GatewayHttpError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_rejects_bad_magic_header() {
        let (mut client, mut server) = duplex(1024);
        server
            .write_all(&[0, 10, 0x12, 0x34, 0, 4, 1, 2, 3, 4])
            .await
            .unwrap();
        let mut out = Vec::new();
        let err = read_frame(&mut client, &mut out).await.unwrap_err();
        assert!(matches!(err, FrameError::InvalidHeader { .. }));
    }
}
