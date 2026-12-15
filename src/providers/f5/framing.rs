use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_F5_PPP_FRAME: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F5FramingMode {
    LengthPrefixed,
    Hdlc,
}

fn ppp_fcs16(data: &[u8]) -> u16 {
    let mut fcs = 0xffffu16;
    for &b in data {
        fcs ^= b as u16;
        for _ in 0..8 {
            if (fcs & 1) != 0 {
                fcs = (fcs >> 1) ^ 0x8408;
            } else {
                fcs >>= 1;
            }
        }
    }
    fcs ^ 0xffff
}

fn push_hdlc_byte(out: &mut Vec<u8>, b: u8) {
    if b == 0x7e || b == 0x7d || b < 0x20 {
        out.push(0x7d);
        out.push(b ^ 0x20);
    } else {
        out.push(b);
    }
}

pub fn encode_f5_frame(mode: F5FramingMode, ppp_frame: &[u8]) -> Result<Vec<u8>> {
    if ppp_frame.is_empty() || ppp_frame.len() > MAX_F5_PPP_FRAME {
        bail!("invalid F5 PPP frame length: {}", ppp_frame.len());
    }
    match mode {
        F5FramingMode::LengthPrefixed => {
            let len = ppp_frame.len() as u16;
            let mut out = Vec::with_capacity(2 + ppp_frame.len());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(ppp_frame);
            Ok(out)
        }
        F5FramingMode::Hdlc => {
            let mut raw = Vec::with_capacity(2 + ppp_frame.len());
            raw.extend_from_slice(&[0xff, 0x03]);
            raw.extend_from_slice(ppp_frame);
            let fcs = ppp_fcs16(&raw);
            let mut out = Vec::with_capacity(raw.len() * 2 + 6);
            out.push(0x7e);
            for b in raw {
                push_hdlc_byte(&mut out, b);
            }
            for b in fcs.to_le_bytes() {
                push_hdlc_byte(&mut out, b);
            }
            out.push(0x7e);
            Ok(out)
        }
    }
}

pub async fn write_f5_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mode: F5FramingMode,
    ppp_frame: &[u8],
) -> Result<()> {
    let encoded = encode_f5_frame(mode, ppp_frame)?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_f5_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    mode: F5FramingMode,
    buf: &mut Vec<u8>,
) -> Result<()> {
    buf.clear();
    match mode {
        F5FramingMode::LengthPrefixed => {
            let mut len_hdr = [0u8; 2];
            reader.read_exact(&mut len_hdr).await?;
            let len = u16::from_be_bytes(len_hdr) as usize;
            if len == 0 || len > MAX_F5_PPP_FRAME {
                bail!("invalid F5 length-prefixed PPP frame length {len}");
            }
            buf.resize(len, 0);
            reader.read_exact(buf).await?;
            // Strip optional HDLC address/control bytes (0xff 0x03) if gateway prepends them
            if buf.starts_with(&[0xff, 0x03]) && buf.len() > 2 {
                buf.drain(0..2);
            }
            Ok(())
        }
        F5FramingMode::Hdlc => {
            let mut byte = [0u8; 1];
            // Synchronize to frame delimiter 0x7e
            let mut escaped = false;
            let mut in_frame = false;
            loop {
                reader.read_exact(&mut byte).await?;
                let b = byte[0];
                if b == 0x7e {
                    if in_frame && !buf.is_empty() {
                        break;
                    }
                    buf.clear();
                    escaped = false;
                    in_frame = true;
                    continue;
                }
                if !in_frame {
                    continue;
                }
                if escaped {
                    buf.push(b ^ 0x20);
                    escaped = false;
                } else if b == 0x7d {
                    escaped = true;
                } else {
                    buf.push(b);
                }
                if buf.len() > MAX_F5_PPP_FRAME + 6 {
                    bail!("F5 HDLC PPP frame exceeded maximum size");
                }
            }
            // Verify & strip 2-byte FCS trailer if present
            if buf.len() >= 4 {
                let split = buf.len() - 2;
                let got_fcs = u16::from_le_bytes([buf[split], buf[split + 1]]);
                if ppp_fcs16(&buf[..split]) == got_fcs {
                    buf.truncate(split);
                }
            }
            if buf.starts_with(&[0xff, 0x03]) && buf.len() > 2 {
                buf.drain(0..2);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn test_f5_length_prefixed_and_hdlc_roundtrips() {
        let payload = vec![0x00, 0x21, 0x45, 0x00, 0x7e, 0x7d, 0x0a, 0x00, 0x00, 0x01];

        // Length-prefixed mode
        let (mut c1, mut s1) = duplex(512);
        write_f5_frame(&mut s1, F5FramingMode::LengthPrefixed, &payload)
            .await
            .unwrap();
        let mut out1 = Vec::new();
        read_f5_frame(&mut c1, F5FramingMode::LengthPrefixed, &mut out1)
            .await
            .unwrap();
        assert_eq!(out1, payload);

        // RFC 1662 HDLC mode with embedded 0x7e and 0x7d bytes + FCS verification
        let (mut c2, mut s2) = duplex(512);
        write_f5_frame(&mut s2, F5FramingMode::Hdlc, &payload)
            .await
            .unwrap();
        let mut out2 = Vec::new();
        read_f5_frame(&mut c2, F5FramingMode::Hdlc, &mut out2)
            .await
            .unwrap();
        assert_eq!(out2, payload);
    }
}
