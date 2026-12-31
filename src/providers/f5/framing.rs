use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_F5_PPP_FRAME: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum F5FramingMode {
    LengthPrefixed,
    Hdlc,
}

const fn build_fcs16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut v = i as u16;
        let mut bit = 0;
        while bit < 8 {
            if (v & 1) != 0 {
                v = (v >> 1) ^ 0x8408;
            } else {
                v >>= 1;
            }
            bit += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
}

const PPP_FCS16_TABLE: [u16; 256] = build_fcs16_table();

pub fn ppp_fcs16(data: &[u8]) -> u16 {
    let mut fcs = 0xffffu16;
    for &b in data {
        let idx = ((fcs ^ (b as u16)) & 0x00ff) as usize;
        fcs = (fcs >> 8) ^ PPP_FCS16_TABLE[idx];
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

pub fn encode_f5_frame_into(
    mode: F5FramingMode,
    ppp_frame: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if ppp_frame.is_empty() || ppp_frame.len() > MAX_F5_PPP_FRAME {
        bail!("invalid F5 PPP frame length: {}", ppp_frame.len());
    }
    match mode {
        F5FramingMode::LengthPrefixed => {
            let len = ppp_frame.len() as u16;
            out.reserve(2 + ppp_frame.len());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(ppp_frame);
            Ok(())
        }
        F5FramingMode::Hdlc => {
            let mut fcs = 0xffffu16;
            for &b in &[0xffu8, 0x03u8] {
                let idx = ((fcs ^ (b as u16)) & 0x00ff) as usize;
                fcs = (fcs >> 8) ^ PPP_FCS16_TABLE[idx];
            }
            for &b in ppp_frame {
                let idx = ((fcs ^ (b as u16)) & 0x00ff) as usize;
                fcs = (fcs >> 8) ^ PPP_FCS16_TABLE[idx];
            }
            let fcs = fcs ^ 0xffff;

            out.reserve(ppp_frame.len() * 2 + 10);
            out.push(0x7e);
            push_hdlc_byte(out, 0xff);
            push_hdlc_byte(out, 0x03);
            for &b in ppp_frame {
                push_hdlc_byte(out, b);
            }
            for b in fcs.to_le_bytes() {
                push_hdlc_byte(out, b);
            }
            out.push(0x7e);
            Ok(())
        }
    }
}

pub fn encode_f5_frame(mode: F5FramingMode, ppp_frame: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(ppp_frame.len() + 16);
    encode_f5_frame_into(mode, ppp_frame, &mut out)?;
    Ok(out)
}

#[inline]
fn strip_hdlc_addr_ctrl_offset(frame: &[u8]) -> usize {
    if frame.len() > 2 && frame[0] == 0xff && frame[1] == 0x03 {
        2
    } else {
        0
    }
}

/// Decodes one F5 frame (LengthPrefixed or RFC 1662 HDLC) from `raw` without 1-byte async reads
/// or `buf.drain(0..2)` memmoves. Returns `Ok(Some(consumed_bytes))` with the decoded PPP frame
/// written into `out`, `Ok(None)` if incomplete, or `Err` on bad framing or bad HDLC FCS.
pub fn try_decode_f5_frame(
    mode: F5FramingMode,
    raw: &[u8],
    out: &mut Vec<u8>,
) -> Result<Option<usize>> {
    match mode {
        F5FramingMode::LengthPrefixed => {
            if raw.len() < 2 {
                return Ok(None);
            }
            let len = u16::from_be_bytes([raw[0], raw[1]]) as usize;
            if len == 0 || len > MAX_F5_PPP_FRAME {
                bail!("invalid F5 length-prefixed PPP frame length {len}");
            }
            let total = 2 + len;
            if raw.len() < total {
                return Ok(None);
            }
            let payload = &raw[2..total];
            let offset = strip_hdlc_addr_ctrl_offset(payload);
            out.clear();
            out.extend_from_slice(&payload[offset..]);
            Ok(Some(total))
        }
        F5FramingMode::Hdlc => {
            let mut idx = 0usize;
            // Find opening 0x7e flag
            while idx < raw.len() && raw[idx] != 0x7e {
                idx += 1;
            }
            if idx >= raw.len() {
                // No flag seen yet; wait for an opening flag.
                return Ok(None);
            }
            // Skip repeated 0x7e flags
            while idx < raw.len() && raw[idx] == 0x7e {
                idx += 1;
            }
            let mut escaped = false;
            out.clear();
            while idx < raw.len() {
                let b = raw[idx];
                idx += 1;
                if b == 0x7e {
                    if out.is_empty() {
                        continue;
                    }
                    // Reject short or bad-FCS frames instead of forwarding corrupted bytes.
                    if out.len() < 4 {
                        let len = out.len();
                        out.clear();
                        bail!("F5 HDLC PPP frame too short ({len} bytes)");
                    }
                    let split = out.len() - 2;
                    let got_fcs = u16::from_le_bytes([out[split], out[split + 1]]);
                    if ppp_fcs16(&out[..split]) != got_fcs {
                        out.clear();
                        bail!("F5 HDLC PPP frame failed FCS-16 check");
                    }
                    out.truncate(split);
                    let offset = strip_hdlc_addr_ctrl_offset(out);
                    if offset > 0 {
                        // Copy slice tail down via copy_within instead of drain
                        let remaining = out.len() - offset;
                        out.copy_within(offset.., 0);
                        out.truncate(remaining);
                    }
                    // Leave the closing 0x7e flag unread so back-to-back frames sharing a single
                    // RFC 1662 delimiter decode cleanly (repeated flags are skipped on entry).
                    return Ok(Some(idx - 1));
                }
                if escaped {
                    out.push(b ^ 0x20);
                    escaped = false;
                } else if b == 0x7d {
                    escaped = true;
                } else {
                    out.push(b);
                }
                if out.len() > MAX_F5_PPP_FRAME + 6 {
                    out.clear();
                    bail!("F5 HDLC PPP frame exceeded maximum size");
                }
            }
            // Frame is incomplete; wait for more bytes.
            out.clear();
            Ok(None)
        }
    }
}

fn hdlc_error_recovery_offset(raw: &[u8]) -> Option<usize> {
    // Find opening 0x7e, skip repeated 0x7e flags (matching try_decode_f5_frame),
    // then advance to the closing 0x7e while keeping it unread as the next frame's opener.
    let first = raw.iter().position(|&b| b == 0x7e)?;
    let mut idx = first;
    while idx < raw.len() && raw[idx] == 0x7e {
        idx += 1;
    }
    raw[idx..]
        .iter()
        .position(|&b| b == 0x7e)
        .map(|rel| idx + rel)
}

/// Buffered reader wrapper for standalone/negotiation F5 frame reads (avoids 1-byte async reads
/// while preserving pipelined bytes across consecutive calls).
pub struct F5BufferedReader<R> {
    pub inner: R,
    buf: Vec<u8>,
    pos: usize,
}

impl<R> F5BufferedReader<R> {
    pub fn with_initial(inner: R, initial: Vec<u8>) -> Self {
        let mut buf = initial;
        buf.reserve(8192);
        Self { inner, buf, pos: 0 }
    }

    pub fn into_parts(mut self) -> (R, Vec<u8>) {
        let leftover = if self.pos < self.buf.len() {
            self.buf.split_off(self.pos)
        } else {
            Vec::new()
        };
        (self.inner, leftover)
    }
}

impl<R: AsyncRead + Unpin> F5BufferedReader<R> {
    pub async fn read_frame(&mut self, mode: F5FramingMode, out: &mut Vec<u8>) -> Result<()> {
        loop {
            match try_decode_f5_frame(mode, &self.buf[self.pos..], out) {
                Ok(Some(consumed)) => {
                    self.pos += consumed;
                    if self.pos == self.buf.len() {
                        self.buf.clear();
                        self.pos = 0;
                    } else if self.pos >= 16 * 1024 && self.pos * 2 >= self.buf.len() {
                        self.buf.drain(..self.pos);
                        self.pos = 0;
                    }
                    return Ok(());
                }
                Ok(None) => {
                    if self.buf.len().saturating_sub(self.pos) > MAX_F5_PPP_FRAME * 2 + 64 {
                        bail!("F5 PPP frame buffer exceeded maximum size");
                    }
                    let n = self.inner.read_buf(&mut self.buf).await?;
                    if n == 0 {
                        bail!("unexpected EOF reading F5 PPP frame");
                    }
                }
                Err(e) => {
                    // Advance to the corrupt frame's closing 0x7e delimiter, keeping it unread
                    // so back-to-back frames sharing a single RFC 1662 delimiter decode cleanly.
                    if mode == F5FramingMode::Hdlc {
                        if let Some(rel) = hdlc_error_recovery_offset(&self.buf[self.pos..]) {
                            self.pos += rel;
                        }
                    }
                    return Err(e);
                }
            }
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
            let offset = strip_hdlc_addr_ctrl_offset(buf);
            if offset > 0 {
                let remaining = buf.len() - offset;
                buf.copy_within(offset.., 0);
                buf.truncate(remaining);
            }
            Ok(())
        }
        F5FramingMode::Hdlc => {
            let mut byte = [0u8; 1];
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
            if buf.len() < 4 {
                bail!("F5 HDLC PPP frame too short ({} bytes)", buf.len());
            }
            let split = buf.len() - 2;
            let got_fcs = u16::from_le_bytes([buf[split], buf[split + 1]]);
            if ppp_fcs16(&buf[..split]) != got_fcs {
                buf.clear();
                bail!("F5 HDLC PPP frame failed FCS-16 check");
            }
            buf.truncate(split);
            let offset = strip_hdlc_addr_ctrl_offset(buf);
            if offset > 0 {
                let remaining = buf.len() - offset;
                buf.copy_within(offset.., 0);
                buf.truncate(remaining);
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    fn ppp_fcs16_bitwise_ref(data: &[u8]) -> u16 {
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

    #[test]
    fn test_fcs16_table_matches_bitwise_reference() {
        let samples: &[&[u8]] = &[
            b"",
            b"123456789",
            &[0xff, 0x03, 0x00, 0x21, 0x45, 0x00, 0x7e, 0x7d],
        ];
        for s in samples {
            assert_eq!(ppp_fcs16(s), ppp_fcs16_bitwise_ref(s));
        }
    }

    #[tokio::test]
    async fn test_f5_length_prefixed_and_hdlc_roundtrips_and_bad_fcs_rejected() {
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

        // RFC 1662 HDLC mode with buffered reader + embedded 0x7e and 0x7d bytes
        let (c2, mut s2) = duplex(512);
        write_f5_frame(&mut s2, F5FramingMode::Hdlc, &payload)
            .await
            .unwrap();
        write_f5_frame(&mut s2, F5FramingMode::Hdlc, &payload)
            .await
            .unwrap();
        let mut reader = F5BufferedReader::with_initial(c2, Vec::new());
        let mut out2 = Vec::new();
        reader
            .read_frame(F5FramingMode::Hdlc, &mut out2)
            .await
            .unwrap();
        assert_eq!(out2, payload);
        reader
            .read_frame(F5FramingMode::Hdlc, &mut out2)
            .await
            .unwrap();
        assert_eq!(out2, payload);

        // Corrupt FCS must be rejected
        let mut bad_frame = encode_f5_frame(F5FramingMode::Hdlc, &payload).unwrap();
        let len = bad_frame.len();
        bad_frame[len - 2] ^= 0xff;
        assert!(try_decode_f5_frame(F5FramingMode::Hdlc, &bad_frame, &mut out2).is_err());

        let (mut c3, mut s3) = duplex(512);
        s3.write_all(&bad_frame).await.unwrap();
        assert!(read_f5_frame(&mut c3, F5FramingMode::Hdlc, &mut out2)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_buffered_reader_hdlc_error_recovery_preserves_shared_delimiter() {
        let good_payload = vec![0x00, 0x21, 0x45, 0x00, 0x7e, 0x7d, 0x0a, 0x01, 0x02, 0x03];
        let good_frame = encode_f5_frame(F5FramingMode::Hdlc, &good_payload).unwrap();

        let mut bad_frame = encode_f5_frame(F5FramingMode::Hdlc, &good_payload).unwrap();
        let blen = bad_frame.len();
        bad_frame[blen - 2] ^= 0xff;

        // 1. Single opening 0x7e + bad FCS + shared closing 0x7e + good frame
        let mut wire1 = bad_frame.clone();
        wire1.extend_from_slice(&good_frame[1..]); // share single 0x7e delimiter
        let mut reader1 = F5BufferedReader::with_initial(tokio::io::empty(), wire1);
        let mut out = Vec::new();
        assert!(reader1
            .read_frame(F5FramingMode::Hdlc, &mut out)
            .await
            .is_err());
        reader1
            .read_frame(F5FramingMode::Hdlc, &mut out)
            .await
            .expect("good frame after shared 0x7e must decode");
        assert_eq!(out, good_payload);

        // 2. Repeated opening 0x7e flags + bad FCS + shared closing 0x7e + good frame
        let mut wire2 = vec![0x7e];
        wire2.extend_from_slice(&bad_frame);
        wire2.extend_from_slice(&good_frame[1..]);
        let mut reader2 = F5BufferedReader::with_initial(tokio::io::empty(), wire2);
        assert!(reader2
            .read_frame(F5FramingMode::Hdlc, &mut out)
            .await
            .is_err());
        reader2
            .read_frame(F5FramingMode::Hdlc, &mut out)
            .await
            .expect("good frame after repeated opener + shared 0x7e must decode");
        assert_eq!(out, good_payload);

        // 3. Short frame + shared closing 0x7e + good frame
        let mut wire3 = vec![0x7e, 0x01, 0x02];
        wire3.extend_from_slice(&good_frame);
        let mut reader3 = F5BufferedReader::with_initial(tokio::io::empty(), wire3);
        assert!(reader3
            .read_frame(F5FramingMode::Hdlc, &mut out)
            .await
            .is_err());
        reader3
            .read_frame(F5FramingMode::Hdlc, &mut out)
            .await
            .expect("good frame after short frame sharing 0x7e must decode");
        assert_eq!(out, good_payload);
    }
}
