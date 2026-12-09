//! Pure-Rust decoder for FreeArc's **`mm`** multimedia channel-delta filter
//! (`Compression/MM/mm.cpp` by Bulat Ziganshin).
//!
//! Stream layout:
//! - `header[0] == 0`: raw passthrough (autodetection fell back to storing).
//! - `header[0] == 1`:
//!   - `header[1]`: `num_chan` (channels per frame, 1..=255)
//!   - `header[2]`: `word_size` (bits per channel sample; `byte_size = (word_size + 7) / 8` in `1..=4`)
//!   - `u32 LE`: `offset` (verbatim file header copied before filtered samples, e.g. WAV header)
//!   - `offset` bytes: verbatim header
//!   - `align_skip` zero-padding bytes so `(3 + 4 + offset + align_skip) % (num_chan * byte_size) == 0`
//!   - remaining bytes: per-channel cumulative delta stream (`undiff1`..`undiff4`)

use std::io::{Read, Write};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

const BUF_SIZE: usize = 64 * 1024;

fn read_full(r: &mut dyn Read, buf: &mut [u8]) -> Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match r.read(&mut buf[total..])? {
            0 => break,
            n => total += n,
        }
    }
    Ok(total)
}

fn copy_exact_streaming(r: &mut dyn Read, w: &mut dyn Write, mut len: u64) -> Result<()> {
    let mut buf = [0u8; BUF_SIZE];
    while len > 0 {
        let take = (len as usize).min(buf.len());
        r.read_exact(&mut buf[..take])?;
        w.write_all(&buf[..take])?;
        len -= take as u64;
    }
    Ok(())
}

fn undiff1(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let usable = (buf.len() / num_chan) * num_chan;
    for frame in buf[..usable].chunks_exact_mut(num_chan) {
        for (c, b) in frame.iter_mut().enumerate() {
            let v = (base[c] as u8).wrapping_add(*b);
            base[c] = v as u32;
            *b = v;
        }
    }
}

fn undiff2(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let frame_bytes = num_chan * 2;
    let usable = (buf.len() / frame_bytes) * frame_bytes;
    for frame in buf[..usable].chunks_exact_mut(frame_bytes) {
        for c in 0..num_chan {
            let off = c * 2;
            let diff = u16::from_le_bytes([frame[off], frame[off + 1]]);
            let v = (base[c] as u16).wrapping_add(diff);
            base[c] = v as u32;
            frame[off..off + 2].copy_from_slice(&v.to_le_bytes());
        }
    }
}

fn undiff3(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let frame_bytes = num_chan * 3;
    let usable = (buf.len() / frame_bytes) * frame_bytes;
    for frame in buf[..usable].chunks_exact_mut(frame_bytes) {
        for c in 0..num_chan {
            let off = c * 3;
            let diff = (frame[off] as u32)
                | ((frame[off + 1] as u32) << 8)
                | ((frame[off + 2] as u32) << 16);
            let v = base[c].wrapping_add(diff) & 0x00FF_FFFF;
            base[c] = v;
            frame[off] = (v & 0xFF) as u8;
            frame[off + 1] = ((v >> 8) & 0xFF) as u8;
            frame[off + 2] = ((v >> 16) & 0xFF) as u8;
        }
    }
}

fn undiff4(buf: &mut [u8], num_chan: usize, base: &mut [u32]) {
    let frame_bytes = num_chan * 4;
    let usable = (buf.len() / frame_bytes) * frame_bytes;
    for frame in buf[..usable].chunks_exact_mut(frame_bytes) {
        for c in 0..num_chan {
            let off = c * 4;
            let diff = u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
            let v = base[c].wrapping_add(diff);
            base[c] = v;
            frame[off..off + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// Decode a FreeArc `mm` stream from `input` into `output`.
pub fn decode_mm_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut flag = [0u8; 1];
    match input.read(&mut flag)? {
        0 => return Ok(0),
        _ => {}
    }

    if flag[0] == 0 {
        let mut buf = [0u8; BUF_SIZE];
        let mut total = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
            total += n as u64;
        }
        return Ok(total);
    }

    if (flag[0] & !1) != 0 {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("mm unsupported header flags: 0x{:02x}", flag[0]),
        });
    }

    let mut hdr = [0u8; 2];
    input.read_exact(&mut hdr)?;
    let num_chan = hdr[0] as usize;
    let word_size = hdr[1] as usize;
    let byte_size = word_size.div_ceil(8);
    if num_chan == 0 || !(1..=4).contains(&byte_size) {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("mm invalid format (num_chan={num_chan}, word_size={word_size})"),
        });
    }

    let mut off_bytes = [0u8; 4];
    input.read_exact(&mut off_bytes)?;
    let offset = u32::from_le_bytes(off_bytes) as u64;

    // Copy original verbatim header (streaming, no huge allocation).
    copy_exact_streaming(input, output, offset)?;
    let mut total_out = offset;

    let frame_bytes = num_chan * byte_size;
    let hdr_total = 7u64 + offset;
    let rem = (hdr_total % frame_bytes as u64) as usize;
    let align_skip = if rem == 0 { 0 } else { frame_bytes - rem };
    if align_skip > 0 {
        let mut discard = vec![0u8; align_skip];
        input.read_exact(&mut discard)?;
    }

    let chunk_size = (BUF_SIZE / frame_bytes).max(1) * frame_bytes;
    let mut buf = vec![0u8; chunk_size];
    let mut base = vec![0u32; num_chan];

    loop {
        let n = read_full(input, &mut buf)?;
        if n == 0 {
            break;
        }
        match byte_size {
            1 => undiff1(&mut buf[..n], num_chan, &mut base),
            2 => undiff2(&mut buf[..n], num_chan, &mut base),
            3 => undiff3(&mut buf[..n], num_chan, &mut base),
            4 => undiff4(&mut buf[..n], num_chan, &mut base),
            _ => unreachable!(),
        }
        output.write_all(&buf[..n])?;
        total_out += n as u64;
    }

    Ok(total_out)
}

/// Native Rust FreeArc `mm` multimedia filter decoder.
pub struct MmCodec;

impl CodecDecoder for MmCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "mm".to_string(),
            kind: CodecKind::Native,
            available: true,
            description: "FreeArc MM multimedia channel-delta filter (pure Rust)".to_string(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        decode_mm_stream(input, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn encode_mm(header: &[u8], num_chan: u8, word_size: u8, samples: &[u8]) -> Vec<u8> {
        let byte_size = (word_size as usize).div_ceil(8);
        let frame_bytes = (num_chan as usize) * byte_size;
        let mut out = Vec::new();
        out.push(1);
        out.push(num_chan);
        out.push(word_size);
        out.extend_from_slice(&(header.len() as u32).to_le_bytes());
        out.extend_from_slice(header);
        let rem = out.len() % frame_bytes;
        if rem != 0 {
            out.resize(out.len() + (frame_bytes - rem), 0);
        }
        let mut diffed = samples.to_vec();
        let usable = (diffed.len() / frame_bytes) * frame_bytes;
        let mut prev = vec![0u32; num_chan as usize];
        for frame in diffed[..usable].chunks_exact_mut(frame_bytes) {
            for c in 0..num_chan as usize {
                let off = c * byte_size;
                match byte_size {
                    1 => {
                        let cur = frame[off];
                        frame[off] = cur.wrapping_sub(prev[c] as u8);
                        prev[c] = cur as u32;
                    }
                    2 => {
                        let cur = u16::from_le_bytes([frame[off], frame[off + 1]]);
                        let d = cur.wrapping_sub(prev[c] as u16);
                        frame[off..off + 2].copy_from_slice(&d.to_le_bytes());
                        prev[c] = cur as u32;
                    }
                    3 => {
                        let cur = (frame[off] as u32)
                            | ((frame[off + 1] as u32) << 8)
                            | ((frame[off + 2] as u32) << 16);
                        let d = cur.wrapping_sub(prev[c]) & 0x00FF_FFFF;
                        frame[off] = (d & 0xFF) as u8;
                        frame[off + 1] = ((d >> 8) & 0xFF) as u8;
                        frame[off + 2] = ((d >> 16) & 0xFF) as u8;
                        prev[c] = cur;
                    }
                    4 => {
                        let cur = u32::from_le_bytes(frame[off..off + 4].try_into().unwrap());
                        let d = cur.wrapping_sub(prev[c]);
                        frame[off..off + 4].copy_from_slice(&d.to_le_bytes());
                        prev[c] = cur;
                    }
                    _ => unreachable!(),
                }
            }
        }
        out.extend_from_slice(&diffed);
        out
    }

    #[test]
    fn mm_roundtrip_all_word_sizes_and_passthrough() {
        // Passthrough mode (flag = 0)
        let mut raw = vec![0u8];
        raw.extend_from_slice(b"hello mm passthrough");
        let mut out = Vec::new();
        decode_mm_stream(&mut Cursor::new(&raw), &mut out).unwrap();
        assert_eq!(out, b"hello mm passthrough");

        let hdr = b"RIFF_WAV_HDR!";
        for (ch, bits) in [(1u8, 8u8), (2, 16), (3, 24), (2, 32)] {
            let samples: Vec<u8> = (0..257u32).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect();
            let enc = encode_mm(hdr, ch, bits, &samples);
            let mut dec = Vec::new();
            let n = decode_mm_stream(&mut Cursor::new(&enc), &mut dec).unwrap();
            let mut expected = hdr.to_vec();
            expected.extend_from_slice(&samples);
            assert_eq!(dec, expected, "mismatch for ch={ch} bits={bits}");
            assert_eq!(n as usize, expected.len());
        }
    }

    #[test]
    fn mm_rejects_invalid_headers() {
        let mut out = Vec::new();
        assert!(decode_mm_stream(&mut Cursor::new(&[0x02, 2, 16]), &mut out).is_err());
        assert!(decode_mm_stream(&mut Cursor::new(&[0x01, 0, 16]), &mut out).is_err());
        assert!(decode_mm_stream(&mut Cursor::new(&[0x01, 2, 64]), &mut out).is_err());
    }
}
