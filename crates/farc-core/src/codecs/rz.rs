//! Native Rust foundation for Christian Martelock's **Razor (`rz` / `rzs` / `rzw`)** decoder.
//!
//! Reverse-engineered from `rz-1.03.7-stdio.exe` / `rz.exe` (MinGW-w64 x86-64):
//! - Container magic: `"CM(\x05"` (`0x05284D43`), followed by CRC-32-protected chunks:
//!   `[len: u24_le][crc32_ieee(len_bytes || payload): u32_le][payload: len bytes]`.
//! - Entropy coder: **2-way interleaved 32-bit rANS** reading 16-bit words backwards from each
//!   chunk (`renorm <= 0xFFFF`):
//!   - 12-bit binary probability coder (`scale = 4096`) backed by a 256-state exponential-decay FSM.
//!   - 14-bit multi-symbol adaptive CDF coder (`scale = 16384`, rate shift 7) for N = 16/17/22/32.
//!   - Elias/Golomb-like varint coder over a 6-bit binary tree + raw uniform bits.
//! - Pipeline stages (in progress):
//!   1. Long-range deduplicator (`vtable1::slot[2]`, `0x415590`)
//!   2. x86/Delta pre-filter (`vtable2::slot[2]`, `0x401630`)
//!   3. Core LZ/ROLZ + rANS + 16-symbol CDF decoder (`vtable3::slot[4]`, `0x4022c0`)

use std::sync::OnceLock;

use crate::error::{FarcError, Result};

/// Razor archive magic `"CM(\x05"`.
pub const RZ_MAGIC: [u8; 4] = [b'C', b'M', b'(', 0x05];

/// Symmetric 32-to-8 bucket quantizer (`0x42c3a0` in `rz-1.03.7-stdio.exe`).
const QUANT_32: [u8; 32] = [
    0, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 7,
];

/// Precomputed 256-state binary FSM table (`0x431f60` / `0x428760` in `rz-1.03.7-stdio.exe`).
pub struct RzFsmTable {
    /// Transition table: `next[state][bit]` (0 or 1).
    pub next: [[u8; 2]; 256],
    /// Quantized probability bucket (`0..=7`) for 2D context mixing (`0x431f60 + 0x200`).
    pub bucket: [u8; 256],
    /// 12-bit probability `P(bit = 1)` in `0..4096` (`0x431f60 + 0x300`).
    pub prob: [u32; 256],
}

impl RzFsmTable {
    pub fn global() -> &'static Self {
        static TABLE: OnceLock<RzFsmTable> = OnceLock::new();
        TABLE.get_or_init(Self::build)
    }

    /// Exact port of `0x428760..0x428871` in `rz-1.03.7-stdio.exe`.
    fn build() -> Self {
        let mut next = [[0u8; 2]; 256];
        let mut bucket = [0u8; 256];
        let mut prob_raw = [0u32; 256];

        prob_raw[128] = 0x8000_0000;
        next[128] = [0x7F, 0x81];

        let mut p = 0x8000_0000u32;
        for i in (1usize..=127).rev() {
            p = p.wrapping_sub(p >> 5);
            prob_raw[i] = p;
            let mirror = p.wrapping_neg();
            prob_raw[256 - i] = mirror;

            let mut p_up = p.wrapping_add(mirror >> 5);
            p_up = p_up.wrapping_sub(p_up >> 6);

            let mut j = i + 1;
            while j < 255 && p_up > prob_raw[j] {
                j += 1;
            }

            let down = if i > 1 { i - 1 } else { i };
            next[i][0] = down as u8;
            next[i][1] = j as u8;
            next[256 - i][0] = (256 - j) as u8;
            next[256 - i][1] = (256 - down) as u8;
        }

        let mut prob = [0u32; 256];
        for s in 1..256 {
            let raw = prob_raw[s];
            bucket[s] = QUANT_32[(raw >> 27) as usize];
            prob[s] = raw >> 20;
        }

        Self { next, bucket, prob }
    }
}

/// Build an adaptive 14-bit (`0x4000`) CDF update target table for an alphabet of `n` symbols
/// (exact port of `0x41b920` in `rz-1.03.7-stdio.exe`).
pub fn build_cdf_update_table(n: usize) -> Vec<[u16; 32]> {
    let aligned = (n + 7) & !7;
    let base = (0x407Fu32 - n as u32) as u16;
    let mut table = vec![[0u16; 32]; n];

    for (sym, row) in table.iter_mut().enumerate() {
        for j in 0..=sym {
            row[j] = j as u16;
        }
        for j in (sym + 1)..n {
            row[j] = base.wrapping_add(j as u16);
        }
        for j in n..aligned.min(32) {
            row[j] = 0x4000;
        }
    }
    table
}

/// Update an adaptive 14-bit CDF in place with rate shift 7 (exact port of `0x421ad0` / `0x41e010` / `0x41ec10` / `0x41e070`).
#[inline]
pub fn update_cdf(cdf: &mut [u16], target_row: &[u16; 32]) {
    for (c, &t) in cdf.iter_mut().zip(target_row.iter()) {
        let diff = (t as i16).wrapping_sub(*c as i16);
        *c = (*c as i16).wrapping_add(diff >> 7) as u16;
    }
}

/// A single CRC-32-verified chunk inside a Razor (`.rz`) stream.
#[derive(Debug, Clone)]
pub struct RzChunk<'a> {
    pub offset: usize,
    pub payload: &'a [u8],
}

/// Parse and IEEE CRC-32 verify one Razor chunk at `buf[pos..]` (`chunk_read_417cd0`).
pub fn read_rz_chunk<'a>(buf: &'a [u8], pos: usize) -> Result<(RzChunk<'a>, usize)> {
    if pos + 7 > buf.len() {
        return Err(FarcError::UnexpectedEof("rz chunk header"));
    }
    let clen =
        (buf[pos] as usize) | ((buf[pos + 1] as usize) << 8) | ((buf[pos + 2] as usize) << 16);
    let crc_exp = u32::from_le_bytes([buf[pos + 3], buf[pos + 4], buf[pos + 5], buf[pos + 6]]);
    let payload_start = pos + 7;
    let payload_end = payload_start + clen;
    if payload_end > buf.len() {
        return Err(FarcError::UnexpectedEof("rz chunk payload"));
    }
    let payload = &buf[payload_start..payload_end];

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[pos..pos + 3]);
    hasher.update(payload);
    let crc_got = hasher.finalize();
    if crc_got != crc_exp {
        return Err(FarcError::CrcMismatch {
            expected: crc_exp,
            actual: crc_got,
        });
    }

    Ok((
        RzChunk {
            offset: pos,
            payload,
        },
        payload_end,
    ))
}

/// Parse a Razor `.rz` stream (either raw `rzw` starting with `"CM(\x05"`, or `rzs` with
/// 16-byte `[orig_size: u64][comp_size: u64]` stdio framing) into verified chunks.
pub fn parse_rz_chunks(raw: &[u8]) -> Result<(Option<u64>, Vec<RzChunk<'_>>)> {
    let (orig_size, rz) = if raw.starts_with(&RZ_MAGIC) {
        (None, raw)
    } else if raw.len() >= 20 && raw[16..20] == RZ_MAGIC {
        let orig = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        (Some(orig), &raw[16..])
    } else {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: "invalid Razor (rz) signature (expected 'CM(\\x05')".to_string(),
        });
    };

    // Standard `rzw` starts chunk 0 at offset 4 (`CM(\x05` + chunk0);
    // `rz-1.03.7-stdio` (`rzs`) writes a 3-byte `06 00 00` prefix before chunk 0 (offset 7).
    let start = if read_rz_chunk(rz, 4).is_ok() {
        4
    } else if read_rz_chunk(rz, 7).is_ok() {
        7
    } else {
        return Err(FarcError::CorruptedBlock {
            offset: 4,
            reason: "failed to locate valid initial Razor chunk".to_string(),
        });
    };

    let mut chunks = Vec::new();
    let mut pos = start;
    while pos + 7 <= rz.len() {
        let (chunk, next_pos) = read_rz_chunk(rz, pos)?;
        chunks.push(chunk);
        pos = next_pos;
    }

    Ok((orig_size, chunks))
}

/// Read an LSB-continuation varint from a Razor metadata buffer (`0x41a820`).
pub fn read_rz_varint(buf: &mut &[u8]) -> Result<u64> {
    let (&b, rest) = buf
        .split_first()
        .ok_or(FarcError::UnexpectedEof("rz varint"))?;
    *buf = rest;
    if (b & 1) == 0 {
        Ok((b >> 1) as u64)
    } else {
        let hi = read_rz_varint(buf)?;
        Ok(((hi << 8) | (b as u64)) >> 1)
    }
}

/// 2-way interleaved 32-bit rANS decoder reading 16-bit words backwards from a sequence of chunks
/// (exact port of `0x417e00`, `0x417f00`, `0x417f40`, `0x417fe0`).
pub struct RansDecoder<'a> {
    chunks: Vec<&'a [u8]>,
    next_chunk: usize,
    words: &'a [u8],
    word_pos: usize,
    pub state0: u32,
    pub state1: u32,
}

impl<'a> RansDecoder<'a> {
    pub fn new(chunks: Vec<&'a [u8]>) -> Result<Self> {
        let mut dec = Self {
            chunks,
            next_chunk: 0,
            words: &[],
            word_pos: 0,
            state0: 0,
            state1: 0,
        };
        dec.load_next_chunk()?;
        Ok(dec)
    }

    fn load_next_chunk(&mut self) -> Result<()> {
        let chunk = self
            .chunks
            .get(self.next_chunk)
            .copied()
            .ok_or(FarcError::UnexpectedEof("rz rANS chunk stream"))?;
        self.next_chunk += 1;
        let word_count = chunk.len() / 2;
        if word_count < 4 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: "rz rANS chunk shorter than 8 bytes".to_string(),
            });
        }
        let read_w = |idx: usize| -> u32 {
            u16::from_le_bytes([chunk[idx * 2], chunk[idx * 2 + 1]]) as u32
        };
        self.state0 = (read_w(word_count - 1) << 16) | read_w(word_count - 2);
        self.state1 = (read_w(word_count - 3) << 16) | read_w(word_count - 4);
        self.words = chunk;
        self.word_pos = word_count - 4;
        Ok(())
    }

    #[inline]
    fn renorm(&mut self) -> Result<()> {
        if self.word_pos == 0 {
            return self.load_next_chunk();
        }
        self.word_pos -= 1;
        let idx = self.word_pos * 2;
        let w = u16::from_le_bytes([self.words[idx], self.words[idx + 1]]) as u32;
        self.state0 = (self.state0 << 16) | w;
        Ok(())
    }

    #[inline]
    fn swap_and_renorm(&mut self) -> Result<()> {
        std::mem::swap(&mut self.state0, &mut self.state1);
        if self.state0 <= 0xFFFF {
            self.renorm()?;
        }
        Ok(())
    }

    /// Decode `nbits` uniform raw bits (`0x417f40`).
    pub fn decode_bits(&mut self, nbits: u32) -> Result<u32> {
        if nbits == 0 {
            return Ok(0);
        }
        if nbits > 16 {
            let hi = self.decode_bits(nbits - 16)?;
            let lo = self.decode_bits(16)?;
            return Ok((hi << 16) | lo);
        }
        self.swap_and_renorm()?;
        let mask = (1u32 << nbits) - 1;
        let val = self.state0 & mask;
        self.state0 >>= nbits;
        Ok(val)
    }

    /// Decode 1 bit with a 256-state FSM context (`0x417fe0` inner step).
    #[inline]
    pub fn decode_bit_fsm(&mut self, ctx: &mut u8) -> Result<u32> {
        self.swap_and_renorm()?;
        let fsm = RzFsmTable::global();
        let st = *ctx as usize;
        let prob = fsm.prob[st];
        let slot = self.state0 & 0xFFF;
        let q = self.state0 >> 12;
        if slot < prob {
            self.state0 = q.wrapping_mul(prob).wrapping_add(slot);
            *ctx = fsm.next[st][1];
            Ok(1)
        } else {
            self.state0 = self.state0.wrapping_sub((q + 1).wrapping_mul(prob));
            *ctx = fsm.next[st][0];
            Ok(0)
        }
    }

    /// Decode a Razor Elias/Golomb varint using a 64-byte FSM tree (`0x417fe0`).
    pub fn decode_varint(&mut self, tree_ctx: &mut [u8; 64]) -> Result<u64> {
        let mut node: u32 = 0x0200_0001;
        while (node as i32) >= 0 {
            let idx = (node & 0xFFFF) as usize;
            let bit = self.decode_bit_fsm(&mut tree_ctx[idx])?;
            node = (node << 1) | bit;
        }
        let nbits = node & 0x3F;
        let extra = if nbits == 0 {
            0u64
        } else if nbits > 32 {
            let hi = self.decode_bits(nbits - 32)? as u64;
            let lo = self.decode_bits(32)? as u64;
            (hi << 32) | lo
        } else {
            self.decode_bits(nbits)? as u64
        };
        Ok(((1u64 << nbits) | extra) - 1)
    }

    /// Decode a symbol from a 14-bit (`0x4000`) adaptive CDF (`cdf[0] == 0`, strictly increasing).
    #[inline]
    pub fn decode_cdf_14(&mut self, cdf: &[u16]) -> Result<usize> {
        self.swap_and_renorm()?;
        let slot = (self.state0 & 0x3FFF) as u16;
        let q = self.state0 >> 14;
        // Largest index `sym` with `cdf[sym] <= slot`
        let mut sym = 0usize;
        for (i, &c) in cdf.iter().enumerate() {
            if c <= slot {
                sym = i;
            } else {
                break;
            }
        }
        let lo = cdf[sym] as u32;
        let hi = if sym + 1 < cdf.len() {
            cdf[sym + 1] as u32
        } else {
            0x4000
        };
        let freq = (hi.wrapping_sub(lo)) & 0x3FFF;
        self.state0 = q.wrapping_mul(freq).wrapping_add((slot as u32) - lo);
        Ok(sym)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsm_table_is_symmetric_and_valid() {
        let fsm = RzFsmTable::global();
        assert_eq!(fsm.prob[128], 2048);
        assert_eq!(fsm.next[128], [127, 129]);
        for i in 1..=127 {
            let sum = fsm.prob[i] + fsm.prob[256 - i];
            assert!(sum == 4095 || sum == 4096, "sum={sum} at i={i}");
            assert!(fsm.prob[i] < 2048);
            assert!(fsm.bucket[i] <= 7);
        }
    }

    #[test]
    fn parses_synthetic_rz_chunks_and_varint() {
        let mut payload = vec![0u8; 8];
        // varint encoding for 0 -> 0x00, 5 -> 0x0A, 128 -> low byte (1 | 0) = 0x01, next = 0x02 -> ((2 << 8) | 1) >> 1 = 256
        payload[0] = 0x00;
        payload[1] = 0x0A;
        let mut rz = Vec::new();
        rz.extend_from_slice(&RZ_MAGIC);
        let len_bytes = [payload.len() as u8, 0, 0];
        let mut h = crc32fast::Hasher::new();
        h.update(&len_bytes);
        h.update(&payload);
        let crc = h.finalize();
        rz.extend_from_slice(&len_bytes);
        rz.extend_from_slice(&crc.to_le_bytes());
        rz.extend_from_slice(&payload);

        let (orig, chunks) = parse_rz_chunks(&rz).unwrap();
        assert_eq!(orig, None);
        assert_eq!(chunks.len(), 1);
        let mut slice = chunks[0].payload;
        assert_eq!(read_rz_varint(&mut slice).unwrap(), 0);
        assert_eq!(read_rz_varint(&mut slice).unwrap(), 5);
    }

    #[test]
    fn cdf_update_table_matches_rz_formula() {
        let tbl = build_cdf_update_table(16);
        assert_eq!(tbl.len(), 16);
        assert_eq!(tbl[0][0], 0);
        assert_eq!(tbl[0][1], (0x407F - 16) + 1);
        assert_eq!(tbl[15][15], 15);
    }
}
