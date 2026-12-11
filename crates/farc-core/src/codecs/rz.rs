//! Native pure-Rust decoder for Christian Martelock's **Razor (`rz` / `rzs` / `rzw`)**.
//!
//! Reverse-engineered directly from `rz-1.03.7-stdio.exe` / `rz.exe` (MinGW-w64 x86-64):
//! - Container magic: `"CM(\x05"` (`0x05284D43`), followed by IEEE CRC-32-protected chunks:
//!   `[len: u24_le][crc32_ieee(len_bytes || payload): u32_le][payload: len bytes]`.
//!   Supports both standard seekable `rz` / `rzw` (directory chunk at `dir_offset`) and
//!   stdio streaming `rzs` (16-byte `[orig_size][comp_size]` framing + `06 00 00` prefix +
//!   on-demand sequential chunk queue).
//! - Entropy coder: **2-way interleaved 32-bit rANS** reading 16-bit words backwards from each
//!   chunk (`renorm <= 0xFFFF`):
//!   - 12-bit binary probability coder (`scale = 4096`) backed by a 256-state exponential-decay FSM
//!     and a 2D indirect context mixer (`8x8`).
//!   - 14-bit multi-symbol adaptive CDF coder (`scale = 16384`, rate shift 7) for N = 16/17/20/22/27/31/32.
//!   - Elias/Golomb-like varint coder over a 6-bit binary FSM tree + raw uniform bits.
//! - Full 3-stage decompression pipeline:
//!   1. **Stage 1**: Long-range deduplicator (`vtable1::slot[2]`, `0x415590`, stream 1).
//!   2. **Stage 2**: x86/x64 executable filter (`vtable2::slot[2]`, `0x401630`, stream 3 flags + stream 2 addresses).
//!   3. **Stage 3**: Core LZ/ROLZ + Literal/Match-Literal + REP + all 16 special modes
//!      (Delta-1/2/3/4, Delta-16 mono/stereo, Delta-32, RGB24/RGBA32 YCoCg-R, 2D RGB24 LMS image,
//!      8/16-bit mono/stereo Sign-LMS audio, Order-0 nibble, Raw 32B) (`0x4022c0`, stream 0/2/4).

use std::cell::RefCell;
use std::io::{Read, Write};
use std::rc::Rc;
use std::sync::OnceLock;

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

/// Razor archive magic `"CM(\x05"`.
pub const RZ_MAGIC: [u8; 4] = [b'C', b'M', b'(', 0x05];

// ---------------------------------------------------------------------------
// Static tables extracted from rz-1.03.7-stdio.exe (.rdata)
// ---------------------------------------------------------------------------

/// Symmetric 32-to-8 bucket quantizer (`0x42c3a0`).
const QUANT_32: [u8; 32] = [
    0, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4, 5, 5, 5, 5, 5, 6, 6, 7,
];

/// Literal previous-byte class map (`0x42b160`, 256 bytes -> `0..=12`).
const T_B160: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00..0x0F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x10..0x1F
    1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, // 0x20..0x2F
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 2, 2, 2, 2, 2, 2, // 0x30..0x3F
    2, 4, 5, 5, 5, 4, 5, 5, 5, 4, 5, 5, 5, 5, 5, 4, // 0x40..0x4F
    5, 5, 5, 5, 5, 4, 5, 5, 5, 5, 5, 6, 6, 6, 6, 6, // 0x50..0x5F
    6, 7, 8, 8, 8, 7, 8, 8, 8, 7, 8, 8, 8, 8, 8, 7, // 0x60..0x6F
    8, 8, 8, 8, 8, 7, 8, 8, 8, 8, 8, 9, 9, 9, 9, 9, // 0x70..0x7F
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, // 0x80..0x8F
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, // 0x90..0x9F
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, // 0xA0..0xAF
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, // 0xB0..0xBF
    11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, // 0xC0..0xCF
    11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 11, // 0xD0..0xDF
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, // 0xE0..0xEF
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, // 0xF0..0xFF
];

/// Literal mode selector by state (`0x42b140`, 14 bytes -> `0 | 1 | 2`).
const T_B140: [u8; 14] = [0, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 0];

/// State transition table (`0x42b0a0`, `5 * 14` bytes: `tok_type * 14 + state`).
const T_B0A0: [[u8; 14]; 5] = [
    [13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13],
    [7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10, 10, 10],
    [8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11, 11, 11],
    [9, 9, 9, 9, 9, 9, 9, 12, 12, 12, 12, 12, 12, 12],
    [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5, 6, 0],
];

/// REP base index (`0x42b120`), shift slot (`0x42b130`), and signed delta (`0x42b100`).
const T_B120: [u8; 16] = [0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1];
const T_B130: [u8; 16] = [0, 1, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3];
const T_B100: [i16; 16] = [0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3];

/// Initial weights for `cdf_rep_code` (`0x42b260`).
const REP_CODE_WEIGHTS: [u8; 16] = [64, 1, 1, 1, 8, 8, 8, 8, 4, 4, 1, 1, 1, 1, 1, 1];

// ---------------------------------------------------------------------------
// BaseExtraTable (13 static bucketing tables from 0x428db0)
// ---------------------------------------------------------------------------

struct BaseExtraTable {
    bits: &'static [u8],
    base: [u32; 32],
    offset: u32,
}

impl BaseExtraTable {
    const fn new(bits: &'static [u8], offset_idx: usize) -> Self {
        let mut base = [0u32; 32];
        let mut cur = 0u32;
        let mut i = 0;
        while i < bits.len() {
            base[i] = cur;
            cur = cur.wrapping_add(1u32 << bits[i]);
            i += 1;
        }
        let offset = base[offset_idx];
        Self { bits, base, offset }
    }
}

const TBL_REP_LEN: BaseExtraTable =
    BaseExtraTable::new(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 0], 0);
const W_REP_LEN: [u8; 16] = [1, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4];

const TBL_LZ_LEN: BaseExtraTable =
    BaseExtraTable::new(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6], 0);
const W_LZ_LEN: [u8; 16] = [1, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4];

const TBL_ROLZ_LEN: BaseExtraTable = BaseExtraTable::new(
    &[6, 5, 4, 3, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 4, 5, 6],
    10,
);
const W_ROLZ_LEN: [u8; 22] = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 8, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];

const TBL_LZ_DIST: BaseExtraTable = BaseExtraTable::new(
    &[
        8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    ],
    0,
);
const W_LZ_DIST: [u8; 22] = [4, 4, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1];

const TBL_ROLZ_IDX: BaseExtraTable = BaseExtraTable::new(
    &[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26,
    ],
    0,
);
const W_ROLZ_IDX: [u8; 27] = [
    8, 8, 8, 8, 8, 8, 8, 8, 4, 4, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
];

const TBL_DELTA8: BaseExtraTable =
    BaseExtraTable::new(&[0, 0, 1, 2, 3, 4, 5, 6, 6, 5, 4, 3, 2, 1, 0, 0], 0);

const TBL_DELTA16: BaseExtraTable = BaseExtraTable::new(
    &[
        0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4,
        3, 2, 1, 0, 0,
    ],
    0,
);

const TBL_DELTA32: BaseExtraTable = BaseExtraTable::new(
    &[
        31, 28, 26, 24, 22, 20, 18, 16, 14, 12, 10, 8, 6, 4, 2, 0, 2, 4, 6, 8, 10, 12, 14, 16, 18,
        20, 22, 24, 26, 28, 31,
    ],
    15,
);

const TBL_Y: BaseExtraTable =
    BaseExtraTable::new(&[7, 6, 5, 4, 3, 2, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7], 8);

const TBL_COCG: BaseExtraTable =
    BaseExtraTable::new(&[8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8], 8);

const TBL_RICE20: BaseExtraTable = BaseExtraTable::new(
    &[0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    0,
);

// ---------------------------------------------------------------------------
// Precomputed FSM & CDF Update Tables
// ---------------------------------------------------------------------------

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

struct GlobalCdfUpdates {
    t16: Vec<[u16; 32]>,
    t17: Vec<[u16; 32]>,
    t20: Vec<[u16; 32]>,
    t22: Vec<[u16; 32]>,
    t27: Vec<[u16; 32]>,
    t31: Vec<[u16; 32]>,
    t32: Vec<[u16; 32]>,
}

impl GlobalCdfUpdates {
    fn global() -> &'static Self {
        static UPD: OnceLock<GlobalCdfUpdates> = OnceLock::new();
        UPD.get_or_init(|| Self {
            t16: build_cdf_update_table(16),
            t17: build_cdf_update_table(17),
            t20: build_cdf_update_table(20),
            t22: build_cdf_update_table(22),
            t27: build_cdf_update_table(27),
            t31: build_cdf_update_table(31),
            t32: build_cdf_update_table(32),
        })
    }

    #[inline(always)]
    fn get(&self, n: usize) -> &[[u16; 32]] {
        match n {
            16 => &self.t16,
            17 => &self.t17,
            20 => &self.t20,
            22 => &self.t22,
            27 => &self.t27,
            31 => &self.t31,
            32 => &self.t32,
            _ => unreachable!("unsupported Razor CDF size {n}"),
        }
    }
}

/// Update an adaptive 14-bit CDF in place with rate shift 7 (exact port of `0x421ad0` / `0x41e010` / `0x41ec10` / `0x41e070`).
#[inline(always)]
pub fn update_cdf(cdf: &mut [u16], target_row: &[u16; 32]) {
    for (c, &t) in cdf.iter_mut().zip(target_row.iter()) {
        let diff = (t as i16).wrapping_sub(*c as i16);
        *c = (*c as i16).wrapping_add(diff >> 7) as u16;
    }
}

fn make_uniform_cdf<const M: usize>(n: usize) -> [u16; M] {
    let mut cdf = [0x4000u16; M];
    for (i, slot) in cdf.iter_mut().enumerate().take(n) {
        *slot = ((i * 0x4000) / n) as u16;
    }
    cdf
}

fn make_weighted_cdf<const M: usize>(weights: &[u8]) -> [u16; M] {
    let mut cdf = [0x4000u16; M];
    cdf[0] = 0;
    let tot: u32 = weights.iter().map(|&w| w as u32).sum();
    let mut cum = 0u32;
    for i in 0..(weights.len() - 1) {
        cum += weights[i] as u32;
        cdf[i + 1] = ((cum << 14) / tot) as u16;
    }
    cdf
}

// ---------------------------------------------------------------------------
// Container & Chunk Demuxer (`rz`, `rzw`, `rzs`)
// ---------------------------------------------------------------------------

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
    } else if raw.len() >= 8 && raw[4..8] == RZ_MAGIC {
        (None, &raw[4..])
    } else if raw.len() >= 20 && raw[16..20] == RZ_MAGIC {
        let orig = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        (Some(orig), &raw[16..])
    } else {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: "invalid Razor (rz) signature (expected 'CM(\\x05')".to_string(),
        });
    };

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

/// Chunk source feeding a `RansDecoder`: either a dedicated per-stream chunk list (`rzw`)
/// or a shared on-demand sequential chunk queue (`rzs` stdio streaming).
enum ChunkFeed<'a> {
    Dedicated {
        chunks: Vec<&'a [u8]>,
        next: usize,
    },
    SharedQueue {
        queue: Rc<RefCell<SeqQueue<'a>>>,
    },
}

struct SeqQueue<'a> {
    chunks: Vec<&'a [u8]>,
    next: usize,
}

impl<'a> ChunkFeed<'a> {
    fn next_chunk(&mut self) -> Result<&'a [u8]> {
        match self {
            ChunkFeed::Dedicated { chunks, next } => {
                let c = chunks
                    .get(*next)
                    .copied()
                    .ok_or(FarcError::UnexpectedEof("rz rANS chunk stream"))?;
                *next += 1;
                Ok(c)
            }
            ChunkFeed::SharedQueue { queue } => {
                let mut q = queue.borrow_mut();
                let c = q
                    .chunks
                    .get(q.next)
                    .copied()
                    .ok_or(FarcError::UnexpectedEof("rzs sequential chunk queue"))?;
                q.next += 1;
                Ok(c)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 2-Way Interleaved 32-bit rANS Decoder
// ---------------------------------------------------------------------------

/// 2-way interleaved 32-bit rANS decoder reading 16-bit words backwards from a sequence of chunks
/// (exact port of `0x417e00`, `0x417f00`, `0x417f40`, `0x417fe0`).
pub struct RansDecoder<'a> {
    feed: ChunkFeed<'a>,
    words: &'a [u8],
    word_pos: usize,
    pub state0: u32,
    pub state1: u32,
}

impl<'a> RansDecoder<'a> {
    pub fn new(chunks: Vec<&'a [u8]>) -> Result<Self> {
        Ok(Self {
            feed: ChunkFeed::Dedicated { chunks, next: 0 },
            words: &[],
            word_pos: 0,
            state0: 0,
            state1: 0,
        })
    }

    fn from_shared(queue: Rc<RefCell<SeqQueue<'a>>>) -> Self {
        Self {
            feed: ChunkFeed::SharedQueue { queue },
            words: &[],
            word_pos: 0,
            state0: 0,
            state1: 0,
        }
    }

    #[cold]
    fn load_next_chunk(&mut self) -> Result<()> {
        let chunk = self.feed.next_chunk()?;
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

    #[inline(always)]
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

    #[inline(always)]
    fn swap_and_renorm(&mut self) -> Result<()> {
        std::mem::swap(&mut self.state0, &mut self.state1);
        if self.state0 <= 0xFFFF {
            self.renorm()?;
        }
        Ok(())
    }

    /// Decode `nbits` uniform raw bits (`0x417f40`).
    #[inline]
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
    #[inline(always)]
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

    /// Decode 1 bit using a 16-bit adaptive probability (`scale = 12-bit = p >> 4`, rate shift `shift`).
    #[inline(always)]
    fn decode_bit_p16(&mut self, p16: &mut u16, shift: u32) -> Result<u32> {
        self.swap_and_renorm()?;
        let p = *p16;
        let prob = (p >> 4) as u32;
        let slot = self.state0 & 0xFFF;
        let q = self.state0 >> 12;
        if slot < prob {
            self.state0 = q.wrapping_mul(prob).wrapping_add(slot);
            *p16 = p.wrapping_add(p.wrapping_neg() >> shift);
            Ok(1)
        } else {
            self.state0 = self.state0.wrapping_sub((q + 1).wrapping_mul(prob));
            *p16 = p.wrapping_sub(p >> shift);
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
    #[inline(always)]
    pub fn decode_cdf_14(&mut self, cdf: &[u16]) -> Result<usize> {
        self.swap_and_renorm()?;
        let slot = (self.state0 & 0x3FFF) as u16;
        let q = self.state0 >> 14;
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

    /// Decode and adaptively update a 14-bit CDF of `n` active symbols (backed by `M`-element aligned array).
    #[inline(always)]
    fn decode_and_update_cdf<const M: usize>(&mut self, cdf: &mut [u16; M], n: usize) -> Result<usize> {
        self.swap_and_renorm()?;
        let slot = (self.state0 & 0x3FFF) as u16;
        let q = self.state0 >> 14;
        let mut sym = 0usize;
        for (i, &c) in cdf.iter().enumerate().take(n) {
            if c <= slot {
                sym = i;
            } else {
                break;
            }
        }
        let lo = cdf[sym] as u32;
        let hi = if sym + 1 < n {
            cdf[sym + 1] as u32
        } else {
            0x4000
        };
        let freq = (hi.wrapping_sub(lo)) & 0x3FFF;
        self.state0 = q.wrapping_mul(freq).wrapping_add((slot as u32) - lo);
        let target_row = &GlobalCdfUpdates::global().get(n)[sym];
        update_cdf(cdf, target_row);
        Ok(sym)
    }

    #[inline(always)]
    fn decode_base_extra(&mut self, tbl: &BaseExtraTable, sym: usize) -> Result<u32> {
        let eb = tbl.bits[sym] as u32;
        let ex = if eb != 0 { self.decode_bits(eb)? } else { 0 };
        Ok(tbl.base[sym].wrapping_add(ex).wrapping_sub(tbl.offset))
    }
}

// ---------------------------------------------------------------------------
// Stage 3 Auxiliary Predictors: LMS Audio (cases 10..13) & 2D RGB24 Image (case 9)
// ---------------------------------------------------------------------------

struct LmsStage {
    per_ch_x: bool,
    x: [[i16; 16]; 2],
    w: [[i16; 16]; 2],
    nch: usize,
    ch: usize,
    shift: u32,
    half: i32,
}

impl LmsStage {
    fn new(nch: usize, shift: u32, per_ch_x: bool) -> Self {
        Self {
            per_ch_x,
            x: [[0i16; 16]; 2],
            w: [[0i16; 16]; 2],
            nch,
            ch: 0,
            shift,
            half: 1i32 << (shift - 1),
        }
    }

    #[inline(always)]
    fn predict(&self) -> i32 {
        let xi = if self.per_ch_x { self.ch } else { 0 };
        let x = &self.x[xi];
        let w = &self.w[self.ch];
        let mut dot = 0i32;
        for i in 0..16 {
            dot = dot.wrapping_add((x[i] as i32) * (w[i] as i32));
        }
        dot.wrapping_add(self.half) >> self.shift
    }

    #[inline(always)]
    fn update(&mut self, sample: i16, err: i16) {
        let xi = if self.per_ch_x { self.ch } else { 0 };
        let x = &mut self.x[xi];
        let w = &mut self.w[self.ch];
        if err != 0 {
            for i in 0..16 {
                let xv = x[i];
                if xv != 0 {
                    let step: i16 = if (xv ^ err) < 0 { -1 } else { 1 };
                    w[i] = w[i].wrapping_add(step);
                }
            }
        }
        x.copy_within(1..16, 0);
        x[15] = sample;
        let diff_idx = if self.per_ch_x { 14 } else { 15 - self.nch };
        x[diff_idx] = x[diff_idx].wrapping_sub(sample);
        if self.nch > 1 {
            self.ch ^= 1;
        }
    }
}

struct LmsAudio {
    nch: usize,
    is16: bool,
    stages: Vec<LmsStage>,
    k: [u32; 2],
    avg: [u32; 2],
    cdfs: [[[u16; 24]; 16]; 2],
    rice_ch: usize,
    last_pos: usize,
}

impl LmsAudio {
    fn new(nch: usize, is16: bool) -> Self {
        let mut stages = vec![
            LmsStage::new(nch, 12, false),
            LmsStage::new(nch, 10, false),
        ];
        if is16 {
            stages.push(LmsStage::new(nch, 10, nch > 1));
        }
        let cdf20 = make_uniform_cdf::<24>(20);
        Self {
            nch,
            is16,
            stages,
            k: [0; 2],
            avg: [0; 2],
            cdfs: [[cdf20; 16]; 2],
            rice_ch: 0,
            last_pos: 0,
        }
    }

    #[inline]
    fn warmup_sample(&mut self, sample: i16) {
        let mut val = sample;
        for st in &mut self.stages {
            let p = st.predict();
            let err = if self.is16 {
                (val as i32).wrapping_sub(p) as i16
            } else {
                ((val as i32).wrapping_sub(p) as i8) as i16
            };
            st.update(val, err);
            val = err;
        }
    }

    #[inline]
    fn decode_sample(&mut self, rans: &mut RansDecoder<'_>) -> Result<i16> {
        if self.nch > 1 {
            self.rice_ch ^= 1;
        }
        let ch = self.rice_ch;
        let k = self.k[ch];
        let sym = rans.decode_and_update_cdf(&mut self.cdfs[ch][k as usize], 20)?;
        let q = rans.decode_base_extra(&TBL_RICE20, sym)?;
        let uval = if k > 0 {
            (q << k) | rans.decode_bits(k)?
        } else {
            q
        };
        let avg = self.avg[ch]
            .wrapping_sub(self.avg[ch] >> 3)
            .wrapping_add(uval);
        self.avg[ch] = avg;
        let scaled = avg >> k;
        if scaled > 16 {
            self.k[ch] = k + 1;
        } else if scaled <= 7 {
            self.k[ch] = k.wrapping_sub((k + 31) >> 5);
        }
        let err_u32 = if (uval & 1) != 0 {
            !(uval >> 1)
        } else {
            uval >> 1
        };
        let mut val: i16 = if self.is16 {
            err_u32 as i16
        } else {
            (err_u32 as i8) as i16
        };
        for st in self.stages.iter_mut().rev() {
            let p = st.predict();
            let nxt = if self.is16 {
                p.wrapping_add(val as i32) as i16
            } else {
                (p.wrapping_add(val as i32) as i8) as i16
            };
            st.update(nxt, val);
            val = nxt;
        }
        Ok(val)
    }
}

/// 2D RGB24 Image 16-tap LMS Predictor (`case 9`, `0x404762`).
struct Img2dPredictor {
    stride_prob: u16,
    stride: usize,
    w: [[i16; 16]; 3],
    k: [u32; 3],
    // 3 channels * 16 k-values * 2 pred-buckets (|pred|<=4 vs >4)
    cdfs: [[[[u16; 24]; 2]; 16]; 3],
}

impl Img2dPredictor {
    fn new() -> Self {
        let cdf20 = make_uniform_cdf::<24>(20);
        Self {
            stride_prob: 0x8000,
            stride: 0,
            w: [[0i16; 16]; 3],
            k: [0; 3],
            cdfs: [[[[cdf20[0]; 24]; 2]; 16]; 3],
        }
    }

    fn init_cdfs(&mut self) {
        let cdf20 = make_uniform_cdf::<24>(20);
        for ch in &mut self.cdfs {
            for kv in ch {
                kv[0] = cdf20;
                kv[1] = cdf20;
            }
        }
    }

    fn decode_block(&mut self, rans: &mut RansDecoder<'_>, buf: &mut Vec<u8>) -> Result<()> {
        if rans.decode_bit_p16(&mut self.stride_prob, 5)? == 1 {
            self.stride = rans.decode_bits(16)? as usize;
        }
        let stride = self.stride;
        for _ in 0..4 {
            let cur = buf.len();
            let row1 = cur.saturating_sub(stride);
            let row2 = cur.saturating_sub(stride * 2);
            let at = |idx: usize| -> i32 { buf.get(idx).copied().unwrap_or(0) as i32 };
            let mut x = [0i16; 16];
            x[0] = (at(row1) - at(row2)) as i16;
            x[1] = (at(row1 + 1) - at(row2 + 1)) as i16;
            x[2] = (at(row1 + 2) - at(row2 + 2)) as i16;
            x[3] = (at(row1) - at(row1.saturating_sub(3))) as i16;
            x[4] = (at(row1 + 1) - at(row1.saturating_sub(2))) as i16;
            x[5] = (at(row1 + 2) - at(row1.saturating_sub(1))) as i16;
            x[6] = (at(row1) - at(row1 + 3)) as i16;
            x[7] = (at(row1 + 1) - at(row1 + 4)) as i16;
            x[8] = (at(row1 + 2) - at(row1 + 5)) as i16;
            x[9] = (at(row1.saturating_sub(3)) - at(cur - 3)) as i16;
            x[10] = (at(row1.saturating_sub(2)) - at(cur - 2)) as i16;
            x[11] = (at(row1.saturating_sub(1)) - at(cur - 1)) as i16;
            x[12] = (at(cur - 6) - at(cur - 3)) as i16;
            x[13] = (at(cur - 5) - at(cur - 2)) as i16;
            x[14] = (at(cur - 4) - at(cur - 1)) as i16;
            x[15] = 0;

            let mut pixel = [0u8; 3];
            // Channel order in 0x404762: byte +1 (G), byte +0 (R), byte +2 (B)
            let order: [(usize, usize, usize); 3] = [(0, 1, 2), (1, 0, 3), (2, 2, 1)];
            for &(ch, px_idx, prev_back) in &order {
                let mut dot = 0i32;
                for i in 0..16 {
                    dot = dot.wrapping_add((x[i] as i32) * (self.w[ch][i] as i32));
                }
                let pred = dot.wrapping_add(0x200) >> 10;
                let pb = usize::from((pred.wrapping_add(4) as u32) > 8);
                let k = self.k[ch];
                let sym = rans.decode_and_update_cdf(&mut self.cdfs[ch][k as usize][pb], 20)?;
                let q = rans.decode_base_extra(&TBL_RICE20, sym)?;
                let uval = if k > 0 {
                    (q << k) | rans.decode_bits(k)?
                } else {
                    q
                };
                if uval > (2u32 << k) {
                    self.k[ch] = k + 1;
                } else if uval < (1u32 << k) {
                    self.k[ch] = k.wrapping_sub((k + 31) >> 5);
                }
                let err = if (uval & 1) != 0 {
                    !(uval >> 1) as i32
                } else {
                    (uval >> 1) as i32
                };
                let err16 = err as i16;
                if err16 != 0 {
                    for i in 0..16 {
                        if x[i] != 0 {
                            let step: i16 = if (x[i] ^ err16) < 0 { -1 } else { 1 };
                            self.w[ch][i] = self.w[ch][i].wrapping_add(step);
                        }
                    }
                }
                let prev_b = buf[cur - prev_back];
                let val = (prev_b as i32).wrapping_add(pred).wrapping_add(err) as u8;
                pixel[px_idx] = val;
                if ch == 0 {
                    x[15] = (val as i32 - prev_b as i32) as i16;
                } else if ch == 1 {
                    x[0] = (val as i32 - prev_b as i32) as i16;
                }
            }
            buf.extend_from_slice(&pixel);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Stage 3: Core LZ / ROLZ / Special-Mode Decoder (`0x4022c0`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct RolzEntry {
    pos: u32,
    prev_len: u8,
    used_len_plus1: u8,
}

struct Stage3Decoder<'a> {
    rans: RansDecoder<'a>,
    rolz_enabled: bool,
    buf: Vec<u8>,
    base: usize,
    read_pos: usize,
    state: usize,
    rep: [usize; 4],
    // 2D context mixer (`0x9560`)
    fsm_byte: [[u8; 4]; 256],
    fsm_state: [[u8; 4]; 56],
    mix: [[u16; 8]; 8],
    // Core CDFs
    cdf_lit: Vec<[u16; 16]>,
    cdf_special: [u16; 16],
    cdf_dist_slot: [u16; 24],
    cdf_dist_hi: [[u16; 16]; 22],
    cdf_dist_lo: [[u16; 16]; 22],
    cdf_lz_len: [[u16; 16]; 56],
    cdf_rep_code: [[u16; 16]; 14],
    cdf_rep_len: [[u16; 16]; 28],
    cdf_rolz_len: [[u16; 24]; 48],
    cdf_rolz_idx: Vec<[u16; 32]>,
    // ROLZ table
    rolz: Vec<Vec<RolzEntry>>,
    // Special mode CDFs (cases 0..=14)
    cdf_d1: [[u16; 16]; 2],
    cdf_d2: [[u16; 16]; 4],
    cdf_d3: [[u16; 16]; 6],
    cdf_d4: [[u16; 16]; 8],
    cdf_d16_1: [[u16; 32]; 2],
    cdf_d16_2: [[u16; 32]; 4],
    cdf_d32: [[u16; 32]; 2],
    cdf_rgb: [[u16; 24]; 3],
    cdf_rgba: [[u16; 24]; 3],
    cdf_rgba_a: [u16; 16],
    cdf_ord0_hi: [u16; 16],
    cdf_ord0_lo: [[u16; 16]; 16],
    ord0_last_pos: usize,
    img2d: Box<Img2dPredictor>,
    lms10: Box<LmsAudio>,
    lms11: Box<LmsAudio>,
    lms12: Box<LmsAudio>,
    lms13: Box<LmsAudio>,
}

impl<'a> Stage3Decoder<'a> {
    fn new(rans: RansDecoder<'a>, rolz_enabled: bool, capacity_hint: usize) -> Self {
        let mut mix = [[0u16; 8]; 8];
        for (r, row) in mix.iter_mut().enumerate() {
            for (c, cell) in row.iter_mut().enumerate() {
                *cell = (((r + c + 1) * 0x1000) & 0xFFFF) as u16;
            }
        }
        let u16_cdf = make_uniform_cdf::<16>(16);
        let u17_cdf = make_uniform_cdf::<24>(17);
        let u31_cdf = make_uniform_cdf::<32>(31);
        let u32_cdf = make_uniform_cdf::<32>(32);

        let mut buf = Vec::with_capacity(0xFF0 + capacity_hint);
        buf.resize(0xFF0, 0);

        let mut img2d = Box::new(Img2dPredictor::new());
        img2d.init_cdfs();

        Self {
            rans,
            rolz_enabled,
            buf,
            base: 0xFF0,
            read_pos: 0xFF0,
            state: 0,
            rep: [1, 2, 3, 4],
            fsm_byte: [[0x80; 4]; 256],
            fsm_state: [[0x80; 4]; 56],
            mix,
            cdf_lit: vec![u16_cdf; 13 * 81],
            cdf_special: u16_cdf,
            cdf_dist_slot: make_weighted_cdf::<24>(&W_LZ_DIST),
            cdf_dist_hi: [u16_cdf; 22],
            cdf_dist_lo: [u16_cdf; 22],
            cdf_lz_len: [make_weighted_cdf::<16>(&W_LZ_LEN); 56],
            cdf_rep_code: [make_weighted_cdf::<16>(&REP_CODE_WEIGHTS); 14],
            cdf_rep_len: [make_weighted_cdf::<16>(&W_REP_LEN); 28],
            cdf_rolz_len: [make_weighted_cdf::<24>(&W_ROLZ_LEN); 48],
            cdf_rolz_idx: vec![make_weighted_cdf::<32>(&W_ROLZ_IDX); 256],
            rolz: if rolz_enabled {
                (0..256).map(|_| Vec::new()).collect()
            } else {
                Vec::new()
            },
            cdf_d1: [u16_cdf; 2],
            cdf_d2: [u16_cdf; 4],
            cdf_d3: [u16_cdf; 6],
            cdf_d4: [u16_cdf; 8],
            cdf_d16_1: [u32_cdf; 2],
            cdf_d16_2: [u32_cdf; 4],
            cdf_d32: [u31_cdf; 2],
            cdf_rgb: [u17_cdf; 3],
            cdf_rgba: [u17_cdf; 3],
            cdf_rgba_a: u16_cdf,
            cdf_ord0_hi: u16_cdf,
            cdf_ord0_lo: [u16_cdf; 16],
            ord0_last_pos: 0,
            img2d,
            lms10: Box::new(LmsAudio::new(1, false)),
            lms11: Box::new(LmsAudio::new(2, false)),
            lms12: Box::new(LmsAudio::new(1, true)),
            lms13: Box::new(LmsAudio::new(2, true)),
        }
    }

    #[inline(always)]
    fn dec_mix_bit(&mut self, prev_byte: usize, st_pos: usize, slot: usize) -> Result<u32> {
        let fsm = RzFsmTable::global();
        let sa = self.fsm_byte[prev_byte][slot] as usize;
        let sb = self.fsm_state[st_pos][slot] as usize;
        let ba = fsm.bucket[sa] as usize;
        let bb = fsm.bucket[sb] as usize;
        let bit = self.rans.decode_bit_p16(&mut self.mix[ba][bb], 7)?;
        self.fsm_byte[prev_byte][slot] = fsm.next[sa][bit as usize];
        self.fsm_state[st_pos][slot] = fsm.next[sb][bit as usize];
        Ok(bit)
    }

    #[inline(always)]
    fn copy_match(&mut self, dist: usize, mlen: usize) -> Result<()> {
        let cur = self.buf.len();
        if dist == 0 || dist > cur {
            return Err(FarcError::CorruptedBlock {
                offset: cur.saturating_sub(self.base) as u64,
                reason: format!("rz invalid match distance {dist} at buf len {cur}"),
            });
        }
        let src = cur - dist;
        if dist >= mlen {
            self.buf.extend_from_within(src..src + mlen);
        } else {
            self.buf.reserve(mlen);
            for i in 0..mlen {
                let b = self.buf[src + i];
                self.buf.push(b);
            }
        }
        Ok(())
    }

    fn decode_into(&mut self, dst: &mut [u8]) -> Result<()> {
        let target = self.read_pos + dst.len();
        while self.buf.len() < target {
            let pos = self.buf.len() - self.base;
            let prev = *self.buf.last().unwrap() as usize;
            let st_pos = self.state * 4 + (pos & 3);
            let b0 = self.dec_mix_bit(prev, st_pos, 0)?;
            let tok_type: usize;

            if b0 == 1 {
                let c = T_B160[prev] as usize;
                let lm = T_B140[self.state] as usize;
                let (hi, lo) = if lm == 0 {
                    let hi = self.rans.decode_and_update_cdf(&mut self.cdf_lit[c * 81], 16)?;
                    let lo = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_lit[c * 81 + 1 + hi], 16)?;
                    (hi, lo)
                } else {
                    let m = self.buf[self.buf.len() - self.rep[0]] as usize;
                    let b = lm - 1;
                    let hi = self.rans.decode_and_update_cdf(
                        &mut self.cdf_lit[c * 81 + 17 + b * 16 + (m >> 4)],
                        16,
                    )?;
                    let lo = if hi == (m >> 4) {
                        self.rans.decode_and_update_cdf(
                            &mut self.cdf_lit[c * 81 + 49 + b * 16 + (m & 0xF)],
                            16,
                        )?
                    } else {
                        self.rans
                            .decode_and_update_cdf(&mut self.cdf_lit[c * 81 + 1 + hi], 16)?
                    };
                    (hi, lo)
                };
                self.buf.push(((hi << 4) | lo) as u8);
                tok_type = 4;
            } else {
                let b1 = self.dec_mix_bit(prev, st_pos, 1)?;
                let b2 = self.dec_mix_bit(prev, st_pos, if b1 != 0 { 3 } else { 2 })?;
                let kind = (b1 << 1) | b2;
                match kind {
                    1 => {
                        // REP match
                        let rc = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_rep_code[self.state], 16)?;
                        let bi = T_B120[rc] as usize;
                        let delta = T_B100[rc] as isize;
                        let new_d = (self.rep[bi] as isize).wrapping_add(delta) as usize;
                        let ss = (T_B130[rc] ^ 1) as usize;
                        if ss > 1 {
                            self.rep[3] = self.rep[ss];
                            self.rep[2] = self.rep[1];
                            self.rep[1] = self.rep[0];
                        } else {
                            self.rep[1] = self.rep[ss];
                        }
                        self.rep[0] = new_d;

                        let lctx = self.state * 2 + usize::from(rc != 0);
                        let ls = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_rep_len[lctx], 16)?;
                        let mlen = 1 + self.rans.decode_base_extra(&TBL_REP_LEN, ls)? as usize;
                        self.copy_match(new_d, mlen)?;
                        tok_type = 1;
                    }
                    3 => {
                        // LZ match
                        let ds = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_dist_slot, 22)?;
                        let base = TBL_LZ_DIST.base[ds];
                        let nb = TBL_LZ_DIST.bits[ds] as u32;
                        let lo4 = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_dist_lo[ds], 16)?
                            as u32;
                        let hi4 = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_dist_hi[ds], 16)?
                            as u32;
                        let mid = if nb > 8 {
                            self.rans.decode_bits(nb - 8)?
                        } else {
                            0
                        };
                        let dist = (1 + base + (((hi4 << (nb - 8)) | mid) << 4) + lo4) as usize;
                        self.rep[3] = self.rep[2];
                        self.rep[2] = self.rep[1];
                        self.rep[1] = self.rep[0];
                        self.rep[0] = dist;

                        let dcls = ((31 - (dist as u32).leading_zeros()) >> 3) as usize;
                        let ls = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_lz_len[self.state * 4 + dcls], 16)?;
                        let mlen = 2 + self.rans.decode_base_extra(&TBL_LZ_LEN, ls)? as usize;
                        self.copy_match(dist, mlen)?;
                        if self.rolz_enabled {
                            self.rolz[prev].push(RolzEntry {
                                pos: pos as u32,
                                prev_len: mlen as u8,
                                used_len_plus1: 0,
                            });
                            let b0_match = self.buf[self.base + pos] as usize;
                            self.rolz[b0_match].push(RolzEntry {
                                pos: (pos + 1) as u32,
                                prev_len: mlen.wrapping_sub(1) as u8,
                                used_len_plus1: 0,
                            });
                        }
                        tok_type = 3;
                    }
                    2 => {
                        // ROLZ match
                        let idx_s = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_rolz_idx[prev], 27)?;
                        let back = self.rans.decode_base_extra(&TBL_ROLZ_IDX, idx_s)? as usize;
                        let list = &mut self.rolz[prev];
                        if back >= list.len() {
                            return Err(FarcError::CorruptedBlock {
                                offset: pos as u64,
                                reason: format!("rz ROLZ index {back} out of range (len {})", list.len()),
                            });
                        }
                        let ent_idx = list.len() - 1 - back;
                        let ent = list[ent_idx];
                        let mpos = ent.pos as usize;
                        let mut plen = ent.prev_len as usize;
                        let ulen = ent.used_len_plus1 as usize;
                        let dist = pos.wrapping_sub(mpos);
                        self.rep[3] = self.rep[2];
                        self.rep[2] = self.rep[1];
                        self.rep[1] = self.rep[0];
                        self.rep[0] = dist;

                        let ctx = if ulen == 0 {
                            let b_log = (31 - ((back + 1) as u32).leading_zeros()) as usize;
                            let p_log = if plen == 0 {
                                0
                            } else {
                                (31 - (plen as u32).leading_zeros()) as usize
                            };
                            (b_log & !7) | p_log
                        } else if ulen < plen {
                            0x20 | (31 - ((plen - ulen) as u32).leading_zeros()) as usize
                        } else {
                            let c = 0x28 | (31 - ((ulen - plen + 1) as u32).leading_zeros()) as usize;
                            plen = ulen;
                            c
                        };
                        let ls = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_rolz_len[ctx], 22)?;
                        let delta = self.rans.decode_base_extra(&TBL_ROLZ_LEN, ls)?;
                        let mlen = (plen as u32).wrapping_add(delta) as usize;
                        self.rolz[prev][ent_idx].used_len_plus1 = (mlen + 1) as u8;
                        self.copy_match(dist, mlen)?;
                        self.rolz[prev].push(RolzEntry {
                            pos: pos as u32,
                            prev_len: mlen as u8,
                            used_len_plus1: 0,
                        });
                        tok_type = 2;
                    }
                    0 => {
                        let sym = self
                            .rans
                            .decode_and_update_cdf(&mut self.cdf_special, 16)?;
                        self.decode_special(sym)?;
                        tok_type = 0;
                    }
                    _ => unreachable!(),
                }
            }
            self.state = T_B0A0[tok_type][self.state] as usize;
        }
        dst.copy_from_slice(&self.buf[self.read_pos..target]);
        self.read_pos = target;
        Ok(())
    }

    fn decode_special(&mut self, sym: usize) -> Result<()> {
        match sym {
            0 => {
                // Delta-1 (8 bytes)
                for _ in 0..8 {
                    let n = self.buf.len();
                    let sign = (self.buf[n - 1].wrapping_sub(self.buf[n - 2]) >> 7) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d1[sign], 16)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA8, s)? as u8;
                    self.buf.push(self.buf[n - 1].wrapping_add(d));
                }
            }
            1 => {
                // Delta-2 (8 bytes)
                for k in 0..8 {
                    let n = self.buf.len();
                    let sign = (self.buf[n - 2].wrapping_sub(self.buf[n - 4]) >> 7) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d2[(k & 1) * 2 + sign], 16)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA8, s)? as u8;
                    self.buf.push(self.buf[n - 2].wrapping_add(d));
                }
            }
            2 => {
                // Delta-3 (9 bytes)
                for k in 0..9 {
                    let n = self.buf.len();
                    let sign = (self.buf[n - 3].wrapping_sub(self.buf[n - 6]) >> 7) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d3[(k % 3) * 2 + sign], 16)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA8, s)? as u8;
                    self.buf.push(self.buf[n - 3].wrapping_add(d));
                }
            }
            3 => {
                // Delta-4 (8 bytes)
                for k in 0..8 {
                    let n = self.buf.len();
                    let sign = (self.buf[n - 4].wrapping_sub(self.buf[n - 8]) >> 7) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d4[(k & 3) * 2 + sign], 16)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA8, s)? as u8;
                    self.buf.push(self.buf[n - 4].wrapping_add(d));
                }
            }
            4 => {
                // Delta-16 mono (4 * u16 = 8 bytes)
                for _ in 0..4 {
                    let n = self.buf.len();
                    let w1 = u16::from_le_bytes([self.buf[n - 2], self.buf[n - 1]]);
                    let w2 = u16::from_le_bytes([self.buf[n - 4], self.buf[n - 3]]);
                    let sign = (w1.wrapping_sub(w2) >> 15) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d16_1[sign], 32)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA16, s)? as u16;
                    self.buf.extend_from_slice(&w1.wrapping_add(d).to_le_bytes());
                }
            }
            5 => {
                // Delta-16 stereo linear predictor (4 * u16 = 8 bytes)
                for k in 0..4 {
                    let n = self.buf.len();
                    let w1 = u16::from_le_bytes([self.buf[n - 4], self.buf[n - 3]]);
                    let w2 = u16::from_le_bytes([self.buf[n - 8], self.buf[n - 7]]);
                    let w3 = u16::from_le_bytes([self.buf[n - 12], self.buf[n - 11]]);
                    let pred_prev = w2.wrapping_mul(2).wrapping_sub(w3);
                    let sign = (w1.wrapping_sub(pred_prev) >> 15) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d16_2[(k & 1) * 2 + sign], 32)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA16, s)? as u16;
                    let nw = w1.wrapping_mul(2).wrapping_sub(w2).wrapping_add(d);
                    self.buf.extend_from_slice(&nw.to_le_bytes());
                }
            }
            6 => {
                // Delta-32 (2 * u32 = 8 bytes)
                for _ in 0..2 {
                    let n = self.buf.len();
                    let v1 = u32::from_le_bytes(self.buf[n - 4..n].try_into().unwrap());
                    let v2 = u32::from_le_bytes(self.buf[n - 8..n - 4].try_into().unwrap());
                    let sign = (v1.wrapping_sub(v2) >> 31) as usize;
                    let s = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_d32[sign], 31)?;
                    let d = self.rans.decode_base_extra(&TBL_DELTA32, s)?;
                    self.buf.extend_from_slice(&v1.wrapping_add(d).to_le_bytes());
                }
            }
            7 => {
                // RGB24 YCoCg-R + Delta (3 pixels = 9 bytes)
                for _ in 0..3 {
                    let sy = self.rans.decode_and_update_cdf(&mut self.cdf_rgb[0], 17)?;
                    let y = self.rans.decode_base_extra(&TBL_Y, sy)? as i32;
                    let sco = self.rans.decode_and_update_cdf(&mut self.cdf_rgb[1], 17)?;
                    let co = self.rans.decode_base_extra(&TBL_COCG, sco)? as i32;
                    let scg = self.rans.decode_and_update_cdf(&mut self.cdf_rgb[2], 17)?;
                    let cg = self.rans.decode_base_extra(&TBL_COCG, scg)? as i32;
                    let t = y - (cg >> 1);
                    let g = cg + t;
                    let b = t - (co >> 1);
                    let r = b + co;
                    let n = self.buf.len();
                    let pr = self.buf[n - 3];
                    let pg = self.buf[n - 2];
                    let pb = self.buf[n - 1];
                    self.buf.push(pr.wrapping_add(r as u8));
                    self.buf.push(pg.wrapping_add(g as u8));
                    self.buf.push(pb.wrapping_add(b as u8));
                }
            }
            8 => {
                // RGBA32 YCoCg-R + Delta + Alpha (2 pixels = 8 bytes)
                for _ in 0..2 {
                    let sy = self.rans.decode_and_update_cdf(&mut self.cdf_rgba[0], 17)?;
                    let y = self.rans.decode_base_extra(&TBL_Y, sy)? as i32;
                    let sco = self.rans.decode_and_update_cdf(&mut self.cdf_rgba[1], 17)?;
                    let co = self.rans.decode_base_extra(&TBL_COCG, sco)? as i32;
                    let scg = self.rans.decode_and_update_cdf(&mut self.cdf_rgba[2], 17)?;
                    let cg = self.rans.decode_base_extra(&TBL_COCG, scg)? as i32;
                    let t = y - (cg >> 1);
                    let g = cg + t;
                    let b = t - (co >> 1);
                    let r = b + co;
                    let sa = self.rans.decode_and_update_cdf(&mut self.cdf_rgba_a, 16)?;
                    let da = self.rans.decode_base_extra(&TBL_DELTA8, sa)? as u8;
                    let n = self.buf.len();
                    let pr = self.buf[n - 4];
                    let pg = self.buf[n - 3];
                    let pb = self.buf[n - 2];
                    let pa = self.buf[n - 1];
                    self.buf.push(pr.wrapping_add(r as u8));
                    self.buf.push(pg.wrapping_add(g as u8));
                    self.buf.push(pb.wrapping_add(b as u8));
                    self.buf.push(pa.wrapping_add(da));
                }
            }
            9 => {
                // 2D RGB24 Image LMS (4 pixels = 12 bytes)
                self.img2d.decode_block(&mut self.rans, &mut self.buf)?;
            }
            10 | 11 => {
                // 8-bit Mono / Stereo 2-stage LMS Audio (32 bytes)
                let lms = if sym == 10 {
                    &mut self.lms10
                } else {
                    &mut self.lms11
                };
                let cur_pos = self.buf.len() - self.base;
                if cur_pos != lms.last_pos {
                    let start = self.buf.len() - 16;
                    for &b in &self.buf[start..] {
                        lms.warmup_sample((b.wrapping_sub(0x80) as i8) as i16);
                    }
                }
                for _ in 0..32 {
                    let val = lms.decode_sample(&mut self.rans)?;
                    self.buf.push((val as u8).wrapping_add(0x80));
                }
                lms.last_pos = self.buf.len() - self.base;
            }
            12 | 13 => {
                // 16-bit Mono / Stereo 3-stage LMS Audio (16 * i16 = 32 bytes)
                let lms = if sym == 12 {
                    &mut self.lms12
                } else {
                    &mut self.lms13
                };
                let cur_pos = self.buf.len() - self.base;
                if cur_pos != lms.last_pos {
                    let start = self.buf.len() - 32;
                    for j in 0..16 {
                        let w = i16::from_le_bytes([
                            self.buf[start + j * 2],
                            self.buf[start + j * 2 + 1],
                        ]);
                        lms.warmup_sample(w);
                    }
                }
                for _ in 0..16 {
                    let val = lms.decode_sample(&mut self.rans)?;
                    self.buf.extend_from_slice(&val.to_le_bytes());
                }
                lms.last_pos = self.buf.len() - self.base;
            }
            14 => {
                // 32-byte Order-0 Nibble-CDF
                let cur_pos = self.buf.len() - self.base;
                let n_upd = 256.min(cur_pos.saturating_sub(self.ord0_last_pos));
                let upd16 = &GlobalCdfUpdates::global().t16;
                let start = self.buf.len() - n_upd;
                for i in start..self.buf.len() {
                    let b = self.buf[i] as usize;
                    let hi = b >> 4;
                    let lo = b & 0xF;
                    update_cdf(&mut self.cdf_ord0_hi, &upd16[hi]);
                    update_cdf(&mut self.cdf_ord0_lo[hi], &upd16[lo]);
                }
                for _ in 0..32 {
                    let hi = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_ord0_hi, 16)?;
                    let lo = self
                        .rans
                        .decode_and_update_cdf(&mut self.cdf_ord0_lo[hi], 16)?;
                    self.buf.push(((hi << 4) | lo) as u8);
                }
                self.ord0_last_pos = self.buf.len() - self.base;
            }
            15 => {
                // 32 raw bytes
                for _ in 0..16 {
                    let w = self.rans.decode_bits(16)? as u16;
                    self.buf.extend_from_slice(&w.to_le_bytes());
                }
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Stage 2: x86/x64 Filter (`0x401630`)
// ---------------------------------------------------------------------------

struct Stage2Decoder<'a> {
    flags: RansDecoder<'a>,
    addrs: Stage3Decoder<'a>,
    main: Stage3Decoder<'a>,
    ctx_block: u8,
    ctx_op: [u8; 0x120],
    base_off: u32,
    scratch_main: Vec<u8>,
    scratch_addr: Vec<u8>,
}

impl<'a> Stage2Decoder<'a> {
    fn new(flags: RansDecoder<'a>, addrs: Stage3Decoder<'a>, main: Stage3Decoder<'a>) -> Self {
        Self {
            flags,
            addrs,
            main,
            ctx_block: 0x80,
            ctx_op: [0x80; 0x120],
            base_off: 0,
            scratch_main: Vec::with_capacity(0x10000),
            scratch_addr: Vec::with_capacity(0x4000),
        }
    }

    fn decode_block(&mut self, dst: &mut [u8]) -> Result<()> {
        let len = dst.len();
        if self.flags.decode_bit_fsm(&mut self.ctx_block)? == 0 {
            self.main.decode_into(dst)?;
            self.base_off = self.base_off.wrapping_add(len as u32);
            return Ok(());
        }

        let mut cum = 0usize;
        let mut starts = [0usize; 3];
        for s in &mut starts {
            let k = self.flags.decode_bits(5)?;
            let ex = if k != 0 { self.flags.decode_bits(k)? } else { 0 };
            let val = ((1u32 << k) | ex) as usize;
            cum += val * 4 - 4;
            if cum > len {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("rz x86 filter address stream overflow ({cum} > {len})"),
                });
            }
            *s = len - cum;
        }
        let main_len = len - cum;
        self.scratch_main.resize(main_len, 0);
        self.main.decode_into(&mut self.scratch_main)?;
        self.scratch_addr.resize(cum, 0);
        self.addrs.decode_into(&mut self.scratch_addr)?;

        let sub_off = [
            starts[0] - main_len,
            starts[1] - main_len,
            starts[2] - main_len,
        ];
        let mut sub_idx = [0usize; 3];

        if len < 2 {
            dst.copy_from_slice(&self.scratch_main[..len]);
            self.base_off = self.base_off.wrapping_add(len as u32);
            return Ok(());
        }
        dst[0] = self.scratch_main[0];
        dst[1] = self.scratch_main[1];
        let mut mp = 2usize;
        let mut i = 2usize;
        let limit = len.saturating_sub(4);

        while i < limit {
            dst[i] = self.scratch_main[mp];
            mp += 1;
            let r8 = i + 1;
            if r8 > 9 {
                let p = r8 - 10;
                if dst[p] == 0x4D && dst[p + 1] == 0x5A {
                    let w2 = u16::from_le_bytes([dst[p + 2], dst[p + 3]]);
                    let w8 = u16::from_le_bytes([dst[p + 8], dst[p + 9]]);
                    if w2 <= 0x200 && w8 <= 0x100 {
                        self.base_off = !(i as u32);
                    }
                } else if dst[p] == 0x50 && dst[p + 1] == 0x45 && dst[p + 2] == 0 && dst[p + 3] == 0
                {
                    let w6 = u16::from_le_bytes([dst[p + 6], dst[p + 7]]);
                    if w6 <= 0x60 {
                        self.base_off = !(i as u32);
                    }
                }
            }

            let w = (dst[r8 - 3] as u32) | ((dst[r8 - 2] as u32) << 8) | ((dst[r8 - 1] as u32) << 16);
            let matched = if (w & 0xFE0000) == 0xE80000 {
                Some((((w >> 16) & 1) as usize, dst[i - 1] as usize))
            } else if (w & 0xF0FF00) == 0x800F00 {
                Some((1usize, dst[i] as usize + 0x80))
            } else if (w & 0xC7F0FB) == 0x058048 {
                Some((2usize, dst[i - 1] as usize + 0x90))
            } else {
                None
            };

            if let Some((ss, ctx)) = matched {
                if self.flags.decode_bit_fsm(&mut self.ctx_op[ctx])? == 1 {
                    let off = sub_off[ss] + sub_idx[ss] * 4;
                    sub_idx[ss] += 1;
                    let raw_a =
                        u32::from_le_bytes(self.scratch_addr[off..off + 4].try_into().unwrap());
                    let rel = raw_a.wrapping_sub((r8 as u32).wrapping_add(self.base_off));
                    let sext = ((rel as i32) << 8) >> 8;
                    dst[r8..r8 + 4].copy_from_slice(&sext.to_le_bytes());
                    i += 5;
                    continue;
                }
            }
            i += 1;
        }

        while i < len {
            dst[i] = self.scratch_main[mp];
            mp += 1;
            i += 1;
        }
        self.base_off = self.base_off.wrapping_add(len as u32);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Top-level Razor Archive / Block Decoder (`rz`, `rzs`, `rzw`)
// ---------------------------------------------------------------------------

/// Decode one complete Razor `.rz` container (raw `rz`/`rzw` starting with `"CM(\x05"`,
/// or `rzs` stdio framed) into `output`, returning the number of decompressed bytes written.
pub fn decode_rz_stream(raw: &[u8], output: &mut dyn Write) -> Result<u64> {
    let (framed_orig, rz) = if raw.starts_with(&RZ_MAGIC) {
        (None, raw)
    } else if raw.len() >= 8 && raw[4..8] == RZ_MAGIC {
        (None, &raw[4..])
    } else if raw.len() >= 20 && raw[16..20] == RZ_MAGIC {
        let orig = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        (Some(orig), &raw[16..])
    } else {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: "invalid Razor (rz) signature (expected 'CM(\\x05')".to_string(),
        });
    };

    // Determine whether this is seekable `rz`/`rzw` (chunk 0 at offset 4) or
    // sequential stdio `rzs` (3-byte `06 00 00` prefix, chunk 0 at offset 7).
    let (is_stdio, start) = if read_rz_chunk(rz, 4).is_ok() {
        (false, 4usize)
    } else if read_rz_chunk(rz, 7).is_ok() {
        (true, 7usize)
    } else {
        return Err(FarcError::CorruptedBlock {
            offset: 4,
            reason: "failed to locate valid initial Razor chunk".to_string(),
        });
    };

    let (rans0, rans1, rans2, rans3, rans4) = if is_stdio {
        // Sequential on-demand chunk queue: chunk[0]=offset, chunk[1]=directory, chunk[2..]=data!
        let mut chunks = Vec::new();
        let mut pos = start;
        while pos + 7 <= rz.len() {
            let (ch, next) = read_rz_chunk(rz, pos)?;
            chunks.push(ch.payload);
            pos = next;
        }
        if chunks.len() < 3 {
            return Err(FarcError::CorruptedBlock {
                offset: start as u64,
                reason: "rzs stream has fewer than 3 chunks".to_string(),
            });
        }
        let queue = Rc::new(RefCell::new(SeqQueue {
            chunks,
            next: 2,
        }));
        (
            RansDecoder::from_shared(queue.clone()),
            RansDecoder::from_shared(queue.clone()),
            RansDecoder::from_shared(queue.clone()),
            RansDecoder::from_shared(queue.clone()),
            RansDecoder::from_shared(queue),
        )
    } else {
        // Seekable `rz`/`rzw`: chunk[0] at offset 4 holds the 6-byte directory offset.
        let (ch0, data_start) = read_rz_chunk(rz, 4)?;
        if ch0.payload.len() < 6 {
            return Err(FarcError::CorruptedBlock {
                offset: 4,
                reason: "rz header chunk shorter than 6 bytes".to_string(),
            });
        }
        let mut off_bytes = [0u8; 8];
        off_bytes[..6].copy_from_slice(&ch0.payload[..6]);
        let dir_off = u64::from_le_bytes(off_bytes) as usize;
        let (dir_chunk, _) = read_rz_chunk(rz, dir_off)?;
        let mut dir_slice = dir_chunk.payload;
        let n_entries = read_rz_varint(&mut dir_slice)? as usize;

        let mut prev_sz = [0u64; 8];
        let mut entries_rev = Vec::with_capacity(n_entries);
        for _ in 0..n_entries {
            let v = read_rz_varint(&mut dir_slice)?;
            let sid = (v & 7) as usize;
            let sign = (v & 8) != 0;
            let mut delta = v >> 4;
            if sign {
                delta = !delta;
            }
            let sz = prev_sz[sid].wrapping_add(delta);
            prev_sz[sid] = sz;
            entries_rev.push((sid, sz as usize));
        }
        entries_rev.reverse();

        let mut streams: [Vec<&[u8]>; 8] = Default::default();
        let mut cur_off = data_start;
        for (sid, run_sz) in entries_rev {
            let run_end = cur_off + run_sz;
            if run_end > rz.len() {
                return Err(FarcError::UnexpectedEof("rz stream run"));
            }
            let mut p = cur_off;
            while p < run_end {
                let (ch, next) = read_rz_chunk(rz, p)?;
                streams[sid].push(ch.payload);
                p = next;
            }
            cur_off = run_end;
        }

        let [s0, s1, s2, s3, s4, _, _, _] = streams;
        (
            RansDecoder::new(s0)?,
            RansDecoder::new(s1)?,
            RansDecoder::new(s2)?,
            RansDecoder::new(s3)?,
            RansDecoder::new(s4)?,
        )
    };

    // 1. Decode Stream 0 (columnar metadata: dict_size, num_files, all null-terminated filenames, then all u64 file sizes).
    let mut s0 = Stage3Decoder::new(rans0, false, 1024);
    let mut hdr = [0u8; 8];
    s0.decode_into(&mut hdr)?;
    let dict_size = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let num_files = u32::from_le_bytes(hdr[4..8].try_into().unwrap());

    for _ in 0..num_files {
        let mut b = [0u8; 1];
        loop {
            s0.decode_into(&mut b)?;
            if b[0] == 0 {
                break;
            }
        }
    }
    let mut total_file_size = 0u64;
    for _ in 0..num_files {
        let mut sz_buf = [0u8; 8];
        s0.decode_into(&mut sz_buf)?;
        total_file_size += u64::from_le_bytes(sz_buf);
    }

    let orig_size = framed_orig.unwrap_or(total_file_size) as usize;

    // 2. Decode Stream 1 (Stage 1 long-range dedup matches).
    let mut s1_rans = rans1;
    let mut t0 = [0x80u8; 64];
    let mut t1 = [0x80u8; 64];
    let mut t2 = [0x80u8; 64];
    let nmatch = s1_rans.decode_varint(&mut t0)? as usize;
    let mut unmatched_rem = s1_rans.decode_varint(&mut t0)? as usize;

    let hbits = (26i32 - dict_size.leading_zeros() as i32).max(16) as u32;
    let mut matches = Vec::with_capacity(nmatch);
    let mut prev_end = 0u64;
    for _ in 0..nmatch {
        let d = s1_rans.decode_varint(&mut t0)?;
        let dst = prev_end + d;
        let mut sh = 8u32;
        if (dst >> (hbits + 8)) > 0 {
            sh = (64 - hbits - dst.leading_zeros()).min(16);
        }
        let sb = s1_rans.decode_varint(&mut t1)?;
        let src = ((dst >> sh) - sb) << sh;
        let lu = s1_rans.decode_varint(&mut t2)?;
        let ln = (lu + 1) << sh;
        matches.push((dst as usize, src as usize, ln as usize));
        prev_end = dst + ln;
    }

    // 3. Wire Stage 3 (main stream 4) -> Stage 2 (x86 flags stream 3 + addrs stream 2) -> Stage 1.
    let s3_main = Stage3Decoder::new(rans4, true, unmatched_rem);
    let s3_addr = Stage3Decoder::new(rans2, false, 64 * 1024);
    let mut s2 = Stage2Decoder::new(rans3, s3_addr, s3_main);

    let mut out = Vec::with_capacity(orig_size);
    let mut s2_buf = vec![0u8; 0x10000];
    let mut s2_len = 0usize;
    let mut s2_off = 0usize;
    let mut mi = 0usize;

    while out.len() < orig_size {
        let cur = out.len();
        if mi < matches.len() && cur == matches[mi].0 {
            let (_, src, ln) = matches[mi];
            mi += 1;
            if src + ln <= cur {
                out.extend_from_within(src..src + ln);
            } else {
                out.reserve(ln);
                for k in 0..ln {
                    let b = out[src + k];
                    out.push(b);
                }
            }
        } else {
            let next_stop = if mi < matches.len() {
                matches[mi].0.min(orig_size)
            } else {
                orig_size
            };
            let mut need = next_stop - cur;
            while need > 0 {
                if s2_off == s2_len {
                    let blk = 0x10000.min(unmatched_rem);
                    if blk == 0 {
                        return Err(FarcError::UnexpectedEof("rz stage2 unmatched bytes"));
                    }
                    s2.decode_block(&mut s2_buf[..blk])?;
                    unmatched_rem -= blk;
                    s2_len = blk;
                    s2_off = 0;
                }
                let take = need.min(s2_len - s2_off);
                out.extend_from_slice(&s2_buf[s2_off..s2_off + take]);
                s2_off += take;
                need -= take;
            }
        }
    }

    output.write_all(&out)?;
    Ok(out.len() as u64)
}

// ---------------------------------------------------------------------------
// CodecDecoder implementation (`rz`, `rzs`, `rzw`)
// ---------------------------------------------------------------------------

/// Native pure-Rust Razor (`rz` / `rzs` / `rzw`) codec decoder.
pub struct RzCodec;

impl CodecDecoder for RzCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "rz".to_string(),
            kind: CodecKind::Native,
            description: "Native pure-Rust Razor (rz/rzs/rzw) decompressor".to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        // Read the full Razor stream (or concatenated rzs blocks) and decode.
        let mut raw = Vec::new();
        input.read_to_end(&mut raw)?;
        if raw.is_empty() {
            return Ok(0);
        }

        // Check for 4-byte LE length-framed `rzw`/`rzwb` blocks: [comp_len: u32]["CM(\x05"...]
        if raw.len() >= 8 && !raw.starts_with(&RZ_MAGIC) && raw[4..8] == RZ_MAGIC {
            let mut total = 0u64;
            let mut pos = 0usize;
            while pos + 4 <= raw.len() {
                let chunk_len =
                    u32::from_le_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                if chunk_len == 0 {
                    break;
                }
                // FreeArc file-based framing may store either `payload_len` or `4 + payload_len`.
                let payload_len = if pos + chunk_len <= raw.len() {
                    chunk_len
                } else if chunk_len >= 4 && pos + (chunk_len - 4) <= raw.len() {
                    chunk_len - 4
                } else {
                    return Err(FarcError::UnexpectedEof("rzw framed block"));
                };
                total += decode_rz_stream(&raw[pos..pos + payload_len], output)?;
                pos += payload_len;
            }
            return Ok(total);
        }

        // Check for concatenated `rzs` framed blocks: [orig_size: u64][comp_size: u64]["CM(\x05"...]
        if raw.len() >= 20 && !raw.starts_with(&RZ_MAGIC) && raw[16..20] == RZ_MAGIC {
            let mut total = 0u64;
            let mut pos = 0usize;
            while pos + 20 <= raw.len() {
                let comp_size =
                    u64::from_le_bytes(raw[pos + 8..pos + 16].try_into().unwrap()) as usize;
                // In rz-1.03.7-stdio, total framed block length is 16 + comp_size + 3 (the `06 00 00` prefix)
                // or 16 + comp_size; clamp cleanly to remaining bytes if single block.
                let end = if pos + 19 + comp_size <= raw.len()
                    && (pos + 19 + comp_size == raw.len()
                        || raw.get(pos + 19 + comp_size + 16..pos + 19 + comp_size + 20)
                            == Some(&RZ_MAGIC[..]))
                {
                    pos + 19 + comp_size
                } else if pos + 16 + comp_size <= raw.len()
                    && (pos + 16 + comp_size == raw.len()
                        || raw.get(pos + 16 + comp_size + 16..pos + 16 + comp_size + 20)
                            == Some(&RZ_MAGIC[..]))
                {
                    pos + 16 + comp_size
                } else {
                    raw.len()
                };
                total += decode_rz_stream(&raw[pos..end], output)?;
                pos = end;
            }
            Ok(total)
        } else {
            decode_rz_stream(&raw, output)
        }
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
