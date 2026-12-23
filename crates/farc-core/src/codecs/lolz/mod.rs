//! Native pure-Rust LOLZ (`lolz` / `magic2` / `magic2l`, v22c4b) decompressor.
//!
//! Reverse-engineered directly from `cls-magic2_x64.exe` (LOLZ v22c4b, Dec 30 2018).
//!
//! Current coverage:
//! - Full 9-byte stream header + 2-byte `mtt1` header + `mtt1` chunk framing (`rc_len`, `rc_data`, `raw_len`, `raw_data`).
//! - Full 1-way 32-bit rANS engine (14-bit binary, 15-bit 8-way & 16-way adaptive CDFs, 2-model linear `pmulhuw` CDF mixer, raw uniform bits).
//! - Full sub-block header decoder (`block_type`, `orig_size`, `comp_size`, `stride`) verified bit-exact across 10,546 sub-blocks (512 MiB) of FitGirl's `fg-01.bin`.
//! - Full Core LZ + 2-nibble Literal Mixer decoder (`block_type` in `{0, 12, 13, 14, 15, 63}`, all `match_type 0..=15`, 22-slot `rep[]` cache, `decode_len`, `decode_dist_short`/`long`), verified bit-exact on real `fg-01.bin` sub-blocks.
//! - Long-distance matches (`ldmf`) in `mtt0` streams.
//! - Media filters (`media_mode 0..=8`: DXT1/3/5 & 1/2/3/4-byte 2D image predictors) and optional `cm`/`rolz` modes return `FarcError::UnsupportedCodec` cleanly so `--arc-ini` can still handle them while native media filters are being added.

mod dxt;
mod img2d;
mod ldmf;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::{mpsc, Arc, Mutex, OnceLock};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

use self::dxt::DxtModels;
use self::img2d::Img2dModels;
use self::ldmf::Ldmf;

/// Native LOLZ (`lolz` / `magic2` / `magic2l`) decoder.
pub struct LolzCodec;

impl LolzCodec {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LolzCodec {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Static tables extracted from cls-magic2_x64.exe (LOLZ v22c4b)
// ---------------------------------------------------------------------------

const RANS_L: u32 = 0x0080_0000;

pub(crate) const INIT_CDF4: [u16; 5] = [0, 8192, 16384, 24576, 32768];
pub(crate) const INIT_CDF7: [u16; 8] = [0, 4681, 9362, 14043, 18724, 23405, 28086, 32768];
pub(crate) const INIT_CDF8: [u16; 9] = [0, 4096, 8192, 12288, 16384, 20480, 24576, 28672, 32768];
pub(crate) const INIT_CDF9: [u16; 10] = [
    0, 3640, 7281, 10922, 14563, 18204, 21845, 25486, 29127, 32768,
];
pub(crate) const INIT_CDF16: [u16; 17] = [
    0, 2048, 4096, 6144, 8192, 10240, 12288, 14336, 16384, 18432, 20480, 22528, 24576, 26624,
    28672, 30720, 32768,
];
pub(crate) const INIT_CDF32: [u16; 33] = [
    0, 1024, 2048, 3072, 4096, 5120, 6144, 7168, 8192, 9216, 10240, 11264, 12288, 13312, 14336,
    15360, 16384, 17408, 18432, 19456, 20480, 21504, 22528, 23552, 24576, 25600, 26624, 27648,
    28672, 29696, 30720, 31744, 32768,
];

#[inline(always)]
pub(crate) fn cost_table() -> &'static [u16; 8192] {
    static TABLE: OnceLock<Box<[u16; 8192]>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = Box::new([0u16; 8192]);
        t[0] = 65535;
        for i in 1..8192 {
            t[i] = (-4096.0 * (i as f64 / 8192.0).log2()).round() as u16;
        }
        t
    })
}

const DXT_STRIDE_MULT: [isize; 3] = [2, 4, 4];
const LZ_MEDIA: [usize; 16] = [15; 16];

const TABLE_A: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 13, 14, 15, 63, 62, 0];
const TABLE_B: [u8; 16] = [16, 17, 18, 19, 32, 33, 34, 35, 36, 0, 0, 0, 0, 0, 0, 0];
const HAS_STRIDE: [u8; 16] = [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0];

const POS_MASK_TBL: [u8; 37] = [
    0, 0, 1, 0, 3, 7, 15, 15, 15, 0, 0, 0, 1, 3, 7, 15, 0, 1, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 3, 3, 7, 3, 15,
];

const LZ_LIT: [usize; 16] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 7, 8, 0];
const LZ_MATCH: [usize; 16] = [
    10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 13, 13, 13, 13, 13, 10,
];
const LZ_REP: [usize; 16] = [
    11, 11, 11, 11, 11, 11, 11, 11, 11, 11, 14, 14, 14, 14, 14, 11,
];
const LZ_SHORT_REP: [usize; 16] = [
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 14, 14, 14, 14, 14, 12,
];

const REP_MAP_A: [usize; 7] = [0, 1, 2, 3, 17, 18, 0];
const REP_MAP_B: [usize; 16] = [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 19, 20, 21];

const LEN_BITS: [u8; 16] = [3, 3, 3, 3, 3, 4, 4, 4, 5, 5, 6, 7, 8, 9, 10, 11];
const DIST_BITS: [u8; 31] = [
    5, 5, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 5, 6, 7, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30,
];

/// Position context row for each `block_type` (0..=36).
fn pos_ctx_for(block_type: usize, rel_pos: usize) -> usize {
    let mask = POS_MASK_TBL[block_type.min(36)] as usize;
    let idx = rel_pos & mask;
    match block_type {
        1 => 55,
        2 => [56, 57][idx],
        3 => 58,
        4 => [61, 62, 63, 64][idx],
        5 => [31, 32, 33, 34, 35, 36, 37, 38][idx],
        6 => [
            39, 40, 41, 42, 43, 44, 45, 46, 31, 32, 33, 34, 35, 36, 37, 38,
        ][idx],
        7 => [
            47, 48, 49, 50, 51, 52, 53, 54, 31, 32, 33, 34, 35, 36, 37, 38,
        ][idx],
        12 => [1, 2][idx],
        13 => [3, 4, 5, 6][idx],
        14 => [7, 8, 9, 10, 11, 12, 13, 14][idx],
        15 => [
            15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30,
        ][idx],
        32 => [65, 66, 67, 68][idx],
        _ => 0,
    }
}

/// Returns `Some(media_mode)` (0..=13) if `pos_ctx` uses a specialized media predictor,
/// or `None` for standard Core LZ + Literal bytes.
#[inline]
fn media_mode_for(pos_ctx: usize) -> Option<u8> {
    match pos_ctx {
        31 => Some(2),
        35 => Some(3),
        39 => Some(4),
        47 => Some(0),
        49 => Some(1),
        55 => Some(5),
        56 => Some(6),
        58 => Some(7),
        61 => Some(8),
        65 => Some(9),
        69 => Some(10),
        70 => Some(11),
        71 => Some(12),
        72 => Some(13),
        _ => None,
    }
}

#[inline]
pub(crate) fn bsr_p1(x: u32) -> usize {
    if x == 0 {
        0
    } else {
        (32 - x.leading_zeros()) as usize
    }
}

#[inline(always)]
fn stride_neg_for(block_type: usize, stride: u32) -> isize {
    let mut s = stride as isize;
    if (1..=4).contains(&block_type) {
        s *= block_type as isize;
    } else if (5..=7).contains(&block_type) {
        s *= DXT_STRIDE_MULT[block_type - 5];
    }
    -s
}

fn build_slot_table(bits_arr: &[u8], limit: u32) -> Vec<(u32, u8)> {
    let mut tbl = Vec::with_capacity(bits_arr.len());
    let mut base = 0u32;
    for &b in bits_arr {
        if base >= limit {
            break;
        }
        tbl.push((base, b));
        base = base.saturating_add(1u32.checked_shl(b as u32).unwrap_or(u32::MAX));
    }
    tbl
}

// ---------------------------------------------------------------------------
// 1-way 32-bit rANS Decoder (14-bit binary, 15-bit 8/16-way CDF, 2-CDF mixer)
// ---------------------------------------------------------------------------

pub(crate) struct Rans<'a> {
    data: &'a [u8],
    pub(crate) pos: usize,
    pub(crate) state: u32,
    cost_tbl: &'static [u16; 8192],
}

impl<'a> Rans<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        if data.len() < 4 {
            return Err(FarcError::UnexpectedEof("LOLZ rANS initial state"));
        }
        let state = u32::from_le_bytes(data[0..4].try_into().unwrap());
        Ok(Self {
            data,
            pos: 4,
            state,
            cost_tbl: cost_table(),
        })
    }

    #[inline(always)]
    fn renorm(&mut self) -> Result<()> {
        if self.state < RANS_L {
            if self.pos + 4 <= self.data.len() && self.state != 0 {
                let d: &[u8; 4] = self.data[self.pos..self.pos + 4].try_into().unwrap();
                let mut i = 0usize;
                while self.state < RANS_L {
                    self.state = (self.state << 8) | (d[i] as u32);
                    i += 1;
                }
                self.pos += i;
            } else {
                self.renorm_slow()?;
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn renorm_slow(&mut self) -> Result<()> {
        while self.state < RANS_L {
            if self.pos >= self.data.len() {
                return Err(FarcError::UnexpectedEof("LOLZ rANS bitstream"));
            }
            self.state = (self.state << 8) | (self.data[self.pos] as u32);
            self.pos += 1;
        }
        Ok(())
    }

    #[inline(always)]
    pub(crate) fn dec_raw(&mut self, n: u32) -> Result<u32> {
        let mask = (1u32 << n) - 1;
        let val = self.state & mask;
        self.state >>= n;
        self.renorm()?;
        Ok(val)
    }

    /// 14-bit binary rANS (`scale = 0x4000`, `shift` typically 5).
    #[inline(always)]
    pub(crate) fn dec_bit14(&mut self, prob: &mut u16, shift: u32) -> Result<u32> {
        let p = *prob as u32;
        let rem = self.state & 0x3fff;
        let q = self.state >> 14;
        let bit = if rem < p {
            self.state = q * p + rem;
            *prob = (p + ((0x4000 - p) >> shift)) as u16;
            0
        } else {
            self.state = q * (0x4000 - p) + (rem - p);
            *prob = (p - (p >> shift)) as u16;
            1
        };
        self.renorm()?;
        Ok(bit)
    }

    #[inline(always)]
    pub(crate) fn dec_bit14_cost(
        &mut self,
        prob: &mut u16,
        shift: u32,
        need_cost: bool,
    ) -> Result<(u32, u64)> {
        let p = *prob as u32;
        let rem = self.state & 0x3fff;
        let q = self.state >> 14;
        let (bit, cost) = if rem < p {
            let c = if need_cost { self.cost_tbl[((p >> 1) as usize).min(8191)] as u64 } else { 0 };
            self.state = q * p + rem;
            *prob = (p + ((0x4000 - p) >> shift)) as u16;
            (0, c)
        } else {
            let c = if need_cost { self.cost_tbl[(((0x4000 - p) >> 1) as usize).min(8191)] as u64 } else { 0 };
            self.state = q * (0x4000 - p) + (rem - p);
            *prob = (p - (p >> shift)) as u16;
            (1, c)
        };
        self.renorm()?;
        Ok((bit, cost))
    }

    #[inline(always)]
    pub(crate) fn cost_bit14(&self, prob: &mut u16, bit: u32, shift: u32) -> u64 {
        let p = *prob as u32;
        if bit == 0 {
            let c = self.cost_tbl[((p >> 1) as usize).min(8191)] as u64;
            *prob = (p + ((0x4000 - p) >> shift)) as u16;
            c
        } else {
            let c = self.cost_tbl[(((0x4000 - p) >> 1) as usize).min(8191)] as u64;
            *prob = (p - (p >> shift)) as u16;
            c
        }
    }

    /// 15-bit binary rANS (`scale = 0x8000`, used by sub-block header decoder).
    #[inline(always)]
    pub(crate) fn dec_bit15(&mut self, prob: &mut u16, shift: u32) -> Result<u32> {
        let p = *prob as u32;
        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let bit = if rem < p {
            self.state = q * p + rem;
            *prob = (p + ((0x8000 - p) >> shift)) as u16;
            0
        } else {
            self.state = q * (0x8000 - p) + (rem - p);
            *prob = (p - (p >> shift)) as u16;
            1
        };
        self.renorm()?;
        Ok(bit)
    }

    #[inline(always)]
    pub(crate) fn dec_bit15_cost(
        &mut self,
        prob: &mut u16,
        shift: u32,
        need_cost: bool,
    ) -> Result<(u32, u64)> {
        let p = *prob as u32;
        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let (bit, cost) = if rem < p {
            let c = if need_cost { self.cost_tbl[((p >> 2) as usize).min(8191)] as u64 } else { 0 };
            self.state = q * p + rem;
            *prob = (p + ((0x8000 - p) >> shift)) as u16;
            (0, c)
        } else {
            let c = if need_cost { self.cost_tbl[(((0x8000 - p) >> 2) as usize).min(8191)] as u64 } else { 0 };
            self.state = q * (0x8000 - p) + (rem - p);
            *prob = (p - (p >> shift)) as u16;
            (1, c)
        };
        self.renorm()?;
        Ok((bit, cost))
    }

    #[inline(always)]
    pub(crate) fn cost_bit15(&self, prob: &mut u16, bit: u32, shift: u32) -> u64 {
        let p = *prob as u32;
        if bit == 0 {
            let c = self.cost_tbl[((p >> 2) as usize).min(8191)] as u64;
            *prob = (p + ((0x8000 - p) >> shift)) as u16;
            c
        } else {
            let c = self.cost_tbl[(((0x8000 - p) >> 2) as usize).min(8191)] as u64;
            *prob = (p - (p >> shift)) as u16;
            c
        }
    }

    #[inline(always)]
    pub(crate) fn dec_bit16_cost(
        &mut self,
        prob: &mut u16,
        shift: u32,
        need_cost: bool,
    ) -> Result<(u32, u64)> {
        let p = *prob as u32;
        let rem = self.state & 0xffff;
        let q = self.state >> 16;
        let (bit, cost) = if rem < p {
            let c = if need_cost { self.cost_tbl[((p >> 3) as usize).min(8191)] as u64 } else { 0 };
            self.state = q * p + rem;
            *prob = (p + ((0x10000 - p) >> shift)) as u16;
            (0, c)
        } else {
            let c = if need_cost { self.cost_tbl[(((0x10000 - p) >> 3) as usize).min(8191)] as u64 } else { 0 };
            self.state = q * (0x10000 - p) + (rem - p);
            *prob = (p - (p >> shift)) as u16;
            (1, c)
        };
        self.renorm()?;
        Ok((bit, cost))
    }

    #[inline(always)]
    pub(crate) fn cost_bit16(&self, prob: &mut u16, bit: u32, shift: u32) -> u64 {
        let p = *prob as u32;
        if bit == 0 {
            let c = self.cost_tbl[((p >> 3) as usize).min(8191)] as u64;
            *prob = (p + ((0x10000 - p) >> shift)) as u16;
            c
        } else {
            let c = self.cost_tbl[(((0x10000 - p) >> 3) as usize).min(8191)] as u64;
            *prob = (p - (p >> shift)) as u16;
            c
        }
    }

    #[inline(always)]
    fn update_cdf<const N: usize>(cdf: &mut [u16], sym: usize, shift: u32) {
        let step = (1i32 << shift) / (N as i32);
        let cdf_slice = &mut cdf[..N];
        for i in 1..N {
            let tgt = (i as i32) * step + if i > sym { 32767 } else { 0 };
            let cur = cdf_slice[i] as i32;
            cdf_slice[i] = (cur + ((tgt - cur) >> shift)) as u16;
        }
    }

    #[inline(always)]
    fn find_sym<const N: usize>(cdf: &[u16], rem: u32) -> usize {
        let rem16 = rem as u16;
        let slice = &cdf[..N];
        let mut s = 0usize;
        for &v in slice {
            s += usize::from(v <= rem16);
        }
        s - 1
    }

    #[inline(always)]
    fn dec_cdf_generic<const N: usize>(
        &mut self,
        cdf: &mut [u16],
        shift: u32,
        need_cost: bool,
    ) -> Result<(usize, u64)> {
        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let s = Self::find_sym::<N>(cdf, rem);
        let lo = cdf[s] as u32;
        let hi = cdf[s + 1] as u32;
        let freq = hi - lo;
        self.state = q * freq + (rem - lo);
        Self::update_cdf::<N>(cdf, s, shift);
        self.renorm()?;
        let cost = if need_cost {
            self.cost_tbl[((freq >> 2) as usize).min(8191)] as u64
        } else {
            0
        };
        Ok((s, cost))
    }

    #[inline(always)]
    fn cost_cdf_generic<const N: usize>(&self, cdf: &mut [u16], sym: usize, shift: u32) -> u64 {
        let freq = (cdf[sym + 1] as u32) - (cdf[sym] as u32);
        Self::update_cdf::<N>(cdf, sym, shift);
        self.cost_tbl[((freq >> 2) as usize).min(8191)] as u64
    }

    #[inline(always)]
    pub(crate) fn dec_cdf4(&mut self, cdf: &mut [u16; 5], shift: u32) -> Result<usize> {
        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let rem16 = rem as u16;
        let s = usize::from(cdf[1] <= rem16)
            + usize::from(cdf[2] <= rem16)
            + usize::from(cdf[3] <= rem16);
        let lo = cdf[s] as u32;
        let hi = cdf[s + 1] as u32;
        self.state = q * (hi - lo) + (rem - lo);
        let step = (1i32 << shift) >> 2;
        let c1 = cdf[1] as i32;
        let c2 = cdf[2] as i32;
        let c3 = cdf[3] as i32;
        let t1 = step + if 1 > s { 32767 } else { 0 };
        let t2 = 2 * step + if 2 > s { 32767 } else { 0 };
        let t3 = 3 * step + if 3 > s { 32767 } else { 0 };
        cdf[1] = (c1 + ((t1 - c1) >> shift)) as u16;
        cdf[2] = (c2 + ((t2 - c2) >> shift)) as u16;
        cdf[3] = (c3 + ((t3 - c3) >> shift)) as u16;
        self.renorm()?;
        Ok(s)
    }

    #[inline(always)]
    pub(crate) fn dec_cdf7_cost(&mut self, cdf: &mut [u16; 8], shift: u32, need_cost: bool) -> Result<(usize, u64)> {
        self.dec_cdf_generic::<7>(cdf, shift, need_cost)
    }

    #[inline(always)]
    pub(crate) fn cost_cdf7(&self, cdf: &mut [u16; 8], sym: usize, shift: u32) -> u64 {
        self.cost_cdf_generic::<7>(cdf, sym, shift)
    }

    #[inline(always)]
    pub(crate) fn dec_cdf8_cost(&mut self, cdf: &mut [u16; 9], shift: u32, need_cost: bool) -> Result<(usize, u64)> {
        self.dec_cdf_generic::<8>(cdf, shift, need_cost)
    }

    #[inline(always)]
    pub(crate) fn cost_cdf8(&self, cdf: &mut [u16; 9], sym: usize, shift: u32) -> u64 {
        self.cost_cdf_generic::<8>(cdf, sym, shift)
    }

    #[inline(always)]
    pub(crate) fn dec_cdf9_cost(&mut self, cdf: &mut [u16; 10], shift: u32, need_cost: bool) -> Result<(usize, u64)> {
        self.dec_cdf_generic::<9>(cdf, shift, need_cost)
    }

    #[inline(always)]
    pub(crate) fn cost_cdf9(&self, cdf: &mut [u16; 10], sym: usize, shift: u32) -> u64 {
        self.cost_cdf_generic::<9>(cdf, sym, shift)
    }

    #[inline(always)]
    pub(crate) fn dec_cdf16_cost(&mut self, cdf: &mut [u16; 17], shift: u32, need_cost: bool) -> Result<(usize, u64)> {
        self.dec_cdf_generic::<16>(cdf, shift, need_cost)
    }

    #[inline(always)]
    pub(crate) fn cost_cdf16(&self, cdf: &mut [u16; 17], sym: usize, shift: u32) -> u64 {
        self.cost_cdf_generic::<16>(cdf, sym, shift)
    }

    #[inline(always)]
    pub(crate) fn dec_cdf32_cost(&mut self, cdf: &mut [u16; 33], shift: u32, need_cost: bool) -> Result<(usize, u64)> {
        self.dec_cdf_generic::<32>(cdf, shift, need_cost)
    }

    #[inline(always)]
    pub(crate) fn cost_cdf32(&self, cdf: &mut [u16; 33], sym: usize, shift: u32) -> u64 {
        self.cost_cdf_generic::<32>(cdf, sym, shift)
    }

    #[inline(always)]
    fn update_cdf16(cdf: &mut [u16; 17], sym: usize, shift: u32) {
        Self::update_cdf::<16>(cdf, sym, shift);
    }

    #[inline(always)]
    fn update_cdf8(cdf: &mut [u16; 9], sym: usize, shift: u32) {
        Self::update_cdf::<8>(cdf, sym, shift);
    }

    #[inline(always)]
    pub(crate) fn dec_cdf16(&mut self, cdf: &mut [u16; 17], shift: u32) -> Result<usize> {
        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let s = Self::find_sym::<16>(cdf, rem);
        let lo = cdf[s] as u32;
        let hi = cdf[s + 1] as u32;
        self.state = q * (hi - lo) + (rem - lo);
        Self::update_cdf16(cdf, s, shift);
        self.renorm()?;
        Ok(s)
    }

    #[inline(always)]
    pub(crate) fn dec_cdf8(&mut self, cdf: &mut [u16; 9], shift: u32) -> Result<usize> {
        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let s = Self::find_sym::<8>(cdf, rem);
        let lo = cdf[s] as u32;
        let hi = cdf[s + 1] as u32;
        self.state = q * (hi - lo) + (rem - lo);
        Self::update_cdf8(cdf, s, shift);
        self.renorm()?;
        Ok(s)
    }

    /// 2-model linear CDF mixer (`pmulhuw` exact arithmetic).
    #[inline(always)]
    fn dec_mix16(
        &mut self,
        cdf_a: &mut [u16; 17],
        cdf_b: &mut [u16; 17],
        weight: &mut u16,
        shift: u32,
    ) -> Result<usize> {
        let w = *weight as u32;
        let nw = (0u16.wrapping_sub(*weight)) as u32;
        let mut mixed = [0u16; 17];
        for i in 0..16 {
            let a = (w * (cdf_a[i] as u32)) >> 16;
            let b = (nw * (cdf_b[i] as u32)) >> 16;
            mixed[i] = (a + b) as u16;
        }
        mixed[16] = 0x8000;

        let rem = self.state & 0x7fff;
        let q = self.state >> 15;
        let s = Self::find_sym::<16>(&mixed, rem);
        let lo = mixed[s] as u32;
        let hi = mixed[s + 1] as u32;
        self.state = q * (hi - lo) + (rem - lo);

        let pa = cdf_a[s + 1].wrapping_sub(cdf_a[s]);
        let pb = cdf_b[s + 1].wrapping_sub(cdf_b[s]);
        let mut new_w = (*weight).wrapping_sub(*weight >> 4);
        if pa >= pb {
            new_w = new_w.wrapping_add(0x0fff);
        }
        *weight = new_w;

        Self::update_cdf16(cdf_a, s, shift);
        Self::update_cdf16(cdf_b, s, shift);
        self.renorm()?;
        Ok(s)
    }
}

// ---------------------------------------------------------------------------
// Stream Header & Sub-block Header Decoder (0x14003afc0 / 0x14003b430)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LolzHeader {
    pub dict_blocks: u32,
    pub bit30_flag: bool,
    pub bit29_flag: bool,
    pub ldmf: bool,
    pub rolz_mode: u8,
    pub cm_mode: u8,
    pub pos_bits: u8,
    pub shift_a: u8,
    pub shift_c: u8,
    pub shift_d: u8,
    pub shift_e: u8,
    pub shift_f: u8,
    pub dxt_color_mode: u8,
    pub dxt_alpha_mode: u8,
    pub img2d_mode: u8,
    pub mtt1: bool,
    pub threads: u8,
    pub chunk_size: u32,
    pub mtt_buf_units: u16,
}

impl LolzHeader {
    pub fn parse(input: &mut dyn Read) -> Result<Option<Self>> {
        let mut h = [0u8; 9];
        let mut got = 0usize;
        while got < 9 {
            let n = input.read(&mut h[got..])?;
            if n == 0 {
                if got == 0 {
                    return Ok(None);
                }
                return Err(FarcError::UnexpectedEof("LOLZ 9-byte stream header"));
            }
            got += n;
        }
        let u0 = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let u1 = u32::from_le_bytes(h[4..8].try_into().unwrap());
        let u2 = h[8];

        let mtt1 = (u0 >> 31) != 0;
        let mtt_buf_units = if mtt1 {
            let mut m = [0u8; 2];
            input.read_exact(&mut m)?;
            u16::from_le_bytes(m)
        } else {
            0
        };

        Ok(Some(Self {
            dict_blocks: (u1 >> 13) & 0x7f,
            bit30_flag: ((u0 >> 30) & 1) != 0,
            bit29_flag: ((u0 >> 29) & 1) != 0,
            ldmf: (u2 & 1) != 0,
            rolz_mode: ((u1 >> 11) & 3) as u8,
            cm_mode: ((u1 >> 8) & 7) as u8,
            pos_bits: ((u0 >> 20) & 7) as u8,
            shift_a: 8u8.saturating_sub((u0 & 0xf) as u8),
            shift_c: 8u8.saturating_sub(((u0 >> 16) & 0xf) as u8),
            shift_d: 8u8.saturating_sub(((u0 >> 12) & 0xf) as u8),
            shift_e: 8u8.saturating_sub(((u0 >> 8) & 0xf) as u8),
            shift_f: 8u8.saturating_sub(((u0 >> 4) & 0xf) as u8),
            dxt_color_mode: ((u0 >> 26) & 7) as u8,
            dxt_alpha_mode: ((u0 >> 23) & 7) as u8,
            img2d_mode: (u2 >> 1) & 7,
            mtt1,
            threads: (((u1 >> 20) & 0xf) + 1) as u8,
            chunk_size: ((u1 >> 24) << 21) + 0x20_0000,
            mtt_buf_units,
        }))
    }
}

struct IntModel {
    zero_ctx: usize,
    prev_nbits: usize,
    zero_probs: [u16; 16],
    cdf0: [[u16; 17]; 32],
    cdf1: [[u16; 17]; 32],
    bits: [[u16; 64]; 32],
}

impl IntModel {
    fn new() -> Self {
        Self {
            zero_ctx: 0,
            prev_nbits: 0,
            zero_probs: [0x4000; 16],
            cdf0: [INIT_CDF16; 32],
            cdf1: [INIT_CDF16; 32],
            bits: [[0x4000; 64]; 32],
        }
    }

    fn decode(&mut self, rc: &mut Rans<'_>) -> Result<u32> {
        let nz = rc.dec_bit15(&mut self.zero_probs[self.zero_ctx], 4)?;
        self.zero_ctx = ((self.zero_ctx << 1) | (nz as usize)) & 3;
        if nz == 0 {
            self.prev_nbits = 0;
            return Ok(0);
        }
        let ctx = self.prev_nbits.min(31);
        let s = rc.dec_cdf16(&mut self.cdf0[ctx], 5)?;
        let nbits = if s == 15 {
            15 + rc.dec_cdf16(&mut self.cdf1[ctx], 5)?
        } else {
            s
        };
        let mut val = 1u32;
        let mut bctx = 1usize;
        for _ in 0..nbits {
            let b = rc.dec_bit15(&mut self.bits[nbits.min(31)][bctx], 4)?;
            bctx = ((bctx << 1) | (b as usize)) & 0x3f;
            val = (val << 1) | b;
        }
        self.prev_nbits = nbits + 1;
        Ok(val)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SubBlockHeader {
    pub block_type: u8,
    pub orig_size: u32,
    pub comp_size: u32,
    pub stride: u32,
}

struct SubBlockHeaderModel {
    same_probs: [u16; 8],
    prev_same: usize,
    prev_type: u8,
    type_cdf0: [u16; 17],
    type_cdf1: [u16; 17],
    m_orig: IntModel,
    m_comp: IntModel,
    m_stride: IntModel,
}

impl SubBlockHeaderModel {
    fn new() -> Self {
        Self {
            same_probs: [0x4000; 8],
            prev_same: 0,
            prev_type: 0,
            type_cdf0: INIT_CDF16,
            type_cdf1: INIT_CDF16,
            m_orig: IntModel::new(),
            m_comp: IntModel::new(),
            m_stride: IntModel::new(),
        }
    }

    fn decode(&mut self, rc: &mut Rans<'_>) -> Result<SubBlockHeader> {
        let same = rc.dec_bit15(&mut self.same_probs[self.prev_same], 5)?;
        let btype = if same != 0 {
            self.prev_same = 1;
            self.prev_type
        } else {
            self.prev_same = 0;
            let s0 = rc.dec_cdf16(&mut self.type_cdf0, 5)?;
            if s0 < 15 {
                TABLE_A[s0]
            } else {
                let s1 = rc.dec_cdf16(&mut self.type_cdf1, 5)?;
                TABLE_B[s1]
            }
        };
        self.prev_type = btype;
        let orig_size = self.m_orig.decode(rc)?;
        let (comp_size, stride) = if btype == 0x3f {
            (orig_size, 0)
        } else {
            let comp = self.m_comp.decode(rc)?;
            let st = if (btype as usize) < 16 && HAS_STRIDE[btype as usize] != 0 {
                self.m_stride.decode(rc)?
            } else {
                0
            };
            (comp, st)
        };
        Ok(SubBlockHeader {
            block_type: btype,
            orig_size,
            comp_size,
            stride,
        })
    }
}

// ---------------------------------------------------------------------------
// Core LZ + 2-Nibble Literal Mixer Models (0x140029700 + 0x140035820)
// ---------------------------------------------------------------------------

struct DistModel {
    is_long: bool,
    cdf_a: [u16; 17],
    cdf_ext: [u16; 17],
    cdf_b: [[u16; 17]; 32],
    weights: [u16; 16],
    hi_cdf: [[u16; 17]; 32],
    lo_cdf: Vec<[[u16; 17]; 32]>, // [16][32]
    bit0_prob: [[u16; 32]; 16],
}

impl DistModel {
    fn new(is_long: bool) -> Self {
        Self {
            is_long,
            cdf_a: INIT_CDF16,
            cdf_ext: INIT_CDF16,
            cdf_b: [INIT_CDF16; 32],
            weights: [0x8000; 16],
            hi_cdf: [INIT_CDF16; 32],
            lo_cdf: vec![[INIT_CDF16; 32]; 16],
            bit0_prob: [[0x2000; 32]; 16],
        }
    }

    fn decode(
        &mut self,
        rc: &mut Rans<'_>,
        lz_state: usize,
        rep0: u32,
        dist_tbl: &[(u32, u8)],
    ) -> Result<u32> {
        let mut s = rc.dec_mix16(
            &mut self.cdf_a,
            &mut self.cdf_b[bsr_p1(rep0).min(31)],
            &mut self.weights[lz_state],
            5,
        )?;
        if self.is_long && s == 15 {
            s = 15 + rc.dec_cdf16(&mut self.cdf_ext, 5)?;
        }
        let &(base, bits) = dist_tbl.get(s).ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("LOLZ distance slot {s} out of range"),
        })?;
        let mut dist = base;
        let mut hi_nib = 0usize;
        if bits > 5 {
            hi_nib = rc.dec_cdf16(&mut self.hi_cdf[s], 6)?;
            let shift = bits.max(9) - 4;
            dist = dist.wrapping_add((hi_nib as u32) << shift);
            if bits > 9 {
                dist = dist.wrapping_add(rc.dec_raw((bits - 9) as u32)? << 5);
            }
        }
        let lo4 = rc.dec_cdf16(&mut self.lo_cdf[hi_nib][s], 7)?;
        let b0 = rc.dec_bit14(&mut self.bit0_prob[hi_nib][s], 5)?;
        Ok(dist.wrapping_add((lo4 as u32) << 1).wrapping_add(b0))
    }
}

struct CoreModels {
    is_match: Vec<[u16; 16]>,           // [73][16]
    is_media: Vec<[u16; 16]>,           // [73][16]
    hi_match: Vec<[[u16; 17]; 16]>,     // [73][16]
    hi_prev: Vec<Vec<[u16; 17]>>,       // [73][256]
    hi_w: Vec<Vec<[u16; 16]>>,          // [16][73][16]
    lo_match: Vec<[[u16; 17]; 32]>,     // [73][32]
    lo_prev: Vec<Vec<[u16; 17]>>,       // [73][256]
    lo_w: Vec<Vec<[u16; 16]>>,          // [16][73][16]
    mt_pos: Vec<[[u16; 17]; 16]>,       // [73][16]
    mt_ctx: Vec<[[u16; 17]; 32]>,       // [16][32]
    mt_w: [[u16; 16]; 16],              // [16][16]
    len2_hi: Vec<[u16; 9]>,             // [73]
    len2_lo: Vec<Vec<[[u16; 9]; 8]>>,   // [2][73][8]
    dist_short: DistModel,
    len34_p: Vec<[[u16; 2]; 8]>,        // [73][8][2]
    dist_long: DistModel,
    len5_lo: Vec<[[[u16; 17]; 2]; 8]>,  // [73][8][2]
    len5_hi: [[u16; 17]; 8],            // [8]
    rep_ext: Vec<[[u16; 17]; 16]>,      // [73][16]
    rep_len8: Vec<[[[u16; 9]; 2]; 16]>, // [73][16][2]
    rep_len_lo: Vec<[[[u16; 17]; 16]; 2]>, // [73][2][16]
    rep_len_hi: [[u16; 17]; 2],
    len_tbl: Vec<(u32, u8)>,
    dist_tbl: Vec<(u32, u8)>,
    dxt: DxtModels,
    img2d: Img2dModels,
    sel_dxt_color: u16,
    sel_dxt_alpha: u16,
    sel_img2d: u16,
}

impl CoreModels {
    fn new() -> Self {
        Self {
            is_match: vec![[0x2000; 16]; 73],
            is_media: vec![[0x2000; 16]; 73],
            hi_match: vec![[INIT_CDF16; 16]; 73],
            hi_prev: vec![vec![INIT_CDF16; 256]; 73],
            hi_w: vec![vec![[0x8000; 16]; 73]; 16],
            lo_match: vec![[INIT_CDF16; 32]; 73],
            lo_prev: vec![vec![INIT_CDF16; 256]; 73],
            lo_w: vec![vec![[0x8000; 16]; 73]; 16],
            mt_pos: vec![[INIT_CDF16; 16]; 73],
            mt_ctx: vec![[INIT_CDF16; 32]; 16],
            mt_w: [[0x8000; 16]; 16],
            len2_hi: vec![INIT_CDF8; 73],
            len2_lo: vec![vec![[INIT_CDF8; 8]; 73]; 2],
            dist_short: DistModel::new(false),
            len34_p: vec![[[0x2000; 2]; 8]; 73],
            dist_long: DistModel::new(true),
            len5_lo: vec![[[INIT_CDF16; 2]; 8]; 73],
            len5_hi: [INIT_CDF16; 8],
            rep_ext: vec![[INIT_CDF16; 16]; 73],
            rep_len8: vec![[[INIT_CDF8; 2]; 16]; 73],
            rep_len_lo: vec![[[INIT_CDF16; 16]; 2]; 73],
            rep_len_hi: [INIT_CDF16; 2],
            len_tbl: build_slot_table(&LEN_BITS, 0x1000),
            dist_tbl: build_slot_table(&DIST_BITS, 0x7fff_ffe0),
            dxt: DxtModels::new(),
            img2d: Img2dModels::new(),
            sel_dxt_color: 0x2000,
            sel_dxt_alpha: 0x6000,
            sel_img2d: 0x0000,
        }
    }

    fn decode_len(
        rc: &mut Rans<'_>,
        cdf_lo: &mut [u16; 17],
        cdf_hi: &mut [u16; 17],
        len_tbl: &[(u32, u8)],
    ) -> Result<u32> {
        let s = rc.dec_cdf16(cdf_lo, 6)?;
        if s < 8 {
            return Ok(s as u32);
        }
        let hi = rc.dec_cdf16(cdf_hi, 6)?;
        let &(base, bits) = len_tbl.get(hi).ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("LOLZ length slot {hi} out of range"),
        })?;
        let mut val = base + s as u32;
        if bits > 3 {
            val += rc.dec_raw((bits - 3) as u32)? << 3;
        }
        Ok(val)
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_subblock(
        &mut self,
        hdr: &LolzHeader,
        sub: SubBlockHeader,
        comp: &[u8],
        out: &mut Vec<u8>,
        rep: &mut [u32; 22],
        lz_state: &mut usize,
        mut ldmf: Option<(&mut Ldmf<'_>, u64)>,
    ) -> Result<()> {
        let btype = (sub.block_type as usize).min(36);
        let pos_mask = POS_MASK_TBL[btype] as usize;
        let stride_neg = stride_neg_for(btype, sub.stride);
        let blk_start = out.len();
        let blk_end = blk_start + sub.orig_size as usize;
        out.reserve(sub.orig_size as usize);

        let mut rc = Rans::new(comp)?;
        let mut prev_byte = out.last().copied().unwrap_or(0) as usize;
        let mut next_event = ldmf.as_ref().map_or(u64::MAX, |(ldmf, _)| ldmf.next_event());

        while out.len() < blk_end {
            if let Some((ldmf, base)) = &mut ldmf
                && *base + out.len() as u64 >= next_event
            {
                ldmf.collect(out, *base)?;
                let data = ldmf.take(*base + out.len() as u64)?;
                next_event = ldmf.next_event();
                if let Some(data) = data {
                    if data.len() > blk_end - out.len() {
                        return Err(FarcError::CorruptedBlock {
                            offset: *base + out.len() as u64,
                            reason: "LOLZ ldmf: match crosses the end of a sub-block".to_string(),
                        });
                    }
                    out.extend_from_slice(&data);
                    prev_byte = data[data.len() - 1] as usize;
                    *lz_state = ldmf::LZ_STATE;
                    continue;
                }
            }
            let cur_pos = out.len();
            let pctx = pos_ctx_for(btype, cur_pos - blk_start);
            let media_mode = media_mode_for(pctx);

            let is_m = rc.dec_bit14(&mut self.is_match[pctx][*lz_state], 5)?;
            if is_m == 0 {
                let is_med = if media_mode.is_some() {
                    rc.dec_bit14(&mut self.is_media[pctx][*lz_state], 5)?
                } else {
                    0
                };
                if is_med != 0 {
                    match media_mode.unwrap() {
                        0 => {
                            let v = self.dxt.decode_dxt5_alpha_endpoints(
                                &mut rc,
                                out,
                                cur_pos,
                                stride_neg,
                                hdr.dxt_alpha_mode,
                                &mut self.sel_dxt_alpha,
                            )?;
                            out.extend_from_slice(&v.to_le_bytes());
                            prev_byte = (v >> 8) as usize;
                            *lz_state = LZ_MEDIA[*lz_state];
                        }
                        1 => {
                            let v = self.dxt.decode_dxt5_alpha_indices(
                                &mut rc,
                                out,
                                cur_pos,
                                stride_neg,
                            )?;
                            let bytes = v.to_le_bytes();
                            out.extend_from_slice(&bytes[..6]);
                            prev_byte = bytes[5] as usize;
                            *lz_state = LZ_MEDIA[*lz_state];
                        }
                        2 => {
                            let v = self.dxt.decode_dxt_color_endpoints(
                                &mut rc,
                                out,
                                cur_pos,
                                stride_neg,
                                pos_mask,
                                hdr.dxt_color_mode,
                                &mut self.sel_dxt_color,
                            )?;
                            out.extend_from_slice(&v.to_le_bytes());
                            prev_byte = (v >> 24) as usize;
                            *lz_state = LZ_MEDIA[*lz_state];
                        }
                        3 => {
                            let v = self.dxt.decode_dxt_color_indices(
                                &mut rc,
                                out,
                                cur_pos,
                                stride_neg,
                                pos_mask,
                            )?;
                            out.extend_from_slice(&v.to_le_bytes());
                            prev_byte = (v >> 24) as usize;
                            *lz_state = LZ_MEDIA[*lz_state];
                        }
                        4 => {
                            let v = self.dxt.decode_dxt3_alpha(
                                &mut rc,
                                out,
                                cur_pos,
                                stride_neg,
                            )?;
                            out.extend_from_slice(&v.to_le_bytes());
                            prev_byte = (v >> 56) as usize;
                            *lz_state = LZ_MEDIA[*lz_state];
                        }
                        m @ 5..=8 => {
                            let bpp = (m - 4) as usize;
                            let px = self.img2d.decode_pixel(
                                bpp,
                                &mut rc,
                                out,
                                cur_pos,
                                stride_neg,
                                hdr.img2d_mode,
                                &mut self.sel_img2d,
                            )?;
                            out.extend_from_slice(&px[..bpp]);
                            prev_byte = px[bpp - 1] as usize;
                            *lz_state = LZ_MEDIA[*lz_state];
                        }
                        other => {
                            return Err(FarcError::UnsupportedCodec(format!(
                                "lolz: media_mode {other} not yet supported natively"
                            )));
                        }
                    }
                    continue;
                }
                // Literal (2-nibble linear CDF mixer)
                let rep0 = rep[0] as usize;
                let mb = if out.len() > rep0 {
                    out[out.len() - rep0 - 1] as usize
                } else {
                    0
                };
                let hi = rc.dec_mix16(
                    &mut self.hi_match[pctx][mb >> hdr.shift_d],
                    &mut self.hi_prev[pctx][prev_byte >> hdr.shift_c],
                    &mut self.hi_w[prev_byte >> hdr.shift_f][pctx][*lz_state],
                    6,
                )?;
                let lo_ctx = if hi == (mb >> 4) { 16 + (mb & 0xf) } else { hi };
                let lo = rc.dec_mix16(
                    &mut self.lo_match[pctx][lo_ctx],
                    &mut self.lo_prev[pctx][prev_byte >> hdr.shift_e],
                    &mut self.lo_w[prev_byte >> hdr.shift_f][pctx][*lz_state],
                    7,
                )?;
                let b = ((hi << 4) | lo) as u8;
                out.push(b);
                prev_byte = b as usize;
                *lz_state = LZ_LIT[*lz_state];
            } else {
                // Match / REP
                let rep0 = rep[0] as usize;
                let mb = if out.len() > rep0 {
                    out[out.len() - rep0 - 1] as usize
                } else {
                    0
                };
                let mt = rc.dec_mix16(
                    &mut self.mt_pos[pctx][*lz_state],
                    &mut self.mt_ctx[mb >> hdr.shift_a][bsr_p1(rep[0]).min(31)],
                    &mut self.mt_w[prev_byte >> hdr.shift_f][*lz_state],
                    6,
                )?;

                let (dist, mlen) = match mt {
                    0 => {
                        *lz_state = LZ_SHORT_REP[*lz_state];
                        (rep[0], 1usize)
                    }
                    12..=15 => {
                        let k = mt - 12;
                        let d = rep[k];
                        for j in (1..=k).rev() {
                            rep[j] = rep[j - 1];
                        }
                        rep[0] = d;
                        *lz_state = LZ_REP[*lz_state];
                        (d, 2usize)
                    }
                    1 => {
                        let hi = rc.dec_cdf8(&mut self.len2_hi[pctx], 6)?;
                        let ge10 = usize::from(*lz_state >= 10);
                        let lo = rc.dec_cdf8(&mut self.len2_lo[ge10][pctx][hi], 7)?;
                        let d = ((hi << 3) | lo) as u32;
                        rep.copy_within(17..21, 18);
                        rep[17] = d;
                        *lz_state = LZ_MATCH[*lz_state];
                        (d, 2usize)
                    }
                    2 => {
                        let d = self
                            .dist_short
                            .decode(&mut rc, *lz_state, rep[0], &self.dist_tbl)?;
                        let b_idx = (bsr_p1(d) >> 2).min(7);
                        let z = usize::from(*lz_state == 0);
                        let bit = rc.dec_bit14(&mut self.len34_p[pctx][b_idx][z], 5)?;
                        rep.copy_within(17..21, 18);
                        rep[17] = d;
                        *lz_state = LZ_MATCH[*lz_state];
                        (d, 3 + bit as usize)
                    }
                    3 => {
                        let d = self
                            .dist_long
                            .decode(&mut rc, *lz_state, rep[0], &self.dist_tbl)?;
                        let b_idx = (bsr_p1(d) >> 2).min(7);
                        let z = usize::from(*lz_state == 0);
                        let extra = Self::decode_len(
                            &mut rc,
                            &mut self.len5_lo[pctx][b_idx][z],
                            &mut self.len5_hi[b_idx],
                            &self.len_tbl,
                        )?;
                        rep.copy_within(17..21, 18);
                        rep[17] = d;
                        *lz_state = LZ_MATCH[*lz_state];
                        (d, 5 + extra as usize)
                    }
                    4..=10 => {
                        let idx = mt - 4;
                        let ridx = if idx == 6 {
                            let s_ext = rc.dec_cdf16(&mut self.rep_ext[pctx][*lz_state], 6)?;
                            REP_MAP_B[s_ext]
                        } else {
                            REP_MAP_A[idx]
                        };
                        let d = rep[ridx];
                        if ridx > 0 {
                            if ridx < 17 {
                                for j in (1..=ridx).rev() {
                                    rep[j] = rep[j - 1];
                                }
                            } else {
                                rep.copy_within(0..16, 1);
                                for j in ridx..21 {
                                    rep[j] = rep[j + 1];
                                }
                                rep[21] = (pos_mask as u32).max(7);
                            }
                            rep[0] = d;
                        }
                        let is_gt0 = usize::from(ridx > 0);
                        let l8 = rc.dec_cdf8(&mut self.rep_len8[pctx][*lz_state][is_gt0], 7)?;
                        let mut len = 3 + l8;
                        if len == 10 {
                            let extra = Self::decode_len(
                                &mut rc,
                                &mut self.rep_len_lo[pctx][is_gt0][*lz_state],
                                &mut self.rep_len_hi[is_gt0],
                                &self.len_tbl,
                            )?;
                            len = 10 + extra as usize;
                        }
                        *lz_state = LZ_REP[*lz_state];
                        (d, len)
                    }
                    _ => {
                        return Err(FarcError::UnsupportedCodec(format!(
                            "lolz: match_type {mt} (ROLZ) not yet ported to native Rust"
                        )));
                    }
                };

                let d_usize = dist as usize;
                out.reserve(mlen);
                if d_usize < out.len() {
                    if d_usize == 0 {
                        let b = out[out.len() - 1];
                        out.resize(out.len() + mlen, b);
                    } else if d_usize + 1 >= mlen {
                        let src = out.len() - d_usize - 1;
                        out.extend_from_within(src..src + mlen);
                    } else {
                        let period = d_usize + 1;
                        let mut rem = mlen;
                        while rem > 0 {
                            let take = rem.min(period);
                            let src = out.len() - period;
                            out.extend_from_within(src..src + take);
                            rem -= take;
                        }
                    }
                } else if d_usize - out.len() < 0x20000 {
                    // LOLZ pre-zeros 128 KiB before position 0 of each mtt1 chunk's ring buffer.
                    for _ in 0..mlen {
                        let b = if d_usize < out.len() {
                            out[out.len() - d_usize - 1]
                        } else {
                            0u8
                        };
                        out.push(b);
                    }
                } else {
                    return Err(FarcError::CorruptedBlock {
                        offset: out.len() as u64,
                        reason: format!(
                            "LOLZ match distance {d_usize} exceeds output length {}",
                            out.len()
                        ),
                    });
                }
                prev_byte = *out.last().unwrap() as usize;
            }
        }
        Ok(())
    }
}

/// Decode a single `mtt1` chunk (`rc_data` + `raw_data`) into `Vec<u8>`.
pub fn decode_mtt1_chunk(hdr: &LolzHeader, rc_data: &[u8], raw_data: &[u8]) -> Result<Vec<u8>> {
    let mut hdr_rc = Rans::new(rc_data)?;
    let mut hdr_model = SubBlockHeaderModel::new();
    let mut core = CoreModels::new();
    let mut rep = [0u32; 22];
    let mut lz_state = 0usize;
    let mut out = Vec::with_capacity(hdr.chunk_size as usize);
    let mut raw_off = 0usize;

    let mut blk_idx = 0usize;
    while raw_off < raw_data.len() {
        let sub = hdr_model.decode(&mut hdr_rc)?;
        let comp_len = sub.comp_size as usize;
        if raw_off + comp_len > raw_data.len() {
            return Err(FarcError::UnexpectedEof("LOLZ sub-block payload"));
        }
        let comp = &raw_data[raw_off..raw_off + comp_len];
        raw_off += comp_len;

        if sub.block_type == 0x3f {
            out.extend_from_slice(comp);
        } else {
            core.decode_subblock(hdr, sub, comp, &mut out, &mut rep, &mut lz_state, None)
                .map_err(|e| {
                    FarcError::CorruptedBlock {
                        offset: out.len() as u64,
                        reason: format!(
                            "blk#{blk_idx} bt={} orig={} comp={} stride={} sel_c={:#x} sel_a={:#x} sel_i={:#x}: {e}",
                            sub.block_type, sub.orig_size, sub.comp_size, sub.stride,
                            core.sel_dxt_color, core.sel_dxt_alpha, core.sel_img2d
                        ),
                    }
                })?;
        }
        blk_idx += 1;
    }

    Ok(out)
}

/// Streaming decoder for LOLZ `mtt1=false` (`mtt0`) mode.
///
/// Wire format after the 9-byte `LolzHeader`:
/// - For each thread `t` in `0..hdr.threads`:
///   - with `hdr.ldmf`: `len: u32` and that many bytes, see [`ldmf`]
///   - `buf_units: u16` (`raw_buf_cap = (buf_units as usize) << 16`)
///   - `rc_len: u32`
///   - `rc_data: [u8; rc_len]` (persistent sub-block header RC stream for thread `t`)
/// - Repeated until `chunk_len == 0`:
///   - `chunk_len: u32`
///   - `raw_chunk: [u8; chunk_len]` (assigned round-robin to `t = chunk_idx % hdr.threads`)
///
/// Each thread maintains a persistent `SubBlockHeaderModel`, `CoreModels`, `rep`, `lz_state`,
/// and sliding dictionary across its chunks.
fn decode_mtt0_stream(
    hdr: &LolzHeader,
    input: &mut dyn Read,
    output: &mut dyn Write,
) -> Result<u64> {
    let n_threads = (hdr.threads as usize).max(1);
    let mut rc_bufs: Vec<Vec<u8>> = Vec::with_capacity(n_threads);
    let mut ldmf_bufs: Vec<Vec<u8>> = Vec::new();
    for _ in 0..n_threads {
        if hdr.ldmf {
            let mut len = [0u8; 4];
            input.read_exact(&mut len)?;
            let len = u64::from(u32::from_le_bytes(len));
            let mut data = Vec::new();
            if input.take(len).read_to_end(&mut data)? as u64 != len {
                return Err(FarcError::UnexpectedEof("LOLZ ldmf stream"));
            }
            ldmf_bufs.push(data);
        }
        let mut h6 = [0u8; 6];
        input.read_exact(&mut h6)?;
        let _buf_units = u16::from_le_bytes([h6[0], h6[1]]) as usize;
        let rc_len = u32::from_le_bytes([h6[2], h6[3], h6[4], h6[5]]) as usize;
        let mut rc_data = vec![0u8; rc_len];
        input.read_exact(&mut rc_data)?;
        rc_bufs.push(rc_data);
    }

    struct ThreadState<'a> {
        hdr_rc: Rans<'a>,
        hdr_model: SubBlockHeaderModel,
        core: CoreModels,
        rep: [u32; 22],
        lz_state: usize,
        out: Vec<u8>,
        /// Bytes that are no longer in `out`.
        dropped: u64,
        ldmf: Option<Ldmf<'a>>,
        blk_idx: usize,
    }

    let dict_keep = ((hdr.dict_blocks as usize) * (16 * 1024 * 1024)).max(hdr.chunk_size as usize);
    let pos_align = 1usize << (hdr.pos_bits as usize).min(12);
    let mut states: Vec<ThreadState<'_>> = Vec::with_capacity(n_threads);
    for (t, rc_data) in rc_bufs.iter().enumerate() {
        let ldmf = ldmf_bufs
            .get(t)
            .map(|data| Ldmf::new(data, u64::from(hdr.dict_blocks) << 24))
            .transpose()?;
        states.push(ThreadState {
            hdr_rc: Rans::new(rc_data)?,
            hdr_model: SubBlockHeaderModel::new(),
            core: CoreModels::new(),
            rep: [0u32; 22],
            lz_state: 0,
            out: Vec::new(),
            dropped: 0,
            ldmf,
            blk_idx: 0,
        });
    }

    let mut total_written = 0u64;
    let mut chunk_idx = 0usize;
    let mut len_buf = [0u8; 4];

    loop {
        input.read_exact(&mut len_buf)?;
        let raw_len = u32::from_le_bytes(len_buf) as usize;
        if raw_len == 0 {
            break;
        }
        let mut raw_data = vec![0u8; raw_len];
        input.read_exact(&mut raw_data)?;

        let st = &mut states[chunk_idx % n_threads];
        let start_out = st.out.len();
        let mut raw_off = 0usize;
        while raw_off < raw_data.len() {
            let sub = st.hdr_model.decode(&mut st.hdr_rc)?;
            let comp_len = sub.comp_size as usize;
            if raw_off + comp_len > raw_data.len() {
                return Err(FarcError::UnexpectedEof("LOLZ mtt0 sub-block payload"));
            }
            let comp = &raw_data[raw_off..raw_off + comp_len];
            raw_off += comp_len;

            if sub.block_type == 0x3f {
                st.out.extend_from_slice(comp);
            } else {
                st.core
                    .decode_subblock(
                        hdr,
                        sub,
                        comp,
                        &mut st.out,
                        &mut st.rep,
                        &mut st.lz_state,
                        st.ldmf.as_mut().map(|ldmf| (ldmf, st.dropped)),
                    )
                    .map_err(|e| FarcError::CorruptedBlock {
                        offset: total_written + (st.out.len() - start_out) as u64,
                        reason: format!(
                            "mtt0 blk#{} bt={} orig={} comp={} stride={}: {e}",
                            st.blk_idx, sub.block_type, sub.orig_size, sub.comp_size, sub.stride
                        ),
                    })?;
            }
            st.blk_idx += 1;
        }

        let produced = &st.out[start_out..];
        output.write_all(produced)?;
        total_written += produced.len() as u64;

        // Compact sliding dictionary while preserving `pos_bits` alignment.
        if let Some(ldmf) = &mut st.ldmf {
            ldmf.collect(&st.out, st.dropped)?;
        }
        if st.out.len() > dict_keep + pos_align {
            let drop_bytes = (st.out.len() - dict_keep) & !(pos_align - 1);
            if drop_bytes > 0 {
                st.out.copy_within(drop_bytes.., 0);
                st.out.truncate(st.out.len() - drop_bytes);
                st.dropped += drop_bytes as u64;
            }
        }

        chunk_idx += 1;
    }

    Ok(total_written)
}

impl CodecDecoder for LolzCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "lolz".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust LOLZ v22c4b decoder (Core LZ + DXT1/3/5 + 2D Image, mtt1)".to_string(),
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
        let Some(hdr) = LolzHeader::parse(input)? else {
            return Ok(0);
        };

        if !hdr.bit30_flag || hdr.cm_mode != 0 || hdr.ldmf && hdr.mtt1 || hdr.rolz_mode != 0 {
            return Err(FarcError::UnsupportedCodec(format!(
                "lolz: mode (mtt1={}, bit30={}, cm={}, ldmf={}, rolz={}) not yet supported natively; use --arc-ini",
                hdr.mtt1, hdr.bit30_flag, hdr.cm_mode, hdr.ldmf, hdr.rolz_mode
            )));
        }

        if !hdr.mtt1 {
            return decode_mtt0_stream(&hdr, input, output);
        }

        let read_chunk = |inp: &mut dyn Read| -> Result<Option<(Vec<u8>, Vec<u8>)>> {
            let mut len_buf = [0u8; 4];
            inp.read_exact(&mut len_buf)?;
            let rc_len = u32::from_le_bytes(len_buf) as usize;
            if rc_len == 0 {
                return Ok(None);
            }
            let mut rc_data = vec![0u8; rc_len];
            inp.read_exact(&mut rc_data)?;

            inp.read_exact(&mut len_buf)?;
            let raw_len = u32::from_le_bytes(len_buf) as usize;
            let mut raw_data = vec![0u8; raw_len];
            inp.read_exact(&mut raw_data)?;
            Ok(Some((rc_data, raw_data)))
        };

        let Some(first) = read_chunk(input)? else {
            return Ok(0);
        };
        let second = read_chunk(input)?;
        if second.is_none() {
            let decoded = decode_mtt1_chunk(&hdr, &first.0, &first.1)?;
            output.write_all(&decoded)?;
            return Ok(decoded.len() as u64);
        }

        // Streaming mtt1 worker pool: reader -> bounded work queue -> N workers -> ordered writer.
        // Cap default workers at 8 and in-flight chunks at `workers + 2` (instead of 2x)
        // so 512 MiB chunks don't pile up in RAM while still keeping all workers fed.
        let workers = std::env::var("FARC_LOLZ_THREADS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
                    .min(8)
            })
            .clamp(1, 16);

        let mut total_written = 0u64;
        let (tx_work, rx_work) = mpsc::sync_channel::<(usize, Vec<u8>, Vec<u8>)>(workers);
        let (tx_done, rx_done) = mpsc::sync_channel::<(usize, Result<Vec<u8>>)>(workers);
        let rx_work = Arc::new(Mutex::new(rx_work));

        let write_result: Result<u64> = std::thread::scope(|s| {
            // Spawn N decode workers pulling chunks dynamically (work-stealing).
            for _ in 0..workers {
                let rx_w = Arc::clone(&rx_work);
                let tx_d = tx_done.clone();
                let hdr_ref = &hdr;
                s.spawn(move || loop {
                    let item = {
                        let guard = rx_w.lock().unwrap();
                        guard.recv()
                    };
                    let Ok((seq, rc_data, raw_data)) = item else {
                        break;
                    };
                    let res = decode_mtt1_chunk(hdr_ref, &rc_data, &raw_data);
                    // Free compressed input buffers before potentially blocking on tx_d.send().
                    drop(rc_data);
                    drop(raw_data);
                    if tx_d.send((seq, res)).is_err() {
                        break;
                    }
                });
            }
            drop(tx_done);

            // Push already-read first two chunks, then stream the rest while draining ready outputs.
            let mut next_in = 0usize;
            let mut next_out = 0usize;
            let mut reorder: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            let mut eof = false;

            let mut preloaded = std::collections::VecDeque::from([first, second.unwrap()]);

            while !eof || next_out < next_in {
                // Feed workers first so they never starve while writing 512 MiB downstream.
                while !eof && (next_in - next_out) < workers + 4 {
                    let next_chunk = if let Some(c) = preloaded.pop_front() {
                        Some(c)
                    } else {
                        read_chunk(input)?
                    };
                    match next_chunk {
                        Some((rc_data, raw_data)) => {
                            let seq = next_in;
                            next_in += 1;
                            // Try non-blocking send first; if full, drain completed chunks before blocking.
                            match tx_work.try_send((seq, rc_data, raw_data)) {
                                Ok(()) => {}
                                Err(mpsc::TrySendError::Full(item)) => {
                                    while let Ok((dseq, dres)) = rx_done.try_recv() {
                                        reorder.insert(dseq, dres?);
                                        while let Some(buf) = reorder.remove(&next_out) {
                                            output.write_all(&buf)?;
                                            total_written += buf.len() as u64;
                                            next_out += 1;
                                        }
                                    }
                                    let _ = tx_work.send(item);
                                }
                                Err(mpsc::TrySendError::Disconnected(_)) => {
                                    eof = true;
                                    break;
                                }
                            }
                        }
                        None => {
                            eof = true;
                            break;
                        }
                    }
                }

                if eof {
                    break;
                }

                // Wait for at least one chunk to finish if we hit the in-flight cap.
                if let Ok((dseq, dres)) = rx_done.recv() {
                    reorder.insert(dseq, dres?);
                    while let Some(buf) = reorder.remove(&next_out) {
                        output.write_all(&buf)?;
                        total_written += buf.len() as u64;
                        next_out += 1;
                    }
                }
            }

            drop(tx_work);

            // Drain all remaining decoded chunks in order.
            for (dseq, dres) in rx_done {
                reorder.insert(dseq, dres?);
                while let Some(buf) = reorder.remove(&next_out) {
                    output.write_all(&buf)?;
                    total_written += buf.len() as u64;
                    next_out += 1;
                }
            }

            Ok(total_written)
        });

        write_result
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_real_fg01_lolz_header() {
        let raw_hdr = [
            0x44, 0x48, 0x28, 0xee, 0x1f, 0x00, 0x94, 0xff, 0x00, 0x04, 0x1a,
        ];
        let hdr = LolzHeader::parse(&mut Cursor::new(&raw_hdr))
            .unwrap()
            .unwrap();
        assert!(hdr.mtt1);
        assert!(hdr.bit30_flag);
        assert!(!hdr.ldmf);
        assert_eq!(hdr.cm_mode, 0);
        assert_eq!(hdr.rolz_mode, 0);
        assert_eq!(hdr.dict_blocks, 32);
        assert_eq!(hdr.chunk_size, 512 * 1024 * 1024);
        assert_eq!(hdr.shift_a, 4);
        assert_eq!(hdr.shift_c, 0);
        assert_eq!(hdr.shift_d, 4);
        assert_eq!(hdr.shift_e, 0);
        assert_eq!(hdr.shift_f, 4);
    }

    #[test]
    fn rans_update_cdf16_matches_lolz_tables() {
        let mut cdf = INIT_CDF16;
        Rans::update_cdf16(&mut cdf, 0, 5);
        // After s=0, shift=5: cdf[1] = 2048 + ((32769 - 2048) >> 5) = 2048 + 960 = 3008
        assert_eq!(cdf[0], 0);
        assert_eq!(cdf[1], 3008);
        assert_eq!(cdf[16], 32768);
    }

    #[test]
    #[ignore]
    fn verify_chunk0_oracle() {
        use std::fs::File;
        use std::io::BufReader;
        use std::time::Instant;

        let t0 = Instant::now();
        let in_path = std::env::var("LOLZ_IN").unwrap_or_else(|_| "/tmp/re_lolz/chunk0.lolz".to_string());
        let out_path = std::env::var("LOLZ_OUT").unwrap_or_else(|_| "/tmp/re_lolz/chunk0.out".to_string());
        let mut f = BufReader::new(File::open(&in_path).unwrap());
        let hdr = LolzHeader::parse(&mut f).unwrap().unwrap();
        let mut len_buf = [0u8; 4];
        f.read_exact(&mut len_buf).unwrap();
        let rc_len = u32::from_le_bytes(len_buf) as usize;
        let mut rc_data = vec![0u8; rc_len];
        f.read_exact(&mut rc_data).unwrap();
        f.read_exact(&mut len_buf).unwrap();
        let raw_len = u32::from_le_bytes(len_buf) as usize;
        let mut raw_data = vec![0u8; raw_len];
        f.read_exact(&mut raw_data).unwrap();

        let oracle = std::fs::read(&out_path).unwrap();

        let mut hdr_rc = Rans::new(&rc_data).unwrap();
        let mut hdr_model = SubBlockHeaderModel::new();
        let mut core = CoreModels::new();
        let mut rep = [0u32; 22];
        let mut lz_state = 0usize;
        let mut out = Vec::with_capacity(oracle.len());
        let mut raw_off = 0usize;
        let mut blk = 0usize;

        while raw_off < raw_data.len() {
            let sub = hdr_model.decode(&mut hdr_rc).unwrap();
            let comp = &raw_data[raw_off..raw_off + sub.comp_size as usize];
            raw_off += sub.comp_size as usize;
            let start = out.len();
            if sub.block_type == 0x3f {
                out.extend_from_slice(comp);
            } else {
                if let Err(e) = core.decode_subblock(&hdr, sub, comp, &mut out, &mut rep, &mut lz_state, None) {
                    let end = out.len();
                    let mut diff_i = 0;
                    while diff_i < end - start && out[start + diff_i] == oracle[start + diff_i] {
                        diff_i += 1;
                    }
                    panic!(
                        "ERR at blk#{blk} bt={} orig={} comp={} stride={} decoded={} first_diff={diff_i}: got={:02x?} exp={:02x?} err={e}",
                        sub.block_type, sub.orig_size, sub.comp_size, sub.stride, end - start,
                        &out[start + diff_i..(start + diff_i + 16).min(end)],
                        &oracle[start + diff_i..(start + diff_i + 16).min(oracle.len())],
                    );
                }
            }
            let end = out.len();
            if out[start..end] != oracle[start..end] {
                let mut diff_i = 0;
                while diff_i < end - start && out[start + diff_i] == oracle[start + diff_i] {
                    diff_i += 1;
                }
                panic!(
                    "MISMATCH at blk#{blk} bt={} orig={} comp={} stride={} start={start} rel_off={diff_i} (abs={}): got={:02x?} exp={:02x?}",
                    sub.block_type,
                    sub.orig_size,
                    sub.comp_size,
                    sub.stride,
                    start + diff_i,
                    &out[start + diff_i..(start + diff_i + 16).min(end)],
                    &oracle[start + diff_i..(start + diff_i + 16).min(end)],
                );
            }
            blk += 1;
        }
        assert_eq!(out.len(), oracle.len());
        let dt = t0.elapsed().as_secs_f64();
        eprintln!(
            "BIT-EXACT MATCH on all {blk} sub-blocks ({} bytes) in {dt:.2}s ({:.1} MiB/s)!",
            out.len(),
            (out.len() as f64 / (1024.0 * 1024.0)) / dt
        );
    }

    #[test]
    #[ignore]
    fn bench_lolz_fg01_chunks() {
        use std::fs::File;
        use std::io::{BufReader, Seek, SeekFrom};
        use std::time::Instant;

        let path = "/home/enn3/tmp/Bloodborne [FitGirl Repack]/fg-01.bin";
        let mut f = BufReader::new(File::open(path).unwrap());
        f.seek(SeekFrom::Start(0x1f)).unwrap();
        let hdr = LolzHeader::parse(&mut f).unwrap().unwrap();

        let mut chunks = Vec::new();
        for _ in 0..6 {
            let mut lb = [0u8; 4];
            f.read_exact(&mut lb).unwrap();
            let rc_len = u32::from_le_bytes(lb) as usize;
            if rc_len == 0 {
                break;
            }
            let mut rc = vec![0u8; rc_len];
            f.read_exact(&mut rc).unwrap();
            f.read_exact(&mut lb).unwrap();
            let raw_len = u32::from_le_bytes(lb) as usize;
            let mut raw = vec![0u8; raw_len];
            f.read_exact(&mut raw).unwrap();
            chunks.push((rc, raw));
        }

        // 1) Single-thread on chunk 0 (512 MiB)
        let t0 = Instant::now();
        let out0 = decode_mtt1_chunk(&hdr, &chunks[0].0, &chunks[0].1).unwrap();
        let dt1 = t0.elapsed().as_secs_f64();
        let crc0 = crc32fast::hash(&out0);
        eprintln!(
            "[1T] chunk0: {} bytes in {dt1:.2}s => {:.1} MiB/s ({:.1} MB/s) crc32={crc0:#010x}",
            out0.len(),
            (out0.len() as f64 / (1024.0 * 1024.0)) / dt1,
            (out0.len() as f64 / 1_000_000.0) / dt1,
        );
        drop(out0);

        // 2) Multi-thread on all 6 chunks (3 GiB) using parallel workers
        let t1 = Instant::now();
        let total_bytes: usize = std::thread::scope(|s| {
            let handles: Vec<_> = chunks
                .iter()
                .map(|(rc, raw)| {
                    let h = &hdr;
                    s.spawn(move || decode_mtt1_chunk(h, rc, raw).unwrap().len())
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).sum()
        });
        let dt_mt = t1.elapsed().as_secs_f64();
        eprintln!(
            "[6T] 6 chunks: {} bytes ({:.2} GiB) in {dt_mt:.2}s => {:.1} MiB/s ({:.1} MB/s)!",
            total_bytes,
            total_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
            (total_bytes as f64 / (1024.0 * 1024.0)) / dt_mt,
            (total_bytes as f64 / 1_000_000.0) / dt_mt,
        );
    }
}
