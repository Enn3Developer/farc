//! `part2_3_length` model (decoded by Process after the spectrum).
//!
//! `part2_3_length` is normally fully determined by the frame: the
//! scale-factor bits (`part2_length`) plus the length of the Huffman code
//! that a standard Layer III writer produces for the decoded spectrum with
//! the decoded `big_values` / region / `table_select` / `count1table_select`
//! choices ([`huffman_bits`]).  The model only codes the exceptions:
//!
//! 1. one adaptive bit per frame ("explicit", rate R64, eps 16): the frame's
//!    main data is not reproduced from the spectrum at all.  Then every
//!    granule/channel's `part2_3_length` is coded verbatim as 12 equiprobable
//!    bits into [`GranuleChannel::coded_part2_3_length`] and
//!    `part2_3_length` stays 0 (the main data travels as ancillary bits);
//! 2. otherwise, per granule/channel, a "differs" bit `[gr][ch]`; if set, a
//!    sign bit `[gr][ch]` and a magnitude Tree(12, 4096) `[gr][ch][sign]`
//!    give a correction `d` (sign 0: `d = v + 1`; sign 1: `d = -v`, except
//!    `v = 0`, which also means `+1`) added to the computed length (e.g.
//!    stuffing inside part 3).  All with rate R64, eps 16.
//!
//! In the derived-side-info mode the corrections are
//! not coded.  The function also returns the frame's Σ `part2_3_length`
//! (0 for explicit frames), which drives the bit budget of later frames.

use super::mp3::{GranuleChannel, LINES, Mp3};
use super::rc::{Bit, R64, RangeDecoder, Rates, tree_bounded};
use super::spectral_tables::{HUFF_SHAPE, SFB_LONG_START, huffman_lengths};

const EPS: u32 = 16;

/// `part2_3_length` model state.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Part23Model {
    /// "explicit lengths" flag of the frame.
    pub(crate) explicit: Bit,
    /// "length differs from the Huffman length" `[gr][ch]`.
    pub(crate) differs: [[Bit; 2]; 2],
    /// sign of the correction `[gr][ch]`.
    pub(crate) sign: [[Bit; 2]; 2],
    /// magnitude of the correction: Tree(12) `[gr][ch][sign]`.
    pub(crate) magnitude: Box<[[[[Bit; 4096]; 2]; 2]; 2]>,
}

impl Part23Model {
    pub(crate) fn new() -> Self {
        let b = Bit::default();
        let v = vec![[[[b; 4096]; 2]; 2]; 2];
        Part23Model {
            explicit: b,
            differs: [[b; 2]; 2],
            sign: [[b; 2]; 2],
            magnitude: v.into_boxed_slice().try_into().unwrap_or_else(|_| unreachable!()),
        }
    }

    /// Decode `part2_3_length` (or the explicit lengths) of every granule /
    /// channel of the frame in `mp3`, whose side info and spectrum are
    /// complete.  Returns Σ `part2_3_length`.  Fails on a
    /// `table_select` outside the Huffman tables (one that cannot code the
    /// region's values) or on a length that does not fit the 12-bit
    /// field (corrupt input).
    pub(crate) fn decode(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        mp3: &mut Mp3,
        derive_side_info: bool,
    ) -> Result<i32, String> {
        let t = &rates.t[R64];
        let h = mp3.header;
        let (ngr, nch) = (h.granules(), h.channels());
        let explicit = rc.bit(&mut self.explicit, t, EPS) == 1;
        mp3.side.part2_3_length_explicit = explicit;
        if explicit {
            for gcs in &mut mp3.side.gc[..ngr] {
                for gc in &mut gcs[..nch] {
                    // 12 bits with probability 1/2 each
                    let mut v = 0;
                    for _ in 0..12 {
                        v = v << 1 | rc.decode(0x4000);
                    }
                    gc.coded_part2_3_length = v as u16;
                    gc.part2_3_length = 0;
                }
            }
            return Ok(0);
        }
        // band table row: sampling frequency + 3 (MPEG-2) / + 6 (MPEG-2.5)
        let sfreq = h.sampling_frequency() as usize + 3 * (!h.is_mpeg1() as usize + !h.not_mpeg25() as usize);
        let bounds = SFB_LONG_START.get(sfreq).ok_or("part2_3_length: reserved sampling frequency")?;
        let mut total = 0i32;
        for gr in 0..ngr {
            for ch in 0..nch {
                let huffman = huffman_bits(mp3, gr, ch, bounds)?;
                let gc = &mut mp3.side.gc[gr][ch];
                let length = gc.part2_length as i32 + huffman as i32;
                let correction = if derive_side_info || rc.bit(&mut self.differs[gr][ch], t, EPS) == 0 {
                    0
                } else {
                    let sign = rc.bit(&mut self.sign[gr][ch], t, EPS) as usize;
                    let v = tree_bounded(rc, &mut self.magnitude[gr][ch][sign], 12, -1, 4096, t, EPS) as i32;
                    let d = if sign == 1 { -v } else { v };
                    if d >= 0 { d + 1 } else { d }
                };
                let length = length + correction;
                gc.part2_3_length = u16::try_from(length)
                    .ok()
                    .filter(|&l| l <= 0xfff)
                    .ok_or_else(|| format!("part2_3_length {length} out of range"))?;
                total = total.wrapping_add(length);
            }
        }
        Ok(total)
    }
}

/// Huffman bits of the main data of granule `gr`, channel `ch` (what a
/// standard writer emits for the spectrum):
///
/// * big-value regions `[0, r1)`, `[r1, r2)`, `[r2, 2 big_values)` with
///   `r1 = band_start[region0_count + 1]`, `r2 =
///   band_start[min(region0_count + region1_count + 2, 22)]`, both capped at `2 big_values`: per pair of
///   lines the code length of table `table_select[i]` (with |values| >= 15
///   coded as 15 plus `linbits`) plus a sign bit per nonzero value; table 0
///   (and the nonexistent 4 and 14) cost nothing;
/// * count1 region from `2 big_values` to one past the last nonzero line,
///   in quadruples with table A or B (`count1table_select`).
fn huffman_bits(mp3: &Mp3, gr: usize, ch: usize, bounds: &[u16; 23]) -> Result<u32, String> {
    let gc: &GranuleChannel = &mp3.side.gc[gr][ch];
    let x = &mp3.spectrum[gr][ch];
    let end = x.iter().rposition(|&v| v != 0).map_or(0, |i| i + 1);
    let bv2 = 2 * gc.big_values as usize;
    let r0 = gc.region0_count as usize;
    let r1 = (bounds[(r0 + 1).min(22)] as usize).min(bv2);
    let r2 = (bounds[(r0 + gc.region1_count as usize + 2).min(22)] as usize).min(bv2);
    let mut bits = 0;
    for (j, (lo, hi)) in [(0, r1), (r1, r2), (r2, bv2)].into_iter().enumerate() {
        let table = gc.table_select[j] as usize;
        if table == 0 || lo >= hi {
            continue;
        }
        // regions are within 0..=576 and even-sized
        for &[a, b] in x[lo..hi.min(LINES)].as_chunks::<2>().0 {
            bits += pair_bits(table, a, b)?;
        }
    }
    if bv2 < end {
        // quadruples may run past this granule/channel's 576 lines into the
        // next one (MpzSlimmer's encoder measures them that way; past the
        // last one the values are 0)
        let all = mp3.spectrum.as_flattened().as_flattened();
        let at = |i: usize| all.get((gr * 2 + ch) * LINES + i).copied().unwrap_or(0);
        let table = &COUNT1_BITS[gc.count1table_select as usize];
        for i in (bv2..end).step_by(4) {
            let q = (0..4).fold(0, |q, k| q << 2 | (at(i + k) as u16 & 3) as usize);
            bits += table[q] as u32;
        }
    }
    Ok(bits)
}

/// Bits of one pair of big values with table `t` (1..=31).
fn pair_bits(t: usize, a: i16, b: i16) -> Result<u32, String> {
    if t == 4 || t == 14 {
        return Ok(0);
    }
    let (xlen, linbits) = HUFF_SHAPE[t & 31];
    let (mut x, mut y) = (a.unsigned_abs() as usize, b.unsigned_abs() as usize);
    let mut bits = 0;
    if x >= 15 {
        bits += linbits as u32;
        x = 15;
    }
    if y >= 15 {
        bits += linbits as u32;
        y = 15;
    }
    if x >= xlen as usize || y >= xlen as usize {
        return Err(format!("part2_3_length: values {a}, {b} not codable with Huffman table {t}"));
    }
    let len = huffman_lengths(t)[x * xlen as usize + y] as u32;
    Ok(bits + len + (x > 0) as u32 + (y > 0) as u32)
}

/// Code lengths of the count1 quadruple tables A and B (ISO 11172-3 table
/// B.7, `hlen` of `vwxy`).
const COUNT1_A_LEN: [u8; 16] = [1, 4, 4, 5, 4, 6, 5, 6, 4, 5, 5, 6, 5, 6, 6, 6];

/// Bits (code + signs) of a count1 quadruple `[table][q]`, `q` built from
/// the four values' low two bits (`v & 3`: 0, 1, or 3 for -1); entries with
/// a 2 (values that cannot be in the count1 region) are 0 (the length field of
/// [`COUNT1_SIGNED`](super::huffman::COUNT1_SIGNED)).
pub(super) const COUNT1_BITS: [[u8; 256]; 2] = count1_bits();

const fn count1_bits() -> [[u8; 256]; 2] {
    let mut t = [[0u8; 256]; 2];
    let mut q = 0;
    while q < 256 {
        let mut code = 0;
        let mut nonzero = 0;
        let mut valid = true;
        let mut k = 0;
        while k < 4 {
            let v = (q >> (6 - 2 * k)) & 3;
            if v == 2 {
                valid = false;
            }
            let bit = (v != 0) as usize;
            code = code << 1 | bit;
            nonzero += bit as u8;
            k += 1;
        }
        if valid {
            t[0][q] = COUNT1_A_LEN[code] + nonzero;
            t[1][q] = 4 + nonzero;
        }
        q += 1;
    }
    t
}
