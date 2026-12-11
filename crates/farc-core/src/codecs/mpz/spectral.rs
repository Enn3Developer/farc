//! The spectral-data model of MpzSlimmer: decodes the quantised spectrum of
//! a frame and the side-info fields that describe its Huffman coding
//! (`big_values`, `region0_count`, `region1_count`, `table_select`).
//! Frame driver [`SpectralModel::decode_frame`], extents and `big_values`
//! of one granule/channel [`SpectralModel::decode_extent`], and one
//! coefficient [`CoefModel::decode_line`].
//!
//! # What is coded, per frame
//! Process decodes header, scale factors and the other side info
//! first, clears the spectrum, then calls the frame driver, which
//!
//! 1. picks one of eight [`CoefModel`]s per granule/channel (below);
//! 2. for every granule/channel decodes two **extents** of the spectrum,
//!    `count1_start` (S: first line of the trailing run of coefficients with
//!    `|v| <= 1`; the line before it has `|v| >= 2`) and `zero_start` (L: one
//!    past the last nonzero line; `S <= L <= 576`), then `big_values`, coded
//!    relative to the prediction `(S + 1) / 2`;
//! 3. decodes the coefficients of lines `0..L` of every granule/channel
//!    (lines `L..576` are zero), granule by granule, channel by channel;
//! 4. from the decoded spectrum re-derives what a Huffman encoder would have
//!    chosen and codes the actual side info relative to that: for long-block
//!    granules `region0_count` / `region1_count`, then per region the
//!    cheapest Huffman table (by exact code length, [`best_table`]) is the
//!    context for the coded `table_select`.
//!
//! # Coefficient model selection
//! Index `k` of the [`CoefModel`] for granule/channel `(gr, ch)`:
//! `base = (block_type == 2)` (short or mixed blocks: 1, else 0); for joint
//! stereo frames with intensity stereo (`mode_extension & 1`) `k = 2 base +
//! 2 + ch` (models 2..=5), for M/S-only joint stereo the side channel uses
//! `k = base + 6` (models 6, 7); otherwise `k = base`.  Long-block models
//! (0, 2, 3, 6) condition on the line's scale factor, short-block ones do
//! not.  Both channels of a non-M/S stereo frame share a model, so the
//! per-line histories see the channels interleaved.
//!
//! # Modes not in the reference data
//! Two stream flags switch the frame driver into modes that none of the
//! reference streams use; they are implemented but unverified
//! ([`SpectralMode`]).

use super::mp3::{GranuleChannel, Mp3};
use super::rc::{Bit, R20, R28, R120, R150, R250, R999, RangeDecoder, RateTable, Rates, tree_bounded};
use super::spectral_coef::{CoefModel, GranuleLines, Neighbours, bit_length, boxed};
use super::spectral_tables::{
    CONTEXT_BAND, HUFF_SHAPE, LINES, SFB_LONG_START, TABLE_CANDIDATES, huffman_lengths,
};

/// Frame-driver options set by Process from the stream flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SpectralMode {
    /// Derived side info: `big_values` is not coded but
    /// set to its prediction `(S + 1) / 2`, and `region0_count`,
    /// `region1_count` (from `big_values`) and `table_select` (the cheapest
    /// table) are derived instead of coded.
    pub(crate) derive_side_info: bool,
    /// Target bitrate set: decode the spectrum line by line across all
    /// granules/channels (line 0 of every granule/channel, then line 1, ...)
    /// and stop decoding coefficients (leaving zeros) once the range
    /// decoder's byte counter [`RangeDecoder::renorm_bytes`] reaches this
    /// budget (signed comparison; the budget comes from Process).
    pub(crate) interleave_until: Option<i32>,
}

/// Five-interval APM with four knot sets selected by the last two coded
/// bits.
/// Arithmetic as [`super::rc::Apm`], applied to set `history & 3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ApmBank {
    pub(crate) cnt: [[u16; 6]; 4],
    pub(crate) t: [[u16; 6]; 4],
    pub(crate) history: u16,
}

impl ApmBank {
    fn new() -> Self {
        ApmBank {
            cnt: [[50; 6]; 4],
            t: [std::array::from_fn(|j| (0x2000 + j * 0x8000 / 5) as u16); 4],
            history: 0,
        }
    }

    #[inline]
    fn bit(&mut self, rc: &mut RangeDecoder, b: &mut Bit, t1: &RateTable, eps: u32, t2: &RateTable) -> u32 {
        let set = (self.history & 3) as usize;
        let (cnt, t) = (&mut self.cnt[set], &mut self.t[set]);
        let x = b.p as u32 * 5;
        let i = ((x >> 15) as usize).min(4);
        let w = (x & 0x7fff) as i32;
        let lo = t[i] as i32;
        let hi = t[i + 1] as i32;
        let mut pr = ((hi.wrapping_mul(w)).wrapping_add(lo.wrapping_mul(0x8000 - w)) >> 15) - 0x2000;
        let pc;
        if pr <= 0 {
            pc = 1;
            pr = 0;
        } else if pr >= 0x8000 {
            pr = 0x8000;
            pc = 0x7fff;
        } else {
            pc = pr as u32;
        }
        let bit = rc.decode(pc);
        let c = cnt[i];
        let r = t2.rate[c as usize] as i32;
        cnt[i] = t2.limit.min(c + 1);
        let mut e = (pr << 15).wrapping_add(pr.wrapping_mul(-r)) >> 15;
        if bit == 0 {
            e += r;
        }
        self.history = self.history.wrapping_mul(2).wrapping_add(bit as u16);
        let d = lo - hi;
        let k = (w.wrapping_mul(d) + 0x7fff) >> 15;
        t[i] = (e + k + 0x2000) as u16;
        t[i + 1] = (e - (d - k) + 0x2000) as u16;
        b.update(bit, t1, eps);
        bit
    }
}

/// Number of tree nodes of a 10-bit extent value `0..=576`.
const EXTENT_NODES: usize = 801;

/// Coder of one extent (`count1_start` or `zero_start`) of a granule/channel:
/// a 10-bit binary tree (bounded to `lo < v <= 576`) whose nodes have an
/// adaptive bit selected by the coefficient model `k` and by the previous
/// value of this extent for `k` (in steps of 48 lines, 13 contexts), refined
/// by an [`ApmBank`] per model and node.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ExtentCoder {
    /// `[k][previous / 48][node]`.
    pub(crate) bits: Box<[[[Bit; EXTENT_NODES]; 13]; 8]>,
    /// `[k][node]`.
    pub(crate) apm: Box<[[ApmBank; EXTENT_NODES]; 8]>,
    /// Last decoded value per model `k`.
    pub(crate) previous: [u16; 8],
}

impl ExtentCoder {
    fn new() -> Self {
        ExtentCoder {
            bits: boxed([[Bit::default(); EXTENT_NODES]; 13]),
            apm: boxed([ApmBank::new(); EXTENT_NODES]),
            previous: [0; 8],
        }
    }

    /// Decode a value in `lo + 1..=576`.  Primary bits: rate R20, floor
    /// `eps`; APM rate `apm_rate`.
    #[allow(clippy::too_many_arguments)]
    fn decode(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        k: usize,
        lo: i32,
        eps: u32,
        apm_rate: usize,
    ) -> u16 {
        let ctx = (self.previous[k] / 48).min(12) as usize;
        let bits = &mut self.bits[k][ctx];
        let apm = &mut self.apm[k];
        let mut v = 0i32;
        for b in (0..10).rev() {
            let half = 1 << b;
            let bit = if v + half - 1 <= lo {
                1
            } else if v + half >= 577 {
                0
            } else {
                let node = ((v + 1024) >> (b + 1)) as usize;
                apm[node].bit(rc, &mut bits[node], &rates.t[R20], eps, &rates.t[apm_rate]) as i32
            };
            v |= bit << b;
        }
        self.previous[k] = v as u16;
        v as u16
    }
}

/// Coder of `big_values` relative to its prediction `lo = (S + 1) / 2`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct BigValuesCoder {
    /// Escape: value outside `lo..=hi` (`hi = min((L + 1) / 2,
    /// lo + 2)`), rate R999, eps 16.
    pub(crate) escape: Bit,
    /// Escaped value `0..=288`, 9-bit tree (rate R250, eps 32).
    pub(crate) tree: [Bit; 512],
    /// "value == lo", "value == lo + 1" (rate R250,
    /// eps 32; not coded when the range leaves one choice).
    pub(crate) equal: [Bit; 2],
}

/// The frame-level spectral model state (model-object offsets in brackets)
/// plus the eight coefficient models.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SpectralModel {
    /// `[0x171f10]` `region0_count` 4-bit trees by channel (rate R20, eps 16).
    pub(crate) region0: [[Bit; 16]; 2],
    /// `[0x171f90]` `region1_count` 3-bit trees `[region0_count][ch]` (rate
    /// R28, eps 16).
    pub(crate) region1: [[[Bit; 8]; 2]; 16],
    /// `[0x172390]` `table_select` 5-bit trees `[cheapest table][region]`
    /// (rate R20, eps 2).
    pub(crate) table_select: Box<[[[Bit; 32]; 3]; 32]>,
    /// `[0x175390, 0x1c6930, 0x34b11c]` `count1_start` coder: APM rate R120,
    /// eps 4964, no lower bound.
    pub(crate) count1_start: ExtentCoder,
    /// `[0x25fe40, 0x2b13e0, 0x34b0fc]` `zero_start` coder: APM rate R150,
    /// eps 4096, lower bound `count1_start`.
    pub(crate) zero_start: ExtentCoder,
    /// `big_values` coder.
    pub(crate) big_values: BigValuesCoder,
    /// The eight coefficient models.
    pub(crate) coef: Vec<CoefModel>,
}

/// Index of the coefficient model of a granule/channel (module docs).
fn coef_model_index(mp3: &Mp3, gr: usize, ch: usize) -> usize {
    let short = (mp3.side.gc[gr][ch].block_type == 2) as usize;
    let h = mp3.header;
    if h.mode() != 1 {
        return short;
    }
    match h.mode_extension() {
        0 => short,
        2 => short + if ch == 1 { 6 } else { 0 },
        _ => 2 * short + 2 + ch,
    }
}

/// Huffman bits (codes, linbits, signs) of `region` with big-value table `t`
/// (lines taken in pairs; `region` has even length).
fn huffman_cost(t: usize, region: &[i16]) -> u32 {
    if t == 4 || t == 14 {
        return 0;
    }
    let (xlen, linbits) = HUFF_SHAPE[t & 31];
    let (xlen, linbits) = (xlen as usize, linbits as u32);
    let lengths = huffman_lengths(t);
    let (pairs, _) = region.as_chunks::<2>();
    pairs
        .iter()
        .map(|p| {
            let (mut x, mut y) = (p[0].unsigned_abs() as usize, p[1].unsigned_abs() as usize);
            let mut bits = 0;
            if x >= 15 {
                bits += linbits;
                x = 15;
            }
            if y >= 15 {
                bits += linbits;
                y = 15;
            }
            bits + *lengths.get(x * xlen + y).unwrap_or(&0) as u32 + (x > 0) as u32 + (y > 0) as u32
        })
        .sum()
}

/// The table an encoder minimising the Huffman bits would pick for
/// `region`: the first cheapest of the candidates for its largest
/// magnitude ([`TABLE_CANDIDATES`]); 0 for an all-zero or empty region.
fn best_table(region: &[i16]) -> usize {
    let max = region.iter().map(|v| v.unsigned_abs() as u32).max().unwrap_or(0);
    let class = if max >= 16 { 15 + bit_length(max - 15) } else { max } as usize;
    let mut best = 0;
    let mut best_cost = 99_999;
    for &t in TABLE_CANDIDATES.get(class).unwrap_or(&[0; 3]).iter().take_while(|&&t| t != 0) {
        let cost = huffman_cost(t as usize, region);
        if cost < best_cost {
            best = t as usize;
            best_cost = cost;
        }
    }
    best
}

impl SpectralModel {
    /// Fresh model.
    pub(crate) fn new() -> Self {
        SpectralModel {
            region0: [[Bit::default(); 16]; 2],
            region1: [[[Bit::default(); 8]; 2]; 16],
            table_select: boxed([[Bit::default(); 32]; 3]),
            count1_start: ExtentCoder::new(),
            zero_start: ExtentCoder::new(),
            big_values: BigValuesCoder {
                escape: Bit::default(),
                tree: [Bit::default(); 512],
                equal: [Bit::default(); 2],
            },
            coef: (0..8).map(|_| CoefModel::new()).collect(),
        }
    }

    /// Decode the spectrum of the frame in `mp3`.
    ///
    /// Reads header, `block_type`, `window_switching_flag`,
    /// `count1table_select` and the scale factors (decoded before by
    /// Process); writes `big_values`, `region0_count`, `region1_count`,
    /// `table_select` and the spectrum of every granule/channel of the frame
    /// (lines not coded are set to 0, as Process' clear leaves them).
    /// Returns the coder's byte counter [`RangeDecoder::renorm_bytes`] after
    /// the coefficients, before the region/table side info (for Process'
    /// rate bookkeeping).  Fails for a reserved sampling frequency.
    pub(crate) fn decode_frame(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        mp3: &mut Mp3,
        mode: &SpectralMode,
    ) -> Result<u32, String> {
        let h = mp3.header;
        if h.sampling_frequency() == 3 {
            return Err("spectral model: reserved sampling frequency".into());
        }
        let sfreq = h.sampling_frequency() as usize + 3 * (!h.is_mpeg1() as usize + !h.not_mpeg25() as usize);
        let (ngr, nch) = (h.granules(), h.channels());

        let model: [[usize; 2]; 2] = std::array::from_fn(|gr| std::array::from_fn(|ch| coef_model_index(mp3, gr, ch)));
        let mut lines = [[GranuleLines { ch: 0, count1_start: 0, zero_start: 0, count1table_select: false }; 2]; 2];
        for gr in 0..ngr {
            for ch in 0..nch {
                let gc = &mut mp3.side.gc[gr][ch];
                let (s, l) = self.decode_extent(rc, rates, model[gr][ch], gc, mode.derive_side_info);
                lines[gr][ch] = GranuleLines {
                    ch,
                    count1_start: s as usize,
                    zero_start: l as usize,
                    count1table_select: gc.count1table_select,
                };
            }
        }

        // scale factor of line i for the long-block models
        let sf_of = |mp3: &Mp3, gr: usize, ch: usize, k: usize, line: usize| -> u32 {
            if matches!(k, 0 | 2 | 3 | 6) {
                mp3.scalefac[gr][ch].long[CONTEXT_BAND[line] as usize] as u32
            } else {
                0
            }
        };
        match mode.interleave_until {
            None => {
                for gr in 0..ngr {
                    for ch in 0..nch {
                        let k = model[gr][ch];
                        let g = lines[gr][ch];
                        let mut nb = Neighbours::default();
                        for line in 0..LINES {
                            let v = if line < g.zero_start {
                                let sf = sf_of(mp3, gr, ch, k, line);
                                self.coef[k].decode_line(rc, rates, &g, &mut nb, line, sf)
                            } else {
                                self.coef[k].skip_line(line);
                                0
                            };
                            mp3.spectrum[gr][ch][line] = v;
                        }
                    }
                }
            }
            Some(stop) => {
                let mut nb = [[Neighbours::default(); 2]; 2];
                for line in 0..LINES {
                    for gr in 0..ngr {
                        for ch in 0..nch {
                            let k = model[gr][ch];
                            let g = lines[gr][ch];
                            let v = if (rc.renorm_bytes as i32) < stop && line < g.zero_start {
                                let sf = sf_of(mp3, gr, ch, k, line);
                                self.coef[k].decode_line(rc, rates, &g, &mut nb[gr][ch], line, sf)
                            } else {
                                self.coef[k].skip_line(line);
                                0
                            };
                            mp3.spectrum[gr][ch][line] = v;
                        }
                    }
                }
            }
        }
        let coef_end = rc.renorm_bytes;

        for gr in 0..ngr {
            for ch in 0..nch {
                let x = &mp3.spectrum[gr][ch];
                let gc = &mut mp3.side.gc[gr][ch];
                self.decode_regions(rc, rates, gc, x, sfreq, h.is_mpeg1(), ch, mode.derive_side_info);
            }
        }
        Ok(coef_end)
    }

    /// Decode `count1_start` (S), `zero_start` (L) and `big_values` of a
    /// granule/channel coded with coefficient model `k`.  Returns `(S, L)`.
    ///
    /// `big_values` (in `gc`): with `derive` its prediction `lo = (S + 1) /
    /// 2`; else an escape flag, then either a 9-bit tree value or the
    /// position in `lo..=hi`, `hi = min((L + 1) / 2, lo + 2)`, as "== lo",
    /// "== lo + 1" flags (unary, skipping flags the range makes redundant).
    pub(crate) fn decode_extent(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        k: usize,
        gc: &mut GranuleChannel,
        derive: bool,
    ) -> (u16, u16) {
        let k = k & 7;
        let s = self.count1_start.decode(rc, rates, k, -1, 4964, R120);
        let l = self.zero_start.decode(rc, rates, k, s as i32 - 1, 4096, R150);
        let lo = s.div_ceil(2);
        gc.big_values = if derive {
            lo
        } else {
            let hi = l.div_ceil(2).min(lo + 2);
            let c = &mut self.big_values;
            if rc.bit(&mut c.escape, &rates.t[R999], 16) == 1 {
                tree_bounded(rc, &mut c.tree, 9, -1, 289, &rates.t[R250], 32) as u16
            } else if hi == lo || rc.bit(&mut c.equal[0], &rates.t[R250], 32) == 1 {
                lo
            } else if hi == lo + 1 || rc.bit(&mut c.equal[1], &rates.t[R250], 32) == 1 {
                lo + 1
            } else {
                lo + 2
            }
        };
        (s, l)
    }

    /// Region counts and table selects of one granule/channel, after its
    /// spectrum `x` is known.
    ///
    /// * window switching: `region0_count = 7` (5 for MPEG-2/2.5 short
    ///   blocks), `region1_count = 22`, two regions;
    /// * derived mode: `region0_count` = bands starting below `2 bv / 7`,
    ///   `region1_count` = further bands starting below `6 bv / 7`;
    /// * else both coded: `region0_count` 4-bit tree by channel,
    ///   `region1_count` 3-bit tree by `region0_count` and channel.
    ///
    /// Then for each region (bounded by `2 big_values`) the cheapest table
    /// for its lines is the context of the coded `table_select` (or is
    /// `table_select` in derived mode).
    #[allow(clippy::too_many_arguments)]
    fn decode_regions(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        gc: &mut GranuleChannel,
        x: &[i16; LINES],
        sfreq: usize,
        mpeg1: bool,
        ch: usize,
        derive: bool,
    ) {
        let bounds = &SFB_LONG_START[sfreq.min(8)];
        let bv = gc.big_values as usize;
        if gc.window_switching_flag {
            gc.region0_count = if mpeg1 || gc.block_type != 2 { 7 } else { 5 };
            gc.region1_count = 22;
        } else if derive {
            let t0 = 2 * bv / 7;
            let r0 = (1..22).take_while(|&j| (bounds[j] as usize) < t0).count();
            let t1 = 6 * bv / 7;
            let r1 = (r0 + 2..22).take_while(|&j| (bounds[j] as usize) < t1).count();
            gc.region0_count = r0 as u8;
            gc.region1_count = r1 as u8;
        } else {
            let r0 = tree_bounded(rc, &mut self.region0[ch], 4, -1, 16, &rates.t[R20], 16) as usize;
            gc.region0_count = r0 as u8;
            gc.region1_count =
                tree_bounded(rc, &mut self.region1[r0 & 15][ch], 3, -1, 8, &rates.t[R28], 16) as u8;
        }
        let r0 = gc.region0_count as usize;
        let r1 = gc.region1_count as usize;
        let end = (2 * bv).min(LINES);
        let b1 = (bounds[(r0 + 1).min(22)] as usize).min(end);
        let b2 = (bounds[(r0 + r1 + 2).min(22)] as usize).min(end);
        let edges = [0, b1, b2, end];
        let regions = 3 - gc.window_switching_flag as usize;
        for j in 0..regions {
            let best = best_table(&x[edges[j]..edges[j + 1]]);
            gc.table_select[j] = if derive {
                best as u8
            } else {
                tree_bounded(rc, &mut self.table_select[best & 31][j], 5, -1, 32, &rates.t[R20], 2) as u8
            };
        }
    }
}
