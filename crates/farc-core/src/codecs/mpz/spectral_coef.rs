//! The per-line coefficient model: decodes one quantised spectral value
//! (`is[i]` of ISO 11172-3) from the range coder with the state of one
//! [`CoefModel`].  This is the decoder's hot loop.
//!
//! # Binarisation
//! A value `v` at line `i` of a granule/channel is coded as
//!
//! 1. **zero flag** (`v == 0`), unless `v` is known to be nonzero: the line
//!    before `zero_start` (the last nonzero line) and the line before
//!    `count1_start` (the last line of the big-value part, `|v| >= 2`).
//!    Two models: lines below `count1_start` ("big-value part", `zero_flag_big`)
//!    and lines from `count1_start` on ("small part", where `|v| <= 1`,
//!    `zero_flag_small`).
//! 2. **magnitude**: in the small part it is 1.  In the big-value part:
//!    * the line before `count1_start` has `|v| >= 2` and starts at step b;
//!    * a. `|v| == 1` flag,
//!    * b. `|v| == 2` flag, c. `|v| == 3` flag,
//!    * d. unary flags `|v| == m` for `m = 4..=8`,
//!    * e. escape flag `|v| >= 512`; then either a 9-bit binary tree for
//!      `9 <= |v| <= 511` (APM per tree node) or 14 equiprobable bits for
//!      `512 <= |v| <= 8206`.
//! 3. **sign**: one model for `|v| == 1`, another for `|v| >= 2`.
//!
//! Every coded flag is an adaptive [`Bit`] refined by an interpolating APM
//! ([`Apm`]); most models also keep small per-context bit histories (bytes
//! that shift in the coded flags) that select APM sets.
//!
//! # Contexts
//! The contexts are built from
//! * the value at the same line in the last three granules coded with this
//!   model (`p1`, `p2`, `p3` = magnitudes, newest first; [`LineHistory`]),
//! * per-line bit histories across granules (signs, `|v| == 2`, `|v| == 3`)
//!   and a decayed magnitude sum (`mag`),
//! * the three previous lines of the current granule (`x1`, `x2`, `x3`), the
//!   previous granule's value at line `i - 1` and the magnitude prediction
//!   made for the last `|v| >= 2` line ([`Neighbours`]),
//! * the line's scale factor `sf` (long-block models only, else 0), its
//!   context band ([`CONTEXT_BAND`]), the channel and the position `i`.
//!
//! The magnitude models also use a predicted bit length `K` (2..=9) of the
//! magnitude: `pred = (12 p1 + 6 p2 + 5 mag) / 53`,
//! `K = clamp(bitlen(max(1, 462 pred / 256) - 1) + 1, 2, 9)`.
//!
//! The rate tables (`R*`), floors (`eps`) and APM rates of each flag are
//! listed at the models below.

use super::rc::{Apm, Apm5, Apm8, Bit, RangeDecoder, Rates};
use super::rc::{R45, R100, R120, R150, R175, R200, R250, R350, R400, R512, R999};
use super::spectral_tables::{CONTEXT_BAND, LINES};

/// APM with 6 / 7 / 9 interpolation intervals (same arithmetic as
/// [`Apm5`] / [`Apm8`]).
pub(crate) type Apm6 = Apm<6, 7>;
pub(crate) type Apm7 = Apm<7, 8>;
pub(crate) type Apm9 = Apm<9, 10>;

/// Fresh APM as the model constructors build them: all bucket counts 50
/// (so the APM starts with a moderate step size), knots on the identity
/// line `0x2000 + j * 0x8000 / N` (the +0x2000 bias of [`Apm`]), empty
/// history.
pub(crate) fn new_apm<const N: usize, const M: usize>() -> Apm<N, M> {
    Apm {
        cnt: [50; M],
        t: std::array::from_fn(|j| (0x2000 + j * 0x8000 / N) as u16),
        history: 0,
    }
}

/// `Box<[T; N]>` filled with `x`, allocated on the heap directly.
pub(crate) fn boxed<T: Clone, const N: usize>(x: T) -> Box<[T; N]> {
    match vec![x; N].into_boxed_slice().try_into() {
        Ok(b) => b,
        Err(_) => unreachable!("vec of length N"),
    }
}

/// Bit length of `x` (0 for 0).
#[inline(always)]
pub(crate) fn bit_length(x: u32) -> u32 {
    32 - x.leading_zeros()
}

/// Shift a coded flag into a history byte.
#[inline(always)]
fn push(h: &mut u8, bit: u32) {
    *h = (*h << 1) | bit as u8;
}

/// Per-line state of a [`CoefModel`] that persists across granules
/// (interleaved per line for locality).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct LineHistory {
    /// Values at this line in the last three granules coded with this model,
    /// newest first.  Lines at or after
    /// `zero_start` push 0.
    pub(crate) prev: [i16; 3],
    /// Sign history: bit 0 = the last value was negative.
    pub(crate) signs: u32,
    /// History of the `|v| == 2` flag, coded only for `|v| >= 2`.
    pub(crate) two: u32,
    /// History of the `|v| == 3` flag, coded only for `|v| >= 3`.
    pub(crate) three: u32,
    /// Decayed magnitude sum `mag = 6 mag / 7 + |v|`, updated for `|v| >= 2`
    /// only.
    pub(crate) mag: i32,
}

/// The causal neighbourhood of the line being coded inside its granule and
/// channel (all 0 at the start of every granule/channel).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Neighbours {
    /// `pred` (see module docs) of the last line with `|v| >= 2`.
    pub(crate) last_pred: i32,
    /// Values of lines `i - 1`, `i - 2`, `i - 3`.
    pub(crate) x1: i32,
    pub(crate) x2: i32,
    pub(crate) x3: i32,
    /// Value of line `i - 1` in the previous granule coded with this model.
    pub(crate) prev_left: i32,
}

/// Per granule/channel parameters of [`CoefModel::decode_line`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct GranuleLines {
    /// Channel (0, 1).
    pub(crate) ch: usize,
    /// First line of the trailing run of `|v| <= 1` (see `spectral.rs`).
    pub(crate) count1_start: usize,
    /// One past the last nonzero line.
    pub(crate) zero_start: usize,
    /// `count1table_select` of the granule/channel (side info, decoded
    /// before the spectrum).
    pub(crate) count1table_select: bool,
}

/// One spectral coefficient model (the frame decoder owns eight, see
/// `spectral.rs` for which one codes which granule/channel).
///
/// Every index below is bounded by
/// construction (`ch <= 1`, `line < 576`, clamped context terms), so no
/// input can push an index out of range.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CoefModel {
    /// Zero flag, big-value part: bits by
    /// `28 * (i / 2) + 7 * min(p2, 3) + min(sf, 5) + (sf > 7)`.
    pub(crate) zero_big_bits: Box<[Bit; 8064]>,
    /// APMs of the zero flag (big-value part), `[ch * 1200 + c]`.
    pub(crate) zero_big_apm: Box<[Apm8; 2400]>,
    /// Zero-flag histories (big-value part), `[ch][2 * pq + n1]`.
    pub(crate) zero_big_hist: [[u8; 10]; 2],
    /// Zero flag, small part: bits by `6 * (i / 2) + min(sf, 2)`.
    pub(crate) zero_small_bits: Box<[Bit; 1728]>,
    /// APMs of the zero flag (small part), `[ch * 1728 + c]`.
    pub(crate) zero_small_apm: Box<[Apm8; 3456]>,
    /// Zero-flag histories (small part), `[ch][min(sf, 1) + 2 n1]`.
    pub(crate) zero_small_hist: [[u8; 4]; 2],
    /// Sign of `|v| >= 2`.
    pub(crate) sign_bits: Box<[Bit; 0x6000]>,
    /// APMs of the sign of `|v| >= 2`, `[ch * 320 + c]`.
    pub(crate) sign_apm: Box<[Apm7; 640]>,
    /// Sign histories (`|v| >= 2`), `[ch][c]`.
    pub(crate) sign_hist: [[u8; 32]; 2],
    /// Sign of `|v| == 1`.
    pub(crate) sign1_bits: Box<[Bit; 0x1800]>,
    /// APMs of the sign of `|v| == 1`, `[ch * 96 + c]`.
    pub(crate) sign1_apm: Box<[Apm6; 192]>,
    /// Sign histories (`|v| == 1`), `[ch][c]`.
    pub(crate) sign1_hist: [[u8; 16]; 2],
    /// `|v| == 1` flag.
    pub(crate) one_bits: Box<[Bit; 0x3ba0]>,
    /// APMs of the `|v| == 1` flag, `[ch * 1920 + c]`.
    pub(crate) one_apm: Box<[Apm5; 3840]>,
    /// `|v| == 1` histories, `[ch][(p1 > 1) + (p1 > 2)]`.
    pub(crate) one_hist: [[u8; 3]; 2],
    /// `|v| == 2` flag.
    pub(crate) two_bits: Box<[Bit; 0x3000]>,
    /// APMs of the `|v| == 2` flag, `[ch * 588 + c]`.
    pub(crate) two_apm: Box<[Apm5; 1176]>,
    /// `|v| == 2` histories, `[ch][min(p1, 5)]`.
    pub(crate) two_hist: [[u8; 6]; 2],
    /// `|v| == 3` flag.
    pub(crate) three_bits: Box<[Bit; 0xd80]>,
    /// APMs of the `|v| == 3` flag, `[ch * 220 + c]`.
    pub(crate) three_apm: Box<[Apm5; 440]>,
    /// `|v| == 3` histories, `[ch][min(p1, 4)]`.
    pub(crate) three_hist: [[u8; 5]; 2],
    /// Unary flags `|v| == m`, `[m - 4][..]`.
    pub(crate) unary_bits: Box<[[Bit; 2880]; 5]>,
    /// APMs of the unary flags, `[m - 4][21 ch + band]`.
    pub(crate) unary_apm: Box<[[Apm5; 42]; 5]>,
    /// Escape flag `|v| >= 512`, by `K - 2`.
    pub(crate) escape_bits: [Bit; 8],
    /// APMs of the escape flag, by channel.
    pub(crate) escape_apm: [Apm5; 2],
    /// 9-bit magnitude tree, `[5 (K - 2) + min(sf, 4)][node]`.
    pub(crate) tree_bits: Box<[[Bit; 513]; 40]>,
    /// APM per tree node, `[c][node]`.
    pub(crate) tree_apm: Box<[[Apm9; 512]; 8]>,
    /// Per-line histories.
    pub(crate) lines: Box<[LineHistory; LINES]>,
}

impl CoefModel {
    /// Fresh model: bits at p = 1/2,
    /// APMs per [`new_apm`], histories and per-line state zero.
    pub(crate) fn new() -> Self {
        CoefModel {
            zero_big_bits: boxed(Bit::default()),
            zero_big_apm: boxed(new_apm()),
            zero_big_hist: [[0; 10]; 2],
            zero_small_bits: boxed(Bit::default()),
            zero_small_apm: boxed(new_apm()),
            zero_small_hist: [[0; 4]; 2],
            sign_bits: boxed(Bit::default()),
            sign_apm: boxed(new_apm()),
            sign_hist: [[0; 32]; 2],
            sign1_bits: boxed(Bit::default()),
            sign1_apm: boxed(new_apm()),
            sign1_hist: [[0; 16]; 2],
            one_bits: boxed(Bit::default()),
            one_apm: boxed(new_apm()),
            one_hist: [[0; 3]; 2],
            two_bits: boxed(Bit::default()),
            two_apm: boxed(new_apm()),
            two_hist: [[0; 6]; 2],
            three_bits: boxed(Bit::default()),
            three_apm: boxed(new_apm()),
            three_hist: [[0; 5]; 2],
            unary_bits: boxed([Bit::default(); 2880]),
            unary_apm: boxed(std::array::from_fn(|_| new_apm())),
            escape_bits: [Bit::default(); 8],
            escape_apm: [new_apm(), new_apm()],
            tree_bits: boxed([Bit::default(); 513]),
            tree_apm: boxed(std::array::from_fn(|_| new_apm())),
            lines: boxed(LineHistory::default()),
        }
    }

    /// A line at or after `zero_start` (not coded, value 0): only the value
    /// history moves.
    #[inline]
    pub(crate) fn skip_line(&mut self, line: usize) {
        let h = &mut self.lines[line];
        h.prev = [0, h.prev[0], h.prev[1]];
    }

    /// Decode the value of spectral line `line` (`< 576`) of a granule and
    /// channel.  `sf` is the scale factor of the
    /// line's context band for the long-block models, 0 for the others.
    /// Updates the model, `nb` and the line history, returns the value.
    pub(crate) fn decode_line(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        g: &GranuleLines,
        nb: &mut Neighbours,
        line: usize,
        sf: u32,
    ) -> i16 {
        let line = line.min(LINES - 1);
        let lh = self.lines[line];
        let p1 = i32::from(lh.prev[0]).abs();
        let p2 = i32::from(lh.prev[1]).abs();
        let ax1 = nb.x1.abs();
        // distance class of the last nonzero neighbour: 0 = x1, 1 = x2, 2 = x3, 3 = none
        let gap = if nb.x1 != 0 {
            0
        } else if nb.x2 != 0 {
            1
        } else if nb.x3 != 0 {
            2
        } else {
            3
        };
        let big = line < g.count1_start;

        let known_nonzero = line + 1 == g.zero_start || line + 1 == g.count1_start;
        let zero = !known_nonzero
            && if big {
                self.zero_flag_big(rc, rates, g.ch, nb, line, sf, p1, p2, ax1, gap)
            } else {
                self.zero_flag_small(rc, rates, g, nb, line, sf, p1, ax1, gap)
            };

        let v = if zero {
            0
        } else if line + 1 != g.count1_start
            && (!big || self.one_flag(rc, rates, g.ch, nb, line, sf, p1, p2, ax1))
        {
            let neg = self.sign_of_one(rc, rates, g, nb, line, &lh, p1, p2);
            if neg { -1 } else { 1 }
        } else {
            let (m, pred) = self.magnitude(rc, rates, g.ch, nb, line, sf, p1, p2, ax1);
            let neg = self.sign_of_large(rc, rates, g.ch, nb, line, m, p1, p2);
            let h = &mut self.lines[line];
            h.mag = 6 * h.mag / 7 + m;
            nb.last_pred = pred;
            if neg { -m } else { m }
        };

        nb.x3 = nb.x2;
        nb.x2 = nb.x1;
        nb.x1 = v;
        let h = &mut self.lines[line];
        h.signs = (h.signs << 1) | (v < 0) as u32;
        nb.prev_left = i32::from(h.prev[0]);
        h.prev = [v as i16, h.prev[0], h.prev[1]];
        v as i16
    }

    /// Zero flag below `count1_start`.
    ///
    /// * bit: `28 (i / 2) + 7 min(p2, 3) + min(sf, 5) + (sf > 7)`, rate R100,
    ///   eps 0x1555;
    /// * history `h`: by `pq = min(p1, 3) + (p1 > 5)` and `n1 = gap > 1`;
    /// * APM8 (rate R400): `8 (n1 + (gap == 3) + 3 (2 (pq + 5 bq) + z)) +
    ///   (h & 7)` with `bq = min(|x1|, 3) + (|x1| > 4)` and
    ///   `z = (i > 0 && prev_left == 0 && p1 == 0)`.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn zero_flag_big(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        ch: usize,
        nb: &Neighbours,
        line: usize,
        sf: u32,
        p1: i32,
        p2: i32,
        ax1: i32,
        gap: u32,
    ) -> bool {
        let n1 = (gap > 1) as usize;
        let n3 = (gap == 3) as usize;
        let pq = p1.min(3) as usize + (p1 > 5) as usize;
        let bq = ax1.min(3) as usize + (ax1 > 4) as usize;
        let z = (line > 0 && nb.prev_left == 0 && p1 == 0) as usize;
        let hist = &mut self.zero_big_hist[ch][2 * pq + n1];
        let ctx = 8 * (n1 + n3 + 3 * (2 * (pq + 5 * bq) + z)) + (*hist & 7) as usize;
        let sfq = sf.min(5) as usize + (sf > 7) as usize;
        let bit = &mut self.zero_big_bits[28 * (line >> 1) + 7 * p2.min(3) as usize + sfq];
        let r = self.zero_big_apm[ch * 1200 + ctx].bit(
            rc,
            bit,
            &rates.t[R100],
            0x1555,
            &rates.t[R400],
        );
        push(hist, r);
        r == 1
    }

    /// Zero flag from `count1_start` on (`|v| <= 1`).
    ///
    /// * bit: `6 (i / 2) + min(sf, 2)`, rate R100, eps 0xccc;
    /// * history `h`: by `min(sf, 1) + 2 (gap > 1)`; its run of trailing ones
    ///   (0..=5) enters the context;
    /// * APM8 (rate R200): `2 (6 (2 ((gap > 1) + 2 (pq + 3 bq)) + quiet) + run)
    ///   + count1table_select` with `pq = min(p1, 1) + (p1 > 5)`,
    ///   `bq = min(|x1|, 2) + (|x1| > 4)`, `quiet = (i > 1 && x1 == x2 == 0)`.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn zero_flag_small(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        g: &GranuleLines,
        nb: &Neighbours,
        line: usize,
        sf: u32,
        p1: i32,
        ax1: i32,
        gap: u32,
    ) -> bool {
        let ch = g.ch;
        let n1 = (gap > 1) as usize;
        let hist = &mut self.zero_small_hist[ch][sf.min(1) as usize + 2 * n1];
        let pq = p1.min(1) as usize + (p1 > 5) as usize;
        let bq = ax1.min(2) as usize + (ax1 > 4) as usize;
        let quiet = (line > 1 && nb.x2 == 0 && nb.x1 == 0) as usize;
        let h = *hist;
        let run = (h & 1) as usize
            + (h & 3 == 3) as usize
            + (h & 7 == 7) as usize
            + (h & 15 == 15) as usize
            + (h & 31 == 31) as usize;
        let c = 2 * (n1 + 2 * (pq + 3 * bq)) + quiet;
        let ctx = 2 * (6 * c + run) + g.count1table_select as usize;
        let bit = &mut self.zero_small_bits[6 * (line >> 1) + sf.min(2) as usize];
        let r = self.zero_small_apm[ch * 1728 + ctx].bit(
            rc,
            bit,
            &rates.t[R100],
            0xccc,
            &rates.t[R200],
        );
        push(hist, r);
        r == 1
    }

    /// `|v| == 1` flag (big-value part).
    ///
    /// * bit: `2 (2 (3 (min(sf, 3) + 4 pos) + (p2 > 2) + (p2 > 4)) + c2) + c3`
    ///   with `pos = i` up to 60, `30 + i / 2` above, `c2 = (i > 1 && |x2| >
    ///   2)`, `c3 = (i > 2 && |x3| > 2)`; rate R45, eps 0xccc (0x1555 above
    ///   line 60);
    /// * history `h`: by `(p1 > 1) + (p1 > 2)`;
    /// * APM5 (rate R350): `2 (2 (8 (2 e + e2) + (h & 7)) + ch) + (i > 64)`
    ///   with `e = min(p1, 4) + 5 (min(|x1|, 4) + (|x1| > 6))` and
    ///   `e2 = (i > 0 && |prev_left| > 2)`.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn one_flag(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        ch: usize,
        nb: &Neighbours,
        line: usize,
        sf: u32,
        p1: i32,
        p2: i32,
        ax1: i32,
    ) -> bool {
        let hist = &mut self.one_hist[ch][(p1 > 1) as usize + (p1 > 2) as usize];
        let e = p1.min(4) as usize + 5 * (ax1.min(4) as usize + (ax1 > 6) as usize);
        let e2 = (line > 0 && nb.prev_left.abs() > 2) as usize;
        let ctx = 2 * (2 * (8 * (2 * e + e2) + (*hist & 7) as usize) + ch) + (line > 64) as usize;
        let pos = if line > 60 { (line >> 1) + 30 } else { line };
        let c2 = (line > 1 && nb.x2.abs() > 2) as usize;
        let c3 = (line > 2 && nb.x3.abs() > 2) as usize;
        let b = 2 * (2 * (3 * (sf.min(3) as usize + 4 * pos) + (p2 > 2) as usize + (p2 > 4) as usize) + c2) + c3;
        let eps = if line > 60 { 0x1555 } else { 0xccc };
        let r = self.one_apm[ch * 1920 + ctx].bit(
            rc,
            &mut self.one_bits[b],
            &rates.t[R45],
            eps,
            &rates.t[R350],
        );
        push(hist, r);
        r == 1
    }

    /// Sign of `|v| == 1` (1 = negative).
    ///
    /// * bit: `3 (2 (2 (signs & 0x1ff) + big) + ch) + (p2 > 0) + (p2 > 1)`,
    ///   rate R999, eps 0x1c71;
    /// * history `h`: by `2 (2 (2 (p1 == 0) + (signs & 1)) + (x1 == 0)) + (x1 < 0)`;
    /// * APM6 (rate R175): `4 (2 (2 band + (p1 == 0)) + (signs & 1)) + (h & 3)`
    ///   with `band = (i > 16) + (i > 60) + (i > 100) + (i > 200) + !big`.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn sign_of_one(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        g: &GranuleLines,
        nb: &Neighbours,
        line: usize,
        lh: &LineHistory,
        p1: i32,
        p2: i32,
    ) -> bool {
        let ch = g.ch;
        let s = lh.signs as usize;
        let big = line < g.count1_start;
        let p1z = (p1 == 0) as usize;
        let hc = 2 * (2 * (2 * p1z + (s & 1)) + (nb.x1 == 0) as usize) + (nb.x1 < 0) as usize;
        let hist = &mut self.sign1_hist[ch][hc];
        let b = 3 * (2 * (2 * (s & 0x1ff) + big as usize) + ch) + (p2 > 0) as usize + (p2 > 1) as usize;
        let band = (line > 16) as usize
            + (line > 60) as usize
            + (line > 100) as usize
            + (line > 200) as usize
            + !big as usize;
        let ctx = 4 * (2 * (2 * band + p1z) + (s & 1)) + (*hist & 3) as usize;
        let r = self.sign1_apm[ch * 96 + ctx].bit(
            rc,
            &mut self.sign1_bits[b],
            &rates.t[R999],
            0x1c71,
            &rates.t[R175],
        );
        push(hist, r);
        r == 1
    }

    /// Sign of `|v| >= 2` (1 = negative).
    ///
    /// * bit: `3 (2 (2 (signs & 0x7ff) + ch) + (m > 16)) + (p2 > 0) + (p2 > 2)`,
    ///   rate R120, eps 4096;
    /// * history `h`: by `2 (2 (2 ((signs & 1) + 2 (p1 == 0)) + (x1 == 0)) +
    ///   (x1 < 0)) + (x2 < 0)`;
    /// * APM7 (rate R250): `4 (band + 5 ((signs & 3) + 4 ((p1 > 0) +
    ///   (p1 > 1) + (p1 > 4)))) + (h & 3)` with `band = (i > 16) + (i > 60) +
    ///   (i > 100) + (i > 200)`.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn sign_of_large(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        ch: usize,
        nb: &Neighbours,
        line: usize,
        m: i32,
        p1: i32,
        p2: i32,
    ) -> bool {
        let s = self.lines[line].signs as usize;
        let hc = 2 * (2 * (2 * ((s & 1) + 2 * (p1 == 0) as usize) + (nb.x1 == 0) as usize)
            + (nb.x1 < 0) as usize)
            + (nb.x2 < 0) as usize;
        let hist = &mut self.sign_hist[ch][hc];
        let b = 3 * (2 * (2 * (s & 0x7ff) + ch) + (m > 16) as usize) + (p2 > 0) as usize + (p2 > 2) as usize;
        let band = (line > 16) as usize + (line > 60) as usize + (line > 100) as usize + (line > 200) as usize;
        let grp = (s & 3) + 4 * ((p1 > 0) as usize + (p1 > 1) as usize + (p1 > 4) as usize);
        let ctx = 4 * (band + 5 * grp) + (*hist & 3) as usize;
        let r = self.sign_apm[ch * 320 + ctx].bit(
            rc,
            &mut self.sign_bits[b],
            &rates.t[R120],
            4096,
            &rates.t[R250],
        );
        push(hist, r);
        r == 1
    }

    /// Magnitude `>= 2` of a big-value line; returns it with the prediction
    /// `pred` used for its contexts.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn magnitude(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        ch: usize,
        nb: &Neighbours,
        line: usize,
        sf: u32,
        p1: i32,
        p2: i32,
        ax1: i32,
    ) -> (i32, i32) {
        let lh = self.lines[line];
        let p3 = i32::from(lh.prev[2]).abs();
        let ax2 = nb.x2.abs();
        let ax3 = nb.x3.abs();
        let band = CONTEXT_BAND[line] as usize;
        let pred = (12 * p1 + 6 * p2 + 5 * lh.mag) / 53;
        let t = ((462 * pred) >> 8).max(1);
        let k2 = (bit_length((t - 1) as u32) + 1).clamp(2, 9) as usize - 2; // K - 2
        let kq5 = k2.min(5);
        let c2 = (line > 1 && ax2 > 2) as usize;
        let c3 = (line > 2 && ax3 > 2) as usize;

        // |v| == 2: bit `2 (6 c + min(K - 2, 5)) + ch` (rate R150, R200 above
        // line 60; eps 0xccc) with c from p1, p2, p3, the line's |v| == 2
        // history, |x1| (also against 564 last_pred / 256), |x2|, |x3|;
        // history by min(p1, 5); APM5 (rate R512) by sf, band and history.
        let hist = &mut self.two_hist[ch][p1.min(5) as usize];
        let apm = ch * 588 + sf.min(6) as usize + 7 * (4 * band + (*hist & 3) as usize);
        let mut c = (p1 > 1) as usize + (p1 > 2) as usize + (p1 > 4) as usize;
        c = 2 * c + (p2 > 2) as usize;
        c = 2 * c + (p3 > 2) as usize;
        c = 2 * c + (lh.two & 1) as usize;
        c = 2 * c + (ax1 > nb.last_pred.wrapping_mul(564) >> 8) as usize;
        c = 4 * c + (ax1 > 1) as usize + (ax1 > 2) as usize + (ax1 > 3) as usize;
        c = 2 * (2 * c + c2) + c3;
        let rate = if line > 60 { R200 } else { R150 };
        let two = self.two_apm[apm].bit(
            rc,
            &mut self.two_bits[2 * (6 * c + kq5) + ch],
            &rates.t[rate],
            0xccc,
            &rates.t[R512],
        );
        push(hist, two);
        self.lines[line].two = (lh.two << 1) | two;
        if two == 1 {
            return (2, pred);
        }

        // |v| == 3: bit `2 (6 c + min(K - 2, 5)) + ch` (rate R200, eps 0x924),
        // history by min(p1, 4), APM5 (rate R400) by sf, band / 2, history.
        let hist = &mut self.three_hist[ch][p1.min(4) as usize];
        let apm = ch * 220 + sf.min(4) as usize + 5 * (4 * (band >> 1) + (*hist & 3) as usize);
        let mut c = (p1 > 2) as usize + (p1 > 4) as usize;
        c = 2 * c + (p2 > 4) as usize;
        c = 2 * c + (lh.three & 1) as usize;
        c = 2 * c + (ax1 > nb.last_pred.wrapping_mul(666) >> 8) as usize;
        c = 3 * c + (ax1 > 2) as usize + (ax1 > 4) as usize;
        c = 2 * (2 * c + c2) + c3;
        let three = self.three_apm[apm].bit(
            rc,
            &mut self.three_bits[2 * (6 * c + kq5) + ch],
            &rates.t[R200],
            0x924,
            &rates.t[R400],
        );
        push(hist, three);
        self.lines[line].three = (lh.three << 1) | three;
        if three == 1 {
            return (3, pred);
        }

        // |v| == m for m = 4..=8: bit `2 (min(sf, 2) + 5 (min(K - 2, 6) + 8 c))
        // + ch` (rate R200, eps 0x800), APM5 (rate R400) by channel and band.
        let mut c = (p1 > 4) as usize + (p1 > 8) as usize;
        c = 3 * c + (ax1 > 4) as usize + (ax1 > 8) as usize;
        c = 2 * c + (line > 1 && ax2 > 4) as usize;
        let b = 2 * (sf.min(2) as usize + 5 * (k2.min(6) + 8 * c)) + ch;
        for m in 0..5 {
            let hit = self.unary_apm[m][21 * ch + band].bit(
                rc,
                &mut self.unary_bits[m][b],
                &rates.t[R200],
                0x800,
                &rates.t[R400],
            );
            if hit == 1 {
                return (m as i32 + 4, pred);
            }
        }

        // |v| >= 512: bit by K - 2 (rate R400, eps 0x800), APM5 by channel
        // (rate R350).
        let escape = self.escape_apm[ch].bit(
            rc,
            &mut self.escape_bits[k2],
            &rates.t[R400],
            0x800,
            &rates.t[R350],
        );
        let m = if escape == 1 {
            // 512..=8206 in 14 equiprobable bits
            let mut v = 0i32;
            for k in (0..14).rev() {
                let half = 1 << k;
                let bit = if v + half - 1 <= 511 {
                    1
                } else if v + half >= 8207 {
                    0
                } else {
                    rc.decode(0x4000) as i32
                };
                v |= bit << k;
            }
            v
        } else {
            // 9..=511 by a bit tree: bits `[5 (K - 2) + min(sf, 4)][node]`
            // (rate R400, eps 0xccc), APM9 per node (rate R200) selected by
            // `2 ((|x1| > 16) + (|x1| > 32) + (|x1| > 64)) + (p1 > 16)`.
            let bits = &mut self.tree_bits[5 * k2 + sf.min(4) as usize];
            let c = 2 * ((ax1 > 16) as usize + (ax1 > 32) as usize + (ax1 > 64) as usize) + (p1 > 16) as usize;
            let apms = &mut self.tree_apm[c];
            let mut v = 0i32;
            for k in (0..9).rev() {
                let half = 1 << k;
                let bit = if v + half - 1 <= 8 {
                    1
                } else if v + half >= 512 {
                    0
                } else {
                    let node = ((v + 512) >> (k + 1)) as usize;
                    apms[node].bit(rc, &mut bits[node], &rates.t[R400], 0xccc, &rates.t[R200]) as i32
                };
                v |= bit << k;
            }
            v
        };
        (m, pred)
    }
}
