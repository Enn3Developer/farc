//! Range decoder and adaptive binary models of MpzSlimmer.
//!
//! # Range coder
//! LZMA-style carry-less range coder: 32-bit `range`, renormalised byte-wise
//! while `range < 2^24`.  The decoder starts with `range = 0xffffffff` and
//! shifts in 5 bytes (the first one is always 0).  Reading past the end of the
//! input yields `0xffffffff`, which is added to `code` like a byte (the
//! format depends on it).
//!
//! Probabilities are 15-bit and give P(bit = 0).  The split point is
//! `p * (range >> 15)` when `range >= 2^28`, else `(p * (range >> 11)) >> 4`,
//! and the decoded bit is 1 when `code >= bound`.
//!
//! # Adaptive bit ("Bit")
//! `p` (15-bit, P(0)) and a hit counter `n`.  After coding a bit with rate
//! table `t` and floor `eps`:
//! ```text
//! n = min(t.limit, n + 1); r = t.rate[n]
//! p = ((0x8000 - r) * p + 0x7fff) >> 15  +  (bit ? (eps * r) >> 15 : r - ((eps * r) >> 15))
//! p = clamp(p, 1, 0x7fff)
//! ```
//! i.e. an exponential moving average whose step size `r` starts at 1/1 and
//! decays like 1/n towards the table's floor; `eps` keeps p away from 0/1.
//!
//! # Rate tables
//! Built once per stream: `limit = n - 1`,
//! `rate[i] = 0x80000 / c_i`, `c_1 = 16`, `c_{i+1} = ((c_i * k) >> 16) + 16`
//! with `k = 0x10000 - 0x10000 / d`.  `c_i` is a decayed hit count in 1/16
//! units, so `rate[i] ≈ 0x8000 / i` until the decay `d` caps it.

/// Range decoder state.
#[derive(Clone)]
pub(crate) struct RangeDecoder<'a> {
    input: &'a [u8],
    /// Next input position.
    pub(crate) pos: usize,
    pub(crate) code: u32,
    pub(crate) range: u32,
    /// Bytes shifted in by renormalisation since [`RangeDecoder::new`]
    /// (wrapping; the five start bytes are not counted).  Process uses it for its bit-rate bookkeeping and the
    /// spectrum budget of the interleaved mode.  Unlike [`Self::pos`] it
    /// also advances past the end of the input.
    pub(crate) renorm_bytes: u32,
}

impl<'a> RangeDecoder<'a> {
    /// Start decoding at `pos` (the five initialisation bytes are read here).
    pub(crate) fn new(input: &'a [u8], pos: usize) -> Self {
        let mut d = RangeDecoder { input, pos, code: 0, range: 0xffff_ffff, renorm_bytes: 0 };
        for _ in 0..5 {
            d.code = (d.code << 8).wrapping_add(d.byte());
        }
        d
    }

    /// Resume from an explicit state (used by tests).
    #[allow(dead_code)]
    pub(crate) fn from_state(input: &'a [u8], pos: usize, code: u32, range: u32) -> Self {
        RangeDecoder { input, pos, code, range, renorm_bytes: 0 }
    }

    /// Next input byte, or 0xffffffff at end of input.
    #[inline(always)]
    pub(crate) fn byte(&mut self) -> u32 {
        match self.input.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                b as u32
            }
            None => u32::MAX,
        }
    }

    /// Input bytes not consumed by the range decoder (copied verbatim by the
    /// original at the end of the stream).
    pub(crate) fn rest(&self) -> &'a [u8] {
        self.input.get(self.pos..).unwrap_or(&[])
    }

    #[inline(always)]
    fn normalize(&mut self) {
        while self.range < 0x0100_0000 {
            self.range <<= 8;
            self.renorm_bytes = self.renorm_bytes.wrapping_add(1);
            self.code = (self.code << 8).wrapping_add(self.byte());
        }
    }

    /// Decode one binary decision with 15-bit probability `p` of a zero.
    #[inline(always)]
    pub(crate) fn decode(&mut self, p: u32) -> u32 {
        let bound = if self.range >= 0x1000_0000 {
            p.wrapping_mul(self.range >> 15)
        } else {
            p.wrapping_mul(self.range >> 11) >> 4
        };
        let bit = if bound <= self.code {
            self.code = self.code.wrapping_sub(bound);
            self.range = self.range.wrapping_sub(bound);
            1
        } else {
            self.range = bound;
            0
        };
        self.normalize();
        bit
    }

    /// Decode with an adaptive [`Bit`] and update it.
    #[inline(always)]
    pub(crate) fn bit(&mut self, b: &mut Bit, t: &RateTable, eps: u32) -> u32 {
        let bit = self.decode(b.p as u32);
        b.update(bit, t, eps);
        bit
    }
}

/// Adaptive binary probability: `p` = P(0) in 1/32768, `n` = hit counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bit {
    pub(crate) p: u16,
    pub(crate) n: u16,
}

impl Default for Bit {
    fn default() -> Self {
        Bit { p: 0x4000, n: 1 }
    }
}

impl Bit {
    #[inline(always)]
    pub(crate) fn update(&mut self, bit: u32, t: &RateTable, eps: u32) {
        let n = t.limit.min(self.n + 1);
        self.n = n;
        let r = t.rate[n as usize] as i32;
        let mut step = (eps as i32).wrapping_mul(r) >> 15;
        if bit == 0 {
            step = r - step;
        }
        let v = (((0x8000 - r) * self.p as i32 + 0x7fff) >> 15).wrapping_add(step);
        self.p = if v.min(0x7fff) <= 0 { 1 } else { v.min(0x7fff) as u16 };
    }
}

/// Adaptation-rate table (see module docs).
pub(crate) struct RateTable {
    pub(crate) limit: u16,
    pub(crate) rate: Vec<u16>,
}

impl RateTable {
    pub(crate) fn new(d: u32, n: u32) -> Self {
        let k = 0x10000 - 0x10000 / d;
        let mut rate = vec![0u16; n as usize];
        rate[0] = (n - 1) as u16;
        let mut c = 16u32;
        for r in rate.iter_mut().skip(1) {
            *r = (0x80000 / c) as u16;
            c = ((c * k) >> 16) + 16;
        }
        RateTable { limit: (n - 1) as u16, rate }
    }
}

/// The rate tables, indexed by the `R*` constants below (named by their
/// decay `d`).
pub(crate) struct Rates {
    pub(crate) t: Vec<RateTable>,
}

pub(crate) const R999: usize = 0;
pub(crate) const R512: usize = 1;
pub(crate) const R400: usize = 2;
pub(crate) const R350: usize = 3;
pub(crate) const R250: usize = 4;
pub(crate) const R200: usize = 5;
pub(crate) const R175: usize = 6;
pub(crate) const R150: usize = 7;
pub(crate) const R120: usize = 8;
pub(crate) const R100: usize = 9;
pub(crate) const R64: usize = 10;
pub(crate) const R45: usize = 11;
pub(crate) const R40: usize = 12;
pub(crate) const R28: usize = 13;
pub(crate) const R20: usize = 14;

/// (decay d, size n) of each table, in `R*` order.
pub(crate) const RATE_PARAMS: [(u32, u32); 15] = [
    (999, 5000),
    (512, 3200),
    (400, 2400),
    (350, 2050),
    (250, 1400),
    (200, 1050),
    (175, 950),
    (150, 800),
    (120, 600),
    (100, 460),
    (64, 300),
    (45, 200),
    (40, 200),
    (28, 128),
    (20, 100),
];

impl Rates {
    pub(crate) fn new() -> Self {
        Rates { t: RATE_PARAMS.iter().map(|&(d, n)| RateTable::new(d, n)).collect() }
    }
}

/// Interpolating secondary estimator (APM/SSE) with `N` buckets, refining a
/// primary [`Bit`].
///
/// The primary probability `p` selects bucket `i = p*N >> 15` and weight
/// `w = p*N & 0x7fff`; the refined probability is the linear interpolation
/// of `t[i]`, `t[i+1]` minus the 0x2000 bias, clamped to `[1, 0x7fff]`.
/// After coding, the bucket count `cnt[i]` drives the step size (rate of the
/// *old* count), both end points are moved so that the interpolated value
/// follows the coded bit with the bucket's slope preserved, and `history`
/// shifts in the bit.  Finally the primary bit is updated normally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Apm<const N: usize, const M: usize> {
    /// `cnt[0..=N]` (only `0..N` are used).
    pub(crate) cnt: [u16; M],
    /// Interpolation knots, `t[0..=N]`, stored with a +0x2000 bias.
    pub(crate) t: [u16; M],
    /// Shift register of the coded bits.
    pub(crate) history: u16,
}

pub(crate) type Apm5 = Apm<5, 6>;
pub(crate) type Apm8 = Apm<8, 9>;

impl<const N: usize, const M: usize> Apm<N, M> {
    /// Decode a bit with primary `b` (rate `t1`, floor `eps`) refined by this
    /// APM (rate `t2`).
    #[inline(always)]
    pub(crate) fn bit(
        &mut self,
        rc: &mut RangeDecoder,
        b: &mut Bit,
        t1: &RateTable,
        eps: u32,
        t2: &RateTable,
    ) -> u32 {
        let x = b.p as u32 * N as u32;
        let i = (x >> 15) as usize;
        let w = (x & 0x7fff) as i32;
        let lo = self.t[i] as i32;
        let hi = self.t[i + 1] as i32;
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

        let c = self.cnt[i];
        let r = t2.rate[c as usize] as i32;
        self.cnt[i] = t2.limit.min(c + 1);
        let mut e = (pr << 15).wrapping_add(pr.wrapping_mul(-r)) >> 15;
        if bit == 0 {
            e += r;
        }
        self.history = self.history.wrapping_mul(2).wrapping_add(bit as u16);
        let d = lo - hi;
        let k = (w.wrapping_mul(d) + 0x7fff) >> 15;
        self.t[i] = (e + k + 0x2000) as u16;
        self.t[i + 1] = (e - (d - k) + 0x2000) as u16;

        b.update(bit, t1, eps);
        bit
    }
}

/// Binary-tree coded `nbits`-bit value with exclusive bounds `lo < v < hi`
/// (2, 3, 4, 5, 8 or 9 bits).  `probs[node]`,
/// node = 1.. in heap order; bits whose value is forced by the bounds are not
/// coded and do not touch the model.
#[allow(clippy::too_many_arguments)]
pub(crate) fn tree_bounded(
    rc: &mut RangeDecoder,
    probs: &mut [Bit],
    nbits: u32,
    lo: i32,
    hi: i32,
    t: &RateTable,
    eps: u32,
) -> u32 {
    let mut v: i32 = 0;
    for k in (0..nbits).rev() {
        let half = 1i32 << k;
        let bit = if v + half - 1 <= lo {
            1
        } else if v + half >= hi {
            0
        } else {
            let node = ((v + (1 << nbits)) >> (k + 1)) as usize;
            match probs.get_mut(node) {
                Some(b) => rc.bit(b, t, eps),
                None => 0,
            }
        };
        v |= (bit as i32) << k;
    }
    v as u32
}
