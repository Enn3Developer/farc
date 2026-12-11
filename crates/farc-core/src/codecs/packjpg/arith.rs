//! The PJG entropy decoder: a 31-bit binary-subdivision arithmetic decoder plus the two kinds
//! of adaptive frequency models the format uses.
//!
//! * [`ArithDecoder`] keeps the classic `low` / `high` / `code` registers of a bitwise
//!   arithmetic coder. Renormalisation is done in O(1): all leading bits on which `low` and
//!   `high` agree are shifted out at once (counted with `leading_zeros`), followed by all
//!   pending "straddle" (underflow) steps at once. The result is identical to shifting one
//!   bit at a time.
//! * [`SmallModel`] (alphabets <= 64) and [`SymbolModel`] (the 257-symbol byte model) are
//!   PPM-style models with up to two context values: a table per context of order 2 (both
//!   values), order 1 (the newer value) and order 0, plus a uniform order -1. Symbols are laid
//!   out with symbol 0 at the top of the interval and an escape region above it whose size
//!   depends on how many symbols the table has seen; an escape moves to the next lower order,
//!   excluding every symbol the higher order offered. Counts saturate at 255 by halving the
//!   table. A caller-given limit excludes symbols that cannot occur. All tables live in flat
//!   arrays indexed by the context values.
//! * [`BitModel`] / [`BitModelSparse`] are adaptive binary models: one pair of counts per
//!   context, stored flat (or hashed when the context space is huge).

pub(super) type Res<T> = Result<T, String>;

#[cold]
pub(super) fn corrupt<T>(what: &str) -> Res<T> {
    Err(format!("packJPG: {what}"))
}

const MASK: u32 = (1 << 31) - 1;
const HALF: u32 = 1 << 30;

/// Bytes of implicit zero padding the decoder may consume past the end of its input before the
/// stream is declared truncated (packJPG's limit; a valid stream needs a few bytes at most).
const MAX_PADDING: i64 = 64;

pub(super) struct ArithDecoder<'a> {
    src: &'a [u8],
    next: usize,
    /// Unread input bits, MSB-aligned.
    window: u64,
    avail: u32,
    padding: usize,
    low: u32,
    high: u32,
    code: u32,
}

/// `RECIP[s] = ceil(2^40 / s)`: `(range * RECIP[s]) >> 40` (in 128 bits) equals `range / s`
/// for every range <= 2^31 and s < 512, without a division.
static RECIP: [u64; 512] = {
    let mut t = [0u64; 512];
    let mut s = 1;
    while s < 512 {
        t[s] = (1u64 << 40).div_ceil(s as u64);
        s += 1;
    }
    t
};

/// `RECIP_SCALE[s] = ceil(2^47 / s)`: exact `range / s` for range <= 2^31, s < 4096.
static RECIP_SCALE: [u64; 4096] = {
    let mut t = [0u64; 4096];
    let mut s = 1;
    while s < 4096 {
        t[s] = (1u64 << 47).div_ceil(s as u64);
        s += 1;
    }
    t
};

/// `RECIP_ESC[d] = ceil(2^32 / d)`: exact `x / d` for x < 4096, d < 16384.
static RECIP_ESC: [u32; 16384] = {
    let mut t = [0u32; 16384];
    let mut d = 2;
    while d < 16384 {
        t[d] = (1u64 << 32).div_ceil(d as u64) as u32;
        d += 1;
    }
    t
};

/// `range / scale` without a hardware division for the common small scales.
#[inline(always)]
fn div_range(range: u32, scale: u32) -> u32 {
    if scale < 4096 {
        ((u128::from(range) * u128::from(RECIP_SCALE[scale as usize])) >> 47) as u32
    } else {
        range / scale
    }
}

/// Escape frequency `(remaining - seen) * seen / (remaining * max_count) + 1`.
#[inline(always)]
fn escape_freq(remaining: u32, seen: u32, max_count: u32) -> Option<u32> {
    let num = (remaining - seen) * seen;
    let den = remaining * max_count;
    if den == 0 {
        None
    } else if den == 1 {
        Some(num + 1)
    } else if num < 4096 && den < 16384 {
        Some(((u64::from(num) * u64::from(RECIP_ESC[den as usize])) >> 32) as u32 + 1)
    } else {
        Some(num / den + 1)
    }
}

impl<'a> ArithDecoder<'a> {
    pub(super) fn new(src: &'a [u8]) -> Self {
        let mut d = ArithDecoder { src, next: 0, window: 0, avail: 0, padding: 0, low: 0, high: MASK, code: 0 };
        d.code = d.read(31);
        d
    }

    /// True once the decoder has consumed more than `MAX_PADDING` bytes past the end of its
    /// input (bits still sitting in the prefetch window do not count).
    #[inline]
    pub(super) fn exhausted(&self) -> bool {
        self.padding as i64 * 8 - i64::from(self.avail) > MAX_PADDING * 8
    }

    #[inline(never)]
    fn refill(&mut self) {
        while self.avail <= 56 {
            let b = match self.src.get(self.next) {
                Some(&b) => {
                    self.next += 1;
                    b
                }
                None => {
                    self.padding += 1;
                    0
                }
            };
            self.window |= u64::from(b) << (56 - self.avail);
            self.avail += 8;
        }
    }

    /// Next `n` (0..=31) input bits.
    #[inline(always)]
    fn read(&mut self, n: u32) -> u32 {
        if self.avail < 32 {
            self.refill();
        }
        let v = ((self.window >> 1) >> (63 - n)) as u32;
        self.window <<= n;
        self.avail -= n;
        v
    }

    /// Branch-free renormalisation.
    #[inline(always)]
    fn renormalize(&mut self) {
        // Shift out the leading bits on which low and high agree (they are final).
        let k = ((self.low ^ self.high) & MASK).leading_zeros() - 1;
        let fill = ((1u64 << k) - 1) as u32;
        self.low = (self.low << k) & MASK;
        self.high = ((self.high << k) & MASK) | fill;
        self.code = ((self.code << k) & MASK) | self.read(k);
        // Now low < HALF <= high. While low = 01.. and high = 10.. the interval straddles the
        // midpoint; each such step drops the second bit and keeps the first.
        let m = (!((self.low & !self.high) << 2)).leading_zeros();
        let fill = ((1u64 << m) - 1) as u32;
        self.low = (self.low << m) & (HALF - 1);
        self.high = HALF | ((self.high << m) & (HALF - 1)) | fill;
        self.code = (self.code & HALF) | ((self.code << m) & (HALF - 1)) | self.read(m);
    }

    #[inline(always)]
    fn range(&self) -> u32 {
        self.high.wrapping_sub(self.low).wrapping_add(1)
    }

    #[inline(always)]
    fn offset(&self) -> u32 {
        self.code.wrapping_sub(self.low)
    }

    /// Selects the sub-interval `[lo, hi)` (in units of `step`).
    #[inline(always)]
    fn narrow(&mut self, step: u32, lo: u32, hi: u32) {
        self.high = self.low.wrapping_add(step.wrapping_mul(hi)).wrapping_sub(1);
        self.low = self.low.wrapping_add(step.wrapping_mul(lo));
        self.renormalize();
    }

    /// Decodes one binary decision with frequencies `c0` (for 0) and `c1` (for 1),
    /// `2 <= c0 + c1 < 512`.
    #[inline(always)]
    pub(super) fn bit(&mut self, c0: u32, c1: u32) -> u32 {
        let scale = c0 + c1;
        let step = ((u128::from(self.range()) * u128::from(RECIP[(scale & 511) as usize])) >> 40) as u32;
        let split = step.wrapping_mul(c0);
        let one = self.offset() >= split;
        let low = self.low;
        let top = if one { step.wrapping_mul(scale) } else { split };
        self.high = low.wrapping_add(top).wrapping_sub(1);
        self.low = low.wrapping_add(if one { split } else { 0 });
        self.renormalize();
        u32::from(one)
    }
}

// ---------------------------------------------------------------------------------------------
// Symbol model
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Default)]
struct TableInfo {
    /// Upper bound of all counts in the table (halved together with them).
    max_count: u16,
    /// One past the highest symbol with a non-zero count.
    used: u16,
}

/// Symbols excluded from the current decode (seen at a higher order or above the limit).
struct Exclusion {
    bits: [u64; 5],
    remaining: u32,
}

impl Exclusion {
    #[inline(always)]
    fn has(&self, s: usize) -> bool {
        (self.bits[s >> 6] >> (s & 63)) & 1 != 0
    }
    #[inline(always)]
    fn set(&mut self, s: usize) {
        self.bits[s >> 6] |= 1 << (s & 63);
    }
}

/// The multi-order symbol model for alphabets of up to 320 symbols (used for the 257-symbol
/// byte strings, order 1); see [`SmallModel`] for the fast <= 64-symbol variant.
pub(super) struct SymbolModel {
    nsym: usize,
    /// Table number per context (order 1), `u32::MAX` until the context is first used;
    /// table 0 is the order-0 table. Tables are allocated on demand.
    slot: Vec<u32>,
    counts: Vec<u16>,
    info: Vec<TableInfo>,
}

/// Counts at or above this value halve the whole table.
const COUNT_LIMIT: u16 = 255;

impl SymbolModel {
    /// Order-1 model over `0..nsym` (`nsym <= 320`) with contexts `0..nctx`.
    pub(super) fn new(nsym: usize, nctx: usize) -> Self {
        debug_assert!(nsym > 0 && nsym <= 320);
        SymbolModel { nsym, slot: vec![u32::MAX; nctx], counts: vec![0; nsym], info: vec![TableInfo::default()] }
    }

    /// Decodes with the single context `c`, restricted to symbols `<= limit`.
    #[inline]
    pub(super) fn decode1(&mut self, dec: &mut ArithDecoder, c: usize, limit: usize) -> Res<usize> {
        let Some(&t) = self.slot.get(c) else { return corrupt("model context out of range") };
        let t = if t == u32::MAX {
            let t = self.info.len();
            self.slot[c] = t as u32;
            self.info.push(TableInfo::default());
            self.counts.resize(self.counts.len() + self.nsym, 0);
            t
        } else {
            t as usize
        };
        self.decode(dec, [0, t, 0], limit)
    }

    #[inline(always)]
    fn decode(&mut self, dec: &mut ArithDecoder, tables: [usize; 3], limit: usize) -> Res<usize> {
        let nsym = self.nsym;
        let mut ex = Exclusion { bits: [0; 5], remaining: nsym as u32 };
        if limit + 1 < nsym {
            for s in limit + 1..nsym {
                ex.set(s);
            }
            ex.remaining = (limit + 1) as u32;
        }
        let mut o = 1isize;
        while o >= 0 {
            let t = tables[o as usize];
            let info = self.info[t];
            let used = usize::from(info.used);
            let base = t * nsym;
            let counts = &self.counts[base..base + used];
            let mut total = 0u32;
            let mut seen = 0u32;
            for (s, &c) in counts.iter().enumerate() {
                if c != 0 && !ex.has(s) {
                    total += u32::from(c);
                    seen += 1;
                }
            }
            let esc = if seen == 0 {
                1
            } else if seen == ex.remaining {
                0
            } else {
                let den = ex.remaining * u32::from(info.max_count);
                if den == 0 {
                    return corrupt("corrupt model state");
                }
                (ex.remaining - seen) * seen / den + 1
            };
            let scale = total + esc;
            let step = dec.range() / scale;
            if step == 0 {
                return corrupt("corrupt arithmetic coder state");
            }
            let target = dec.offset() / step;
            if target < total {
                let mut acc = 0u32;
                for s in (0..used).rev() {
                    let c = u32::from(counts[s]);
                    if c != 0 && !ex.has(s) {
                        if target < acc + c {
                            dec.narrow(step, acc, acc + c);
                            self.update(&tables[o as usize..=1], s);
                            return Ok(s);
                        }
                        acc += c;
                    }
                }
                return corrupt("corrupt arithmetic data");
            }
            if esc == 0 {
                return corrupt("corrupt arithmetic data");
            }
            dec.narrow(step, total, scale);
            for (s, &c) in counts.iter().enumerate() {
                if c != 0 {
                    ex.set(s);
                }
            }
            ex.remaining -= seen;
            o -= 1;
        }
        // Order -1: every symbol not yet excluded, with equal weight.
        let scale = ex.remaining;
        if scale == 0 {
            return corrupt("corrupt arithmetic data");
        }
        let step = dec.range() / scale;
        if step == 0 {
            return corrupt("corrupt arithmetic coder state");
        }
        let target = dec.offset() / step;
        if target >= scale {
            return corrupt("corrupt arithmetic data");
        }
        let mut acc = 0u32;
        for s in (0..nsym).rev() {
            if !ex.has(s) {
                if target == acc {
                    dec.narrow(step, acc, acc + 1);
                    self.update(&tables[..=1], s);
                    return Ok(s);
                }
                acc += 1;
            }
        }
        corrupt("corrupt arithmetic data")
    }

    #[inline(always)]
    fn update(&mut self, tables: &[usize], s: usize) {
        for &t in tables {
            let i = t * self.nsym + s;
            self.counts[i] += 1;
            let c = self.counts[i];
            let info = &mut self.info[t];
            info.max_count = info.max_count.max(c);
            if s as u16 >= info.used {
                info.used = s as u16 + 1;
            }
            if c >= COUNT_LIMIT {
                self.halve(t);
            }
        }
    }

    fn halve(&mut self, t: usize) {
        let info = &mut self.info[t];
        let base = t * self.nsym;
        let mut used = usize::from(info.used);
        let counts = &mut self.counts[base..base + used];
        for c in counts.iter_mut() {
            *c >>= 1;
        }
        while used > 0 && counts[used - 1] == 0 {
            used -= 1;
        }
        info.used = used as u16;
        info.max_count >>= 1;
    }
}

// ---------------------------------------------------------------------------------------------
// Small-alphabet symbol model (<= 64 symbols), the workhorse of the coefficient passes
// ---------------------------------------------------------------------------------------------

/// The multi-order symbol model (see the module docs) for alphabets of at most 64 symbols:
/// each table keeps a bitmask of its symbols with non-zero counts and their sum, exclusions
/// are a bitmask too, divisions by small numbers use reciprocal tables, and the interval
/// search compares against `step * cumulative` instead of dividing.
pub(super) struct SmallModel {
    nsym: usize,
    nctx: usize,
    order: usize,
    counts: Vec<u16>,
    tables: Vec<SmallTable>,
}

#[derive(Clone, Copy, Default)]
struct SmallTable {
    /// Symbols with a non-zero count.
    present: u64,
    /// Sum of all counts.
    total: u32,
    max_count: u16,
}

impl SmallModel {
    /// `order` 1 or 2, `1 <= nsym <= 64`.
    pub(super) fn new(nsym: usize, nctx: usize, order: usize) -> Self {
        debug_assert!((1..=2).contains(&order) && (1..=64).contains(&nsym));
        let tables = 1 + nctx + if order == 2 { nctx * nctx } else { 0 };
        SmallModel {
            nsym,
            nctx,
            order,
            counts: vec![0; tables * nsym],
            tables: vec![SmallTable::default(); tables],
        }
    }

    #[inline]
    pub(super) fn decode1(&mut self, dec: &mut ArithDecoder, c: usize, limit: usize) -> Res<usize> {
        if c >= self.nctx || self.order != 1 {
            return corrupt("model context out of range");
        }
        self.decode(dec, [0, 1 + c, 0], limit)
    }

    #[inline]
    pub(super) fn decode2(&mut self, dec: &mut ArithDecoder, outer: usize, inner: usize, limit: usize) -> Res<usize> {
        if outer >= self.nctx || inner >= self.nctx || self.order != 2 {
            return corrupt("model context out of range");
        }
        self.decode(dec, [0, 1 + inner, 1 + self.nctx + outer * self.nctx + inner], limit)
    }

    #[inline(always)]
    fn decode(&mut self, dec: &mut ArithDecoder, tables: [usize; 3], limit: usize) -> Res<usize> {
        let nsym = self.nsym;
        let all: u64 = if nsym == 64 { u64::MAX } else { (1u64 << nsym) - 1 };
        let allowed: u64 = if limit >= 63 { all } else { all & ((2u64 << limit) - 1) };
        let mut excluded: u64 = !allowed;
        let mut o = self.order;
        loop {
            let t = tables[o];
            let base = t * nsym;
            let tab = &mut self.tables[t];
            let eligible = tab.present & !excluded;
            let remaining = (!excluded & all).count_ones();
            let seen = eligible.count_ones();
            let total = if eligible == tab.present {
                tab.total
            } else {
                let mut sum = 0u32;
                let mut m = eligible;
                while m != 0 {
                    sum += u32::from(self.counts[base + m.trailing_zeros() as usize]);
                    m &= m - 1;
                }
                sum
            };
            let esc = if seen == 0 {
                1
            } else if seen == remaining {
                0
            } else {
                match escape_freq(remaining, seen, u32::from(tab.max_count)) {
                    Some(e) => e,
                    None => return corrupt("corrupt model state"),
                }
            };
            let step = div_range(dec.range(), total + esc);
            if step == 0 {
                return corrupt("corrupt arithmetic coder state");
            }
            let off = dec.offset();
            if off < step * total {
                // Symbol s occupies [S(s+1), S(s)) where S(s) sums the counts of symbols >= s,
                // so symbol 0 is at the top; search upwards from it.
                let mut hi = total;
                let mut m = eligible;
                while m != 0 {
                    let s = m.trailing_zeros() as usize;
                    m &= m - 1;
                    let lo = hi - u32::from(self.counts[base + s]);
                    if off >= step * lo {
                        dec.narrow(step, lo, hi);
                        self.update(&tables[o..=self.order], s);
                        return Ok(s);
                    }
                    hi = lo;
                }
                return corrupt("corrupt arithmetic data");
            }
            if esc == 0 {
                return corrupt("corrupt arithmetic data");
            }
            dec.narrow(step, total, total + esc);
            excluded |= eligible;
            if o == 0 {
                break;
            }
            o -= 1;
        }
        // Order -1: all symbols not excluded, equally likely.
        let eligible = all & !excluded;
        let scale = eligible.count_ones();
        if scale == 0 {
            return corrupt("corrupt arithmetic data");
        }
        let step = dec.range() / scale;
        if step == 0 {
            return corrupt("corrupt arithmetic coder state");
        }
        let target = dec.offset() / step;
        if target >= scale {
            return corrupt("corrupt arithmetic data");
        }
        // The target-th eligible symbol counting from the highest.
        let mut m = eligible;
        for _ in 0..target {
            m &= !(1u64 << (63 - m.leading_zeros()));
        }
        let s = 63 - m.leading_zeros() as usize;
        dec.narrow(step, target, target + 1);
        self.update(&tables[..=self.order], s);
        Ok(s)
    }

    #[inline(always)]
    fn update(&mut self, tables: &[usize], s: usize) {
        for &t in tables {
            let i = t * self.nsym + s;
            let c = self.counts[i] + 1;
            self.counts[i] = c;
            let tab = &mut self.tables[t];
            tab.present |= 1 << s;
            tab.total += 1;
            if c > tab.max_count {
                tab.max_count = c;
            }
            if c >= COUNT_LIMIT {
                self.halve(t);
            }
        }
    }

    fn halve(&mut self, t: usize) {
        let base = t * self.nsym;
        let (mut present, mut total) = (0u64, 0u32);
        for (s, c) in self.counts[base..base + self.nsym].iter_mut().enumerate() {
            *c >>= 1;
            present |= u64::from(*c != 0) << s;
            total += u32::from(*c);
        }
        let tab = &mut self.tables[t];
        tab.present = present;
        tab.total = total;
        tab.max_count >>= 1;
    }

    /// Halves every table (done between coefficient bands).
    pub(super) fn halve_all(&mut self) {
        for t in 0..self.tables.len() {
            if self.tables[t].present != 0 || self.tables[t].max_count != 0 {
                self.halve(t);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Binary models
// ---------------------------------------------------------------------------------------------

/// Packed pair of counts: `c0 | c1 << 16`.
const FRESH: u32 = 1 | (1 << 16);

#[inline(always)]
fn decode_adaptive(dec: &mut ArithDecoder, slot: &mut u32) -> u32 {
    let v = *slot;
    let bit = dec.bit(v & 0xFFFF, v >> 16);
    let v = v + (1 << (16 * bit));
    let c = (v >> (16 * bit)) & 0xFFFF;
    *slot = if c >= u32::from(COUNT_LIMIT) { halve_pair(v) } else { v };
    bit
}

#[inline]
fn halve_pair(v: u32) -> u32 {
    let c0 = ((v & 0xFFFF) >> 1).max(1);
    let c1 = ((v >> 16) >> 1).max(1);
    c0 | (c1 << 16)
}

/// Adaptive binary model with a dense context index `0..n`.
pub(super) struct BitModel {
    slots: Vec<u32>,
}

impl BitModel {
    pub(super) fn new(n: usize) -> Self {
        BitModel { slots: vec![FRESH; n] }
    }

    #[inline(always)]
    pub(super) fn decode(&mut self, dec: &mut ArithDecoder, ctx: usize) -> Res<u32> {
        match self.slots.get_mut(ctx) {
            Some(slot) => Ok(decode_adaptive(dec, slot)),
            None => corrupt("model context out of range"),
        }
    }

    pub(super) fn halve_all(&mut self) {
        for s in self.slots.iter_mut() {
            *s = halve_pair(*s);
        }
    }
}

/// Adaptive binary model over three context values `< dim` (a sparse space: hashed unless
/// `dim^3` is tiny).
pub(super) struct BitModelSparse {
    dim: u64,
    dense: Option<BitModel>,
    keys: Vec<u64>,
    vals: Vec<u32>,
    len: usize,
}

const EMPTY_KEY: u64 = u64::MAX;

impl BitModelSparse {
    pub(super) fn new(dim: usize) -> Self {
        let dim64 = dim as u64;
        // Dense only while halving the whole table between bands stays cheap.
        if dim64 * dim64 * dim64 <= 1 << 12 {
            BitModelSparse { dim: dim64, dense: Some(BitModel::new((dim * dim * dim) as usize)), keys: Vec::new(), vals: Vec::new(), len: 0 }
        } else {
            BitModelSparse { dim: dim64, dense: None, keys: vec![EMPTY_KEY; 256], vals: vec![0; 256], len: 0 }
        }
    }

    #[inline]
    pub(super) fn decode(&mut self, dec: &mut ArithDecoder, a: u64, b: u64, c: u64) -> Res<u32> {
        if a >= self.dim || b >= self.dim || c >= self.dim {
            return corrupt("model context out of range");
        }
        let key = (a * self.dim + b) * self.dim + c;
        if let Some(d) = self.dense.as_mut() {
            return d.decode(dec, key as usize);
        }
        let i = self.slot(key);
        Ok(decode_adaptive(dec, &mut self.vals[i]))
    }

    fn slot(&mut self, key: u64) -> usize {
        if (self.len + 1) * 2 > self.keys.len() {
            self.grow();
        }
        let mask = self.keys.len() - 1;
        let mut i = (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize & mask;
        loop {
            let k = self.keys[i];
            if k == key {
                return i;
            }
            if k == EMPTY_KEY {
                self.keys[i] = key;
                self.vals[i] = FRESH;
                self.len += 1;
                return i;
            }
            i = (i + 1) & mask;
        }
    }

    fn grow(&mut self) {
        let cap = self.keys.len() * 2;
        let old_keys = std::mem::replace(&mut self.keys, vec![EMPTY_KEY; cap]);
        let old_vals = std::mem::take(&mut self.vals);
        self.vals = vec![0; self.keys.len()];
        self.len = 0;
        for (k, v) in old_keys.into_iter().zip(old_vals) {
            if k != EMPTY_KEY {
                let i = self.slot(k);
                self.vals[i] = v;
            }
        }
    }

    pub(super) fn halve_all(&mut self) {
        if let Some(d) = self.dense.as_mut() {
            d.halve_all();
            return;
        }
        for (k, v) in self.keys.iter().zip(self.vals.iter_mut()) {
            if *k != EMPTY_KEY {
                *v = halve_pair(*v);
            }
        }
    }
}

/// A decision with fixed probability 1/2 (flags in the stream).
#[inline]
pub(super) fn flag(dec: &mut ArithDecoder) -> u32 {
    dec.bit(1, 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_reciprocals_are_exact() {
        for d in 2..16384u32 {
            for x in [0u32, 1, d - 1, d, d + 1, 4095, 2 * d - 1, 2 * d] {
                if x < 4096 {
                    assert_eq!(((u64::from(x) * u64::from(RECIP_ESC[d as usize])) >> 32) as u32, x / d, "x={x} d={d}");
                }
            }
        }
        for x in 0..4096u32 {
            for d in [2u32, 3, 7, 255, 1000, 16383] {
                assert_eq!(((u64::from(x) * u64::from(RECIP_ESC[d as usize])) >> 32) as u32, x / d);
            }
        }
        let mut z: u64 = 0x2545_F491_4F6C_DD1D;
        for s in 1..4096u32 {
            for r in [1u32, s - 1, s, s + 1, 1 << 29, (1 << 31) - 1, 1 << 31] {
                assert_eq!(div_range(r, s), r / s, "r={r} s={s}");
            }
            for _ in 0..300 {
                z ^= z << 13;
                z ^= z >> 7;
                z ^= z << 17;
                let r = (z % (1 << 31)) as u32 + 1;
                assert_eq!(div_range(r, s), r / s, "r={r} s={s}");
            }
        }
    }

    #[test]
    fn reciprocal_division_is_exact() {
        let mut x: u64 = 0x1234_5678_9abc_def1;
        for s in 2..512u64 {
            for r in [1u64, 2, s - 1, s, s + 1, (1 << 29) + 1, (1 << 31) - 1, 1 << 31] {
                assert_eq!(((r as u128 * RECIP[s as usize] as u128) >> 40) as u64, r / s, "r={r} s={s}");
            }
            for _ in 0..2000 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let r = (x % (1 << 31)) + 1;
                assert_eq!(((r as u128 * RECIP[s as usize] as u128) >> 40) as u64, r / s, "r={r} s={s}");
            }
        }
    }
}

