//! Shared constants, unaligned little-endian readers, match counting and sequence emission.

pub(crate) const MINMATCH: usize = 4;
pub(crate) const LASTLITERALS: usize = 5;
pub(crate) const MFLIMIT: usize = 12;
/// `LZ4_minLength`: inputs shorter than this are emitted as a single literal run.
pub(crate) const MIN_LENGTH: usize = MFLIMIT + 1;
pub(crate) const MAX_DISTANCE: usize = 65_535;
pub(crate) const RUN_MASK: usize = 15;
pub(crate) const ML_MASK: usize = 15;
/// `LZ4_MAX_INPUT_SIZE`
pub(crate) const MAX_INPUT_SIZE: usize = 0x7E00_0000;

/// `LZ4_compressBound()`
#[inline]
pub fn compress_bound(n: usize) -> usize {
    if n > MAX_INPUT_SIZE { 0 } else { n + n / 255 + 16 }
}

// Positions are always < 2^31 (inputs are capped at `MAX_INPUT_SIZE`), so the readers
// narrow them through `u32`: LLVM then knows `i + 8` cannot overflow and keeps a single
// bounds comparison per read.

#[inline(always)]
pub(crate) fn r16(s: &[u8], i: usize) -> u16 {
    let i = i as u32 as usize;
    let b: &[u8; 2] = s[i..i + 2].try_into().unwrap();
    u16::from_le_bytes(*b)
}

#[inline(always)]
pub(crate) fn r32(s: &[u8], i: usize) -> u32 {
    let i = i as u32 as usize;
    let b: &[u8; 4] = s[i..i + 4].try_into().unwrap();
    u32::from_le_bytes(*b)
}

#[inline(always)]
pub(crate) fn r64(s: &[u8], i: usize) -> u64 {
    let i = i as u32 as usize;
    let b: &[u8; 8] = s[i..i + 8].try_into().unwrap();
    u64::from_le_bytes(*b)
}

/// `LZ4_count()`: length of the common prefix of `s[p_in..]` and `s[p_match..]`, never letting
/// `p_in` reach `limit`. Requires `p_match < p_in` (always the case for LZ matches).
#[inline(always)]
pub(crate) fn count(s: &[u8], p_in: usize, p_match: usize, limit: usize) -> usize {
    let mut i = p_in;
    let mut m = p_match;
    // `limit <= s.len()` always; reading 8 bytes at `m` is safe because `m < i`.
    let s = &s[..limit.min(s.len())];
    while i + 8 <= s.len() {
        let d = r64(s, m) ^ r64(s, i);
        if d != 0 {
            return i - p_in + (d.trailing_zeros() >> 3) as usize;
        }
        i += 8;
        m += 8;
    }
    while i < s.len() && s[m] == s[i] {
        i += 1;
        m += 1;
    }
    i - p_in
}

/// Length of the common suffix of two equal-length slices.
#[inline(always)]
pub(crate) fn back_len(a: &[u8], b: &[u8]) -> usize {
    a.iter().rev().zip(b.iter().rev()).take_while(|(x, y)| x == y).count()
}

/// Output cursor over a pre-sized buffer. Callers guarantee `SLACK` spare bytes past the
/// largest possible output, so literal copies can write whole 16-byte chunks.
pub(crate) struct Sink<'a> {
    pub d: &'a mut [u8],
    pub op: usize,
}

/// Spare bytes every destination buffer carries past its bound.
pub(crate) const SLACK: usize = 64;

impl Sink<'_> {
    #[inline(always)]
    pub(crate) fn byte(&mut self, b: u8) {
        self.d[self.op] = b;
        self.op += 1;
    }

    #[inline(always)]
    pub(crate) fn le16(&mut self, v: u16) {
        let op = self.op as u32 as usize;
        self.d[op..op + 2].copy_from_slice(&v.to_le_bytes());
        self.op += 2;
    }

    /// LZ4 length continuation (`len` already reduced by 15): `255* rest`.
    #[inline(always)]
    pub(crate) fn len_ext(&mut self, len: usize) {
        if len >= 255 {
            let n = len / 255;
            self.d[self.op..self.op + n].fill(255);
            self.op += n;
            self.byte((len - n * 255) as u8);
        } else {
            self.byte(len as u8);
        }
    }

    /// Copy `src[a..b]`; short runs are copied as one fixed 16-byte chunk (wild copy).
    #[inline(always)]
    pub(crate) fn lits(&mut self, src: &[u8], a: usize, b: usize) {
        let n = b - a;
        let a32 = a as u32 as usize;
        let op = self.op as u32 as usize;
        if n <= 16 && a32 + 16 <= src.len() {
            let chunk: &[u8; 16] = src[a32..a32 + 16].try_into().unwrap();
            self.d[op..op + 16].copy_from_slice(chunk);
        } else {
            self.d[self.op..self.op + n].copy_from_slice(&src[a..b]);
        }
        self.op += n;
    }

    /// `n < 16` literals from `src[a..]` (one 16-byte window copy when possible).
    #[inline(always)]
    pub(crate) fn short_lits(&mut self, src: &[u8], a: usize, n: usize) {
        let a32 = a as u32 as usize;
        let op = self.op as u32 as usize;
        if a32 + 16 <= src.len() && op + 16 <= self.d.len() {
            let w: &mut [u8; 16] = (&mut self.d[op..op + 16]).try_into().unwrap();
            let chunk: &[u8; 16] = src[a32..a32 + 16].try_into().unwrap();
            *w = *chunk;
        } else {
            self.d[op..op + n].copy_from_slice(&src[a32..a32 + n]);
        }
        self.op = op + n;
    }

    /// Final literal run.
    #[inline]
    pub(crate) fn last_literals(&mut self, src: &[u8], a: usize, b: usize) {
        let n = b - a;
        if n >= RUN_MASK {
            self.byte((RUN_MASK << 4) as u8);
            self.len_ext(n - RUN_MASK);
        } else {
            self.byte((n << 4) as u8);
        }
        self.lits(src, a, b);
    }

    /// One full sequence: literals `src[anchor..ip]`, then a match of `ml >= 4` at `off`.
    #[inline(always)]
    pub(crate) fn sequence(&mut self, src: &[u8], anchor: usize, ip: usize, off: usize, ml: usize) {
        let ll = ip - anchor;
        let mc = ml - MINMATCH;
        let a = anchor as u32 as usize;
        let op = self.op as u32 as usize;
        if ll < RUN_MASK && mc < ML_MASK && a + 16 <= src.len() && op + 32 <= self.d.len() {
            // Common case: everything lands in one 32-byte window (single bounds check).
            let w: &mut [u8; 32] = (&mut self.d[op..op + 32]).try_into().unwrap();
            let chunk: &[u8; 16] = src[a..a + 16].try_into().unwrap();
            w[0] = ((ll as u8) << 4) | mc as u8;
            w[1..17].copy_from_slice(chunk);
            let o = (off as u16).to_le_bytes();
            w[1 + ll] = o[0];
            w[2 + ll] = o[1];
            self.op = op + ll + 3;
            return;
        }
        self.byte(((ll.min(RUN_MASK) as u8) << 4) | (mc.min(ML_MASK) as u8));
        if ll >= RUN_MASK {
            self.len_ext(ll - RUN_MASK);
        }
        self.lits(src, anchor, ip);
        self.le16(off as u16);
        if mc >= ML_MASK {
            self.len_ext(mc - ML_MASK);
        }
    }
}
