//! `LZ4_compress_generic()` (the "fast" compressor behind `LZ4_compress_fast*`).
//!
//! Only the single-contiguous-segment cases XTool/LZ4F can reach are implemented: a fresh
//! one-shot compression (`byU16` below 64 KiB + 11, `byU32` above) and the
//! `LZ4_compress_fast_continue()` prefix mode over consecutive blocks of one buffer. In all of
//! those, table indexes are absolute positions in `src` and the catch-up low limit is `src[0]`.

use super::common::*;

pub(crate) const HASHLOG: u32 = 12;
/// `LZ4_64Klimit`: one-shot inputs below this use the 16-bit table.
pub(crate) const LIMIT_64K: usize = 65_536 + MFLIMIT - 1;

/// How the output-limit pre-checks are phrased; they only matter when the destination
/// capacity is smaller than `LZ4_compressBound()` (`limitedOutput`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum MatchCheck {
    /// `op + 1 + LASTLITERALS + (matchCode >> 8) > olimit` (<= v1.9.1)
    Shift8,
    /// `op + 1 + LASTLITERALS + (matchCode + 240) / 255 > olimit` (>= v1.9.2)
    Div255,
}

/// Hash-table flavour (`tableType_t`).
pub(crate) trait Table {
    fn hash(src: &[u8], p: usize) -> usize;
    /// Hash from the 8 little-endian bytes at the position.
    fn hash_seq(seq: u64) -> usize;
    /// Candidate stored at `h`, if it passes the table's validity/distance check for `cur`.
    fn cand(&self, h: usize, cur: usize) -> Option<usize>;
    fn put(&mut self, h: usize, p: usize);
}

/// `byU32` on a 64-bit build: 5-byte hash, 4096 x u32 positions.
pub(crate) struct TableU32(pub Box<[u32; 1 << HASHLOG]>);
/// `byU16`: 4-byte hash, 8192 x u16 positions (inputs < 64 KiB + 11 only).
pub(crate) struct TableU16(pub Box<[u16; 1 << (HASHLOG + 1)]>);
impl TableU32 {
    pub(crate) fn new() -> Self {
        TableU32(vec![0u32; 1 << HASHLOG].into_boxed_slice().try_into().unwrap())
    }
}
impl TableU16 {
    pub(crate) fn new() -> Self {
        TableU16(vec![0u16; 1 << (HASHLOG + 1)].into_boxed_slice().try_into().unwrap())
    }
}
impl Table for TableU32 {
    #[inline(always)]
    fn hash(src: &[u8], p: usize) -> usize {
        Self::hash_seq(r64(src, p))
    }
    #[inline(always)]
    fn hash_seq(seq: u64) -> usize {
        // LZ4_hash5: ((sequence << 24) * prime5bytes) >> (64 - hashLog)
        ((seq << 24).wrapping_mul(889_523_592_379) >> (64 - HASHLOG)) as usize
    }
    #[inline(always)]
    fn cand(&self, h: usize, cur: usize) -> Option<usize> {
        let m = self.0[h & ((1 << HASHLOG) - 1)] as usize;
        if m + MAX_DISTANCE < cur { None } else { Some(m) }
    }
    #[inline(always)]
    fn put(&mut self, h: usize, p: usize) {
        self.0[h & ((1 << HASHLOG) - 1)] = p as u32;
    }
}

impl Table for TableU16 {
    #[inline(always)]
    fn hash(src: &[u8], p: usize) -> usize {
        Self::hash_seq(r32(src, p) as u64)
    }
    #[inline(always)]
    fn hash_seq(seq: u64) -> usize {
        ((seq as u32).wrapping_mul(2_654_435_761) >> (32 - (HASHLOG + 1))) as usize
    }
    #[inline(always)]
    fn cand(&self, h: usize, _cur: usize) -> Option<usize> {
        Some(self.0[h & ((1 << (HASHLOG + 1)) - 1)] as usize)
    }
    #[inline(always)]
    fn put(&mut self, h: usize, p: usize) {
        self.0[h & ((1 << (HASHLOG + 1)) - 1)] = p as u16;
    }
}

/// Output limit of one `LZ4_compress_generic()` call.
#[derive(Clone, Copy)]
pub(crate) struct Limit {
    /// `None` = `notLimited`; `Some(cap)` = `limitedOutput` with `maxOutputSize == cap`.
    pub cap: Option<usize>,
    pub check: MatchCheck,
}

/// Compress `src[s..e]` as one LZ4 block appended to `out`, using/updating `t`.
/// Returns `false` when the `limitedOutput` checks fail (the C code returns 0); `out` then
/// holds garbage past its original length, which the caller truncates.
#[inline(always)]
pub(crate) fn compress_block<T: Table>(
    t: &mut T,
    src: &[u8],
    s: usize,
    e: usize,
    accel: u32,
    limit: Limit,
    dst: &mut [u8],
    op: usize,
) -> Option<usize> {
    let mut out = Sink { d: dst, op };
    let ok = match limit.cap {
        None => compress_block_impl::<T, false>(t, src, s, e, accel, usize::MAX, limit.check, &mut out),
        Some(cap) => {
            let olimit = op.saturating_add(cap);
            compress_block_impl::<T, true>(t, src, s, e, accel, olimit, limit.check, &mut out)
        }
    };
    if ok { Some(out.op) } else { None }
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn compress_block_impl<T: Table, const LIMITED: bool>(
    t: &mut T,
    src: &[u8],
    s: usize,
    e: usize,
    accel: u32,
    olimit: usize,
    check: MatchCheck,
    out: &mut Sink,
) -> bool {
    // Shrinking the slice to the block end lets LLVM drop most bounds checks below.
    let src = &src[..e];
    let mut anchor = s;
    'main: {
        if e - s < MIN_LENGTH {
            break 'main;
        }
        let mflimit_p1 = e - MFLIMIT + 1;
        let matchlimit = e - LASTLITERALS;
        let hsrc = &src[..mflimit_p1 + 8];
        let mut ip = s;
        t.put(T::hash(src, ip), ip);
        ip += 1;
        let mut fwd_seq = r64(src, ip);
        let mut fwd_h = T::hash_seq(fwd_seq);

        loop {
            // Find a match.
            let mut m;
            {
                let mut fwd_ip = ip;
                let mut step: u32 = 1;
                let mut search_nb: u32 = accel << 6;
                loop {
                    let h = fwd_h;
                    let cur = fwd_ip;
                    // The 8 bytes hashed at `cur` also hold its first 4 bytes.
                    let cur_seq = fwd_seq as u32;
                    let mi = t.cand(h, cur);
                    fwd_ip += step as usize;
                    step = search_nb >> 6;
                    search_nb = search_nb.wrapping_add(1);
                    if fwd_ip > mflimit_p1 {
                        break 'main;
                    }
                    // `fwd_ip <= mflimit_p1` here, so this read is provably inside `hsrc`.
                    fwd_seq = u64::from_le_bytes(hsrc[fwd_ip..fwd_ip + 8].try_into().unwrap());
                    fwd_h = T::hash_seq(fwd_seq);
                    t.put(h, cur);
                    if let Some(mi) = mi
                        && r32(src, mi) == cur_seq
                    {
                        ip = cur;
                        m = mi;
                        break;
                    }
                }
            }
            // Catch up.
            if m > 0 && ip > anchor && src[ip - 1] == src[m - 1] {
                let maxb = (ip - anchor).min(m);
                let b = back_len(&src[ip - maxb..ip], &src[m - maxb..m]);
                ip -= b;
                m -= b;
            }
            // Encode literals.
            let lit = ip - anchor;
            let mut token = out.op;
            out.op += 1;
            if LIMITED && out.op + lit + (2 + 1 + LASTLITERALS) + lit / 255 > olimit {
                std::hint::cold_path();
                return false;
            }
            let mut tok: u8;
            if lit >= RUN_MASK {
                tok = (RUN_MASK << 4) as u8;
                out.len_ext(lit - RUN_MASK);
                out.lits(src, anchor, ip);
            } else {
                tok = (lit << 4) as u8;
                out.short_lits(src, anchor, lit);
            }

            // Encode the match, then try the next position directly.
            loop {
                out.le16((ip - m) as u16);
                let mc = count(src, ip + MINMATCH, m + MINMATCH, matchlimit);
                ip += MINMATCH + mc;
                if LIMITED {
                    let extra = match check {
                        MatchCheck::Shift8 => mc >> 8,
                        MatchCheck::Div255 => (mc + 240) / 255,
                    };
                    if out.op + (1 + LASTLITERALS) + extra > olimit {
                        std::hint::cold_path();
                return false;
                    }
                }
                if mc >= ML_MASK {
                    tok += ML_MASK as u8;
                    out.len_ext(mc - ML_MASK);
                } else {
                    tok += mc as u8;
                }
                out.d[token] = tok;
                anchor = ip;
                if ip >= mflimit_p1 {
                    break 'main;
                }
                // One 8-byte load at ip-2 serves both hashes (hash5 only uses 5 bytes) and the
                // 4-byte compare at ip.
                let w = r64(src, ip - 2);
                t.put(T::hash_seq(w), ip - 2);
                let wip = w >> 16;
                let h = T::hash_seq(wip);
                let mi = t.cand(h, ip);
                t.put(h, ip);
                if let Some(mi) = mi
                    && r32(src, mi) == wip as u32
                {
                    token = out.op;
                    out.op += 1;
                    tok = 0;
                    m = mi;
                    continue;
                }
                break;
            }
            ip += 1;
            fwd_seq = r64(src, ip);
            fwd_h = T::hash_seq(fwd_seq);
        }
    }
    // Last literals.
    let last = e - anchor;
    if LIMITED && out.op + last + 1 + (last + 255 - RUN_MASK) / 255 > olimit {
        return false;
    }
    out.last_literals(src, anchor, e);
    true
}
