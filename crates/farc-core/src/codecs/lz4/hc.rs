//! LZ4HC: hash-chain parser (levels 1..9) and optimal parser (levels 10..12).
//!
//! As with the fast compressor, only single-segment use is modelled (one-shot, `_continue`
//! over consecutive blocks of one buffer, LZ4F blocks). Indexes follow liblz4: a fresh
//! context starts at index `64 KiB`, so `idx = pos + OFF`.

use super::common::*;

pub(crate) const HASH_LOG: u32 = 15;
const HASH_SIZE: usize = 1 << HASH_LOG;
const MAXD: usize = 1 << 16;
pub(crate) const OFF: u32 = 65_536;
const OPTIMAL_ML: i32 = (ML_MASK as i32 - 1) + MINMATCH as i32;
pub(crate) const OPT_NUM: usize = 1 << 12;
const TRAILING_LITERALS: usize = 3;

#[inline(always)]
fn hash_hc(v: u32) -> usize {
    (v.wrapping_mul(2_654_435_761) >> (32 - HASH_LOG)) as usize
}

/// Per-release behaviour switches of the HC match finder / parsers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct HcFlavor {
    /// Output-limit checks use `length >> 8` (<= 1.8.3) instead of `length / 255`.
    pub limit_shift8: bool,
    /// v1.9.2+: chain-swap scan skips ahead (`step = accel++ >> 4`), and pattern-analysis
    /// candidates must lie above `lowestMatchIndex` (instead of `dictLimit`).
    pub v192: bool,
}

/// Search parameters of one compression level (`cParams_t`).
#[derive(Clone, Copy, Debug)]
pub(crate) enum Strategy {
    /// v1.10 `lz4mid` (levels 1-2): two direct-mapped tables (4-byte and 8-byte hashes).
    Mid,
    HashChain { nb_searches: i32 },
    Optimal { nb_searches: i32, target_len: usize, full_update: bool },
}

/// Level table (`clTable`); `mid` selects the v1.10+ `lz4mid` strategy for levels 1-2.
pub(crate) fn level_params(level: i32, mid: bool) -> Strategy {
    let l = if level < 1 { 9 } else { level.min(12) };
    match l {
        1 | 2 if mid => Strategy::Mid,
        1 | 2 => Strategy::HashChain { nb_searches: 2 },
        3..=9 => Strategy::HashChain { nb_searches: 1 << (l - 1) },
        10 => Strategy::Optimal { nb_searches: 96, target_len: 64, full_update: false },
        11 => Strategy::Optimal { nb_searches: 512, target_len: 128, full_update: false },
        _ => Strategy::Optimal { nb_searches: 16384, target_len: OPT_NUM, full_update: true },
    }
}

#[derive(Clone, Copy, Default)]
struct OptNode {
    price: i32,
    off: i32,
    mlen: i32,
    litlen: i32,
}

/// Reusable LZ4HC state (hash + chain tables, optimal-parser scratch).
pub struct HcCtx {
    hash: Box<[u32; HASH_SIZE]>,
    chain: Box<[u16; MAXD]>,
    opt: Vec<OptNode>,
    next_to_update: u32,
    /// `lowLimit == dictLimit` (single segment): index of `src[0]`.
    low_limit: u32,
}

impl Default for HcCtx {
    fn default() -> Self {
        Self::new()
    }
}

impl HcCtx {
    pub fn new() -> Self {
        HcCtx {
            hash: vec![0u32; HASH_SIZE].into_boxed_slice().try_into().unwrap(),
            chain: vec![0xFFFFu16; MAXD].into_boxed_slice().try_into().unwrap(),
            opt: vec![OptNode::default(); OPT_NUM + TRAILING_LITERALS],
            next_to_update: OFF,
            low_limit: OFF,
        }
    }

    /// `LZ4HC_clearTables` + `LZ4HC_init` with `startingOffset == 64 KiB`.
    pub(crate) fn reset(&mut self) {
        self.hash.fill(0);
        self.chain.fill(0xFFFF);
        self.next_to_update = OFF;
        self.low_limit = OFF;
    }

    /// `LZ4HC_Insert`: update chains up to `ip` (excluded).
    #[inline(always)]
    fn insert(&mut self, src: &[u8], ip: usize) {
        let target = ip as u32 + OFF;
        if self.next_to_update < target {
            insert_range(&mut self.hash, &mut self.chain, src, self.next_to_update, target);
        }
        self.next_to_update = target;
    }

    #[inline(always)]
    fn delta(&self, idx: u32) -> u32 {
        self.chain[(idx & 0xFFFF) as usize] as u32
    }

    /// `LZ4HC_InsertAndGetWiderMatch` (v1.8.2 .. v1.9.x semantics).
    /// Returns `(longest, matchpos, startpos)`; positions are only meaningful when
    /// `longest` grew beyond the initial value.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn wider_match<const PA: bool, const CS: bool, const V192: bool>(
        &mut self,
        src: &[u8],
        ip: usize,
        i_low: usize,
        i_high: usize,
        mut longest: i32,
        max_attempts: i32,
    ) -> (i32, usize, usize) {
        let ip_idx = ip as u32 + OFF;
        let lowest = if self.low_limit + 65_536 > ip_idx { self.low_limit } else { ip_idx - MAX_DISTANCE as u32 };
        let look_back = ip - i_low;
        let mut nb = max_attempts;
        let mut chain_pos: u32 = 0;
        let pattern = r32(src, ip);
        let mut repeat: u8 = 0; // 0 untested, 1 not, 2 confirmed
        let mut src_pat_len = 0usize;
        let mut mpos = 0usize;
        let mut spos = ip;

        self.insert(src, ip);
        let mut mi = self.hash[hash_hc(pattern)];

        // `matchPtr - lookBackLength + longest - 1` == `mp + moff`
        let mut moff = longest as usize - 1 - look_back;
        let mut ip16 = r16(src, i_low + longest as usize - 1);
        loop {
            // Hot path: skip candidates that fail the 2+4-byte prefilter.
            let pass;
            (mi, nb, pass) = scan::<PA>(&self.chain, src, mi, lowest, nb, chain_pos, moff, ip16, pattern);
            if pass == 0 {
                break;
            }
            let mut ml: i32 = 0;
            let mp = (mi - OFF) as usize;
            if pass == 1 {
                let back = if look_back != 0 { count_back(src, ip, mp, i_low, 0) } else { 0 };
                ml = (MINMATCH + count(src, ip + MINMATCH, mp + MINMATCH, i_high) + back) as i32;
                if ml > longest {
                    longest = ml;
                    mpos = mp - back;
                    spos = ip - back;
                    moff = longest as usize - 1 - look_back;
                    ip16 = r16(src, i_low + longest as usize - 1);
                }
            }

            if CS && ml == longest && mi + longest as u32 <= ip_idx {
                let mut dist_to_next: u32 = 1;
                if V192 {
                    let end = longest as u32 - MINMATCH as u32 + 1;
                    let mut pos = 0u32;
                    let mut accel = 1u32 << 4;
                    while pos < end {
                        let cd = self.delta(mi + pos);
                        let step = accel >> 4;
                        accel += 1;
                        if cd > dist_to_next {
                            dist_to_next = cd;
                            chain_pos = pos;
                            accel = 1 << 4;
                        }
                        pos += step;
                    }
                } else {
                    for pos in 0..=(longest as u32 - MINMATCH as u32) {
                        let cd = self.delta(mi + pos);
                        if cd > dist_to_next {
                            dist_to_next = cd;
                            chain_pos = pos;
                        }
                    }
                }
                if dist_to_next > 1 {
                    if dist_to_next > mi {
                        break;
                    }
                    mi -= dist_to_next;
                    continue;
                }
            }

            if PA {
                let dist_next = self.delta(mi);
                if dist_next == 1 && chain_pos == 0 {
                    let cand = mi - 1;
                    if repeat == 0 {
                        if (pattern & 0xFFFF) == (pattern >> 16) && (pattern & 0xFF) == (pattern >> 24) {
                            repeat = 2;
                            src_pat_len = count_byte(src, ip + 4, i_high, pattern as u8) + 4;
                        } else {
                            repeat = 1;
                        }
                    }
                    if repeat == 2 && cand >= if V192 { lowest } else { self.low_limit } {
                        let cp = (cand - OFF) as usize;
                        if r32(src, cp) == pattern {
                            let fwd = count_byte(src, cp + 4, i_high, pattern as u8) + 4;
                            let low_ptr = ip.saturating_sub(MAX_DISTANCE);
                            let back_len = rcount_byte(src, cp, low_ptr, pattern as u8);
                            let seg = back_len + fwd;
                            if seg >= src_pat_len && fwd <= src_pat_len {
                                mi = cand + fwd as u32 - src_pat_len as u32;
                            } else {
                                mi = cand - back_len as u32;
                                if look_back == 0 {
                                    let max_ml = seg.min(src_pat_len);
                                    if (longest as usize) < max_ml {
                                        let mp = (mi - OFF) as usize;
                                        if ip - mp > MAX_DISTANCE {
                                            break;
                                        }
                                        longest = max_ml as i32;
                                        mpos = mp;
                                        spos = ip;
                                        moff = longest as usize - 1;
                                        ip16 = r16(src, i_low + longest as usize - 1);
                                    }
                                    let d = self.delta(mi);
                                    if d > mi {
                                        break;
                                    }
                                    mi -= d;
                                }
                            }
                            continue;
                        }
                    }
                }
            }

            mi -= self.delta(mi + chain_pos);
        }
        (longest, mpos, spos)
    }
}

#[inline(always)]
fn insert_range(hash: &mut [u32; HASH_SIZE], chain: &mut [u16; MAXD], src: &[u8], from: u32, to: u32) {
    // All positions read 4 bytes below `to - OFF + 4 <= src.len()`.
    let src = &src[..(to - OFF) as usize + 3];
    for idx in from..to {
        let p = (idx - OFF) as usize;
        let h = hash_hc(r32(src, p));
        let delta = (idx - hash[h]).min(MAX_DISTANCE as u32);
        chain[(idx & 0xFFFF) as usize] = delta as u16;
        hash[h] = idx;
    }
}

/// Chain walk until a candidate passes the prefilter (1), triggers pattern analysis (2), or
/// the search ends (0). `nb` is decremented for the returned candidate.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn scan<const PA: bool>(
    chain: &[u16; MAXD],
    src: &[u8],
    mut mi: u32,
    lowest: u32,
    mut nb: i32,
    chain_pos: u32,
    moff: usize,
    ip16: u16,
    pattern: u32,
) -> (u32, i32, u8) {
    if moff <= 6 {
        // Both prefilter reads fall inside one 8-byte load at the candidate.
        let sh = (moff * 8) as u32;
        while mi >= lowest && nb > 0 {
            nb -= 1;
            let w = r64(src, (mi - OFF) as usize);
            if (((w >> sh) as u16 ^ ip16) as u32 | (w as u32 ^ pattern)) == 0 {
                return (mi, nb, 1);
            }
            if PA && chain_pos == 0 && chain[(mi & 0xFFFF) as usize] == 1 {
                return (mi, nb, 2);
            }
            mi -= chain[((mi + chain_pos) & 0xFFFF) as usize] as u32;
        }
        return (mi, nb, 0);
    }
    while mi >= lowest && nb > 0 {
        nb -= 1;
        let mp = (mi - OFF) as usize;
        if ip16 == r16(src, mp + moff) && r32(src, mp) == pattern {
            return (mi, nb, 1);
        }
        if PA && chain_pos == 0 && chain[(mi & 0xFFFF) as usize] == 1 {
            return (mi, nb, 2);
        }
        mi -= chain[((mi + chain_pos) & 0xFFFF) as usize] as u32;
    }
    (mi, nb, 0)
}

/// `LZ4HC_countBack`: number of equal bytes before `ip`/`m` (as a positive count).
#[inline(always)]
fn count_back(src: &[u8], ip: usize, m: usize, i_min: usize, m_min: usize) -> usize {
    let max = (ip - i_min).min(m - m_min);
    back_len(&src[ip - max..ip], &src[m - max..m])
}

/// `LZ4HC_countPattern` for a single-byte pattern: run length of `byte` from `p` up to `end`.
#[inline(always)]
fn count_byte(src: &[u8], p: usize, end: usize, byte: u8) -> usize {
    let pat = u64::from_ne_bytes([byte; 8]);
    let mut i = p;
    while i + 8 <= end {
        let d = r64(src, i) ^ pat;
        if d != 0 {
            return i - p + (d.trailing_zeros() >> 3) as usize;
        }
        i += 8;
    }
    while i < end && src[i] == byte {
        i += 1;
    }
    i - p
}

/// `LZ4HC_reverseCountPattern` for a single-byte pattern: run of `byte` before `p`, down to `low`.
#[inline(always)]
fn rcount_byte(src: &[u8], p: usize, low: usize, byte: u8) -> usize {
    let pat = u64::from_ne_bytes([byte; 8]);
    let mut i = p;
    while i >= low + 8 && r64(src, i - 8) == pat {
        i -= 8;
    }
    while i > low && src[i - 1] == byte {
        i -= 1;
    }
    p - i
}

/// Output-limited sequence writer for HC (`LZ4HC_encodeSequence`).
struct HcOut {
    olimit: usize,
    limited: bool,
    shift8: bool,
}

impl HcOut {
    /// Returns `false` on (pre-checked) overflow.
    #[inline(always)]
    fn seq(&self, out: &mut Sink, src: &[u8], anchor: usize, ip: usize, ml: usize, mpos: usize) -> bool {
        let ll = ip - anchor;
        if self.limited {
            let ext = if self.shift8 { ll >> 8 } else { ll / 255 };
            if out.op + 1 + ext + ll + (2 + 1 + LASTLITERALS) > self.olimit {
                std::hint::cold_path();
                return false;
            }
            let mc = ml - MINMATCH;
            let ext = if self.shift8 { mc >> 8 } else { mc / 255 };
            // After token + literal-length bytes + literals + offset.
            let ll_bytes = if ll >= RUN_MASK { (ll - RUN_MASK) / 255 + 1 } else { 0 };
            if out.op + 1 + ll_bytes + ll + 2 + ext + (1 + LASTLITERALS) > self.olimit {
                std::hint::cold_path();
                return false;
            }
        }
        out.sequence(src, anchor, ip, ip - mpos, ml);
        true
    }

    #[inline(always)]
    fn last(&self, out: &mut Sink, src: &[u8], anchor: usize, end: usize) -> bool {
        let run = end - anchor;
        if self.limited {
            let lit_len = (run + 255 - RUN_MASK) / 255;
            if out.op + 1 + lit_len + run > self.olimit {
                std::hint::cold_path();
                return false;
            }
        }
        out.last_literals(src, anchor, end);
        true
    }
}

/// Compress `src[s..e]` (one `LZ4_compress_HC*` / `_continue` call) appending to `out`.
/// `cap`: `Some(dstCapacity)` when the call runs in `limitedOutput` mode.
/// Returns `false` when liblz4 would return 0.
pub(crate) fn compress_block(
    ctx: &mut HcCtx,
    src: &[u8],
    s: usize,
    e: usize,
    strat: Strategy,
    cap: Option<usize>,
    flavor: HcFlavor,
    dst: &mut [u8],
    op: usize,
) -> Option<usize> {
    let mut sink = Sink { d: dst, op };
    let out = &mut sink;
    let w = HcOut {
        olimit: match cap {
            Some(c) => op.saturating_add(c),
            None => usize::MAX,
        },
        limited: cap.is_some(),
        shift8: flavor.limit_shift8,
    };
    let ok = match strat {
        Strategy::Mid => mid(ctx, src, s, e, &w, out),
        Strategy::HashChain { nb_searches } => {
            match (nb_searches > 128, flavor.v192) {
                (true, false) => hash_chain::<true, false>(ctx, src, s, e, nb_searches, &w, out),
                (true, true) => hash_chain::<true, true>(ctx, src, s, e, nb_searches, &w, out),
                (false, _) => hash_chain::<false, false>(ctx, src, s, e, nb_searches, &w, out),
            }
        }
        Strategy::Optimal { nb_searches, target_len, full_update } => {
            match (full_update, flavor.v192) {
                (true, false) => optimal::<true, false>(ctx, src, s, e, nb_searches, target_len, &w, out),
                (false, false) => optimal::<false, false>(ctx, src, s, e, nb_searches, target_len, &w, out),
                (true, true) => optimal::<true, true>(ctx, src, s, e, nb_searches, target_len, &w, out),
                (false, true) => optimal::<false, true>(ctx, src, s, e, nb_searches, target_len, &w, out),
            }
        }
    };
    if ok { Some(sink.op) } else { None }
}

/// `LZ4HC_compress_hashChain`
fn hash_chain<const PA: bool, const V192: bool>(
    ctx: &mut HcCtx,
    src: &[u8],
    s: usize,
    e: usize,
    max_attempts: i32,
    w: &HcOut,
    out: &mut Sink,
) -> bool {
    let mut ip = s;
    let mut anchor = s;
    if e - s >= MIN_LENGTH {
        let mflimit = e - MFLIMIT;
        let matchlimit = e - LASTLITERALS;
        'outer: while ip <= mflimit {
            let (ml0_, mref, _) = ctx.wider_match::<PA, false, V192>(src, ip, ip, matchlimit, MINMATCH as i32 - 1, max_attempts);
            if ml0_ < MINMATCH as i32 {
                ip += 1;
                continue;
            }
            let mut ml = ml0_;
            let mut rf = mref;
            let mut start0 = ip;
            let mut ref0 = rf;
            let mut ml0 = ml;
            let (mut ml2, mut start2, mut ref2);
            let (mut ml3, mut start3, mut ref3);
            start2 = 0;
            ref2 = 0;
            'search2: loop {
                if ip + ml as usize <= mflimit {
                    let r = ctx.wider_match::<PA, false, V192>(src, ip + ml as usize - 2, ip, matchlimit, ml, max_attempts);
                    ml2 = r.0;
                    if ml2 > ml {
                        ref2 = r.1;
                        start2 = r.2;
                    }
                } else {
                    ml2 = ml;
                }
                if ml2 == ml {
                    if !w.seq(out, src, anchor, ip, ml as usize, rf) {
                        std::hint::cold_path();
                return false;
                    }
                    ip += ml as usize;
                    anchor = ip;
                    continue 'outer;
                }
                if start0 < ip && start2 < ip + ml0 as usize {
                    ip = start0;
                    rf = ref0;
                    ml = ml0;
                }
                if start2 - ip < 3 {
                    ml = ml2;
                    ip = start2;
                    rf = ref2;
                    continue 'search2;
                }
                'search3: loop {
                    if ((start2 - ip) as i32) < OPTIMAL_ML {
                        let mut new_ml = ml.min(OPTIMAL_ML);
                        if ip as isize + new_ml as isize > start2 as isize + ml2 as isize - MINMATCH as isize {
                            new_ml = (start2 - ip) as i32 + ml2 - MINMATCH as i32;
                        }
                        let correction = new_ml - (start2 - ip) as i32;
                        if correction > 0 {
                            start2 += correction as usize;
                            ref2 += correction as usize;
                            ml2 -= correction;
                        }
                    }
                    if start2 + ml2 as usize <= mflimit {
                        let r = ctx.wider_match::<PA, false, V192>(src, start2 + ml2 as usize - 3, start2, matchlimit, ml2, max_attempts);
                        ml3 = r.0;
                        ref3 = r.1;
                        start3 = r.2;
                    } else {
                        ml3 = ml2;
                        ref3 = 0;
                        start3 = 0;
                    }
                    if ml3 == ml2 {
                        if start2 < ip + ml as usize {
                            ml = (start2 - ip) as i32;
                        }
                        if !w.seq(out, src, anchor, ip, ml as usize, rf) {
                            std::hint::cold_path();
                return false;
                        }
                        ip += ml as usize;
                        anchor = ip;
                        ip = start2;
                        if !w.seq(out, src, anchor, ip, ml2 as usize, ref2) {
                            std::hint::cold_path();
                return false;
                        }
                        ip += ml2 as usize;
                        anchor = ip;
                        continue 'outer;
                    }
                    if start3 < ip + ml as usize + 3 {
                        if start3 >= ip + ml as usize {
                            if start2 < ip + ml as usize {
                                let correction = (ip + ml as usize - start2) as i32;
                                start2 += correction as usize;
                                ref2 += correction as usize;
                                ml2 -= correction;
                                if ml2 < MINMATCH as i32 {
                                    start2 = start3;
                                    ref2 = ref3;
                                    ml2 = ml3;
                                }
                            }
                            if !w.seq(out, src, anchor, ip, ml as usize, rf) {
                                std::hint::cold_path();
                return false;
                            }
                            ip += ml as usize;
                            anchor = ip;
                            ip = start3;
                            rf = ref3;
                            ml = ml3;
                            start0 = start2;
                            ref0 = ref2;
                            ml0 = ml2;
                            continue 'search2;
                        }
                        start2 = start3;
                        ref2 = ref3;
                        ml2 = ml3;
                        continue 'search3;
                    }
                    if start2 < ip + ml as usize {
                        if ((start2 - ip) as i32) < OPTIMAL_ML {
                            if ml > OPTIMAL_ML {
                                ml = OPTIMAL_ML;
                            }
                            if ip as isize + ml as isize > start2 as isize + ml2 as isize - MINMATCH as isize {
                                ml = (start2 - ip) as i32 + ml2 - MINMATCH as i32;
                            }
                            let correction = ml - (start2 - ip) as i32;
                            if correction > 0 {
                                start2 += correction as usize;
                                ref2 += correction as usize;
                                ml2 -= correction;
                            }
                        } else {
                            ml = (start2 - ip) as i32;
                        }
                    }
                    if !w.seq(out, src, anchor, ip, ml as usize, rf) {
                        std::hint::cold_path();
                return false;
                    }
                    ip += ml as usize;
                    anchor = ip;
                    ip = start2;
                    rf = ref2;
                    ml = ml2;
                    start2 = start3;
                    ref2 = ref3;
                    ml2 = ml3;
                    continue 'search3;
                }
            }
        }
    }
    w.last(out, src, anchor, e)
}

#[inline(always)]
fn lit_price(ll: i32) -> i32 {
    if ll >= RUN_MASK as i32 { ll + 1 + (ll - RUN_MASK as i32) / 255 } else { ll }
}

#[inline(always)]
fn seq_price(ll: i32, ml: i32) -> i32 {
    let mut p = 3 + lit_price(ll);
    if ml >= (ML_MASK + MINMATCH) as i32 {
        p += 1 + (ml - (ML_MASK + MINMATCH) as i32) / 255;
    }
    p
}

/// `LZ4HC_FindLongerMatch`: `(len, off)`, len 0 if nothing longer than `min_len`.
#[inline(always)]
fn find_longer<const V192: bool>(ctx: &mut HcCtx, src: &[u8], ip: usize, i_high: usize, min_len: i32, nb: i32) -> (i32, i32) {
    let (ml, mpos, _) = ctx.wider_match::<true, true, V192>(src, ip, ip, i_high, min_len, nb);
    if ml <= min_len {
        return (0, 0);
    }
    (ml, (ip - mpos) as i32)
}

/// `LZ4HC_compress_optimal`
#[allow(clippy::too_many_arguments)]
fn optimal<const FULL: bool, const V192: bool>(
    ctx: &mut HcCtx,
    src: &[u8],
    s: usize,
    e: usize,
    nb_searches: i32,
    target_len: usize,
    w: &HcOut,
    out: &mut Sink,
) -> bool {
    let mut opt = std::mem::take(&mut ctx.opt);
    let r = optimal_inner::<FULL, V192>(ctx, &mut opt, src, s, e, nb_searches, target_len, w, out);
    ctx.opt = opt;
    r
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn optimal_inner<const FULL: bool, const V192: bool>(
    ctx: &mut HcCtx,
    opt: &mut [OptNode],
    src: &[u8],
    s: usize,
    e: usize,
    nb_searches: i32,
    target_len: usize,
    w: &HcOut,
    out: &mut Sink,
) -> bool {
    let opt: &mut [OptNode; OPT_NUM + TRAILING_LITERALS] = opt.try_into().unwrap();
    let sufficient_len = target_len.min(OPT_NUM - 1);
    let mut ip = s;
    let mut anchor = s;
    // No explicit size guard in C: `ip <= mflimit` with mflimit = iend - 12 (pointer
    // arithmetic), so inputs of exactly 12 bytes do get searched.
    if e - s >= MFLIMIT {
        let mflimit = e - MFLIMIT;
        let matchlimit = e - LASTLITERALS;
        while ip <= mflimit {
            let llen = (ip - anchor) as i32;
            let (first_len, first_off) = find_longer::<V192>(ctx, src, ip, matchlimit, MINMATCH as i32 - 1, nb_searches);
            if first_len == 0 {
                ip += 1;
                continue;
            }
            if first_len as usize > sufficient_len {
                if !w.seq(out, src, anchor, ip, first_len as usize, ip - first_off as usize) {
                    std::hint::cold_path();
                return false;
                }
                ip += first_len as usize;
                anchor = ip;
                continue;
            }
            for rpos in 0..MINMATCH {
                opt[rpos] = OptNode { price: lit_price(llen + rpos as i32), off: 0, mlen: 1, litlen: llen + rpos as i32 };
            }
            for mlen in MINMATCH..=first_len as usize {
                opt[mlen] = OptNode { price: seq_price(llen, mlen as i32), off: first_off, mlen: mlen as i32, litlen: llen };
            }
            let mut last_match_pos = first_len as usize;
            for add in 1..=TRAILING_LITERALS {
                opt[last_match_pos + add] =
                    OptNode { price: opt[last_match_pos].price + lit_price(add as i32), off: 0, mlen: 1, litlen: add as i32 };
            }

            let mut cur = 1usize;
            let mut best: Option<(usize, i32, i32)> = None; // (cur, mlen, off) for immediate encoding
            while cur < last_match_pos {
                let cur_ptr = ip + cur;
                if cur_ptr > mflimit {
                    break;
                }
                if FULL {
                    if opt[cur + 1].price <= opt[cur].price && opt[cur + MINMATCH].price < opt[cur].price + 3 {
                        cur += 1;
                        continue;
                    }
                } else if opt[cur + 1].price <= opt[cur].price {
                    cur += 1;
                    continue;
                }
                let min_len = if FULL { MINMATCH as i32 - 1 } else { (last_match_pos - cur) as i32 };
                let (nlen, noff) = find_longer::<V192>(ctx, src, cur_ptr, matchlimit, min_len, nb_searches);
                if nlen == 0 {
                    cur += 1;
                    continue;
                }
                if nlen as usize > sufficient_len || nlen as usize + cur >= OPT_NUM {
                    best = Some((cur, nlen, noff));
                    last_match_pos = cur + 1;
                    break;
                }
                {
                    let base_ll = opt[cur].litlen;
                    for ll in 1..MINMATCH {
                        let price = opt[cur].price - lit_price(base_ll) + lit_price(base_ll + ll as i32);
                        let pos = cur + ll;
                        if price < opt[pos].price {
                            opt[pos] = OptNode { price, off: 0, mlen: 1, litlen: base_ll + ll as i32 };
                        }
                    }
                }
                {
                    let (ll, base_price) = if opt[cur].mlen == 1 {
                        let ll = opt[cur].litlen;
                        (ll, if cur as i32 > ll { opt[cur - ll as usize].price } else { 0 })
                    } else {
                        (0, opt[cur].price)
                    };
                    for ml in MINMATCH..=nlen as usize {
                        let pos = cur + ml;
                        let price = base_price + seq_price(ll, ml as i32);
                        if pos > last_match_pos + TRAILING_LITERALS || price <= opt[pos].price {
                            if ml == nlen as usize && last_match_pos < pos {
                                last_match_pos = pos;
                            }
                            opt[pos] = OptNode { price, off: noff, mlen: ml as i32, litlen: ll };
                        }
                    }
                }
                for add in 1..=TRAILING_LITERALS {
                    opt[last_match_pos + add] =
                        OptNode { price: opt[last_match_pos].price + lit_price(add as i32), off: 0, mlen: 1, litlen: add as i32 };
                }
                cur += 1;
            }

            let (mut cand, best_mlen, best_off) = match best {
                Some(b) => b,
                None => {
                    let bm = opt[last_match_pos].mlen;
                    (last_match_pos - bm as usize, bm, opt[last_match_pos].off)
                }
            };
            // Reverse traversal.
            {
                let mut sel_ml = best_mlen;
                let mut sel_off = best_off;
                loop {
                    let next_ml = opt[cand].mlen;
                    let next_off = opt[cand].off;
                    opt[cand].mlen = sel_ml;
                    opt[cand].off = sel_off;
                    sel_ml = next_ml;
                    sel_off = next_off;
                    if next_ml as usize > cand {
                        break;
                    }
                    cand -= next_ml as usize;
                }
            }
            // Encode.
            let mut rpos = 0usize;
            while rpos < last_match_pos {
                let ml = opt[rpos].mlen as usize;
                let off = opt[rpos].off as usize;
                if ml == 1 {
                    ip += 1;
                    rpos += 1;
                    continue;
                }
                rpos += ml;
                if !w.seq(out, src, anchor, ip, ml, ip - off) {
                    std::hint::cold_path();
                return false;
                }
                ip += ml;
                anchor = ip;
            }
        }
    }
    w.last(out, src, anchor, e)
}

const MID_HASHLOG: u32 = HASH_LOG - 1;
const MID_SIZE: usize = 1 << MID_HASHLOG;

#[inline(always)]
fn mid_h4(src: &[u8], p: usize) -> usize {
    (r32(src, p).wrapping_mul(2_654_435_761) >> (32 - MID_HASHLOG)) as usize
}

#[inline(always)]
fn mid_h8(src: &[u8], p: usize) -> usize {
    ((r64(src, p) << 8).wrapping_mul(58_295_818_150_454_627) >> (64 - MID_HASHLOG)) as usize + MID_SIZE
}

/// `LZ4MID_compress` (v1.10.0): hash4 table in `hash[..16K]`, hash8 table in `hash[16K..]`.
fn mid(ctx: &mut HcCtx, src: &[u8], s: usize, e: usize, w: &HcOut, out: &mut Sink) -> bool {
    let t = &mut *ctx.hash;
    let mut ip = s;
    let mut anchor = s;
    if e - s >= MIN_LENGTH {
        let mflimit = e - MFLIMIT;
        let matchlimit = e - LASTLITERALS;
        let ilimit_idx = (e - 8) as u32 + OFF;
        'main: while ip <= mflimit {
            let ip_idx = ip as u32 + OFF;
            let ml: usize;
            let dist: u32;
            'found: {
                let h8 = mid_h8(src, ip);
                let pos8 = t[h8];
                t[h8] = ip_idx;
                if ip_idx - pos8 <= MAX_DISTANCE as u32 && pos8 >= OFF {
                    let l = count(src, ip, (pos8 - OFF) as usize, matchlimit);
                    if l >= MINMATCH {
                        ml = l;
                        dist = ip_idx - pos8;
                        break 'found;
                    }
                }
                let h4 = mid_h4(src, ip);
                let pos4 = t[h4];
                t[h4] = ip_idx;
                if ip_idx - pos4 <= MAX_DISTANCE as u32 && pos4 >= OFF {
                    let l = count(src, ip, (pos4 - OFF) as usize, matchlimit);
                    if l >= MINMATCH {
                        let mut l = l;
                        let mut d = ip_idx - pos4;
                        let hh = mid_h8(src, ip + 1);
                        let p8 = t[hh];
                        let m2d = (ip_idx + 1).wrapping_sub(p8);
                        if m2d <= MAX_DISTANCE as u32 && p8 >= OFF && ip < mflimit {
                            let l2 = count(src, ip + 1, (p8 - OFF) as usize, matchlimit);
                            if l2 > l {
                                t[hh] = ip_idx + 1;
                                ip += 1;
                                l = l2;
                                d = m2d;
                            }
                        }
                        ml = l;
                        dist = d;
                        break 'found;
                    }
                }
                ip += 1 + ((ip - anchor) >> 9);
                continue 'main;
            }
            let mut ml = ml;
            let d = dist as usize;
            while ip > anchor && ip > d && src[ip - 1] == src[ip - d - 1] {
                ip -= 1;
                ml += 1;
            }
            // Note: indexes use the (stale) `ip_idx` of the loop head, as liblz4 does.
            t[mid_h8(src, ip + 1)] = ip_idx + 1;
            t[mid_h8(src, ip + 2)] = ip_idx + 2;
            t[mid_h4(src, ip + 1)] = ip_idx + 1;
            if !w.seq(out, src, anchor, ip, ml, ip - d) {
                std::hint::cold_path();
                return false;
            }
            ip += ml;
            anchor = ip;
            let end_idx = ip as u32 + OFF;
            if end_idx - 2 < ilimit_idx {
                if ip > 5 {
                    t[mid_h8(src, ip - 5)] = end_idx - 5;
                }
                t[mid_h8(src, ip - 3)] = end_idx - 3;
                t[mid_h8(src, ip - 2)] = end_idx - 2;
                t[mid_h4(src, ip - 2)] = end_idx - 2;
                t[mid_h4(src, ip - 1)] = end_idx - 1;
            }
        }
    }
    w.last(out, src, anchor, e)
}
