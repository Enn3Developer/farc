//! Token prediction: zlib's hash chains and match finder (plus preflate's run-length
//! "sequence chain" shortcut), corrected by the decoded prediction stream.
//!
//! Positions inside the 64 Ki-entry chain tables are 16-bit and periodically "reshifted" by
//! `0x7e00`, exactly like preflate, because the predicted matches depend on those quirks.

use super::consts::{ParserConfig, MAX_MATCH, MIN_LOOKAHEAD, MIN_MATCH};
use super::model::{Params, PredictionDecoder};
use super::{BlockType, PreflateError, Token, TokenBlock};

const TABLE: usize = 1 << 16;
const RESHIFT_DELTA: u32 = 0x7e00;
const TOO_FAR: u32 = 4096;



fn zeroed<T: Copy + Default>() -> Box<[T; TABLE]> {
    vec![T::default(); TABLE].into_boxed_slice().try_into().unwrap_or_else(|_| unreachable!())
}

#[inline]
fn ix(v: u32) -> usize {
    (v & 0xffff) as usize
}

#[inline]
fn load32(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(d[i..i + 4].try_into().unwrap())
}

/// Number of equal leading bytes of `d[a..]` and `d[b..]` in `[from, max_len)`.
#[inline(always)]
fn common(d: &[u8], a: usize, b: usize, from: u32, max_len: u32) -> u32 {
    let max = max_len as usize;
    let (Some(x), Some(y)) = (d.get(a..a + max), d.get(b..b + max)) else {
        // Only reachable on corrupt input: fall back to a bounded byte loop.
        let mut len = from as usize;
        while len < max && d.get(a + len).is_some() && d.get(a + len) == d.get(b + len) {
            len += 1;
        }
        return len as u32;
    };
    let mut len = from as usize;
    while len + 8 <= max {
        let v = u64::from_le_bytes(x[len..len + 8].try_into().unwrap())
            ^ u64::from_le_bytes(y[len..len + 8].try_into().unwrap());
        if v != 0 {
            return (len + (v.trailing_zeros() >> 3) as usize) as u32;
        }
        len += 8;
    }
    while len < max && x[len] == y[len] {
        len += 1;
    }
    len as u32
}

/// `prefixCompare`: length of the common prefix of `d[s1..]`/`d[s2..]` (capped at `max_len`,
/// at least 3 when the first three bytes match), or 0 when it cannot exceed `best_len`.
#[inline(always)]
fn prefix_compare(d: &[u8], s1: usize, s2: usize, best_len: u32, max_len: u32) -> u32 {
    let b = best_len as usize;
    match (d.get(s1 + b), d.get(s2 + b)) {
        (Some(x), Some(y)) if x == y => {}
        _ => return 0,
    }
    // Callers only act on results > best_len: a mismatch in the 4 bytes ending at best_len
    // means the common prefix is shorter than that.
    if b >= 3 && load32(d, s1 + b - 3) != load32(d, s2 + b - 3) {
        return 0;
    }
    if d[s1] != d[s2] || d[s1 + 1] != d[s2 + 1] || d[s1 + 2] != d[s2 + 2] {
        return 0;
    }
    common(d, s1, s2, 3, max_len)
}

/// `suffixCompare` (with `max_len >= 1`).
#[inline(always)]
fn suffix_compare(d: &[u8], s1: usize, s2: usize, best_len: u32, max_len: u32) -> u32 {
    let b = best_len as usize;
    match (d.get(s1 + b), d.get(s2 + b)) {
        (Some(x), Some(y)) if x == y => {}
        _ => return 0,
    }
    common(d, s1, s2, 0, max_len)
}

/// `PreflateHashChainExt`.
const SUB16_BITS: usize = 10;
const SUB16_SIZE: usize = 1 << SUB16_BITS;
const SUB16_MASK: usize = SUB16_SIZE - 1;
const SUB16_THRESHOLD: usize = 256;

#[inline(always)]
fn hash16_sub(h8: u64, h8_hi: u64) -> usize {
    let x = h8.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ h8_hi.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    (x >> (64 - SUB16_BITS)) as usize & SUB16_MASK
}

struct FlatBucket {
    pos: Vec<u16>,
    head8: Vec<u64>,
    /// Lazy 16-byte sub-chain (1-based indices into `pos`, 0 = none).
    /// Built ONLY when `find_match` actually searches `best_len >= 15` on a huge bucket (>= 256).
    indexed16: bool,
    head16_tbl: Option<Box<[u16; SUB16_SIZE]>>,
    prev16: Vec<u16>,
}

impl FlatBucket {
    fn with_capacity(cap: usize) -> Self {
        Self {
            pos: Vec::with_capacity(cap),
            head8: Vec::with_capacity(cap),
            indexed16: false,
            head16_tbl: None,
            prev16: Vec::new(),
        }
    }
    #[inline]
    fn clear(&mut self) {
        self.pos.clear();
        self.head8.clear();
        if self.indexed16 {
            self.indexed16 = false;
            self.prev16.clear();
        }
    }
    #[inline]
    fn push(&mut self, p: u16, h8: u64, data: &[u8], abs_pos: usize) {
        let idx = self.pos.len();
        self.pos.push(p);
        self.head8.push(h8);
        if self.indexed16 && idx < 65535 {
            let tbl = self.head16_tbl.as_mut().unwrap();
            let slot1 = (idx + 1) as u16;
            let h8_hi = if abs_pos + 8 < data.len() { load64_safe(data, abs_pos + 8) } else { 0 };
            let b16 = hash16_sub(h8, h8_hi);
            self.prev16.push(tbl[b16]);
            tbl[b16] = slot1;
        }
    }
    #[cold]
    fn ensure_sub16(&mut self, data: &[u8], shift: u32) {
        if self.indexed16 {
            return;
        }
        let tbl = self.head16_tbl.get_or_insert_with(|| {
            vec![0u16; SUB16_SIZE].into_boxed_slice().try_into().unwrap_or_else(|_| unreachable!())
        });
        tbl.fill(0);
        let n = self.pos.len().min(65535);
        self.prev16.clear();
        self.prev16.reserve(n);
        for idx in 0..n {
            let slot1 = (idx + 1) as u16;
            let h8 = self.head8[idx];
            let abs_pos = (self.pos[idx] as u32).wrapping_add(shift) as usize;
            let h8_hi = if abs_pos + 8 < data.len() { load64_safe(data, abs_pos + 8) } else { 0 };
            let b16 = hash16_sub(h8, h8_hi);
            self.prev16.push(tbl[b16]);
            tbl[b16] = slot1;
        }
        self.indexed16 = true;
    }
}

#[inline(always)]
fn load64_safe(d: &[u8], i: usize) -> u64 {
    if i + 8 <= d.len() {
        u64::from_le_bytes(d[i..i + 8].try_into().unwrap())
    } else {
        let mut b = [0u8; 8];
        let n = d.len().saturating_sub(i).min(8);
        b[..n].copy_from_slice(&d[i..i + n]);
        u64::from_le_bytes(b)
    }
}

struct HashChain {
    head: Box<[u16; TABLE]>,
    chain_depth: Box<[u32; TABLE]>,
    prev: Box<[u16; TABLE]>,
    /// 0 = not promoted; `id > 0` => `buckets[id - 1]` holds contiguous `(pos, head8)` arrays
    /// for this hash bucket (zero pointer-chasing + SIMD-vectorized up-to-8-byte prefilter).
    bucket_id: Box<[u16; TABLE]>,
    buckets: Vec<FlatBucket>,
    active_buckets: usize,
    promoted_hashes: Vec<u16>,
    hash_shift: u32,
    running_hash: u16,
    hash_mask: u16,
    total_shift: u32,
    pos: u32,
}

struct HashIter {
    ref_pos: u32,
    max_dist: u32,
    cur_pos: u32,
    cur_dist: u32,
    valid: bool,
}

impl HashIter {
    #[inline]
    fn new(ref_pos: u32, max_dist: u32, start: u32) -> Self {
        let cur_dist = ref_pos.wrapping_sub(start);
        Self { ref_pos, max_dist, cur_pos: start, cur_dist, valid: cur_dist <= max_dist }
    }
    #[inline]
    fn next(&mut self, prev: &[u16; TABLE]) -> bool {
        self.cur_pos = prev[ix(self.cur_pos)] as u32;
        self.cur_dist = self.ref_pos.wrapping_sub(self.cur_pos);
        self.valid = self.cur_pos > 0 && self.cur_dist <= self.max_dist;
        self.valid
    }
}

impl HashChain {
    fn new(data: &[u8], mem_level: u32, recycled: Option<Self>) -> Self {
        let hash_bits = mem_level + 7;
        let (head, chain_depth, prev, bucket_id, buckets, promoted_hashes) = match recycled {
            Some(mut r) => {
                r.head.fill(0);
                r.chain_depth.fill(0);
                r.prev.fill(0);
                for &ph in &r.promoted_hashes {
                    r.bucket_id[ph as usize] = 0;
                }
                r.promoted_hashes.clear();
                (r.head, r.chain_depth, r.prev, r.bucket_id, r.buckets, r.promoted_hashes)
            }
            None => (zeroed(), zeroed(), zeroed(), zeroed(), Vec::new(), Vec::new()),
        };
        let mut h = Self {
            head,
            chain_depth,
            prev,
            bucket_id,
            buckets,
            active_buckets: 0,
            promoted_hashes,
            hash_shift: hash_bits.div_ceil(MIN_MATCH),
            running_hash: 0,
            hash_mask: (1u32.wrapping_shl(hash_bits)).wrapping_sub(1) as u16,
            total_shift: (-8i32) as u32,
            pos: 0,
        };
        if data.len() > 2 {
            h.update_running_hash(data[0]);
            h.update_running_hash(data[1]);
        }
        h
    }

    #[inline]
    fn next_hash(&self, b: u8) -> u32 {
        ((self.running_hash as u32) << self.hash_shift) ^ b as u32
    }
    #[inline]
    fn next_hash2(&self, b1: u8, b2: u8) -> u32 {
        ((((self.running_hash as u32) << self.hash_shift) ^ b1 as u32) << self.hash_shift) ^ b2 as u32
    }
    #[inline]
    fn update_running_hash(&mut self, b: u8) {
        self.running_hash = (((self.running_hash as u32) << self.hash_shift) ^ b as u32) as u16;
    }
    #[inline]
    fn get_head(&self, hash: u32) -> u32 {
        self.head[(hash & self.hash_mask as u32) as usize] as u32
    }
    #[inline]
    fn iter_from_node(&self, node: u32, ref_pos: u32, max_dist: u32) -> HashIter {
        HashIter::new(ref_pos.wrapping_sub(self.total_shift), max_dist, node)
    }
    #[inline]
    fn iter_from_pos(&self, pos: u32, ref_pos: u32, max_dist: u32) -> HashIter {
        HashIter::new(ref_pos.wrapping_sub(self.total_shift), max_dist, pos.wrapping_sub(self.total_shift))
    }

    fn reshift(&mut self) {
        let delta = RESHIFT_DELTA as u16;
        for h in self.head.iter_mut() {
            *h = (*h).max(delta) - delta;
        }
        for i in (RESHIFT_DELTA as usize + 8)..TABLE {
            self.prev[i - RESHIFT_DELTA as usize] = self.prev[i].max(delta) - delta;
        }
        self.chain_depth.copy_within(8 + RESHIFT_DELTA as usize..TABLE, 8);
        for &ph in &self.promoted_hashes {
            self.bucket_id[ph as usize] = 0;
        }
        self.promoted_hashes.clear();
        self.active_buckets = 0;
        self.total_shift = self.total_shift.wrapping_add(RESHIFT_DELTA);
    }

    fn promote_bucket(&mut self, h: usize, data: &[u8]) {
        if self.bucket_id[h] != 0 || self.active_buckets >= 65534 {
            return;
        }
        let mut cur = self.head[h];
        if cur == 0 {
            return;
        }
        let slot = self.active_buckets;
        if slot == self.buckets.len() {
            self.buckets.push(FlatBucket::with_capacity(64));
        }
        let b = &mut self.buckets[slot];
        b.clear();
        let shift = self.total_shift;
        while cur != 0 {
            let abs_pos = (cur as u32).wrapping_add(shift) as usize;
            let h8 = if abs_pos < data.len() { load64_safe(data, abs_pos) } else { 0 };
            b.pos.push(cur); b.head8.push(h8);
            cur = self.prev[cur as usize];
        }
        b.pos.reverse();
        b.head8.reverse();
        self.active_buckets = slot + 1;
        self.bucket_id[h] = self.active_buckets as u16;
        self.promoted_hashes.push(h as u16);
    }

    fn update_hash(&mut self, data: &[u8], l: u32) {
        let mut todo = l;
        loop {
            let blk = todo.min(0x180);
            self.update_hash_block(data, blk);
            todo -= blk;
            if todo == 0 {
                break;
            }
        }
    }

    fn update_hash_block(&mut self, data: &[u8], l: u32) {
        let pos = self.pos;
        if pos.wrapping_sub(self.total_shift) >= 0xfe08 {
            self.reshift();
        }
        let remaining = data.len() as u32 - pos;
        let end = (l + 2).min(remaining);
        let mask = self.hash_mask as u32;
        for i in 2..end {
            self.update_running_hash(data[(pos + i) as usize]);
            let h = (self.running_hash as u32 & mask) as usize;
            let p = ix((pos + i - 2).wrapping_sub(self.total_shift));
            let hd = self.head[h];
            self.chain_depth[p] = self.chain_depth[hd as usize].wrapping_add(1);
            self.prev[p] = hd;
            self.head[h] = p as u16;
            let bid = self.bucket_id[h];
            if bid != 0 {
                let abs_pos = (pos + i - 2) as usize;
                self.buckets[(bid - 1) as usize].push(p as u16, load64_safe(data, abs_pos), data, abs_pos);
            }
        }
        self.pos = pos + l;
    }

    fn skip_hash(&mut self, data: &[u8], l: u32) {
        let pos = self.pos;
        if pos.wrapping_sub(self.total_shift) >= 0xfe08 {
            self.reshift();
        }
        let remaining = data.len() as u32 - pos;
        if remaining > 2 {
            self.update_running_hash(data[(pos + 2) as usize]);
            let h = (self.running_hash as u32 & self.hash_mask as u32) as usize;
            let p = ix(pos.wrapping_sub(self.total_shift));
            let hd = self.head[h];
            self.chain_depth[p] = self.chain_depth[hd as usize].wrapping_add(1);
            self.prev[p] = hd;
            self.head[h] = p as u16;
            let bid = self.bucket_id[h];
            if bid != 0 {
                self.buckets[(bid - 1) as usize].push(p as u16, load64_safe(data, pos as usize), data, pos as usize);
            }
            for i in 1..l {
                self.chain_depth[ix((pos + i).wrapping_sub(self.total_shift))] = 0xffff_8000;
            }
            if remaining > l {
                self.update_running_hash(data[(pos + l) as usize]);
                if remaining > l + 1 {
                    self.update_running_hash(data[(pos + l + 1) as usize]);
                }
            }
        }
        self.pos = pos + l;
    }
}

#[derive(Clone, Copy, Default)]
struct SeqEntry {
    dist_to_next: u16,
    length: u16,
}

/// `PreflateSeqChain`: chains of byte runs, used instead of the hash chain inside runs.
#[derive(Default)]
struct FlatSeq {
    pos: Vec<u16>,
    len: Vec<u16>,
    suf8: Vec<u64>,
    built: bool,
}

impl FlatSeq {
    #[inline]
    fn invalidate(&mut self) {
        self.built = false;
    }
}

struct SeqChain {
    prev: Box<[SeqEntry; TABLE]>,
    total_shift: u32,
    cur_pos: u32,
    heads: [u16; 256],
    input_pos: usize,
    /// Per-byte lazy flat run lists (rebuilt at most once per reshift; immutable in between).
    flat: Box<[FlatSeq; 256]>,
}

struct SeqIter {
    ref_pos: u32,
    cur_dist: u32,
}

impl SeqIter {
    #[inline]
    fn valid(&self) -> bool {
        self.cur_dist <= self.ref_pos.wrapping_sub(8)
    }
    #[inline]
    fn dist(&self) -> u32 {
        self.cur_dist
    }
    #[inline]
    fn len(&self, prev: &[SeqEntry; TABLE]) -> u32 {
        prev[ix(self.ref_pos.wrapping_sub(self.cur_dist))].length as u32
    }
    #[inline]
    fn next(&mut self, prev: &[SeqEntry; TABLE]) -> bool {
        self.cur_dist =
            self.cur_dist.wrapping_add(prev[ix(self.ref_pos.wrapping_sub(self.cur_dist))].dist_to_next as u32);
        self.valid()
    }
}

impl SeqChain {
    fn new(data: &[u8], recycled: Option<Self>) -> Self {
        let (prev, mut flat) = match recycled {
            Some(mut r) => {
                r.prev.fill(SeqEntry::default());
                for f in r.flat.iter_mut() {
                    f.invalidate();
                }
                (r.prev, r.flat)
            }
            None => (
                zeroed(),
                (0..256).map(|_| FlatSeq::default()).collect::<Vec<_>>().into_boxed_slice().try_into().unwrap_or_else(|_| unreachable!()),
            ),
        };
        for f in flat.iter_mut() {
            f.invalidate();
        }
        let mut s = Self {
            prev,
            total_shift: (-8i32) as u32,
            cur_pos: 0,
            heads: [0; 256],
            input_pos: 0,
            flat,
        };
        s.build(data, 8, ((TABLE - 8) as u32).min(data.len() as u32));
        s
    }

    #[inline]
    fn valid(&self, ref_pos: u32) -> bool {
        self.prev[ix(ref_pos.wrapping_sub(self.total_shift))].dist_to_next != 0xffff
    }
    #[inline]
    fn len(&self, ref_pos: u32) -> u32 {
        self.prev[ix(ref_pos.wrapping_sub(self.total_shift))].length as u32
    }
    #[inline]
    fn iter_from_pos(&self, ref_pos: u32) -> SeqIter {
        let r = ref_pos.wrapping_sub(self.total_shift);
        SeqIter { ref_pos: r, cur_dist: self.prev[ix(r)].dist_to_next as u32 }
    }
    fn update_seq(&mut self, data: &[u8], l: u32) {
        self.cur_pos = self.cur_pos.wrapping_add(l);
        while self.cur_pos.wrapping_sub(self.total_shift) >= 0xfe08 {
            self.reshift(data);
        }
    }

    fn reshift(&mut self, data: &[u8]) {
        let delta = RESHIFT_DELTA as usize;
        let remaining = TABLE - (delta + 8);
        let p = &mut self.prev;
        if p[delta + 8].dist_to_next != 0xffff && (p[delta + 8].length as u32) < MIN_MATCH {
            let d = p[delta + 8].dist_to_next as usize;
            p[delta + 8].dist_to_next = 0xffff;
            p[delta + 8].length = p[(delta + 8).wrapping_sub(d) & 0xffff].length.wrapping_sub(d as u16);
            let mut i = 3usize;
            while i < p[delta + 8].length as usize {
                let e = &mut p[(delta + 8 + i - 2) & 0xffff];
                e.dist_to_next = e.dist_to_next.wrapping_sub(d as u16);
                i += 1;
            }
            let c = data[self.input_pos - remaining] as usize;
            if self.heads[c] as usize == (delta + 8).wrapping_sub(d) {
                self.heads[c] = self.heads[c].wrapping_add(d as u16);
            } else {
                for i in (p[delta + 8].length as usize)..remaining {
                    if p[delta + 8 + i].dist_to_next as usize == i + d {
                        p[delta + 8 + i].dist_to_next = p[delta + 8 + i].dist_to_next.wrapping_sub(d as u16);
                        break;
                    }
                }
            }
        }
        for h in self.heads.iter_mut() {
            *h = (*h).max(delta as u16) - delta as u16;
        }
        self.prev.copy_within(delta + 8..delta + 8 + remaining, 8);
        self.total_shift = self.total_shift.wrapping_add(RESHIFT_DELTA);
        let left = (data.len() - self.input_pos) as u32;
        self.build(data, (8 + remaining) as u32, (delta as u32).min(left));
        for f in self.flat.iter_mut() {
            f.invalidate();
        }
    }

    fn ensure_flat(&mut self, c: u8, data: &[u8]) {
        let f = &mut self.flat[c as usize];
        if f.built {
            return;
        }
        f.pos.clear();
        f.len.clear();
        f.suf8.clear();
        let mut cur = self.heads[c as usize] as u32;
        let shift = self.total_shift;
        while cur >= 8 {
            let entry = self.prev[ix(cur)];
            let run_len = entry.length;
            let abs_end = cur.wrapping_add(shift).wrapping_add(run_len as u32) as usize;
            let s8 = if abs_end < data.len() { load64_safe(data, abs_end) } else { 0 };
            f.pos.push(cur as u16);
            f.len.push(run_len);
            f.suf8.push(s8);
            let step = entry.dist_to_next as u32;
            if step == 0 || step > cur.wrapping_sub(8) {
                break;
            }
            cur = cur.wrapping_sub(step);
        }
        f.pos.reverse();
        f.len.reverse();
        f.suf8.reverse();
        f.built = true;
    }

    fn build(&mut self, data: &[u8], off0: u32, size: u32) {
        if size == 0 {
            return;
        }
        let off0 = off0 as usize;
        let size = size as usize;
        let base = self.input_pos;
        let b = |k: isize| data[(base as isize + k) as usize];
        let prev = &mut self.prev;
        let heads = &mut self.heads;
        let mut cur_char = b(0);
        let start_of_seq = SeqEntry { dist_to_next: 0xffff, length: 0 };
        let mut start_off = off0;
        prev[off0] = start_of_seq;
        if off0 > 8 && cur_char == b(-1) {
            start_off -= 1;
            if cur_char == b(-2) {
                start_off -= 1;
                if cur_char == b(-3) {
                    // Already a sequence in the previous block: just append.
                    start_off = heads[cur_char as usize] as usize;
                    prev[off0 - 2].dist_to_next = (off0 - start_off - 2) as u16;
                    prev[off0 - 1].dist_to_next = (off0 - start_off - 1) as u16;
                    prev[off0].dist_to_next = (off0 - start_off) as u16;
                    prev[off0].length = 1;
                } else {
                    prev[start_off].dist_to_next =
                        (start_off as u32).wrapping_sub(heads[cur_char as usize] as u32) as u16;
                    prev[start_off + 1].dist_to_next = 1;
                    prev[start_off + 2].dist_to_next = 2;
                    prev[start_off + 2].length = 1;
                    heads[cur_char as usize] = start_off as u16;
                }
            } else {
                prev[start_off + 1].dist_to_next = 1;
                prev[start_off + 1].length = 1;
            }
        }
        let mut first = start_off & 0xffff;
        prev[first].length = prev[first].length.wrapping_add(1);

        let mut prev_char = cur_char;
        for i in 1..size {
            cur_char = b(i as isize);
            if prev_char == cur_char {
                prev[first].length = prev[first].length.wrapping_add(1);
                if prev[first].length == 3 {
                    prev[start_off].dist_to_next =
                        (start_off as u32).wrapping_sub(heads[prev_char as usize] as u32) as u16;
                    heads[prev_char as usize] = start_off as u16;
                }
                prev[off0 + i] = SeqEntry { dist_to_next: (off0 + i - start_off) as u16, length: 1 };
            } else {
                if prev[first].length >= 2 {
                    if prev[first].length >= 3 {
                        prev[off0 + i - 2].dist_to_next = 0xffff;
                    }
                    prev[off0 + i - 1].dist_to_next = 0xffff;
                }
                prev[off0 + i] = start_of_seq;
                start_off = off0 + i;
                first = start_off;
                prev[first].length = prev[first].length.wrapping_add(1);
            }
            prev_char = cur_char;
        }
        if prev[first].length >= 2 {
            if prev[first].length >= 3 {
                prev[off0 + size - 2].dist_to_next = 0xffff;
            }
            prev[off0 + size - 1].dist_to_next = 0xffff;
        }
        self.input_pos += size;
    }
}

/// Reusable hash and sequence chain tables.
pub(super) struct Tables {
    hash: HashChain,
    seq: SeqChain,
}

struct MatchHelper {
    start_pos: u32,
    max_len: u32,
    max_dist_hop0: u32,
    max_dist_hop1_plus: u32,
    max_chain: u32,
    nice_len: u32,
}

/// `PreflateTokenPredictor` + `PreflatePredictorState` (decoder side only).
pub(super) struct TokenPredictor<'a> {
    data: &'a [u8],
    hash: HashChain,
    seq: SeqChain,
    params: Params,
    config: ParserConfig,
    window_size: u32,
    max_token_count: u32,
    fast: bool,
    prev_len: u32,
    pending: Token,
    current_token_count: u32,
}

impl<'a> TokenPredictor<'a> {
    /// `tables` recycles the big hash/sequence tables of a previous predictor (see
    /// [`TokenPredictor::into_tables`]); they are cleared exactly like fresh ones.
    pub fn new(params: Params, data: &'a [u8], offset: usize, tables: Option<Tables>) -> Self {
        let (h, s) = match tables {
            Some(t) => (Some(t.hash), Some(t.seq)),
            None => (None, None),
        };
        let mut p = Self {
            data,
            hash: HashChain::new(data, params.mem_level, h),
            seq: SeqChain::new(data, s),
            params,
            config: params.config(),
            window_size: (1u32 << params.window_bits) & 0xffff,
            max_token_count: (1u32.wrapping_shl(6 + params.mem_level)).wrapping_sub(1),
            fast: params.is_fast(),
            prev_len: 0,
            pending: Token::NONE,
            current_token_count: 0,
        };
        if data.len() >= 2 {
            p.hash.update_running_hash(data[0]);
            p.hash.update_running_hash(data[1]);
            p.seq.update_seq(data, 2);
        }
        p.hash.update_hash(data, offset as u32);
        p.seq.update_seq(data, offset as u32);
        p
    }

    /// Give back the big tables for reuse by the next predictor (avoids ~768 KiB of
    /// allocation, page faults and allocator churn per meta block).
    pub fn into_tables(self) -> Tables {
        Tables { hash: self.hash, seq: self.seq }
    }

    #[inline]
    fn cur_pos(&self) -> u32 {
        self.hash.pos
    }
    #[inline]
    fn available(&self) -> u32 {
        self.data.len() as u32 - self.hash.pos
    }
    #[inline]
    fn calc_hash(&self) -> u32 {
        self.hash.next_hash(self.data[self.cur_pos() as usize + 2])
    }
    #[inline]
    fn calc_hash_next(&self) -> u32 {
        let p = self.cur_pos() as usize;
        self.hash.next_hash2(self.data[p + 2], self.data[p + 3])
    }

    pub fn input_eof(&self) -> bool {
        self.available() == 0
    }

    fn create_match_helper(
        &self,
        prev_len: u32,
        start_pos: u32,
        max_depth: u32,
    ) -> Option<MatchHelper> {
        let max_len = (self.data.len() as u32).wrapping_sub(start_pos).min(MAX_MATCH);
        if max_len < (prev_len + 1).max(MIN_MATCH) {
            return None;
        }
        let max_dist_to_start = start_pos.wrapping_sub(u32::from(!self.params.matches_to_start));
        let (hop0, hop1) = if self.params.very_far_matches {
            let d = max_dist_to_start.min(self.window_size);
            (d, d)
        } else {
            let max_dist = self.window_size.wrapping_sub(MIN_LOOKAHEAD);
            (max_dist_to_start.min(max_dist), max_dist_to_start.min(max_dist.wrapping_sub(1)))
        };
        let (max_chain, nice_len) = if max_depth > 0 {
            (max_depth, max_len)
        } else {
            let mut c = self.config.max_chain;
            if prev_len >= self.config.good_length {
                c >>= 2;
            }
            (c, self.config.nice_length.min(max_len))
        };
        Some(MatchHelper {
            start_pos,
            max_len,
            max_dist_hop0: hop0,
            max_dist_hop1_plus: hop1,
            max_chain,
            nice_len,
        })
    }

    /// zlib's `longest_match` emulation.
    fn find_match(&mut self, hash: u32, hash_head: u32, prev_len: u32, offset: u32, max_depth: u32) -> Token {
        let Some(h) = self.create_match_helper(prev_len, self.cur_pos() + offset, max_depth) else {
            return Token::NONE;
        };
        let ref_pos = h.start_pos.wrapping_sub(self.hash.total_shift);
        let h_idx = (hash & self.hash.hash_mask as u32) as usize;
        let bid = self.hash.bucket_id[h_idx];

        let input = h.start_pos as usize;
        let (max_len, nice_len, max_dist) = (h.max_len, h.nice_len, h.max_dist_hop1_plus);
        let d = &self.data[..input + max_len as usize];
        let mut best_len = prev_len;
        let mut best_dist = 0u32;

        if bid != 0 {
            let bucket = &mut self.hash.buckets[(bid - 1) as usize];
            let pos_all = bucket.pos.as_slice();
            let h8_all = bucket.head8.as_slice();
            let len = pos_all.len();
            if len == 0 {
                return Token::NONE;
            }
            let p0 = pos_all[len - 1] as u32;
            let dist0 = ref_pos.wrapping_sub(p0);
            if dist0 > h.max_dist_hop0 {
                return Token::NONE;
            }
            let max_c = h.max_chain as usize;
            let base = input.wrapping_sub(ref_pos as usize);
            let target_h8 = load64_safe(d, input);
            let mut need = (best_len + 1).max(MIN_MATCH);
            let mut mask8 = if need >= 8 { u64::MAX } else { (1u64 << (need * 8)) - 1 };

            // Handle hop0 first (it may have max_dist_hop0 == max_dist + 1).
            if ((h8_all[len - 1] ^ target_h8) & mask8) == 0 {
                let m = input - dist0 as usize;
                let ok = if best_len < 8 {
                    true
                } else {
                    let off = (best_len - 3) as usize;
                    load32(d, m + off) == load32(d, input + off)
                };
                if ok {
                    let start_cmp = need.min(8);
                    let ml = common(d, m, input, start_cmp, max_len);
                    if ml > best_len {
                        best_len = ml;
                        best_dist = dist0;
                        if ml >= nice_len {
                            return Token::reference(best_len, best_dist);
                        }
                        need = best_len + 1;
                        mask8 = if need >= 8 { u64::MAX } else { (1u64 << (need * 8)) - 1 };
                    }
                }
            }

            if len == 1 || max_c <= 1 {
                return if best_len > prev_len {
                    Token::reference(best_len, best_dist)
                } else {
                    Token::NONE
                };
            }

            // Pre-slice remaining candidates: bounded by BOTH `max_c - 1` AND `min_pos`!
            let rest_end = len - 1;
            let rest_start = len.saturating_sub(max_c);
            let rest_pos = &pos_all[rest_start..rest_end];
            let min_pos = ref_pos.saturating_sub(max_dist);
            let cut = if rest_pos.is_empty() || (rest_pos[rest_pos.len() - 1] as u32) < min_pos {
                rest_pos.len()
            } else if (rest_pos[0] as u32) >= min_pos {
                0
            } else {
                rest_pos.partition_point(|&p| (p as u32) < min_pos)
            };
            let start_bound = rest_start + cut;
            let rem_len_total = rest_end - start_bound;

            // Lazy 16-byte sub-chain for huge buckets (>= 256 candidates) when `best_len >= 15`:
            // avoids scanning thousands of 8-byte collisions in O(N) with zero cost on smaller buckets.
            if best_len >= 15 && (bucket.indexed16 || rem_len_total >= SUB16_THRESHOLD) {
                if !bucket.indexed16 {
                    let shift = self.hash.total_shift;
                    bucket.ensure_sub16(self.data, shift);
                }
                let pos_all = bucket.pos.as_slice();
                let h8_all = bucket.head8.as_slice();
                let mut off = (best_len - 3) as usize;
                let mut target4 = load32(d, input + off);
                let target_h8_hi = if input + 8 < d.len() { load64_safe(d, input + 8) } else { 0 };
                let b16 = hash16_sub(target_h8, target_h8_hi);
                let mut i = bucket.head16_tbl.as_ref().unwrap()[b16] as usize;
                while i > start_bound {
                    let idx = i - 1;
                    if idx < rest_end && h8_all[idx] == target_h8 {
                        let m = base.wrapping_add(pos_all[idx] as usize);
                        if load32(d, m + off) == target4 {
                            let ml = common(d, m, input, 8, max_len);
                            if ml > best_len {
                                best_len = ml;
                                best_dist = (input - m) as u32;
                                if ml >= nice_len {
                                    return Token::reference(best_len, best_dist);
                                }
                                off = (best_len - 3) as usize;
                                target4 = load32(d, input + off);
                            }
                        }
                    }
                    i = bucket.prev16[idx] as usize;
                }
                return if best_len > prev_len {
                    Token::reference(best_len, best_dist)
                } else {
                    Token::NONE
                };
            }

            let rem_pos = &pos_all[start_bound..rest_end];
            let rem_h8 = &h8_all[start_bound..rest_end];

            let mut off = best_len.saturating_sub(3) as usize;
            let mut target4 = if best_len >= 8 { load32(d, input + off) } else { 0 };
            let mut target_masked = target_h8 & mask8;

            // Tail after last 8-aligned chunk (reverse order).
            let chunks = rem_h8.len() / 8;
            let aligned_len = chunks * 8;
            for i in (aligned_len..rem_h8.len()).rev() {
                if (rem_h8[i] & mask8) == target_masked {
                    let m = base.wrapping_add(rem_pos[i] as usize);
                    if best_len < 8 || load32(d, m + off) == target4 {
                        let ml = common(d, m, input, need.min(8), max_len);
                        if ml > best_len {
                            best_len = ml;
                            best_dist = (input - m) as u32;
                            if ml >= nice_len {
                                return Token::reference(best_len, best_dist);
                            }
                            need = best_len + 1;
                            mask8 = if need >= 8 { u64::MAX } else { (1u64 << (need * 8)) - 1 };
                            target_masked = target_h8 & mask8;
                            if best_len >= 8 {
                                off = (best_len - 3) as usize;
                                target4 = load32(d, input + off);
                            }
                        }
                    }
                }
            }

            // Main 8-wide vector scan (64 bytes = 1 AVX-512 register = 1 cache line) in reverse!
            // Split into `best_len < 8` (masked) vs `best_len >= 8` (unmasked `v == target_h8`)
            // so the dominant `best_len >= 8` path avoids both `vpandq` and inner branches.
            let mut c = chunks;
            while c > 0 && best_len < 8 {
                c -= 1;
                let base_i = c * 8;
                let h_blk: &[u64; 8] = rem_h8[base_i..base_i + 8].try_into().unwrap();
                let mut any = false;
                for &v in h_blk {
                    any |= (v & mask8) == target_masked;
                }
                if any {
                    let p_blk: &[u16; 8] = rem_pos[base_i..base_i + 8].try_into().unwrap();
                    for j in (0..8).rev() {
                        if (h_blk[j] & mask8) == target_masked {
                            let m = base.wrapping_add(p_blk[j] as usize);
                            if best_len < 8 || load32(d, m + off) == target4 {
                                let ml = common(d, m, input, need.min(8), max_len);
                                if ml > best_len {
                                    best_len = ml;
                                    best_dist = (input - m) as u32;
                                    if ml >= nice_len {
                                        return Token::reference(best_len, best_dist);
                                    }
                                    need = best_len + 1;
                                    mask8 = if need >= 8 { u64::MAX } else { (1u64 << (need * 8)) - 1 };
                                    target_masked = target_h8 & mask8;
                                    if best_len >= 8 {
                                        off = (best_len - 3) as usize;
                                        target4 = load32(d, input + off);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if best_len >= 15 && c * 8 >= SUB16_THRESHOLD {
                let cur_upper = start_bound + c * 8;
                if !bucket.indexed16 {
                    let shift = self.hash.total_shift;
                    bucket.ensure_sub16(self.data, shift);
                }
                let pos_all = bucket.pos.as_slice();
                let h8_all = bucket.head8.as_slice();
                let target_h8_hi = if input + 8 < d.len() { load64_safe(d, input + 8) } else { 0 };
                let b16 = hash16_sub(target_h8, target_h8_hi);
                let mut ii = bucket.head16_tbl.as_ref().unwrap()[b16] as usize;
                while ii > start_bound {
                    let idx = ii - 1;
                    if idx < cur_upper && h8_all[idx] == target_h8 {
                        let mm = base.wrapping_add(pos_all[idx] as usize);
                        if load32(d, mm + off) == target4 {
                            let ml2 = common(d, mm, input, 8, max_len);
                            if ml2 > best_len {
                                best_len = ml2;
                                best_dist = (input - mm) as u32;
                                if ml2 >= nice_len {
                                    return Token::reference(best_len, best_dist);
                                }
                                off = (best_len - 3) as usize;
                                target4 = load32(d, input + off);
                            }
                        }
                    }
                    ii = bucket.prev16[idx] as usize;
                }
                return if best_len > prev_len {
                    Token::reference(best_len, best_dist)
                } else {
                    Token::NONE
                };
            }

                        while c > 0 {
                c -= 1;
                let base_i = c * 8;
                let h_blk: &[u64; 8] = rem_h8[base_i..base_i + 8].try_into().unwrap();
                let mut any = false;
                for &v in h_blk {
                    any |= v == target_h8;
                }
                if any {
                    let p_blk: &[u16; 8] = rem_pos[base_i..base_i + 8].try_into().unwrap();
                    for j in (0..8).rev() {
                        if h_blk[j] == target_h8 {
                            let m = base.wrapping_add(p_blk[j] as usize);
                            if load32(d, m + off) == target4 {
                                let ml = common(d, m, input, 8, max_len);
                                if ml > best_len {
                                    best_len = ml;
                                    best_dist = (input - m) as u32;
                                    if ml >= nice_len {
                                        return Token::reference(best_len, best_dist);
                                    }
                                    off = (best_len - 3) as usize;
                                    target4 = load32(d, input + off);
                                    if best_len >= 15 && c * 8 >= SUB16_THRESHOLD {
                                        let cur_upper = start_bound + base_i + j;
                                        if !bucket.indexed16 {
                                            let shift = self.hash.total_shift;
                                            bucket.ensure_sub16(self.data, shift);
                                        }
                                        let pos_all = bucket.pos.as_slice();
                                        let h8_all = bucket.head8.as_slice();
                                        let target_h8_hi = if input + 8 < d.len() { load64_safe(d, input + 8) } else { 0 };
                                        let b16 = hash16_sub(target_h8, target_h8_hi);
                                        let mut ii = bucket.head16_tbl.as_ref().unwrap()[b16] as usize;
                                        while ii > start_bound {
                                            let idx = ii - 1;
                                            if idx < cur_upper && h8_all[idx] == target_h8 {
                                                let mm = base.wrapping_add(pos_all[idx] as usize);
                                                if load32(d, mm + off) == target4 {
                                                    let ml2 = common(d, mm, input, 8, max_len);
                                                    if ml2 > best_len {
                                                        best_len = ml2;
                                                        best_dist = (input - mm) as u32;
                                                        if ml2 >= nice_len {
                                                            return Token::reference(best_len, best_dist);
                                                        }
                                                        off = (best_len - 3) as usize;
                                                        target4 = load32(d, input + off);
                                                    }
                                                }
                                            }
                                            ii = bucket.prev16[idx] as usize;
                                        }
                                        return Token::reference(best_len, best_dist);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return if best_len > prev_len {
                Token::reference(best_len, best_dist)
            } else {
                Token::NONE
            };
        }

        // Unpromoted bucket: walk `prev` linked list; promote if chain takes >= 16 steps.
        let mut cur = hash_head;
        let mut dist = ref_pos.wrapping_sub(cur);
        if dist > h.max_dist_hop0 {
            return Token::NONE;
        }
        let prev: &[u16; TABLE] = &self.hash.prev;
        let mut chain = h.max_chain;
        let mut steps = 0u32;

        if best_len < 3 {
            let target3 = if input + 4 <= d.len() {
                Some(load32(d, input) & 0x00ff_ffff)
            } else {
                None
            };
            let (t0, t1, t2) = (d[input], d[input + 1], d[input + 2]);
            loop {
                steps += 1;
                let m = input - dist as usize;
                let hit = match target3 {
                    Some(t3) => (load32(d, m) & 0x00ff_ffff) == t3,
                    None => d[m] == t0 && d[m + 1] == t1 && d[m + 2] == t2,
                };
                if hit {
                    let ml = common(d, m, input, 3, max_len);
                    best_len = ml;
                    best_dist = dist;
                    if ml >= nice_len {
                        if steps >= 16 {
                            self.hash.promote_bucket(h_idx, self.data);
                        }
                        return Token::reference(best_len, best_dist);
                    }
                    cur = prev[ix(cur)] as u32;
                    dist = ref_pos.wrapping_sub(cur);
                    if cur == 0 || dist > max_dist || chain <= 1 {
                        if steps >= 16 {
                            self.hash.promote_bucket(h_idx, self.data);
                        }
                        return Token::reference(best_len, best_dist);
                    }
                    chain -= 1;
                    break;
                }
                cur = prev[ix(cur)] as u32;
                dist = ref_pos.wrapping_sub(cur);
                if cur == 0 || dist > max_dist || chain <= 1 {
                    if steps >= 16 {
                        self.hash.promote_bucket(h_idx, self.data);
                    }
                    return Token::NONE;
                }
                chain -= 1;
            }
        }

        let mut off = (best_len - 3) as usize;
        let mut target4 = load32(d, input + off);
        let target_head = load32(d, input);
        loop {
            steps += 1;
            let m = input - dist as usize;
            if load32(d, m + off) == target4 && load32(d, m) == target_head {
                let ml = common(d, m, input, 4, max_len);
                if ml > best_len {
                    best_len = ml;
                    best_dist = dist;
                    if ml >= nice_len {
                        break;
                    }
                    off = (ml - 3) as usize;
                    target4 = load32(d, input + off);
                }
            }
            cur = prev[ix(cur)] as u32;
            dist = ref_pos.wrapping_sub(cur);
            if cur == 0 || dist > max_dist || chain <= 1 {
                break;
            }
            chain -= 1;
        }
        if steps >= 16 {
            self.hash.promote_bucket(h_idx, self.data);
        }
        if best_len > prev_len {
            Token::reference(best_len, best_dist)
        } else {
            Token::NONE
        }
    }

    fn seq_match(&mut self, start_pos: u32, hash_head: u32, prev_len: u32, max_depth: u32) -> Token {
        let mut best = Token::NONE;
        let Some(h) = self.create_match_helper(prev_len, start_pos, max_depth) else {
            return best;
        };
        let d = self.data;
        let input = start_pos as usize;
        let c = d[input];
        self.seq.ensure_flat(c, d);

        let sp = &*self.seq.prev;
        let cd: &[u32; TABLE] = &self.hash.chain_depth;
        let hts = self.hash.total_shift;
        let head_depth = cd[ix(hash_head)];
        let rel_depth = |pos: u32| head_depth.wrapping_sub(cd[ix(pos.wrapping_sub(hts))]);
        let mut it = self.seq.iter_from_pos(start_pos);
        if !it.valid() {
            return best;
        }
        let mut cur_seq_len = self.seq.len(start_pos).min(h.max_len);
        let mut cur_max_dist = h.max_dist_hop1_plus;
        let mut best_len = prev_len;
        if cur_seq_len < MIN_MATCH {
            // start_pos is inside a longer run: the zlib quirk does not apply.
            cur_seq_len = it.len(sp).wrapping_sub(it.dist()).min(h.max_len);
            if cur_seq_len > prev_len && 1 <= h.max_dist_hop0 {
                best_len = cur_seq_len;
                best = Token::reference(cur_seq_len, 1);
            }
            if best_len >= h.nice_len || !it.next(sp) {
                return best;
            }
            if it.dist() > h.max_dist_hop1_plus.wrapping_add(it.len(sp)).wrapping_sub(MIN_MATCH) {
                return best;
            }
        } else {
            let min_dist_off = it.len(sp).wrapping_sub(MIN_MATCH);
            if it.dist() > h.max_dist_hop1_plus.wrapping_add(min_dist_off) {
                if it.dist() > h.max_dist_hop0.wrapping_add(min_dist_off) {
                    return best;
                }
                let latest_pos = h.start_pos.wrapping_sub(it.dist()).wrapping_add(min_dist_off);
                if rel_depth(latest_pos) == 0 {
                    cur_max_dist = h.max_dist_hop0;
                }
            }
        }

        let flat = &self.seq.flat[c as usize];
        let first_p = it.ref_pos.wrapping_sub(it.cur_dist) as u16;
        let end_idx = flat.pos.partition_point(|&p| p <= first_p);
        if end_idx == 0 {
            return best;
        }
        let ref_pos = it.ref_pos;
        let seq_shift = self.seq.total_shift;
        let hash_pos = self.hash.pos;
        let mut best_seq_len = cur_seq_len.min(best_len);
        let mut idx = end_idx;

        // Helper closure: evaluate one run at `i` with full exactness (including error/depth).
        // Returns `Some(final_token)` if we must return early, `None` to keep scanning.
        let eval_one = |i: usize,
                            cur_max_dist: &mut u32,
                            best_seq_len: &mut u32,
                            best_len: &mut u32,
                            best: &mut Token|
         -> Option<Token> {
            let it_len = flat.len[i] as u32;
            if it_len < *best_seq_len {
                return None;
            }
            let it_dist = ref_pos.wrapping_sub(flat.pos[i] as u32);
            let old_best_seq_len = *best_seq_len;
            *best_seq_len = cur_seq_len.min(it_len).min(h.nice_len);
            let best_dist = it_dist.wrapping_sub(it_len).wrapping_add(*best_seq_len);
            let mut error = 0u32;
            if best_dist > *cur_max_dist {
                error = best_dist - *cur_max_dist;
                if error > it_len.wrapping_sub(MIN_MATCH) {
                    return Some(*best);
                }
            }
            let depth = rel_depth(h.start_pos.wrapping_sub(best_dist).wrapping_add(error));
            if depth >= h.max_chain {
                error = error.wrapping_add(depth - h.max_chain + 1);
                if error > it_len.wrapping_sub(MIN_MATCH) {
                    return Some(*best);
                }
            }
            if error != 0 {
                if *best_seq_len > old_best_seq_len.max(MIN_MATCH - 1).wrapping_add(error) {
                    *best = Token::reference(*best_seq_len - error, best_dist.wrapping_sub(error));
                }
                return Some(*best);
            }
            if *best_seq_len == h.max_len {
                return Some(Token::reference(*best_seq_len, best_dist));
            }
            let m = input.wrapping_sub(best_dist as usize);
            let ml = *best_seq_len
                + suffix_compare(
                    d,
                    m.wrapping_add(*best_seq_len as usize),
                    input + *best_seq_len as usize,
                    (*best_len).max(*best_seq_len) - *best_seq_len,
                    h.max_len - *best_seq_len,
                );
            if ml > *best_len {
                *best_len = ml;
                *best = Token::reference(ml, best_dist);
                if *best_len >= h.nice_len {
                    return Some(*best);
                }
            }
            *cur_max_dist = h.max_dist_hop1_plus;
            None
        };

        // Evaluate the first run scalar (handles hop0 and any run starting at `hash_pos`).
        idx -= 1;
        if let Some(res) = eval_one(idx, &mut cur_max_dist, &mut best_seq_len, &mut best_len, &mut best) {
            return res;
        }
        // Also step past any run starting at >= hash_pos (rare lazy-match edge case).
        while idx > 0 && (flat.pos[idx - 1] as u32).wrapping_add(seq_shift) >= hash_pos {
            idx -= 1;
            if let Some(res) = eval_one(idx, &mut cur_max_dist, &mut best_seq_len, &mut best_len, &mut best) {
                return res;
            }
        }
        if idx == 0 {
            return best;
        }

        // Now `cur_max_dist == h.max_dist_hop1_plus` (unless first run was skipped due to `it_len < best_seq_len`,
        // in which case `cur_max_dist` is still valid because we only use `h.max_dist_hop1_plus` for safe_start).
        // Find the safe prefix `safe_start..idx` where EVERY run has:
        //   1) `ref_pos - pos[i] <= h.max_dist_hop1_plus` (so `best_dist <= cur_max_dist` always)
        //   2) `rel_depth(run_start_abs) < h.max_chain` (so `depth < h.max_chain` always, i.e. `error == 0`!)
        let min_safe_pos = ref_pos.saturating_sub(h.max_dist_hop1_plus);
        let safe_slice = &flat.pos[..idx];
        let safe_start = if cur_max_dist != h.max_dist_hop1_plus {
            idx // keep scalar if hop0 quirk still active
        } else {
            safe_slice.partition_point(|&p| {
                let pu = p as u32;
                if pu < min_safe_pos {
                    return true;
                }
                let abs_pos = pu.wrapping_add(seq_shift);
                rel_depth(abs_pos) >= h.max_chain
            })
        };

        // Inside `safe_start..idx`: `error == 0` is 100% guaranteed!
        // First advance until `best_seq_len == cur_seq_len` (at most a few runs).
        let target_len = cur_seq_len.min(h.nice_len);
        while idx > safe_start && best_seq_len < target_len {
            idx -= 1;
            if let Some(res) = eval_one(idx, &mut cur_max_dist, &mut best_seq_len, &mut best_len, &mut best) {
                return res;
            }
        }

        // Now `best_seq_len == target_len` AND `error == 0` for all `i in safe_start..idx`!
        // Every improving run MUST have `len[i] >= target_len` AND matching suffix bytes in `suf8[i]`!
        if idx > safe_start && best_seq_len == target_len {
            let need_u16 = target_len as u16;
            let target_suf = if input + target_len as usize <= d.len() {
                load64_safe(d, input + target_len as usize)
            } else {
                0
            };
            let mut suf_extra = best_len.saturating_sub(target_len);
            let mut suf_need = (suf_extra + 1).min(8);
            let mut suf_mask = if suf_need >= 8 { u64::MAX } else { (1u64 << (suf_need * 8)) - 1 };
            let mut target_masked = target_suf & suf_mask;

            let rem_pos = &flat.pos[safe_start..idx];
            let rem_len = &flat.len[safe_start..idx];
            let rem_suf = &flat.suf8[safe_start..idx];
            let n = rem_len.len();
            let chunks = n / 8;
            let aligned = chunks * 8;

            // Scalar tail after last 8-aligned chunk
            for i in (aligned..n).rev() {
                let it_len = rem_len[i];
                if it_len >= need_u16 && (rem_suf[i] & suf_mask) == target_masked {
                    let it_dist = ref_pos.wrapping_sub(rem_pos[i] as u32);
                    let best_dist = it_dist.wrapping_sub(it_len as u32).wrapping_add(target_len);
                    let m = input.wrapping_sub(best_dist as usize);
                    let ml = target_len
                        + suffix_compare(
                            d,
                            m.wrapping_add(target_len as usize),
                            input + target_len as usize,
                            suf_extra,
                            h.max_len - target_len,
                        );
                    if ml > best_len {
                        best_len = ml;
                        best = Token::reference(ml, best_dist);
                        if best_len >= h.nice_len {
                            return best;
                        }
                        suf_extra = best_len - target_len;
                        suf_need = (suf_extra + 1).min(8);
                        suf_mask = if suf_need >= 8 { u64::MAX } else { (1u64 << (suf_need * 8)) - 1 };
                        target_masked = target_suf & suf_mask;
                    }
                }
            }

            // 8-wide SIMD scan over `(rem_len >= need_u16) & ((rem_suf & suf_mask) == target_masked)`!
            let mut ch = chunks;
            while ch > 0 {
                ch -= 1;
                let bi = ch * 8;
                let l_blk: &[u16; 8] = rem_len[bi..bi + 8].try_into().unwrap();
                let s_blk: &[u64; 8] = rem_suf[bi..bi + 8].try_into().unwrap();
                let mut any = false;
                for k in 0..8 {
                    any |= (l_blk[k] >= need_u16) & ((s_blk[k] & suf_mask) == target_masked);
                }
                if any {
                    let p_blk: &[u16; 8] = rem_pos[bi..bi + 8].try_into().unwrap();
                    for k in (0..8).rev() {
                        if l_blk[k] >= need_u16 && (s_blk[k] & suf_mask) == target_masked {
                            let it_len = l_blk[k] as u32;
                            let it_dist = ref_pos.wrapping_sub(p_blk[k] as u32);
                            let best_dist = it_dist.wrapping_sub(it_len).wrapping_add(target_len);
                            let m = input.wrapping_sub(best_dist as usize);
                            let ml = target_len
                                + suffix_compare(
                                    d,
                                    m.wrapping_add(target_len as usize),
                                    input + target_len as usize,
                                    suf_extra,
                                    h.max_len - target_len,
                                );
                            if ml > best_len {
                                best_len = ml;
                                best = Token::reference(ml, best_dist);
                                if best_len >= h.nice_len {
                                    return best;
                                }
                                suf_extra = best_len - target_len;
                                suf_need = (suf_extra + 1).min(8);
                                suf_mask = if suf_need >= 8 { u64::MAX } else { (1u64 << (suf_need * 8)) - 1 };
                                target_masked = target_suf & suf_mask;
                            }
                        }
                    }
                }
            }
            idx = safe_start;
        }

        // Boundary runs `0..idx` (where distance or chain_depth may trigger early return).
        while idx > 0 {
            idx -= 1;
            if let Some(res) = eval_one(idx, &mut cur_max_dist, &mut best_seq_len, &mut best_len, &mut best) {
                return res;
            }
        }
        best
    }

    #[inline]
    fn chain_limit(&self, factor: u32) -> u32 {
        if self.params.zlib_compatible {
            0
        } else {
            factor << self.params.log2_of_max_chain_depth_m1
        }
    }

    fn predict_token(&mut self) -> Token {
        if self.cur_pos() == 0 || self.available() < MIN_MATCH {
            return Token::LITERAL;
        }
        let hash = self.calc_hash();
        let m = if self.pending.len > 1 {
            self.pending
        } else {
            let head = self.hash.get_head(hash);
            if !self.fast && self.seq.valid(self.cur_pos()) {
                self.seq_match(self.cur_pos(), head, self.prev_len, self.chain_limit(1))
            } else {
                self.find_match(hash, head, self.prev_len, 0, self.chain_limit(1))
            }
        };
        self.prev_len = 0;
        self.pending = Token::NONE;
        if m.len < MIN_MATCH {
            return Token::LITERAL;
        }
        if self.fast {
            return m;
        }
        if m.len == 3 && m.dist > TOO_FAR {
            return Token::LITERAL;
        }
        if m.len < self.config.max_lazy && self.available() >= m.len + 2 {
            let hash_next = self.calc_hash_next();
            let head_next = self.hash.get_head(hash_next);
            let mut next;
            if !self.fast && self.seq.valid(self.cur_pos() + 1) {
                next = self.seq_match(self.cur_pos() + 1, head_next, m.len, self.chain_limit(2));
            } else {
                next = self.find_match(hash_next, head_next, m.len, 1, self.chain_limit(2));
                if ((hash_next ^ hash) & self.hash.hash_mask as u32) == 0 {
                    let max_size = (self.available() - 1).min(MAX_MATCH);
                    let p = self.cur_pos() as usize;
                    let b = self.data[p];
                    let mut rle = 0u32;
                    while rle < max_size && self.data[p + 1 + rle as usize] == b {
                        rle += 1;
                    }
                    if rle > m.len && rle >= next.len {
                        next.len = rle;
                        next.dist = 1;
                    }
                }
            }
            if next.len > m.len {
                self.prev_len = m.len;
                self.pending = next;
                if !self.params.zlib_compatible {
                    self.prev_len = 0;
                    self.pending = Token::NONE;
                }
                return Token::LITERAL;
            }
        }
        m
    }

    fn repredict_reference(&mut self) -> Option<Token> {
        if self.cur_pos() == 0 || self.available() < MIN_MATCH {
            return None;
        }
        let hash = self.calc_hash();
        let head = self.hash.get_head(hash);
        let m = self.find_match(hash, head, 0, 0, 2 << self.params.log2_of_max_chain_depth_m1);
        self.prev_len = 0;
        self.pending = Token::NONE;
        (m.len >= MIN_MATCH).then_some(m)
    }

    fn first_match(&self, len: u32) -> u32 {
        let max_len = self.available().min(MAX_MATCH);
        if max_len < len.max(MIN_MATCH) {
            return 0;
        }
        let cur = self.cur_pos();
        let cur_max_dist = cur.min(self.window_size);
        let head = self.hash.get_head(self.calc_hash());
        let mut it = self.hash.iter_from_node(head, cur, cur_max_dist);
        if !it.valid {
            return 0;
        }
        let input = cur as usize;
        loop {
            let m = input - it.cur_dist as usize;
            if prefix_compare(self.data, m, input, len.wrapping_sub(1), len) >= len {
                return it.cur_dist;
            }
            if !it.next(&self.hash.prev) {
                return 0;
            }
        }
    }

    fn hop_match(&self, token: Token, hops: u32) -> u32 {
        if hops == 0 {
            return token.dist;
        }
        let cur = self.cur_pos();
        let max_len = self.available().min(MAX_MATCH);
        if max_len < token.len || token.dist > cur {
            return 0;
        }
        let cur_max_dist = cur.min(self.window_size);
        let mut it = self.hash.iter_from_pos(cur - token.dist, cur, cur_max_dist);
        if !it.valid {
            return 0;
        }
        let input = cur as usize;
        let target = input - token.dist as usize;
        let best_len = token.len;
        let mut todo = hops;
        while todo > 0 {
            if !it.next(&self.hash.prev) {
                break;
            }
            let m = input - it.cur_dist as usize;
            if prefix_compare(self.data, m, target, best_len.wrapping_sub(1), best_len) >= best_len {
                todo -= 1;
                if todo == 0 {
                    return it.cur_dist;
                }
            }
        }
        0
    }

    fn commit_token(&mut self, t: Token) {
        if self.fast && t.len > self.config.max_lazy {
            self.hash.skip_hash(self.data, t.len);
        } else {
            self.hash.update_hash(self.data, t.len);
        }
        self.seq.update_seq(self.data, t.len);
    }

    /// `decodeBlock`: rebuild one deflate block's tokens from predictions + corrections.
    pub fn decode_block(&mut self, c: &mut PredictionDecoder) -> Result<TokenBlock, PreflateError> {
        let fail = || Err(PreflateError("token prediction failed"));
        let mut block = TokenBlock::default();
        self.current_token_count = 0;
        self.prev_len = 0;
        self.pending = Token::NONE;
        let bt = c.m.block_type.decode(&mut c.d);
        match bt {
            0 => {
                block.kind = BlockType::Stored;
                block.uncompressed_len = c.value(16);
                if c.m.non_zero_padding.decode(&mut c.d) != 0 {
                    let count = c.value(3);
                    if count > 7 {
                        return fail();
                    }
                    block.padding_bit_count = count as u8;
                    if block.padding_bit_count > 0 {
                        let n = block.padding_bit_count as u32 - 1;
                        block.padding_bits = ((1u32 << n) + c.value(n)) as u8;
                    }
                }
                if block.uncompressed_len > self.available() {
                    return fail();
                }
                self.hash.update_hash(self.data, block.uncompressed_len);
                self.seq.update_seq(self.data, block.uncompressed_len);
                return Ok(block);
            }
            1 => block.kind = BlockType::DynamicHuff,
            2 => block.kind = BlockType::StaticHuff,
            _ => return fail(),
        }
        let mut check_eob = true;
        let mut blocksize = 0u32;
        if c.m.eob_misprediction.decode(&mut c.d) != 0 {
            let bits = c.value(5);
            blocksize = if bits >= 2 { c.value(bits.min(32)) } else { bits };
            check_eob = false;
            block.tokens.reserve(blocksize.min(1 << 20) as usize);
        } else {
            block.tokens.reserve(1 << (6 + self.params.mem_level.min(14)));
        }
        loop {
            let more = if check_eob {
                !(self.available() == 0 || self.current_token_count == self.max_token_count)
            } else {
                self.current_token_count < blocksize
            };
            if !more {
                break;
            }
            if self.available() == 0 {
                // Only reachable with a corrupt explicit block size.
                return fail();
            }
            let mut t = self.predict_token();
            if t.len == 1 {
                if c.m.lit_misprediction.decode(&mut c.d) == 0 {
                    block.tokens.push(t.into());
                    self.commit_token(t);
                    self.current_token_count += 1;
                    continue;
                }
                match self.repredict_reference() {
                    Some(r) => t = r,
                    None => return fail(),
                }
            } else if c.m.ref_misprediction.decode(&mut c.d) != 0 {
                t = Token::LITERAL;
                block.tokens.push(t.into());
                self.commit_token(t);
                self.current_token_count += 1;
                continue;
            }
            let new_len = c.m.len_correction.decode(&mut c.d, t.len, 3, 258);
            if new_len != t.len {
                let hops = c.m.dist_after_len_correction.decode(&mut c.d, 0, 0, 32767);
                t.len = new_len & 0x1ff;
                t.dist = self.first_match(t.len) & 0xffff;
                if hops != 0 {
                    t.dist = self.hop_match(t, hops) & 0xffff;
                }
                if t.len < 3 || t.len > 258 || t.dist == 0 {
                    return fail();
                }
            } else {
                let hops = c.m.dist_only_correction.decode(&mut c.d, 0, 0, 32767);
                if hops != 0 {
                    t.dist = self.hop_match(t, hops) & 0xffff;
                    if t.dist == 0 {
                        return fail();
                    }
                }
            }
            if t.len == 258 {
                t.irregular258 = c.m.irregular_len258.decode(&mut c.d) != 0;
            }
            if t.len > self.available() {
                return fail();
            }
            block.tokens.push(t.into());
            self.commit_token(t);
            self.current_token_count += 1;
        }
        Ok(block)
    }

    /// `decodeEOF` (last meta block only).
    pub fn decode_eof(&self, c: &mut PredictionDecoder) -> bool {
        if self.available() == 0 {
            return c.value(1) == 0;
        }
        false
    }
}
