//! Pure-Rust reimplementation of Shelwien's reflate `hif2raw` (deflate stream restorer).
//!
//! Reflate stores a deflate stream as its decompressed data ("raw") plus a "hif" diff. To
//! rebuild the exact original bits, `hif2raw` re-runs a zlib-style match finder over the raw
//! data, applies the token corrections coded in the hif with an adaptive binary range coder,
//! and serializes the resulting blocks with the Huffman tables described in the hif.
//!
//! This module is a clean-room port of the behaviour of `hif2raw_dll.dll` (as shipped with
//! XTool 0.9 based repacks), reverse engineered from its machine code and verified bit-exact
//! against it: all 530 reflate streams of the test repack (54.7 GB of `xt` output), plus
//! token-level logs of the DLL's block writer.

/// Rebuild the original deflate stream from reflate `raw` (decompressed) data and its `hif`
/// diff. `level` is the zlib level recorded by the encoder (it selects the match finder
/// parameters). `expected_len` is the size of the deflate stream as recorded by the container.
pub fn hif2raw(level: u8, raw: &[u8], hif: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let out = restore(level, raw, hif, expected_len);
    if out.len() != expected_len {
        return Err(format!("reflate restored {} bytes, expected {expected_len}", out.len()));
    }
    Ok(out)
}

/// Token capacity of a chunk buffer in hif2raw.
const TOKEN_CAP: usize = (0x41000 - 0x2a0) / 4;

fn restore(level: u8, raw: &[u8], hif: &[u8], expected_len: usize) -> Vec<u8> {
    let mut w = Writer::new(expected_len);
    // Every valid chunk writes at least one bit: bound the work on corrupt input.
    let mut chunks_left = expected_len as u64 * 8 + 64;
    let pad = decode(level, raw, hif, |h, d, t| {
        w.chunk(h, d, t);
        chunks_left = chunks_left.saturating_sub(1);
        !w.bad && w.out.len() <= expected_len && chunks_left > 0
    });
    if w.bad {
        return Vec::new();
    }
    w.finish(pad);
    w.out
}

/// Run the hif decoder, handing every finished chunk (header, tree description, token buffer)
/// to `chunk`, which returns `false` to stop early. Returns the bits that fill the last byte of
/// the stream.
pub(crate) fn decode(
    level: u8,
    raw: &[u8],
    hif: &[u8],
    mut chunk: impl FnMut(&ChunkHeader, &[u8; TREE_DESC], &[Token]) -> bool,
) -> u8 {
    let mut rc = Rc::new(hif);
    let mut m = Model::new();
    let mut e = Engine::new(level);
    let mut t = vec![0u8; T_SIZE];
    let mut h = ChunkHeader { bfinal: 0, btype: 0, flags: 0, pad: 0, count: 0 };
    let mut toks = vec![Token::default(); TOKEN_CAP];
    let mut first = true;
    let mut pos = 0u32;
    let mut corr_val = 0u32;
    let mut final_pad = 0u8;
    loop {
        let prev_h = h.clone();
        let prev_desc: [u8; TREE_DESC] = t[T_OUT..T_OUT + TREE_DESC].try_into().unwrap();
        if decode_header(&mut rc, &mut m, &mut h) {
            let mut pad = 0u32;
            for i in 0..8 {
                pad |= rc.direct() << i;
            }
            if !first {
                let mut ph = prev_h;
                ph.flags |= 2;
                ph.pad = pad as u8;
                final_pad = pad as u8;
                chunk(&ph, &prev_desc, &toks);
            }
            break;
        }
        if !first && !chunk(&prev_h, &prev_desc, &toks) {
            break;
        }
        first = false;

        let count = h.count as usize;
        let mut k = 0usize;
        let mut corr_cnt = 0x7fff_ffffu32;
        let special = |c: u32| c | 0x8000_0000 == 0xffff_ffff;
        'tokens: while k < count {
            if special(corr_cnt) {
                let p = m.corr_more;
                let bit = rc.bit(p);
                let (r, rate) = if bit == 1 { (0x7fff, 0xba2) } else { (0x3945, 0x4f) };
                let x = ((p as i32) + r - 0x8000).wrapping_mul(rate) >> 15;
                let v = p as i32 + bit as i32 - x;
                m.corr_more = if v < 0x7fff { v as u16 } else { 0x7fff };
                if bit == 1 {
                    let (c, v) = decode_correction(&mut rc, &mut m);
                    corr_cnt = c;
                    if c & 0x8000_0000 == 0 {
                        corr_val = v;
                    } else {
                        corr_val = 0;
                    }
                } else {
                    corr_cnt = 0xc000_0000;
                }
            }
            let mut tok = Token::default();
            let mut emitted;
            loop {
                if pos as usize >= raw.len() {
                    break 'tokens;
                }
                let look = (raw.len() - pos as usize) as i32;
                emitted = false;
                if e.step(raw, pos, look) {
                    if h.btype == 0 {
                        let v = raw[pos as usize] as u32;
                        e.out_dist = 0;
                        e.out_len = v;
                        e.match_len = 1;
                        tok = Token { dist: 0, len: v as u16 };
                        if !special(corr_cnt) {
                            corr_cnt = corr_cnt.wrapping_sub(1);
                            emitted = true;
                        }
                    } else if !special(corr_cnt) {
                        corr_cnt = corr_cnt.wrapping_sub(1);
                        if !special(corr_cnt) {
                            tok = Token { dist: e.out_dist as u16, len: e.out_len as u16 };
                        } else {
                            let (dist, len) = if corr_cnt & 0x8000_0000 != 0 {
                                if corr_val >> 16 >= 0x103 {
                                    let l = corr_val >> 16;
                                    let idx = corr_val.wrapping_sub(1) & 0xffff;
                                    corr_val = e.nth_candidate(raw, pos, look, idx).wrapping_sub((l - 0x103) << 16);
                                }
                                (corr_val & 0xffff, corr_val >> 16)
                            } else {
                                (0, raw[pos as usize] as u32)
                            };
                            e.out_dist = dist;
                            e.out_len = len;
                            e.match_len = if dist == 0 && corr_cnt & 0x8000_0000 == 0 { 1 } else { len };
                            e.pending_len = 0;
                            e.pending = false;
                            e.skip = 0;
                            tok = Token { dist: dist as u16, len: len as u16 };
                        }
                        emitted = true;
                    }
                    e.after(raw, pos);
                    pos += 1;
                    break;
                }
                e.after(raw, pos);
                pos += 1;
            }
            if emitted {
                toks[k] = tok;
                k += 1;
            }
        }

        if !m.cont_prev2 && h.btype == 2 {
            let mut freq = [0u32; 573];
            let mut freq_dist = [0u32; 30];
            freq[256] = 1;
            for tk in &toks[..count] {
                // Out-of-range symbols only occur in corrupt data; they are ignored here and
                // rejected by the writer.
                if tk.dist == 0 {
                    if let Some(f) = freq.get_mut(tk.len as usize) {
                        *f += 1;
                    }
                } else {
                    let lc = (TABLES.length_code[(tk.len as usize).wrapping_sub(3) & 0xff] as usize)
                        .wrapping_sub((tk.dist > 0x8000) as usize);
                    if let Some(f) = freq.get_mut(0x101usize.wrapping_add(lc)) {
                        *f += 1;
                    }
                    freq_dist[d_code((tk.dist as usize - 1) & 0x7fff)] += 1;
                }
            }
            predict_desc(&mut t, &mut freq[..286], &mut freq_dist);
            decode_trees(&mut rc, &mut m, &mut t);
        }
    }
    final_pad
}

// ---------------------------------------------------------------------------------------------
// zlib static tables

pub(crate) struct Tables {
    pub length_code: [u8; 256],
    pub dist_code: [u8; 512],
    pub base_length: [u16; 29],
    pub base_dist: [u16; 30],
}

pub(crate) const EXTRA_LBITS: [u8; 29] =
    [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
pub(crate) const EXTRA_DBITS: [u8; 30] =
    [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

pub(crate) const TABLES: Tables = build_tables();

const fn build_tables() -> Tables {
    let mut t = Tables { length_code: [0; 256], dist_code: [0; 512], base_length: [0; 29], base_dist: [0; 30] };
    let mut length = 0usize;
    let mut code = 0;
    while code < 28 {
        t.base_length[code] = length as u16;
        let mut n = 0;
        while n < (1 << EXTRA_LBITS[code]) {
            t.length_code[length] = code as u8;
            length += 1;
            n += 1;
        }
        code += 1;
    }
    // length 258 (index 255) uses code 28; zlib overwrites the last entry.
    t.length_code[length - 1] = code as u8;
    let mut dist = 0usize;
    code = 0;
    while code < 16 {
        t.base_dist[code] = dist as u16;
        let mut n = 0;
        while n < (1 << EXTRA_DBITS[code]) {
            t.dist_code[dist] = code as u8;
            dist += 1;
            n += 1;
        }
        code += 1;
    }
    dist >>= 7;
    while code < 30 {
        t.base_dist[code] = (dist << 7) as u16;
        let mut n = 0;
        while n < (1 << (EXTRA_DBITS[code] - 7)) {
            t.dist_code[256 + dist] = code as u8;
            dist += 1;
            n += 1;
        }
        code += 1;
    }
    t
}

#[inline]
pub(crate) fn d_code(dist: usize) -> usize {
    if dist < 256 { TABLES.dist_code[dist] as usize } else { TABLES.dist_code[256 + (dist >> 7)] as usize }
}

// ---------------------------------------------------------------------------------------------
// Chunk description shared by the decoder and the writer

/// Size of the code-length description of a dynamic block: `[hclen, hlit-256, hdist,
/// cl_len[19], (symbol, repeat)*]`.
pub(crate) const TREE_DESC: usize = 0x298;

#[derive(Clone)]
pub(crate) struct ChunkHeader {
    /// BFINAL bit of the deflate block.
    pub bfinal: u8,
    /// BTYPE of the deflate block.
    pub btype: u8,
    /// bit0: the deflate block continues in the next chunk (no EOB); bit1: `pad` holds the bits
    /// that fill the last byte of the stream.
    pub flags: u8,
    /// Stored blocks: alignment bits; last chunk: trailing bits of the stream.
    pub pad: u8,
    /// Number of tokens in the chunk.
    pub count: u32,
}

/// A token: `dist == 0` is a literal (`len` = byte); otherwise a match with `dist & 0x7fff` and
/// length `len`; `dist > 0x8000` marks length 258 coded as symbol 284 + 31.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Token {
    pub dist: u16,
    pub len: u16,
}

// ---------------------------------------------------------------------------------------------
// Deflate writer

pub(crate) struct Writer {
    pub out: Vec<u8>,
    /// Set when a chunk cannot be serialized (corrupt input).
    pub bad: bool,
    bitbuf: u32,
    bitcnt: u32,
    /// The previous chunk had the "continues" flag.
    cont: bool,
    lit_code: [u16; 288],
    lit_len: [u8; 288],
    dist_code: [u16; 30],
    dist_len: [u8; 30],
}

fn reverse(code: u32, len: u32) -> u32 {
    let mut r = 0;
    let mut c = code;
    for _ in 0..len {
        r = (r << 1) | (c & 1);
        c >>= 1;
    }
    r
}

/// Canonical (bit reversed, LSB first) codes for `lens`.
fn canonical(lens: &[u8], codes: &mut [u16]) {
    let mut count = [0u16; 16];
    for &l in lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..16 {
        code = (code + count[bits - 1] as u32) << 1;
        next[bits] = code;
    }
    for (s, &l) in lens.iter().enumerate() {
        if l != 0 {
            codes[s] = reverse(next[l as usize], l as u32) as u16;
            next[l as usize] += 1;
        }
    }
}

const CL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

impl Writer {
    pub fn new(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bad: false,
            bitbuf: 0,
            bitcnt: 0,
            cont: false,
            lit_code: [0; 288],
            lit_len: [0; 288],
            dist_code: [0; 30],
            dist_len: [0; 30],
        }
    }

    #[inline]
    fn put(&mut self, value: u32, bits: u32) {
        self.bitbuf = self.bitbuf.wrapping_add(value << self.bitcnt);
        self.bitcnt += bits;
        while self.bitcnt > 7 {
            self.out.push(self.bitbuf as u8);
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
        }
    }

    /// Serialize one chunk.
    pub fn chunk(&mut self, h: &ChunkHeader, desc: &[u8; TREE_DESC], toks: &[Token]) {
        if !self.cont {
            self.put(h.bfinal as u32, 1);
            self.put(h.btype as u32, 2);
            match h.btype {
                0 => {
                    let mut pad = h.pad as u32;
                    while self.bitcnt != 0 {
                        self.put(pad & 1, 1);
                        pad >>= 1;
                    }
                    let n = h.count;
                    self.out.extend_from_slice(&[n as u8, (n >> 8) as u8, !n as u8, !(n >> 8) as u8]);
                }
                1 => {
                    let mut ll = [0u8; 288];
                    ll[..144].fill(8);
                    ll[144..256].fill(9);
                    ll[256..280].fill(7);
                    ll[280..].fill(8);
                    self.lit_len = ll;
                    self.dist_len = [5; 30];
                    canonical(&self.lit_len, &mut self.lit_code);
                    canonical(&self.dist_len, &mut self.dist_code);
                }
                _ => self.dynamic_header(desc),
            }
        }
        let n = (h.count as usize).min(toks.len());
        if h.btype == 0 {
            self.out.extend(toks[..n].iter().map(|t| t.len as u8));
        } else {
            for t in &toks[..n] {
                if t.dist == 0 {
                    let s = t.len as usize;
                    if s > 255 {
                        self.bad = true;
                        return;
                    }
                    self.put(self.lit_code[s] as u32, self.lit_len[s] as u32);
                } else {
                    let lv = (t.len as usize).wrapping_sub(3);
                    let Some(code) = TABLES.length_code.get(lv).and_then(|&c| (c as usize).checked_sub((t.dist > 0x8000) as usize)) else {
                        self.bad = true;
                        return;
                    };
                    self.put(self.lit_code[code + 257] as u32, self.lit_len[code + 257] as u32);
                    let eb = EXTRA_LBITS[code] as u32;
                    if eb != 0 {
                        self.put((lv - TABLES.base_length[code] as usize) as u32, eb);
                    }
                    let d = (t.dist as usize - 1) & 0x7fff;
                    let dc = d_code(d);
                    self.put(self.dist_code[dc] as u32, self.dist_len[dc] as u32);
                    let eb = EXTRA_DBITS[dc] as u32;
                    if eb != 0 {
                        self.put((d - TABLES.base_dist[dc] as usize) as u32, eb);
                    }
                }
            }
            if h.flags & 1 == 0 {
                self.put(self.lit_code[256] as u32, self.lit_len[256] as u32);
            }
        }
        self.cont = h.flags & 1 != 0;
    }

    fn dynamic_header(&mut self, desc: &[u8; TREE_DESC]) {
        let hclen = desc[0] as u32;
        let hlit = desc[1] as u32 + 256;
        let hdist = desc[2] as u32;
        if !(4..=19).contains(&hclen) || hlit > 288 || hdist > 32 {
            self.bad = true;
            return;
        }
        self.put(hlit.wrapping_sub(257), 5);
        self.put(hdist.wrapping_sub(1), 5);
        self.put(hclen - 4, 4);
        let cl = &desc[3..22];
        for &s in &CL_ORDER[..hclen as usize] {
            self.put(cl[s] as u32, 3);
        }
        let mut cl_code = [0u16; 19];
        canonical(cl, &mut cl_code);
        let total = (hlit + hdist) as usize;
        let mut lens = [0u8; 288 + 32 + 256];
        let mut n = 0usize;
        let mut p = 22;
        while n < total {
            if p + 1 >= TREE_DESC || desc[p] > 18 {
                self.bad = true;
                return;
            }
            let sym = desc[p] as usize;
            let extra = desc[p + 1] as u32;
            p += 2;
            let rep = extra + (extra < 1) as u32;
            self.put(cl_code[sym] as u32, cl[sym] as u32);
            let val = match sym {
                16 => {
                    self.put(rep.wrapping_sub(3), 2);
                    lens[n.wrapping_sub(1) % lens.len()]
                }
                17 => {
                    self.put(rep.wrapping_sub(3), 3);
                    0
                }
                18 => {
                    self.put(rep.wrapping_sub(11), 7);
                    0
                }
                _ => sym as u8,
            };
            for _ in 0..rep {
                if n < lens.len() {
                    lens[n] = val;
                }
                n += 1;
            }
        }
        self.lit_len = [0; 288];
        self.lit_len[..hlit as usize].copy_from_slice(&lens[..hlit as usize]);
        self.dist_len = [0; 30];
        let nd = (hdist as usize).min(30);
        self.dist_len[..nd].copy_from_slice(&lens[hlit as usize..hlit as usize + nd]);
        self.lit_code = [0; 288];
        self.dist_code = [0; 30];
        canonical(&self.lit_len, &mut self.lit_code);
        canonical(&self.dist_len, &mut self.dist_code);
    }

    /// Fill the last partial byte with `pad` bits and flush.
    pub fn finish(&mut self, mut pad: u8) {
        while self.bitcnt != 0 {
            self.put(pad as u32 & 1, 1);
            pad >>= 1;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Binary range decoder (carry-less, 15-bit probabilities, 0xFF past the end of the input)

struct Rc<'a> {
    src: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl<'a> Rc<'a> {
    fn new(src: &'a [u8]) -> Self {
        let mut rc = Rc { src, pos: 0, range: 0xffff_ffff, code: 0 };
        for _ in 0..4 {
            rc.code = (rc.code << 8).wrapping_add(rc.byte());
        }
        rc
    }

    #[inline]
    fn byte(&mut self) -> u32 {
        match self.src.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                b as u32
            }
            None => 0xff,
        }
    }

    #[inline]
    fn normalize(&mut self) {
        while self.range < 1 << 24 {
            self.range <<= 8;
            self.code = (self.code << 8).wrapping_add(self.byte());
        }
    }

    /// Decode one bit with probability `p` (15 bit, probability of 0).
    #[inline]
    fn bit(&mut self, p: u16) -> u32 {
        let bound = ((self.range as u64 * ((p as u64) << 17)) >> 32) as u32;
        let bit = if self.code >= bound {
            self.range -= bound;
            self.code -= bound;
            1
        } else {
            self.range = bound;
            0
        };
        self.normalize();
        bit
    }

    /// Decode one equiprobable bit.
    #[inline]
    fn direct(&mut self) -> u32 {
        let bound = self.range >> 1;
        let bit = if self.code >= bound {
            self.range -= bound;
            self.code -= bound;
            1
        } else {
            self.range = bound;
            0
        };
        self.normalize();
        bit
    }

    /// Decode a bit and adapt `p` with the counter parameters `(k, r, c)`:
    /// `p += bit - (((p + (bit ? k : 0)) * r + c) >> 15)`, saturated at 0x7fff.
    #[inline]
    fn adapt(&mut self, p: &mut u16, k: i32, r: i32, c: i32) -> u32 {
        let bit = self.bit(*p);
        *p = update(*p, bit, k, r, c);
        bit
    }

    /// `n`-bit binary tree decode, MSB first, contexts `ctr[base + node]`, node starting at 1.
    #[inline]
    fn tree(&mut self, ctr: &mut [u16], base: usize, n: u32, k: i32, r: i32, c: i32) -> u32 {
        let mut node = 1u32;
        for _ in 0..n {
            let b = self.adapt(&mut ctr[base + node as usize], k, r, c);
            node = 2 * node + b;
        }
        node
    }
}

#[inline]
fn update(p: u16, bit: u32, k: i32, r: i32, c: i32) -> u16 {
    let t = (p as i32).wrapping_add(-(bit as i32) & k);
    let x = t.wrapping_mul(r).wrapping_add(c) >> 15;
    let v = (p as i32).wrapping_add(bit as i32).wrapping_sub(x);
    if v >= 0x7fff { 0x7fff } else { v as u16 }
}

// ---------------------------------------------------------------------------------------------
// Adaptive model state (counter layout and initial values as in hif2raw)

struct Model {
    sym_flag: [u16; 80],
    sym_tree: Vec<u16>,
    bfinal: u16,
    stored: u16,
    dynamic: u16,
    count_tree: Vec<u16>,
    cont: u16,
    cont_prev: bool,
    cont_prev2: bool,
    stored_pad: u16,
    count_7fff: u16,
    count_1000: u16,
    hist1: u32,
    hist2: u32,
    hist3: u32,
    corr_more: u16,
    corr_lit: [u16; 2],
    corr_zero: [u16; 30],
    corr_ehi: [u16; 4],
    corr_elen: [u16; 32],
    corr_lexp: [u16; 224],
    bits: Vec<u16>,
    corr_len: Vec<u16>,
}

impl Model {
    fn new() -> Self {
        Model {
            sym_flag: [0x7009; 80],
            sym_tree: vec![0x3c01; 0xc600],
            bfinal: 0x7009,
            stored: 0x7645,
            dynamic: 0x0001,
            count_tree: vec![0x4001; 0x10000],
            cont: 0x7009,
            cont_prev: false,
            cont_prev2: false,
            stored_pad: 0x7fff,
            count_7fff: 0x5029,
            count_1000: 0x4209,
            hist1: 0,
            hist2: 0,
            hist3: 0,
            corr_more: 1,
            corr_lit: [0x3c01; 2],
            corr_zero: [0x3f01; 30],
            corr_ehi: [1; 4],
            corr_elen: [0x6797; 32],
            corr_lexp: [0x7301; 224],
            bits: vec![0x4a01; 0x20000],
            corr_len: vec![0x7fc1; 0x800],
        }
    }
}

/// Probability of the static "end of hif" flag.
const P_EOF: u16 = 0x7e01;

/// Decode a value with the generic "same as predicted?" + n-bit tree coder (`sub_180005300`).
/// Returns the last decoded bit (the "changed" flag when no tree bits are coded).
#[allow(clippy::too_many_arguments)]
fn sym(rc: &mut Rc, m: &mut Model, ctx: u32, out: &mut u32, base: u32, pred: u32, nbits: u32, forced: bool, rate: i32, off: i32) -> u32 {
    const CTX_A: [u8; 11] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    const CTX_B: [u8; 41] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 2, 3, 3, 4, 5, 6, 6, 6, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
        8, 8, 8,
    ];
    const CTX_C: [u8; 41] = [
        0, 1, 1, 1, 1, 1, 2, 3, 3, 4, 5, 6, 7, 7, 7, 8, 8, 9, 10, 11, 11, 11, 11, 11, 12, 13, 14, 15, 15, 15, 15, 15, 15,
        15, 15, 15, 15, 15, 15, 15, 15,
    ];
    let c = ctx.min(40) as usize;
    let ctx_tree = CTX_A[nbits.min(10) as usize] as usize * 9 + CTX_B[c] as usize;
    let ctx_flag = CTX_C[c] as usize + 16 * ((nbits > 2) as usize + (nbits > 3) as usize + (nbits > 4) as usize + (nbits > 5) as usize);
    let mut bit = 1;
    if !forced {
        bit = rc.adapt(&mut m.sym_flag[ctx_flag], 0x7fde, 0x8000, 0xc008_8000u32 as i32);
        if bit == 0 {
            *out = pred;
            return 0;
        }
    }
    let mut node = 1u32;
    let k = 0x8000 - 2 * off;
    let cc = rate.wrapping_mul(off).wrapping_sub(rate.wrapping_shl(15));
    for _ in 0..nbits {
        bit = rc.adapt(&mut m.sym_tree[(ctx_tree << 9) + node as usize], k, rate, cc);
        node = 2 * node + bit;
    }
    *out = base.wrapping_add(node.wrapping_sub(1 << nbits));
    bit
}

// ---------------------------------------------------------------------------------------------
// Chunk header (`sub_180001a90`)

/// Decode the next chunk header into `h`. Returns `true` at the end of the hif stream.
fn decode_header(rc: &mut Rc, m: &mut Model, h: &mut ChunkHeader) -> bool {
    if rc.bit(P_EOF) == 1 {
        return true;
    }
    let cont = rc.adapt(&mut m.cont, 0x7ff6, 0x7878, -1010410920);
    h.flags = ((h.flags & !1) | cont as u8) & 0xe1;
    h.pad = 0;
    if !m.cont_prev {
        h.bfinal = rc.adapt(&mut m.bfinal, 0x7eec, 0xba2, -97172140) as u8;
        if rc.adapt(&mut m.dynamic, 0x7cfe, 0x8000, -0x3f3f8000) == 1 {
            h.btype = 2;
        } else if rc.adapt(&mut m.stored, 0x7bbe, 6553, -211157319) == 1 {
            h.btype = 0;
            if rc.adapt(&mut m.stored_pad, 0x7ffe, 0x8000, -0x3fff8000) == 1 {
                let mut v = 0u32;
                for _ in 0..7 {
                    v = 2 * v + rc.direct();
                }
                h.pad = v as u8;
            } else {
                h.pad = 0;
            }
        } else {
            h.btype = 1;
            h.pad = 0;
        }
    }
    h.count = if h.flags & 1 != 0 {
        0x10000
    } else if rc.adapt(&mut m.count_7fff, 0x7fee, 5041, -165138119) == 1 {
        0x7fff
    } else if rc.adapt(&mut m.count_1000, 0x7ffe, 0x6666, -858954138) == 1 {
        0x1000
    } else {
        rc.tree(&mut m.count_tree, 0, 16, 0x7ffe, 0x8000, -0x3fff8000) & 0xffff
    };
    m.cont_prev2 = m.cont_prev;
    m.cont_prev = h.flags & 1 != 0;
    false
}

// ---------------------------------------------------------------------------------------------
// Token corrections (`sub_1800038c0`)

/// Decode the next correction: returns `(count, value)` where `count` is the number of
/// predicted tokens to keep before the corrected one (bit 31: the correction is a literal),
/// and `value` is `((len + 3) << 16) | dist` for a match correction.
fn decode_correction(rc: &mut Rc, m: &mut Model) -> (u32, u32) {
    let h1 = m.hist1 >> 28;
    let s = (h1 > 14) as usize;
    let lit = rc.adapt(&mut m.corr_lit[s], 0x77fe, 0xf6, 0xff88_d8f6u32 as i32);
    let h2 = m.hist2 >> 28;
    let c1 = (h1 > 3) as usize + (h1 > 7) as usize + (h1 > 11) as usize + (h1 > 14) as usize;
    let c2 = (h2 > 0) as usize + (h2 > 4) as usize + (h2 > 7) as usize + (h2 > 11) as usize + (h2 > 14) as usize;
    m.hist1 = (lit << 31).wrapping_add(m.hist1 >> 1);
    let zero = rc.adapt(&mut m.corr_zero[6 * c1 + c2], 0x765e, 0x243, 0xfee9_64b3u32 as i32);
    m.hist2 = (zero << 31).wrapping_add(m.hist2 >> 1);
    let count = if zero == 1 {
        0
    } else {
        let node = rc.tree(&mut m.corr_elen, 0, 5, 0x7fd0, 0x29c, 0xfeb2_3ea0u32 as i32);
        let e = node - 32;
        if e == 0 {
            1
        } else if e >= 16 {
            let mut v = 0u32;
            for _ in 0..e {
                v = 2 * v + rc.direct();
            }
            v | (1u32 << e)
        } else {
            rc.tree(&mut m.bits, 1usize << e, e, 0x79fe, 0x8c, 0xffbb_a48cu32 as i32)
        }
    };
    let count = count | (lit.wrapping_neg() & 0x8000_0000);
    if count & 0x8000_0000 != 0 {
        return (count, 0);
    }
    let h3 = m.hist3 >> 28;
    let ci = (h3 > 7) as usize + 2 * (h1 > 7) as usize;
    let hi = rc.adapt(&mut m.corr_ehi[ci], 0x7ffe, 0x8000, 0xc000_8000u32 as i32);
    m.hist3 = (hi << 31).wrapping_add(m.hist3 >> 1);
    let node = rc.tree(&mut m.corr_len, ((hi as usize) + 2 * ci) << 8, 8, 0x7ffe, 0x100, 0xff80_0100u32 as i32);
    let l = (node - 256) | (hi << 8);
    let lc = (l != 0) as usize + (l > 1) as usize + (l > 2) as usize + (l > 3) as usize + (l > 16) as usize + (l > 43) as usize;
    let node = rc.tree(&mut m.corr_lexp, ((hi as usize) + 2 * lc) << 4, 4, 0x7ffe, 0xba, 0xffa3_00bau32 as i32);
    let d = if node == 16 {
        1
    } else {
        let e2 = node - 16;
        let base = ((hi as usize) << 16) + (1usize << e2);
        rc.tree(&mut m.bits, base, e2, 0x77fe, 0x88, -0x41df78)
    };
    (count, (l << 16).wrapping_add(d).wrapping_add(0x30000))
}

// ---------------------------------------------------------------------------------------------
// Huffman code lengths (zlib `build_tree` + `gen_bitlen`, `sub_180002e20`)

/// Compute Huffman code lengths for `freq[..elems]` limited to `max_length` bits, exactly like
/// zlib's `build_tree` (heap order, depth tie breaks, overflow fix-up), except that the forced
/// nodes of an all-zero alphabet are 1 and 2 (hif2raw starts `max_code` at 0). Forced nodes get
/// frequency 1 in `freq`. Returns the index of the last non-zero length plus one.
fn build_tree(freq: &mut [u32], elems: usize, lens: &mut [u8], max_length: u32) -> usize {
    const HEAP_SIZE: usize = 573;
    let mut heap = [0usize; HEAP_SIZE + 1];
    let mut f = [0u32; HEAP_SIZE];
    let mut depth = [0u8; HEAP_SIZE];
    let mut dad = [0usize; HEAP_SIZE];
    let mut len = [0u8; HEAP_SIZE];
    let mut heap_len = 0usize;
    let mut max_code = 0usize;
    for (n, &fr) in freq[..elems].iter().enumerate() {
        if fr != 0 {
            heap_len += 1;
            heap[heap_len] = n;
            max_code = n;
        }
    }
    while heap_len < 2 {
        let node = if max_code < 2 {
            max_code += 1;
            max_code
        } else {
            0
        };
        heap_len += 1;
        heap[heap_len] = node;
        freq[node] = 1;
    }
    f[..elems].copy_from_slice(&freq[..elems]);
    let smaller = |f: &[u32], depth: &[u8], n: usize, m: usize| f[n] < f[m] || (f[n] == f[m] && depth[n] <= depth[m]);
    let pqdownheap = |heap: &mut [usize], heap_len: usize, f: &[u32], depth: &[u8], mut k: usize| {
        let v = heap[k];
        let mut j = k << 1;
        while j <= heap_len {
            if j < heap_len && smaller(f, depth, heap[j + 1], heap[j]) {
                j += 1;
            }
            if smaller(f, depth, v, heap[j]) {
                break;
            }
            heap[k] = heap[j];
            k = j;
            j <<= 1;
        }
        heap[k] = v;
    };
    let mut n = heap_len / 2;
    while n >= 1 {
        pqdownheap(&mut heap, heap_len, &f, &depth, n);
        n -= 1;
    }
    let mut node = elems;
    let mut heap_max = HEAP_SIZE;
    loop {
        let n = heap[1];
        heap[1] = heap[heap_len];
        heap_len -= 1;
        pqdownheap(&mut heap, heap_len, &f, &depth, 1);
        let m = heap[1];
        heap_max -= 1;
        heap[heap_max] = n;
        heap_max -= 1;
        heap[heap_max] = m;
        f[node] = f[n].wrapping_add(f[m]);
        depth[node] = depth[n].max(depth[m]) + 1;
        dad[n] = node;
        dad[m] = node;
        heap[1] = node;
        node += 1;
        pqdownheap(&mut heap, heap_len, &f, &depth, 1);
        if heap_len < 2 {
            break;
        }
    }
    heap_max -= 1;
    heap[heap_max] = heap[1];

    // gen_bitlen
    let mut bl_count = [0u16; 16];
    len[heap[heap_max]] = 0;
    let mut overflow = 0i32;
    for &n in &heap[heap_max + 1..HEAP_SIZE] {
        let mut bits = len[dad[n]] as u32 + 1;
        if bits > max_length {
            bits = max_length;
            overflow += 1;
        }
        len[n] = bits as u8;
        if n <= max_code {
            bl_count[bits as usize] += 1;
        }
    }
    if overflow != 0 {
        let ml = max_length as usize;
        for _ in 0..(overflow + 1) / 2 {
            let mut bits = ml - 1;
            while bl_count[bits] == 0 {
                bits -= 1;
            }
            bl_count[bits] -= 1;
            bl_count[bits + 1] += 2;
            bl_count[ml] -= 1;
        }
        let mut h = HEAP_SIZE;
        for bits in (1..=ml).rev() {
            let mut n = bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = heap[h];
                if m > max_code {
                    continue;
                }
                len[m] = bits as u8;
                n -= 1;
            }
        }
    }
    let mut last = 0;
    for n in 0..elems {
        lens[n] = len[n];
        if len[n] > 0 {
            last = n + 1;
        }
    }
    last
}

// ---------------------------------------------------------------------------------------------
// Dynamic tree descriptions. hif2raw keeps them in one memory area; the same layout is used
// here because the decoder reads past the logical ends of some arrays in corner cases.

/// Tree description of the current block (copied into each chunk).
const T_OUT: usize = 0x000;
/// Prediction: zlib's description of the block's token frequencies, then the RLE of the
/// decoded code lengths.
const T_PRED: usize = 0x798;
/// `u16` per byte of `T_PRED` pairs: first code length index covered by that pair.
const T_POS: usize = 0xa30;
/// Decoded `[hclen, hlit, hdist, cl[19], lens[320]]`.
const T_NEW: usize = 0xf30;
/// Copy of the predicted header and the predicted expanded code lengths.
const T_PHDR: usize = 0x1086;
const T_PLENS: usize = 0x109c;
const T_SIZE: usize = 0x1400;

const BL_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// zlib `scan_tree`/`send_tree` run-length coding of `lens`. `emit(sym, count)` is called with
/// `count` = repeat count for 16/17/18 and 0 for plain lengths; `first` is the index of the
/// first length covered by the emitted pair.
fn rle_lens(lens: &[u8], mut emit: impl FnMut(u8, u8, usize)) {
    let n = lens.len();
    if n == 0 {
        return;
    }
    let max_code = n - 1;
    let mut prevlen: i32 = -1;
    let mut nextlen = lens[0] as i32;
    let mut count = 0i32;
    let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
    for k in 0..n {
        let curlen = nextlen;
        nextlen = if k < max_code { lens[k + 1] as i32 } else { 0xff };
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        }
        let start = k + 1 - count as usize;
        if count < min_count {
            for i in 0..count as usize {
                emit(curlen as u8, 0, start + i);
            }
        } else if curlen != 0 {
            let mut c = count;
            let mut s = start;
            if curlen != prevlen {
                emit(curlen as u8, 0, s);
                c -= 1;
                s += 1;
            }
            emit(16, c as u8, s);
        } else if count < 11 {
            emit(17, count as u8, start);
        } else {
            emit(18, count as u8, start);
        }
        count = 0;
        prevlen = curlen;
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        } else if curlen == nextlen {
            max_count = 6;
            min_count = 3;
        } else {
            max_count = 7;
            min_count = 4;
        }
    }
}

/// `sub_180002760`: zlib's dynamic tree description for the given frequencies, into `T_PRED`.
fn predict_desc(t: &mut [u8], freq_lit: &mut [u32], freq_dist: &mut [u32]) {
    let mut ll = [0u8; 286];
    let mut dl = [0u8; 30];
    let hlit = build_tree(freq_lit, 286, &mut ll, 15);
    let hdist = build_tree(freq_dist, 30, &mut dl, 15);
    let mut cl_freq = [0u32; 19];
    for lens in [&ll[..hlit], &dl[..hdist]] {
        rle_lens(lens, |s, _, _| cl_freq[s as usize] += 1);
    }
    let mut cl = [0u8; 19];
    build_tree(&mut cl_freq, 19, &mut cl, 7);
    t[T_PRED + 3..T_PRED + 22].copy_from_slice(&cl);
    let mut max_blindex = 18;
    loop {
        if cl[BL_ORDER[max_blindex]] != 0 {
            break;
        }
        max_blindex -= 1;
        if max_blindex < 3 {
            break;
        }
    }
    t[T_PRED + 0x16..T_PRED + 0x298].fill(0);
    let mut p = T_PRED + 0x16;
    for lens in [&ll[..hlit], &dl[..hdist]] {
        rle_lens(lens, |s, c, _| {
            t[p] = s;
            t[p + 1] = c;
            p += 2;
        });
    }
    t[T_PRED] = max_blindex as u8 + 1;
    t[T_PRED + 1] = hlit as u8;
    t[T_PRED + 2] = hdist as u8;
}

/// `T_POS[j]`; past the tree memory (corrupt input only) it reads as the maximum.
#[inline]
fn pos_at(t: &[u8], j: usize) -> u32 {
    let o = T_POS + 2 * j;
    match (t.get(o), t.get(o + 1)) {
        (Some(&a), Some(&b)) => u16::from_le_bytes([a, b]) as u32,
        _ => 0xffff,
    }
}

/// `sub_1800056e0`: RLE of the decoded lengths (`T_NEW`) into `T_PRED`, with `T_POS`.
/// Returns the number of pair bytes.
fn rle_new(t: &mut [u8]) -> usize {
    t[T_POS..T_POS + 0x500].fill(0);
    t.copy_within(T_NEW..T_NEW + 22, T_PRED);
    t[T_PRED + 0x16..T_PRED + 0x298].fill(0);
    let hlit = (t[T_NEW + 1].wrapping_sub(1)) as usize + 257;
    let hdist = t[T_NEW + 2] as usize;
    let lens: Vec<u8> = t[T_NEW + 0x16..T_NEW + 0x16 + hlit + hdist].to_vec();
    let mut p = 0usize;
    for (lens, off) in [(&lens[..hlit], 0usize), (&lens[hlit..], hlit)] {
        rle_lens(lens, |s, c, first| {
            t[T_PRED + 0x16 + p] = s;
            t[T_PRED + 0x16 + p + 1] = c;
            let v = ((first + off) as u16).to_le_bytes();
            t[T_POS + 2 * p..T_POS + 2 * p + 2].copy_from_slice(&v);
            t[T_POS + 2 * p + 2..T_POS + 2 * p + 4].copy_from_slice(&v);
            p += 2;
        });
    }
    p
}

/// `sub_180004730`: decode the block's tree description (`T_OUT`) relative to the prediction
/// in `T_PRED`.
fn decode_trees(rc: &mut Rc, m: &mut Model, t: &mut [u8]) {
    let mut tmp = 0u32;
    if sym(rc, m, 4, &mut tmp, 0, 0, 0, false, 0x750, 0x21) == 0 {
        t.copy_within(T_PRED..T_PRED + 0x798, T_OUT);
        return;
    }
    let mut hclen = t[T_OUT] as u32;
    let mut hlit = (t[T_OUT + 1].wrapping_sub(1)) as u32 + 0x101;
    let mut hdist = t[T_OUT + 2] as u32;
    let hlit_pred = (t[T_PRED + 1].wrapping_sub(1)) as u32 + 0x101;
    let hdist_pred = t[T_PRED + 2] as u32;
    sym(rc, m, 0, &mut hlit, 0x101, hlit_pred, 5, false, 0x750, 0x21);
    sym(rc, m, 1, &mut hdist, 1, hdist_pred, 5, false, 0x750, 0x21);

    // Predicted header and expanded predicted code lengths.
    t.copy_within(T_PRED..T_PRED + 22, T_PHDR);
    t[T_PLENS..T_PLENS + 320].fill(0);
    let total = (t[T_PRED + 1].wrapping_sub(1)) as usize + 0x101 + t[T_PRED + 2] as usize;
    let mut n = 0usize;
    let mut i = 0usize;
    while n < total {
        let sym_ = t[T_PRED + 0x16 + 2 * i];
        let extra = t[T_PRED + 0x16 + 2 * i + 1] as usize;
        i += 1;
        let rep = extra + (extra < 1) as usize;
        let val = if sym_ < 16 {
            sym_
        } else if sym_ == 16 {
            t[T_PLENS + n - 1]
        } else {
            0
        };
        for _ in 0..rep {
            t[T_PLENS + n] = val;
            n += 1;
        }
    }

    if sym(rc, m, 5, &mut tmp, 0, 0, 0, false, 0x750, 0x21) == 0 {
        t.copy_within(T_PHDR..T_PHDR + 0x156, T_NEW);
    } else {
        t[T_NEW + 0x16..T_NEW + 0x16 + 320].fill(0);
        for k in 0..(hlit + hdist) as usize {
            let mut v = t[T_NEW + 0x16 + k] as u32;
            let pred = t[T_PLENS + k] as u32;
            sym(rc, m, 27 + k as u32, &mut v, 0, pred, 4, false, 0x2e8b, 0x131);
            t[T_NEW + 0x16 + k] = v as u8;
        }
    }
    t[T_NEW + 1] = hlit as u8;
    t[T_NEW + 2] = hdist as u8;
    let mut nbytes = rle_new(t) as u32;

    if sym(rc, m, 6, &mut tmp, 0, 0, 0, false, 0x750, 0x21) == 0 {
        t.copy_within(T_PRED + 0x16..T_PRED + 0x298, T_OUT + 0x16);
    } else {
        let mut npairs = nbytes >> 1;
        sym(rc, m, 3, &mut npairs, 0, nbytes >> 1, 9, false, 0x750, 0x21);
        nbytes = npairs * 2;
        t[T_OUT + 0x16..T_OUT + 0x298].fill(0);
        let mut j = 0usize;
        let mut covered = 0u32;
        let mut i = 0usize;
        while (i as u32) < nbytes {
            let esi = i as u32 + 2;
            let mut s = t[T_OUT + 0x16 + i] as u32;
            let mut x = t[T_OUT + 0x16 + i + 1] as u32;
            let pred = t.get(T_PRED + 0x16 + j).copied().unwrap_or(0) as u32;
            let forced = covered != pos_at(t, j);
            let bit = sym(rc, m, 0x155 + esi, &mut s, 0, pred, 5, forced, 0x8000, 0x231);
            t[T_OUT + 0x16 + i] = s as u8;
            let rep = if s >= 16 {
                let (nb, base) = match s {
                    16 => (2, 3),
                    17 => (3, 3),
                    18 => (7, 11),
                    _ => (7, 3),
                };
                x = x.wrapping_sub(base);
                let pred = (t.get(T_PRED + 0x17 + j).copied().unwrap_or(0) as u32).wrapping_sub(base);
                sym(rc, m, 0x15a + esi, &mut x, 0, pred, nb, bit != 0, 0x800, 1);
                let rep = x.wrapping_add(base);
                t[T_OUT + 0x16 + i + 1] = rep as u8;
                rep
            } else {
                0
            };
            covered = covered.wrapping_add(rep + (rep < 1) as u32);
            if pos_at(t, j) < covered {
                let mut r = 0usize;
                loop {
                    r += 1;
                    let a = j + 4 * r;
                    if pos_at(t, a - 2) >= covered {
                        j = a - 2;
                        break;
                    }
                    if pos_at(t, a) >= covered {
                        j = a;
                        break;
                    }
                }
            }
            i += 2;
        }
    }

    // Code length code lengths.
    let mut cl_freq = [0u32; 19];
    let npairs = (nbytes as usize).div_ceil(2);
    for k in 0..npairs {
        if let Some(f) = cl_freq.get_mut(t[T_OUT + 0x16 + 2 * k] as usize) {
            *f += 1;
        }
    }
    let mut cl = [0u8; 19];
    build_tree(&mut cl_freq, 19, &mut cl, 7);
    let mut hclen_pred = 4;
    for (k, &s) in BL_ORDER.iter().enumerate().skip(4) {
        if cl[s] != 0 {
            hclen_pred = k as u32 + 1;
        }
    }
    sym(rc, m, 2, &mut hclen, 4, hclen_pred, 4, false, 0x750, 0x21);
    if sym(rc, m, 7, &mut tmp, 0, 0, 0, false, 0x750, 0x21) == 0 {
        t[T_OUT + 3..T_OUT + 22].copy_from_slice(&cl);
    } else {
        t[T_OUT + 3..T_OUT + 22].fill(0);
        for &s in &BL_ORDER[..hclen as usize] {
            let mut v = 0u32;
            sym(rc, m, s as u32 + 8, &mut v, 0, cl[s] as u32, 3, false, 0x839, 0x201);
            t[T_OUT + 3 + s] = v as u8;
        }
    }
    t[T_OUT] = hclen as u8;
    t[T_OUT + 1] = hlit as u8;
    t[T_OUT + 2] = hdist as u8;
}

// ---------------------------------------------------------------------------------------------
// zlib match finder emulation (`sub_180005cd0`/`sub_180005cb0` lazy, `sub_1800060e0`/
// `sub_180006010` greedy)

/// zlib `configuration_table`: (good, lazy, nice, chain).
const CONFIG: [(u32, u32, u32, u32); 10] = [
    (0, 0, 0, 0),
    (4, 4, 8, 4),
    (4, 5, 16, 8),
    (4, 6, 32, 32),
    (4, 4, 16, 16),
    (8, 16, 32, 32),
    (8, 16, 128, 128),
    (8, 32, 128, 256),
    (32, 128, 258, 1024),
    (32, 258, 258, 4096),
];

struct Engine {
    lazy_mode: bool,
    good: u32,
    lazy: u32,
    nice: u32,
    chain: u32,
    /// Positions left inside the current match.
    skip: u32,
    /// Greedy mode: the current match is too long to insert its strings.
    no_insert: bool,
    /// Lazy mode: the match found one position ahead is pending.
    pending: bool,
    pending_len: u32,
    out_dist: u32,
    out_len: u32,
    match_len: u32,
    match_start: u32,
    head: Vec<u32>,
    prev: Vec<u32>,
}

#[inline]
fn at(d: &[u8], i: usize) -> u32 {
    d.get(i).copied().unwrap_or(0) as u32
}

#[inline]
fn hash(d: &[u8], p: usize) -> usize {
    (((at(d, p) << 10) ^ (at(d, p + 1) << 5) ^ at(d, p + 2)) & 0x7fff) as usize
}

/// Common prefix of `d[a..]` and `d[b..]`, capped at `max`.
#[inline]
fn common(d: &[u8], a: usize, b: usize, max: usize) -> u32 {
    let max = max.min(d.len() - a.max(b));
    let (x, y) = (&d[a..a + max], &d[b..b + max]);
    let mut i = 0;
    while i + 8 <= max {
        let v = u64::from_le_bytes(x[i..i + 8].try_into().unwrap()) ^ u64::from_le_bytes(y[i..i + 8].try_into().unwrap());
        if v != 0 {
            return (i + (v.trailing_zeros() >> 3) as usize) as u32;
        }
        i += 8;
    }
    while i < max && x[i] == y[i] {
        i += 1;
    }
    i as u32
}

impl Engine {
    fn new(level: u8) -> Self {
        let (good, lazy, nice, chain) = CONFIG[(level as usize).min(9)];
        Engine {
            lazy_mode: level >= 4,
            good,
            lazy,
            nice,
            chain,
            skip: 0,
            no_insert: false,
            pending: false,
            pending_len: 0,
            out_dist: 0,
            out_len: 0,
            match_len: 0,
            match_start: 0,
            head: vec![0; 0x8000],
            prev: vec![0; 0x10000],
        }
    }

    #[inline]
    fn insert(&mut self, d: &[u8], pos: u32) {
        let h = hash(d, pos as usize);
        self.prev[(pos & 0xffff) as usize] = self.head[h];
        self.head[h] = pos;
    }

    /// Longest match at `at_pos` over the hash chain of `at_pos`, starting with best length 1.
    /// Updates `match_start` on improvements; returns `(best_len, best_start)`.
    fn longest(&mut self, d: &[u8], at_pos: u32, maxlen: i32, limit: u32, chain: u32, init_start: u32) -> (u32, u32) {
        let mut best = 1u32;
        let mut start = init_start;
        let mut cand = self.head[hash(d, at_pos as usize)];
        if cand < limit {
            return (best, start);
        }
        let maxlen = maxlen.max(0) as usize;
        let ap = at_pos as usize;
        let mut chain = chain;
        loop {
            // A candidate can only win if it matches one byte further than the current best:
            // checking the 4 bytes ending there first skips most candidates (result unchanged).
            let b = best as usize;
            let worth = b < 3 || (b < maxlen && {
                let c = cand as usize;
                d[ap + b - 3..ap + b + 1] == d[c + b - 3..c + b + 1]
            });
            if worth {
                let len = common(d, ap, cand as usize, maxlen);
                if len > best {
                    self.match_start = cand;
                    best = len;
                    start = cand;
                    if len >= self.nice || len as usize >= maxlen {
                        break;
                    }
                }
            }
            let nx = self.prev[(cand & 0xffff) as usize];
            if nx <= limit {
                break;
            }
            cand = nx;
            chain = chain.wrapping_sub(1);
            if chain == 0 {
                break;
            }
        }
        (best, start)
    }

    /// One position of the parse. Returns `true` when a token starts here (`out_dist`,
    /// `out_len`).
    fn step(&mut self, d: &[u8], pos: u32, look: i32) -> bool {
        if self.lazy_mode { self.step_lazy(d, pos, look) } else { self.step_greedy(d, pos, look) }
    }

    fn step_lazy(&mut self, d: &[u8], pos: u32, look: i32) -> bool {
        if self.skip != 0 {
            self.insert(d, pos);
            return false;
        }
        let len = if self.pending {
            self.pending_len
        } else {
            let limit = (pos as i32 - 32506).max(1) as u32;
            let chain = if self.good <= 2 { self.chain >> 2 } else { self.chain };
            self.longest(d, pos, look.min(258), limit, chain, self.match_start).0
        };
        self.pending = false;
        self.match_len = if len == 3 && pos.wrapping_sub(self.match_start) > 0x1000 { 1 } else { len };
        self.insert(d, pos);
        let cur = self.match_len;
        if cur < self.lazy {
            if cur >= 3 {
                let cur_start = self.match_start;
                self.pending_len = cur;
                let limit = (pos as i32 - 32505).max(1) as u32;
                let chain = if cur >= self.good { self.chain >> 2 } else { self.chain };
                let (mut best, start) = self.longest(d, pos + 1, (look - 1).min(258), limit, chain, cur_start);
                if best == 3 && pos.wrapping_sub(start) > 0x1000 {
                    best = 1;
                }
                if best <= cur {
                    self.match_len = cur;
                    self.match_start = cur_start;
                    self.out_dist = pos - cur_start;
                    self.out_len = cur;
                    return true;
                }
                self.pending_len = best;
                self.pending = true;
                self.match_len = 1;
            }
        } else if cur >= 3 {
            self.out_dist = pos - self.match_start;
            self.out_len = cur;
            return true;
        }
        self.out_dist = 0;
        self.out_len = at(d, pos as usize);
        true
    }

    fn step_greedy(&mut self, d: &[u8], pos: u32, look: i32) -> bool {
        if self.skip != 0 {
            return false;
        }
        let limit = (pos as i32 - 32506).max(1) as u32;
        let chain = if self.good <= 2 { self.chain >> 2 } else { self.chain };
        let best = self.longest(d, pos, look.min(258), limit, chain, self.match_start).0;
        self.match_len = best;
        if best >= 3 {
            self.out_dist = pos - self.match_start;
            self.out_len = best;
        } else {
            self.out_dist = 0;
            self.out_len = at(d, pos as usize);
        }
        true
    }

    /// Bookkeeping after each position (`sub_180005cb0` / `sub_180006010`).
    fn after(&mut self, d: &[u8], pos: u32) {
        if self.lazy_mode {
            if self.skip == 0 {
                if self.match_len >= 3 {
                    self.skip = self.match_len - 1;
                }
            } else {
                self.skip -= 1;
            }
        } else if self.skip == 0 {
            if self.match_len < 3 {
                self.no_insert = false;
                self.insert(d, pos);
            } else {
                self.no_insert = self.match_len > self.lazy;
                self.skip = self.match_len - 1;
                self.insert(d, pos);
            }
        } else {
            self.skip -= 1;
            if !self.no_insert {
                self.insert(d, pos);
            }
        }
    }

    /// Match of the `idx`-th hash chain candidate (`((len << 16) | dist)`, 0 if none).
    fn nth_candidate(&self, d: &[u8], pos: u32, look: i32, idx: u32) -> u32 {
        let maxlen = look.clamp(0, 258) as usize;
        let limit = (pos as i32 - 32769).max(0) as u32;
        let mut cand = self.head[hash(d, pos as usize)];
        let mut n = 0u32;
        while cand > limit {
            let dist = pos - cand;
            if dist != 0 {
                if n == idx {
                    let len = common(d, pos as usize, cand as usize, maxlen);
                    return (len << 16).wrapping_add(dist);
                }
                n += 1;
            }
            cand = self.prev[(cand & 0xffff) as usize];
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::hif2raw;

    /// Random hif/raw/levels (no reflate encoder is available to make real streams here; the
    /// real ones are verified against the DLL on repack data): must fail cleanly, never panic,
    /// since release builds abort on panic.
    #[test]
    fn corrupt_input_never_panics() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..600 {
            let hif: Vec<u8> = (0..rnd() % 2048).map(|_| rnd() as u8).collect();
            let raw: Vec<u8> = (0..rnd() % 8192).map(|_| (rnd() % 5) as u8).collect();
            let level = (round % 12) as u8;
            let expected = (rnd() % 10_000) as usize;
            let _ = hif2raw(level, &raw, &hif, expected);
        }
        assert!(hif2raw(6, b"abc", &[], 10).is_err());
    }
}
