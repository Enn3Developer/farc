//! xdelta3 secondary compressors DJW (static multi-table Huffman, `xdelta3-djw.h`) and FGK
//! (adaptive Huffman, `xdelta3-fgk.h`), decode side only, ported to safe Rust.
//!
//! DJW sections are self-contained. FGK keeps one adaptive tree per section kind for the whole
//! delta, so callers must reuse the same [`Fgk`] for every window's section of that kind.

use crate::error::{FarcError, Result};

const ALPHABET: usize = 256;

fn corrupt(reason: &str) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("xdelta3 secondary: {reason}"),
    }
}

/// xdelta3 `bit_state` decoder: bytes consumed LSB first.
struct BitIn<'a> {
    data: &'a [u8],
    pos: usize,
    byte: u32,
    mask: u32,
}

impl<'a> BitIn<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, byte: 0, mask: 0x100 }
    }

    #[inline]
    fn bit(&mut self) -> Result<u32> {
        if self.mask == 0x100 {
            self.byte = *self.data.get(self.pos).ok_or_else(|| corrupt("end of input"))? as u32;
            self.pos += 1;
            self.mask = 1;
        }
        let b = u32::from(self.byte & self.mask != 0);
        self.mask <<= 1;
        Ok(b)
    }

    /// `xd3_decode_bits`: `n` bits, first one most significant.
    fn bits(&mut self, n: u32) -> Result<usize> {
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 1) | self.bit()? as usize;
        }
        Ok(v)
    }
}

// ---------------------------------------------------------------------------------------------
// DJW
// ---------------------------------------------------------------------------------------------

const DJW_MAX_CODELEN: usize = 20;
const DJW_TOTAL_CODES: usize = DJW_MAX_CODELEN + 2;
const DJW_EXTRA_12OFFSET: usize = 7;
const DJW_EXTRA_CODE_BITS: u32 = 4;
const DJW_CLCLEN_BITS: u32 = 4;
const DJW_MAX_CLCLEN: usize = 15;
const DJW_GROUP_BITS: u32 = 3;
const DJW_SECTORSZ_BITS: u32 = 5;
const DJW_SECTORSZ_MULT: usize = 5;
const DJW_GBCLEN_BITS: u32 = 3;
const DJW_MAX_GBCLEN: usize = 7;
const DJW_EXTRA: [u8; 15] = [9, 10, 3, 11, 2, 12, 13, 1, 14, 15, 16, 17, 18, 19, 20];
const DJW_BASIC: [u8; 5] = [4, 5, 6, 7, 8];

struct Decoder {
    inorder: Vec<u8>,
    base: [usize; DJW_TOTAL_CODES],
    limit: [usize; DJW_TOTAL_CODES],
    min: usize,
    max: usize,
}

/// `djw_build_decoder`.
fn build(clen: &[u8], abs_max: usize) -> Result<Decoder> {
    let mut nr = [0usize; DJW_TOTAL_CODES];
    for &c in clen {
        if c as usize > abs_max {
            return Err(corrupt("code length out of range"));
        }
        nr[c as usize] += 1;
    }
    let min = (1..=abs_max).find(|&i| nr[i] != 0).ok_or_else(|| corrupt("empty Huffman code"))?;
    let max = (1..=abs_max).rev().find(|&i| nr[i] != 0).unwrap_or(min);
    let mut tmp_base = [0usize; DJW_TOTAL_CODES];
    let mut base = [0usize; DJW_TOTAL_CODES];
    let mut limit = [0usize; DJW_TOTAL_CODES];
    limit[min] = nr[min].wrapping_sub(1);
    for i in min + 1..=max {
        let last = limit[i - 1].wrapping_add(1) << 1;
        tmp_base[i] = tmp_base[i - 1] + nr[i - 1];
        limit[i] = (last + nr[i]).wrapping_sub(1);
        base[i] = last.wrapping_sub(tmp_base[i]);
    }
    let mut inorder = vec![0u8; clen.len()];
    for (sym, &l) in clen.iter().enumerate() {
        if l != 0 {
            let slot = &mut tmp_base[l as usize];
            *inorder.get_mut(*slot).ok_or_else(|| corrupt("bad code table"))? = sym as u8;
            *slot += 1;
        }
    }
    Ok(Decoder { inorder, base, limit, min, max })
}

/// `djw_decode_symbol`.
fn symbol(bits: &mut BitIn<'_>, d: &Decoder, max_sym: usize) -> Result<usize> {
    let mut code = 0usize;
    let mut n = 0usize;
    loop {
        if n == d.max {
            return Err(corrupt("invalid code"));
        }
        n += 1;
        code = (code << 1) | bits.bit()? as usize;
        if n >= d.min && code <= d.limit[n] {
            break;
        }
    }
    if d.base[n] <= code {
        let off = code - d.base[n];
        if off <= max_sym {
            return d.inorder.get(off).map(|&s| s as usize).ok_or_else(|| corrupt("invalid code"));
        }
    }
    Err(corrupt("invalid code"))
}

fn update_mtf(mtf: &mut [u8], i: usize) -> Result<u8> {
    let sym = *mtf.get(i).ok_or_else(|| corrupt("MTF index out of range"))?;
    mtf.copy_within(0..i, 1);
    mtf[0] = sym;
    Ok(sym)
}

/// `djw_decode_1_2`: MTF with RUN_0/RUN_1 repeat codes.
fn decode_1_2(bits: &mut BitIn<'_>, d: &Decoder, mtf: &mut [u8], elts: usize, skip: usize, values: &mut [u8]) -> Result<()> {
    let (mut n, mut rep, mut pending, mut s) = (0usize, 0usize, 0usize, 0u32);
    while n < elts {
        if skip != 0 && n >= skip && values[n - skip] == 0 {
            values[n] = 0;
            n += 1;
            continue;
        }
        if rep != 0 {
            values[n] = mtf[0];
            n += 1;
            rep -= 1;
            continue;
        }
        if pending != 0 {
            values[n] = update_mtf(mtf, pending)?;
            n += 1;
            pending = 0;
            continue;
        }
        let sym = symbol(bits, d, DJW_TOTAL_CODES)?;
        if sym <= 1 {
            if s >= 30 {
                return Err(corrupt("repeat count overflow"));
            }
            rep = (sym + 1) << s;
            s += 1;
        } else {
            pending = sym - 1;
            s = 0;
        }
    }
    if rep != 0 {
        return Err(corrupt("invalid repeat code"));
    }
    Ok(())
}

/// Decode one DJW-compressed section into exactly `out_len` bytes.
pub fn djw_decode(input: &[u8], out_len: usize) -> Result<Vec<u8>> {
    if out_len == 0 {
        return Err(corrupt("invalid output size"));
    }
    let mut bits = BitIn::new(input);
    let groups = bits.bits(DJW_GROUP_BITS)? + 1;
    let sector = if groups > 1 { (bits.bits(DJW_SECTORSZ_BITS)? + 1) * DJW_SECTORSZ_MULT } else { out_len };
    let sectors = 1 + (out_len - 1) / sector;

    // Code-length code.
    let extra = bits.bits(DJW_EXTRA_CODE_BITS)? + DJW_EXTRA_12OFFSET;
    let mut cl_clen = [0u8; DJW_TOTAL_CODES];
    for c in cl_clen.iter_mut().take(extra) {
        *c = bits.bits(DJW_CLCLEN_BITS)? as u8;
    }
    let cl = build(&cl_clen, DJW_MAX_CLCLEN)?;
    let mut cl_mtf = [0u8; DJW_TOTAL_CODES];
    cl_mtf[1..6].copy_from_slice(&DJW_BASIC);
    cl_mtf[6..21].copy_from_slice(&DJW_EXTRA);

    let mut clen = vec![0u8; ALPHABET * groups];
    decode_1_2(&mut bits, &cl, &mut cl_mtf, ALPHABET * groups, ALPHABET, &mut clen)?;
    let tables = clen
        .chunks(ALPHABET)
        .map(|c| build(c, DJW_MAX_CODELEN))
        .collect::<Result<Vec<_>>>()?;

    let mut selectors = vec![0u8; sectors];
    if groups > 1 {
        let mut sel_clen = vec![0u8; groups + 1];
        let mut sel_mtf: Vec<u8> = (0..=groups as u8).collect();
        for c in sel_clen.iter_mut() {
            *c = bits.bits(DJW_GBCLEN_BITS)? as u8;
        }
        let sel = build(&sel_clen, DJW_MAX_GBCLEN)?;
        decode_1_2(&mut bits, &sel, &mut sel_mtf, sectors, 0, &mut selectors)?;
    }

    let mut out = Vec::with_capacity(out_len);
    for &g in &selectors {
        let table = tables.get(g as usize).ok_or_else(|| corrupt("invalid group selector"))?;
        let n = sector.min(out_len - out.len());
        for _ in 0..n {
            out.push(symbol(&mut bits, table, ALPHABET)? as u8);
        }
    }
    if bits.pos != input.len() {
        return Err(corrupt("unused input after DJW section"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// FGK
// ---------------------------------------------------------------------------------------------

const NIL: usize = usize::MAX;
const TOTAL_NODES: usize = 2 * ALPHABET - 1;
const TOTAL_BLOCKS: usize = 2 * TOTAL_NODES;

#[derive(Clone, Copy)]
struct Node {
    weight: u32,
    parent: usize,
    left_child: usize,
    right_child: usize,
    left: usize,
    right: usize,
    block: usize,
}

/// Adaptive Huffman state for one section kind (persists across windows).
pub struct Fgk {
    nodes: Vec<Node>,
    /// Union of "block leader" (used block) and "next free block" (free block), as in C.
    blocks: Vec<usize>,
    free_block: usize,
    free_node: usize,
    root: usize,
    decode_ptr: usize,
    remaining_zeros: usize,
    zero_freq_count: usize,
    zero_freq_exp: usize,
    zero_freq_rem: usize,
    coded_bits: Vec<u32>,
}

macro_rules! node {
    ($s:expr, $i:expr) => {
        $s.nodes.get_mut($i).ok_or_else(|| corrupt("FGK tree corrupted"))?
    };
}

impl Default for Fgk {
    fn default() -> Self {
        Self::new()
    }
}

impl Fgk {
    pub fn new() -> Self {
        let mut s = Self {
            nodes: vec![Node { weight: 0, parent: NIL, left_child: NIL, right_child: NIL, left: NIL, right: NIL, block: NIL }; TOTAL_NODES],
            blocks: (1..=TOTAL_BLOCKS).map(|i| if i == TOTAL_BLOCKS { NIL } else { i }).collect(),
            free_block: 0,
            free_node: ALPHABET,
            root: 0,
            decode_ptr: 0,
            remaining_zeros: 0,
            zero_freq_count: ALPHABET + 2,
            zero_freq_exp: 0,
            zero_freq_rem: 0,
            coded_bits: Vec::with_capacity(16),
        };
        s.factor_remaining();
        s.factor_remaining();
        for (i, n) in s.nodes.iter_mut().enumerate().take(ALPHABET) {
            n.right_child = if i < ALPHABET - 1 { i + 1 } else { NIL };
            n.left_child = if i >= 1 { i - 1 } else { NIL };
        }
        s
    }

    fn factor_remaining(&mut self) {
        self.zero_freq_count = self.zero_freq_count.wrapping_sub(1);
        let mut i = self.zero_freq_count as u32;
        self.zero_freq_exp = 0;
        while i > 1 {
            self.zero_freq_exp += 1;
            i >>= 1;
        }
        self.zero_freq_rem = self.zero_freq_count.wrapping_sub(1 << self.zero_freq_exp);
    }

    fn make_block(&mut self, lead: usize) -> Result<usize> {
        let b = self.free_block;
        let next = *self.blocks.get(b).ok_or_else(|| corrupt("FGK block pool exhausted"))?;
        self.free_block = next;
        self.blocks[b] = lead;
        Ok(b)
    }

    fn free_block(&mut self, b: usize) -> Result<()> {
        *self.blocks.get_mut(b).ok_or_else(|| corrupt("FGK tree corrupted"))? = self.free_block;
        self.free_block = b;
        Ok(())
    }

    fn leader(&self, b: usize) -> Result<usize> {
        self.blocks.get(b).copied().ok_or_else(|| corrupt("FGK tree corrupted"))
    }

    /// `fgk_decode_bit`: returns `true` once a symbol is complete.
    fn decode_bit(&mut self, b: u32) -> Result<bool> {
        let cur = *node!(self, self.decode_ptr);
        if cur.weight == 0 {
            let need = if self.zero_freq_rem == 0 { self.zero_freq_exp } else { self.zero_freq_exp + 1 };
            self.coded_bits.push(b);
            if self.coded_bits.len() > 64 {
                return Err(corrupt("FGK code too long"));
            }
            return Ok(self.coded_bits.len() >= need);
        }
        self.decode_ptr = if b != 0 { cur.right_child } else { cur.left_child };
        let next = *node!(self, self.decode_ptr);
        if next.left_child == NIL {
            return Ok(next.weight != 0 || self.zero_freq_count == 1);
        }
        Ok(false)
    }

    fn nth_zero(&self, mut n: usize) -> Result<usize> {
        let mut ret = self.remaining_zeros;
        while n != 0 {
            let rc = self.nodes.get(ret).ok_or_else(|| corrupt("FGK tree corrupted"))?.right_child;
            if rc == NIL {
                break;
            }
            ret = rc;
            n -= 1;
        }
        Ok(ret)
    }

    /// `fgk_decode_data`.
    fn decode_data(&mut self) -> Result<u8> {
        let mut elt = self.decode_ptr;
        if node!(self, self.decode_ptr).weight == 0 {
            let mut n = 0usize;
            for &b in &self.coded_bits {
                n = (n << 1) | b as usize;
            }
            elt = self.nth_zero(n)?;
        }
        self.coded_bits.clear();
        if elt >= ALPHABET {
            return Err(corrupt("FGK decoded an internal node"));
        }
        self.update_tree(elt)?;
        self.decode_ptr = self.root;
        Ok(elt as u8)
    }

    fn update_tree(&mut self, n: usize) -> Result<()> {
        let mut incr = if self.nodes[n].weight == 0 { self.increase_zero_weight(n)? } else { n };
        while incr != self.root {
            self.move_right(incr)?;
            self.promote(incr)?;
            let node = node!(self, incr);
            node.weight += 1;
            incr = node.parent;
        }
        node!(self, self.root).weight += 1;
        Ok(())
    }

    fn move_right(&mut self, fwd: usize) -> Result<()> {
        let fwd_block = node!(self, fwd).block;
        let back = self.leader(fwd_block)?;
        let f = *node!(self, fwd);
        if fwd == back || f.parent == back || f.weight == 0 {
            return Ok(());
        }
        let b = *node!(self, back);
        node!(self, b.right).left = fwd;
        if f.left != NIL {
            node!(self, f.left).right = back;
        }
        let tmp = f.right;
        node!(self, fwd).right = b.right;
        if tmp == back {
            node!(self, back).right = fwd;
        } else {
            node!(self, tmp).left = back;
            node!(self, back).right = tmp;
        }
        let tmp = b.left;
        node!(self, back).left = f.left;
        if tmp == fwd {
            node!(self, fwd).left = back;
        } else {
            node!(self, tmp).right = fwd;
            node!(self, fwd).left = tmp;
        }
        // Swap parents and the parents' child pointers (slots resolved before swapping).
        let (fp, bp) = (f.parent, b.parent);
        let fwd_is_right = node!(self, fp).right_child == fwd;
        let back_is_right = node!(self, bp).right_child == back;
        node!(self, fwd).parent = bp;
        node!(self, back).parent = fp;
        let fv = if fwd_is_right { node!(self, fp).right_child } else { node!(self, fp).left_child };
        let bv = if back_is_right { node!(self, bp).right_child } else { node!(self, bp).left_child };
        if fwd_is_right { node!(self, fp).right_child = bv } else { node!(self, fp).left_child = bv }
        if back_is_right { node!(self, bp).right_child = fv } else { node!(self, bp).left_child = fv }
        self.blocks[fwd_block] = fwd;
        Ok(())
    }

    fn promote(&mut self, node: usize) -> Result<()> {
        let n = *node!(self, node);
        if n.weight == 0 {
            return Ok(());
        }
        let (my_left, my_right, cur_block) = (n.left, n.right, n.block);
        if my_left == n.right_child && n.left_child != NIL && node!(self, n.left_child).weight == 0 {
            let r = *node!(self, my_right);
            if n.weight == r.weight.wrapping_sub(1) && my_right != self.root {
                self.free_block(cur_block)?;
                node!(self, node).block = r.block;
                node!(self, my_left).block = r.block;
            }
            return Ok(());
        }
        if my_left == self.remaining_zeros {
            return Ok(());
        }
        if node!(self, my_left).block == cur_block {
            self.blocks[cur_block] = my_left;
        } else {
            self.free_block(cur_block)?;
        }
        let r = *node!(self, my_right);
        let new_block = if n.weight == r.weight.wrapping_sub(1) && my_right != self.root {
            r.block
        } else {
            self.make_block(node)?
        };
        node!(self, node).block = new_block;
        Ok(())
    }

    fn eliminate_zero(&mut self, node: usize) -> Result<()> {
        if self.zero_freq_count == 1 {
            return Ok(());
        }
        self.factor_remaining();
        let n = *node!(self, node);
        if n.left_child == NIL {
            self.remaining_zeros = node!(self, self.remaining_zeros).right_child;
            node!(self, self.remaining_zeros).left_child = NIL;
        } else if n.right_child == NIL {
            node!(self, n.left_child).right_child = NIL;
        } else {
            node!(self, n.right_child).left_child = n.left_child;
            node!(self, n.left_child).right_child = n.right_child;
        }
        Ok(())
    }

    fn increase_zero_weight(&mut self, n: usize) -> Result<usize> {
        let this = n;
        if self.zero_freq_count == 1 {
            node!(self, this).right_child = NIL;
            let right = node!(self, this).right;
            let rn = *node!(self, right);
            let blk = if rn.weight == 1 { rn.block } else { self.make_block(this)? };
            node!(self, this).block = blk;
            self.remaining_zeros = NIL;
            return Ok(this);
        }
        let zero = self.remaining_zeros;
        let new = self.free_node;
        if new >= TOTAL_NODES {
            return Err(corrupt("FGK node pool exhausted"));
        }
        self.free_node += 1;
        let z = *node!(self, zero);
        {
            let ni = node!(self, new);
            ni.parent = z.parent;
            ni.right = z.right;
            ni.weight = 0;
            ni.right_child = this;
            ni.left = this;
        }
        if self.remaining_zeros == self.root {
            self.root = new;
            let b1 = self.make_block(this)?;
            node!(self, this).block = b1;
            let b2 = self.make_block(new)?;
            node!(self, new).block = b2;
        } else {
            let right = node!(self, new).right;
            node!(self, right).left = new;
            let zp = z.parent;
            if node!(self, zp).right_child == zero {
                node!(self, zp).right_child = new;
            } else {
                node!(self, zp).left_child = new;
            }
            let rn = *node!(self, right);
            let blk = if rn.weight == 1 { rn.block } else { self.make_block(new)? };
            node!(self, new).block = blk;
            node!(self, this).block = blk;
        }
        self.eliminate_zero(this)?;
        let rz = self.remaining_zeros;
        node!(self, new).left_child = rz;
        {
            let t = node!(self, this);
            t.right = new;
            t.left = rz;
            t.parent = new;
            t.left_child = NIL;
            t.right_child = NIL;
        }
        let r = node!(self, rz);
        r.parent = new;
        r.right = this;
        Ok(this)
    }

    /// Decode one FGK section into exactly `out_len` bytes (`xd3_decode_fgk`).
    pub fn decode(&mut self, input: &[u8], out_len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(out_len);
        if out_len == 0 {
            return Err(corrupt("invalid output size"));
        }
        for (i, &byte) in input.iter().enumerate() {
            let mut mask = 1u32;
            while mask != 0x100 {
                if self.decode_bit(u32::from(byte as u32 & mask != 0))? {
                    out.push(self.decode_data()?);
                    if out.len() == out_len {
                        if i + 1 != input.len() {
                            return Err(corrupt("unused input after FGK section"));
                        }
                        return Ok(out);
                    }
                }
                mask <<= 1;
            }
        }
        Err(corrupt("end of input"))
    }
}
