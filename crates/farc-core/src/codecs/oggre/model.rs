//! Adaptive integer models (0x2000-byte blocks in the original) and the
//! parametrised integer coder template that every field decoder is an
//! instantiation of.

use super::rc::Rc;

pub const NPROBS: usize = 0xffa;
/// u16 index of the tree probabilities (byte offset 0x34 in the block).
const TREE: usize = 0x14;
/// u16 index of the mantissa probabilities (byte offset 0x834).
const MANT: usize = 0x414;

#[derive(Clone)]
pub struct Model {
    pub sum: i32,
    pub sum2: i32,
    pub c_nz: u8,
    pub c_sign: u8,
    pub c_k: u8,
    pub c_pad: u8,
    pub p: [u16; NPROBS],
}

impl Model {
    pub fn new() -> Self {
        Model { sum: 0, sum2: 0, c_nz: 0, c_sign: 0, c_k: 0, c_pad: 0, p: [0x8000; NPROBS] }
    }
    /// Resets the scalar state (first 12 bytes) only.
    pub fn reset_state(&mut self) {
        self.sum = 0;
        self.sum2 = 0;
        self.c_nz = 0;
        self.c_sign = 0;
        self.c_k = 0;
        self.c_pad = 0;
    }
    pub fn reset_full(&mut self) {
        self.reset_state();
        self.p = [0x8000; NPROBS];
    }
}

/// Template parameters of an integer coder instantiation.
#[derive(Clone, Copy, Debug)]
pub struct Tpl {
    /// depth of the bit-length tree (2..=5)
    pub tbits: u32,
    /// signed values (sign bit with its own context)
    pub signed: bool,
    /// 1: sign context is the previous sign, 3: two previous signs
    pub smask: u8,
    /// mantissa context limit (1, 2, 8 or 32)
    pub mstop: u32,
}

pub const fn tpl(tbits: u32, signed: bool, smask: u8, mstop: u32) -> Tpl {
    Tpl { tbits, signed, smask, mstop }
}

#[inline(always)]
fn pr(p: &mut [u16; NPROBS], i: usize) -> &mut u16 {
    // Indices are bounded for well-formed data; clamp to stay panic-free.
    let i = if i < NPROBS { i } else { NPROBS - 1 };
    &mut p[i]
}

/// Generic integer decode. `sepk`: mantissa probabilities depend on the bit
/// length; `delta`: 0 = raw, 1 = running sum, 2 = double running sum.
#[inline]
pub fn dec_int(rc: &mut Rc, m: &mut Model, t: Tpl, sepk: bool, delta: u32) -> i32 {
    let nz = rc.bit(pr(&mut m.p, m.c_nz as usize));
    m.c_nz = ((nz as u8).wrapping_add(m.c_nz.wrapping_mul(2))) & 3;
    let mut v: u32;
    if nz == 0 {
        m.c_k = 0;
        v = 0;
    } else {
        let mut s = 0u32;
        if t.signed {
            s = rc.bit(pr(&mut m.p, 4 + m.c_sign as usize));
            m.c_sign = if t.smask == 1 { (s & 1) as u8 } else { ((s as u8).wrapping_add(m.c_sign.wrapping_mul(2))) & t.smask };
        }
        let base = TREE + ((m.c_k as usize) << t.tbits);
        let mut node = 1usize;
        for _ in 0..t.tbits {
            node = node * 2 + rc.bit(pr(&mut m.p, base + node)) as usize;
        }
        let k = (node & ((1 << t.tbits) - 1)) as u32;
        m.c_k = (k + 1) as u8;
        let mb = MANT + if sepk { (k * 2 * t.mstop) as usize } else { 0 };
        let mut mag = 1u32;
        let mut ctx = 1u32;
        let cmask = 2 * t.mstop - 1;
        for _ in 0..k {
            let b = rc.bit(pr(&mut m.p, mb + ctx as usize));
            mag = mag.wrapping_mul(2).wrapping_add(b);
            if ctx < t.mstop {
                ctx = (ctx * 2 + b) & cmask;
            }
        }
        v = (mag ^ s.wrapping_neg()).wrapping_add(s);
    }
    if delta > 0 {
        if delta > 1 {
            m.sum2 = m.sum2.wrapping_add(v as i32);
            v = m.sum2 as u32;
        }
        m.sum = m.sum.wrapping_add(v as i32);
        v = m.sum as u32;
    }
    v as i32
}

/// Binary tree of `nbits` levels over probabilities `p[base + node]`.
#[inline]
pub fn dec_tree(rc: &mut Rc, p: &mut [u16], base: usize, nbits: u32) -> u32 {
    let mut node = 1usize;
    for _ in 0..nbits {
        let i = base + node;
        let b = match p.get_mut(i) {
            Some(q) => rc.bit(q),
            None => 0,
        };
        node = node * 2 + b as usize;
    }
    (node & ((1usize << nbits) - 1)) as u32
}

#[inline]
pub fn bitp(rc: &mut Rc, p: &mut [u16], i: usize) -> u32 {
    match p.get_mut(i) {
        Some(q) => rc.bit(q),
        None => 0,
    }
}
