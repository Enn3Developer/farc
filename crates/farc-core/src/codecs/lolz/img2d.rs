//! LOLZ v22c4b 2D image media predictors (`media_mode 5..=8`: 1, 2, 3, 4 bytes/pixel).
//!
//! Each pixel depth `N` in `{1, 2, 3, 4}` has two adaptive models:
//! - Model A (`0`): Sign-LMS linear predictor (per-channel 24 `i16` weights + 4096 `Cdf16` residual coder with extra uniform bits)
//! - Model B (`1`): Fixed 2D gradient predictor + 9-way bit-length CDF + bit-plane coder (16-bit binary for 1B/2B, 8-way CDF shift 8 for 3B, 16-way CDF shift 7 for 4B)

use crate::error::Result;

use super::{bsr_p1, Rans, INIT_CDF16, INIT_CDF8, INIT_CDF9};

/// Extra-bits bucket table (`0x14000a706`) for LMS zigzag residual `0..=255`.
const LMS_BUCKET_BITS: [u8; 16] = [0, 0, 0, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6];
const LMS_BUCKET_BASE: [u16; 16] = [0, 1, 2, 3, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193];

#[inline(always)]
fn read_buf_u8(buf: &[u8], pos: isize) -> u8 {
    if pos >= 0 && (pos as usize) < buf.len() {
        buf[pos as usize]
    } else {
        0
    }
}

/// Signed-log bucket in `0..=15`: bit 3 = sign (`1` if negative), bits 0..2 = `bsr_p1(val ^ sign_mask).min(7)`.
#[inline(always)]
fn slog4(v: i32) -> usize {
    let sign_mask = v >> 31;
    let mag = (v ^ sign_mask) as u32;
    let bits = bsr_p1(mag).min(7);
    let sign_bit = ((sign_mask as u32) & 8) as usize;
    sign_bit + bits
}

#[inline(always)]
fn zigzag_u8_from_i8(e: i8) -> u8 {
    let v = e as i32;
    if v < 0 {
        (((!e) as u8) << 1) | 1
    } else {
        (e as u8) << 1
    }
}

#[inline(always)]
fn unzigzag_i8_from_u8(z: u8) -> i8 {
    let v = z as u32;
    let mask = if (v & 1) != 0 { u32::MAX } else { 0 };
    ((v >> 1) ^ mask) as u8 as i8
}

#[inline(always)]
fn lms_bucket_for(z: u8) -> (usize, u8) {
    let zv = z as u16;
    for i in (0..16).rev() {
        if zv >= LMS_BUCKET_BASE[i] {
            return (i, LMS_BUCKET_BITS[i]);
        }
    }
    (0, 0)
}

#[inline(always)]
fn dot8(x: &[i16; 8], w: &[i16; 8]) -> i32 {
    let mut s = 0i32;
    for i in 0..8 {
        s += (x[i] as i32) * (w[i] as i32);
    }
    s
}

#[inline(always)]
fn update_lms_weights(w: &mut [i16; 8], x: &[i16; 8], err: i32) {
    if err == 0 {
        return;
    }
    for i in 0..8 {
        if x[i] != 0 {
            let delta: i16 = if ((x[i] as i32) ^ err) < 0 { -1 } else { 1 };
            w[i] = w[i].wrapping_add(delta);
        }
    }
}

struct LmsChannel {
    w0: [i16; 8],
    w1: [i16; 8],
    w2: [i16; 8],
    cdf: Vec<[u16; 17]>, // 4096 Cdf16
}

impl LmsChannel {
    fn new() -> Self {
        Self {
            w0: [0; 8],
            w1: [0; 8],
            w2: [0; 8],
            cdf: vec![INIT_CDF16; 4096],
        }
    }

    #[inline(always)]
    fn run_residual(
        &mut self,
        rc: &mut Rans<'_>,
        c0: usize,
        c1: usize,
        c2: usize,
        decode: bool,
        known_err: i8,
        need_cost: bool,
    ) -> Result<(i8, u64)> {
        let ctx = (c0 << 8) | (c1 << 4) | c2;
        if decode {
            let (sym, mut cost) = rc.dec_cdf16_cost(&mut self.cdf[ctx], 7, need_cost)?;
            let extra = LMS_BUCKET_BITS[sym] as u32;
            let mut val = LMS_BUCKET_BASE[sym] as u32;
            if extra > 0 {
                val += rc.dec_raw(extra)?;
                if need_cost {
                    cost += (extra as u64) << 12;
                }
            }
            Ok((unzigzag_i8_from_u8(val as u8), cost))
        } else {
            let z = zigzag_u8_from_i8(known_err);
            let (sym, extra) = lms_bucket_for(z);
            let mut cost = Rans::cost_cdf16(&mut self.cdf[ctx], sym, 7);
            if extra > 0 {
                cost += (extra as u64) << 12;
            }
            Ok((known_err, cost))
        }
    }
}

struct Fixed1B {
    len_cdf: Vec<[u16; 10]>,   // 9 * 8 * 2 = 144 Cdf9
    bits: Vec<u16>,            // [16][64] = 1024 bin16
}

impl Fixed1B {
    fn new() -> Self {
        Self {
            len_cdf: vec![INIT_CDF9; 144],
            bits: vec![0x8000; 1024],
        }
    }
}

struct Fixed2B {
    len_cdf: Vec<[u16; 10]>,   // 9 * 8 * 4 = 288 Cdf9
    bits: Vec<u16>,            // [16][1024] = 16384 bin16
}

impl Fixed2B {
    fn new() -> Self {
        Self {
            len_cdf: vec![INIT_CDF9; 288],
            bits: vec![0x8000; 16384],
        }
    }
}

struct Fixed3B {
    len_cdf: Vec<[u16; 10]>,   // 9 * 8 * 8 = 576 Cdf9
    plane_cdf: Vec<[u16; 9]>,  // [8][8][8] or similar
}

impl Fixed3B {
    fn new() -> Self {
        Self {
            len_cdf: vec![INIT_CDF9; 576],
            plane_cdf: vec![INIT_CDF8; 4096],
        }
    }
}

struct Fixed4B {
    len_cdf: Vec<[u16; 10]>,    // 9 * 8 * 16 = 1152 Cdf9
    plane_cdf: Vec<[u16; 17]>,  // [8][16][16]
}

impl Fixed4B {
    fn new() -> Self {
        Self {
            len_cdf: vec![INIT_CDF9; 1152],
            plane_cdf: vec![INIT_CDF16; 4096],
        }
    }
}

/// 2D Image models container (equivalent to LOLZ state + 0xb78).
pub struct Img2dModels {
    last_pos: [usize; 4],
    lms1: [LmsChannel; 1],
    lms2: [LmsChannel; 2],
    lms3: [LmsChannel; 3],
    lms4: [LmsChannel; 4],
    fix1: Fixed1B,
    fix2: Fixed2B,
    fix3: Fixed3B,
    fix4: Fixed4B,
}

impl Img2dModels {
    pub fn new() -> Self {
        Self {
            last_pos: [0; 4],
            lms1: [LmsChannel::new()],
            lms2: [LmsChannel::new(), LmsChannel::new()],
            lms3: [LmsChannel::new(), LmsChannel::new(), LmsChannel::new()],
            lms4: [
                LmsChannel::new(),
                LmsChannel::new(),
                LmsChannel::new(),
                LmsChannel::new(),
            ],
            fix1: Fixed1B::new(),
            fix2: Fixed2B::new(),
            fix3: Fixed3B::new(),
            fix4: Fixed4B::new(),
        }
    }

    /// Decode a 1/2/3/4-byte pixel (`bpp` in `1..=4`, `media_mode 5..=8`).
    pub fn decode_pixel(
        &mut self,
        bpp: usize,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        img2d_cfg: u8,
        selector: &mut u16,
    ) -> Result<[u8; 4]> {
        let catchup = (img2d_cfg & 1) != 0;
        let mode = (img2d_cfg >> 1) as usize;
        let depth_idx = bpp - 1;

        if catchup {
            let prev = self.last_pos[depth_idx];
            self.last_pos[depth_idx] = pos;
            if pos > prev {
                let gap = pos - prev;
                if gap >= 2 * bpp {
                    let count = (gap / bpp).min(256) - 1;
                    let start = pos - count * bpp;
                    for i in 0..count {
                        let p = start + i * bpp;
                        let mut known = [0u8; 4];
                        for c in 0..bpp {
                            known[c] = buf[p + c];
                        }
                        if mode < 2 {
                            let _ = self.run_model(bpp, mode, rc, buf, p, stride_neg, false, known, false)?;
                        } else {
                            let cur = (*selector >> 13) as usize;
                            let _ = self.run_model(bpp, cur, rc, buf, p, stride_neg, false, known, false)?;
                            let _ = self.run_model(bpp, 1 - cur, rc, buf, p, stride_neg, false, known, false)?;
                        }
                    }
                }
            }
        }

        let px = if mode < 2 {
            let (px, _) = self.run_model(bpp, mode, rc, buf, pos, stride_neg, true, [0; 4], false)?;
            px
        } else {
            let mut cur_model = (*selector >> 13) as usize;
            let mut acc = (*selector & 0x1fff) as u32;
            let (px, cur_cost) =
                self.run_model(bpp, cur_model, rc, buf, pos, stride_neg, true, [0; 4], true)?;
            let other = 1 - cur_model;
            let (_, other_cost) =
                self.run_model(bpp, other, rc, buf, pos, stride_neg, false, px, true)?;
            let (best_idx, best_cost) = if other_cost < cur_cost {
                (other, other_cost)
            } else {
                (cur_model, cur_cost)
            };
            if best_idx == cur_model {
                acc >>= 2;
            } else {
                acc = (acc + (((cur_cost - best_cost) as u32) >> 1)).min(0x1fff);
                if acc >= 0x1f40 {
                    cur_model = best_idx;
                    acc >>= 3;
                }
            }
            *selector = ((cur_model as u16) << 13) | (acc as u16);
            px
        };

        Ok(px)
    }

    fn run_model(
        &mut self,
        bpp: usize,
        model: usize,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        match (bpp, model) {
            (1, 0) => self.lms_1b(rc, buf, pos, stride_neg, decode, known[0], need_cost),
            (2, 0) => self.lms_2b(rc, buf, pos, stride_neg, decode, known, need_cost),
            (3, 0) => self.lms_3b(rc, buf, pos, stride_neg, decode, known, need_cost),
            (4, 0) => self.lms_4b(rc, buf, pos, stride_neg, decode, known, need_cost),
            (1, _) => self.fixed_1b(rc, buf, pos, stride_neg, decode, known[0], need_cost),
            (2, _) => self.fixed_2b(rc, buf, pos, stride_neg, decode, known, need_cost),
            (3, _) => self.fixed_3b(rc, buf, pos, stride_neg, decode, known, need_cost),
            _ => self.fixed_4b(rc, buf, pos, stride_neg, decode, known, need_cost),
        }
    }

    // -----------------------------------------------------------------------
    // LMS Predictors: 1B, 2B, 3B, 4B (0x14001e620, 0x140020050, 0x140022ed0, 0x140025b00)
    // -----------------------------------------------------------------------

    fn lms_1b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: u8,
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let p = pos as isize;
        let b = |off: isize| read_buf_u8(buf, p + off) as i16;

        let mut x0 = [0i16; 8];
        x0[0] = b(-2) - b(-3);
        x0[1] = b(-1) - b(-2);

        let mut x1 = [0i16; 8];
        if stride_neg != 0 {
            let s = stride_neg;
            x1[0] = b(s - 2) - b(s - 1);
            x1[1] = b(s - 1) - b(s);
            x1[2] = b(s) - b(s + 1);
            x1[3] = b(s + 1) - b(s + 2);
            x1[4] = 0; // masked out by 0x14000a3f0 (lane 4 = 0x0000)
            x1[5] = b(s - 1) - b(-1);
            x1[6] = b(s) - b(2 * s);
            x1[7] = b(s + 1) - b(2 * s + 1);
        }

        let ch = &mut self.lms1[0];
        let mut acc = dot8(&x0, &ch.w0);
        if stride_neg != 0 {
            acc += dot8(&x1, &ch.w1);
        }
        let pred_delta = (acc + 0x800) >> 12;
        let c0 = slog4(pred_delta);
        let c1 = slog4(x0[1] as i32);
        let c2 = slog4(x1[5] as i32);

        let left = b(-1) as u8;
        let known_err = known.wrapping_sub(left).wrapping_sub(pred_delta as u8) as i8;
        let (err, cost) = ch.run_residual(rc, c0, c1, c2, decode, known_err, need_cost)?;

        let err_i32 = err as i32;
        if err_i32 != 0 {
            update_lms_weights(&mut ch.w0, &x0, err_i32);
            if stride_neg != 0 {
                update_lms_weights(&mut ch.w1, &x1, err_i32);
            }
        }
        let out_b = left.wrapping_add((pred_delta + err_i32) as u8);
        Ok(([out_b, 0, 0, 0], cost))
    }

    fn lms_2b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let p = pos as isize;
        let b = |off: isize| read_buf_u8(buf, p + off) as i16;

        let mut x0 = [0i16; 8];
        for i in 0..4 {
            x0[i] = b(-4 + i as isize) - b(-6 + i as isize);
        }
        let mut x1 = [0i16; 8];
        let mut x2 = [0i16; 8];
        if stride_neg != 0 {
            let s = stride_neg;
            for i in 0..4 {
                x1[i] = b(s - 4 + i as isize) - b(-4 + i as isize);
            }
            for i in 0..4 {
                x1[4 + i] = b(s + i as isize) - b(2 * s + i as isize);
            }
            for i in 0..8 {
                x2[i] = b(s - 4 + i as isize) - b(s - 2 + i as isize);
            }
        }

        let mut out = [0u8; 4];
        let mut total_cost = 0u64;
        for c in 0..2 {
            let ch = &mut self.lms2[c];
            let mut acc = dot8(&x0, &ch.w0);
            if stride_neg != 0 {
                acc += dot8(&x1, &ch.w1) + dot8(&x2, &ch.w2);
            }
            let pred_delta = (acc + 0x800) >> 12;
            let c0 = slog4(pred_delta);
            let c1 = slog4(x0[2 + c] as i32);
            let c2 = slog4(x1[2 + c] as i32);

            let left = b(-2 + c as isize) as u8;
            let known_err = known[c].wrapping_sub(left).wrapping_sub(pred_delta as u8) as i8;
            let (err, cost) = ch.run_residual(rc, c0, c1, c2, decode, known_err, need_cost)?;
            total_cost += cost;

            let err_i32 = err as i32;
            if err_i32 != 0 {
                update_lms_weights(&mut ch.w0, &x0, err_i32);
                if stride_neg != 0 {
                    update_lms_weights(&mut ch.w1, &x1, err_i32);
                    update_lms_weights(&mut ch.w2, &x2, err_i32);
                }
            }
            let delta = (pred_delta + err_i32) as i8;
            out[c] = left.wrapping_add(delta as u8);
            if c == 0 {
                x0[4] = delta as i16;
            }
        }
        Ok((out, total_cost))
    }

    fn lms_3b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let p = pos as isize;
        let b = |off: isize| read_buf_u8(buf, p + off) as i16;

        let mut x0 = [0i16; 8];
        for i in 0..3 {
            x0[i] = b(-3 + i as isize) - b(-6 + i as isize);
        }
        let mut x1 = [0i16; 8];
        let mut x2 = [0i16; 8];
        if stride_neg != 0 {
            let s = stride_neg;
            for i in 0..3 {
                x1[i] = b(s - 3 + i as isize) - b(-3 + i as isize);
                x1[3 + i] = b(s + i as isize) - b(2 * s + i as isize);
            }
            for i in 0..6 {
                x2[i] = b(s - 3 + i as isize) - b(s + i as isize);
            }
        }

        let mut out = [0u8; 4];
        let mut total_cost = 0u64;
        for c in 0..3 {
            let ch = &mut self.lms3[c];
            let mut acc = dot8(&x0, &ch.w0);
            if stride_neg != 0 {
                acc += dot8(&x1, &ch.w1) + dot8(&x2, &ch.w2);
            }
            let pred_delta = (acc + 0x800) >> 12;
            let c0 = slog4(pred_delta);
            let c1 = slog4(x0[c] as i32);
            let c2 = slog4(x1[c] as i32);

            let left = b(-3 + c as isize) as u8;
            let known_err = known[c].wrapping_sub(left).wrapping_sub(pred_delta as u8) as i8;
            let (err, cost) = ch.run_residual(rc, c0, c1, c2, decode, known_err, need_cost)?;
            total_cost += cost;

            let err_i32 = err as i32;
            if err_i32 != 0 {
                update_lms_weights(&mut ch.w0, &x0, err_i32);
                if stride_neg != 0 {
                    update_lms_weights(&mut ch.w1, &x1, err_i32);
                    update_lms_weights(&mut ch.w2, &x2, err_i32);
                }
            }
            let delta = (pred_delta + err_i32) as i8;
            out[c] = left.wrapping_add(delta as u8);
            if c < 2 {
                x0[4 + c] = delta as i16;
            }
        }
        Ok((out, total_cost))
    }

    fn lms_4b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let p = pos as isize;
        let b = |off: isize| read_buf_u8(buf, p + off) as i16;

        let mut x0 = [0i16; 8];
        for i in 0..4 {
            x0[i] = b(-4 + i as isize) - b(-8 + i as isize);
        }
        let mut x1 = [0i16; 8];
        let mut x2 = [0i16; 8];
        if stride_neg != 0 {
            let s = stride_neg;
            for i in 0..4 {
                x1[i] = b(s - 4 + i as isize) - b(-4 + i as isize);
                x1[4 + i] = b(s + i as isize) - b(2 * s + i as isize);
            }
            for i in 0..8 {
                x2[i] = b(s - 4 + i as isize) - b(s + i as isize);
            }
        }

        let mut out = [0u8; 4];
        let mut total_cost = 0u64;
        for c in 0..4 {
            let ch = &mut self.lms4[c];
            let mut acc = dot8(&x0, &ch.w0);
            if stride_neg != 0 {
                acc += dot8(&x1, &ch.w1) + dot8(&x2, &ch.w2);
            }
            let pred_delta = (acc + 0x800) >> 12;
            let c0 = slog4(pred_delta);
            let c1 = slog4(x0[c] as i32);
            let c2 = slog4(x1[c] as i32);

            let left = b(-4 + c as isize) as u8;
            let known_err = known[c].wrapping_sub(left).wrapping_sub(pred_delta as u8) as i8;
            let (err, cost) = ch.run_residual(rc, c0, c1, c2, decode, known_err, need_cost)?;
            total_cost += cost;

            let err_i32 = err as i32;
            if err_i32 != 0 {
                update_lms_weights(&mut ch.w0, &x0, err_i32);
                if stride_neg != 0 {
                    update_lms_weights(&mut ch.w1, &x1, err_i32);
                    update_lms_weights(&mut ch.w2, &x2, err_i32);
                }
            }
            let delta = (pred_delta + err_i32) as i8;
            out[c] = left.wrapping_add(delta as u8);
            if c < 3 {
                x0[4 + c] = delta as i16;
            }
        }
        Ok((out, total_cost))
    }

    // -----------------------------------------------------------------------
    // Fixed 2D Gradient Predictors: 1B, 2B, 3B, 4B (used when img2d_cfg >> 1 >= 1)
    // -----------------------------------------------------------------------

    #[inline(always)]
    fn fixed_grad_ctx(
        bpp: usize,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
    ) -> ([u8; 4], [u8; 4], usize, usize, usize) {
        let p = pos as isize;
        let n = bpp as isize;
        let mut left = [0u8; 4];
        let mut top = [0u8; 4];
        let mut zgrad = [0u8; 4];
        let mut or_left = 0u32;
        let mut or_z = 0u32;
        for c in 0..bpp {
            let l = read_buf_u8(buf, p - n + c as isize);
            let l2 = read_buf_u8(buf, p - 2 * n + c as isize);
            let (tl, t) = if stride_neg != 0 {
                (
                    read_buf_u8(buf, p + stride_neg - n + c as isize),
                    read_buf_u8(buf, p + stride_neg + c as isize),
                )
            } else {
                (l2, l)
            };
            left[c] = l;
            top[c] = t;
            or_left |= l as u32;
            let g = (((l as u16).wrapping_mul(2))
                .wrapping_sub(l2 as u16)
                .wrapping_sub(tl as u16)
                >> 1) as u8;
            let z = zigzag_u8_from_i8(g as i8);
            zgrad[c] = z;
            or_z |= z as u32;
        }
        let c_left = bsr_p1(or_left);
        let (c_glen, c_gmask) = if or_z == 0 {
            (0usize, 0usize)
        } else {
            let k = (31 - or_z.leading_zeros()) as usize;
            let mut m = 0usize;
            for c in 0..bpp {
                m |= (((zgrad[c] >> k) & 1) as usize) << c;
            }
            (k, m)
        };
        let ctx = ((c_left * 8 + c_glen) << bpp) | c_gmask;
        (left, top, ctx, c_glen, c_gmask)
    }

    fn fixed_1b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: u8,
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let (left, _top, ctx, _c_glen, _c_gmask) = Self::fixed_grad_ctx(1, buf, pos, stride_neg);
        let kz = zigzag_u8_from_i8(known.wrapping_sub(left[0]) as i8) as u32;
        let kn = bsr_p1(kz);
        let (n, mut cost) = if decode {
            rc.dec_cdf9_cost(&mut self.fix1.len_cdf[ctx], 6, need_cost)?
        } else {
            (kn, Rans::cost_cdf9(&mut self.fix1.len_cdf[ctx], kn, 6))
        };
        let mut v = 0u32;
        if n > 0 {
            // Top bit is always 1 for 1B? Wait: in 0x14001f3a5, first bit is decoded at n-1, then loop!
            let mut prev = 0usize;
            for step in 0..n {
                let bp = n - 1 - step;
                let kb = (kz >> bp) & 1;
                let slot = ((n - 1) * 8 + step) * 2 + prev;
                let (bit, cb) = if decode {
                    rc.dec_bit16_cost(&mut self.fix1.bits[slot % 1024], 5, need_cost)?
                } else {
                    (kb, Rans::cost_bit16(&mut self.fix1.bits[slot % 1024], kb, 5))
                };
                cost += cb;
                v = (v << 1) | bit;
                prev = bit as usize;
            }
        }
        let out_b = left[0].wrapping_add(unzigzag_i8_from_u8(v as u8) as u8);
        Ok(([out_b, 0, 0, 0], cost))
    }

    fn fixed_2b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let (left, _top, ctx, _c_glen, _c_gmask) = Self::fixed_grad_ctx(2, buf, pos, stride_neg);
        let kz0 = zigzag_u8_from_i8(known[0].wrapping_sub(left[0]) as i8) as u32;
        let kz1 = zigzag_u8_from_i8(known[1].wrapping_sub(left[1]) as i8) as u32;
        let kn = bsr_p1(kz0 | kz1);
        let (n, mut cost) = if decode {
            rc.dec_cdf9_cost(&mut self.fix2.len_cdf[ctx], 6, need_cost)?
        } else {
            (kn, Rans::cost_cdf9(&mut self.fix2.len_cdf[ctx], kn, 6))
        };
        let mut v0 = 0u32;
        let mut v1 = 0u32;
        if n > 0 {
            let mut prev = 0usize;
            for step in 0..n {
                let bp = n - 1 - step;
                let base = ((n - 1) * 8 + step) * 16 + prev * 4;
                let kb0 = (kz0 >> bp) & 1;
                let (b0, c0) = if decode {
                    rc.dec_bit16_cost(&mut self.fix2.bits[base % 16384], 5, need_cost)?
                } else {
                    (kb0, Rans::cost_bit16(&mut self.fix2.bits[base % 16384], kb0, 5))
                };
                cost += c0;
                let kb1 = (kz1 >> bp) & 1;
                let (b1, c1) = if decode {
                    rc.dec_bit16_cost(&mut self.fix2.bits[(base + 1 + b0 as usize) % 16384], 5, need_cost)?
                } else {
                    (kb1, Rans::cost_bit16(&mut self.fix2.bits[(base + 1 + b0 as usize) % 16384], kb1, 5))
                };
                cost += c1;
                v0 = (v0 << 1) | b0;
                v1 = (v1 << 1) | b1;
                prev = ((b0 as usize) << 1) | (b1 as usize);
            }
        }
        let out = [
            left[0].wrapping_add(unzigzag_i8_from_u8(v0 as u8) as u8),
            left[1].wrapping_add(unzigzag_i8_from_u8(v1 as u8) as u8),
            0,
            0,
        ];
        Ok((out, cost))
    }

    fn fixed_3b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let (left, top, ctx, c_glen, c_gmask) = Self::fixed_grad_ctx(3, buf, pos, stride_neg);
        let pred = [
            (((left[0] as u16) + (top[0] as u16) + 1) >> 1) as u8,
            (((left[1] as u16) + (top[1] as u16) + 1) >> 1) as u8,
            (((left[2] as u16) + (top[2] as u16) + 1) >> 1) as u8,
        ];
        let kz = [
            zigzag_u8_from_i8(known[0].wrapping_sub(pred[0]) as i8) as u32,
            zigzag_u8_from_i8(known[1].wrapping_sub(pred[1]) as i8) as u32,
            zigzag_u8_from_i8(known[2].wrapping_sub(pred[2]) as i8) as u32,
        ];
        let kn = bsr_p1(kz[0] | kz[1] | kz[2]);
        let (n, mut cost) = if decode {
            rc.dec_cdf9_cost(&mut self.fix3.len_cdf[ctx], 6, need_cost)?
        } else {
            (kn, Rans::cost_cdf9(&mut self.fix3.len_cdf[ctx], kn, 6))
        };
        let mut v = [0u32; 3];
        if n > 0 {
            let bp0 = n - 1;
            let ks0 = ((((kz[2] >> bp0) & 1) << 2)
                | (((kz[1] >> bp0) & 1) << 1)
                | ((kz[0] >> bp0) & 1)) as usize;
            let idx0 = c_glen * 512 + bp0 * 8 + c_gmask;
            let (s0, cs0) = if decode {
                rc.dec_cdf8_cost(&mut self.fix3.plane_cdf[idx0], 8, need_cost)?
            } else {
                (ks0, Rans::cost_cdf8(&mut self.fix3.plane_cdf[idx0], ks0, 8))
            };
            cost += cs0;
            v[0] = (s0 & 1) as u32;
            v[1] = ((s0 >> 1) & 1) as u32;
            v[2] = ((s0 >> 2) & 1) as u32;
            let mut or_mask = s0;
            let base = c_glen * 512 + s0 * 64;
            for bp in (0..bp0).rev() {
                let ks = ((((kz[2] >> bp) & 1) << 2)
                    | (((kz[1] >> bp) & 1) << 1)
                    | ((kz[0] >> bp) & 1)) as usize;
                let idx = base + bp * 8 + or_mask;
                let (s, cs) = if decode {
                    rc.dec_cdf8_cost(&mut self.fix3.plane_cdf[idx], 8, need_cost)?
                } else {
                    (ks, Rans::cost_cdf8(&mut self.fix3.plane_cdf[idx], ks, 8))
                };
                cost += cs;
                v[0] = (v[0] << 1) | ((s & 1) as u32);
                v[1] = (v[1] << 1) | (((s >> 1) & 1) as u32);
                v[2] = (v[2] << 1) | (((s >> 2) & 1) as u32);
                or_mask |= s;
            }
        }
        let unzig_add = |val: u32, l: u8, t: u8| -> u8 {
            let mask = if (val & 1) != 0 { u32::MAX } else { 0 };
            ((((val ^ mask) | 1)
                .wrapping_add(l as u32)
                .wrapping_add(t as u32))
                >> 1) as u8
        };
        let out = [
            unzig_add(v[0], left[0], top[0]),
            unzig_add(v[1], left[1], top[1]),
            unzig_add(v[2], left[2], top[2]),
            0,
        ];
        Ok((out, cost))
    }

    fn fixed_4b(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        decode: bool,
        known: [u8; 4],
        need_cost: bool,
    ) -> Result<([u8; 4], u64)> {
        let (left, _top, ctx, _c_glen, _c_gmask) = Self::fixed_grad_ctx(4, buf, pos, stride_neg);
        let kz = [
            zigzag_u8_from_i8(known[0].wrapping_sub(left[0]) as i8) as u32,
            zigzag_u8_from_i8(known[1].wrapping_sub(left[1]) as i8) as u32,
            zigzag_u8_from_i8(known[2].wrapping_sub(left[2]) as i8) as u32,
            zigzag_u8_from_i8(known[3].wrapping_sub(left[3]) as i8) as u32,
        ];
        let kn = bsr_p1(kz[0] | kz[1] | kz[2] | kz[3]);
        let (n, mut cost) = if decode {
            rc.dec_cdf9_cost(&mut self.fix4.len_cdf[ctx], 6, need_cost)?
        } else {
            (kn, Rans::cost_cdf9(&mut self.fix4.len_cdf[ctx], kn, 6))
        };
        let mut v = [0u32; 4];
        if n > 0 {
            let mut prev = 0usize;
            for step in 0..n {
                let bp = n - 1 - step;
                let ks = ((((kz[3] >> bp) & 1) << 3)
                    | (((kz[2] >> bp) & 1) << 2)
                    | (((kz[1] >> bp) & 1) << 1)
                    | ((kz[0] >> bp) & 1)) as usize;
                let idx = ((n - 1) * 128 + step * 16 + prev) % 4096;
                let (s, cs) = if decode {
                    rc.dec_cdf16_cost(&mut self.fix4.plane_cdf[idx], 7, need_cost)?
                } else {
                    (ks, Rans::cost_cdf16(&mut self.fix4.plane_cdf[idx], ks, 7))
                };
                cost += cs;
                v[0] = (v[0] << 1) | ((s & 1) as u32);
                v[1] = (v[1] << 1) | (((s >> 1) & 1) as u32);
                v[2] = (v[2] << 1) | (((s >> 2) & 1) as u32);
                v[3] = (v[3] << 1) | (((s >> 3) & 1) as u32);
                prev = s;
            }
        }
        let out = [
            left[0].wrapping_add(unzigzag_i8_from_u8(v[0] as u8) as u8),
            left[1].wrapping_add(unzigzag_i8_from_u8(v[1] as u8) as u8),
            left[2].wrapping_add(unzigzag_i8_from_u8(v[2] as u8) as u8),
            left[3].wrapping_add(unzigzag_i8_from_u8(v[3] as u8) as u8),
        ];
        Ok((out, cost))
    }
}
