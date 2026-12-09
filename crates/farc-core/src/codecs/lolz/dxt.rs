//! LOLZ v22c4b DXT1/DXT3/DXT5 media predictors (`media_mode 0..=4`).
//!
//! - `media_mode 0`: DXT5/BC3 alpha endpoints (2B, 4 adaptive models)
//! - `media_mode 1`: DXT5/BC3 alpha indices (6B = 16 × 3-bit, MED + rank-indexed 8-way CDF)
//! - `media_mode 2`: DXT1/3/5 color endpoints (4B = RGB565×2, 3 adaptive models)
//! - `media_mode 3`: DXT1/3/5 color indices (4B = 16 × 2-bit, G-channel MED + rank-indexed 4-way CDF)
//! - `media_mode 4`: DXT3/BC2 explicit alpha (8B = 16 × 4-bit, 3-neighbor 16-way CDF)

use crate::error::Result;

use super::{
    bsr_p1, Rans, INIT_CDF16, INIT_CDF32, INIT_CDF4, INIT_CDF7, INIT_CDF8, INIT_CDF9,
};

// ---------------------------------------------------------------------------
// Reusable 2-nibble byte model (hi: [Cdf16; N], lo: [Cdf16; 16 * N])
// ---------------------------------------------------------------------------

struct ByteModel {
    n: usize,
    hi: Vec<[u16; 17]>,
    lo: Vec<[u16; 17]>,
}

impl ByteModel {
    fn new(n: usize) -> Self {
        Self {
            n,
            hi: vec![INIT_CDF16; n],
            lo: vec![INIT_CDF16; 16 * n],
        }
    }

    #[inline(always)]
    fn run(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: usize,
        decode: bool,
        known: u8,
        need_cost: bool,
    ) -> Result<(u8, u64)> {
        let (hi, c1) = if decode {
            rc.dec_cdf16_cost(&mut self.hi[ctx], 7, need_cost)?
        } else {
            let s = (known >> 4) as usize;
            (s, rc.cost_cdf16(&mut self.hi[ctx], s, 7))
        };
        let lo_idx = hi * self.n + ctx;
        let (lo, c2) = if decode {
            rc.dec_cdf16_cost(&mut self.lo[lo_idx], 7, need_cost)?
        } else {
            let s = (known & 0xf) as usize;
            (s, rc.cost_cdf16(&mut self.lo[lo_idx], s, 7))
        };
        Ok((((hi << 4) | lo) as u8, c1 + c2))
    }
}

// ---------------------------------------------------------------------------
// DXT5 alpha & DXT1/3/5 color helpers
// ---------------------------------------------------------------------------

#[inline(always)]
fn read_buf_u8(buf: &[u8], pos: isize) -> u8 {
    if pos >= 0 && (pos as usize) < buf.len() {
        buf[pos as usize]
    } else {
        0
    }
}

#[inline(always)]
fn read_buf_u16(buf: &[u8], pos: isize) -> u16 {
    if pos >= 0 && (pos as usize) + 2 <= buf.len() {
        let p = pos as usize;
        u16::from_le_bytes([buf[p], buf[p + 1]])
    } else {
        let b0 = read_buf_u8(buf, pos) as u16;
        let b1 = read_buf_u8(buf, pos + 1) as u16;
        b0 | (b1 << 8)
    }
}

#[inline(always)]
fn read_buf_u32(buf: &[u8], pos: isize) -> u32 {
    if pos >= 0 && (pos as usize) + 4 <= buf.len() {
        let p = pos as usize;
        u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]])
    } else {
        let b0 = read_buf_u8(buf, pos) as u32;
        let b1 = read_buf_u8(buf, pos + 1) as u32;
        let b2 = read_buf_u8(buf, pos + 2) as u32;
        let b3 = read_buf_u8(buf, pos + 3) as u32;
        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    }
}

#[inline(always)]
fn med_u32(a: u32, b: u32, c: u32) -> u32 {
    let mx = a.max(b);
    let mn = a.min(b);
    if c >= mx {
        mn
    } else if c <= mn {
        mx
    } else {
        a + b - c
    }
}

/// DXT5 8-entry alpha palette (`0x140034f80` / `0x140035030`).
#[inline(always)]
fn dxt5_alpha_palette(a0: u32, a1: u32) -> ([u8; 8], [u8; 8]) {
    let mut pal = [0u8; 8];
    pal[0] = a0 as u8;
    pal[1] = a1 as u8;
    if a0 > a1 {
        const W0: [u32; 8] = [7, 0, 6, 5, 4, 3, 2, 1];
        const W1: [u32; 8] = [0, 7, 1, 2, 3, 4, 5, 6];
        for i in 2..8 {
            pal[i] = (((W0[i] * a0 + W1[i] * a1) * 36) >> 8) as u8;
        }
        (pal, [7, 0, 6, 5, 4, 3, 2, 1])
    } else {
        const W0: [u32; 8] = [5, 0, 4, 3, 2, 1, 0, 0];
        const W1: [u32; 8] = [0, 5, 1, 2, 3, 4, 0, 0];
        for i in 2..6 {
            pal[i] = (((W0[i] * a0 + W1[i] * a1) * 51) >> 8) as u8;
        }
        pal[6] = 0;
        pal[7] = 255;
        (pal, [1, 6, 2, 3, 4, 5, 0, 7])
    }
}

#[inline(always)]
fn argmin_u8_8(pal: &[u8; 8], target: u32) -> usize {
    let t = target as i32;
    let mut best_i = 0usize;
    let mut best_d = (pal[0] as i32 - t).abs();
    macro_rules! step {
        ($i:expr) => {
            let d = (pal[$i] as i32 - t).abs();
            if d < best_d {
                best_d = d;
                best_i = $i;
            }
        };
    }
    step!(1);
    step!(2);
    step!(3);
    step!(4);
    step!(5);
    step!(6);
    if (pal[7] as i32 - t).abs() < best_d {
        best_i = 7;
    }
    best_i
}

#[inline(always)]
fn argmin_u8_4(pal: &[u8; 4], target: u32) -> usize {
    let t = (target & 0xff) as i32;
    let d0 = (pal[0] as i32 - t).abs();
    let d1 = (pal[1] as i32 - t).abs();
    let d2 = (pal[2] as i32 - t).abs();
    let d3 = (pal[3] as i32 - t).abs();
    let (bi01, bd01) = if d1 < d0 { (1usize, d1) } else { (0usize, d0) };
    let (bi23, bd23) = if d3 < d2 { (3usize, d3) } else { (2usize, d2) };
    if bd23 < bd01 { bi23 } else { bi01 }
}

/// Expand RGB565 into `0x00RRGGBB` with R in 0..31, G in 0..63, B in 0..31.
#[inline(always)]
fn expand_565(c: u16) -> u32 {
    let c = c as u32;
    ((c & 0xf800) << 5) | ((c & 0x07e0) << 3) | (c & 0x001f)
}

/// Pack `0x00RRGGBB` back into RGB565.
#[inline(always)]
fn pack_565(c: u32) -> u16 {
    let r = (c >> 5) & 0xf800;
    let g = ((c >> 8) & 0xff) << 5;
    let b = c & 0xff;
    (r + g + b) as u16
}

/// 4-entry expanded RGB565 palette (`0x140033220`).
#[inline(always)]
fn dxt_color_palette_expanded(c0: u32, c1: u32) -> [u32; 4] {
    let mut pal = [c0, c1, 0, 0];
    if c0 > c1 {
        let interp = |a: u32, b: u32| -> u32 {
            let s = a * 2 + b;
            let r = ((((s >> 16) & 0xff) * 0x56) >> 8) & 0xff;
            let g = ((((s >> 8) & 0xff) * 0x56) >> 8) & 0xff;
            let bl = (((s & 0xff) * 0x56) >> 8) & 0xff;
            (r << 16) | (g << 8) | bl
        };
        pal[2] = interp(c0, c1);
        pal[3] = interp(c1, c0);
    } else {
        pal[2] = ((c0 + c1) >> 1) & 0x001f_3f1f;
        pal[3] = 0;
    }
    pal
}

/// 4-entry Green-channel palette + rank (`0x140032fe0` / `0x140032f90`).
#[inline(always)]
fn dxt_green_palette(c0: u16, c1: u16) -> ([u8; 4], [u8; 4], u32) {
    let g0 = ((c0 >> 5) & 0x3f) as u32;
    let g1 = ((c1 >> 5) & 0x3f) as u32;
    let mut pal = [g0 as u8, g1 as u8, 0, 0];
    let rank = if c0 > c1 {
        pal[2] = (((g0 * 2 + g1) * 0x56) >> 8) as u8;
        pal[3] = (((g0 + g1 * 2) * 0x56) >> 8) as u8;
        if g0 < g1 {
            [0, 3, 1, 2]
        } else {
            [3, 0, 2, 1]
        }
    } else {
        pal[2] = ((g0 + g1) >> 1) as u8;
        pal[3] = 0;
        if g0 < g1 {
            [1, 3, 2, 0]
        } else {
            [3, 1, 2, 0]
        }
    };
    let diff = g0.abs_diff(g1);
    (pal, rank, diff)
}

#[inline(always)]
fn unzigzag_u8_add(v: u32, pred: u32) -> u32 {
    let mask = if (v & 1) != 0 { u32::MAX } else { 0 };
    ((((v ^ mask) | 1).wrapping_add(pred.wrapping_mul(2))) >> 1) & 0xff
}

#[inline(always)]
fn zigzag_u8_diff(val: u32, pred: u32) -> u32 {
    let d = (val.wrapping_sub(pred) & 0xff) as i8 as i32;
    if d < 0 {
        ((-d) as u32) * 2 - 1
    } else {
        (d as u32) * 2
    }
}

#[inline(always)]
fn unzigzag_rgb565_add(v: u32, pred: u32) -> u32 {
    let b = unzigzag_u8_add(v & 0xff, pred & 0xff) & 0x1f;
    let g = unzigzag_u8_add((v >> 8) & 0xff, (pred >> 8) & 0xff) & 0x3f;
    let r = unzigzag_u8_add((v >> 16) & 0xff, (pred >> 16) & 0xff) & 0x1f;
    (r << 16) | (g << 8) | b
}

#[inline(always)]
fn zigzag_rgb565_diff(val: u32, pred: u32) -> u32 {
    // Channels wrap modulo 32 (R, B) or 64 (G)
    let zb = {
        let mut d = ((val & 0x1f) as i32) - ((pred & 0x1f) as i32);
        if d > 15 {
            d -= 32;
        } else if d < -16 {
            d += 32;
        }
        if d < 0 { ((-d) as u32) * 2 - 1 } else { (d as u32) * 2 }
    };
    let zg = {
        let mut d = (((val >> 8) & 0x3f) as i32) - (((pred >> 8) & 0x3f) as i32);
        if d > 31 {
            d -= 64;
        } else if d < -32 {
            d += 64;
        }
        if d < 0 { ((-d) as u32) * 2 - 1 } else { (d as u32) * 2 }
    };
    let zr = {
        let mut d = (((val >> 16) & 0x1f) as i32) - (((pred >> 16) & 0x1f) as i32);
        if d > 15 {
            d -= 32;
        } else if d < -16 {
            d += 32;
        }
        if d < 0 { ((-d) as u32) * 2 - 1 } else { (d as u32) * 2 }
    };
    (zr << 16) | (zg << 8) | zb
}

// ---------------------------------------------------------------------------
// DXT Models container (equivalent to LOLZ state + 0xb70)
// ---------------------------------------------------------------------------

pub struct DxtModels {
    // --- DXT Color Endpoints (media_mode 2) ---
    // Model 0 (bit-plane zigzag):
    cm0_n0: Vec<[u16; 8]>,        // [7][8][8] = 448 Cdf7
    cm0_b0: Vec<[u16; 9]>,        // [6][64] = 384 Cdf8 (indexed by plane * 64 + prev_sym*8? wait: [6][8][8] -> check!)
    cm0_n1: Vec<[u16; 8]>,        // [7][7][8][8] = 3136 Cdf7
    cm0_b1: Vec<[u16; 9]>,        // [6][64] Cdf8
    // Model 1 (B, G, R):
    cm1_b0: Vec<[u16; 33]>,       // [8][8]? actually [6*8] -> alloc 64 Cdf32
    cm1_g0_hi: Vec<[u16; 9]>,     // [32] Cdf8
    cm1_g0_lo: Vec<[u16; 9]>,     // [8 * 32] Cdf8
    cm1_r0: Vec<[u16; 33]>,       // [32 * 64] Cdf32
    cm1_b1: Vec<[u16; 33]>,       // [32] Cdf32
    cm1_g1_hi: Vec<[u16; 9]>,     // [32] Cdf8
    cm1_g1_lo: Vec<[u16; 9]>,     // [8 * 32] Cdf8
    cm1_r1: Vec<[u16; 33]>,       // [32 * 64] Cdf32
    // Model 2 (R, G, B):
    cm2_r0: Vec<[u16; 33]>,       // [32 * 16] = 512 Cdf32
    cm2_g0_hi: Vec<[u16; 9]>,     // [32] Cdf8
    cm2_g0_lo: Vec<[u16; 9]>,     // [8 * 32] Cdf8
    cm2_b0: Vec<[u16; 33]>,       // [32 * 64] Cdf32
    cm2_r1: Vec<[u16; 33]>,       // [32] Cdf32
    cm2_g1_hi: Vec<[u16; 9]>,     // [32] Cdf8
    cm2_g1_lo: Vec<[u16; 9]>,     // [8 * 32] Cdf8
    cm2_b1: Vec<[u16; 33]>,       // [32 * 64] Cdf32

    // --- DXT Color Indices (media_mode 3) ---
    // [16] diff_ctx × (inner [4][64] + edge [9][4]) of Cdf4
    ci_inner: Vec<[u16; 5]>,      // 16 * 256 = 4096 Cdf4
    ci_edge: Vec<[u16; 5]>,       // 16 * 36 = 576 Cdf4

    // --- DXT5 Alpha Endpoints (media_mode 0) ---
    // Model 0 (bit-plane zigzag):
    am0_n: Vec<[u16; 10]>,        // [9][9] = 81 Cdf9
    am0_bits: Vec<[u16; 4]>,      // [9][8][8][4] = 2304 × 4 bin14
    // Model 1 (avg, sign, diff):
    am1_avg: ByteModel,           // 256
    am1_sign: [u16; 16],          // [8][2] bin15
    am1_diff: ByteModel,          // 512
    // Model 2 (sign, abs_diff, avg):
    am2_sign: [u16; 32],          // [16][2] bin15
    am2_diff: ByteModel,          // 256
    am2_avg: ByteModel,           // 128
    // Model 3 (direct a0, a1):
    am3_a0: ByteModel,            // 512
    am3_a1: ByteModel,            // 512

    // --- DXT5 Alpha Indices (media_mode 1) ---
    // [8] diff_ctx × (inner [8][512] + edge [17][8]) of Cdf8
    ai_inner: Vec<[u16; 9]>,      // 8 * 4096 = 32768 Cdf8
    ai_edge: Vec<[u16; 9]>,       // 8 * 136 = 1088 Cdf8

    // --- DXT3 Explicit Alpha (media_mode 4) ---
    dxt3_alpha: Vec<[u16; 17]>,   // [16][16][16] = 4096 Cdf16
}

impl DxtModels {
    pub fn new() -> Self {
        Self {
            cm0_n0: vec![INIT_CDF7; 7 * 8 * 8],
            cm0_b0: vec![INIT_CDF8; 6 * 64],
            cm0_n1: vec![INIT_CDF7; 7 * 7 * 8 * 8],
            cm0_b1: vec![INIT_CDF8; 6 * 64],
            cm1_b0: vec![INIT_CDF32; 64],
            cm1_g0_hi: vec![INIT_CDF8; 32],
            cm1_g0_lo: vec![INIT_CDF8; 8 * 32],
            cm1_r0: vec![INIT_CDF32; 32 * 64],
            cm1_b1: vec![INIT_CDF32; 32],
            cm1_g1_hi: vec![INIT_CDF8; 32],
            cm1_g1_lo: vec![INIT_CDF8; 8 * 32],
            cm1_r1: vec![INIT_CDF32; 32 * 64],
            cm2_r0: vec![INIT_CDF32; 32 * 16],
            cm2_g0_hi: vec![INIT_CDF8; 32],
            cm2_g0_lo: vec![INIT_CDF8; 8 * 32],
            cm2_b0: vec![INIT_CDF32; 32 * 64],
            cm2_r1: vec![INIT_CDF32; 32],
            cm2_g1_hi: vec![INIT_CDF8; 32],
            cm2_g1_lo: vec![INIT_CDF8; 8 * 32],
            cm2_b1: vec![INIT_CDF32; 32 * 64],
            ci_inner: vec![INIT_CDF4; 16 * 256],
            ci_edge: vec![INIT_CDF4; 16 * 36],
            am0_n: vec![INIT_CDF9; 81],
            am0_bits: vec![[0x2000; 4]; 9 * 8 * 8 * 4],
            am1_avg: ByteModel::new(256),
            am1_sign: [0x4000; 16],
            am1_diff: ByteModel::new(512),
            am2_sign: [0x4000; 32],
            am2_diff: ByteModel::new(256),
            am2_avg: ByteModel::new(128),
            am3_a0: ByteModel::new(512),
            am3_a1: ByteModel::new(512),
            ai_inner: vec![INIT_CDF8; 8 * 4096],
            ai_edge: vec![INIT_CDF8; 8 * 136],
            dxt3_alpha: vec![INIT_CDF16; 4096],
        }
    }

    // -----------------------------------------------------------------------
    // media_mode 0: DXT5 Alpha Endpoints (0x1400351c0 + 0x1400353a0)
    // -----------------------------------------------------------------------

    pub fn decode_dxt5_alpha_endpoints(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        mode_cfg: u8,
        selector: &mut u16,
    ) -> Result<u16> {
        let p = pos as isize;
        let left_a0 = read_buf_u8(buf, p - 16) as u32;
        let left_a1 = read_buf_u8(buf, p - 15) as u32;

        let (top_a0, top_a1, pred_a0, pred_a1) = if stride_neg == 0 {
            (left_a0, left_a1, left_a0, left_a1)
        } else {
            let tp = p + stride_neg;
            let ta0 = read_buf_u8(buf, tp) as u32;
            let ta1 = read_buf_u8(buf, tp + 1) as u32;

            // Left block right edge (4 pixels)
            let left_lo = read_buf_u32(buf, p - 14);
            let left_hi = read_buf_u32(buf, p - 11);
            let (lpal, _) = dxt5_alpha_palette(left_a0, left_a1);
            let lb0 = lpal[((left_lo >> 9) & 7) as usize] as u32;
            let lb1 = lpal[((left_lo >> 21) & 7) as usize] as u32;
            let lb2 = lpal[((left_hi >> 9) & 7) as usize] as u32;
            let lb3 = lpal[((left_hi >> 21) & 7) as usize] as u32;

            // Top block bottom edge (4 pixels)
            let top_hi = read_buf_u32(buf, tp + 5);
            let (tpal, _) = dxt5_alpha_palette(ta0, ta1);
            let tb0 = tpal[((top_hi >> 12) & 7) as usize] as u32;
            let tb1 = tpal[((top_hi >> 15) & 7) as usize] as u32;
            let tb2 = tpal[((top_hi >> 18) & 7) as usize] as u32;
            let tb3 = tpal[((top_hi >> 21) & 7) as usize] as u32;

            let border = [lb0, lb1, lb2, lb3, tb0, tb1, tb2, tb3];
            let mx = *border.iter().max().unwrap();
            let mn = *border.iter().min().unwrap();
            (ta0, ta1, mx, mn)
        };

        let ctx = AlphaEpCtx {
            top_a0,
            top_a1,
            left_a0,
            left_a1,
            pred_a0,
            pred_a1,
        };

        let (a0, a1) = if mode_cfg < 4 {
            let (a0, a1, _) = self.run_alpha_ep_model(mode_cfg as usize, rc, &ctx, true, (0, 0), false)?;
            (a0, a1)
        } else {
            let mut cur_model = (*selector >> 13) as usize;
            let mut acc = (*selector & 0x1fff) as u32;
            let (a0, a1, cur_cost) =
                self.run_alpha_ep_model(cur_model, rc, &ctx, true, (0, 0), true)?;
            let mut costs = [0u64; 4];
            costs[cur_model] = cur_cost;
            for m in 0..4 {
                if m != cur_model {
                    let (_, _, c) = self.run_alpha_ep_model(m, rc, &ctx, false, (a0, a1), true)?;
                    costs[m] = c;
                }
            }
            let mut best_idx = 0usize;
            let mut best_cost = costs[0];
            for m in 1..4 {
                if costs[m] < best_cost {
                    best_cost = costs[m];
                    best_idx = m;
                }
            }
            if best_idx == cur_model {
                acc >>= 2;
            } else {
                acc = (acc + (((costs[cur_model] - best_cost) as u32) >> 1)).min(0x1fff);
                if acc >= 0xfa0 {
                    cur_model = best_idx;
                    acc >>= 3;
                }
            }
            *selector = ((cur_model as u16) << 13) | (acc as u16);
            (a0, a1)
        };

        Ok((a0 as u16) | ((a1 as u16) << 8))
    }

    fn run_alpha_ep_model(
        &mut self,
        model: usize,
        rc: &mut Rans<'_>,
        ctx: &AlphaEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        match model {
            0 => self.alpha_ep_m0(rc, ctx, decode, known, need_cost),
            1 => self.alpha_ep_m1(rc, ctx, decode, known, need_cost),
            2 => self.alpha_ep_m2(rc, ctx, decode, known, need_cost),
            _ => self.alpha_ep_m3(rc, ctx, decode, known, need_cost),
        }
    }

    fn alpha_ep_m0(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &AlphaEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        let d0 = ((ctx.top_a0.abs_diff(ctx.top_a1) + ctx.left_a0.abs_diff(ctx.left_a1)) >> 1) & 0xff;
        let c0 = bsr_p1(d0);
        let d1 = ctx.pred_a0.abs_diff(ctx.pred_a1) & 0xff;
        let c1 = bsr_p1(d1);

        let (k0, k1) = if decode {
            (0, 0)
        } else {
            (
                zigzag_u8_diff(known.0, ctx.pred_a0),
                zigzag_u8_diff(known.1, ctx.pred_a1),
            )
        };
        let known_n = bsr_p1(k0 | k1);

        let (n, mut cost) = if decode {
            rc.dec_cdf9_cost(&mut self.am0_n[c0 * 9 + c1], 6, need_cost)?
        } else {
            (known_n, rc.cost_cdf9(&mut self.am0_n[c0 * 9 + c1], known_n, 6))
        };

        let mut v0 = 0u32;
        let mut v1 = 0u32;
        if n > 0 {
            let mut prev_pair = 0usize;
            for step in 0..n {
                let bit_pos = n - 1 - step;
                let plane_idx = (c1 * 8 + (n - 1)) * 8 + step;
                let base_idx = plane_idx; // Wait: check exact layout below!
                let _ = base_idx;
                // In 0x14001af1b:
                // rbp = c1 * 0x800 + (n - 1) * 0x100 + step * 0x20
                // Each step has 4 prev_pair slots of 8 bytes = 4 u16: [p0, _, p1_if_0, p1_if_1] -> offset +0 for b0, +2 + b0*2?
                // Let's check: [rbx + 0] for b0, [rbx + (1 + b0)*2] for b1! Wait: at 0x14001b04e:
                // rdi = r15d (b0: 0 or 1), movzx esi, WORD PTR [rbx + rdi*2 + 2] -> [rbx+2] if b0==0, [rbx+4] if b0==1!
                // And rbx = rbp + prev_pair * 8!
                let slot = (c1 * 8 + (n - 1)) * 8 + step; // Wait: 0x800 / 0x20 = 64; 0x100 / 0x20 = 8!
                // Wait: if n-1 = 7 and step = 7, (n-1)*8 + step = 56 + 7 = 63 < 64! YES!!
                let cell_idx = slot * 4 + prev_pair;
                let b0_known = ((k0 >> bit_pos) & 1) as u32;
                let (b0, c_b0) = if decode {
                    rc.dec_bit14_cost(&mut self.am0_bits[cell_idx][0], 4, need_cost)?
                } else {
                    (b0_known, rc.cost_bit14(&mut self.am0_bits[cell_idx][0], b0_known, 4))
                };
                cost += c_b0;

                let b1_known = ((k1 >> bit_pos) & 1) as u32;
                let b1_slot = 1 + b0 as usize;
                let (b1, c_b1) = if decode {
                    rc.dec_bit14_cost(&mut self.am0_bits[cell_idx][b1_slot], 4, need_cost)?
                } else {
                    (b1_known, rc.cost_bit14(&mut self.am0_bits[cell_idx][b1_slot], b1_known, 4))
                };
                cost += c_b1;

                v0 = (v0 << 1) | b0;
                v1 = (v1 << 1) | b1;
                prev_pair = ((b0 as usize) << 1) | (b1 as usize);
            }
        }
        let a0 = unzigzag_u8_add(v0, ctx.pred_a0);
        let a1 = unzigzag_u8_add(v1, ctx.pred_a1);
        Ok((a0, a1, cost))
    }

    fn alpha_ep_m1(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &AlphaEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        let sum_abs = ctx.left_a0.abs_diff(ctx.left_a1) + ctx.top_a0.abs_diff(ctx.top_a1);
        let c_avg = ((ctx.pred_a0 + ctx.pred_a1) >> 3) as usize;
        let c_diff = (sum_abs >> 7) as usize;

        let (k_avg, k_sign, k_adiff) = if decode {
            (0u8, 0u32, 0u8)
        } else {
            let d = (known.0 as i32) - (known.1 as i32);
            let avg = ((known.0 + known.1) >> 1) as u8;
            let sign = u32::from(d <= 0);
            let adiff = d.unsigned_abs() as u8;
            (avg, sign, adiff)
        };

        let (avg, c1) = self.am1_avg.run(rc, c_avg * 4 + c_diff, decode, k_avg, need_cost)?;
        let c_sign = bsr_p1(sum_abs >> 2);
        let left_le = usize::from(ctx.left_a0 <= ctx.left_a1);
        let (sign, c2) = if decode {
            rc.dec_bit15_cost(&mut self.am1_sign[c_sign * 2 + left_le], 6, need_cost)?
        } else {
            (k_sign, rc.cost_bit15(&mut self.am1_sign[c_sign * 2 + left_le], k_sign, 6))
        };
        let (adiff, c3) = self.am1_diff.run(
            rc,
            (avg as usize) * 2 + (sign as usize),
            decode,
            k_adiff,
            need_cost,
        )?;

        let mut diff = adiff as i32;
        if sign != 0 {
            diff = -diff;
        }
        let a0 = (avg as i32 + (diff >> 1) + (diff & 1)) as u32;
        let a1 = (a0 as i32 - diff) as u32;
        Ok((a0, a1, c1 + c2 + c3))
    }

    fn alpha_ep_m2(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &AlphaEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        let c_ld = bsr_p1(ctx.left_a0.abs_diff(ctx.left_a1));
        let left_le = usize::from(ctx.left_a0 <= ctx.left_a1);

        let (k_avg, k_sign, k_adiff) = if decode {
            (0u8, 0u32, 0u8)
        } else {
            let d = (known.0 as i32) - (known.1 as i32);
            let avg = ((known.0 + known.1) >> 1) as u8;
            let sign = u32::from(d <= 0);
            let adiff = d.unsigned_abs() as u8;
            (avg, sign, adiff)
        };

        let (sign, c1) = if decode {
            rc.dec_bit15_cost(&mut self.am2_sign[c_ld * 2 + left_le], 6, need_cost)?
        } else {
            (k_sign, rc.cost_bit15(&mut self.am2_sign[c_ld * 2 + left_le], k_sign, 6))
        };
        let c_tavg = bsr_p1((ctx.top_a0 + ctx.top_a1) >> 2);
        let (adiff, c2) = self.am2_diff.run(
            rc,
            c_ld * 16 + c_tavg * 2 + (sign as usize),
            decode,
            k_adiff,
            need_cost,
        )?;
        let c_pavg = ((ctx.pred_a0 + ctx.pred_a1) >> 5) as usize;
        let c_adiff_hi = bsr_p1((adiff >> 4) as u32).min(7);
        let (avg, c3) = self.am2_avg.run(rc, c_pavg * 8 + c_adiff_hi, decode, k_avg, need_cost)?;

        let mut diff = adiff as i32;
        if sign != 0 {
            diff = -diff;
        }
        let a0 = (avg as i32 + (diff >> 1) + (diff & 1)) as u32;
        let a1 = (a0 as i32 - diff) as u32;
        Ok((a0, a1, c1 + c2 + c3))
    }

    fn alpha_ep_m3(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &AlphaEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        let c0 = ((ctx.pred_a0 >> 2) as usize) * 8 + bsr_p1(ctx.pred_a1).min(7);
        let (a0, c_a0) = self.am3_a0.run(rc, c0, decode, known.0 as u8, need_cost)?;
        let c1 = ((ctx.pred_a1 >> 2) as usize) * 8 + bsr_p1(a0 as u32).min(7);
        let (a1, c_a1) = self.am3_a1.run(rc, c1, decode, known.1 as u8, need_cost)?;
        Ok((a0 as u32, a1 as u32, c_a0 + c_a1))
    }

    // -----------------------------------------------------------------------
    // media_mode 1: DXT5 Alpha Indices (0x140033770 + 0x140033990)
    // -----------------------------------------------------------------------

    pub fn decode_dxt5_alpha_indices(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
    ) -> Result<u64> {
        let p = pos as isize;
        let a0 = read_buf_u8(buf, p - 2) as u32;
        let a1 = read_buf_u8(buf, p - 1) as u32;
        let (pal, rank) = dxt5_alpha_palette(a0, a1);

        let diff = a0.abs_diff(a1);
        let diff_ctx = if diff == 0 {
            0usize
        } else {
            let b = (31 - diff.leading_zeros()) as usize;
            if b + 1 < 5 { b + 1 } else { b }
        };
        let inner_base = diff_ctx * 4096;
        let edge_base = diff_ctx * 136;

        // Left block right edge (L0..L3)
        let la0 = read_buf_u8(buf, p - 18) as u32;
        let la1 = read_buf_u8(buf, p - 17) as u32;
        let left_lo = read_buf_u32(buf, p - 16);
        let left_hi = read_buf_u32(buf, p - 13);
        let (lpal, _) = dxt5_alpha_palette(la0, la1);
        let l_edge = [
            lpal[((left_lo >> 9) & 7) as usize] as u32,
            lpal[((left_lo >> 21) & 7) as usize] as u32,
            lpal[((left_hi >> 9) & 7) as usize] as u32,
            lpal[((left_hi >> 21) & 7) as usize] as u32,
        ];

        // Top block bottom edge (T0..T3)
        let t_edge = if stride_neg == 0 {
            [0u32; 4]
        } else {
            let tp = p + stride_neg - 2;
            let ta0 = read_buf_u8(buf, tp) as u32;
            let ta1 = read_buf_u8(buf, tp + 1) as u32;
            let top_hi = read_buf_u32(buf, tp + 5);
            let (tpal, _) = dxt5_alpha_palette(ta0, ta1);
            [
                tpal[((top_hi >> 12) & 7) as usize] as u32,
                tpal[((top_hi >> 15) & 7) as usize] as u32,
                tpal[((top_hi >> 18) & 7) as usize] as u32,
                tpal[((top_hi >> 21) & 7) as usize] as u32,
            ]
        };

        let mut syms = [[0usize; 4]; 4];
        let mut ranks = [[0u32; 4]; 4];
        let mut out = 0u64;

        // (0, 0)
        let pred00 = med_u32(l_edge[0], t_edge[0], l_edge[0]);
        let s00 = rc.dec_cdf8(&mut self.ai_edge[edge_base + argmin_u8_8(&pal, pred00)], 6)?;
        syms[0][0] = s00;
        let mut prev_val = pal[s00] as u32;
        let mut col0_val = prev_val;
        ranks[0][0] = rank[s00] as u32;
        out |= s00 as u64;

        // Row 0, x = 1..4
        for x in 1..4 {
            let pred = med_u32(prev_val, t_edge[x], t_edge[x - 1]);
            let p_idx = argmin_u8_8(&pal, pred);
            let row = 1 + syms[0][x - 1];
            let s = rc.dec_cdf8(&mut self.ai_edge[edge_base + row * 8 + p_idx], 6)?;
            syms[0][x] = s;
            prev_val = pal[s] as u32;
            ranks[0][x] = rank[s] as u32;
            out |= (s as u64) << (x * 3);
        }

        // Rows 1..4
        for y in 1..4 {
            let pred = med_u32(l_edge[y], col0_val, l_edge[y - 1]);
            let p_idx = argmin_u8_8(&pal, pred);
            let row = 9 + syms[y - 1][0];
            let s0 = rc.dec_cdf8(&mut self.ai_edge[edge_base + row * 8 + p_idx], 6)?;
            syms[y][0] = s0;
            col0_val = pal[s0] as u32;
            ranks[y][0] = rank[s0] as u32;
            out |= (s0 as u64) << (y * 12);

            for x in 1..4 {
                let pred_rk = med_u32(ranks[y][x - 1], ranks[y - 1][x], ranks[y - 1][x - 1]) as usize;
                let ctx = syms[y - 1][x - 1] * 64 + syms[y - 1][x] * 8 + syms[y][x - 1];
                let s = rc.dec_cdf8(&mut self.ai_inner[inner_base + pred_rk * 512 + ctx], 6)?;
                syms[y][x] = s;
                ranks[y][x] = rank[s] as u32;
                out |= (s as u64) << ((y * 4 + x) * 3);
            }
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // media_mode 2: DXT1/3/5 Color Endpoints (0x140033130)
    // -----------------------------------------------------------------------

    pub fn decode_dxt_color_endpoints(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        pos_mask: usize,
        mode_cfg: u8,
        selector: &mut u16,
    ) -> Result<u32> {
        let p = pos as isize;
        let left_off = p - (pos_mask as isize) - 1;
        let lc0_raw = read_buf_u16(buf, left_off);
        let lc1_raw = read_buf_u16(buf, left_off + 2);
        let lidx = read_buf_u32(buf, left_off + 4);
        let left_c0 = expand_565(lc0_raw);
        let left_c1 = expand_565(lc1_raw);

        let (top_c0, top_c1, pred_c0, pred_c1) = if stride_neg == 0 {
            (left_c0, left_c1, left_c0, left_c1)
        } else {
            let tp = p + stride_neg;
            let tc0_raw = read_buf_u16(buf, tp);
            let tc1_raw = read_buf_u16(buf, tp + 2);
            let tidx = read_buf_u32(buf, tp + 4);
            let tc0 = expand_565(tc0_raw);
            let tc1 = expand_565(tc1_raw);

            let lpal = dxt_color_palette_expanded(left_c0, left_c1);
            let tpal = dxt_color_palette_expanded(tc0, tc1);

            let border = [
                lpal[((lidx >> 6) & 3) as usize],
                lpal[((lidx >> 14) & 3) as usize],
                lpal[((lidx >> 22) & 3) as usize],
                lpal[((lidx >> 30) & 3) as usize],
                tpal[((tidx >> 24) & 3) as usize],
                tpal[((tidx >> 26) & 3) as usize],
                tpal[((tidx >> 28) & 3) as usize],
                tpal[((tidx >> 30) & 3) as usize],
            ];
            let mut mx_key = (border[0] & 0xffff) as i32;
            let mut mn_key = mx_key;
            let mut mx_val = border[0];
            let mut mn_val = border[0];
            for &col in &border[1..] {
                let k = (col & 0xffff) as i32;
                if k > mx_key {
                    mx_key = k;
                    mx_val = col;
                }
                if k < mn_key {
                    mn_key = k;
                    mn_val = col;
                }
            }
            (tc0, tc1, mx_val, mn_val)
        };

        let ctx = ColorEpCtx {
            _top_c0: top_c0,
            _top_c1: top_c1,
            left_c0,
            left_c1,
            pred_c0,
            pred_c1,
        };

        let (c0, c1) = if mode_cfg < 3 {
            let (c0, c1, _) =
                self.run_color_ep_model(mode_cfg as usize, rc, &ctx, true, (0, 0), false)?;
            (c0, c1)
        } else {
            let mut cur_model = (*selector >> 13) as usize;
            let mut acc = (*selector & 0x1fff) as u32;
            let (c0, c1, cur_cost) =
                self.run_color_ep_model(cur_model, rc, &ctx, true, (0, 0), true)?;
            let mut costs = [0u64; 3];
            costs[cur_model] = cur_cost;
            for m in 0..3 {
                if m != cur_model {
                    let (_, _, cost) =
                        self.run_color_ep_model(m, rc, &ctx, false, (c0, c1), true)?;
                    costs[m] = cost;
                }
            }
            let mut best_idx = 0usize;
            let mut best_cost = costs[0];
            for m in 1..3 {
                if costs[m] < best_cost {
                    best_cost = costs[m];
                    best_idx = m;
                }
            }
            if best_idx == cur_model {
                acc >>= 2;
            } else {
                acc = (acc + (((costs[cur_model] - best_cost) as u32) >> 1)).min(0x1fff);
                if acc >= 0xdac {
                    cur_model = best_idx;
                    acc >>= 3;
                }
            }
            *selector = ((cur_model as u16) << 13) | (acc as u16);
            (c0, c1)
        };

        Ok((pack_565(c0) as u32) | ((pack_565(c1) as u32) << 16))
    }

    fn run_color_ep_model(
        &mut self,
        model: usize,
        rc: &mut Rans<'_>,
        ctx: &ColorEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        match model {
            0 => self.color_ep_m0(rc, ctx, decode, known, need_cost),
            1 => self.color_ep_m1(rc, ctx, decode, known, need_cost),
            _ => self.color_ep_m2(rc, ctx, decode, known, need_cost),
        }
    }

    fn color_ep_m0(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &ColorEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        // Compute bytewise abs-ish diff (psubb + pcmpgtb(0, d) ^ d = ~d if neg else d)
        let abs_m1 = |a: u32, b: u32| -> u32 {
            let mut res = 0u32;
            for shift in [0, 8, 16, 24] {
                let d = (((a >> shift) & 0xff) as u8).wrapping_sub(((b >> shift) & 0xff) as u8) as i8;
                let v = if d < 0 { !(d as u8) } else { d as u8 };
                res |= (v as u32) << shift;
            }
            res
        };
        let d_left = abs_m1(ctx.left_c0, ctx.left_c1);
        let c_left = bsr_p1((d_left | (d_left >> 8) | (d_left >> 16)) & 0xff);
        let d_pred = abs_m1(ctx.pred_c0, ctx.pred_c1);
        let c_pred_g = bsr_p1((d_pred >> 8) & 0xff);
        let c_avg_g = bsr_p1(((ctx.pred_c0 + ctx.pred_c1) >> 9) & 0x3f);

        let (z0, z1) = if decode {
            (0, 0)
        } else {
            (
                zigzag_rgb565_diff(known.0, ctx.pred_c0),
                zigzag_rgb565_diff(known.1, ctx.pred_c1),
            )
        };
        let kn0 = bsr_p1((z0 | (z0 >> 8) | (z0 >> 16)) & 0xff).min(6);
        let kn1 = bsr_p1((z1 | (z1 >> 8) | (z1 >> 16)) & 0xff).min(6);

        let idx0 = (c_avg_g * 8 + c_left) * 8 + c_pred_g;
        let (n0, mut cost) = if decode {
            rc.dec_cdf7_cost(&mut self.cm0_n0[idx0], 6, need_cost)?
        } else {
            (kn0, rc.cost_cdf7(&mut self.cm0_n0[idx0], kn0, 6))
        };

        let mut v0 = 0u32;
        if n0 > 0 {
            let mut prev = 0usize;
            for step in 0..n0 {
                let bp = n0 - 1 - step;
                let ks = (((z0 >> (16 + bp)) & 1)
                    | (((z0 >> (8 + bp)) & 1) << 1)
                    | (((z0 >> bp) & 1) << 2)) as usize;
                let cidx = (n0 - 1) * 64 + step * 8 + prev;
                let (s, cs) = if decode {
                    rc.dec_cdf8_cost(&mut self.cm0_b0[cidx], 6, need_cost)?
                } else {
                    (ks, rc.cost_cdf8(&mut self.cm0_b0[cidx], ks, 6))
                };
                cost += cs;
                let bits = (((s & 1) as u32) << 16) | (((s & 2) as u32) << 7) | (((s & 4) as u32) >> 2);
                v0 = (v0 << 1) | bits;
                prev = s;
            }
        }

        let idx1 = ((n0 * 7 + c_avg_g) * 8 + c_left) * 8 + c_pred_g;
        let (n1, cn1) = if decode {
            rc.dec_cdf7_cost(&mut self.cm0_n1[idx1], 6, need_cost)?
        } else {
            (kn1, rc.cost_cdf7(&mut self.cm0_n1[idx1], kn1, 6))
        };
        cost += cn1;

        let mut v1 = 0u32;
        if n1 > 0 {
            let mut prev = 0usize;
            for step in 0..n1 {
                let bp = n1 - 1 - step;
                let ks = (((z1 >> (16 + bp)) & 1)
                    | (((z1 >> (8 + bp)) & 1) << 1)
                    | (((z1 >> bp) & 1) << 2)) as usize;
                let cidx = (n1 - 1) * 64 + step * 8 + prev;
                let (s, cs) = if decode {
                    rc.dec_cdf8_cost(&mut self.cm0_b1[cidx], 6, need_cost)?
                } else {
                    (ks, rc.cost_cdf8(&mut self.cm0_b1[cidx], ks, 6))
                };
                cost += cs;
                let bits = (((s & 1) as u32) << 16) | (((s & 2) as u32) << 7) | (((s & 4) as u32) >> 2);
                v1 = (v1 << 1) | bits;
                prev = s;
            }
        }

        let c0 = unzigzag_rgb565_add(v0, ctx.pred_c0);
        let c1 = unzigzag_rgb565_add(v1, ctx.pred_c1);
        Ok((c0, c1, cost))
    }

    fn color_ep_m1(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &ColorEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        let kb0 = (known.0 & 0x1f) as usize;
        let kg0 = ((known.0 >> 8) & 0x3f) as usize;
        let kr0 = ((known.0 >> 16) & 0x1f) as usize;
        let kb1 = (known.1 & 0x1f) as usize;
        let kg1 = ((known.1 >> 8) & 0x3f) as usize;
        let kr1 = ((known.1 >> 16) & 0x1f) as usize;

        let c_pr = bsr_p1((ctx.pred_c0 + ctx.pred_c1) >> 17);
        let c_lb = bsr_p1(ctx.left_c0 & 0xff);

        let (b0, mut cost) = Self::cdf32_step(rc, &mut self.cm1_b0[c_lb * 8 + c_pr], decode, kb0, need_cost)?;
        let (g0_hi, c) = Self::cdf8_step(rc, &mut self.cm1_g0_hi[b0], decode, kg0 >> 3, need_cost)?;
        cost += c;
        let (g0_lo, c) = Self::cdf8_step(rc, &mut self.cm1_g0_lo[g0_hi * 32 + b0], decode, kg0 & 7, need_cost)?;
        cost += c;
        let g0 = (g0_hi << 3) | g0_lo;
        let (r0, c) = Self::cdf32_step(rc, &mut self.cm1_r0[b0 * 64 + g0], decode, kr0, need_cost)?;
        cost += c;
        let c0 = ((r0 as u32) << 16) | ((g0 as u32) << 8) | (b0 as u32);

        let lb1 = (ctx.left_c1 & 0x1f) as usize;
        let (b1, c) = Self::cdf32_step(rc, &mut self.cm1_b1[lb1], decode, kb1, need_cost)?;
        cost += c;
        let (g1_hi, c) = Self::cdf8_step(rc, &mut self.cm1_g1_hi[b1], decode, kg1 >> 3, need_cost)?;
        cost += c;
        let (g1_lo, c) = Self::cdf8_step(rc, &mut self.cm1_g1_lo[g1_hi * 32 + b1], decode, kg1 & 7, need_cost)?;
        cost += c;
        let g1 = (g1_hi << 3) | g1_lo;
        let (r1, c) = Self::cdf32_step(rc, &mut self.cm1_r1[b1 * 64 + g1], decode, kr1, need_cost)?;
        cost += c;
        let c1 = ((r1 as u32) << 16) | ((g1 as u32) << 8) | (b1 as u32);

        Ok((c0, c1, cost))
    }

    fn color_ep_m2(
        &mut self,
        rc: &mut Rans<'_>,
        ctx: &ColorEpCtx,
        decode: bool,
        known: (u32, u32),
        need_cost: bool,
    ) -> Result<(u32, u32, u64)> {
        let kb0 = (known.0 & 0x1f) as usize;
        let kg0 = ((known.0 >> 8) & 0x3f) as usize;
        let kr0 = ((known.0 >> 16) & 0x1f) as usize;
        let kb1 = (known.1 & 0x1f) as usize;
        let kg1 = ((known.1 >> 8) & 0x3f) as usize;
        let kr1 = ((known.1 >> 16) & 0x1f) as usize;

        let lr0 = ((ctx.left_c0 >> 16) & 0x1f) as usize;
        let c_pr = ((ctx.pred_c0 + ctx.pred_c1) >> 18) as usize;

        let (r0, mut cost) = Self::cdf32_step(rc, &mut self.cm2_r0[lr0 * 16 + c_pr], decode, kr0, need_cost)?;
        let (g0_hi, c) = Self::cdf8_step(rc, &mut self.cm2_g0_hi[r0], decode, kg0 >> 3, need_cost)?;
        cost += c;
        let (g0_lo, c) = Self::cdf8_step(rc, &mut self.cm2_g0_lo[g0_hi * 32 + r0], decode, kg0 & 7, need_cost)?;
        cost += c;
        let g0 = (g0_hi << 3) | g0_lo;
        let (b0, c) = Self::cdf32_step(rc, &mut self.cm2_b0[r0 * 64 + g0], decode, kb0, need_cost)?;
        cost += c;
        let c0 = ((r0 as u32) << 16) | ((g0 as u32) << 8) | (b0 as u32);

        let lr1 = ((ctx.left_c1 >> 16) & 0x1f) as usize;
        let (r1, c) = Self::cdf32_step(rc, &mut self.cm2_r1[lr1], decode, kr1, need_cost)?;
        cost += c;
        let (g1_hi, c) = Self::cdf8_step(rc, &mut self.cm2_g1_hi[r1], decode, kg1 >> 3, need_cost)?;
        cost += c;
        let (g1_lo, c) = Self::cdf8_step(rc, &mut self.cm2_g1_lo[g1_hi * 32 + r1], decode, kg1 & 7, need_cost)?;
        cost += c;
        let g1 = (g1_hi << 3) | g1_lo;
        let (b1, c) = Self::cdf32_step(rc, &mut self.cm2_b1[r1 * 64 + g1], decode, kb1, need_cost)?;
        cost += c;
        let c1 = ((r1 as u32) << 16) | ((g1 as u32) << 8) | (b1 as u32);

        Ok((c0, c1, cost))
    }

    #[inline(always)]
    fn cdf32_step(
        rc: &mut Rans<'_>,
        cdf: &mut [u16; 33],
        decode: bool,
        known: usize,
        need_cost: bool,
    ) -> Result<(usize, u64)> {
        if decode {
            rc.dec_cdf32_cost(cdf, 7, need_cost)
        } else {
            Ok((known, rc.cost_cdf32(cdf, known, 7)))
        }
    }

    #[inline(always)]
    fn cdf8_step(
        rc: &mut Rans<'_>,
        cdf: &mut [u16; 9],
        decode: bool,
        known: usize,
        need_cost: bool,
    ) -> Result<(usize, u64)> {
        if decode {
            rc.dec_cdf8_cost(cdf, 6, need_cost)
        } else {
            Ok((known, rc.cost_cdf8(cdf, known, 6)))
        }
    }

    // -----------------------------------------------------------------------
    // media_mode 3: DXT1/3/5 Color Indices (0x140031740 + 0x1400319f0)
    // -----------------------------------------------------------------------

    pub fn decode_dxt_color_indices(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
        pos_mask: usize,
    ) -> Result<u32> {
        let p = pos as isize;
        let c0 = read_buf_u16(buf, p - 4);
        let c1 = read_buf_u16(buf, p - 2);
        let (pal, rank, gdiff) = dxt_green_palette(c0, c1);

        let diff_ctx = bsr_p1(gdiff) * 2 + usize::from(c0 > c1);
        let inner_base = diff_ctx * 256;
        let edge_base = diff_ctx * 36;

        // Left block right edge
        let left_off = p - (pos_mask as isize) - 5;
        let lc0 = read_buf_u16(buf, left_off);
        let lc1 = read_buf_u16(buf, left_off + 2);
        let lidx = read_buf_u32(buf, left_off + 4);
        let (lpal, _, _) = dxt_green_palette(lc0, lc1);
        let l_edge = [
            lpal[((lidx >> 6) & 3) as usize] as u32,
            lpal[((lidx >> 14) & 3) as usize] as u32,
            lpal[((lidx >> 22) & 3) as usize] as u32,
            lpal[((lidx >> 30) & 3) as usize] as u32,
        ];

        // Top block bottom edge
        let t_edge = if stride_neg == 0 {
            [0u32; 4]
        } else {
            let tp = p + stride_neg - 4;
            let tc0 = read_buf_u16(buf, tp);
            let tc1 = read_buf_u16(buf, tp + 2);
            let tidx = read_buf_u32(buf, tp + 4);
            let (tpal, _, _) = dxt_green_palette(tc0, tc1);
            [
                tpal[((tidx >> 24) & 3) as usize] as u32,
                tpal[((tidx >> 26) & 3) as usize] as u32,
                tpal[((tidx >> 28) & 3) as usize] as u32,
                tpal[((tidx >> 30) & 3) as usize] as u32,
            ]
        };

        let mut syms = [[0usize; 4]; 4];
        let mut ranks = [[0u32; 4]; 4];
        let mut out = 0u32;

        // (0, 0)
        let s00 = rc.dec_cdf4(&mut self.ci_edge[edge_base + argmin_u8_4(&pal, l_edge[0])], 7)?;
        syms[0][0] = s00;
        let mut prev_val = pal[s00] as u32;
        let mut col0_val = prev_val;
        ranks[0][0] = rank[s00] as u32;
        out |= s00 as u32;

        // Row 0, x = 1..4
        for x in 1..4 {
            let pred = med_u32(prev_val, t_edge[x], t_edge[x - 1]);
            let p_idx = argmin_u8_4(&pal, pred);
            let row = 1 + syms[0][x - 1];
            let s = rc.dec_cdf4(&mut self.ci_edge[edge_base + row * 4 + p_idx], 7)?;
            syms[0][x] = s;
            prev_val = pal[s] as u32;
            ranks[0][x] = rank[s] as u32;
            out |= (s as u32) << (x * 2);
        }

        // Rows 1..4
        for y in 1..4 {
            // x = 0
            let pred = med_u32(l_edge[y], col0_val, l_edge[y - 1]);
            let p_idx = argmin_u8_4(&pal, pred);
            let row = 5 + syms[y - 1][0];
            let s0 = rc.dec_cdf4(&mut self.ci_edge[edge_base + row * 4 + p_idx], 7)?;
            syms[y][0] = s0;
            col0_val = pal[s0] as u32;
            ranks[y][0] = rank[s0] as u32;
            out |= (s0 as u32) << (y * 8);

            // x = 1..4 (interior, no argmin!)
            for x in 1..4 {
                let pred_rk =
                    med_u32(ranks[y][x - 1], ranks[y - 1][x], ranks[y - 1][x - 1]) as usize;
                let ctx = syms[y - 1][x - 1] * 16 + syms[y - 1][x] * 4 + syms[y][x - 1];
                let s = rc.dec_cdf4(&mut self.ci_inner[inner_base + pred_rk * 64 + ctx], 7)?;
                syms[y][x] = s;
                ranks[y][x] = rank[s] as u32;
                out |= (s as u32) << ((y * 4 + x) * 2);
            }
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // media_mode 4: DXT3 Explicit Alpha (0x14002bde0)
    // -----------------------------------------------------------------------

    pub fn decode_dxt3_alpha(
        &mut self,
        rc: &mut Rans<'_>,
        buf: &[u8],
        pos: usize,
        stride_neg: isize,
    ) -> Result<u64> {
        let p = pos as isize;
        let left_lo = read_buf_u32(buf, p - 16);
        let left_hi = read_buf_u32(buf, p - 12);
        let l_edge = [
            ((left_lo >> 12) & 0xf) as usize,
            ((left_lo >> 28) & 0xf) as usize,
            ((left_hi >> 12) & 0xf) as usize,
            ((left_hi >> 28) & 0xf) as usize,
        ];

        let t_edge = if stride_neg == 0 {
            [0usize; 4]
        } else {
            let top_hi = read_buf_u32(buf, p + stride_neg + 4);
            [
                ((top_hi >> 16) & 0xf) as usize,
                ((top_hi >> 20) & 0xf) as usize,
                ((top_hi >> 24) & 0xf) as usize,
                ((top_hi >> 28) & 0xf) as usize,
            ]
        };

        let mut grid = [[0usize; 4]; 4];
        for y in 0..4 {
            for x in 0..4 {
                let left = if x == 0 { l_edge[y] } else { grid[y][x - 1] };
                let top = if y == 0 { t_edge[x] } else { grid[y - 1][x] };
                let tl = if x == 0 && y == 0 {
                    l_edge[0]
                } else if y == 0 {
                    t_edge[x - 1]
                } else if x == 0 {
                    l_edge[y - 1]
                } else {
                    grid[y - 1][x - 1]
                };
                let ctx = left * 256 + top * 16 + tl;
                grid[y][x] = rc.dec_cdf16(&mut self.dxt3_alpha[ctx], 6)?;
            }
        }

        let mut out = 0u64;
        for y in 0..4 {
            for x in 0..4 {
                out |= (grid[y][x] as u64) << ((y * 4 + x) * 4);
            }
        }
        Ok(out)
    }
}

struct AlphaEpCtx {
    top_a0: u32,
    top_a1: u32,
    left_a0: u32,
    left_a1: u32,
    pred_a0: u32,
    pred_a1: u32,
}

struct ColorEpCtx {
    _top_c0: u32,
    _top_c1: u32,
    left_c0: u32,
    left_c1: u32,
    pred_c0: u32,
    pred_c1: u32,
}
