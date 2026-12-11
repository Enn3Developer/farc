//! Decoding of one component's coefficients from the PJG stream and the reconstruction of the
//! DC coefficients from their prediction residuals.
//!
//! Coefficients are held as 64 *planes* (one per zig-zag position, each `blocks` long, raster
//! block order): every PJG pass works on one frequency over the whole image, so all its
//! context lookups are sequential reads within one or a few planes.

use super::arith::{corrupt, ArithDecoder, BitModel, BitModelSparse, Res, SmallModel};
use super::header::{max_value, Component};
use super::tables::{IDCT_1D, NATURAL_TO_ZIGZAG, SEGMENT_OF, ZIGZAG_TO_NATURAL};

/// Weights of the neighbourhood magnitude average: above-above, above-left, above,
/// above-right, left-left, left.
const W_UU: i32 = 7;
const W_UL: i32 = 6;
const W_U: i32 = 11;
const W_UR: i32 = 8;
const W_LL: i32 = 9;
const W_L: i32 = 13;

/// Value of the 1-D DCT basis functions at sample 0 (scaled by 8192): the weights of the
/// Lakhani edge prediction.
const EDGE_BASIS: [i32; 8] = [8192, 11363, 10703, 9633, 8192, 6436, 4433, 2260];

/// Check for a truncated stream every this many blocks.
const CHECK_EVERY: usize = 4096;

#[inline(always)]
fn bit_length(v: i32) -> usize {
    (32 - v.unsigned_abs().leading_zeros()) as usize
}

fn alloc<T: Clone + Default>(n: usize) -> Res<Vec<T>> {
    let mut v = Vec::new();
    if v.try_reserve_exact(n).is_err() {
        return corrupt("out of memory");
    }
    v.resize(n, T::default());
    Ok(v)
}

/// Rounded, weighted average of the magnitudes of the already decoded neighbours of block
/// `(x, y)` in `plane`.
#[inline(always)]
fn neighbour_average(plane: &[i16], w: usize, x: usize, y: usize) -> i32 {
    let at = |i: usize| i32::from(plane[i]).abs();
    let b = y * w + x;
    let (mut sum, mut wsum) = (0i32, 0i32);
    if y >= 1 {
        sum += W_U * at(b - w);
        wsum += W_U;
        if y >= 2 {
            sum += W_UU * at(b - 2 * w);
            wsum += W_UU;
        }
        if x >= 1 {
            sum += W_UL * at(b - w - 1);
            wsum += W_UL;
        }
        if x + 1 < w {
            sum += W_UR * at(b - w + 1);
            wsum += W_UR;
        }
    }
    if x >= 1 {
        sum += W_L * at(b - 1);
        wsum += W_L;
        if x >= 2 {
            sum += W_LL * at(b - 2);
            wsum += W_LL;
        }
    }
    if wsum == 0 { 0 } else { (sum + wsum / 2) / wsum }
}

/// Positions `(x, y)` of the blocks with a non-zero count, in raster order.
fn active_blocks(counts: &[u8], w: usize) -> Res<Vec<(u32, u32)>> {
    let n = counts.iter().filter(|&&c| c != 0).count();
    let mut v = Vec::new();
    if v.try_reserve_exact(n).is_err() {
        return corrupt("out of memory");
    }
    v.extend(counts.iter().enumerate().filter(|&(_, &c)| c != 0).map(|(b, _)| ((b % w) as u32, (b / w) as u32)));
    Ok(v)
}

/// Order in which the 63 AC positions are coded (zig-zag indices, most populated first).
fn decode_scan_order(dec: &mut ArithDecoder) -> Res<[u8; 64]> {
    let mut order = [0u8; 64];
    let mut model = SmallModel::new(64, 64, 1);
    // Positions not yet placed, ascending; symbol k picks the k-th one, 0 = "rest in order".
    let mut left: Vec<u8> = (1..64).collect();
    let mut prev = 0usize;
    let mut i = 1;
    while i < 64 {
        let k = model.decode1(dec, prev, 64 - i)?;
        prev = k;
        if k == 0 {
            for &p in &left {
                order[i] = p;
                i += 1;
            }
            break;
        }
        if k > left.len() {
            return corrupt("corrupt frequency scan");
        }
        order[i] = left.remove(k - 1);
        i += 1;
    }
    Ok(order)
}

/// Per block, the number of non-zero coefficients with x >= 1 and y >= 1 (0..=49), coded
/// with the average of two previously decoded neighbours as context.
fn decode_high_counts(dec: &mut ArithDecoder, w: usize, n: usize) -> Res<Vec<u8>> {
    let mut model = SmallModel::new(50, 26, 1);
    let mut z: Vec<u8> = alloc(n)?;
    for b in 0..n {
        if b % CHECK_EVERY == 0 && dec.exhausted() {
            return corrupt("unexpected end of compressed data");
        }
        let (x, y) = (b % w, b / w);
        let (a, c) = if b == 0 {
            (0, 0)
        } else if x == 0 {
            (if y >= 2 { z[b - 2 * w] } else { z[b - w] }, z[b - w])
        } else if y == 0 {
            (z[b - 1], if x >= 2 { z[b - 2] } else { z[b - 1] })
        } else {
            (z[b - 1], z[b - w])
        };
        let ctx = (usize::from(a) + usize::from(c) + 2) / 4;
        z[b] = model.decode1(dec, ctx, 49)? as u8;
    }
    Ok(z)
}

struct Geometry {
    w: usize,
    h: usize,
    n: usize,
}

/// High-frequency coefficients (x >= 1 and y >= 1), position by position in coding order.
/// Returns the per-block maximum x and y of the non-zero high coefficients.
fn decode_high(
    dec: &mut ArithDecoder,
    g: &Geometry,
    comp: &Component,
    order: &[u8; 64],
    counts: &[u8],
    coef: &mut [i16],
) -> Res<(Vec<u8>, Vec<u8>)> {
    let segments = usize::from(comp.segments);
    let class = &SEGMENT_OF[segments - 1];
    let mut len_model = SmallModel::new(11, segments.max(11), 2);
    let res_dim = segments.max(16);
    let mut res_model = BitModel::new(res_dim * res_dim);
    let mut sign_model = BitModel::new(9);
    let mut left: Vec<u8> = counts.to_vec();
    let mut max_x: Vec<u8> = alloc(g.n)?;
    let mut max_y: Vec<u8> = alloc(g.n)?;
    let w = g.w;
    // Blocks that still have non-zero high coefficients, in raster order.
    let mut active = active_blocks(&left, w)?;
    for &zz in &order[1..] {
        let zz = usize::from(zz);
        let nat = usize::from(ZIGZAG_TO_NATURAL[zz]);
        let (bx, by) = (nat % 8, nat / 8);
        if bx == 0 || by == 0 {
            continue;
        }
        let max_len = bit_length(max_value(comp.quant[zz], zz));
        let plane = &mut coef[zz * g.n..(zz + 1) * g.n];
        for (i, &(x, y)) in active.iter().enumerate() {
            if i % CHECK_EVERY == 0 && dec.exhausted() {
                return corrupt("unexpected end of compressed data");
            }
            let (x, y) = (x as usize, y as usize);
            let b = y * w + x;
            let remaining = left[b];
            if remaining == 0 {
                continue;
            }
            let seg = usize::from(class[usize::from(remaining)]);
            let ctx = bit_length(neighbour_average(plane, w, x, y));
            let len = len_model.decode2(dec, ctx, seg, max_len)?;
            if len == 0 {
                continue;
            }
            let mut v: i32 = 1;
            for bit in (0..len - 1).rev() {
                if bit >= res_dim {
                    return corrupt("model context out of range");
                }
                v = (v << 1) | res_model.decode(dec, seg * res_dim + bit)? as i32;
            }
            let sign_of = |s: i16| if s == 0 { 0 } else if s > 0 { 1 } else { 2 };
            let mut sctx = 0;
            if x > 0 {
                sctx += sign_of(plane[b - 1]);
            }
            if y > 0 {
                sctx += 3 * sign_of(plane[b - w]);
            }
            let negative = sign_model.decode(dec, sctx)? != 0;
            plane[b] = (if negative { -v } else { v }) as i16;
            left[b] = remaining - 1;
            max_x[b] = max_x[b].max(bx as u8);
            max_y[b] = max_y[b].max(by as u8);
        }
        active.retain(|&(x, y)| left[y as usize * w + x as usize] != 0);
        len_model.halve_all();
        res_model.halve_all();
        sign_model.halve_all();
    }
    Ok((max_x, max_y))
}

/// Number of non-zero coefficients in the first row (x 1..7) and first column (y 1..7) of
/// each block, using the high count and the extent of the high coefficients as context.
fn decode_edge_counts(dec: &mut ArithDecoder, counts: &[u8], max_x: &[u8], max_y: &[u8]) -> Res<(Vec<u8>, Vec<u8>)> {
    let mut model = SmallModel::new(8, 8, 2);
    let n = counts.len();
    let mut row: Vec<u8> = alloc(n)?;
    let mut col: Vec<u8> = alloc(n)?;
    for (out, extent) in [(&mut row, max_x), (&mut col, max_y)] {
        for b in 0..n {
            if b % CHECK_EVERY == 0 && dec.exhausted() {
                return corrupt("unexpected end of compressed data");
            }
            let ctx = (usize::from(counts[b]) + 3) / 7;
            out[b] = model.decode2(dec, ctx, usize::from(extent[b]), 7)? as u8;
        }
    }
    Ok((row, col))
}

/// First-row / first-column coefficients, predicted across the block edge from the
/// neighbouring block (Lakhani prediction) and coded relative to that prediction.
fn decode_edges(
    dec: &mut ArithDecoder,
    g: &Geometry,
    comp: &Component,
    row_left: &mut [u8],
    col_left: &mut [u8],
    coef: &mut [i16],
) -> Res<()> {
    let segments = usize::from(comp.segments);
    let noise = usize::from(comp.noise);
    let mut len_model = SmallModel::new(11, segments.max(11), 2);
    let mut res_model = BitModel::new(16 * 16);
    let mut top_model = BitModelSparse::new(if noise > 4 { 1 << noise } else { 16 });
    let mut sign_model = BitModel::new(3);
    let (w, n) = (g.w, g.n);
    let mut row_active = active_blocks(row_left, w)?;
    let mut col_active = active_blocks(col_left, w)?;
    for i in 2..16 {
        // Alternating: (1,0), (0,1), (2,0), (0,2), ...
        let (x0, y0) = if i % 2 == 0 { (i / 2, 0) } else { (0, i / 2) };
        let zz = usize::from(NATURAL_TO_ZIGZAG[x0 + 8 * y0]);
        let first_col = x0 == 0;
        // The 8 coefficients of the line through this position that crosses the edge, and
        // their prediction weights.
        let mut line = [0usize; 8];
        let mut weight = [0i32; 8];
        for k in 0..8 {
            let nat = if first_col { k + 8 * y0 } else { x0 + 8 * k };
            let z = usize::from(NATURAL_TO_ZIGZAG[nat]);
            line[k] = z * n;
            weight[k] = EDGE_BASIS[k].wrapping_mul(i32::from(comp.quant[z]));
        }
        let nb = if first_col { 1 } else { w };
        let max_pos = max_value(comp.quant[zz], zz);
        let max_len = bit_length(max_pos);
        let thrs = max_len.saturating_sub(noise);
        let (left, active): (&mut [u8], &mut Vec<(u32, u32)>) =
            if first_col { (&mut *col_left, &mut col_active) } else { (&mut *row_left, &mut row_active) };
        let base = zz * n;
        for (i, &(x, y)) in active.iter().enumerate() {
            if i % CHECK_EVERY == 0 && dec.exhausted() {
                return corrupt("unexpected end of compressed data");
            }
            let (x, y) = (x as usize, y as usize);
            let b = y * w + x;
            let remaining = left[b];
            if remaining == 0 {
                continue;
            }
            let has_nb = if first_col { x > 0 } else { y > 0 };
            let mut pred = 0i32;
            if has_nb {
                let mut acc = 0i32;
                for k in 1..8 {
                    let cur = i32::from(coef[line[k] + b]);
                    let other = i32::from(coef[line[k] + b - nb]);
                    let t = if k % 2 == 1 { cur + other } else { cur - other };
                    acc = acc.wrapping_sub(t.wrapping_mul(weight[k]));
                }
                if weight[0] == 0 {
                    return corrupt("division by zero in edge prediction");
                }
                let half = weight[0] / 2;
                let num = if acc > 0 { acc.wrapping_add(half) } else { acc.wrapping_sub(half) };
                pred = num.wrapping_div(weight[0]).wrapping_add(i32::from(coef[line[0] + b - nb]));
            }
            let pred = pred.clamp(-max_pos, max_pos);
            let zv = usize::from(remaining);
            let len = len_model.decode2(dec, bit_length(pred), zv, max_len)?;
            if len == 0 {
                continue;
            }
            let mut bit = len as isize - 2;
            // Bits above the noise threshold use the prediction's magnitude as context.
            let mut v: i32 = if bit >= thrs as isize { 1 } else { 0 };
            let pmag = (pred.unsigned_abs() >> thrs) as u64;
            while bit >= thrs as isize {
                v = (v << 1) | top_model.decode(dec, pmag, v as u64, (len - thrs) as u64)? as i32;
                bit -= 1;
            }
            if v == 0 {
                v = 1;
            }
            while bit >= 0 {
                if zv >= 16 {
                    return corrupt("model context out of range");
                }
                v = (v << 1) | res_model.decode(dec, zv * 16 + bit as usize)? as i32;
                bit -= 1;
            }
            if zv >= 11 {
                return corrupt("model context out of range");
            }
            let sctx = if pred == 0 { 0 } else if pred > 0 { 1 } else { 2 };
            let negative = sign_model.decode(dec, sctx)? != 0;
            coef[base + b] = (if negative { -v } else { v }) as i16;
            left[b] = remaining - 1;
        }
        active.retain(|&(x, y)| left[y as usize * w + x as usize] != 0);
        len_model.halve_all();
        res_model.halve_all();
        top_model.halve_all();
        sign_model.halve_all();
    }
    Ok(())
}

/// DC prediction residuals, with the neighbourhood magnitude average and the high count as
/// context.
fn decode_dc(dec: &mut ArithDecoder, g: &Geometry, comp: &Component, counts: &[u8], coef: &mut [i16]) -> Res<()> {
    let segments = usize::from(comp.segments);
    let class = &SEGMENT_OF[segments - 1];
    let max_len = bit_length(max_value(comp.quant[0], 0));
    let mut len_model = SmallModel::new(max_len + 1, segments.max(max_len + 1), 2);
    let res_dim = segments.max(16);
    let mut res_model = BitModel::new(res_dim * res_dim);
    let mut sign_model = BitModel::new(1);
    let w = g.w;
    let plane = &mut coef[..g.n];
    for y in 0..g.h {
        if dec.exhausted() {
            return corrupt("unexpected end of compressed data");
        }
        for x in 0..w {
            let b = y * w + x;
            let seg = usize::from(class[usize::from(counts[b])]);
            let ctx = bit_length(neighbour_average(plane, w, x, y));
            let len = len_model.decode2(dec, ctx, seg, max_len)?;
            if len == 0 {
                continue;
            }
            let mut v: i32 = 1;
            for bit in (0..len - 1).rev() {
                if bit >= res_dim {
                    return corrupt("model context out of range");
                }
                v = (v << 1) | res_model.decode(dec, seg * res_dim + bit)? as i32;
            }
            let negative = sign_model.decode(dec, 0)? != 0;
            plane[b] = (if negative { -v } else { v }) as i16;
        }
    }
    Ok(())
}

/// Decodes all coefficient data of one component into 64 zig-zag planes.
pub(super) fn decode_component(dec: &mut ArithDecoder, comp: &Component) -> Res<Vec<i16>> {
    let g = Geometry { w: comp.bw, h: comp.bh, n: comp.blocks() };
    let order = decode_scan_order(dec)?;
    let counts = decode_high_counts(dec, g.w, g.n)?;
    let mut coef: Vec<i16> = alloc(64 * g.n)?;
    let (max_x, max_y) = decode_high(dec, &g, comp, &order, &counts, &mut coef)?;
    let (mut row, mut col) = decode_edge_counts(dec, &counts, &max_x, &max_y)?;
    drop((max_x, max_y));
    decode_edges(dec, &g, comp, &mut row, &mut col, &mut coef)?;
    decode_dc(dec, &g, comp, &counts, &mut coef)?;
    if dec.exhausted() {
        return corrupt("unexpected end of compressed data");
    }
    Ok(coef)
}

/// Turns the DC residuals back into DC coefficients. The prediction extrapolates the
/// neighbouring blocks' pixel edges (1-D IDCT of their first row / column) and compares them
/// with the current block's edges without DC.
pub(super) fn reconstruct_dc(comp: &Component, coef: &mut [i16]) {
    const ROW: [usize; 8] = [0, 1, 5, 6, 14, 15, 27, 28]; // zig-zag of (k, 0)
    const COL: [usize; 8] = [0, 2, 3, 9, 10, 20, 21, 35]; // zig-zag of (0, k)
    let (w, n) = (comp.bw, comp.blocks());
    if n == 0 {
        return;
    }
    let q = |z: usize| {
        let v = comp.quant[z];
        if v >= 2048 { 0 } else { i32::from(v) }
    };
    // basis[edge][k]: contribution of frequency k to the pixel at edge 0 (first) or 7 (last).
    let mut hb = [[0i32; 8]; 2];
    let mut vb = [[0i32; 8]; 2];
    for (e, pos) in [0usize, 7].into_iter().enumerate() {
        for k in 0..8 {
            hb[e][k] = IDCT_1D[pos * 8 + k].wrapping_mul(q(ROW[k]));
            vb[e][k] = IDCT_1D[pos * 8 + k].wrapping_mul(q(COL[k]));
        }
    }
    // AC parts of the four edge values of every block.
    let mut first_x = vec![0i32; n];
    let mut last_x = vec![0i32; n];
    let mut first_y = vec![0i32; n];
    let mut last_y = vec![0i32; n];
    for k in 1..8 {
        let rp = &coef[ROW[k] * n..(ROW[k] + 1) * n];
        let cp = &coef[COL[k] * n..(COL[k] + 1) * n];
        for b in 0..n {
            let r = i32::from(rp[b]);
            let c = i32::from(cp[b]);
            first_x[b] = first_x[b].wrapping_add(r.wrapping_mul(hb[0][k]));
            last_x[b] = last_x[b].wrapping_add(r.wrapping_mul(hb[1][k]));
            first_y[b] = first_y[b].wrapping_add(c.wrapping_mul(vb[0][k]));
            last_y[b] = last_y[b].wrapping_add(c.wrapping_mul(vb[1][k]));
        }
    }
    let q0 = i32::from(comp.quant[0]);
    let max_dc = max_value(comp.quant[0], 0);
    let wrap = 2 * max_dc + 1;
    let dc = &mut coef[..n];
    for b in 1..n {
        let (x, y) = (b % w, b / w);
        let from_left = || last_x[b - 1].wrapping_add(i32::from(dc[b - 1]).wrapping_mul(hb[1][0])).wrapping_sub(first_x[b]);
        let from_above = || last_y[b - w].wrapping_add(i32::from(dc[b - w]).wrapping_mul(vb[1][0])).wrapping_sub(first_y[b]);
        let mut pred = match (x > 0, y > 0) {
            (true, true) => from_left().wrapping_add(from_above()).wrapping_mul(4),
            (true, false) => from_left().wrapping_mul(8),
            (false, true) => from_above().wrapping_mul(8),
            (false, false) => 0,
        };
        pred = pred.clamp(-1024 * 8192, 1016 * 8192) / q0;
        pred = if pred > 0 { (pred + 4096) / 8192 } else { (pred - 4096) / 8192 };
        let mut v = i32::from(dc[b]).wrapping_add(pred) as i16 as i32;
        if v > max_dc {
            v -= wrap;
        } else if v < -max_dc {
            v += wrap;
        }
        dc[b] = v as i16;
    }
}

