//! `LZ4F_compressFrame()` with zeroed preferences except level / block size / block mode
//! (exactly what XTool's `PrecompLZ4` passes), plus xxHash32 for the header checksum.

/// xxHash32 (only used for the 1-byte frame header checksum).
pub(crate) fn xxh32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;
    let n = data.len();
    let mut i = 0;
    let mut h: u32;
    if n >= 16 {
        let mut v = [
            seed.wrapping_add(P1).wrapping_add(P2),
            seed.wrapping_add(P2),
            seed,
            seed.wrapping_sub(P1),
        ];
        while i + 16 <= n {
            for (k, vk) in v.iter_mut().enumerate() {
                let x = u32::from_le_bytes(data[i + 4 * k..i + 4 * k + 4].try_into().unwrap());
                *vk = vk.wrapping_add(x.wrapping_mul(P2)).rotate_left(13).wrapping_mul(P1);
            }
            i += 16;
        }
        h = v[0].rotate_left(1).wrapping_add(v[1].rotate_left(7)).wrapping_add(v[2].rotate_left(12)).wrapping_add(v[3].rotate_left(18));
    } else {
        h = seed.wrapping_add(P5);
    }
    h = h.wrapping_add(n as u32);
    while i + 4 <= n {
        let x = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        h = h.wrapping_add(x.wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4);
        i += 4;
    }
    while i < n {
        h = h.wrapping_add((data[i] as u32).wrapping_mul(P5)).rotate_left(11).wrapping_mul(P1);
        i += 1;
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^= h >> 16;
    h
}

/// `LZ4F_getBlockSize()`; `None` for an invalid id.
pub(crate) fn block_size(id: u32) -> Option<usize> {
    let id = if id == 0 { 4 } else { id };
    match id {
        4 => Some(64 << 10),
        5 => Some(256 << 10),
        6 => Some(1 << 20),
        7 => Some(4 << 20),
        _ => None,
    }
}

/// `LZ4F_optimalBSID()`: smallest block size id (>= 4) that still holds `n`, never above the
/// requested one. Note that it also "repairs" out-of-range ids for small inputs.
pub(crate) fn optimal_bsid(requested: u32, n: usize) -> u32 {
    let mut proposed = 4u32;
    let mut max_block = 64usize << 10;
    while requested > proposed {
        if n <= max_block {
            return proposed;
        }
        proposed += 1;
        max_block <<= 2;
    }
    requested
}

/// `LZ4F_compressFrameBound(n, NULL)` (64 KiB blocks, no checksums, 19-byte max header).
pub(crate) fn frame_bound_null(n: usize, max_header: usize) -> usize {
    let bs = 64usize << 10;
    let full = n / bs;
    let partial = n & (bs - 1);
    let nb = full + (partial > 0) as usize;
    max_header + 4 * nb + bs * full + partial + 4
}

/// Frame header for zeroed preferences.
/// Writes the 7-byte header at `out[0..7]`, returns 7.
pub(crate) fn header(out: &mut [u8], bsid: u32, independent: bool) -> usize {
    out[0..4].copy_from_slice(&0x184D_2204u32.to_le_bytes());
    let flg = 0x40u8 | if independent { 0x20 } else { 0 };
    let bd = ((bsid & 7) << 4) as u8;
    out[4] = flg;
    out[5] = bd;
    out[6] = (xxh32(&[flg, bd], 0) >> 8) as u8;
    7
}
