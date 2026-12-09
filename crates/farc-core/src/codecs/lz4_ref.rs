//! Pure-Rust LZ4 (`LZ4_compress_fast`, `LZ4_compress_HC`, `LZ4F_compressFrame`)
//! compressor compatible with XTool's `PrecompLZ4.pas` restorer.
//!
//! Zero `unsafe`, zero external dependencies. Produces standard LZ4 block and
//! LZ4 Frame (`0x184D2204`) streams using Yann Collet's reference hash function
//! (`0x9E3779B1` / Knuth multiplicative hash) and block framing rules.

const MINMATCH: usize = 4;
const LASTLITERALS: usize = 5;
const MFLIMIT: usize = 12;
const MAX_DISTANCE: usize = 65_535;
const HASH_LOG: u32 = 12; // 4096 entries (LZ4_MEMORY_USAGE = 14 -> 16 KiB u32 table)
const HASH_TABLE_SIZE: usize = 1 << HASH_LOG;
const HASH_SHIFT: u32 = 32 - HASH_LOG;
const KNUTH_PRIME: u32 = 2_654_435_761; // 0x9E3779B1

const HC_HASH_LOG: u32 = 15;
const HC_HASH_SIZE: usize = 1 << HC_HASH_LOG;
const HC_HASH_SHIFT: u32 = 32 - HC_HASH_LOG;
const HC_MAX_D: usize = 65_536;
const HC_MAX_D_MASK: usize = HC_MAX_D - 1;

#[inline]
fn read_u32_le(buf: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap())
}

#[inline]
fn hash4(val: u32) -> usize {
    (val.wrapping_mul(KNUTH_PRIME) >> HASH_SHIFT) as usize
}

#[inline]
fn hc_hash4(val: u32) -> usize {
    (val.wrapping_mul(KNUTH_PRIME) >> HC_HASH_SHIFT) as usize
}

/// Emit an LZ4 sequence: `literals` followed by a match at `offset` of `match_len` (>= 4).
fn emit_sequence(out: &mut Vec<u8>, literals: &[u8], offset: usize, match_len: usize) {
    let lit_len = literals.len();
    let ml_code = match_len - MINMATCH;

    let lit_token = lit_len.min(15) as u8;
    let ml_token = ml_code.min(15) as u8;
    out.push((lit_token << 4) | ml_token);

    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }

    out.extend_from_slice(literals);
    out.extend_from_slice(&(offset as u16).to_le_bytes());

    if ml_code >= 15 {
        let mut rem = ml_code - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
}

/// Emit trailing literals at the end of an LZ4 block.
fn emit_last_literals(out: &mut Vec<u8>, literals: &[u8]) {
    let lit_len = literals.len();
    let lit_token = lit_len.min(15) as u8;
    out.push(lit_token << 4);
    if lit_len >= 15 {
        let mut rem = lit_len - 15;
        while rem >= 255 {
            out.push(255);
            rem -= 255;
        }
        out.push(rem as u8);
    }
    out.extend_from_slice(literals);
}

/// Compress a single LZ4 block starting at `block_start..block_end` inside `src`,
/// allowing back-references into the 64 KiB prefix before `block_start` (for
/// `LZ4_compress_fast_continue`).
fn compress_fast_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    acceleration: i32,
    table: &mut [u32; HASH_TABLE_SIZE],
    out: &mut Vec<u8>,
) {
    let block_len = block_end - block_start;
    if block_len == 0 {
        return;
    }
    if block_len < MFLIMIT {
        emit_last_literals(out, &src[block_start..block_end]);
        return;
    }

    let accel = acceleration.clamp(1, 65_537) as usize;
    let mflimit = block_end - MFLIMIT;
    let matchlimit = block_end - LASTLITERALS;

    let mut ip = block_start;
    let mut anchor = block_start;

    // Put first byte into hash table and advance ip by 1 (standard LZ4_compress_generic).
    table[hash4(read_u32_le(src, ip))] = (ip + 1) as u32;
    ip += 1;
    let mut forward_h = hash4(read_u32_le(src, ip));

    'main: loop {
        let mut forward_ip = ip;
        let mut step = 1usize;
        let mut search_match_nb = accel << 6;

        let match_pos: usize;
        loop {
            let h = forward_h;
            ip = forward_ip;
            forward_ip += step;
            step = search_match_nb >> 6;
            search_match_nb += 1;

            if forward_ip > mflimit {
                break 'main;
            }

            let cand = table[h];
            forward_h = hash4(read_u32_le(src, forward_ip));
            table[h] = (ip + 1) as u32;

            if cand > 0 {
                let m = (cand - 1) as usize;
                if ip > m && ip - m <= MAX_DISTANCE && read_u32_le(src, m) == read_u32_le(src, ip) {
                    match_pos = m;
                    break;
                }
            }
        }

        // Catch up backwards while bytes match.
        let mut m = match_pos;
        while ip > anchor && m > 0 && ip - m <= MAX_DISTANCE && src[ip - 1] == src[m - 1] {
            ip -= 1;
            m -= 1;
        }

        // Compute match length.
        let offset = ip - m;
        let mut ml = MINMATCH;
        while ip + ml < matchlimit && src[m + ml] == src[ip + ml] {
            ml += 1;
        }

        emit_sequence(out, &src[anchor..ip], offset, ml);
        ip += ml;
        anchor = ip;

        if ip > mflimit {
            break 'main;
        }

        // Fill table at ip - 2 (matches reference LZ4_compress_generic).
        table[hash4(read_u32_le(src, ip - 2))] = (ip - 1) as u32;

        // Check immediate next position for chained match.
        loop {
            let h = hash4(read_u32_le(src, ip));
            let cand = table[h];
            table[h] = (ip + 1) as u32;
            if cand > 0 {
                let m2 = (cand - 1) as usize;
                if ip > m2
                    && ip - m2 <= MAX_DISTANCE
                    && read_u32_le(src, m2) == read_u32_le(src, ip)
                {
                    let off2 = ip - m2;
                    let mut ml2 = MINMATCH;
                    while ip + ml2 < matchlimit && src[m2 + ml2] == src[ip + ml2] {
                        ml2 += 1;
                    }
                    emit_sequence(out, &[], off2, ml2);
                    ip += ml2;
                    anchor = ip;
                    if ip > mflimit {
                        break 'main;
                    }
                    table[hash4(read_u32_le(src, ip - 2))] = (ip - 1) as u32;
                    continue;
                }
            }
            break;
        }

        ip += 1;
        forward_h = hash4(read_u32_le(src, ip));
    }

    emit_last_literals(out, &src[anchor..block_end]);
}

/// Pure-Rust `LZ4_compress_fast` (single block when `block_kb == 0`, or
/// `LZ4_compress_fast_continue` in `block_kb * 1024`-byte chunks).
pub fn compress_fast(src: &[u8], acceleration: i32, block_kb: usize) -> Vec<u8> {
    let mut table = [0u32; HASH_TABLE_SIZE];
    let mut out = Vec::with_capacity(src.len() + (src.len() / 255) + 16);
    if block_kb == 0 {
        compress_fast_block(src, 0, src.len(), acceleration, &mut table, &mut out);
    } else {
        let step = block_kb * 1024;
        let mut pos = 0;
        while pos < src.len() {
            let end = (pos + step).min(src.len());
            compress_fast_block(src, pos, end, acceleration, &mut table, &mut out);
            pos = end;
        }
    }
    out
}

/// Pure-Rust `LZ4_compress_HC` (hash-chain search with lazy evaluation).
struct HcState {
    hash_table: Vec<u32>,
    chain_table: Vec<u16>,
    next_to_update: usize,
}

impl HcState {
    fn new() -> Self {
        Self {
            hash_table: vec![0u32; HC_HASH_SIZE],
            chain_table: vec![u16::MAX; HC_MAX_D],
            next_to_update: 0,
        }
    }

    #[inline]
    fn insert_up_to(&mut self, src: &[u8], target: usize) {
        let limit = target.min(src.len().saturating_sub(MINMATCH));
        while self.next_to_update < limit {
            let idx = self.next_to_update;
            let h = hc_hash4(read_u32_le(src, idx));
            let prev = self.hash_table[h];
            let delta = if prev == 0 {
                u16::MAX
            } else {
                let d = idx.saturating_sub((prev - 1) as usize);
                if d > MAX_DISTANCE { u16::MAX } else { d as u16 }
            };
            self.chain_table[idx & HC_MAX_D_MASK] = delta;
            self.hash_table[h] = (idx + 1) as u32;
            self.next_to_update += 1;
        }
    }

    fn find_best_match(
        &mut self,
        src: &[u8],
        ip: usize,
        matchlimit: usize,
        max_attempts: usize,
    ) -> (usize, usize) {
        self.insert_up_to(src, ip);
        let h = hc_hash4(read_u32_le(src, ip));
        let mut cand = self.hash_table[h];
        if cand == 0 {
            return (0, 0);
        }

        let mut best_len = MINMATCH - 1;
        let mut best_pos = 0usize;
        let mut attempts = max_attempts;
        let mut pos = (cand - 1) as usize;

        while attempts > 0 && ip > pos && ip - pos <= MAX_DISTANCE {
            attempts -= 1;
            if read_u32_le(src, pos) == read_u32_le(src, ip) {
                let mut ml = MINMATCH;
                while ip + ml < matchlimit && src[pos + ml] == src[ip + ml] {
                    ml += 1;
                }
                if ml > best_len {
                    best_len = ml;
                    best_pos = pos;
                    if ip + ml >= matchlimit {
                        break;
                    }
                }
            }
            let delta = self.chain_table[pos & HC_MAX_D_MASK] as usize;
            if delta == 0 || delta == u16::MAX as usize || pos < delta {
                break;
            }
            pos -= delta;
            cand = (pos + 1) as u32;
            let _ = cand;
        }

        if best_len >= MINMATCH {
            (best_len, best_pos)
        } else {
            (0, 0)
        }
    }
}

fn hc_max_attempts(level: i32) -> usize {
    let clamped = level.clamp(2, 12) as u32;
    1usize << (clamped.saturating_sub(1)).min(16)
}

fn compress_hc_block(
    src: &[u8],
    block_start: usize,
    block_end: usize,
    level: i32,
    hc: &mut HcState,
    out: &mut Vec<u8>,
) {
    let block_len = block_end - block_start;
    if block_len == 0 {
        return;
    }
    if block_len < MFLIMIT {
        emit_last_literals(out, &src[block_start..block_end]);
        return;
    }

    let max_attempts = hc_max_attempts(level);
    let mflimit = block_end - MFLIMIT;
    let matchlimit = block_end - LASTLITERALS;

    let mut ip = block_start;
    let mut anchor = block_start;

    while ip <= mflimit {
        let (mut ml, mut mpos) = hc.find_best_match(src, ip, matchlimit, max_attempts);
        if ml < MINMATCH {
            ip += 1;
            continue;
        }

        // Lazy evaluation: check if ip + 1 yields a strictly better match.
        while ip + 1 <= mflimit {
            let (ml2, mpos2) = hc.find_best_match(src, ip + 1, matchlimit, max_attempts);
            if ml2 > ml {
                ip += 1;
                ml = ml2;
                mpos = mpos2;
            } else {
                break;
            }
        }

        emit_sequence(out, &src[anchor..ip], ip - mpos, ml);
        ip += ml;
        anchor = ip;
    }

    emit_last_literals(out, &src[anchor..block_end]);
}

/// Pure-Rust `LZ4_compress_HC` (single block when `block_kb == 0`, or
/// `LZ4_compress_HC_continue` in `block_kb * 1024`-byte chunks).
pub fn compress_hc(src: &[u8], level: i32, block_kb: usize) -> Vec<u8> {
    let mut hc = HcState::new();
    let mut out = Vec::with_capacity(src.len() + (src.len() / 255) + 16);
    if block_kb == 0 {
        compress_hc_block(src, 0, src.len(), level, &mut hc, &mut out);
    } else {
        let step = block_kb * 1024;
        let mut pos = 0;
        while pos < src.len() {
            let end = (pos + step).min(src.len());
            compress_hc_block(src, pos, end, level, &mut hc, &mut out);
            pos = end;
        }
    }
    out
}

/// Pure-Rust xxHash32 (used exclusively for the 1-byte LZ4 Frame header checksum).
fn xxhash32(data: &[u8], seed: u32) -> u32 {
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    let mut h32 = seed.wrapping_add(P5).wrapping_add(data.len() as u32);
    let mut i = 0;
    while i + 4 <= data.len() {
        let k = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
        h32 = h32.wrapping_add(k.wrapping_mul(P3)).rotate_left(17).wrapping_mul(P4);
        i += 4;
    }
    while i < data.len() {
        h32 = h32
            .wrapping_add((data[i] as u32).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
        i += 1;
    }
    h32 ^= h32 >> 15;
    h32 = h32.wrapping_mul(P2);
    h32 ^= h32 >> 13;
    h32 = h32.wrapping_mul(P3);
    h32 ^= h32 >> 16;
    h32
}

/// Pure-Rust `LZ4F_compressFrame` matching `PrecompLZ4.pas::LZ4F_CODEC`.
///
/// `block_size_id`: `4` = 64 KiB, `5` = 256 KiB, `6` = 1 MiB, `7` = 4 MiB.
/// `block_mode`: `0` = linked (dependent), `1` = independent.
pub fn compress_frame(src: &[u8], level: i32, block_size_id: u32, block_mode: u32) -> Vec<u8> {
    let bsid = block_size_id.clamp(4, 7);
    let max_block_size: usize = match bsid {
        4 => 64 * 1024,
        5 => 256 * 1024,
        6 => 1024 * 1024,
        _ => 4 * 1024 * 1024,
    };
    let independent = block_mode != 0;

    let flg: u8 = 0x40 | if independent { 0x20 } else { 0x00 };
    let bd: u8 = ((bsid as u8) & 0x07) << 4;
    let hc: u8 = ((xxhash32(&[flg, bd], 0) >> 8) & 0xFF) as u8;

    let mut out = Vec::with_capacity(src.len() + 32);
    out.extend_from_slice(&0x184D_2204u32.to_le_bytes()); // LZ4F magic
    out.push(flg);
    out.push(bd);
    out.push(hc);

    let mut fast_table = [0u32; HASH_TABLE_SIZE];
    let mut hc_state = HcState::new();
    let mut block_buf = Vec::new();

    let mut pos = 0;
    while pos < src.len() {
        let end = (pos + max_block_size).min(src.len());
        let raw_len = end - pos;
        block_buf.clear();

        if independent {
            let chunk = &src[pos..end];
            if level >= 3 {
                let mut local_hc = HcState::new();
                compress_hc_block(chunk, 0, raw_len, level, &mut local_hc, &mut block_buf);
            } else {
                let mut local_tbl = [0u32; HASH_TABLE_SIZE];
                compress_fast_block(chunk, 0, raw_len, 1, &mut local_tbl, &mut block_buf);
            }
        } else if level >= 3 {
            compress_hc_block(src, pos, end, level, &mut hc_state, &mut block_buf);
        } else {
            compress_fast_block(src, pos, end, 1, &mut fast_table, &mut block_buf);
        }

        if block_buf.len() < raw_len {
            out.extend_from_slice(&(block_buf.len() as u32).to_le_bytes());
            out.extend_from_slice(&block_buf);
        } else {
            // Uncompressed block (high bit set).
            out.extend_from_slice(&((raw_len as u32) | 0x8000_0000).to_le_bytes());
            out.extend_from_slice(&src[pos..end]);
        }
        pos = end;
    }

    // EndMark
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

/// Decompress a single raw LZ4 block (used for roundtrip verification tests).
#[cfg(test)]
pub fn decompress_block(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(expected_len);
    let mut ip = 0usize;
    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let b = *src.get(ip).ok_or("truncated literal length")? as usize;
                ip += 1;
                lit_len += b;
                if b != 255 {
                    break;
                }
            }
        }
        if ip + lit_len > src.len() {
            return Err("truncated literals".to_string());
        }
        out.extend_from_slice(&src[ip..ip + lit_len]);
        ip += lit_len;
        if ip >= src.len() {
            break;
        }

        if ip + 2 > src.len() {
            return Err("truncated offset".to_string());
        }
        let offset = u16::from_le_bytes([src[ip], src[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(format!("invalid offset {offset} at out_len {}", out.len()));
        }

        let mut ml = ((token & 0x0F) as usize) + MINMATCH;
        if (token & 0x0F) == 15 {
            loop {
                let b = *src.get(ip).ok_or("truncated match length")? as usize;
                ip += 1;
                ml += b;
                if b != 255 {
                    break;
                }
            }
        }
        for _ in 0..ml {
            let b = out[out.len() - offset];
            out.push(b);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lz4_fast_and_hc_roundtrip() {
        let mut data = Vec::new();
        for i in 0..400u32 {
            data.extend_from_slice(b"farc pure-rust lz4 compression test payload ");
            data.extend_from_slice(&i.to_le_bytes());
        }

        let c_fast = compress_fast(&data, 1, 0);
        assert!(c_fast.len() < data.len() / 2);
        assert_eq!(decompress_block(&c_fast, data.len()).unwrap(), data);

        let c_hc = compress_hc(&data, 9, 0);
        assert!(c_hc.len() <= c_fast.len());
        assert_eq!(decompress_block(&c_hc, data.len()).unwrap(), data);

        let c_frame = compress_frame(&data, 6, 4, 1);
        assert_eq!(&c_frame[0..4], &0x184D_2204u32.to_le_bytes());
        assert_eq!(&c_frame[c_frame.len() - 4..], &[0, 0, 0, 0]);
    }
}
