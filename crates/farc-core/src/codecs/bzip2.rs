//! Pure-Rust bzip2 decompressor (concatenated streams, per-block and stream CRC checks).
//!
//! Zero `unsafe`; malformed input returns `Err` instead of panicking.

use crate::error::{FarcError, Result};

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_MAGIC: u64 = 0x1772_4538_5090;
const MAX_GROUPS: usize = 6;
const MAX_ALPHA: usize = 258;
const MAX_CODE_LEN: u32 = 20;
const GROUP_SIZE: usize = 50;

fn corrupt(reason: &str) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("bzip2: {reason}"),
    }
}

/// MSB-first bit reader.
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    count: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, buf: 0, count: 0 }
    }

    #[inline(always)]
    fn bits(&mut self, n: u32) -> Result<u32> {
        debug_assert!(n <= 32);
        while self.count < n {
            let b = *self.data.get(self.pos).ok_or_else(|| corrupt("unexpected end of data"))?;
            self.pos += 1;
            self.buf = (self.buf << 8) | b as u64;
            self.count += 8;
        }
        self.count -= n;
        Ok(((self.buf >> self.count) & ((1u64 << n) - 1)) as u32)
    }

    fn bit(&mut self) -> Result<bool> {
        Ok(self.bits(1)? == 1)
    }

    fn u48(&mut self) -> Result<u64> {
        Ok(((self.bits(24)? as u64) << 24) | self.bits(24)? as u64)
    }

    fn align(&mut self) {
        self.count -= self.count % 8;
    }

    fn at_end(&self) -> bool {
        self.pos >= self.data.len() && self.count < 8
    }
}

fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    for (i, slot) in t.iter_mut().enumerate() {
        let mut c = (i as u32) << 24;
        for _ in 0..8 {
            c = if c & 0x8000_0000 != 0 { (c << 1) ^ 0x04c1_1db7 } else { c << 1 };
        }
        *slot = c;
    }
    t
}

/// Canonical Huffman table in bzip2's `limit/base/perm` form.
struct Table {
    min_len: u32,
    limit: [i32; MAX_CODE_LEN as usize + 2],
    base: [i32; MAX_CODE_LEN as usize + 2],
    perm: [u16; MAX_ALPHA],
}

impl Table {
    fn new(lengths: &[u8]) -> Result<Self> {
        let min_len = *lengths.iter().min().ok_or_else(|| corrupt("empty code"))? as u32;
        let max_len = *lengths.iter().max().unwrap() as u32;
        let mut perm = [0u16; MAX_ALPHA];
        let mut p = 0usize;
        for len in min_len..=max_len {
            for (sym, &l) in lengths.iter().enumerate() {
                if l as u32 == len {
                    perm[p] = sym as u16;
                    p += 1;
                }
            }
        }
        let mut count = [0i32; MAX_CODE_LEN as usize + 2];
        for &l in lengths {
            count[l as usize] += 1;
        }
        let mut limit = [i32::MAX; MAX_CODE_LEN as usize + 2];
        let mut base = [0i32; MAX_CODE_LEN as usize + 2];
        let mut code = 0i32;
        let mut index = 0i32;
        for len in min_len..=max_len {
            let n = count[len as usize];
            base[len as usize] = index - code;
            code += n;
            index += n;
            limit[len as usize] = code - 1;
            code <<= 1;
        }
        Ok(Self { min_len, limit, base, perm })
    }

    #[inline]
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16> {
        let mut len = self.min_len;
        let mut code = bits.bits(len)? as i32;
        loop {
            if code <= self.limit[len as usize] {
                let idx = code + self.base[len as usize];
                return self
                    .perm
                    .get(usize::try_from(idx).map_err(|_| corrupt("invalid Huffman code"))?)
                    .copied()
                    .ok_or_else(|| corrupt("invalid Huffman code"));
            }
            len += 1;
            if len > MAX_CODE_LEN {
                return Err(corrupt("invalid Huffman code"));
            }
            code = (code << 1) | bits.bits(1)? as i32;
        }
    }
}

fn decode_block(bits: &mut Bits<'_>, max_block: usize, crc: &[u32; 256], out: &mut Vec<u8>, limit: usize) -> Result<u32> {
    let stored_crc = bits.bits(32)?;
    if bits.bit()? {
        return Err(FarcError::UnsupportedCodec("bzip2 randomised blocks".to_string()));
    }
    let orig_ptr = bits.bits(24)? as usize;

    // Symbol map.
    let used16 = bits.bits(16)?;
    let mut seq_to_unseq = Vec::with_capacity(256);
    for i in 0..16 {
        if used16 & (0x8000 >> i) != 0 {
            let used = bits.bits(16)?;
            for j in 0..16 {
                if used & (0x8000 >> j) != 0 {
                    seq_to_unseq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    if seq_to_unseq.is_empty() {
        return Err(corrupt("no symbols in use"));
    }
    let alpha = seq_to_unseq.len() + 2;

    let groups = bits.bits(3)? as usize;
    if !(2..=MAX_GROUPS).contains(&groups) {
        return Err(corrupt("invalid number of Huffman groups"));
    }
    let selectors_n = bits.bits(15)? as usize;
    if selectors_n == 0 {
        return Err(corrupt("no selectors"));
    }
    let mut mtf_groups: Vec<u8> = (0..groups as u8).collect();
    let mut selectors = Vec::with_capacity(selectors_n);
    for _ in 0..selectors_n {
        let mut j = 0usize;
        while bits.bit()? {
            j += 1;
            if j >= groups {
                return Err(corrupt("invalid selector"));
            }
        }
        let v = mtf_groups.remove(j);
        mtf_groups.insert(0, v);
        selectors.push(v);
    }

    let mut tables = Vec::with_capacity(groups);
    for _ in 0..groups {
        let mut len = bits.bits(5)? as i32;
        let mut lengths = vec![0u8; alpha];
        for l in lengths.iter_mut() {
            loop {
                if !(1..=MAX_CODE_LEN as i32).contains(&len) {
                    return Err(corrupt("invalid code length"));
                }
                if !bits.bit()? {
                    break;
                }
                len += if bits.bit()? { -1 } else { 1 };
            }
            *l = len as u8;
        }
        tables.push(Table::new(&lengths)?);
    }

    // MTF/RLE2 decode into `tt` while counting byte frequencies.
    let eob = (alpha - 1) as u16;
    let mut mtf: Vec<u8> = (0..=255u8).collect();
    let mut tt: Vec<u32> = Vec::with_capacity(max_block.min(1 << 20));
    let mut freq = [0u32; 256];
    let mut run = 0usize;
    let mut run_weight = 1usize;
    let mut sel_index = 0usize;
    let mut left_in_group = 0usize;
    let mut table = &tables[0];
    loop {
        if left_in_group == 0 {
            let sel = *selectors.get(sel_index).ok_or_else(|| corrupt("ran out of selectors"))?;
            table = &tables[sel as usize];
            sel_index += 1;
            left_in_group = GROUP_SIZE;
        }
        left_in_group -= 1;
        let sym = table.decode(bits)?;
        if sym <= 1 {
            run += run_weight << sym;
            run_weight <<= 1;
            if run > max_block {
                return Err(corrupt("run exceeds block size"));
            }
            continue;
        }
        if run > 0 {
            let b = seq_to_unseq[mtf[0] as usize];
            if tt.len() + run > max_block {
                return Err(corrupt("block exceeds declared size"));
            }
            freq[b as usize] += run as u32;
            tt.extend(std::iter::repeat_n(b as u32, run));
            run = 0;
            run_weight = 1;
        }
        if sym == eob {
            break;
        }
        let idx = (sym - 1) as usize;
        if idx >= seq_to_unseq.len() {
            return Err(corrupt("MTF index out of range"));
        }
        let v = mtf.remove(idx);
        mtf.insert(0, v);
        let b = seq_to_unseq[v as usize];
        if tt.len() >= max_block {
            return Err(corrupt("block exceeds declared size"));
        }
        freq[b as usize] += 1;
        tt.push(b as u32);
    }
    let n = tt.len();
    if n == 0 || orig_ptr >= n {
        return Err(corrupt("invalid BWT origin pointer"));
    }

    // Inverse BWT: tt[i] low 8 bits = byte, high 24 bits = next index.
    let mut cftab = [0u32; 256];
    let mut sum = 0u32;
    for (c, f) in freq.iter().enumerate() {
        cftab[c] = sum;
        sum += f;
    }
    for i in 0..n {
        let b = (tt[i] & 0xff) as usize;
        let dst = cftab[b] as usize;
        tt[dst] |= (i as u32) << 8;
        cftab[b] += 1;
    }

    // Walk the chain and undo the initial run-length encoding (RLE1).
    let mut block_crc = 0xffff_ffffu32;
    let mut pos = (tt[orig_ptr] >> 8) as usize;
    let mut last: i32 = -1;
    let mut repeat = 0u32;
    let emit = |b: u8, out: &mut Vec<u8>, crc_v: &mut u32| -> Result<()> {
        if out.len() >= limit {
            return Err(corrupt("output exceeds expected size"));
        }
        out.push(b);
        *crc_v = (*crc_v << 8) ^ crc[((*crc_v >> 24) ^ b as u32) as usize];
        Ok(())
    };
    let mut i = 0usize;
    while i < n {
        let entry = tt[pos];
        let b = (entry & 0xff) as u8;
        pos = (entry >> 8) as usize;
        i += 1;
        if repeat == 4 {
            for _ in 0..b {
                emit(last as u8, out, &mut block_crc)?;
            }
            repeat = 0;
            last = -1;
            continue;
        }
        if b as i32 == last {
            repeat += 1;
        } else {
            repeat = 1;
            last = b as i32;
        }
        emit(b, out, &mut block_crc)?;
    }
    let block_crc = !block_crc;
    if block_crc != stored_crc {
        return Err(corrupt("block CRC mismatch"));
    }
    Ok(block_crc)
}

/// Decompress one or more concatenated bzip2 streams; `limit` caps the output size.
pub fn decompress(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    let crc = crc_table();
    let mut out = Vec::with_capacity(limit.min(data.len().saturating_mul(8)).min(1 << 30));
    let mut bits = Bits::new(data);
    let mut streams = 0usize;
    loop {
        bits.align();
        if bits.at_end() && streams > 0 {
            return Ok(out);
        }
        if bits.bits(24)? != 0x425a68 {
            return Err(corrupt("missing BZh signature"));
        }
        let level = bits.bits(8)?;
        if !(b'1' as u32..=b'9' as u32).contains(&level) {
            return Err(corrupt("invalid block size"));
        }
        let max_block = (level - b'0' as u32) as usize * 100_000;
        let mut combined = 0u32;
        loop {
            match bits.u48()? {
                BLOCK_MAGIC => {
                    let c = decode_block(&mut bits, max_block, &crc, &mut out, limit)?;
                    combined = combined.rotate_left(1) ^ c;
                }
                END_MAGIC => {
                    if bits.bits(32)? != combined {
                        return Err(corrupt("stream CRC mismatch"));
                    }
                    break;
                }
                _ => return Err(corrupt("invalid block magic")),
            }
        }
        streams += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // `printf 'hello hello hello hello world\n' | bzip2 -9 | xxd -i`
    const HELLO: &[u8] = &[
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xfa, 0xeb, 0x41, 0x0b, 0x00,
        0x00, 0x05, 0x51, 0x80, 0x00, 0x10, 0x40, 0x00, 0x06, 0x44, 0x90, 0x80, 0x20, 0x00, 0x21,
        0x2a, 0x69, 0x98, 0x82, 0x0c, 0x98, 0x8f, 0xb0, 0x6c, 0x31, 0x7a, 0x40, 0x40, 0x6c, 0x5c,
        0x2e, 0xe4, 0x8a, 0x70, 0xa1, 0x21, 0xf5, 0xd6, 0x82, 0x16,
    ];

    // `a*1000 b*3 c*4 d*5 e*259 (xyz)*100 | bzip2 -9`
    const RUNS: &[u8] = &[
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xc2, 0xef, 0x27, 0xde, 0x00,
        0x00, 0x03, 0x41, 0x81, 0xe0, 0x00, 0x3e, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x08, 0x20,
        0x00, 0x54, 0x40, 0xd0, 0x34, 0x04, 0x54, 0x0d, 0x32, 0x69, 0xb8, 0x8b, 0x7d, 0xd0, 0x6e,
        0x8e, 0xb8, 0x86, 0x65, 0x9a, 0xcb, 0x4a, 0x03, 0xbf, 0x02, 0x0d, 0x82, 0x0d, 0x84, 0xf8,
        0xbb, 0x92, 0x29, 0xc2, 0x84, 0x86, 0x17, 0x79, 0x3e, 0xf0,
    ];

    #[test]
    fn decodes_initial_run_length_encoding() {
        let mut expected = vec![b'a'; 1000];
        expected.extend_from_slice(b"bbbccccddddd");
        expected.extend(std::iter::repeat_n(b'e', 259));
        for _ in 0..100 {
            expected.extend_from_slice(b"xyz");
        }
        assert_eq!(decompress(RUNS, 1 << 20).unwrap(), expected);
    }

    #[test]
    fn decodes_reference_stream_and_concatenation() {
        let expected = b"hello hello hello hello world\n";
        assert_eq!(decompress(HELLO, 1 << 20).unwrap(), expected);
        let mut two = HELLO.to_vec();
        two.extend_from_slice(HELLO);
        assert_eq!(decompress(&two, 1 << 20).unwrap(), [&expected[..], &expected[..]].concat());
        assert!(decompress(HELLO, 5).is_err());
    }

    #[test]
    fn corrupt_streams_never_panic() {
        for cut in 0..HELLO.len() {
            let _ = decompress(&HELLO[..cut], 1 << 20);
        }
        for i in 0..HELLO.len() {
            for flip in [1u8, 0x10, 0x80, 0xff] {
                let mut bad = HELLO.to_vec();
                bad[i] ^= flip;
                let _ = decompress(&bad, 1 << 20);
            }
        }
    }
}
