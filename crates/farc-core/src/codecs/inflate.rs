//! Pure-Rust DEFLATE decoder (RFC 1951) with zlib (RFC 1950) and gzip (RFC 1952) wrappers.
//!
//! Table-driven Huffman decoding (one full-width lookup per symbol), zero `unsafe`, and every
//! malformed input yields `Err` instead of a panic.

use crate::error::{FarcError, Result};

const MAX_BITS: usize = 15;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn corrupt(reason: &str) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("inflate: {reason}"),
    }
}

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
    fn refill(&mut self) {
        // Fast path: one unaligned 8-byte load tops the buffer up to >= 56 bits.
        if let Some(chunk) = self.data.get(self.pos..self.pos + 8) {
            let word = u64::from_le_bytes(chunk.try_into().unwrap());
            self.buf |= word << self.count;
            self.pos += ((63 - self.count) / 8) as usize;
            self.count |= 56;
            return;
        }
        while self.count <= 56 {
            let byte = match self.data.get(self.pos) {
                Some(&b) => b,
                None => return,
            };
            self.buf |= (byte as u64) << self.count;
            self.pos += 1;
            self.count += 8;
        }
    }

    #[inline(always)]
    fn need(&mut self, n: u32) -> Result<()> {
        if self.count < n {
            self.refill();
            if self.count < n {
                return Err(corrupt("unexpected end of stream"));
            }
        }
        Ok(())
    }

    #[inline(always)]
    fn bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.count -= n;
        Ok(v)
    }

    fn align_byte(&mut self) {
        let drop = self.count % 8;
        self.buf >>= drop;
        self.count -= drop;
    }

    /// Byte position of the next unread whole byte (after `align_byte`).
    fn byte_pos(&self) -> usize {
        self.pos - (self.count / 8) as usize
    }

    fn reset_to(&mut self, pos: usize) {
        self.pos = pos;
        self.buf = 0;
        self.count = 0;
    }
}

const TABLE_BITS: u32 = 10;
const SUBTABLE_FLAG: u32 = 0x80;

/// Canonical Huffman decoder: a `2^10` primary table plus subtables for longer codes
/// (zlib/libdeflate layout, so rebuilding per block and lookups stay cache-resident).
///
/// Entries: `symbol << 8 | length` for a resolved code, `offset << 8 | 0x80 | sub_bits` for a
/// link to a subtable indexed by the next `sub_bits` bits, `0` for an invalid code.
struct Huffman {
    table: Vec<u32>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut count = [0u32; MAX_BITS + 1];
        for &l in lengths {
            count[l as usize] += 1;
        }
        count[0] = 0;
        let max_len = (1..=MAX_BITS).rev().find(|&l| count[l] != 0).unwrap_or(0) as u32;
        // Over-subscribed sets are invalid; incomplete ones are allowed (single-code trees).
        let mut left: i32 = 1;
        for &c in count.iter().skip(1) {
            left = (left << 1) - c as i32;
            if left < 0 {
                return Err(corrupt("over-subscribed Huffman code"));
            }
        }
        let mut next = [0u32; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            next[len + 1] = (next[len] + count[len]) << 1;
        }
        let primary = 1usize << TABLE_BITS;
        let sub_bits = max_len.saturating_sub(TABLE_BITS);
        let mut table = vec![0u32; primary];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let len = len as u32;
            let code = next[len as usize];
            next[len as usize] += 1;
            // Deflate stores codes MSB-first; the bit reader is LSB-first, so reverse.
            let rev = (code.reverse_bits() >> (32 - len)) as usize;
            let entry = ((sym as u32) << 8) | len;
            if len <= TABLE_BITS {
                let mut i = rev;
                while i < primary {
                    table[i] = entry;
                    i += 1 << len;
                }
            } else {
                let prefix = rev & (primary - 1);
                if table[prefix] & SUBTABLE_FLAG == 0 {
                    let offset = table.len() as u32;
                    table.resize(table.len() + (1 << sub_bits), 0);
                    table[prefix] = (offset << 8) | SUBTABLE_FLAG | sub_bits;
                }
                let base = (table[prefix] >> 8) as usize;
                let mut i = rev >> TABLE_BITS;
                while i < 1 << sub_bits {
                    table[base + i] = entry;
                    i += 1 << (len - TABLE_BITS);
                }
            }
        }
        Ok(Self { table })
    }

    #[inline(always)]
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u32> {
        if bits.count < MAX_BITS as u32 {
            bits.refill();
        }
        let mut entry = self.table[(bits.buf & ((1 << TABLE_BITS) - 1)) as usize];
        if entry & SUBTABLE_FLAG != 0 {
            let sub = entry & 0x1f;
            let idx = (entry >> 8) as usize + ((bits.buf >> TABLE_BITS) & ((1 << sub) - 1)) as usize;
            entry = *self.table.get(idx).ok_or_else(|| corrupt("invalid Huffman code"))?;
        }
        let len = entry & 0x1f;
        if len == 0 || len > bits.count {
            return Err(corrupt("invalid Huffman code"));
        }
        bits.buf >>= len;
        bits.count -= len;
        Ok(entry >> 8)
    }
}

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut lit = [0u8; 288];
    lit[..144].fill(8);
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    lit[280..].fill(8);
    Ok((Huffman::new(&lit)?, Huffman::new(&[5u8; 30])?))
}

fn dynamic_tables(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman)> {
    let hlit = bits.bits(5)? as usize + 257;
    let hdist = bits.bits(5)? as usize + 1;
    let hclen = bits.bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(corrupt("too many length or distance codes"));
    }
    let mut clen = [0u8; 19];
    for &i in CLEN_ORDER.iter().take(hclen) {
        clen[i] = bits.bits(3)? as u8;
    }
    let clen_tree = Huffman::new(&clen)?;
    let mut lengths = [0u8; 286 + 30];
    let mut i = 0usize;
    while i < hlit + hdist {
        let sym = clen_tree.decode(bits)?;
        let (value, repeat) = match sym {
            0..=15 => (sym as u8, 1),
            16 => {
                let prev = *lengths.get(i.wrapping_sub(1)).filter(|_| i > 0).ok_or_else(|| corrupt("repeat without previous length"))?;
                (prev, 3 + bits.bits(2)? as usize)
            }
            17 => (0, 3 + bits.bits(3)? as usize),
            _ => (0, 11 + bits.bits(7)? as usize),
        };
        if i + repeat > hlit + hdist {
            return Err(corrupt("code length repeat overflows"));
        }
        lengths[i..i + repeat].fill(value);
        i += repeat;
    }
    if lengths[256] == 0 {
        return Err(corrupt("missing end-of-block code"));
    }
    Ok((Huffman::new(&lengths[..hlit])?, Huffman::new(&lengths[hlit..hlit + hdist])?))
}

fn inflate_into(bits: &mut Bits<'_>, out: &mut Vec<u8>, limit: usize) -> Result<()> {
    loop {
        let last = bits.bits(1)?;
        match bits.bits(2)? {
            0 => {
                bits.align_byte();
                let start = bits.byte_pos();
                let hdr = bits.data.get(start..start + 4).ok_or_else(|| corrupt("truncated stored block"))?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                if len != !nlen & 0xffff {
                    return Err(corrupt("stored block length mismatch"));
                }
                let body = bits.data.get(start + 4..start + 4 + len).ok_or_else(|| corrupt("truncated stored block"))?;
                if out.len() + len > limit {
                    return Err(corrupt("output exceeds expected size"));
                }
                out.extend_from_slice(body);
                bits.reset_to(start + 4 + len);
            }
            kind @ (1 | 2) => {
                let (lit, dist) = if kind == 1 { fixed_tables()? } else { dynamic_tables(bits)? };
                loop {
                    let sym = lit.decode(bits)?;
                    if sym < 256 {
                        if out.len() >= limit {
                            return Err(corrupt("output exceeds expected size"));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let li = (sym - 257) as usize;
                        if li >= 29 {
                            return Err(corrupt("invalid length symbol"));
                        }
                        let len = LEN_BASE[li] as usize + bits.bits(LEN_EXTRA[li] as u32)? as usize;
                        let di = dist.decode(bits)? as usize;
                        if di >= 30 {
                            return Err(corrupt("invalid distance symbol"));
                        }
                        let d = DIST_BASE[di] as usize + bits.bits(DIST_EXTRA[di] as u32)? as usize;
                        if d > out.len() {
                            return Err(corrupt("distance beyond start of output"));
                        }
                        if out.len() + len > limit {
                            return Err(corrupt("output exceeds expected size"));
                        }
                        let from = out.len() - d;
                        if d >= len {
                            out.extend_from_within(from..from + len);
                        } else if d == 1 {
                            let b = out[from];
                            out.resize(out.len() + len, b);
                        } else {
                            // Overlapping copy: the source window doubles each round.
                            let mut left = len;
                            while left > 0 {
                                let n = left.min(out.len() - from);
                                out.extend_from_within(from..from + n);
                                left -= n;
                            }
                        }
                    }
                }
            }
            _ => return Err(corrupt("reserved block type")),
        }
        if last == 1 {
            return Ok(());
        }
    }
}

/// Decode a raw DEFLATE stream; `limit` caps the output size. Returns `(output, bytes consumed)`.
pub fn inflate_raw(data: &[u8], limit: usize) -> Result<(Vec<u8>, usize)> {
    let mut bits = Bits::new(data);
    let mut out = Vec::with_capacity(limit.min(data.len().saturating_mul(4)).min(1 << 30));
    inflate_into(&mut bits, &mut out, limit)?;
    bits.align_byte();
    Ok((out, bits.byte_pos()))
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65521;
        b %= 65521;
    }
    (b << 16) | a
}

/// Decode a zlib stream (2-byte header, DEFLATE body, big-endian Adler-32 trailer).
pub fn inflate_zlib(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    if data.len() < 6 || data[0] & 0x0f != 8 || !(((data[0] as u16) << 8) | data[1] as u16).is_multiple_of(31) {
        return Err(corrupt("invalid zlib header"));
    }
    if data[1] & 0x20 != 0 {
        return Err(corrupt("zlib preset dictionary not supported"));
    }
    let (out, used) = inflate_raw(&data[2..], limit)?;
    let trailer = data.get(2 + used..2 + used + 4).ok_or_else(|| corrupt("missing Adler-32"))?;
    if u32::from_be_bytes(trailer.try_into().unwrap()) != adler32(&out) {
        return Err(corrupt("Adler-32 mismatch"));
    }
    Ok(out)
}

/// Decode a single-member gzip stream.
pub fn inflate_gzip(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(corrupt("invalid gzip header"));
    }
    let flags = data[3];
    let mut p = 10usize;
    if flags & 4 != 0 {
        let xlen = u16::from_le_bytes([*data.get(p).unwrap_or(&0), *data.get(p + 1).unwrap_or(&0)]) as usize;
        p += 2 + xlen;
    }
    for flag in [8u8, 16] {
        if flags & flag != 0 {
            let end = data.get(p..).and_then(|d| d.iter().position(|&b| b == 0)).ok_or_else(|| corrupt("unterminated gzip string"))?;
            p += end + 1;
        }
    }
    if flags & 2 != 0 {
        p += 2;
    }
    let body = data.get(p..).ok_or_else(|| corrupt("truncated gzip header"))?;
    let (out, _) = inflate_raw(body, limit)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zlib_compress(data: &[u8], level: i32) -> Vec<u8> {
        let mut z = vec![0x78, 0x9c];
        z.extend(crate::codecs::xtool::tests::deflate_raw(data, level, 8));
        z.extend(adler32(data).to_be_bytes());
        z
    }

    #[test]
    fn decodes_libz_output_at_all_levels() {
        let mut data = Vec::new();
        for i in 0..20000u32 {
            data.extend_from_slice(format!("line {} {}\n", i % 97, i * 7919 % 1009).as_bytes());
        }
        data.extend((0..70000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8));
        for level in [0, 1, 6, 9] {
            let z = zlib_compress(&data, level);
            assert_eq!(inflate_zlib(&z, data.len()).unwrap(), data, "level {level}");
        }
        assert!(inflate_zlib(&zlib_compress(&data, 6), data.len() - 1).is_err());
    }

    #[test]
    fn corrupt_streams_never_panic() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8 ^ (i / 13) as u8).collect();
        let z = zlib_compress(&data, 9);
        for cut in 0..z.len() {
            let _ = inflate_zlib(&z[..cut], data.len());
        }
        for i in 0..z.len() {
            for flip in [1u8, 0x80, 0xff] {
                let mut bad = z.clone();
                bad[i] ^= flip;
                let _ = inflate_zlib(&bad, data.len());
                let _ = inflate_raw(&bad, data.len());
            }
        }
    }
}
