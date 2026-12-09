//! Pure-Rust decoder for FreeArc's **`tor`** (Tornado) LZ77 compressor
//! (`Compression/Tornado/{Tornado,LZ77_Coder,EntropyCoder,DataTables}.cpp` by Bulat Ziganshin).
//!
//! Supports all four Tornado entropy back-ends:
//! - `1`: `BYTECODER` (2-bit flag words + 16/24/32-bit matches)
//! - `2`: `BITCODER` (9-bit codes + variable-length extra bits)
//! - `3`: `HUFCODER` (semi-adaptive canonical Huffman tree + 4-slot repeat distances + tables)
//! - `4`: `ARICODER` (Shindler range coder + 14-bit semi-adaptive frequency tables + tables)
//!
//! Zero `unsafe`, bounds-checked against corrupt and fuzzing inputs.

use std::io::{Read, Write};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

const STORING: u8 = 0;
const BYTECODER: u8 = 1;
const BITCODER: u8 = 2;
const HUFCODER: u8 = 3;
const ARICODER: u8 = 4;

const IMPOSSIBLE_LEN: u32 = (i32::MAX / 2) as u32;
const IMPOSSIBLE_DIST: u32 = (i32::MAX / 2) as u32;

const EXTRA_LBITS: [u32; 8] = [0, 0, 0, 1, 2, 4, 8, 30];
const EXTRA_LBITS2: [u32; 16] = [0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 8, 30];
const EXTRA_DBITS: [u32; 32] = [
    4, 4, 5, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16,
    17, 18, 19, 21, 23, 30,
];

const REPDIST_CODES: usize = 4;
const DIST_CODES: usize = EXTRA_DBITS.len() + REPDIST_CODES; // 36
const LEN_CODES: usize = EXTRA_LBITS2.len(); // 16
const EOB_CODE: usize = 256 + LEN_CODES * DIST_CODES; // 832
const REPCHAR: usize = EOB_CODE + 1; // 833
const CODES: usize = EOB_CODE + 10; // 842

const MAX_TOR_BUFSIZE: usize = 1024 * 1024 * 1024; // 1 GiB upper bound
const MAX_TABLE_ROW: usize = 64;

const fn build_base_table<const N: usize>(extra: &[u32; N]) -> [u32; N] {
    let mut base = [0u32; N];
    let mut val = 0u32;
    let mut i = 0;
    while i < N {
        base[i] = val;
        if extra[i] < 31 {
            val = val.wrapping_add(1u32 << extra[i]);
        }
        i += 1;
    }
    base
}

const LC_BASE: [u32; 8] = build_base_table(&EXTRA_LBITS);
const LC2_BASE: [u32; 16] = build_base_table(&EXTRA_LBITS2);
const DC_BASE: [u32; 32] = build_base_table(&EXTRA_DBITS);

/// Buffered byte reader mirroring Tornado's `InputByteStream` (returns `0` past EOF
/// while setting `eof_reached`, so range/bit decoders can refill lookahead safely).
struct ByteStream<'a> {
    r: &'a mut dyn Read,
    buf: Vec<u8>,
    pos: usize,
    len: usize,
    eof: bool,
    eof_overread: usize,
}

impl<'a> ByteStream<'a> {
    fn new(r: &'a mut dyn Read) -> Self {
        Self {
            r,
            buf: vec![0u8; 64 * 1024],
            pos: 0,
            len: 0,
            eof: false,
            eof_overread: 0,
        }
    }

    fn refill(&mut self) -> Result<()> {
        if self.eof {
            return Ok(());
        }
        self.pos = 0;
        self.len = 0;
        while self.len < self.buf.len() {
            match self.r.read(&mut self.buf[self.len..])? {
                0 => {
                    self.eof = true;
                    break;
                }
                n => self.len += n,
            }
        }
        Ok(())
    }

    #[inline]
    fn get8(&mut self) -> Result<u8> {
        if self.pos >= self.len {
            self.refill()?;
            if self.pos >= self.len {
                self.eof_overread += 1;
                if self.eof_overread > 64 {
                    return Err(FarcError::UnexpectedEof("tornado stream"));
                }
                return Ok(0);
            }
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn get16(&mut self) -> Result<u32> {
        let b0 = self.get8()? as u32;
        let b1 = self.get8()? as u32;
        Ok(b0 | (b1 << 8))
    }

    #[inline]
    fn get24(&mut self) -> Result<u32> {
        let b0 = self.get8()? as u32;
        let b1 = self.get8()? as u32;
        let b2 = self.get8()? as u32;
        Ok(b0 | (b1 << 8) | (b2 << 16))
    }

    #[inline]
    fn get32(&mut self) -> Result<u32> {
        let b0 = self.get8()? as u32;
        let b1 = self.get8()? as u32;
        let b2 = self.get8()? as u32;
        let b3 = self.get8()? as u32;
        Ok(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
    }
}

/// LSB-first bit reader mirroring Tornado's `InputBitStream`.
struct BitStream<'a> {
    bs: ByteStream<'a>,
    bitbuf: u64,
    bitcount: i32,
}

impl<'a> BitStream<'a> {
    fn new(r: &'a mut dyn Read) -> Self {
        Self {
            bs: ByteStream::new(r),
            bitbuf: 0,
            bitcount: 0,
        }
    }

    #[inline]
    fn needbits(&mut self, n: u32) -> Result<u32> {
        if self.bitcount <= 32 {
            let w = self.bs.get32()? as u64;
            self.bitbuf |= w << (self.bitcount as u32);
            self.bitcount += 32;
        }
        if n == 0 {
            return Ok(0);
        }
        let mask = if n >= 32 { u64::MAX } else { (1u64 << n) - 1 };
        Ok((self.bitbuf & mask) as u32)
    }

    #[inline]
    fn dumpbits(&mut self, n: u32) {
        self.bitbuf >>= n;
        self.bitcount -= n as i32;
    }

    #[inline]
    fn getbits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        let x = self.needbits(n)?;
        self.dumpbits(n);
        Ok(x)
    }
}

/// Common trait implemented by all four Tornado LZ77 entropy decoders.
trait TorDecoder {
    fn is_literal(&mut self) -> Result<bool>;
    fn getchar(&mut self) -> Result<u8>;
    fn getlen(&mut self, minlen: u32) -> Result<u32>;
    fn getdist(&mut self) -> Result<u32>;
}

// ---------------------------------------------------------------------------
// 1. LZ77_ByteDecoder
// ---------------------------------------------------------------------------

struct ByteDecoder<'a> {
    bs: ByteStream<'a>,
    flags: u32,
    flagpos: u32,
    dist: u32,
}

impl<'a> ByteDecoder<'a> {
    fn new(r: &'a mut dyn Read) -> Self {
        Self {
            bs: ByteStream::new(r),
            flags: 0,
            flagpos: 1,
            dist: 0,
        }
    }
}

impl TorDecoder for ByteDecoder<'_> {
    fn is_literal(&mut self) -> Result<bool> {
        self.flagpos -= 1;
        if self.flagpos != 0 {
            self.flags >>= 2;
        } else {
            self.flagpos = 16;
            self.flags = self.bs.get32()?;
        }
        Ok((self.flags & 3) == 0)
    }

    fn getchar(&mut self) -> Result<u8> {
        self.bs.get8()
    }

    fn getlen(&mut self, minlen: u32) -> Result<u32> {
        let len = match self.flags & 3 {
            1 => {
                let x = self.bs.get16()?;
                self.dist = x & ((1 << 12) - 1);
                x >> 12
            }
            2 => {
                let x = self.bs.get24()?;
                self.dist = x & ((1 << 18) - 1);
                x >> 18
            }
            3 => {
                let mut l = self.bs.get8()? as u32;
                if l == 255 {
                    self.dist = (self.bs.get8()? as u32) << 24;
                    l = self.bs.get8()? as u32;
                } else {
                    self.dist = 0;
                }
                if l == 254 {
                    l = (self.bs.get24()? << 8).wrapping_add(self.bs.get8()? as u32);
                }
                self.dist = self.dist.wrapping_add(self.bs.get24()?);
                l
            }
            _ => unreachable!(),
        };
        Ok(minlen.wrapping_add(len))
    }

    fn getdist(&mut self) -> Result<u32> {
        Ok(self.dist)
    }
}

// ---------------------------------------------------------------------------
// 2. LZ77_BitDecoder
// ---------------------------------------------------------------------------

struct BitDecoder<'a> {
    bits: BitStream<'a>,
    x: u32,
}

impl<'a> BitDecoder<'a> {
    fn new(r: &'a mut dyn Read) -> Self {
        Self {
            bits: BitStream::new(r),
            x: 0,
        }
    }
}

impl TorDecoder for BitDecoder<'_> {
    fn is_literal(&mut self) -> Result<bool> {
        self.x = self.bits.getbits(9)?;
        Ok(self.x < 256)
    }

    fn getchar(&mut self) -> Result<u8> {
        Ok(self.x as u8)
    }

    fn getlen(&mut self, minlen: u32) -> Result<u32> {
        let lcode = ((self.x >> 5) - 8) as usize;
        let lbits = EXTRA_LBITS[lcode];
        let lbase = LC_BASE[lcode];
        Ok(minlen.wrapping_add(lbase).wrapping_add(self.bits.getbits(lbits)?))
    }

    fn getdist(&mut self) -> Result<u32> {
        let dcode = (self.x & 31) as usize;
        let dbits = EXTRA_DBITS[dcode];
        let dbase = DC_BASE[dcode];
        Ok(dbase.wrapping_add(self.bits.getbits(dbits)?))
    }
}

// ---------------------------------------------------------------------------
// 3. Semi-adaptive HuffmanTree + HuffmanDecoder (HUFCODER)
// ---------------------------------------------------------------------------

const FAST_BITS: u32 = 11;

struct HufNode {
    cnt: u32,
    code: u32,
    left: u16,
    right: u16,
    bits: u8,
}

struct HuffmanTree {
    n: usize,
    counter: Vec<u32>,
    bits: Vec<u8>,
    maxbits: u32,
    fast_index: Vec<i32>,
    index: Vec<u16>,
}

impl HuffmanTree {
    fn new(n: usize) -> Self {
        let mut tree = Self {
            n,
            counter: vec![1u32; n],
            bits: vec![0u8; n],
            maxbits: 0,
            fast_index: vec![0i32; 1 << FAST_BITS],
            index: Vec::new(),
        };
        tree.build_tree(0);
        tree
    }

    fn build_tree(&mut self, rescale_mode: u32) {
        let b = self.n;
        // Stable sort symbols by (counter[s], s) ascending — exact match for
        // Tornado's counting-sort + qsort(by_cnt_and_index).
        let mut pairs: Vec<(u32, usize)> = (0..b).map(|i| (self.counter[i], i)).collect();
        pairs.sort_unstable();

        let total_nodes = 2 * b + 4;
        let mut buf: Vec<HufNode> = Vec::with_capacity(total_nodes);
        for &(cnt, sym) in &pairs {
            buf.push(HufNode {
                cnt,
                code: 0,
                left: sym as u16,
                right: 0,
                bits: 0,
            });
        }
        while buf.len() < total_nodes {
            buf.push(HufNode {
                cnt: i32::MAX as u32,
                code: 0,
                left: 0,
                right: 0,
                bits: 0,
            });
        }

        let mut p1 = 0usize;
        let mut p2 = b + 2;
        let mut p3 = b + 2;

        while !(p1 == b && p3 - p2 == 1) {
            if buf[p1 + 1].cnt < buf[p2].cnt {
                buf[p3].cnt = buf[p1].cnt.saturating_add(buf[p1 + 1].cnt);
                buf[p3].left = p1 as u16;
                buf[p3].right = (p1 + 1) as u16;
                p1 += 2;
            } else if buf[p1].cnt > buf[p2 + 1].cnt {
                buf[p3].cnt = buf[p2].cnt.saturating_add(buf[p2 + 1].cnt);
                buf[p3].left = p2 as u16;
                buf[p3].right = (p2 + 1) as u16;
                p2 += 2;
            } else {
                buf[p3].cnt = buf[p1].cnt.saturating_add(buf[p2].cnt);
                buf[p3].left = p1 as u16;
                buf[p3].right = p2 as u16;
                p1 += 1;
                p2 += 1;
            }
            p3 += 1;
        }

        buf[p2].bits = 0;
        buf[p2].code = 0;
        for i in (b + 2..=p2).rev() {
            let l = buf[i].left as usize;
            let r = buf[i].right as usize;
            let pb = buf[i].bits;
            let pc = buf[i].code;
            buf[l].bits = pb + 1;
            buf[l].code = pc;
            buf[r].bits = pb + 1;
            buf[r].code = pc + (1u32 << pb);
        }

        self.maxbits = (buf[0].bits as u32).min(24);
        let needed = 1usize << self.maxbits;
        if self.index.len() < needed {
            self.index.resize(needed, 0);
        }

        for item in buf.iter().take(b) {
            let s = item.left as usize;
            let sbits = item.bits as u32;
            let scode = item.code as usize;
            self.bits[s] = item.bits;
            if sbits <= FAST_BITS {
                let step = 1usize << sbits;
                let mut idx = scode;
                while idx < (1 << FAST_BITS) {
                    self.fast_index[idx] = s as i32;
                    idx += step;
                }
            } else if sbits <= self.maxbits {
                self.fast_index[scode & ((1 << FAST_BITS) - 1)] = -1;
                let step = 1usize << sbits;
                let mut idx = scode;
                while idx < needed {
                    self.index[idx] = s as u16;
                    idx += step;
                }
            }
        }

        let factor: u32 = match rescale_mode & 7 {
            0 => 2,
            1 => 3,
            2 => 4,
            3 => 6,
            4 => 8,
            5 => 10,
            6 => 12,
            _ => 16,
        };
        for c in &mut self.counter {
            let sub = if *c > 1 && *c < factor { 1 } else { *c / factor };
            *c -= sub;
        }
    }

    #[inline]
    fn decode(&self, code: u32) -> usize {
        let x = self.fast_index[(code & ((1 << FAST_BITS) - 1)) as usize];
        if x >= 0 {
            x as usize
        } else {
            self.index[code as usize] as usize
        }
    }
}

trait EntropyBackend {
    fn decode_sym(&mut self) -> Result<usize>;
    fn getbits(&mut self, n: u32) -> Result<u32>;
}

struct HufBackend<'a> {
    bits: BitStream<'a>,
    huf: HuffmanTree,
}

impl<'a> HufBackend<'a> {
    fn new(r: &'a mut dyn Read) -> Self {
        Self {
            bits: BitStream::new(r),
            huf: HuffmanTree::new(CODES),
        }
    }
}

impl EntropyBackend for HufBackend<'_> {
    fn decode_sym(&mut self) -> Result<usize> {
        loop {
            let peek = self.bits.needbits(self.huf.maxbits)?;
            let x = self.huf.decode(peek);
            let b = self.huf.bits[x] as u32;
            self.bits.dumpbits(b);
            if x != EOB_CODE {
                self.huf.counter[x] = self.huf.counter[x].saturating_add(1);
                return Ok(x);
            }
            let mode = self.bits.getbits(3)?;
            self.huf.build_tree(mode);
        }
    }

    fn getbits(&mut self, n: u32) -> Result<u32> {
        self.bits.getbits(n)
    }
}

// ---------------------------------------------------------------------------
// 4. Shindler TRangeDecoder + Semi-adaptive TCounter (ARICODER)
// ---------------------------------------------------------------------------

const RANGE_BITS: u32 = 14;
const RANGE: u32 = 1 << RANGE_BITS; // 16384
const INDEXES: usize = 2048;

struct AriBackend<'a> {
    bs: ByteStream<'a>,
    range: u32,
    buffer: u32,
    n: usize,
    remainder: u32,
    cnt: Vec<u32>,
    cum: Vec<u32>,
    livecnt: Vec<u32>,
    index: Vec<usize>,
}

impl<'a> AriBackend<'a> {
    fn new(r: &'a mut dyn Read) -> Result<Self> {
        let mut bs = ByteStream::new(r);
        let mut buffer = 0u32;
        for _ in 0..5 {
            buffer = (buffer << 8).wrapping_add(bs.get8()? as u32);
        }
        let n = CODES;
        let base = RANGE / (n as u32);
        let extra = RANGE - base * (n as u32);
        let mut livecnt = vec![0u32; n];
        for (s, slot) in livecnt.iter_mut().enumerate() {
            *slot = base + u32::from((s as u32) < extra);
        }
        let mut me = Self {
            bs,
            range: 0xFFFF_FFFF,
            buffer,
            n,
            remainder: RANGE,
            cnt: vec![0u32; n],
            cum: vec![0u32; n],
            livecnt,
            index: vec![0usize; INDEXES],
        };
        me.rescale();
        Ok(me)
    }

    fn rescale(&mut self) {
        let mut total = 0u32;
        self.remainder = RANGE;
        let mut ind = 0usize;
        let step = RANGE / (INDEXES as u32);
        for s in 0..self.n {
            self.cnt[s] = self.livecnt[s];
            self.cum[s] = total;
            total += self.cnt[s];
            let lv = self.livecnt[s];
            let sub = if lv > 1 && lv < 6 { 1 } else { lv / 6 };
            self.livecnt[s] -= sub;
            self.remainder -= self.livecnt[s];
            let hi = self.cum[s] + self.cnt[s] - 1;
            while ind < INDEXES && hi >= step * (ind as u32) {
                self.index[ind] = s;
                ind += 1;
            }
        }
    }

    #[inline]
    fn get_count(&mut self, bits: u32) -> Result<u32> {
        self.range >>= bits;
        if self.range == 0 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: "tornado arithmetic range underflow".to_string(),
            });
        }
        let count = self.buffer / self.range;
        if count >= (1u32 << bits) {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("tornado arithmetic count {count} out of range for {bits} bits"),
            });
        }
        Ok(count)
    }

    #[inline]
    fn update(&mut self, cum: u32, cnt: u32) -> Result<()> {
        self.buffer = self.buffer.wrapping_sub(cum.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(cnt);
        while self.range < (1 << 24) {
            self.range <<= 8;
            self.buffer = (self.buffer << 8).wrapping_add(self.bs.get8()? as u32);
        }
        Ok(())
    }
}

impl EntropyBackend for AriBackend<'_> {
    fn decode_sym(&mut self) -> Result<usize> {
        let count = self.get_count(RANGE_BITS)?;
        let mut s = self.index[(count / (RANGE / (INDEXES as u32))) as usize];
        while s + 1 < self.n && self.cum[s] + self.cnt[s] - 1 < count {
            s += 1;
        }
        let cum = self.cum[s];
        let cnt = self.cnt[s];
        self.update(cum, cnt)?;
        self.livecnt[s] += 1;
        self.remainder -= 1;
        if self.remainder == 0 {
            self.rescale();
        }
        Ok(s)
    }

    fn getbits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n <= 24 {
            let x = self.get_count(n)?;
            self.update(x, 1)?;
            Ok(x)
        } else {
            let x1 = self.get_count(15)?;
            self.update(x1, 1)?;
            let x2 = self.get_count(n - 15)?;
            self.update(x2, 1)?;
            Ok((x2 << 15) | x1)
        }
    }
}

// ---------------------------------------------------------------------------
// Generic LZ77_Decoder<E: EntropyBackend> (used by HUFCODER & ARICODER)
// ---------------------------------------------------------------------------

struct Lz77EntropyDecoder<E: EntropyBackend> {
    ent: E,
    prev: [u32; REPDIST_CODES], // prev[3] = most recent (prevdist[-1])
    x: usize,
}

impl<E: EntropyBackend> Lz77EntropyDecoder<E> {
    fn new(ent: E) -> Self {
        Self {
            ent,
            prev: [0; REPDIST_CODES],
            x: 0,
        }
    }
}

impl<E: EntropyBackend> TorDecoder for Lz77EntropyDecoder<E> {
    fn is_literal(&mut self) -> Result<bool> {
        self.x = self.ent.decode_sym()?;
        Ok(self.x < 256)
    }

    fn getchar(&mut self) -> Result<u8> {
        Ok(self.x as u8)
    }

    fn getlen(&mut self, minlen: u32) -> Result<u32> {
        if self.x == REPCHAR {
            return Ok(1);
        }
        let lcode = self.x % LEN_CODES;
        let lbits = EXTRA_LBITS2[lcode];
        let lbase = LC2_BASE[lcode];
        let len = lbase.wrapping_add(self.ent.getbits(lbits)?);
        Ok(if len > 100 {
            if len <= 104 {
                (len - 100).wrapping_add(IMPOSSIBLE_LEN)
            } else {
                (len - 4).wrapping_add(minlen)
            }
        } else {
            len.wrapping_add(minlen)
        })
    }

    fn getdist(&mut self) -> Result<u32> {
        if self.x == REPCHAR {
            return Ok(self.prev[3]);
        }
        if self.x < 256 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("tornado invalid match symbol {}", self.x),
            });
        }
        let dslot = (self.x - 256) / LEN_CODES;
        if dslot < REPDIST_CODES {
            let dist = match dslot {
                0 => self.prev[3],
                1 => {
                    let d = self.prev[2];
                    self.prev[2] = self.prev[3];
                    self.prev[3] = d;
                    d
                }
                2 => {
                    let d = self.prev[1];
                    self.prev[1] = self.prev[2];
                    self.prev[2] = self.prev[3];
                    self.prev[3] = d;
                    d
                }
                _ => {
                    let d = self.prev[0];
                    self.prev[0] = self.prev[1];
                    self.prev[1] = self.prev[2];
                    self.prev[2] = self.prev[3];
                    self.prev[3] = d;
                    d
                }
            };
            return Ok(dist);
        }
        let dcode = dslot - REPDIST_CODES;
        if dcode >= EXTRA_DBITS.len() {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("tornado invalid distance code {dcode}"),
            });
        }
        let dbits = EXTRA_DBITS[dcode];
        let dbase = DC_BASE[dcode];
        let dist = dbase.wrapping_add(self.ent.getbits(dbits)?).wrapping_add(1);
        self.prev[0] = self.prev[1];
        self.prev[1] = self.prev[2];
        self.prev[2] = self.prev[3];
        self.prev[3] = dist;
        Ok(dist)
    }
}

// ---------------------------------------------------------------------------
// DataTables undiff helper (exact match for DataTables.cpp::undiff_table)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct TableSpan {
    row_len: usize,
    start_abs: u64,
    num_rows: usize,
    base: [u8; MAX_TABLE_ROW],
    has_base: bool,
}

fn undiff_table_slice(row_len: usize, data: &mut [u8]) {
    if row_len == 0 || data.len() < row_len * 2 {
        return;
    }
    let full = (data.len() / row_len) * row_len;
    match row_len {
        2 => {
            let mut v = u16::from_le_bytes([data[0], data[1]]);
            for chunk in data[2..full].chunks_exact_mut(2) {
                v = v.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]));
                chunk.copy_from_slice(&v.to_le_bytes());
            }
        }
        4 => {
            let mut v = u32::from_le_bytes(data[0..4].try_into().unwrap());
            for chunk in data[4..full].chunks_exact_mut(4) {
                v = v.wrapping_add(u32::from_le_bytes(chunk.try_into().unwrap()));
                chunk.copy_from_slice(&v.to_le_bytes());
            }
        }
        n => {
            let mut off = n;
            while off < full {
                let mut carry = 0u16;
                for i in 0..n {
                    let sum = data[off + i] as u16 + data[off - n + i] as u16 + carry;
                    data[off + i] = (sum & 0xFF) as u8;
                    carry = sum >> 8;
                }
                off += n;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Main Tornado LZ77 decompression loop
// ---------------------------------------------------------------------------

fn tor_decompress_loop<D: TorDecoder>(
    mut dec: D,
    minlen: u32,
    bufsize: usize,
    output: &mut dyn Write,
) -> Result<u64> {
    const FLUSH_CHUNK: usize = 256 * 1024;
    let ring_cap = bufsize.max(FLUSH_CHUNK);
    let mut ring: Vec<u8> = Vec::with_capacity(ring_cap.min(256 * 1024));
    let mut ring_pos: usize = 0;
    let mut total_written: u64 = 0;
    let mut flushed_abs: u64 = 0;
    let mut tables: Vec<TableSpan> = Vec::new();
    let mut out_tmp: Vec<u8> = Vec::new();

    let flush_pending = |ring: &[u8],
                         ring_cap: usize,
                         ring_pos: usize,
                         total_written: u64,
                         flushed_abs: &mut u64,
                         tables: &mut Vec<TableSpan>,
                         out_tmp: &mut Vec<u8>,
                         output: &mut dyn Write|
     -> Result<()> {
        let pending = (total_written - *flushed_abs) as usize;
        if pending == 0 {
            return Ok(());
        }
        out_tmp.clear();
        out_tmp.reserve(pending);
        if ring.len() < ring_cap {
            let start = (*flushed_abs) as usize;
            out_tmp.extend_from_slice(&ring[start..start + pending]);
        } else {
            let start = (ring_pos + ring_cap - pending) % ring_cap;
            let first = (ring_cap - start).min(pending);
            out_tmp.extend_from_slice(&ring[start..start + first]);
            if first < pending {
                out_tmp.extend_from_slice(&ring[..pending - first]);
            }
        }

        // Apply any Tornado DataTables undiffing strictly to `out_tmp` (leaving
        // `ring` in its diffed state for subsequent LZ matches, exact match with
        // DataTables::undiff_tables + diff_tables).
        let chunk_start = *flushed_abs;
        let chunk_end = total_written;
        let mut next_tables = Vec::new();
        for mut t in tables.drain(..) {
            let n = t.row_len;
            let t_end = t.start_abs.saturating_add((t.num_rows as u64).saturating_mul(n as u64));
            if t.start_abs >= chunk_end {
                next_tables.push(t);
                continue;
            }
            if t_end <= chunk_start {
                continue;
            }
            let rel_start = t.start_abs.saturating_sub(chunk_start) as usize;
            let avail_bytes = (t_end.min(chunk_end) - t.start_abs.max(chunk_start)) as usize;
            let rows_here = avail_bytes / n;
            if rows_here > 0 {
                if t.has_base {
                    let mut tmp = Vec::with_capacity(n + rows_here * n);
                    tmp.extend_from_slice(&t.base[..n]);
                    tmp.extend_from_slice(&out_tmp[rel_start..rel_start + rows_here * n]);
                    undiff_table_slice(n, &mut tmp);
                    out_tmp[rel_start..rel_start + rows_here * n].copy_from_slice(&tmp[n..]);
                } else {
                    undiff_table_slice(n, &mut out_tmp[rel_start..rel_start + rows_here * n]);
                }
                let last_row_off = rel_start + (rows_here - 1) * n;
                t.base[..n].copy_from_slice(&out_tmp[last_row_off..last_row_off + n]);
                t.has_base = true;
                t.start_abs += (rows_here * n) as u64;
                t.num_rows = t.num_rows.saturating_sub(rows_here);
            }
            if t.num_rows > 0 && t_end > chunk_end {
                next_tables.push(t);
            }
        }
        *tables = next_tables;

        output.write_all(out_tmp)?;
        *flushed_abs = total_written;
        Ok(())
    };

    loop {
        if dec.is_literal()? {
            let c = dec.getchar()?;
            if ring.len() < ring_cap {
                ring.push(c);
                ring_pos = ring.len() % ring_cap;
            } else {
                ring[ring_pos] = c;
                ring_pos = (ring_pos + 1) % ring_cap;
            }
            total_written += 1;
            if total_written - flushed_abs >= FLUSH_CHUNK as u64 {
                flush_pending(
                    &ring,
                    ring_cap,
                    ring_pos,
                    total_written,
                    &mut flushed_abs,
                    &mut tables,
                    &mut out_tmp,
                    output,
                )?;
            }
        } else {
            let len = dec.getlen(minlen)?;
            let dist = dec.getdist()?;

            if len < IMPOSSIBLE_LEN {
                let d = dist as usize;
                let l = len as usize;
                if d == 0 || d > ring_cap || (d as u64) > total_written || l > 2 * ring_cap {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!(
                            "tornado invalid match (len={l}, dist={d}, written={total_written}, buf={ring_cap})"
                        ),
                    });
                }
                for _ in 0..l {
                    let b = if ring.len() < ring_cap {
                        let byte = ring[ring.len() - d];
                        ring.push(byte);
                        ring_pos = ring.len() % ring_cap;
                        byte
                    } else {
                        let src_idx = (ring_pos + ring_cap - d) % ring_cap;
                        let byte = ring[src_idx];
                        ring[ring_pos] = byte;
                        ring_pos = (ring_pos + 1) % ring_cap;
                        byte
                    };
                    let _ = b;
                    total_written += 1;
                    if total_written - flushed_abs >= FLUSH_CHUNK as u64 {
                        flush_pending(
                            &ring,
                            ring_cap,
                            ring_pos,
                            total_written,
                            &mut flushed_abs,
                            &mut tables,
                            &mut out_tmp,
                            output,
                        )?;
                    }
                }
            } else if len == IMPOSSIBLE_LEN && dist == IMPOSSIBLE_DIST {
                flush_pending(
                    &ring,
                    ring_cap,
                    ring_pos,
                    total_written,
                    &mut flushed_abs,
                    &mut tables,
                    &mut out_tmp,
                    output,
                )?;
                return Ok(total_written);
            } else {
                let row_len = (len - IMPOSSIBLE_LEN) as usize;
                let num_rows = dist as usize;
                if row_len == 0
                    || row_len > MAX_TABLE_ROW
                    || num_rows.checked_mul(row_len).is_none_or(|v| v > 2 * ring_cap)
                {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!(
                            "tornado invalid data table (row_len={row_len}, num_rows={num_rows})"
                        ),
                    });
                }
                tables.push(TableSpan {
                    row_len,
                    start_abs: total_written,
                    num_rows,
                    base: [0u8; MAX_TABLE_ROW],
                    has_base: false,
                });
            }
        }
    }
}

/// Decode a FreeArc `tor` (Tornado) stream from `input` into `output`.
pub fn decode_tor_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut hdr = [0u8; 6];
    input.read_exact(&mut hdr)?;
    let encoding_method = hdr[0];
    let minlen = hdr[1] as u32;
    let bufsize = u32::from_le_bytes(hdr[2..6].try_into().unwrap()) as usize;

    if encoding_method == STORING {
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
            total += n as u64;
        }
        return Ok(total);
    }

    if bufsize == 0 || bufsize > MAX_TOR_BUFSIZE {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("tornado invalid buffer size: {bufsize}"),
        });
    }

    match encoding_method {
        BYTECODER => tor_decompress_loop(ByteDecoder::new(input), minlen, bufsize, output),
        BITCODER => tor_decompress_loop(BitDecoder::new(input), minlen, bufsize, output),
        HUFCODER => {
            let dec = Lz77EntropyDecoder::new(HufBackend::new(input));
            tor_decompress_loop(dec, minlen, bufsize, output)
        }
        ARICODER => {
            let dec = Lz77EntropyDecoder::new(AriBackend::new(input)?);
            tor_decompress_loop(dec, minlen, bufsize, output)
        }
        other => Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("tornado unknown encoding method: {other}"),
        }),
    }
}

/// Native Rust FreeArc `tor` (Tornado) codec decoder.
pub struct TorCodec;

impl CodecDecoder for TorCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "tor".to_string(),
            kind: CodecKind::Native,
            available: true,
            description: "FreeArc Tornado LZ77/Huffman/Arithmetic compressor (pure Rust)"
                .to_string(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        decode_tor_stream(input, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn decodes_tornado_bytecoder_literals_matches_and_eof() {
        // Build a valid Tornado BYTECODER stream:
        // Header: method=1 (BYTECODER), minlen=3, bufsize=65536
        // 5 items: 'A', 'B', 'C', short match (len=6 => encoded 3, dist=3 -> "ABCABC"),
        // long match EOF (IMPOSSIBLE_LEN - minlen, IMPOSSIBLE_DIST).
        let mut s = Vec::new();
        s.push(BYTECODER);
        s.push(3); // minlen
        s.extend_from_slice(&65536u32.to_le_bytes());

        // Flags word: item0=0(lit), item1=0(lit), item2=0(lit), item3=1(short), item4=3(long EOF)
        let flags: u32 = (1 << 6) | (3 << 8);
        s.extend_from_slice(&flags.to_le_bytes());
        s.extend_from_slice(b"ABC");
        // Short match: ((len - 3) << 12) | dist = (3 << 12) | 3
        let short_m: u16 = (3 << 12) | 3;
        s.extend_from_slice(&short_m.to_le_bytes());
        // Long match EOF: dist = IMPOSSIBLE_DIST (0x3FFF_FFFF), len = IMPOSSIBLE_LEN - 3
        let eof_len = IMPOSSIBLE_LEN - 3;
        let eof_dist = IMPOSSIBLE_DIST;
        s.push(255); // dist >= 2^24
        s.push((eof_dist >> 24) as u8);
        s.push(254); // len >= 254
        let lhi = eof_len >> 8;
        s.push((lhi & 0xFF) as u8);
        s.push(((lhi >> 8) & 0xFF) as u8);
        s.push(((lhi >> 16) & 0xFF) as u8);
        s.push((eof_len & 0xFF) as u8);
        s.push((eof_dist & 0xFF) as u8);
        s.push(((eof_dist >> 8) & 0xFF) as u8);
        s.push(((eof_dist >> 16) & 0xFF) as u8);

        let mut out = Vec::new();
        let n = decode_tor_stream(&mut Cursor::new(&s), &mut out).unwrap();
        assert_eq!(out, b"ABCABCABC");
        assert_eq!(n, 9);
    }

    #[test]
    fn decodes_tornado_bitcoder_and_undiff_table() {
        // Test BITCODER: emit "XY" + short match (len=4, dist=2 -> "XYXY") + EOF.
        struct BitWriter {
            buf: Vec<u8>,
            cur: u64,
            cnt: u32,
        }
        impl BitWriter {
            fn put(&mut self, val: u32, bits: u32) {
                self.cur |= (val as u64) << self.cnt;
                self.cnt += bits;
                while self.cnt >= 32 {
                    self.buf.extend_from_slice(&(self.cur as u32).to_le_bytes());
                    self.cur >>= 32;
                    self.cnt -= 32;
                }
            }
            fn finish(mut self) -> Vec<u8> {
                if self.cnt > 0 {
                    self.buf.extend_from_slice(&(self.cur as u32).to_le_bytes());
                }
                self.buf.extend_from_slice(&[0u8; 8]);
                self.buf
            }
        }

        let mut bw = BitWriter { buf: Vec::new(), cur: 0, cnt: 0 };
        // Literals 'X', 'Y'
        bw.put(b'X' as u32, 9);
        bw.put(b'Y' as u32, 9);
        // Match: minlen=3, want len=4 => lval=1 (lcode=1, lbits=0), dist=2 (dcode=0, dbits=4)
        let code_m = ((1 + 8) << 5) | 0;
        bw.put(code_m, 9);
        bw.put(2, 4);
        // EOF: len = IMPOSSIBLE_LEN => lval = IMPOSSIBLE_LEN - 3 -> lcode=7 (lbits=30, base=284)
        // dist = IMPOSSIBLE_DIST -> dcode=31 (dbits=30, base=DC_BASE[31])
        let code_eof = ((7 + 8) << 5) | 31;
        bw.put(code_eof, 9);
        bw.put((IMPOSSIBLE_LEN - 3) - LC_BASE[7], 30);
        bw.put(IMPOSSIBLE_DIST - DC_BASE[31], 30);

        let mut s = Vec::new();
        s.push(BITCODER);
        s.push(3);
        s.extend_from_slice(&65536u32.to_le_bytes());
        s.extend_from_slice(&bw.finish());

        let mut out = Vec::new();
        decode_tor_stream(&mut Cursor::new(&s), &mut out).unwrap();
        assert_eq!(out, b"XYXYXY");

        // Verify DataTables 2-byte and 4-byte undiffing
        let mut tbl2 = vec![10, 0, 5, 0, 5, 0, 5, 0];
        undiff_table_slice(2, &mut tbl2);
        assert_eq!(tbl2, vec![10, 0, 15, 0, 20, 0, 25, 0]);
    }

    #[test]
    fn rejects_corrupt_tornado_streams() {
        let mut out = Vec::new();
        // Unknown method 99
        assert!(decode_tor_stream(&mut Cursor::new(&[99, 3, 0, 0, 1, 0]), &mut out).is_err());
        // Zero buffer size
        assert!(decode_tor_stream(&mut Cursor::new(&[1, 3, 0, 0, 0, 0]), &mut out).is_err());
        // Huge buffer size (> 1 GiB)
        assert!(decode_tor_stream(&mut Cursor::new(&[1, 3, 0xFF, 0xFF, 0xFF, 0x7F]), &mut out).is_err());
    }
}
