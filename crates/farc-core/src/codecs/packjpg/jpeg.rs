//! Rebuilding the JPEG file: header segments are copied back, every SOS is followed by its
//! Huffman-coded scan, written straight into the output with byte stuffing and restart
//! markers.
//!
//! The scan encoder reproduces packJPG's recoder exactly, including its quirks: sequential
//! scans take the DC Huffman table with the *AC* table number, symbols missing from a table
//! are written as zero-length codes, run/size symbols are truncated to 8 bits, and EOB runs
//! longer than the table allows are split with EOB14 codes carrying 16383.

use super::arith::{corrupt, Res};
use super::header::{be16, byte, Frame, Segments};

/// Huffman code table for encoding: `(length << 16) | code` per symbol.
#[derive(Clone)]
struct CodeTable {
    code: [u32; 256],
    /// Longest EOB run with a code (`2^(k+1) - 1` for the largest EOBk present).
    max_eobrun: i32,
}

impl CodeTable {
    fn empty() -> Self {
        CodeTable { code: [0; 256], max_eobrun: 0 }
    }

    fn build(counts: &[u8], symbols: &[u8]) -> Self {
        let mut t = CodeTable::empty();
        let mut code: u32 = 0;
        let mut k = 0;
        for (len, &n) in counts.iter().enumerate() {
            for _ in 0..n {
                t.code[usize::from(symbols[k])] = (((len + 1) as u32) << 16) | (code & 0xFFFF);
                k += 1;
                code += 1;
            }
            code <<= 1;
        }
        for i in (0..=14).rev() {
            if t.code[i << 4] >> 16 != 0 {
                t.max_eobrun = (2 << i) - 1;
                break;
            }
        }
        t
    }
}

/// Bit sink writing entropy-coded bytes with 0xFF stuffing directly into the output.
struct BitSink<'o> {
    out: &'o mut Vec<u8>,
    acc: u64,
    bits: u32,
}

impl BitSink<'_> {
    /// Appends the low `n` (0..=32) bits of `v`.
    #[inline(always)]
    fn put(&mut self, v: u32, n: u32) {
        if n == 0 {
            return;
        }
        self.acc = (self.acc << n) | u64::from(v & (u32::MAX >> (32 - n)));
        self.bits += n;
        if self.bits >= 32 {
            self.bits -= 32;
            let word = (self.acc >> self.bits) as u32;
            if has_ff(word) {
                for b in word.to_be_bytes() {
                    self.out.push(b);
                    if b == 0xFF {
                        self.out.push(0);
                    }
                }
            } else {
                self.out.extend_from_slice(&word.to_be_bytes());
            }
        }
    }

    #[inline(always)]
    fn code(&mut self, t: &CodeTable, sym: usize) {
        let c = t.code[sym];
        self.put(c & 0xFFFF, c >> 16);
    }

    /// Writes a code followed by `n` extra bits in one go.
    #[inline(always)]
    fn code_bits(&mut self, t: &CodeTable, sym: usize, v: u32, n: u32) {
        let c = t.code[sym];
        let len = c >> 16;
        if len + n <= 32 && n > 0 {
            let extra = v & (u32::MAX >> (32 - n));
            self.put(((c & 0xFFFF) << n) | extra, len + n);
        } else {
            self.put(c & 0xFFFF, len);
            self.put(v, n);
        }
    }

    /// Flushes whole bytes, then pads the last partial byte with `pad` bits.
    fn align(&mut self, pad: u32) {
        let fill = (8 - self.bits % 8) % 8;
        if fill > 0 {
            self.put(if pad & 1 != 0 { (1 << fill) - 1 } else { 0 }, fill);
        }
        while self.bits >= 8 {
            self.bits -= 8;
            let b = (self.acc >> self.bits) as u8;
            self.out.push(b);
            if b == 0xFF {
                self.out.push(0);
            }
        }
    }
}

#[cfg(test)]
#[test]
fn nonzero_mask_matches() {
    let mut x: u32 = 12345;
    for _ in 0..2000 {
        let mut c = [0i16; 64];
        for v in c.iter_mut() {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            *v = if x % 3 == 0 { (x >> 8) as i16 } else { 0 };
        }
        c[(x % 64) as usize] = i16::MIN;
        let want = c.iter().enumerate().fold(0u64, |m, (k, &v)| m | (u64::from(v != 0) << k));
        assert_eq!(nonzero_mask(&c), want);
    }
}

#[inline(always)]
fn has_ff(w: u32) -> bool {
    let x = !w;
    (x.wrapping_sub(0x0101_0101) & !x & 0x8080_8080) != 0
}

#[inline(always)]
fn bit_length(v: i32) -> u32 {
    32 - v.unsigned_abs().leading_zeros()
}

/// Magnitude category and extra bits of a coefficient value (JPEG "SSSS" + bits).
#[inline(always)]
fn category(v: i32) -> (u32, u32) {
    let s = bit_length(v);
    (s, (v - i32::from(v < 0)) as u32)
}

struct ScanParams {
    comps: Vec<usize>,
    from: usize,
    to: usize,
    high: i32,
    low: i32,
}

pub(super) struct Writer<'a> {
    pub frame: &'a mut Frame,
    /// Coefficients per component as 64 zig-zag planes of `blocks` entries each.
    pub planes: &'a [Vec<i16>],
    pub pad: u32,
    pub restart_errors: Option<&'a [u8]>,
}

impl Writer<'_> {
    /// Writes the complete JPEG (SOI .. EOI + trailing garbage) to `out`.
    pub(super) fn write(&mut self, hdr: &[u8], garbage: &[u8], out: &mut Vec<u8>) -> Res<()> {
        let mut tables: [[CodeTable; 4]; 2] = std::array::from_fn(|_| std::array::from_fn(|_| CodeTable::empty()));
        let mut restart_interval = 0i32;
        let mut scan_comps = [0usize; 4];
        let mut scan_index = 0usize;
        out.extend_from_slice(&[0xFF, 0xD8]);
        for seg in Segments::new(hdr) {
            let (marker, start, end) = seg?;
            let Some(bytes) = hdr.get(start..end) else { return corrupt("corrupt header data") };
            out.extend_from_slice(bytes);
            let p = start + 4;
            match marker {
                0xC4 => {
                    let mut p = p;
                    while p < end {
                        let b = byte(hdr, p)?;
                        let (class, id) = (usize::from(b >> 4), usize::from(b & 15));
                        if class >= 2 || id >= 4 {
                            break;
                        }
                        let counts = hdr.get(p + 1..p + 17).ok_or("packJPG: corrupt header data")?;
                        let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                        if p + 17 + total > end {
                            return corrupt("size mismatch in dht marker");
                        }
                        let symbols = hdr.get(p + 17..p + 17 + total).ok_or("packJPG: corrupt header data")?;
                        tables[class][id] = CodeTable::build(counts, symbols);
                        p += 17 + total;
                    }
                    if p != end {
                        return corrupt("size mismatch in dht marker");
                    }
                }
                0xDD => restart_interval = be16(hdr, p)?,
                0xDA => {
                    let n = usize::from(byte(hdr, p)?);
                    if n > self.frame.comps.len() {
                        return corrupt("too many components in scan");
                    }
                    let mut q = p + 1;
                    for slot in scan_comps.iter_mut().take(n) {
                        let id = byte(hdr, q)?;
                        let Some(ci) = self.frame.comps.iter().position(|c| c.id == id) else {
                            return corrupt("component id mismatch in start-of-scan");
                        };
                        *slot = ci;
                        let t = byte(hdr, q + 1)?;
                        let c = &mut self.frame.comps[ci];
                        c.dc_table = i32::from(t >> 4);
                        c.ac_table = i32::from(t & 15);
                        if c.dc_table >= 4 || c.ac_table >= 4 {
                            return corrupt("huffman table number mismatch");
                        }
                        q += 2;
                    }
                    let from = usize::from(byte(hdr, q)?);
                    let to = usize::from(byte(hdr, q + 1)?);
                    let a = byte(hdr, q + 2)?;
                    let (high, low) = (i32::from(a >> 4), i32::from(a & 15));
                    if from > to || to > 63 {
                        return corrupt("spectral selection parameter out of range");
                    }
                    if high >= 12 || low >= 12 {
                        return corrupt("successive approximation parameter out of range");
                    }
                    // A scan without components keeps the previous scan's first component.
                    let comps: Vec<usize> = scan_comps[..n.max(1)].to_vec();
                    for &ci in &comps {
                        let c = &self.frame.comps[ci];
                        if !(0..4).contains(&c.dc_table) || !(0..4).contains(&c.ac_table) {
                            return corrupt("huffman table number mismatch");
                        }
                    }
                    let params = ScanParams { comps, from, to, high, low };
                    let mut sink = BitSink { out: &mut *out, acc: 0, bits: 0 };
                    let restarts = self.encode_scan(&mut sink, &tables, &params, n > 1, restart_interval)?;
                    sink.align(self.pad);
                    let mut marker_no = restarts;
                    if let Some(errs) = self.restart_errors {
                        let Some(&extra) = errs.get(scan_index) else { return corrupt("corrupt restart error data") };
                        for _ in 0..extra {
                            out.extend_from_slice(&[0xFF, 0xD0 + (marker_no % 8) as u8]);
                            marker_no += 1;
                        }
                    }
                    scan_index += 1;
                }
                _ => {}
            }
        }
        out.extend_from_slice(&[0xFF, 0xD9]);
        out.extend_from_slice(garbage);
        Ok(())
    }

    /// Encodes one scan; returns the number of restart markers written.
    fn encode_scan(
        &self,
        sink: &mut BitSink,
        tables: &[[CodeTable; 4]; 2],
        p: &ScanParams,
        interleaved: bool,
        restart_interval: i32,
    ) -> Res<u32> {
        let frame = &*self.frame;
        let comps = &frame.comps;
        let mut markers = 0u32;
        let mut last_dc = [0i32; 4];
        let mut eobrun = 0i32;
        let mut corrections: Vec<u8> = Vec::new();
        let kind = if !frame.progressive {
            Kind::Sequential
        } else if interleaved || p.to == 0 {
            if p.high == 0 { Kind::DcFirst } else { Kind::DcRefine }
        } else if p.high == 0 {
            Kind::AcFirst
        } else {
            Kind::AcRefine
        };
        let first = p.comps[0];
        let ac_t = &tables[1][comps[first].ac_table as usize];
        let restart = |sink: &mut BitSink, last_dc: &mut [i32; 4], eobrun: &mut i32, corrections: &mut Vec<u8>, markers: &mut u32| -> Res<()> {
            if matches!(kind, Kind::AcFirst | Kind::AcRefine) {
                encode_eobrun(sink, ac_t, eobrun)?;
                if matches!(kind, Kind::AcRefine) {
                    flush_corrections(sink, corrections);
                }
            }
            sink.align(self.pad);
            sink.out.extend_from_slice(&[0xFF, 0xD0 + (*markers % 8) as u8]);
            *markers += 1;
            *last_dc = [0; 4];
            Ok(())
        };
        let mut block = [0i16; 64];
        let bands = match kind {
            Kind::Sequential => (0, 63),
            Kind::DcFirst | Kind::DcRefine => (0, 0),
            Kind::AcFirst | Kind::AcRefine => (p.from, p.to),
        };
        let mut caches: Vec<BlockCache> = self.planes.iter().map(|pl| BlockCache::new(pl, bands)).collect();
        // MCUs left until the next restart marker.
        let mut until_restart = restart_interval;
        if interleaved {
            let mcus = i64::from(frame.mcu_w) * i64::from(frame.mcu_h);
            let mcu_w = i64::from(frame.mcu_w.max(1));
            let mut mcu = 0i64;
            loop {
                let (my, mx) = ((mcu / mcu_w) as usize, (mcu % mcu_w) as usize);
                for &ci in &p.comps {
                    let c = &comps[ci];
                    let (hs, vs) = (c.hs as usize, c.vs as usize);
                    for sub in 0..hs * vs {
                        let b = (my * vs + sub / hs) * c.bw + mx * hs + sub % hs;
                        let coef = caches[ci].block(b)?;
                        self.encode_unit(sink, tables, kind, p, ci, coef, &mut last_dc, &mut eobrun, &mut corrections, &mut block)?;
                    }
                }
                mcu += 1;
                if mcu >= mcus {
                    break;
                }
                if restart_interval > 0 {
                    until_restart -= 1;
                    if until_restart == 0 {
                        restart(sink, &mut last_dc, &mut eobrun, &mut corrections, &mut markers)?;
                        until_restart = restart_interval;
                    }
                }
            }
        } else {
            // Blocks of one component in raster order, restricted to the visible area.
            let c = &comps[first];
            let (bw, bh) = (c.bw as i64, c.bh as i64);
            let n = bw * bh;
            let (vw, vh) = (i64::from(c.vis_w), i64::from(c.vis_h));
            let mut b: i64 = 0;
            loop {
                if b < 0 || b >= n {
                    return corrupt("encode error: block position out of range");
                }
                let coef = caches[first].block(b as usize)?;
                self.encode_unit(sink, tables, kind, p, first, coef, &mut last_dc, &mut eobrun, &mut corrections, &mut block)?;
                b += 1;
                if bw != vw && b % bw == vw {
                    b += bw - vw;
                }
                if bh != vh && b / bw == vh {
                    b = n;
                }
                if b >= n {
                    break;
                }
                if restart_interval > 0 {
                    until_restart -= 1;
                    if until_restart == 0 {
                        restart(sink, &mut last_dc, &mut eobrun, &mut corrections, &mut markers)?;
                        until_restart = restart_interval;
                    }
                }
            }
        }
        if matches!(kind, Kind::AcFirst | Kind::AcRefine) {
            encode_eobrun(sink, ac_t, &mut eobrun)?;
            if matches!(kind, Kind::AcRefine) {
                flush_corrections(sink, &mut corrections);
            }
        }
        Ok(markers)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn encode_unit(
        &self,
        sink: &mut BitSink,
        tables: &[[CodeTable; 4]; 2],
        kind: Kind,
        p: &ScanParams,
        ci: usize,
        coef: &[i16],
        last_dc: &mut [i32; 4],
        eobrun: &mut i32,
        corrections: &mut Vec<u8>,
        block: &mut [i16; 64],
    ) -> Res<()> {
        let c = &self.frame.comps[ci];
        let at = |z: usize| coef[z];
        match kind {
            Kind::Sequential => {
                let t = c.ac_table as usize;
                encode_sequential(sink, &tables[0][t], &tables[1][t], coef, &mut last_dc[ci]);
            }
            Kind::DcFirst => {
                let v = i32::from(at(0)) >> p.low;
                let diff = i32::from((v - last_dc[ci]) as i16);
                last_dc[ci] = v;
                let (s, bits) = category(diff);
                sink.code_bits(&tables[0][c.dc_table as usize], s as usize, bits, s);
            }
            Kind::DcRefine => sink.put(((i32::from(at(0)) >> p.low) & 1) as u32, 1),
            Kind::AcFirst | Kind::AcRefine => {
                for k in p.from..=p.to {
                    let v = i32::from(at(k));
                    // Division by 2^low rounding towards zero.
                    block[k] = (if v < 0 { -((-v) >> p.low) } else { v >> p.low }) as i16;
                }
                let t = &tables[1][c.ac_table as usize];
                if matches!(kind, Kind::AcFirst) {
                    encode_ac_first(sink, t, &block[..], p.from, p.to, eobrun)?;
                } else {
                    encode_ac_refine(sink, t, &block[..], p.from, p.to, eobrun, corrections)?;
                }
            }
        }
        Ok(())
    }
}

/// Blocks of a few recently used tiles of `TILE` consecutive blocks, converted from the
/// zig-zag planes to block order (only the bands the current scan needs). Reading 64 planes
/// per block directly would touch 64 pages per block.
struct BlockCache<'p> {
    planes: &'p [i16],
    n: usize,
    bands: (usize, usize),
    tags: [usize; CACHE_SLOTS],
    last_use: [u64; CACHE_SLOTS],
    clock: u64,
    data: Vec<i16>,
}

const TILE: usize = 64;
const CACHE_SLOTS: usize = 4;

impl<'p> BlockCache<'p> {
    fn new(planes: &'p [i16], bands: (usize, usize)) -> Self {
        BlockCache {
            planes,
            n: planes.len() / 64,
            bands,
            tags: [usize::MAX; CACHE_SLOTS],
            last_use: [0; CACHE_SLOTS],
            clock: 0,
            data: Vec::new(),
        }
    }

    /// The 64 coefficients of block `b` (bands outside the scan's range are unspecified).
    #[inline(always)]
    fn block(&mut self, b: usize) -> Res<&[i16]> {
        if b >= self.n {
            return corrupt("encode error: block position out of range");
        }
        let tile = b / TILE;
        self.clock += 1;
        let slot = match self.tags.iter().position(|&t| t == tile) {
            Some(s) => s,
            None => self.fill(tile),
        };
        self.last_use[slot] = self.clock;
        let off = (slot * TILE + b % TILE) * 64;
        Ok(&self.data[off..off + 64])
    }

    #[inline(never)]
    fn fill(&mut self, tile: usize) -> usize {
        if self.data.is_empty() {
            self.data = vec![0; CACHE_SLOTS * TILE * 64];
        }
        let slot = (0..CACHE_SLOTS).min_by_key(|&s| self.last_use[s]).unwrap_or(0);
        let start = tile * TILE;
        let end = (start + TILE).min(self.n);
        let dst = &mut self.data[slot * TILE * 64..(slot + 1) * TILE * 64];
        for z in self.bands.0..=self.bands.1 {
            let src = &self.planes[z * self.n + start..z * self.n + end];
            for (j, &v) in src.iter().enumerate() {
                dst[j * 64 + z] = v;
            }
        }
        self.tags[slot] = tile;
        slot
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Sequential,
    DcFirst,
    DcRefine,
    AcFirst,
    AcRefine,
}

#[inline(always)]
fn encode_sequential(sink: &mut BitSink, dc: &CodeTable, ac: &CodeTable, coef: &[i16], last_dc: &mut i32) {
    let diff = i32::from((i32::from(coef[0]) - *last_dc) as i16);
    *last_dc = i32::from(coef[0]);
    let (s, bits) = category(diff);
    sink.code_bits(dc, s as usize, bits, s);
    // Bitmask of non-zero AC coefficients, walked with trailing_zeros.
    let mut nz = nonzero_mask(coef) & !1;
    let mut prev = 0u32;
    while nz != 0 {
        let k = nz.trailing_zeros();
        nz &= nz - 1;
        let mut run = k - prev - 1;
        while run >= 16 {
            sink.code(ac, 0xF0);
            run -= 16;
        }
        let (s, bits) = category(i32::from(coef[k as usize]));
        sink.code_bits(ac, (((run << 4) + s) & 0xFF) as usize, bits, s);
        prev = k;
    }
    if prev < 63 {
        sink.code(ac, 0x00);
    }
}

/// Bit k set iff `coef[k] != 0` (four coefficients per step, branch-free).
#[inline(always)]
fn nonzero_mask(coef: &[i16]) -> u64 {
    const LOW: u64 = 0x7FFF_7FFF_7FFF_7FFF;
    const HIGH: u64 = 0x8000_8000_8000_8000;
    // Moves bit 16 * i to bit 60 + i (no carries between the partial products).
    const GATHER: u64 = (1 << 60) | (1 << 45) | (1 << 30) | (1 << 15);
    let mut mask = 0u64;
    for (i, q) in coef.chunks_exact(4).enumerate().take(16) {
        let x = (q[0] as u16 as u64) | (q[1] as u16 as u64) << 16 | (q[2] as u16 as u64) << 32 | (q[3] as u16 as u64) << 48;
        let lanes = (((x & LOW) + LOW) | x) & HIGH;
        mask |= ((lanes >> 15).wrapping_mul(GATHER) >> 60) << (4 * i);
    }
    mask
}

fn encode_eobrun(sink: &mut BitSink, t: &CodeTable, eobrun: &mut i32) -> Res<()> {
    if *eobrun > 0 {
        if t.max_eobrun == 0 {
            return corrupt("encode error: no eobrun codes in huffman table");
        }
        while *eobrun > t.max_eobrun {
            sink.code_bits(t, 0xE0, 32767 - (1 << 14), 14);
            *eobrun -= t.max_eobrun;
        }
        let s = bit_length(*eobrun) - 1;
        sink.code_bits(t, ((s << 4) & 0xFF) as usize, (*eobrun - (1 << s)) as u32, s);
        *eobrun = 0;
    }
    Ok(())
}

fn flush_corrections(sink: &mut BitSink, corrections: &mut Vec<u8>) {
    for &b in corrections.iter() {
        sink.put(u32::from(b), 1);
    }
    corrections.clear();
}

fn encode_ac_first(sink: &mut BitSink, t: &CodeTable, block: &[i16], from: usize, to: usize, eobrun: &mut i32) -> Res<()> {
    let mut run = 0u32;
    for &v in &block[from..=to] {
        if v == 0 {
            run += 1;
            continue;
        }
        encode_eobrun(sink, t, eobrun)?;
        while run >= 16 {
            sink.code(t, 0xF0);
            run -= 16;
        }
        let (s, bits) = category(i32::from(v));
        sink.code_bits(t, (((run << 4) + s) & 0xFF) as usize, bits, s);
        run = 0;
    }
    if run > 0 {
        *eobrun += 1;
        if *eobrun == t.max_eobrun {
            encode_eobrun(sink, t, eobrun)?;
        }
    }
    Ok(())
}

fn encode_ac_refine(
    sink: &mut BitSink,
    t: &CodeTable,
    block: &[i16],
    from: usize,
    to: usize,
    eobrun: &mut i32,
    corrections: &mut Vec<u8>,
) -> Res<()> {
    // One past the last coefficient that becomes non-zero in this scan.
    let eob = (from..=to).rev().find(|&k| block[k] == 1 || block[k] == -1).map_or(from, |k| k + 1);
    if eob > from && *eobrun > 0 {
        encode_eobrun(sink, t, eobrun)?;
        flush_corrections(sink, corrections);
    }
    let mut run = 0u32;
    for &v in &block[from..eob] {
        if v == 0 {
            run += 1;
            if run == 16 {
                sink.code(t, 0xF0);
                flush_corrections(sink, corrections);
                run = 0;
            }
        } else if v == 1 || v == -1 {
            sink.code_bits(t, ((run << 4) + 1) as usize & 0xFF, u32::from(v > 0), 1);
            flush_corrections(sink, corrections);
            run = 0;
        } else {
            corrections.push((v & 1) as u8);
        }
    }
    for &v in &block[eob..=to] {
        if v != 0 {
            corrections.push((v & 1) as u8);
        }
    }
    if eob <= to {
        *eobrun += 1;
        if *eobrun == t.max_eobrun {
            encode_eobrun(sink, t, eobrun)?;
            flush_corrections(sink, corrections);
        }
    }
    Ok(())
}
