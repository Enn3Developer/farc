//! Pure-Rust VCDIFF decoder (RFC 3284) with the xdelta3 extensions: per-window Adler-32
//! (`VCD_ADLER32`), the application header (`VCD_APPHEADER`, which names the source file)
//! and the LZMA, DJW and FGK secondary compressors of the data/instruction/address sections.
//!
//! Only the default code table is supported (xdelta3 never emits a custom one).

use std::io::Write;

use crate::error::{FarcError, Result};

pub const VCDIFF_MAGIC: [u8; 3] = [0xD6, 0xC3, 0xC4];

const VCD_DECOMPRESS: u8 = 0x01;
const VCD_CODETABLE: u8 = 0x02;
const VCD_APPHEADER: u8 = 0x04;
const VCD_SOURCE: u8 = 0x01;
const VCD_TARGET: u8 = 0x02;
const VCD_ADLER32: u8 = 0x04;
const VCD_DATACOMP: u8 = 0x01;
const VCD_INSTCOMP: u8 = 0x02;
const VCD_ADDRCOMP: u8 = 0x04;
const SECONDARY_DJW: u8 = 1;
const SECONDARY_LZMA: u8 = 2;
const SECONDARY_FGK: u8 = 16;

const NOOP: u8 = 0;
const ADD: u8 = 1;
const RUN: u8 = 2;
const COPY: u8 = 3;
const S_NEAR: usize = 4;
const S_SAME: usize = 3;
/// Defensive cap on a single target window.
const MAX_WINDOW: u64 = 1 << 31;

fn corrupt(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("vcdiff: {}", reason.into()),
    }
}

#[derive(Clone, Copy, Default)]
struct Inst {
    kind: u8,
    size: u8,
    mode: u8,
}

/// RFC 3284 section 5.6 default code table: `(first, second)` per opcode.
fn default_code_table() -> [(Inst, Inst); 256] {
    let mut t = [(Inst::default(), Inst::default()); 256];
    let mut i = 0usize;
    t[i].0 = Inst { kind: RUN, size: 0, mode: 0 };
    i += 1;
    for size in 0..=17u8 {
        t[i].0 = Inst { kind: ADD, size, mode: 0 };
        i += 1;
    }
    for mode in 0..9u8 {
        t[i].0 = Inst { kind: COPY, size: 0, mode };
        i += 1;
        for size in 4..=18u8 {
            t[i].0 = Inst { kind: COPY, size, mode };
            i += 1;
        }
    }
    for mode in 0..6u8 {
        for add in 1..=4u8 {
            for copy in 4..=6u8 {
                t[i] = (Inst { kind: ADD, size: add, mode: 0 }, Inst { kind: COPY, size: copy, mode });
                i += 1;
            }
        }
    }
    for mode in 6..9u8 {
        for add in 1..=4u8 {
            t[i] = (Inst { kind: ADD, size: add, mode: 0 }, Inst { kind: COPY, size: 4, mode });
            i += 1;
        }
    }
    for mode in 0..9u8 {
        t[i] = (Inst { kind: COPY, size: 4, mode }, Inst { kind: ADD, size: 1, mode: 0 });
        i += 1;
    }
    debug_assert_eq!(i, 256);
    t
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn byte(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or_else(|| corrupt("truncated input"))?;
        self.pos += 1;
        Ok(b)
    }

    fn varint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for _ in 0..10 {
            let b = self.byte()?;
            if v >> 57 != 0 {
                return Err(corrupt("integer overflow"));
            }
            v = (v << 7) | (b & 0x7f) as u64;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(corrupt("integer too long"))
    }

    fn take(&mut self, n: u64) -> Result<&'a [u8]> {
        let n = usize::try_from(n).map_err(|_| corrupt("length overflow"))?;
        let s = self.data.get(self.pos..self.pos.checked_add(n).ok_or_else(|| corrupt("length overflow"))?)
            .ok_or_else(|| corrupt("truncated section"))?;
        self.pos += n;
        Ok(s)
    }

    fn done(&self) -> bool {
        self.pos == self.data.len()
    }
}

/// Facts about a VCDIFF delta needed to pick its source.
#[derive(Debug, Clone, Default)]
pub struct VcdiffInfo {
    /// Smallest source size that covers every `VCD_SOURCE` segment.
    pub source_extent: u64,
    /// Total target size.
    pub target_size: u64,
    /// Every window carries an Adler-32 of its target bytes.
    pub checksummed: bool,
    /// Source file name from an xdelta3 application header, if any.
    pub source_name: Option<String>,
}

struct Header {
    secondary: Option<u8>,
    app_header: Option<Vec<u8>>,
}

fn read_header(c: &mut Cursor<'_>) -> Result<Header> {
    let magic = c.take(4)?;
    if magic[..3] != VCDIFF_MAGIC {
        return Err(corrupt("missing VCDIFF signature"));
    }
    let ind = c.byte()?;
    if ind & !(VCD_DECOMPRESS | VCD_CODETABLE | VCD_APPHEADER) != 0 {
        return Err(corrupt("unknown header indicator bits"));
    }
    let secondary = if ind & VCD_DECOMPRESS != 0 { Some(c.byte()?) } else { None };
    if ind & VCD_CODETABLE != 0 {
        return Err(FarcError::UnsupportedCodec("vcdiff custom code table".to_string()));
    }
    let app_header = if ind & VCD_APPHEADER != 0 {
        let n = c.varint()?;
        Some(c.take(n)?.to_vec())
    } else {
        None
    };
    Ok(Header { secondary, app_header })
}

/// xdelta3 app header: `target/compression/source/compression/`.
fn source_name(app: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(app).ok()?;
    let parts: Vec<&str> = text.split('/').collect();
    let name = parts.get(2)?.trim();
    (!name.is_empty()).then(|| name.to_string())
}

struct Window<'a> {
    indicator: u8,
    seg_len: u64,
    seg_pos: u64,
    target_len: u64,
    delta_ind: u8,
    adler: Option<u32>,
    data: &'a [u8],
    inst: &'a [u8],
    addr: &'a [u8],
}

fn read_window<'a>(c: &mut Cursor<'a>) -> Result<Window<'a>> {
    let indicator = c.byte()?;
    if indicator & !(VCD_SOURCE | VCD_TARGET | VCD_ADLER32) != 0 || indicator & 3 == 3 {
        return Err(corrupt("invalid window indicator"));
    }
    let (seg_len, seg_pos) = if indicator & (VCD_SOURCE | VCD_TARGET) != 0 {
        (c.varint()?, c.varint()?)
    } else {
        (0, 0)
    };
    let enc_len = c.varint()?;
    let enc_start = c.pos;
    let target_len = c.varint()?;
    if target_len > MAX_WINDOW {
        return Err(corrupt("window too large"));
    }
    let delta_ind = c.byte()?;
    let (data_len, inst_len, addr_len) = (c.varint()?, c.varint()?, c.varint()?);
    let adler = if indicator & VCD_ADLER32 != 0 {
        Some(u32::from_be_bytes(c.take(4)?.try_into().unwrap()))
    } else {
        None
    };
    let data = c.take(data_len)?;
    let inst = c.take(inst_len)?;
    let addr = c.take(addr_len)?;
    if (c.pos - enc_start) as u64 != enc_len {
        return Err(corrupt("delta encoding length mismatch"));
    }
    Ok(Window { indicator, seg_len, seg_pos, target_len, delta_ind, adler, data, inst, addr })
}

/// Scan headers only (no decoding) to learn what source the delta needs.
pub fn inspect_vcdiff(delta: &[u8]) -> Result<VcdiffInfo> {
    let mut c = Cursor::new(delta);
    let hdr = read_header(&mut c)?;
    let mut info = VcdiffInfo {
        checksummed: true,
        source_name: hdr.app_header.as_deref().and_then(source_name),
        ..Default::default()
    };
    let mut windows = 0usize;
    while !c.done() {
        let w = read_window(&mut c)?;
        if w.indicator & VCD_SOURCE != 0 {
            let end = w.seg_pos.checked_add(w.seg_len).ok_or_else(|| corrupt("segment overflow"))?;
            info.source_extent = info.source_extent.max(end);
        }
        info.target_size += w.target_len;
        info.checksummed &= w.adler.is_some();
        windows += 1;
    }
    info.checksummed &= windows > 0;
    Ok(info)
}

/// Decode every secondary-compressed section of the delta up front.
///
/// xdelta3 keeps **one** encoder per section kind (data / instructions / addresses) for the
/// whole delta: an xz stream (LZMA2, no check) that is `LZMA_SYNC_FLUSH`ed at the end of each
/// window, so only the first window's section carries the xz headers. Each section starts
/// with the varint size of its decoded bytes. We concatenate the compressed pieces per kind,
/// decode them as one LZMA2 stream and split the output by those sizes.
fn decode_secondary_sections(id: Option<u8>, windows: &[Window<'_>]) -> Result<Vec<[Option<Vec<u8>>; 3]>> {
    let flags = [VCD_DATACOMP, VCD_INSTCOMP, VCD_ADDRCOMP];
    let mut out: Vec<[Option<Vec<u8>>; 3]> = (0..windows.len()).map(|_| [None, None, None]).collect();
    if windows.iter().all(|w| w.delta_ind & (VCD_DATACOMP | VCD_INSTCOMP | VCD_ADDRCOMP) == 0) {
        return Ok(out);
    }
    match id {
        Some(SECONDARY_LZMA) => {}
        Some(SECONDARY_DJW) | Some(SECONDARY_FGK) => {
            // DJW sections are independent; FGK keeps one adaptive tree per section kind.
            for (kind, &flag) in flags.iter().enumerate() {
                let mut fgk = super::xd3_secondary::Fgk::new();
                for (wi, w) in windows.iter().enumerate() {
                    if w.delta_ind & flag == 0 {
                        continue;
                    }
                    let section = [w.data, w.inst, w.addr][kind];
                    let mut c = Cursor::new(section);
                    let size = c.varint()?;
                    if size == 0 || size > MAX_WINDOW * 2 {
                        return Err(corrupt("invalid secondary section size"));
                    }
                    let body = &section[c.pos..];
                    out[wi][kind] = Some(if id == Some(SECONDARY_DJW) {
                        super::xd3_secondary::djw_decode(body, size as usize)?
                    } else {
                        fgk.decode(body, size as usize)?
                    });
                }
            }
            return Ok(out);
        }
        Some(other) => return Err(FarcError::UnsupportedCodec(format!("vcdiff secondary compressor {other}"))),
        None => return Err(corrupt("compressed section without a secondary compressor")),
    }
    for (kind, &flag) in flags.iter().enumerate() {
        let mut stream = Vec::new();
        let mut sizes = Vec::new();
        for (wi, w) in windows.iter().enumerate() {
            if w.delta_ind & flag == 0 {
                continue;
            }
            let section = [w.data, w.inst, w.addr][kind];
            let mut c = Cursor::new(section);
            let size = c.varint()?;
            if size == 0 || size > MAX_WINDOW * 2 {
                return Err(corrupt("invalid secondary section size"));
            }
            stream.extend_from_slice(&section[c.pos..]);
            sizes.push((wi, size as usize));
        }
        if sizes.is_empty() {
            continue;
        }
        let decoded = decode_xz_lzma2_prefix(&stream, sizes.iter().map(|s| s.1).sum())?;
        let mut at = 0usize;
        for (wi, size) in sizes {
            out[wi][kind] = Some(decoded[at..at + size].to_vec());
            at += size;
        }
    }
    Ok(out)
}

/// Decode an unterminated xz stream (stream header, one block header, LZMA2 chunks) into
/// exactly `expected` bytes.
fn decode_xz_lzma2_prefix(stream: &[u8], expected: usize) -> Result<Vec<u8>> {
    if stream.len() < 13 || &stream[..6] != b"\xFD7zXZ\0" {
        return Err(corrupt("lzma secondary: missing xz stream header"));
    }
    let block = &stream[12..];
    let header_len = (block[0] as usize + 1) * 4;
    if block[0] == 0 || block.len() < header_len {
        return Err(corrupt("lzma secondary: bad xz block header"));
    }
    let mut chunks = block[header_len..].to_vec();
    chunks.push(0); // LZMA2 end-of-stream control byte (the encoder never finished)
    let mut out = Vec::with_capacity(expected);
    lzma_rs::lzma2_decompress(&mut std::io::Cursor::new(&chunks), &mut out)
        .map_err(|e| corrupt(format!("lzma secondary: {e}")))?;
    if out.len() != expected {
        return Err(corrupt(format!("lzma secondary decoded {} bytes, expected {expected}", out.len())));
    }
    Ok(out)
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

struct AddrCache {
    near: [u64; S_NEAR],
    next: usize,
    same: [u64; S_SAME * 256],
}

impl AddrCache {
    fn new() -> Self {
        Self { near: [0; S_NEAR], next: 0, same: [0; S_SAME * 256] }
    }

    fn decode(&mut self, here: u64, mode: u8, addr: &mut Cursor<'_>) -> Result<u64> {
        let mode = mode as usize;
        let a = match mode {
            0 => addr.varint()?,
            1 => here.checked_sub(addr.varint()?).ok_or_else(|| corrupt("HERE address underflow"))?,
            m if m < 2 + S_NEAR => self.near[m - 2].checked_add(addr.varint()?).ok_or_else(|| corrupt("NEAR address overflow"))?,
            m if m < 2 + S_NEAR + S_SAME => self.same[(m - 2 - S_NEAR) * 256 + addr.byte()? as usize],
            _ => return Err(corrupt("invalid address mode")),
        };
        if a >= here {
            return Err(corrupt("COPY address beyond current position"));
        }
        self.near[self.next] = a;
        self.next = (self.next + 1) % S_NEAR;
        self.same[(a % (S_SAME as u64 * 256)) as usize] = a;
        Ok(a)
    }
}

/// Apply a VCDIFF delta to `source`, writing the target to `out`. Returns the target size.
pub fn apply_vcdiff(source: &[u8], delta: &[u8], out: &mut dyn Write) -> Result<u64> {
    let table = default_code_table();
    // Keep the decoded target only if some window copies from it (`VCD_TARGET`).
    let keep_target = {
        let mut c = Cursor::new(delta);
        read_header(&mut c)?;
        let mut any = false;
        while !c.done() {
            any |= read_window(&mut c)?.indicator & VCD_TARGET != 0;
        }
        any
    };
    let mut c = Cursor::new(delta);
    let hdr = read_header(&mut c)?;
    let mut windows = Vec::new();
    while !c.done() {
        windows.push(read_window(&mut c)?);
    }
    let mut secondary = decode_secondary_sections(hdr.secondary, &windows)?;
    let mut target: Vec<u8> = Vec::new();
    let mut total = 0u64;

    for (wi, w) in windows.iter().enumerate() {
        let range = |len: usize| -> Result<std::ops::Range<usize>> {
            let s = usize::try_from(w.seg_pos).map_err(|_| corrupt("segment overflow"))?;
            let e = w.seg_pos.checked_add(w.seg_len).and_then(|e| usize::try_from(e).ok()).ok_or_else(|| corrupt("segment overflow"))?;
            if e > len {
                return Err(corrupt("segment beyond the available data"));
            }
            Ok(s..e)
        };
        let seg: &[u8] = if w.indicator & VCD_SOURCE != 0 {
            &source[range(source.len())?]
        } else if w.indicator & VCD_TARGET != 0 {
            &target[range(target.len())?]
        } else {
            &[]
        };
        let seg = seg.to_vec();
        let owned = std::mem::take(&mut secondary[wi]);
        let mut data = Cursor::new(owned[0].as_deref().unwrap_or(w.data));
        let mut inst = Cursor::new(owned[1].as_deref().unwrap_or(w.inst));
        let mut addr = Cursor::new(owned[2].as_deref().unwrap_or(w.addr));

        let seg_len = seg.len() as u64;
        let mut win: Vec<u8> = Vec::with_capacity(w.target_len as usize);
        let mut cache = AddrCache::new();
        while !inst.done() {
            let (a, b) = table[inst.byte()? as usize];
            for op in [a, b] {
                if op.kind == NOOP {
                    continue;
                }
                let size = if op.size == 0 { inst.varint()? } else { op.size as u64 };
                if win.len() as u64 + size > w.target_len {
                    return Err(corrupt("instruction overflows the target window"));
                }
                match op.kind {
                    ADD => win.extend_from_slice(data.take(size)?),
                    RUN => {
                        let b = data.byte()?;
                        win.resize(win.len() + size as usize, b);
                    }
                    _ => {
                        let here = seg_len + win.len() as u64;
                        let a = cache.decode(here, op.mode, &mut addr)?;
                        let size = size as usize;
                        if a + size as u64 <= seg_len {
                            win.extend_from_slice(&seg[a as usize..a as usize + size]);
                        } else {
                            for a in (a..).take(size) {
                                let byte = if a < seg_len { seg[a as usize] } else { win[(a - seg_len) as usize] };
                                win.push(byte);
                            }
                        }
                    }
                }
            }
        }
        if win.len() as u64 != w.target_len || !data.done() || !addr.done() {
            return Err(corrupt("window did not decode to its declared size"));
        }
        if let Some(expected) = w.adler
            && adler32(&win) != expected
        {
            return Err(corrupt("Adler-32 mismatch (wrong source file?)"));
        }
        out.write_all(&win)?;
        total += win.len() as u64;
        if keep_target {
            target.extend_from_slice(&win);
        }
    }
    Ok(total)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn varint(mut v: u64, out: &mut Vec<u8>) {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        out.extend(tmp);
    }

    /// One window: ADD `lit`, COPY (mode 0) `len` from source address `at`, RUN `n` of `b`.
    pub(crate) fn delta(source_len: u64, lit: &[u8], at: u64, len: u64, run: (u64, u8), adler: bool, target: &[u8]) -> Vec<u8> {
        let mut data = lit.to_vec();
        data.push(run.1);
        let mut inst = vec![1u8]; // ADD size 0
        varint(lit.len() as u64, &mut inst);
        inst.push(19); // COPY mode 0 size 0
        varint(len, &mut inst);
        inst.push(0); // RUN size 0
        varint(run.0, &mut inst);
        let mut addr = Vec::new();
        varint(at, &mut addr);
        let mut enc = Vec::new();
        varint(target.len() as u64, &mut enc);
        enc.push(0);
        varint(data.len() as u64, &mut enc);
        varint(inst.len() as u64, &mut enc);
        varint(addr.len() as u64, &mut enc);
        if adler {
            enc.extend(adler32(target).to_be_bytes());
        }
        enc.extend(&data);
        enc.extend(&inst);
        enc.extend(&addr);
        let mut out = vec![0xD6, 0xC3, 0xC4, 0, VCD_APPHEADER];
        let app = b"new.bin//old.bin/";
        varint(app.len() as u64, &mut out);
        out.extend_from_slice(app);
        out.push(VCD_SOURCE | if adler { VCD_ADLER32 } else { 0 });
        varint(source_len, &mut out);
        varint(0, &mut out);
        varint(enc.len() as u64, &mut out);
        out.extend(enc);
        out
    }

    #[test]
    fn default_code_table_matches_rfc_landmarks() {
        let t = default_code_table();
        assert_eq!(t[0].0.kind, RUN);
        assert_eq!((t[1].0.kind, t[1].0.size), (ADD, 0));
        assert_eq!((t[19].0.kind, t[19].0.size, t[19].0.mode), (COPY, 0, 0));
        assert_eq!((t[162].0.kind, t[162].0.size, t[162].0.mode), (COPY, 18, 8));
        assert_eq!((t[163].0.size, t[163].1.kind, t[163].1.size), (1, COPY, 4));
        assert_eq!((t[247].0.kind, t[247].1.kind, t[247].1.size), (COPY, ADD, 1));
    }

    #[test]
    fn applies_add_copy_run_with_checksum() {
        let source = b"0123456789abcdefghij".to_vec();
        let mut target = b"xy".to_vec();
        target.extend_from_slice(&source[5..15]);
        target.extend_from_slice(&[b'z'; 7]);
        let d = delta(source.len() as u64, b"xy", 5, 10, (7, b'z'), true, &target);
        let info = inspect_vcdiff(&d).unwrap();
        assert_eq!(info.source_extent, source.len() as u64);
        assert_eq!(info.target_size, target.len() as u64);
        assert!(info.checksummed);
        assert_eq!(info.source_name.as_deref(), Some("old.bin"));
        let mut out = Vec::new();
        assert_eq!(apply_vcdiff(&source, &d, &mut out).unwrap(), target.len() as u64);
        assert_eq!(out, target);
        // A different source of the same size fails the checksum instead of producing garbage.
        let wrong = b"ZZZZZZZZZZZZZZZZZZZZ".to_vec();
        assert!(apply_vcdiff(&wrong, &d, &mut Vec::new()).is_err());
    }

    #[test]
    fn corrupt_deltas_never_panic() {
        let source = b"0123456789abcdefghij".to_vec();
        let mut target = b"xy".to_vec();
        target.extend_from_slice(&source[5..15]);
        target.extend_from_slice(&[b'z'; 7]);
        let d = delta(source.len() as u64, b"xy", 5, 10, (7, b'z'), false, &target);
        for cut in 0..d.len() {
            let _ = apply_vcdiff(&source, &d[..cut], &mut Vec::new());
            let _ = inspect_vcdiff(&d[..cut]);
        }
        for i in 0..d.len() {
            for flip in [1u8, 0x80, 0xff] {
                let mut bad = d.clone();
                bad[i] ^= flip;
                let _ = apply_vcdiff(&source, &bad, &mut Vec::new());
                let _ = inspect_vcdiff(&bad);
            }
        }
    }
}
