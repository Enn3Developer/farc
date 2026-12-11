//! Pure-Rust decoder for ProFrager's OGGRE lossless Ogg Vorbis recompressor
//! (FreeArc method `mpzz`, `cls-mpz.dll`), reverse engineered from the
//! decoder in that DLL and verified bit-exact against it.
//!
//! Entry points: [`decode_oggre`] (returns a `Vec<u8>`) and
//! [`decode_oggre_to`] (streams pages into any `Write`). Errors (corrupt or
//! truncated input, unsupported stream features) are returned as `Err`; the
//! decoder never panics and stops on range-coder overrun instead of looping.
//!
//! # Format notes
//!
//! **Container.** `OGGRE\0`, one flag byte (bits 0..2: memory level m ≤ 3,
//! codebook cache size N = 1 << (m+4); bit 3: keep model state across
//! streams — only the scalar state of models 0..8, 17..23, 27..30 is reset per
//! stream), then a single sequential byte cursor. `varint`: low 2 bits of the
//! first byte = number of extra little-endian bytes, value = whole >> 2.
//! `block` = varint length + bytes. First comes the block of the top-level
//! range coder `rc0`, then items, each announced by `rc0` bits:
//!
//! * `b0 = bit(P[prev b0])` = 0: raw chunk `varint L` + L bytes (L = 0: end).
//! * `b1 = bit(P[2])` = 1: repeat of a stored stream: index (model 52,
//!   `count - v - 1`) and serial (model 3, delta); the stored pages are
//!   emitted with the new serial and recomputed CRCs.
//! * else a Vorbis stream: `store = bit(P[6])`, block A (`rcA`: per audio
//!   packet end-of-residue info), block H (`rcH`: page headers, audio mode
//!   and window bits), `varint` length of the main coder `rcM`, which is
//!   *streamed*: it pulls a new window of ≤ 64 KiB from the cursor exactly
//!   when the previous one is used up (so its reads interleave with nothing
//!   else inside a stream, but the timing defines the layout).
//!
//! **Range coder.** 32-bit, normalise (byte-wise while range < 2^24) before
//! each decision, 16-bit probabilities, `bound = (range >> 16) * p`,
//! `code < bound` ⇒ 0 (`p += (0xffff - p) >> 6`), else 1 (`p -= p >> 6`).
//! Initial code = first 4 bytes big endian; reads past the end repeat the
//! last byte.
//!
//! **Integer models** (55 blocks of 0x2000 bytes): zero flag (2-bit history
//! context), optional sign (1- or 2-bit history), bit-length k via a binary
//! tree of `tbits` levels (context = previous k + 1), k mantissa bits below
//! an implicit leading one with a context of up to 1/2/3/5 leading bits
//! (`mstop`), optionally per k (`sepk`), then optional single/double delta
//! integration. Each field kind in the original is a separate instantiation;
//! the parameters are listed next to the `T_*` constants.
//!
//! **Pages.** Rebuilt in a page buffer: version 0, header type (model 0, xor
//! an expected value), granule low (model 1, plus the running sum of
//! blocksize/2 of all audio packets), granule high, serial, sequence (models
//! 2..4), CRC (computed when the page is flushed), packet count (model 5),
//! packet lengths (model 6) → lacing (a final multiple of 255 gets its 0
//! terminator only if a bit says so: packet continues otherwise). Packet data
//! is written by an LSB-first bit writer that walks the segment table and
//! transparently flushes the page and decodes the next page header when a
//! packet continues. Whatever a packet coder did not produce is coded by
//! `finish_packet`: either "all zero" or an order-1 (high nibble) byte model.
//!
//! **Headers.** Identification header fields via models 9..15, comment packet
//! via an order-1 byte model, setup header field by field (models 16..47 and
//! binary trees in the big probability table `bigp`). Comment+setup pages
//! can be deduplicated against earlier streams (`rc0` bit, index via model
//! 53); the decoder then emits the stored pages and parses the setup from
//! them ("mode 1": no adaptation, but the codebook cache is updated).
//! Codebooks with a lookup get a slot of 0x45400 probabilities in a cache of N
//! slots, matched by (entries, quantvals, delta, length-list distance) with
//! score aging and eviction; lattice books get a table from the quantised
//! value tuple to the entry.
//!
//! **Audio packets.** Mode number and window flags (rcH, contexts from the
//! previous packet); `rcA` codes V1/V2: when a vector coder finds at most V1
//! bits left in the packet it writes V2 in V1 bits and stops (libvorbis
//! truncated packets). Floor 1: per channel a used flag, then each post Y
//! (in X order) as zero flag + bit count (context: previous bit count of the
//! same post) + mantissa; class/subclass codewords are recomputed like the
//! libvorbis encoder does. Residue: classifications per partition with
//! position context, written as classbook codewords; each VQ vector is coded
//! as per-dimension scalars (zero/sign/one/bit-count/mantissa with contexts
//! from the previous stage at the same position, the previous scalar and the
//! channel) and mapped through the lattice table to the codeword.
//!
//! Not implemented (never produced for the reference data and returned as
//! errors): floor type 0, residue type 0, residue type 2 with more than two
//! channels in a submap.

#![allow(clippy::needless_range_loop, clippy::too_many_arguments, clippy::field_reassign_with_default, clippy::new_without_default, clippy::manual_checked_ops)]

pub mod model;
pub mod rc;

use model::{bitp, dec_int, dec_tree, tpl, Model, Tpl};
use rc::{Input, Rc};
use std::io::Write;

type R<T> = Result<T, String>;

fn err<T>(s: &str) -> R<T> {
    Err(format!("oggre: {s}"))
}

// ---------------------------------------------------------------- CRC

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut j = 0;
        while j < 8 {
            r = if r & 0x8000_0000 != 0 { (r << 1) ^ 0x04c1_1db7 } else { r << 1 };
            j += 1;
        }
        t[i] = r;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table();

fn crc_update(mut c: u32, data: &[u8]) -> u32 {
    for &b in data {
        c = (c << 8) ^ CRC[((c >> 24) as u8 ^ b) as usize];
    }
    c
}

/// Sets the serial of an Ogg page at `buf[0..]` and recomputes its CRC (the
/// first five bytes are assumed to be `OggS\0`). Returns the page length.
fn patch_page(buf: &mut [u8], serial: u32) -> Option<usize> {
    if buf.len() < 27 {
        return None;
    }
    buf[14..18].copy_from_slice(&serial.to_le_bytes());
    buf[22..26].copy_from_slice(&[0; 4]);
    let nseg = buf[26] as usize;
    if buf.len() < 27 + nseg {
        return None;
    }
    let body: usize = buf[27..27 + nseg].iter().map(|&x| x as usize).sum();
    let len = 27 + nseg + body;
    if buf.len() < len {
        return None;
    }
    let mut c = crc_update(0, b"OggS\0");
    c = crc_update(c, &buf[5..len]);
    buf[22..26].copy_from_slice(&c.to_le_bytes());
    Some(len)
}

// ---------------------------------------------------------------- helpers

#[inline]
fn mask(n: u32) -> u32 {
    if n >= 32 { u32::MAX } else { (1u32 << n) - 1 }
}

/// ilog as implemented by the original (table based; 0 for huge values).
fn ilog(x: i32) -> u32 {
    if !(0..0x2000_0000).contains(&x) {
        return 0;
    }
    32 - (x as u32).leading_zeros()
}

/// Growable byte store with (start, len) entries (dedup of whole streams and
/// of comment+setup header pages).
#[derive(Default)]
struct Store {
    buf: Vec<u8>,
    entries: Vec<(usize, usize)>,
}

impl Store {
    fn get(&self, idx: i64) -> Option<(usize, usize)> {
        if idx < 0 || idx as usize >= self.entries.len() {
            return None;
        }
        let (s, l) = self.entries[idx as usize];
        if s.checked_add(l)? > self.buf.len() {
            return None;
        }
        Some((s, l))
    }
}

// ---------------------------------------------------------------- templates

// Integer coder instantiations (function address in the original).
const T_15E80: Tpl = tpl(5, false, 1, 2); // dedup index (models 52/53)
const T_15C20: Tpl = tpl(2, true, 1, 1);
const T_15260: Tpl = tpl(5, true, 1, 8);
const T_150A0: Tpl = tpl(3, true, 1, 8);
const T_123B0: Tpl = tpl(3, true, 1, 8);
const T_C870: Tpl = tpl(4, true, 3, 8);
const T_BE70: Tpl = tpl(5, false, 1, 32);
const T_B490: Tpl = tpl(3, false, 1, 8);
const T_D520: Tpl = tpl(4, false, 1, 8);
const T_13E20: Tpl = tpl(2, true, 1, 2);
const T_92A0: Tpl = tpl(3, true, 1, 2);
const T_96A0: Tpl = tpl(2, true, 1, 1);
const T_A1B0: Tpl = tpl(4, true, 1, 8);
const T_11080: Tpl = tpl(4, true, 1, 1);
const T_FD40: Tpl = tpl(4, true, 1, 8);
const T_132F0: Tpl = tpl(3, true, 1, 2);
const T_FEXP: Tpl = tpl(4, true, 1, 2);
const T_FMANT: Tpl = tpl(5, true, 1, 32);
// page header models 0..=6
const T_PH: [Tpl; 7] = [
    tpl(3, false, 1, 2),
    tpl(5, true, 3, 8),
    tpl(5, true, 1, 1),
    tpl(5, true, 3, 8),
    tpl(5, true, 3, 8),
    tpl(3, false, 1, 8),
    tpl(4, false, 1, 32),
];

// big probability table (u16 indices)
const BP_LACE_TERM: usize = 0x208;
const BP_TAIL_ZERO: usize = 0x214;
const BP_TAIL_BYTES: usize = 0x218;
const BP_COMMENT: usize = 0x1218;
const BP_CACHE: usize = 0x9225c;
const CACHE_SLOT: usize = 0x45400;

// ---------------------------------------------------------------- setup

#[derive(Default, Clone)]
pub struct Book {
    pub dim: i32,
    pub entries: i32,
    /// per entry code length (0xff = unused)
    pub lengths: Vec<u8>,
    /// per entry codeword, LSB-first (as read from the bitstream)
    pub codes: Vec<u32>,
    pub maptype: u8,
    pub value_bits: u8,
    pub seq_p: u8,
    pub sparse: bool,
    pub quantvals: i32,
    pub min_bits: u32,
    pub delta_bits: u32,
    pub mults: Vec<u16>,
    pub slot: usize,
    /// lattice base (max multiplicand + 1) for maptype 1 books
    pub base: u32,
    /// value-tuple index -> entry (compact index for sparse books)
    pub table: Vec<u16>,
    /// compact entry list of truly sparse books
    pub used: Vec<u32>,
}

impl Book {
    /// Codeword/length as the original reads them for "entry" index `i`
    /// from its internal arrays (compact arrays for sparse books).
    #[inline]
    fn code_at(&self, i: usize, msb_sparse: bool) -> (u32, u32) {
        if self.sparse {
            let e = match self.used.get(i) {
                Some(&e) => e as usize,
                None => return (0, 0),
            };
            let c = self.codes.get(e).copied().unwrap_or(0);
            let l = self.lengths.get(e).copied().unwrap_or(0) as u32;
            let _ = msb_sparse;
            (c, l)
        } else {
            (self.codes.get(i).copied().unwrap_or(0), self.lengths.get(i).copied().unwrap_or(0) as u32)
        }
    }
}

#[derive(Default, Clone)]
pub struct Floor1 {
    pub partitions: u8,
    pub part_class: [u8; 32],
    pub class_dim: [u8; 16],
    pub class_sub: [u8; 16],
    pub class_book: [u8; 16],
    pub sub_book: [[i16; 8]; 16],
    pub mult: u8,
    pub rangebits: u8,
    pub xs: Vec<u16>,
    /// post indices in ascending X order
    pub order: Vec<u8>,
}

#[derive(Default, Clone)]
pub struct Residue {
    pub rtype: u16,
    pub begin: u32,
    pub end: u32,
    pub psize: u32,
    pub classif: u8,
    pub classbook: u8,
    pub cascade: Vec<u8>,
    pub books: Vec<[i16; 8]>,
}

#[derive(Default, Clone)]
pub struct Mapping {
    pub submaps: u8,
    pub coupling: Vec<(u8, u8)>,
    pub mux: Vec<u8>,
    pub floor: [u8; 16],
    pub residue: [u8; 16],
}

#[derive(Default, Clone, Copy)]
pub struct Mode {
    pub blockflag: u8,
    pub mapping: u8,
}

#[derive(Default)]
pub struct Setup {
    pub books: Vec<Book>,
    pub floors: Vec<Floor1>,
    pub residues: Vec<Residue>,
    pub maps: Vec<Mapping>,
    pub modes: Vec<Mode>,
    pub modebits: u32,
}

// ---------------------------------------------------------------- cache

#[derive(Default, Clone)]
struct CacheEntry {
    score: u32,
    entries: i32,
    quantvals: i32,
    delta_bits: u32,
    lengths: Vec<u8>,
}

struct Cache {
    n: usize,
    shift: u32,
    used: Vec<u8>,
    e: Vec<CacheEntry>,
}

// ---------------------------------------------------------------- decoder

/// Per-stream state (the original's 0x730-byte context).
struct Stream {
    mode: u8,
    channels: i32,
    hdr_type: u8,
    pkt_end: bool,
    seg_left: i32,
    seg_idx: i32,
    pkt_cnt: i32,
    pkt_idx: u32,
    npkts: u32,
    last_complete: u8,
    f39c: u8,
    store: bool,
    store_hdr: bool,
    hdr_start: usize,
    nsegs: usize,
    lacing: [u8; 256],
    pkt_len: [u16; 256],
    gran_off: i32,
    prev_mode_bit: u8,
    prev_wflag_a: u8,
    prev_wflag_b: u8,
    bs: [i32; 2],
    setup: Setup,
    floor_ctx: u8,
    v1: i32,
    v2: u32,
    c704: [u8; 4],
    c70c: [u8; 4],
    c714: [u8; 4],
    c71c: u8,
    c71d: [u8; 4],
    ys: Vec<Vec<u16>>,
    cls: Vec<Vec<i32>>,
}

impl Stream {
    fn new() -> Self {
        Stream {
            mode: 0,
            channels: 0,
            hdr_type: 0,
            pkt_end: false,
            seg_left: 0,
            seg_idx: 0,
            pkt_cnt: 0,
            pkt_idx: 0,
            npkts: 0,
            last_complete: 0,
            f39c: 0,
            store: false,
            store_hdr: false,
            hdr_start: 0,
            nsegs: 0,
            lacing: [0; 256],
            pkt_len: [0; 256],
            gran_off: 0,
            prev_mode_bit: 0,
            prev_wflag_a: 0,
            prev_wflag_b: 0,
            bs: [0; 2],
            setup: Setup::default(),
            floor_ctx: 0,
            v1: 0,
            v2: 0,
            c704: [0; 4],
            c70c: [0; 4],
            c714: [0; 4],
            c71c: 0,
            c71d: [0; 4],
            ys: Vec::new(),
            cls: Vec::new(),
        }
    }
}

const PAGE_START: usize = 2;
const PB_SIZE: usize = 0x10002 + 0x400;

struct Dec<'a, 'w> {
    inp: &'a Input<'a>,
    out: &'w mut dyn Write,
    rc0: Rc<'a>,
    pmain: [u16; 18],
    models: Vec<Model>,
    bigp: Vec<u16>,
    cache: Cache,
    dedup: Store,
    hdrs: Store,
    // per stream
    rcm: Rc<'a>,
    rch: Rc<'a>,
    rca: Rc<'a>,
    s: Stream,
    buf700: Vec<u8>,
    buf6fc: Vec<u8>,
    pb: Vec<u8>,
    wp: usize,
    seg_end: usize,
    bitpos: u32,
    oob: bool,
    written: u64,
}

/// Decodes a complete OGGRE stream (starting with `OGGRE\0`) into memory.
pub fn decode_oggre(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut v = Vec::with_capacity(input.len() + input.len() / 4);
    decode_oggre_to(input, &mut v)?;
    Ok(v)
}

/// Decodes an OGGRE stream, writing the reconstructed Ogg data to `out`.
/// Returns the number of bytes written.
pub fn decode_oggre_to(input: &[u8], out: &mut dyn Write) -> Result<u64, String> {
    if input.len() < 7 || &input[..6] != b"OGGRE\0" {
        return err("bad magic");
    }
    let flags = input[6];
    let mem = (flags & 7) as u32;
    if mem > 3 {
        return err("bad memory level");
    }
    let keep = flags & 8 != 0;
    let inp = Input::new(&input[7..]);
    let ncache = 1usize << (mem + 4);
    let rc0 = Rc::new_block(inp.block()?);
    let mut d = Dec {
        inp: &inp,
        out,
        rc0,
        pmain: [0x8000; 18],
        models: vec![Model::new(); 0x37],
        bigp: vec![0x8000; BP_CACHE + ncache * CACHE_SLOT],
        cache: Cache { n: 0, shift: mem + 4, used: vec![0; ncache], e: vec![CacheEntry::default(); ncache] },
        dedup: Store::default(),
        hdrs: Store::default(),
        rcm: Rc::empty(),
        rch: Rc::empty(),
        rca: Rc::empty(),
        s: Stream::new(),
        buf700: vec![0; 0x400],
        buf6fc: vec![0; 0x10_0000],
        pb: vec![0; PB_SIZE],
        wp: PAGE_START,
        seg_end: PAGE_START,
        bitpos: 0,
        oob: false,
        written: 0,
    };
    d.run(keep)
}

static RESET_TABLE: [u8; 20] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 17, 18, 19, 20, 21, 22, 23, 27, 28, 29, 30];

impl<'a, 'w> Dec<'a, 'w> {
    fn emit(&mut self, data: &[u8]) -> R<()> {
        self.written += data.len() as u64;
        self.out.write_all(data).map_err(|e| format!("oggre: write error: {e}"))
    }

    fn run(&mut self, keep: bool) -> R<u64> {
        let mut prev0 = 0usize;
        loop {
            if self.rc0.overrun() {
                return err("corrupt or truncated input (range coder overrun)");
            }
            let b0 = self.rc0.bit(&mut self.pmain[prev0]);
            prev0 = b0 as usize;
            if b0 == 0 {
                let l = self.inp.varint()? as usize;
                if l == 0 {
                    break;
                }
                let raw = self.inp.take(l);
                if raw.len() != l {
                    return err("truncated raw chunk");
                }
                self.emit(raw)?;
                continue;
            }
            let b1 = self.rc0.bit(&mut self.pmain[2]);
            if b1 != 0 {
                self.repeat_stream()?;
                continue;
            }
            let store = self.rc0.bit(&mut self.pmain[6]) != 0;
            let start = self.dedup.buf.len();
            let blk_a = self.inp.block()?;
            let blk_h = self.inp.block()?;
            let lm = self.inp.varint()?;
            self.rca = Rc::new_block(blk_a);
            self.rch = Rc::new_block(blk_h);
            self.rcm = Rc::new_stream(self.inp, lm);
            if keep {
                for &i in RESET_TABLE.iter() {
                    self.models[i as usize].reset_state();
                }
            } else {
                for m in self.models.iter_mut().take(0x34) {
                    m.reset_full();
                }
                for x in self.bigp.iter_mut() {
                    *x = 0x8000;
                }
                self.cache.n = 0;
                for e in self.cache.e.iter_mut() {
                    *e = CacheEntry::default();
                }
            }
            for u in self.cache.used.iter_mut() {
                *u = 0;
            }
            self.s = Stream::new();
            self.s.store = store;
            self.buf700.iter_mut().for_each(|x| *x = 0);
            self.buf6fc.iter_mut().for_each(|x| *x = 0);
            self.wp = PAGE_START;
            self.seg_end = PAGE_START;
            self.bitpos = 0;
            self.pb[PAGE_START] = 0;
            self.decode_stream()?;
            // cache aging
            for i in 0..self.cache.e.len() {
                if self.cache.used[i] == 0 && self.cache.e[i].score != 0 {
                    self.cache.e[i].score -= 1;
                }
            }
            if store {
                let len = self.dedup.buf.len() - start;
                self.dedup.entries.push((start, len));
            }
        }
        Ok(self.written)
    }

    fn repeat_stream(&mut self) -> R<u64> {
        let v = dec_int(&mut self.rc0, &mut self.models[0x34], tpl(5, false, 1, 2), true, 0);
        let idx = self.dedup.entries.len() as i64 - v as i64 - 1;
        let serial = dec_int(&mut self.rc0, &mut self.models[3], T_PH[3], false, 1) as u32;
        let (start, len) = match self.dedup.get(idx) {
            Some(x) => x,
            None => return err("bad stream repeat index"),
        };
        let mut p = start;
        let end = start + len;
        while p < end {
            match patch_page(&mut self.dedup.buf[p..end], serial) {
                Some(n) => p += n,
                None => return err("corrupt stored stream"),
            }
        }
        let data = std::mem::take(&mut self.dedup.buf);
        let r = self.emit(&data[start..end]);
        self.dedup.buf = data;
        r?;
        Ok(len as u64)
    }

    fn check_overrun(&self) -> R<()> {
        if self.rc0.overrun() || self.rcm.overrun() || self.rch.overrun() || self.rca.overrun() {
            return err("corrupt or truncated input (range coder overrun)");
        }
        Ok(())
    }

    // ------------------------------------------------------------ page buffer

    #[inline]
    fn pput(&mut self, i: usize, v: u8) {
        match self.pb.get_mut(i) {
            Some(x) => *x = v,
            None => self.oob = true,
        }
    }
    #[inline]
    fn pget(&self, i: usize) -> u8 {
        self.pb.get(i).copied().unwrap_or(0)
    }
    fn put_u32(&mut self, v: u32) {
        for (k, b) in v.to_le_bytes().iter().enumerate() {
            self.pput(self.wp + k, *b);
        }
        self.wp += 4;
    }
    fn put_byte(&mut self, v: u8) {
        self.pput(self.wp, v);
        self.wp += 1;
    }

    /// 0x10019600: emits the page assembled so far.
    fn flush_page(&mut self) -> R<()> {
        if self.s.mode != 0 {
            self.wp = PAGE_START;
            return Ok(());
        }
        if self.oob || self.wp > self.pb.len() {
            return err("page buffer overflow");
        }
        let n = self.wp - PAGE_START;
        if n != 0 {
            let page = &self.pb[PAGE_START..self.wp];
            if self.s.store_hdr {
                self.hdrs.buf.extend_from_slice(page);
            }
            if self.s.store {
                self.dedup.buf.extend_from_slice(page);
            }
            let c = crc_update(0, page);
            if n >= 26 {
                self.pb[PAGE_START + 22..PAGE_START + 26].copy_from_slice(&c.to_le_bytes());
            }
            self.written += n as u64;
            let (pb, out) = (&self.pb, &mut self.out);
            out.write_all(&pb[PAGE_START..PAGE_START + n]).map_err(|e| format!("oggre: write error: {e}"))?;
        }
        self.wp = PAGE_START;
        Ok(())
    }

    fn put_oggs(&mut self) {
        for (k, b) in b"OggS".iter().enumerate() {
            self.pput(self.wp + k, *b);
        }
        self.wp += 4;
    }

    /// 0x100167c0 / 0x1001cc80 in decode mode: rebuilds a page header.
    fn page_header(&mut self, xor: u8) -> R<()> {
        self.check_overrun()?;
        self.put_byte(0);
        let m = &mut self.models;
        let ht = (dec_int(&mut self.rch, &mut m[0], T_PH[0], false, 0) as u8) ^ xor;
        self.put_byte(ht);
        self.s.hdr_type = ht;
        let g = dec_int(&mut self.rch, &mut self.models[1], T_PH[1], false, 1);
        self.put_u32(g.wrapping_add(self.s.gran_off) as u32);
        let g2 = dec_int(&mut self.rch, &mut self.models[2], T_PH[2], false, 1);
        self.put_u32(g2 as u32);
        let ser = dec_int(&mut self.rch, &mut self.models[3], T_PH[3], false, 1);
        self.put_u32(ser as u32);
        let seq = dec_int(&mut self.rch, &mut self.models[4], T_PH[4], false, 2);
        self.put_u32(seq as u32);
        self.put_u32(0);
        self.s.pkt_idx = 0;
        let np = dec_int(&mut self.rch, &mut self.models[5], T_PH[5], true, 0) as u32;
        self.s.npkts = np & 0xff;
        let segpos = self.wp;
        let mut segs = 0usize;
        let mut i = 0u32;
        while i < np {
            let len = dec_int(&mut self.rch, &mut self.models[6], T_PH[6], true, 0) as u32;
            if i as usize >= self.s.pkt_len.len() {
                return err("too many packets in page");
            }
            self.s.pkt_len[i as usize] = len as u16;
            let q = len / 255;
            let r = len - q * 255;
            if segs + q as usize > 255 {
                return err("too many segments");
            }
            for _ in 0..q {
                self.s.lacing[segs] = 255;
                self.pput(segpos + 1 + segs, 255);
                segs += 1;
            }
            i += 1;
            let write = r != 0 || i < np || bitp(&mut self.rch, &mut self.bigp, BP_LACE_TERM) != 0;
            if write {
                if segs >= 256 {
                    return err("too many segments");
                }
                self.s.lacing[segs] = r as u8;
                self.pput(segpos + 1 + segs, r as u8);
                segs += 1;
            }
        }
        if segs > 255 {
            return err("too many segments");
        }
        let last = self.pget(segpos + segs);
        self.s.last_complete = (last < 255) as u8;
        self.s.nsegs = segs;
        self.pput(segpos, segs as u8);
        self.wp = segpos + segs + 1;
        self.seg_end = self.wp;
        self.s.seg_idx = 0;
        Ok(())
    }

    /// 0x10003690: length of the next segment of the current packet, moving
    /// to the next page when needed. 0 when the packet has ended.
    fn next_seg(&mut self) -> R<u32> {
        if self.s.pkt_end {
            return Ok(0);
        }
        let mut idx = self.s.seg_idx;
        if idx == -1 {
            self.flush_page()?;
            self.put_oggs();
            self.page_header(1)?;
            if self.s.hdr_type & 1 == 0 {
                return err("expected continued page");
            }
            let i = self.s.pkt_idx as usize;
            self.s.pkt_cnt = self.s.pkt_len.get(i).copied().unwrap_or(0) as i32;
            self.s.pkt_idx += 1;
            self.s.f39c = if self.s.pkt_idx >= self.s.npkts { self.s.last_complete } else { 1 };
            idx = self.s.seg_idx;
        }
        let lv = self.s.lacing.get(idx as usize).copied().unwrap_or(0) as u32;
        idx += 1;
        if lv < 255 {
            self.s.pkt_end = true;
        }
        self.s.seg_idx = if idx as usize >= self.s.nsegs { -1 } else { idx };
        self.s.seg_left = lv as i32;
        Ok(lv)
    }

    /// 0x100165b0: begins the next packet.
    fn start_packet(&mut self) -> R<()> {
        while self.s.seg_idx == -1 {
            self.flush_page()?;
            self.put_oggs();
            self.page_header(0)?;
            if self.s.hdr_type & 1 != 0 {
                return err("unexpected continued page");
            }
        }
        self.s.pkt_end = false;
        self.s.seg_left = 0;
        self.bitpos = 0;
        let i = self.s.pkt_idx as usize;
        self.s.pkt_cnt = self.s.pkt_len.get(i).copied().unwrap_or(0) as i32 - 1;
        self.s.pkt_idx += 1;
        self.s.f39c = if self.s.pkt_idx >= self.s.npkts { self.s.last_complete } else { 1 };
        self.seg_end = self.wp;
        Ok(())
    }

    /// Advances to the next byte of the packet. Returns false if the packet
    /// has no more room.
    #[inline]
    fn adv(&mut self) -> R<bool> {
        self.wp += 1;
        if self.wp >= self.seg_end {
            if self.s.pkt_end {
                return Ok(false);
            }
            let n = self.next_seg()?;
            if n == 0 {
                return Ok(false);
            }
            self.seg_end += n as usize;
        }
        self.s.seg_left -= 1;
        self.s.pkt_cnt -= 1;
        Ok(true)
    }

    /// Generic LSB-first bit writer into the packet (all the original's
    /// fixed-width writers behave like this with `v` masked to `n` bits).
    fn put_bits(&mut self, v: u32, n: u32) -> R<()> {
        if n > 32 {
            return err("bad bit count");
        }
        let v = v & mask(n);
        let pos = self.bitpos;
        let cur = self.pget(self.wp);
        self.pput(self.wp, cur | ((v << pos) as u8));
        let mut e = pos + n;
        if e <= 8 {
            self.bitpos = e;
            return Ok(());
        }
        if !self.adv()? {
            return Ok(());
        }
        let mut val = v >> (8 - pos);
        self.pput(self.wp, val as u8);
        e -= 8;
        while e > 8 {
            if !self.adv()? {
                return Ok(());
            }
            val >>= 8;
            self.pput(self.wp, val as u8);
            e -= 8;
        }
        self.bitpos = e;
        Ok(())
    }

    /// 0x10003b50 (decode): codes the rest of the current packet.
    fn finish_packet(&mut self) -> R<()> {
        if self.bitpos != 0 {
            self.wp += 1;
            if self.wp >= self.seg_end {
                if !self.s.pkt_end {
                    let n = self.next_seg()?;
                    if n != 0 {
                        self.seg_end += n as usize;
                        self.s.seg_left -= 1;
                        self.s.pkt_cnt -= 1;
                    }
                }
            } else {
                self.s.seg_left -= 1;
                self.s.pkt_cnt -= 1;
            }
        }
        self.bitpos = 0;
        if self.wp >= self.seg_end && self.s.pkt_end {
            return Ok(());
        }
        if bitp(&mut self.rcm, &mut self.bigp, BP_TAIL_ZERO) == 0 {
            let mut prev = 0u32;
            loop {
                let base = BP_TAIL_BYTES + ((prev & 0xf0) as usize) * 16;
                let b = dec_tree(&mut self.rcm, &mut self.bigp, base, 8);
                self.pput(self.wp, b as u8);
                prev = b;
                if !self.adv()? {
                    return Ok(());
                }
            }
        } else {
            loop {
                self.pput(self.wp, 0);
                if !self.adv()? {
                    return Ok(());
                }
            }
        }
    }

    // ------------------------------------------------------------ streams

    fn decode_stream(&mut self) -> R<()> {
        // identification header page
        self.flush_page()?;
        self.put_oggs();
        self.page_header(2)?;
        if self.s.nsegs != 1 || self.s.lacing[0] != 0x1e {
            return err("unexpected identification page");
        }
        for &b in b"\x01vorbis\0\0\0\0" {
            self.put_byte(b);
        }
        let ch = dec_int(&mut self.rcm, &mut self.models[9], T_15C20, false, 1);
        self.put_byte(ch as u8);
        let ch = ch as u8 as i8 as i32;
        self.s.channels = ch;
        if ch == 0 || ch > 8 {
            return err("unsupported channel count");
        }
        for mi in 10..14 {
            let v = dec_int(&mut self.rcm, &mut self.models[mi], T_15260, false, 1);
            self.put_u32(v as u32);
        }
        let bsb = dec_int(&mut self.rcm, &mut self.models[14], T_150A0, false, 1) as u8;
        self.put_byte(bsb);
        let (b0, b1) = ((bsb & 15) as i32, (bsb >> 4) as i32);
        if !(6..=13).contains(&b0) || !(6..=13).contains(&b1) || b0 > b1 {
            return err("bad blocksizes");
        }
        self.s.bs = [1 << b0, 1 << b1];
        let fr = dec_int(&mut self.rcm, &mut self.models[15], T_150A0, false, 1) as u8;
        self.put_byte(fr);
        if fr & 1 == 0 {
            return err("bad framing");
        }
        // comment + setup
        if self.rc0.bit(&mut self.pmain[10]) != 0 {
            self.repeat_headers()?;
        } else {
            self.flush_page()?;
            self.put_oggs();
            self.page_header(0)?;
            self.s.store_hdr = self.rc0.bit(&mut self.pmain[14]) != 0;
            self.s.hdr_start = self.hdrs.buf.len();
            self.decode_comment()?;
            self.decode_setup()?;
        }
        self.decode_audio()
    }

    fn repeat_headers(&mut self) -> R<()> {
        self.flush_page()?;
        let v = dec_int(&mut self.rc0, &mut self.models[0x35], T_15E80, true, 0);
        let serial = u32::from_le_bytes([self.pget(PAGE_START + 14), self.pget(PAGE_START + 15), self.pget(PAGE_START + 16), self.pget(PAGE_START + 17)]);
        let idx = self.hdrs.entries.len() as i64 - v as i64 - 1;
        let (start, len) = match self.hdrs.get(idx) {
            Some(x) => x,
            None => return err("bad header repeat index"),
        };
        let mut copy = self.hdrs.buf[start..start + len].to_vec();
        let mut p = 0;
        while p < copy.len() {
            match patch_page(&mut copy[p..], serial) {
                Some(n) => p += n,
                None => return err("corrupt stored headers"),
            }
        }
        self.emit(&copy)?;
        if self.s.store {
            self.dedup.buf.extend_from_slice(&copy);
        }
        self.s.mode = 1;
        self.parse_headers(&copy)?;
        Ok(())
    }

    fn decode_comment(&mut self) -> R<()> {
        self.start_packet()?;
        let mut prev = 0u32;
        loop {
            let n = self.next_seg()?;
            if n == 0 {
                break;
            }
            for _ in 0..n {
                let base = BP_COMMENT + ((prev & 0xf0) as usize) * 16;
                let b = dec_tree(&mut self.rcm, &mut self.bigp, base, 8);
                self.put_byte(b as u8);
                prev = b;
            }
            self.s.seg_left = 0;
        }
        self.s.seg_left = 0;
        Ok(())
    }

    // field helpers (mode 0): decode with model `mi`, write `nbits`.
    fn fld(&mut self, t: Tpl, mi: usize, nbits: u32, sepk: bool, delta: u32) -> R<i32> {
        let v = dec_int(&mut self.rcm, &mut self.models[mi], t, sepk, delta);
        self.put_bits(v as u32, nbits)?;
        Ok(v)
    }
    fn tree_fld(&mut self, base: usize, tbits: u32, nbits: u32) -> R<u32> {
        let v = dec_tree(&mut self.rcm, &mut self.bigp, base, tbits);
        self.put_bits(v, nbits)?;
        Ok(v)
    }

    fn decode_setup(&mut self) -> R<()> {
        self.start_packet()?;
        self.pput(self.wp, 0);
        self.put_bits(5, 8)?;
        self.put_bits(0x6272_6f76, 32)?;
        self.put_bits(0x7369, 16)?;
        let nbooks = self.fld(T_123B0, 16, 8, true, 1)?.wrapping_add(1);
        if !(1..=256).contains(&nbooks) {
            return err("bad codebook count");
        }
        let mut books = Vec::with_capacity(nbooks as usize);
        for _ in 0..nbooks {
            let b = self.decode_book()?;
            books.push(b);
        }
        self.s.setup.books = books;
        // time domain transforms
        let nt = (self.fld(T_92A0, 24, 6, false, 1)?.wrapping_add(1)) as u8;
        for _ in 0..nt {
            self.put_bits(0, 16)?;
        }
        // floors
        let nf = self.fld(T_123B0, 25, 6, false, 1)?.wrapping_add(1);
        if !(1..=64).contains(&nf) {
            return err("bad floor count");
        }
        for _ in 0..nf {
            let f = self.decode_floor()?;
            self.s.setup.floors.push(f);
        }
        // residues
        let nr = self.fld(T_92A0, 31, 6, false, 1)?.wrapping_add(1);
        if !(1..=64).contains(&nr) {
            return err("bad residue count");
        }
        for _ in 0..nr {
            let r = self.decode_residue()?;
            self.s.setup.residues.push(r);
        }
        // mappings
        let nm = self.fld(T_92A0, 38, 6, false, 1)?.wrapping_add(1);
        if !(1..=64).contains(&nm) {
            return err("bad mapping count");
        }
        for _ in 0..nm {
            let m = self.decode_mapping()?;
            self.s.setup.maps.push(m);
        }
        // modes
        let v = self.fld(T_92A0, 46, 6, false, 1)?;
        self.s.setup.modebits = ilog(v);
        let nmodes = (v.wrapping_add(1)) as u8;
        for _ in 0..nmodes {
            let bf = self.tree_fld(0x224c, 1, 1)? as u8;
            self.put_bits(0, 16)?;
            self.put_bits(0, 16)?;
            let mp = self.fld(T_92A0, 47, 8, false, 1)? as u8;
            if mp as usize >= self.s.setup.maps.len() {
                return err("bad mode mapping");
            }
            self.s.setup.modes.push(Mode { blockflag: bf, mapping: mp });
        }
        self.put_bits(1, 1)?;
        self.finish_packet()?;
        Ok(())
    }

    fn decode_book(&mut self) -> R<Book> {
        let mut b = Book::default();
        self.put_bits(0x56_4342, 24)?;
        b.dim = self.fld(T_C870, 17, 16, false, 1)?;
        b.entries = self.fld(T_BE70, 18, 24, true, 0)?;
        if !(0..=0xff_ffff).contains(&b.entries) || !(0..=0xffff).contains(&b.dim) {
            return err("bad codebook shape");
        }
        let ne = b.entries as usize;
        let ordered = self.tree_fld(0x2218, 1, 1)?;
        let mut lengths = vec![0u8; ne];
        let mut used = 0usize;
        if ordered != 0 {
            b.sparse = false;
            let v = self.fld(T_B490, 19, 5, true, 0)?;
            let mut len = v;
            let mut cur = 0i32;
            while cur < b.entries {
                len = len.wrapping_add(1);
                let nb = ilog(b.entries - cur);
                let num = self.fld(T_D520, 20, nb, true, 0)?;
                if num < 0 || cur.checked_add(num).is_none_or(|x| x > b.entries) {
                    return err("bad ordered codebook");
                }
                for x in &mut lengths[cur as usize..(cur + num) as usize] {
                    *x = len as u8;
                }
                cur += num;
            }
        } else {
            let sparse = self.tree_fld(0x221a, 1, 1)? != 0;
            let mut prev = 2usize;
            for e in 0..ne {
                let flag = if sparse {
                    let f = self.tree_fld(0x221c + prev, 1, 1)?;
                    prev = f as usize;
                    f
                } else {
                    1
                };
                if flag == 0 {
                    lengths[e] = 0xff;
                } else {
                    let v = self.fld(T_123B0, 21, 5, true, 1)?;
                    lengths[e] = (v.wrapping_add(1)) as u8;
                    used += 1;
                }
            }
            b.sparse = sparse && (used as i32) < (b.entries >> 2);
        }
        b.lengths = lengths;
        // lookup
        let mt = self.tree_fld(0x2220, 2, 4)?;
        if mt > 2 {
            return err("bad maptype");
        }
        b.maptype = mt as u8;
        let mut maxv = 0i32;
        if mt > 0 {
            b.min_bits = self.float_fld(0)?;
            b.delta_bits = self.float_fld(1)?;
            b.quantvals = if mt == 1 { lookup1_values(b.entries, b.dim) } else { b.entries.wrapping_mul(b.dim) };
            b.value_bits = (self.fld(T_13E20, 22, 4, true, 1)?.wrapping_add(1)) as u8;
            b.seq_p = self.tree_fld(0x2224, 1, 1)? as u8;
            let q = b.quantvals.max(0) as usize;
            if q > 0x100_0000 {
                return err("bad quantvals");
            }
            let mut mults = Vec::with_capacity(q);
            let mut esi = (b.quantvals as u32 >> 1) as i32;
            for i in 0..q {
                let dv = dec_int(&mut self.rcm, &mut self.models[23], T_FD40, false, 0);
                let pred = if i & 1 != 0 { b.quantvals.wrapping_sub(esi).wrapping_sub(2) } else { esi };
                let val = pred.wrapping_sub(dv);
                self.put_bits(val as u32, b.value_bits as u32)?;
                mults.push(val as u16);
                maxv = maxv.max(val);
                if i & 1 != 0 {
                    esi += 1;
                }
            }
            b.mults = mults;
        }
        self.finish_book(&mut b, maxv)?;
        Ok(b)
    }

    /// Post-processing shared by decode and parse mode: codewords, sparse
    /// layout, probability cache slot and the value-tuple -> entry table.
    fn finish_book(&mut self, b: &mut Book, maxv: i32) -> R<()> {
        b.codes = make_codes(&b.lengths).ok_or("oggre: overspecified codebook")?;
        if b.sparse {
            // compact arrays are kept in ascending (MSB-first) codeword order
            let mut u: Vec<u32> = b.lengths.iter().enumerate().filter(|(_, l)| **l != 0xff).map(|(e, _)| e as u32).collect();
            u.sort_by_key(|&e| b.codes[e as usize].reverse_bits());
            b.used = u;
        }
        if b.maptype == 0 {
            return Ok(());
        }
        b.slot = self.cache_lookup(b);
        if b.maptype == 1 {
            let base = (maxv as u32).wrapping_add(1);
            b.base = base;
            let mut size: u64 = 1;
            for _ in 0..b.dim.max(0) {
                size = size.saturating_mul(base as u64);
                if size > 1 << 24 {
                    return err("lattice table too large");
                }
            }
            let mut table = vec![0u16; size as usize];
            let q = b.quantvals.max(1) as u32;
            let n = if b.sparse { b.used.len() } else { b.entries.max(0) as usize };
            if (n as u64) * (b.dim.max(0) as u64) > 1 << 26 {
                return err("lattice codebook too large");
            }
            for i in 0..n {
                let e = if b.sparse { b.used[i] } else { i as u32 };
                let mut idx = 0u32;
                let mut r = e;
                for _ in 0..b.dim.max(0) {
                    let m = b.mults.get((r % q) as usize).copied().unwrap_or(0) as u32;
                    r /= q;
                    idx = idx.wrapping_mul(base).wrapping_add(m);
                }
                if let Some(t) = table.get_mut(idx as usize) {
                    *t = i as u16;
                }
            }
            b.table = table;
            b.maptype = 2;
        } else {
            b.base = 0;
            b.table = b.mults.clone();
        }
        Ok(())
    }

    /// 0x1000df10/0x1000e0b0: Vorbis float32 field.
    fn float_fld(&mut self, idx: usize) -> R<u32> {
        let sign = bitp(&mut self.rcm, &mut self.bigp, 0x2250 + idx);
        let e = dec_int(&mut self.rcm, &mut self.models[50 + idx], T_FEXP, false, 1) as u32;
        let m = dec_int(&mut self.rcm, &mut self.models[48], T_FMANT, false, 1) as u32;
        let v = (sign << 31).wrapping_add(e << 21).wrapping_add(m);
        self.put_bits(v, 32)?;
        Ok(v)
    }

    /// 0x1000f550: finds (or allocates) the probability cache slot for a
    /// codebook.
    fn cache_lookup(&mut self, b: &Book) -> usize {
        let ne = b.entries.max(0) as usize;
        // dense lengths (truly sparse books: unused entries get the max length)
        let lens: Vec<u8> = if b.sparse {
            let mx = b.lengths.iter().copied().filter(|&l| l != 0xff).max().unwrap_or(0);
            b.lengths.iter().map(|&l| if l == 0xff { mx } else { l }).collect()
        } else {
            b.lengths.clone()
        };
        let c = &mut self.cache;
        let mut best = u32::MAX;
        let mut besti = 0usize;
        for i in 0..c.n {
            let e = &c.e[i];
            let dist = if e.quantvals == b.quantvals && e.entries == b.entries && f32::from_bits(e.delta_bits) == f32::from_bits(b.delta_bits) {
                if ne == 0 {
                    0
                } else {
                    let mut s = 0u32;
                    for j in 0..ne {
                        let x = lens[j] as i32 - e.lengths.get(j).copied().unwrap_or(0) as i32;
                        s = s.wrapping_add(x.unsigned_abs());
                    }
                    s
                }
            } else {
                u32::MAX
            };
            if dist < best {
                besti = i;
                best = dist;
                if dist == 0 {
                    break;
                }
            }
        }
        let ratio = if ne == 0 { 0 } else { (best.wrapping_shl(8)) / ne as u32 };
        if ratio <= 0x100 {
            c.e[besti].score = c.e[besti].score.wrapping_add(1);
            c.used[besti] = 1;
            return besti;
        }
        let idx;
        if c.n < c.e.len() {
            idx = c.n;
            c.n += 1;
        } else {
            let mut slot = besti;
            if ratio >= 0xfff {
                // evict the lowest score
                let mut bs = u32::MAX;
                for (i, e) in c.e.iter().enumerate() {
                    if e.score < bs {
                        bs = e.score;
                        slot = i;
                        if bs == 0 {
                            break;
                        }
                    }
                }
                let base = BP_CACHE + slot * CACHE_SLOT;
                for x in &mut self.bigp[base..base + CACHE_SLOT] {
                    *x = 0x8000;
                }
            }
            let c = &mut self.cache;
            let mut sum = 0u32;
            for (i, e) in c.e.iter().enumerate() {
                if i != slot {
                    sum = sum.wrapping_add(e.score);
                }
            }
            c.e[slot].score = sum >> c.shift;
            idx = slot;
        }
        let c = &mut self.cache;
        let e = &mut c.e[idx];
        e.entries = b.entries;
        e.delta_bits = b.delta_bits;
        e.quantvals = b.quantvals;
        e.lengths = lens;
        c.used[idx] = 1;
        idx
    }

    fn decode_floor(&mut self) -> R<Floor1> {
        let ft = self.tree_fld(0x2226, 1, 16)?;
        if ft == 0 {
            return err("floor type 0 not supported");
        }
        let mut f = Floor1::default();
        let parts = self.fld(T_123B0, 26, 5, false, 1)?;
        f.partitions = parts as u8;
        let mut maxc: i32 = -1;
        for j in 0..(parts as u8 as usize).min(32) {
            let c = self.fld(T_13E20, 27, 4, false, 1)? as u8;
            f.part_class[j] = c;
            maxc = maxc.max(c as i32);
        }
        if maxc >= 16 {
            return err("bad floor class");
        }
        let nbooks = self.s.setup.books.len() as i32;
        for c in 0..(maxc + 1) as usize {
            f.class_dim[c] = (self.tree_fld(0x2228, 3, 3)? + 1) as u8;
            let sub = self.tree_fld(0x2230, 2, 2)? as u8;
            f.class_sub[c] = sub;
            if sub != 0 {
                let mb = self.fld(T_123B0, 28, 8, false, 1)? as u8;
                if mb as i32 >= nbooks {
                    return err("bad floor masterbook");
                }
                f.class_book[c] = mb;
            }
            for k in 0..(1usize << sub) {
                let v = (self.fld(T_123B0, 29, 8, true, 1)?.wrapping_sub(1)) as i16;
                if v as i32 >= nbooks {
                    return err("bad floor subbook");
                }
                f.sub_book[c][k] = v;
            }
        }
        f.mult = (self.tree_fld(0x2234, 2, 2)? + 1) as u8;
        f.rangebits = self.tree_fld(0x2238, 4, 4)? as u8;
        f.xs = vec![0, 1u16 << f.rangebits];
        for j in 0..(parts as u8 as usize).min(32) {
            let c = f.part_class[j] as usize;
            for _ in 0..f.class_dim[c] {
                let x = self.fld(T_A1B0, 30, f.rangebits as u32, false, 1)?;
                f.xs.push(x as u16);
            }
        }
        finish_floor(&mut f);
        Ok(f)
    }

    fn decode_residue(&mut self) -> R<Residue> {
        let mut r = Residue::default();
        r.rtype = self.tree_fld(0x2248, 2, 16)? as u16;
        if r.rtype > 2 {
            return err("bad residue type");
        }
        r.begin = self.fld(T_A1B0, 32, 24, false, 1)? as u32;
        r.end = self.fld(T_A1B0, 33, 24, false, 1)? as u32;
        r.psize = (self.fld(T_11080, 34, 24, true, 1)?.wrapping_add(1)) as u32;
        r.classif = (self.fld(T_123B0, 35, 6, false, 1)?.wrapping_add(1)) as u8;
        self.models[37].sum = self.models[29].sum;
        self.models[37].sum2 = 0;
        r.classbook = self.fld(T_123B0, 37, 8, true, 2)? as u8;
        let nbooks = self.s.setup.books.len();
        if r.classbook as usize >= nbooks {
            return err("bad residue classbook");
        }
        for _ in 0..r.classif {
            let v = dec_int(&mut self.rcm, &mut self.models[36], T_132F0, false, 1) as u32;
            self.put_bits(v & 7, 3)?;
            let hi = v & 0xf8 != 0;
            self.put_bits(hi as u32, 1)?;
            if hi {
                self.put_bits(v >> 3, 5)?;
            }
            r.cascade.push(v as u8);
        }
        for j in 0..r.classif as usize {
            let mut bk = [-1i16; 8];
            for k in 0..8 {
                if r.cascade[j] & (1 << k) != 0 {
                    let v = self.fld(T_123B0, 37, 8, true, 2)? as i16;
                    if v as i32 >= nbooks as i32 {
                        return err("bad residue book");
                    }
                    bk[k] = v;
                }
            }
            r.books.push(bk);
        }
        Ok(r)
    }

    fn decode_mapping(&mut self) -> R<Mapping> {
        let mut m = Mapping { submaps: 1, ..Default::default() };
        self.put_bits(0, 16)?;
        let ch = self.s.channels;
        let v = dec_int(&mut self.rcm, &mut self.models[39], T_132F0, false, 1);
        self.put_bits((v != 0) as u32, 1)?;
        if v != 0 {
            m.submaps = v as u8;
            self.put_bits((v as u32).wrapping_sub(1), 4)?;
        }
        let v = dec_int(&mut self.rcm, &mut self.models[40], T_132F0, false, 1);
        let steps = v as u16;
        self.put_bits((steps != 0) as u32, 1)?;
        if steps != 0 {
            self.put_bits((steps as u32).wrapping_sub(1), 8)?;
            let nb = ilog(ch - 1);
            for _ in 0..steps {
                let a = self.fld(T_96A0, 41, nb, false, 1)? as u8;
                let b = self.fld(T_96A0, 41, nb, false, 1)? as u8;
                if a as i32 >= ch || b as i32 >= ch || a == b {
                    return err("bad coupling");
                }
                m.coupling.push((a, b));
            }
        }
        self.put_bits(0, 2)?;
        m.mux = vec![0; ch as usize];
        if m.submaps > 1 {
            for c in 0..ch as usize {
                let x = self.fld(T_13E20, 42, 4, false, 1)? as u8;
                if x >= m.submaps {
                    return err("bad mux");
                }
                m.mux[c] = x;
            }
        }
        for j in 0..m.submaps as usize {
            let _time = self.fld(T_92A0, 43, 8, false, 1)?;
            let fl = self.fld(T_92A0, 44, 8, false, 1)? as u8;
            let rs = self.fld(T_92A0, 45, 8, false, 1)? as u8;
            if fl as usize >= self.s.setup.floors.len() || rs as usize >= self.s.setup.residues.len() {
                return err("bad submap");
            }
            if j < 16 {
                m.floor[j] = fl;
                m.residue[j] = rs;
            }
        }
        Ok(m)
    }

    /// Mode 1: the comment+setup pages were copied from the header store;
    /// rebuild the setup state from them (no model adaptation happens, but
    /// the codebook cache and one model scalar are touched like in decode).
    fn parse_headers(&mut self, data: &[u8]) -> R<()> {
        let mut packets: Vec<Vec<u8>> = Vec::new();
        let mut cur = Vec::new();
        let mut p = 0usize;
        let mut last_type = 0u8;
        while p + 27 <= data.len() {
            if &data[p..p + 4] != b"OggS" {
                return err("corrupt stored header page");
            }
            last_type = data[p + 5];
            let ns = data[p + 26] as usize;
            if p + 27 + ns > data.len() {
                return err("corrupt stored header page");
            }
            let mut q = p + 27 + ns;
            for &l in &data[p + 27..p + 27 + ns] {
                let l = l as usize;
                if q + l > data.len() {
                    return err("corrupt stored header page");
                }
                cur.extend_from_slice(&data[q..q + l]);
                q += l;
                if l < 255 {
                    packets.push(std::mem::take(&mut cur));
                }
            }
            p = q;
        }
        if packets.len() < 2 || !cur.is_empty() {
            return err("unexpected stored header layout");
        }
        self.s.hdr_type = last_type;
        self.s.seg_idx = -1;
        self.parse_setup(&packets[1])
    }

    fn parse_setup(&mut self, pkt: &[u8]) -> R<()> {
        let mut br = BitReader { d: pkt, pos: 0 };
        if br.r(8) != 5 || br.r(32) != 0x6272_6f76 || br.r(16) != 0x7369 {
            return err("bad stored setup header");
        }
        let nbooks = br.r(8) + 1;
        let mut books = Vec::with_capacity(nbooks as usize);
        for _ in 0..nbooks {
            let mut b = Book::default();
            if br.r(24) != 0x56_4342 {
                return err("bad codebook sync");
            }
            b.dim = br.r(16) as i32;
            b.entries = br.r(24) as i32;
            let ne = b.entries as usize;
            let mut lengths = vec![0u8; ne];
            if br.r(1) != 0 {
                let mut len = br.r(5) as i32 + 1;
                let mut c = 0i32;
                while c < b.entries {
                    let num = br.r(ilog(b.entries - c)) as i32;
                    if c + num > b.entries {
                        return err("bad ordered codebook");
                    }
                    for x in &mut lengths[c as usize..(c + num) as usize] {
                        *x = len as u8;
                    }
                    c += num;
                    len += 1;
                }
            } else {
                let sparse = br.r(1) != 0;
                let mut used = 0i32;
                for l in lengths.iter_mut() {
                    if !sparse || br.r(1) != 0 {
                        *l = br.r(5) as u8 + 1;
                        used += 1;
                    } else {
                        *l = 0xff;
                    }
                }
                b.sparse = sparse && used < (b.entries >> 2);
            }
            b.lengths = lengths;
            let mt = br.r(4);
            if mt > 2 {
                return err("bad maptype");
            }
            b.maptype = mt as u8;
            let mut maxv = 0i32;
            if mt > 0 {
                b.min_bits = br.r(32);
                b.delta_bits = br.r(32);
                b.value_bits = br.r(4) as u8 + 1;
                b.seq_p = br.r(1) as u8;
                b.quantvals = if mt == 1 { lookup1_values(b.entries, b.dim) } else { b.entries.wrapping_mul(b.dim) };
                let q = b.quantvals.max(0) as usize;
                if q > 0x100_0000 {
                    return err("bad quantvals");
                }
                for _ in 0..q {
                    let v = br.r(b.value_bits as u32);
                    maxv = maxv.max(v as i32);
                    b.mults.push(v as u16);
                }
            }
            if br.overrun() {
                return err("truncated stored setup");
            }
            self.finish_book(&mut b, maxv)?;
            books.push(b);
        }
        self.s.setup.books = books;
        let nbooks = nbooks as i32;
        let nt = br.r(6) + 1;
        for _ in 0..nt {
            br.r(16);
        }
        let nf = br.r(6) + 1;
        for _ in 0..nf {
            if br.r(16) != 1 {
                return err("floor type 0 not supported");
            }
            let mut f = Floor1::default();
            f.partitions = br.r(5) as u8;
            let mut maxc = -1i32;
            for j in 0..f.partitions as usize {
                f.part_class[j] = br.r(4) as u8;
                maxc = maxc.max(f.part_class[j] as i32);
            }
            for c in 0..(maxc + 1) as usize {
                f.class_dim[c] = br.r(3) as u8 + 1;
                f.class_sub[c] = br.r(2) as u8;
                if f.class_sub[c] != 0 {
                    f.class_book[c] = br.r(8) as u8;
                    if f.class_book[c] as i32 >= nbooks {
                        return err("bad floor masterbook");
                    }
                }
                for k in 0..(1usize << f.class_sub[c]) {
                    f.sub_book[c][k] = br.r(8) as i16 - 1;
                    if f.sub_book[c][k] as i32 >= nbooks {
                        return err("bad floor subbook");
                    }
                }
            }
            f.mult = br.r(2) as u8 + 1;
            f.rangebits = br.r(4) as u8;
            f.xs = vec![0, 1u16 << f.rangebits];
            for j in 0..f.partitions as usize {
                for _ in 0..f.class_dim[f.part_class[j] as usize] {
                    f.xs.push(br.r(f.rangebits as u32) as u16);
                }
            }
            finish_floor(&mut f);
            self.s.setup.floors.push(f);
        }
        let nr = br.r(6) + 1;
        for _ in 0..nr {
            let mut r = Residue { rtype: br.r(16) as u16, ..Default::default() };
            if r.rtype > 2 {
                return err("bad residue type");
            }
            r.begin = br.r(24);
            r.end = br.r(24);
            r.psize = br.r(24) + 1;
            r.classif = br.r(6) as u8 + 1;
            self.models[37].sum = self.models[29].sum;
            self.models[37].sum2 = 0;
            r.classbook = br.r(8) as u8;
            if r.classbook as i32 >= nbooks {
                return err("bad residue classbook");
            }
            for _ in 0..r.classif {
                let lo = br.r(3);
                let hi = if br.r(1) != 0 { br.r(5) } else { 0 };
                r.cascade.push((hi * 8 + lo) as u8);
            }
            for j in 0..r.classif as usize {
                let mut bk = [-1i16; 8];
                for (k, x) in bk.iter_mut().enumerate() {
                    if r.cascade[j] & (1 << k) != 0 {
                        *x = br.r(8) as i16;
                        if *x as i32 >= nbooks {
                            return err("bad residue book");
                        }
                    }
                }
                r.books.push(bk);
            }
            self.s.setup.residues.push(r);
        }
        let ch = self.s.channels;
        let nm = br.r(6) + 1;
        for _ in 0..nm {
            if br.r(16) != 0 {
                return err("bad mapping type");
            }
            let mut m = Mapping { submaps: 1, ..Default::default() };
            if br.r(1) != 0 {
                m.submaps = br.r(4) as u8 + 1;
            }
            if br.r(1) != 0 {
                let steps = br.r(8) + 1;
                let nb = ilog(ch - 1);
                for _ in 0..steps {
                    let a = br.r(nb) as u8;
                    let b = br.r(nb) as u8;
                    if a as i32 >= ch || b as i32 >= ch || a == b {
                        return err("bad coupling");
                    }
                    m.coupling.push((a, b));
                }
            }
            if br.r(2) != 0 {
                return err("bad mapping reserved bits");
            }
            m.mux = vec![0; ch.max(0) as usize];
            if m.submaps > 1 {
                for c in 0..ch.max(0) as usize {
                    m.mux[c] = br.r(4) as u8;
                    if m.mux[c] >= m.submaps {
                        return err("bad mux");
                    }
                }
            }
            for j in 0..m.submaps as usize {
                br.r(8);
                let fl = br.r(8) as u8;
                let rs = br.r(8) as u8;
                if fl as usize >= self.s.setup.floors.len() || rs as usize >= self.s.setup.residues.len() {
                    return err("bad submap");
                }
                if j < 16 {
                    m.floor[j] = fl;
                    m.residue[j] = rs;
                }
            }
            self.s.setup.maps.push(m);
        }
        let v = br.r(6) as i32;
        self.s.setup.modebits = ilog(v);
        for _ in 0..v + 1 {
            let bf = br.r(1) as u8;
            br.r(16);
            br.r(16);
            let mp = br.r(8) as u8;
            if mp as usize >= self.s.setup.maps.len() {
                return err("bad mode mapping");
            }
            self.s.setup.modes.push(Mode { blockflag: bf, mapping: mp });
        }
        if br.r(1) != 1 || br.overrun() {
            return err("bad stored setup framing");
        }
        Ok(())
    }

    fn decode_audio(&mut self) -> R<()> {
        let su = std::rc::Rc::new(std::mem::take(&mut self.s.setup));
        let r = self.decode_audio_with(&su);
        drop(su);
        r
    }

    fn decode_audio_with(&mut self, su: &Setup) -> R<()> {
        let ch = self.s.channels.max(0) as usize;
        let maxposts = su.floors.iter().map(|f| f.xs.len()).max().unwrap_or(0);
        self.s.ys = vec![vec![0u16; maxposts]; ch];
        let mut maxcls = 1usize;
        for r in &su.residues {
            let cw = su.books.get(r.classbook as usize).map(|b| b.dim.max(0) as usize).unwrap_or(0);
            let pv = if r.psize == 0 { 0 } else { (r.end.wrapping_sub(r.begin) / r.psize) as usize };
            maxcls = maxcls.max(pv + cw);
        }
        if maxcls > 1 << 20 {
            return err("bad residue partition count");
        }
        self.s.cls = vec![vec![0i32; maxcls]; ch];
        loop {
            // 0x1001e020
            if self.s.seg_idx == -1 {
                self.flush_page()?;
                if self.s.store_hdr {
                    let start = self.s.hdr_start;
                    let len = self.hdrs.buf.len() - start;
                    self.hdrs.entries.push((start, len));
                    self.s.store_hdr = false;
                }
                self.s.mode &= 2;
                if self.s.hdr_type & 4 != 0 {
                    return Ok(());
                }
                self.put_oggs();
                self.page_header(0)?;
                if self.s.hdr_type & 1 != 0 {
                    return err("unexpected continued page");
                }
            }
            self.check_overrun()?;
            self.start_packet()?;
            self.pput(self.wp, 0);
            self.put_bits(0, 1)?;
            let nb = su.modebits;
            let mut mode = 0u32;
            if nb != 0 {
                let ctx = ((self.s.hdr_type & 1) as usize + self.s.prev_mode_bit as usize * 2 + self.s.prev_wflag_b as usize * 4) * 64;
                mode = dec_tree(&mut self.rch, &mut self.bigp, ctx, nb);
                self.put_bits(mode, nb)?;
            }
            let md = match su.modes.get(mode as usize) {
                Some(m) => *m,
                None => return err("bad mode number"),
            };
            self.s.prev_mode_bit = (mode & 1) as u8;
            self.s.gran_off = self.s.gran_off.wrapping_add(self.s.bs[(md.blockflag & 1) as usize] >> 1);
            if md.blockflag == 0 {
                self.s.prev_wflag_a = 0;
                self.s.prev_wflag_b = 0;
            } else {
                let a = bitp(&mut self.rch, &mut self.bigp, 0x201 + self.s.prev_wflag_b as usize);
                self.put_bits(a, 1)?;
                let b = bitp(&mut self.rch, &mut self.bigp, 0x205 + self.s.prev_wflag_a as usize);
                self.put_bits(b, 1)?;
                self.s.prev_wflag_a = a as u8;
                self.s.prev_wflag_b = b as u8;
            }
            self.audio_packet(su, md)?;
        }
    }

    /// 0x10002430: one audio packet.
    fn audio_packet(&mut self, su: &Setup, md: Mode) -> R<()> {
        let v1 = dec_int(&mut self.rca, &mut self.models[7], tpl(3, false, 1, 1), true, 0);
        self.s.v1 = v1;
        if v1 != 0 {
            self.s.v2 = dec_int(&mut self.rca, &mut self.models[8], tpl(3, false, 1, 2), true, 0) as u32;
        }
        if self.s.last_complete == 0 && (self.s.pkt_idx & 0xff) >= self.s.npkts && bitp(&mut self.rca, &mut self.bigp, 0x20c) != 0 {
            self.s.f39c = 1;
        }
        let map = match su.maps.get(md.mapping as usize) {
            Some(m) => m,
            None => return err("bad mapping"),
        };
        let n = self.s.bs[(md.blockflag & 1) as usize] >> 1;
        let nch = self.s.channels.max(0) as usize;
        let mut zero = [0u8; 8];
        for c in 0..nch {
            let sub = map.mux.get(c).copied().unwrap_or(0) as usize;
            let fi = map.floor.get(sub).copied().unwrap_or(0) as usize;
            if !self.floor(su, c, fi)? {
                zero[c] = 1;
            }
        }
        for &(a, b) in &map.coupling {
            let (a, b) = (a as usize, b as usize);
            if a < 8 && b < 8 && (zero[a] == 0 || zero[b] == 0) {
                zero[a] = 0;
                zero[b] = 0;
            }
        }
        for sm in 0..map.submaps as usize {
            let mut chans = [0usize; 8];
            let mut zf = [0u8; 8];
            let mut k = 0;
            for c in 0..nch.min(8) {
                if map.mux.get(c).copied().unwrap_or(0) as usize == sm {
                    chans[k] = c;
                    zf[k] = zero[c];
                    k += 1;
                }
            }
            let ri = map.residue.get(sm).copied().unwrap_or(0) as usize;
            self.residue(su, &chans[..k], &zf[..k], n, ri)?;
        }
        self.finish_packet()
    }

    /// 0x10002790 (one channel). Returns whether the floor is in use.
    fn floor(&mut self, su: &Setup, c: usize, fi: usize) -> R<bool> {
        let nzb = bitp(&mut self.rcm, &mut self.bigp, 0x2255 + self.s.floor_ctx as usize);
        self.put_bits(nzb, 1)?;
        self.s.floor_ctx = ((nzb as u8).wrapping_add(self.s.floor_ctx.wrapping_mul(2))) & 3;
        if nzb == 0 {
            return Ok(false);
        }
        let fl = match su.floors.get(fi) {
            Some(f) => f,
            None => return err("bad floor"),
        };
        let mut ys = std::mem::take(&mut self.s.ys[c]);
        let mut ctx_a = 0usize;
        for j in 0..fl.xs.len() {
            let k = fl.order[j] as usize;
            let b = bitp(&mut self.rcm, &mut self.bigp, 0x225c + ctx_a * 128 + fi + 4 * k);
            ctx_a = (b as usize + ctx_a * 2) & 3;
            let ti = fi * 256 + k;
            let mut nbits = 0u32;
            let mut y = 0u32;
            if b != 0 {
                let t = self.buf700.get(ti).copied().unwrap_or(0) as usize;
                nbits = dec_tree(&mut self.rcm, &mut self.bigp, 0x1225c + fi * 8 + k * 32 + t * 1024, 3);
                y = 1;
                let mut ctx_b = 0usize;
                let mb = (0x2225c + fi * 32 + k * 8192 + nbits as usize * 132) as isize - 4;
                for i in 0..nbits as isize {
                    let idx = (mb + ctx_b as isize - 4 * i) as usize;
                    let bb = bitp(&mut self.rcm, &mut self.bigp, idx);
                    ctx_b = (bb as usize + ctx_b * 2) & 3;
                    y = y * 2 + bb;
                }
            }
            if let Some(v) = ys.get_mut(k) {
                *v = y as u16;
            }
            if let Some(v) = self.buf700.get_mut(ti) {
                *v = nbits as u8;
            }
        }
        // pack (libvorbis floor1 encode)
        let range = [30i32, 256, 128, 86, 64].get(fl.mult as usize).copied().unwrap_or(0);
        let nb = ilog(range).wrapping_sub(1);
        let r = (|| -> R<()> {
            self.put_bits(ys.first().copied().unwrap_or(0) as i16 as u32, nb)?;
            self.put_bits(ys.get(1).copied().unwrap_or(0) as i16 as u32, nb)?;
            let mut off = 2usize;
            for j in 0..fl.partitions as usize {
                let c = *fl.part_class.get(j).unwrap_or(&0) as usize;
                let cdim = fl.class_dim[c & 15] as usize;
                let csub = fl.class_sub[c & 15] as u32;
                let mut cvals = [0usize; 8];
                if csub != 0 {
                    let nsub = 1usize << csub;
                    let mut maxval = [0i32; 8];
                    for (k, mv) in maxval.iter_mut().enumerate().take(nsub) {
                        let bk = fl.sub_book[c & 15][k];
                        *mv = if bk < 0 { 1 } else { su.books.get(bk as usize).map(|b| b.entries).unwrap_or(0) };
                    }
                    let mut cval = 0u32;
                    let mut shift = 0u32;
                    for (p, cv) in cvals.iter_mut().enumerate().take(cdim) {
                        let v = ys.get(off + p).copied().unwrap_or(0) as i16 as i32;
                        let k = (0..nsub).find(|&k| v < maxval[k]).unwrap_or(0);
                        *cv = k;
                        cval |= (k as u32).wrapping_shl(shift);
                        shift += csub;
                    }
                    let mb = fl.class_book[c & 15] as usize;
                    let (code, len) = match su.books.get(mb) {
                        Some(b) => b.code_at(cval as usize, false),
                        None => (0, 0),
                    };
                    self.put_bits(code, len)?;
                }
                for (p, &cv) in cvals.iter().enumerate().take(cdim) {
                    let bk = fl.sub_book[c & 15][cv];
                    if bk >= 0 {
                        let v = ys.get(off + p).copied().unwrap_or(0) as i16 as i32;
                        let (code, len) = match su.books.get(bk as usize) {
                            Some(b) if v >= 0 => b.code_at(v as usize, false),
                            _ => (0, 0),
                        };
                        self.put_bits(code, len)?;
                    }
                }
                off += cdim;
            }
            Ok(())
        })();
        self.s.ys[c] = ys;
        r?;
        Ok(true)
    }

    /// 0x1001c660 / 0x1001b610 / 0x1001c9a0: one residue scalar.
    fn scalar(&mut self, ch: usize, rr: u32, slot: usize, stage: u32, pos: u32) -> i32 {
        let ch = ch.min(3);
        let base = BP_CACHE + slot * CACHE_SLOT;
        let lp = 32 - pos.leading_zeros();
        let st = if stage == 0 { 0 } else { stage - 1 };
        let rd = ((rr << 18).wrapping_add(st << 15).wrapping_add(pos.wrapping_mul(4)) as usize).wrapping_add(ch);
        let cb = self.buf6fc.get(rd).copied().unwrap_or(0) as u32;
        let wr = ((rr << 18).wrapping_add(stage << 15).wrapping_add(pos.wrapping_mul(4)) as usize).wrapping_add(ch);
        let z = (cb & 7 == 0) as u32;
        let s704 = self.s.c704[0] as u32;
        let i1 = rr
            .wrapping_add((pos & !3).wrapping_mul(8))
            .wrapping_add(ch as u32 * 4 + (z << 16) + (s704 << 4) + (((self.s.c71c as usize == slot) as u32) << 17));
        let b1 = bitp(&mut self.rcm, &mut self.bigp, base + i1 as usize);
        let val;
        if b1 == 0 {
            self.s.c704[ch] = 0;
            if let Some(x) = self.buf6fc.get_mut(wr) {
                *x = 0;
            }
            self.s.c714[ch] = 0;
            val = 0;
        } else {
            let lt = (cb == 0) as u32;
            let e2 = self.s.c70c[ch] as u32 + (cb & 0x80);
            let i2 = rr + ch as u32 * 4 + (lp << 7) + (lt << 12) + (s704 << 6) + (e2 << 4);
            self.s.c704[ch] = 1;
            let sign = bitp(&mut self.rcm, &mut self.bigp, base + 0x40000 + i2 as usize);
            self.s.c70c[ch] = ((sign as u8).wrapping_add(self.s.c70c[ch].wrapping_mul(2))) & 3;
            let s714 = self.s.c714[0] as u32;
            let i3 = rr + (s714 << 5) + ch as u32 * 4 + (lp << 8) + (lt << 12) + (sign << 4);
            let one = bitp(&mut self.rcm, &mut self.bigp, base + 0x42000 + i3 as usize);
            self.s.c71d[ch] = one as u8;
            if one != 0 {
                self.s.c714[ch] = 1;
                if let Some(x) = self.buf6fc.get_mut(wr) {
                    *x = ((sign << 7) + 1) as u8;
                }
                val = if sign != 0 { -1 } else { 1 };
            } else {
                let tb = 0x44000 + s714 as usize * 128 + rr as usize * 8 + ch * 32;
                let nb = dec_tree(&mut self.rcm, &mut self.bigp, base + tb, 3);
                let mb = base + 0x44400 + s714 as usize * 64 + rr as usize * 4 + ch * 16 + nb as usize * 512;
                let mut v = 1u32;
                for _ in 0..=nb {
                    let b = bitp(&mut self.rcm, &mut self.bigp, mb + (v & 3) as usize);
                    v = v * 2 + b;
                }
                val = if sign != 0 { (v as i32).wrapping_neg() } else { v as i32 };
                self.s.c714[ch] = (nb + 2) as u8;
                if let Some(x) = self.buf6fc.get_mut(wr) {
                    *x = ((sign << 7) + nb + 2) as u8;
                }
            }
        }
        self.s.c71c = slot as u8;
        val
    }

    /// End-of-packet test used by the vector coders: true when the coder
    /// should stop (after emitting the coded trailing bits).
    fn residue_end(&mut self) -> R<bool> {
        let pc = self.s.pkt_cnt;
        if pc < 3 && self.s.f39c != 0 {
            let rem = pc.wrapping_mul(8).wrapping_sub(self.bitpos as i32).wrapping_add(8);
            if self.s.v1 >= rem {
                if self.s.v1 != 0 {
                    self.put_bits(self.s.v2, self.s.v1 as u32)?;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn put_entry(&mut self, b: &Book, idx: u32) -> R<()> {
        let (code, len) = {
            let e = b.table.get(idx as usize).copied().unwrap_or(0) as usize;
            b.code_at(e, true)
        };
        self.put_bits(code, len)
    }

    /// 0x1001b8f0: residue type 1 vector.
    fn vec1(&mut self, b: &Book, remaining: i32, pos: u32, stage: u32, rr: u32) -> R<bool> {
        let (dim, base, slot, mt) = (b.dim, b.base, b.slot, b.maptype);
        if mt == 0 {
            return err("residue book without lookup");
        }
        if self.rcm.overrun() {
            return err("corrupt or truncated input (range coder overrun)");
        }
        if self.residue_end()? {
            return Ok(false);
        }
        let cnt = dim.min(remaining);
        let mut idx = 0u32;
        for i in 0..cnt.max(0) {
            let v = self.scalar(0, rr, slot, stage, pos.wrapping_add(i as u32)) as u32;
            idx = v.wrapping_add(idx.wrapping_mul(base)).wrapping_add(base >> 1);
        }
        self.put_entry(b, idx)?;
        Ok(true)
    }

    /// 0x1001c030: residue type 2 (two channels) partition.
    #[allow(clippy::too_many_arguments)]
    fn vec2(&mut self, b: &Book, act: [bool; 2], phase: &mut u32, pos: &mut u32, n: i32, psize: i32, stage: u32, rr: u32) -> R<bool> {
        let (dim, base, slot, mt, seqp) = (b.dim, b.base, b.slot, b.maptype, b.seq_p);
        let mut remaining = psize;
        let mut cnt = dim;
        let half = base >> 1;
        while remaining > 0 {
            if mt == 0 {
                return err("residue book without lookup");
            }
            if self.rcm.overrun() {
                return err("corrupt or truncated input (range coder overrun)");
            }
            if self.residue_end()? {
                return Ok(false);
            }
            let p2 = (*phase as i32).wrapping_add((*pos as i32).wrapping_mul(2));
            if p2.wrapping_add(cnt) > n.wrapping_mul(2) {
                cnt = (*phase as i32).wrapping_add(n.wrapping_mul(2)).wrapping_sub((*pos as i32).wrapping_mul(2));
            }
            if seqp != 0 {
                for _ in 0..cnt.max(0) {
                    if act[(*phase & 1) as usize] {
                        self.scalar(*phase as usize, rr, slot, stage, *pos);
                    }
                    *phase += 1;
                    if *phase == 2 {
                        *phase = 0;
                        *pos = pos.wrapping_add(1);
                    }
                }
            } else {
                let mut idx = 0u32;
                let mut k = 0i32;
                if *phase == 1 {
                    if act[1] {
                        idx = (self.scalar(1, rr, slot, stage, *pos) as u32).wrapping_add(half);
                    }
                    *pos = pos.wrapping_add(1);
                    *phase = 0;
                    k = 1;
                }
                let mut pairs = 0u32;
                while k + 1 < cnt {
                    idx = idx.wrapping_mul(base);
                    if act[0] {
                        idx = idx.wrapping_add((self.scalar(0, rr, slot, stage, pos.wrapping_add(pairs)) as u32).wrapping_add(half));
                    }
                    idx = idx.wrapping_mul(base);
                    if act[1] {
                        idx = idx.wrapping_add((self.scalar(1, rr, slot, stage, pos.wrapping_add(pairs)) as u32).wrapping_add(half));
                    }
                    k += 2;
                    pairs += 1;
                }
                *pos = pos.wrapping_add(pairs);
                if k < cnt {
                    idx = idx.wrapping_mul(base);
                    if act[(*phase & 1) as usize] {
                        idx = idx.wrapping_add((self.scalar(*phase as usize, rr, slot, stage, *pos) as u32).wrapping_add(half));
                    }
                    *phase += 1;
                    if *phase == 2 {
                        *phase = 0;
                        *pos = pos.wrapping_add(1);
                    }
                }
                self.put_entry(b, idx)?;
            }
            remaining -= cnt;
        }
        Ok(true)
    }

    fn classify(&mut self, su: &Setup, j: usize, i: usize, classwords: usize, rr: usize, classif: u32, classbook: usize) -> R<()> {
        let mut val = 0u32;
        for d in 0..classwords {
            let p = i + d;
            let c = dec_tree(&mut self.rcm, &mut self.bigp, 0x6225c + rr * 16 + p * 32, 4) as i32;
            if let Some(x) = self.s.cls[j].get_mut(p) {
                *x = c;
            }
            val = val.wrapping_mul(classif).wrapping_add(c as u32);
        }
        let (code, len) = match su.books.get(classbook) {
            Some(b) => b.code_at(val as usize, false),
            None => (0, 0),
        };
        self.put_bits(code, len)
    }

    /// 0x10019ff0: residue decode for one submap.
    fn residue(&mut self, su: &Setup, chans: &[usize], zero: &[u8], n: i32, ri: usize) -> R<()> {
        let r = match su.residues.get(ri) {
            Some(r) => r,
            None => return err("bad residue"),
        };
        let classwords = su.books.get(r.classbook as usize).map(|b| b.dim).unwrap_or(0).max(0) as usize;
        if r.psize == 0 {
            return err("bad residue partition size");
        }
        let partvals = (r.end.wrapping_sub(r.begin) / r.psize) as i32;
        let rr = ri & 3;
        let nch = chans.len();
        let book_for = |c: i32, s: usize| -> Option<&Book> {
            let bk = r.books.get(c as usize)?[s];
            if bk < 0 {
                return None;
            }
            let b = su.books.get(bk as usize)?;
            if b.sparse && b.used.is_empty() {
                return None;
            }
            Some(b)
        };
        // a single-channel type 2 residue takes the type 1 path (0x1001b343)
        let rtype = if r.rtype == 2 && nch == 1 { 1 } else { r.rtype };
        match rtype {
            0 => err("residue type 0 not supported"),
            1 => {
                for s in 0..8usize {
                    let mut i = 0i32;
                    while i < partvals {
                        if s == 0 {
                            for (j, &c) in chans.iter().enumerate() {
                                if zero[j] == 0 {
                                    self.classify(su, c, i as usize, classwords, rr, r.classif as u32, r.classbook as usize)?;
                                }
                            }
                        }
                        for d in 0..classwords as i32 {
                            let p = i + d;
                            if p >= partvals {
                                break;
                            }
                            for (j, &c) in chans.iter().enumerate() {
                                if zero[j] != 0 {
                                    continue;
                                }
                                let cv = self.s.cls[c].get(p as usize).copied().unwrap_or(0);
                                let bk = match book_for(cv, s) {
                                    Some(b) => b,
                                    None => continue,
                                };
                                let dim = bk.dim;
                                let off = r.begin.wrapping_add((p as u32).wrapping_mul(r.psize));
                                let mut k = 0i32;
                                while k < r.psize as i32 {
                                    if !self.vec1(bk, r.psize as i32 - k, off.wrapping_add(k as u32), s as u32, rr as u32)? {
                                        return Ok(());
                                    }
                                    k = k.wrapping_add(dim);
                                    if dim <= 0 {
                                        return err("bad book dimension");
                                    }
                                }
                            }
                        }
                        i += classwords as i32;
                        if classwords == 0 {
                            return err("bad classbook");
                        }
                    }
                }
                Ok(())
            }
            _ => {
                if zero.iter().all(|&z| z != 0) {
                    return Ok(());
                }
                if nch != 2 {
                    return err("residue type 2 (>2 channels) not supported");
                }
                let act = [zero[0] == 0, zero[1] == 0];
                let c0 = chans[0];
                for s in 0..8usize {
                    let mut i = 0i32;
                    while i < partvals {
                        let off0 = (i as u32).wrapping_mul(r.psize).wrapping_add(r.begin);
                        let mut phase = off0 & 1;
                        let mut pos = ((off0 as i32) >> 1) as u32;
                        if s == 0 {
                            self.classify(su, c0, i as usize, classwords, rr, r.classif as u32, r.classbook as usize)?;
                        }
                        for _ in 0..classwords {
                            if i >= partvals {
                                break;
                            }
                            let cv = self.s.cls[c0].get(i as usize).copied().unwrap_or(0);
                            match book_for(cv, s) {
                                None => {
                                    let o = (i as u32).wrapping_mul(r.psize).wrapping_add(r.begin).wrapping_add(r.psize);
                                    phase = o & 1;
                                    pos = ((o as i32) >> 1) as u32;
                                }
                                Some(bk) => {
                                    if !self.vec2(bk, act, &mut phase, &mut pos, n, r.psize as i32, s as u32, rr as u32)? {
                                        return Ok(());
                                    }
                                }
                            }
                            i += 1;
                        }
                        if classwords == 0 {
                            return err("bad classbook");
                        }
                    }
                }
                Ok(())
            }
        }
    }
}

struct BitReader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    fn r(&mut self, n: u32) -> u32 {
        let mut v = 0u32;
        for i in 0..n.min(32) {
            let b = self.d.get(self.pos >> 3).map(|x| (x >> (self.pos & 7)) & 1).unwrap_or(0) as u32;
            v |= b << i;
            self.pos += 1;
        }
        v
    }
    fn overrun(&self) -> bool {
        self.pos > self.d.len() * 8
    }
}

fn finish_floor(f: &mut Floor1) {
    let mut idx: Vec<usize> = (0..f.xs.len()).collect();
    idx.sort_by_key(|&i| f.xs[i]);
    f.order = idx.iter().map(|&i| i as u8).collect();
}

/// Canonical Vorbis codewords (LSB-first) for the given lengths (0xff =
/// unused entry). None if the lengths overspecify the tree.
fn make_codes(lengths: &[u8]) -> Option<Vec<u32>> {
    let mut codes = vec![0u32; lengths.len()];
    let mut exit = [0u32; 33];
    let mut it = lengths.iter().enumerate().filter(|(_, l)| **l != 0xff);
    let (p0, &l0) = match it.next() {
        Some(x) => x,
        None => return Some(codes),
    };
    if l0 == 0 || l0 > 32 {
        return None;
    }
    codes[p0] = 0;
    for i in 1..=l0 as usize {
        exit[i] = 1u32 << (32 - i);
    }
    for (p, &l) in it {
        if l == 0 || l > 32 {
            return None;
        }
        let mut i = l as usize;
        while i > 0 && exit[i] == 0 {
            i -= 1;
        }
        if i == 0 {
            return None;
        }
        let code = exit[i];
        exit[i] = 0;
        codes[p] = code.reverse_bits();
        for j in i + 1..=l as usize {
            exit[j] = code.wrapping_add(1u32 << (32 - j));
        }
    }
    Some(codes)
}

/// floor(entries^(1/dim)).
fn lookup1_values(entries: i32, dim: i32) -> i32 {
    if entries <= 0 || dim <= 0 {
        return 0;
    }
    let mut v = (entries as f64).powf(1.0 / dim as f64).floor() as i64;
    let pw = |x: i64| -> i128 {
        let mut a: i128 = 1;
        for _ in 0..dim {
            a = a.saturating_mul(x as i128);
            if a > i64::MAX as i128 {
                break;
            }
        }
        a
    };
    while v > 0 && pw(v) > entries as i128 {
        v -= 1;
    }
    while pw(v + 1) <= entries as i128 {
        v += 1;
    }
    v as i32
}

#[cfg(test)]
mod tests;

/// FreeArc `mpzz` / `oggre` codec: ProFrager OGGRE lossless Ogg Vorbis recompression.
pub struct OggreCodec;

impl crate::codec::CodecDecoder for OggreCodec {
    fn info(&self) -> crate::codec::CodecInfo {
        crate::codec::CodecInfo {
            name: "oggre".to_string(),
            kind: crate::codec::CodecKind::Native,
            available: true,
            description: "ProFrager OGGRE lossless Ogg Vorbis recompression (pure Rust)".to_string(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn std::io::Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> crate::error::Result<u64> {
        let mut raw = Vec::new();
        input.read_to_end(&mut raw)?;
        decode_oggre_to(&raw, output).map_err(|e| crate::error::FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("oggre: {e}"),
        })
    }
}
