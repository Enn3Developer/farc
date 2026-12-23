//! Native decoder for bzip3 streams (`bz3` / `bz3s` in repack `arc.ini` files).
//!
//! Written from the format, not ported from the (LGPL) reference implementation.
//!
//! # Stream
//! `"BZ3v1"`, `u32` maximum block size, then blocks until EOF: `u32` packed size, `u32` original
//! size, payload. All integers are little-endian.
//!
//! # Block payload
//! `u32` CRC-32C (initial value 1, no final inversion) of the original data and `u32` BWT index.
//! Index `-1` marks a verbatim block of at most 64 bytes. Otherwise a model byte follows (bit 1:
//! LZP was applied, bit 2: RLE was applied), the size after LZP and the size after RLE for the
//! stages in use, and the range-coded BWT output. Decoding undoes: context mixing, BWT, LZP, RLE.
//!
//! Blocks are independent, so they are decoded in parallel and written in order.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::{Mutex, OnceLock, mpsc};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

const MAGIC: &[u8; 5] = b"BZ3v1";
const MIN_BLOCK: usize = 65 << 10;
const MAX_BLOCK: usize = 511 << 20;
const VERBATIM_MAX: usize = 64;
const MODEL_LZP: u8 = 2;
const MODEL_RLE: u8 = 4;
/// Memory all block workers together may use, unless a single block needs more.
const WORKER_MEMORY: usize = 4 << 30;

type Res<T> = std::result::Result<T, &'static str>;

fn le32(b: &[u8], at: usize) -> Res<u32> {
    let s = b.get(at..at + 4).ok_or("truncated block header")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Largest size a block may have between stages.
fn bound(block: usize) -> usize {
    block + block / 50 + 50
}

// ---------------------------------------------------------------------------------------------
// CRC-32C

fn crc32c(data: &[u8]) -> u32 {
    static TABLES: OnceLock<[[u32; 256]; 8]> = OnceLock::new();
    let t = TABLES.get_or_init(|| {
        let mut t = [[0u32; 256]; 8];
        for i in 0..256usize {
            let mut c = i as u32;
            for _ in 0..8 {
                c = (c >> 1) ^ (0x82F6_3B78 & (c & 1).wrapping_neg());
            }
            t[0][i] = c;
        }
        for k in 1..8 {
            for i in 0..256usize {
                let p = t[k - 1][i];
                t[k][i] = (p >> 8) ^ t[0][(p & 0xFF) as usize];
            }
        }
        t
    });
    let mut crc = 1u32;
    let mut chunks = data.chunks_exact(8);
    for c in &mut chunks {
        let lo = crc ^ u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        crc = t[7][(lo & 0xFF) as usize]
            ^ t[6][(lo >> 8 & 0xFF) as usize]
            ^ t[5][(lo >> 16 & 0xFF) as usize]
            ^ t[4][(lo >> 24) as usize]
            ^ t[3][c[4] as usize]
            ^ t[2][c[5] as usize]
            ^ t[1][c[6] as usize]
            ^ t[0][c[7] as usize];
    }
    for &b in chunks.remainder() {
        crc = (crc >> 8) ^ t[0][((crc ^ u32::from(b)) & 0xFF) as usize];
    }
    crc
}

// ---------------------------------------------------------------------------------------------
// Entropy decoder: a binary range coder over three mixed order-0/1/2 models and an APM stage.

struct Models {
    order0: [u16; 256],
    order1: Box<[[u16; 256]; 256]>,
    /// Interpolated 17-point correction curves, indexed by partial symbol and "in a run" flag.
    apm: Box<[[[u16; 17]; 2]; 256]>,
}

impl Models {
    fn new() -> Self {
        let curve: [u16; 17] = std::array::from_fn(|k| (k * 4096).min(65535) as u16);
        Self {
            order0: [1 << 15; 256],
            order1: Box::new([[1 << 15; 256]; 256]),
            apm: Box::new([[curve; 2]; 256]),
        }
    }
}

/// Move a 16-bit probability towards 1 (`bit`) or 0 by `1 / 2^rate` of the distance.
#[inline(always)]
fn adapt(p: &mut u16, bit: bool, rate: u32) {
    *p = if bit { *p + ((*p ^ 0xFFFF) >> rate) } else { *p - (*p >> rate) };
}

fn decode_entropy(input: &[u8], out: &mut [u8]) {
    let mut models = Models::new();
    let Models { order0, order1, apm } = &mut models;
    let mut src = input.iter();
    // Reading past the end adds -1, as an EOF from `getc` would.
    let mut next = || src.next().map_or(u32::MAX, |&b| u32::from(b));
    let mut code = 0u32;
    for _ in 0..4 {
        code = (code << 8).wrapping_add(next());
    }
    let (mut low, mut high) = (0u32, u32::MAX);
    let (mut c1, mut c2) = (0usize, 0usize);
    let mut run = 0u32;

    for dst in out {
        run = if c1 == c2 { run + 1 } else { 0 };
        let in_run = usize::from(run > 2);
        let o2 = order1[c2];
        let o1 = &mut order1[c1];
        let mut ctx = 1usize;
        while ctx < 256 {
            let (p0, p1) = (&mut order0[ctx], &mut o1[ctx]);
            let p = ((u32::from(*p0) + u32::from(*p1)) * 7 + u32::from(o2[ctx]) * 2) >> 4;
            let slot = (p >> 12) as usize;
            let curve = &mut apm[ctx][in_run];
            let (a, b) = (i32::from(curve[slot]), i32::from(curve[slot + 1]));
            let refined = a + (((b - a) * (p & 4095) as i32) >> 12);
            let prob = refined as u32 * 3 + p;
            let mid = low + ((u64::from(high - low) * u64::from(prob)) >> 18) as u32;
            let bit = code <= mid;
            if bit { high = mid } else { low = mid + 1 }
            while (low ^ high) < 1 << 24 {
                low <<= 8;
                high = high << 8 | 0xFF;
                code = (code << 8).wrapping_add(next());
            }
            adapt(p0, bit, 2);
            adapt(p1, bit, 4);
            adapt(&mut curve[slot], bit, 6);
            adapt(&mut curve[slot + 1], bit, 6);
            ctx = ctx * 2 + usize::from(bit);
        }
        c2 = c1;
        c1 = ctx & 255;
        *dst = c1 as u8;
    }
}

// ---------------------------------------------------------------------------------------------
// Inverse BWT

/// Invert the transform. Rows are the sorted suffixes including the empty one (row 0); `bwt` is
/// the last column without the sentinel, which belongs to row `index`.
///
/// Decodes two bytes per random memory access: `next2[row]` is the row two bytes further into
/// the text, and the two bytes themselves follow from which bigram bucket the row lies in.
fn inverse_bwt(bwt: &[u8], index: usize, out: &mut [u8]) -> Res<()> {
    let n = bwt.len();
    if n <= 1 {
        out.copy_from_slice(bwt);
        return Ok(());
    }
    if index == 0 || index > n {
        return Err("invalid BWT index");
    }
    let last = |row: usize| if row < index { bwt[row] } else { bwt[row - 1] };

    let mut first_row = [0usize; 257];
    for &b in bwt {
        first_row[usize::from(b) + 1] += 1;
    }
    first_row[0] = 1;
    for c in 0..256 {
        first_row[c + 1] += first_row[c];
    }

    // Size of every bigram bucket (first byte major). The one-byte suffix has no second byte; it
    // is the first row of its byte's bucket.
    let tail = usize::from(bwt[0]);
    let mut bucket = vec![0u32; 65537];
    for c in 0..256 {
        for row in first_row[c]..first_row[c + 1] {
            if row != index {
                bucket[(usize::from(last(row)) << 8 | c) + 1] += 1;
            }
        }
    }
    bucket[0] = 1;
    for w in 0..65536 {
        if w == tail << 8 {
            bucket[w] += 1;
        }
        bucket[w + 1] += bucket[w];
    }
    debug_assert_eq!(bucket[65536] as usize, n + 1);

    let mut next2 = vec![0u32; n + 1];
    let mut row_of = first_row;
    let mut fill = bucket.clone();
    for row2 in 0..=n {
        if row2 == index {
            continue;
        }
        let c = usize::from(last(row2));
        let row1 = row_of[c];
        row_of[c] += 1;
        // Row 1 of the one-byte suffix has no predecessor bigram that starts at row 0's text.
        if row1 != index {
            let slot = &mut fill[usize::from(last(row1)) << 8 | c];
            next2[*slot as usize] = row2 as u32;
            *slot += 1;
        }
    }
    drop(fill);

    // Coarse map from row to the first bigram whose bucket may contain it.
    let shift = (usize::BITS - n.leading_zeros()).saturating_sub(17);
    let mut coarse = vec![0u16; (n >> shift) + 1];
    let mut w = 0usize;
    for (i, e) in coarse.iter_mut().enumerate() {
        while (bucket[w + 1] as usize) <= i << shift {
            w += 1;
        }
        *e = w as u16;
    }

    let mut row = index;
    let mut pairs = out.chunks_exact_mut(2);
    for pair in &mut pairs {
        let mut w = usize::from(coarse[row >> shift]);
        while bucket[w + 1] as usize <= row {
            w += 1;
        }
        pair.copy_from_slice(&(w as u16).to_be_bytes());
        row = next2[row] as usize;
    }
    if let [b] = pairs.into_remainder() {
        *b = bwt[0];
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// LZP and RLE

const LZP_BITS: u32 = 18;
const LZP_MIN_MATCH: usize = 40;
const LZP_MARK: u8 = 0xF2;

fn lzp_context(out: &[u8]) -> u32 {
    let n = out.len();
    u32::from_be_bytes([out[n - 4], out[n - 3], out[n - 2], out[n - 1]])
}

fn decode_lzp(input: &[u8], max: usize) -> Res<Vec<u8>> {
    if input.len() < 4 || max < 4 {
        return Err("LZP data too short");
    }
    let mut lut = vec![0u32; 1 << LZP_BITS];
    let mut out = Vec::with_capacity(max);
    out.extend_from_slice(&input[..4]);
    let mut ctx = lzp_context(&out);
    let mut at = 4;
    while at < input.len() && out.len() < max {
        let hash = (ctx >> 15 ^ ctx ^ ctx >> 3) & ((1 << LZP_BITS) - 1);
        let entry = &mut lut[hash as usize];
        let reference = std::mem::replace(entry, out.len() as u32) as usize;
        let mut byte = input[at];
        at += 1;
        if byte == LZP_MARK && reference > 0 {
            byte = *input.get(at).ok_or("truncated LZP match")?;
            if byte != 255 {
                let mut len = LZP_MIN_MATCH;
                loop {
                    let part = *input.get(at).ok_or("truncated LZP match")?;
                    at += 1;
                    len = len.saturating_add(usize::from(part));
                    if part != 254 {
                        break;
                    }
                }
                let mut len = len.min(max - out.len());
                // An overlapping match repeats itself: the copyable part doubles every round.
                while len > 0 {
                    let part = len.min(out.len() - reference);
                    out.extend_from_within(reference..reference + part);
                    len -= part;
                }
                ctx = lzp_context(&out);
                continue;
            }
            at += 1;
            byte = LZP_MARK;
        }
        out.push(byte);
        ctx = ctx << 8 | u32::from(byte);
    }
    Ok(out)
}

fn decode_rle(input: &[u8], size: usize) -> Res<Vec<u8>> {
    let (has_run, data) = input.split_at_checked(32).ok_or("RLE data too short")?;
    let mut out = Vec::with_capacity(size);
    let mut src = data.iter();
    while out.len() < size {
        let &byte = src.next().ok_or("truncated RLE data")?;
        let mut run = 1usize;
        if has_run[usize::from(byte >> 3)] & 1 << (byte & 7) != 0 {
            loop {
                let &part = src.next().ok_or("truncated RLE data")?;
                run = run.saturating_add(usize::from(part));
                if part != 255 {
                    break;
                }
            }
        }
        out.resize(out.len() + run.min(size - out.len()), byte);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------------------------
// Blocks and stream

fn decode_block(block: &[u8], orig_size: usize, block_size: usize) -> Res<Vec<u8>> {
    let crc = le32(block, 0)?;
    let index = le32(block, 4)?;
    let data = if index == u32::MAX {
        if block.len() - 8 != orig_size || orig_size > VERBATIM_MAX {
            return Err("invalid verbatim block");
        }
        block[8..].to_vec()
    } else {
        let model = *block.get(8).ok_or("truncated block header")?;
        let mut at = 9;
        let mut stage_size = |flag: u8| -> Res<Option<usize>> {
            if model & flag == 0 {
                return Ok(None);
            }
            let size = le32(block, at)? as usize;
            at += 4;
            if size > bound(block_size) {
                return Err("intermediate size exceeds the block size");
            }
            Ok(Some(size))
        };
        let lzp_size = stage_size(MODEL_LZP)?;
        let rle_size = stage_size(MODEL_RLE)?;

        let mut coded = vec![0u8; lzp_size.or(rle_size).unwrap_or(orig_size)];
        decode_entropy(&block[at..], &mut coded);
        let mut data = vec![0u8; coded.len()];
        inverse_bwt(&coded, index as usize, &mut data)?;
        drop(coded);
        if lzp_size.is_some() {
            data = decode_lzp(&data, rle_size.unwrap_or(orig_size))?;
        }
        if rle_size.is_some() {
            data = decode_rle(&data, orig_size)?;
        }
        data
    };
    if data.len() != orig_size {
        return Err("block size mismatch");
    }
    if crc32c(&data) != crc {
        return Err("CRC-32C mismatch");
    }
    Ok(data)
}

fn corrupted(offset: u64, reason: &str) -> FarcError {
    FarcError::CorruptedBlock { offset, reason: format!("bzip3: {reason}") }
}

/// Fill `buf` as far as the input goes; returns the number of bytes read.
fn read_up_to(input: &mut dyn Read, buf: &mut [u8]) -> Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match input.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(got)
}

struct Job {
    seq: u64,
    offset: u64,
    orig_size: usize,
    data: Vec<u8>,
}

/// Decode a whole bzip3 stream; returns the number of bytes written.
pub fn decode_bzip3_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut header = [0u8; 9];
    match read_up_to(input, &mut header)? {
        0 => return Ok(0),
        9 => {}
        _ => return Err(FarcError::UnexpectedEof("bzip3 stream header")),
    }
    if &header[..5] != MAGIC {
        return Err(corrupted(0, "invalid signature"));
    }
    let block_size = u32::from_le_bytes([header[5], header[6], header[7], header[8]]) as usize;
    if !(MIN_BLOCK..=MAX_BLOCK).contains(&block_size) {
        return Err(corrupted(5, "invalid block size"));
    }

    // Per block: packed, coded and decoded data plus 4 bytes per row for the inverse BWT.
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let workers = cpus.min(WORKER_MEMORY / (block_size * 7)).max(1);
    let (job_tx, job_rx) = mpsc::sync_channel::<Job>(0);
    let job_rx = Mutex::new(job_rx);
    let (done_tx, done_rx) = mpsc::channel::<(u64, u64, Res<Vec<u8>>)>();

    std::thread::scope(|scope| {
        // Owned by this closure so that returning early hangs up on the workers.
        let job_tx = job_tx;
        let done_rx = done_rx;
        let mut spawned = 0usize;
        let spawn_worker = || {
            let done_tx = done_tx.clone();
            let job_rx = &job_rx;
            scope.spawn(move || {
                loop {
                    let job = job_rx.lock().unwrap().recv();
                    let Ok(job) = job else { break };
                    let data = decode_block(&job.data, job.orig_size, block_size);
                    if done_tx.send((job.seq, job.offset, data)).is_err() {
                        break;
                    }
                }
            });
        };

        let mut pending = BTreeMap::new();
        let (mut sent, mut written_blocks, mut written) = (0u64, 0u64, 0u64);
        let mut offset = 9u64;
        let mut eof = false;
        loop {
            while !eof && sent - written_blocks < workers as u64 {
                let mut head = [0u8; 8];
                match read_up_to(input, &mut head)? {
                    0 => {
                        eof = true;
                        break;
                    }
                    8 => {}
                    _ => return Err(FarcError::UnexpectedEof("bzip3 block header")),
                }
                let packed = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
                let orig_size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
                if packed > bound(block_size) || orig_size > block_size {
                    return Err(corrupted(offset, "inconsistent block sizes"));
                }
                let mut data = vec![0u8; packed];
                if read_up_to(input, &mut data)? != packed {
                    return Err(FarcError::UnexpectedEof("bzip3 block"));
                }
                if spawned < workers {
                    spawn_worker();
                    spawned += 1;
                }
                let _ = job_tx.send(Job { seq: sent, offset, orig_size, data });
                sent += 1;
                offset += 8 + packed as u64;
            }
            if sent == written_blocks {
                return Ok(written);
            }
            let (seq, at, data) = done_rx
                .recv()
                .map_err(|_| corrupted(offset, "decoder thread terminated"))?;
            pending.insert(seq, data.map_err(|e| corrupted(at, e))?);
            while let Some(data) = pending.remove(&written_blocks) {
                output.write_all(&data)?;
                written += data.len() as u64;
                written_blocks += 1;
            }
        }
    })
}

pub struct Bzip3Codec;

impl CodecDecoder for Bzip3Codec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "bz3".to_string(),
            kind: CodecKind::Native,
            description: "Native multi-threaded bzip3 (BZ3v1) decoder".to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        decode_bzip3_stream(input, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Straightforward forward transform matching [`inverse_bwt`].
    fn bwt(text: &[u8]) -> (Vec<u8>, usize) {
        let mut rows: Vec<usize> = (0..=text.len()).collect();
        rows.sort_by_key(|&i| &text[i..]);
        let index = rows.iter().position(|&i| i == 0).unwrap();
        (rows.iter().filter(|&&i| i > 0).map(|&i| text[i - 1]).collect(), index)
    }

    #[test]
    fn inverse_bwt_roundtrips() {
        let mut texts: Vec<Vec<u8>> = vec![
            b"a".to_vec(),
            b"ab".to_vec(),
            b"banana".to_vec(),
            b"abracadabra".to_vec(),
            vec![0; 33],
            vec![255; 34],
        ];
        let mut x = 1u32;
        for (len, mask) in [(1000, 1), (1001, 3), (3000, 0xFF)] {
            texts.push((0..len).map(|_| {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (x >> 24 & mask) as u8
            }).collect());
        }
        for text in texts {
            let (last, index) = bwt(&text);
            let mut out = vec![0; text.len()];
            inverse_bwt(&last, index, &mut out).unwrap();
            assert_eq!(out, text);
        }
    }

    #[test]
    fn corrupt_bwt_does_not_panic() {
        for index in 0..12 {
            let _ = inverse_bwt(b"zzzyabcabca", index, &mut [0; 11]);
        }
    }

    #[test]
    fn rejects_malformed_streams() {
        let decode = |mut s: &[u8]| decode_bzip3_stream(&mut s, &mut Vec::new());
        assert_eq!(decode(b"").unwrap(), 0);
        assert!(decode(b"BZ3v1").is_err());
        assert!(decode(b"BZ3v2\0\0\x10\0").is_err());
        assert!(decode(b"BZ3v1\0\0\0\0").is_err());
        assert!(decode(b"BZ3v1\0\0\x10\0\xff\xff\xff\xff\x01\0\0\0").is_err());
        assert!(decode(b"BZ3v1\0\0\x10\0\x0a\0\0\0\x05\0\0\0abc").is_err());
    }

    /// Fixtures written by the reference bzip3 encoder (see `tests/fixtures/bzip3`).
    #[test]
    fn decodes_reference_streams() {
        let text: Vec<u8> = fixture_text();
        for (name, packed, want) in [
            ("text", &include_bytes!("../../tests/fixtures/bzip3/text.bz3")[..], &text[..]),
            ("tiny", &include_bytes!("../../tests/fixtures/bzip3/tiny.bz3")[..], &b"hello bzip3"[..]),
        ] {
            let mut out = Vec::new();
            decode_bzip3_stream(&mut &packed[..], &mut out).unwrap();
            assert!(out == want, "{name}");
            // Any damage must surface as an error, never as wrong data or a panic.
            for at in (9..packed.len()).step_by(packed.len() / 40 + 1) {
                let mut bad = packed.to_vec();
                bad[at] ^= 0x55;
                let mut out = Vec::new();
                assert!(decode_bzip3_stream(&mut &bad[..], &mut out).is_err() || out == want);
            }
        }
    }

    /// What `text.bz3` was made from, 200,000 bytes: skewed noise, long repeats (LZP, including
    /// its escape byte 0xF2) and a run.
    fn fixture_text() -> Vec<u8> {
        let mut x = 7u32;
        let mut v: Vec<u8> = (0..40_000).map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let r = x >> 24;
            if r < 8 { 0xF2 } else { b'a' + (r * r >> 12) as u8 }
        }).collect();
        for _ in 0..3 {
            v.extend_from_within(1000..31_000);
        }
        v.resize(170_000, 0);
        v.extend_from_within(5..30_005);
        v
    }
}
