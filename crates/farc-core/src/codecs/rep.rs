//! Pure-Rust decoder for FreeArc's **`rep`** long-range LZ77 deduplication codec
//! (`Compression/REP/rep.cpp` by Bulat Ziganshin).
//!
//! Stream layout:
//! - `u32 LE`: `block_size` (sliding dictionary size in bytes)
//! - Sequence of blocks until `compr_size == 0`:
//!   - `u32 LE`: `compr_size`
//!   - `compr_size` bytes:
//!     - `i32 LE`: `num` (number of LZ matches in this block)
//!     - `num × i32 LE`: `lens[i]`
//!     - `num × i32 LE`: `offsets[i]` (backward distance in the circular dictionary)
//!     - `(num + 1) × i32 LE`: `datalens[i]` (interleaved literal run lengths)
//!     - raw literal bytes (`sum(datalens)` bytes)

use std::io::{Read, Write};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

/// Maximum accepted dictionary size (2 GiB) to guard against corrupt headers.
const MAX_REP_DICT_SIZE: usize = 2 * 1024 * 1024 * 1024;
/// Maximum accepted single compressed block size (256 MiB).
const MAX_REP_BLOCK_SIZE: usize = 256 * 1024 * 1024;
/// Flush output to downstream writer in 256 KiB chunks.
const FLUSH_CHUNK: usize = 256 * 1024;

fn read_u32_le(r: &mut dyn Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

/// Circular dictionary buffer that grows lazily up to `capacity` bytes so
/// corrupt streams declaring a huge `block_size` do not trigger OOM.
struct RingDict {
    buf: Vec<u8>,
    cap: usize,
    pos: usize,
    total_written: usize,
    out_batch: Vec<u8>,
}

impl RingDict {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap.min(64 * 1024)),
            cap,
            pos: 0,
            total_written: 0,
            out_batch: Vec::with_capacity(FLUSH_CHUNK),
        }
    }

    fn flush(&mut self, w: &mut dyn Write) -> Result<()> {
        if !self.out_batch.is_empty() {
            w.write_all(&self.out_batch)?;
            self.out_batch.clear();
        }
        Ok(())
    }

    fn push_literals(&mut self, data: &[u8], w: &mut dyn Write) -> Result<()> {
        let mut src = data;
        while !src.is_empty() {
            if self.buf.len() < self.cap {
                let space = self.cap - self.buf.len();
                let take = src.len().min(space);
                self.buf.extend_from_slice(&src[..take]);
                self.pos = self.buf.len() % self.cap;
                self.total_written = self.total_written.saturating_add(take);
                self.emit(&src[..take], w)?;
                src = &src[take..];
            } else {
                let space = self.cap - self.pos;
                let take = src.len().min(space);
                self.buf[self.pos..self.pos + take].copy_from_slice(&src[..take]);
                self.pos = (self.pos + take) % self.cap;
                self.total_written = self.total_written.saturating_add(take);
                self.emit(&src[..take], w)?;
                src = &src[take..];
            }
        }
        Ok(())
    }

    fn copy_match(&mut self, offset: usize, mut len: usize, w: &mut dyn Write) -> Result<()> {
        if offset == 0 || offset > self.cap || offset > self.total_written {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "rep invalid match offset {offset} (written={}, dict={})",
                    self.total_written, self.cap
                ),
            });
        }
        if len == 0 {
            return Ok(());
        }

        // Fast non-overlapping bulk path when `offset >= chunk` and dictionary is full or growing.
        let mut tmp = [0u8; 4096];
        while len > 0 {
            let step = len.min(tmp.len());
            if offset >= step && self.buf.len() == self.cap {
                let mut src_pos = (self.pos + self.cap - offset) % self.cap;
                let mut rem = step;
                let mut filled = 0;
                while rem > 0 {
                    let avail = (self.cap - src_pos).min(rem);
                    tmp[filled..filled + avail]
                        .copy_from_slice(&self.buf[src_pos..src_pos + avail]);
                    src_pos = (src_pos + avail) % self.cap;
                    filled += avail;
                    rem -= avail;
                }
                self.push_literals(&tmp[..step], w)?;
                len -= step;
            } else {
                // Overlapping or still-growing dictionary: byte-by-byte LZ copy.
                let mut produced = 0;
                for _ in 0..step {
                    let b = if self.buf.len() < self.cap {
                        let idx = self.buf.len() - offset;
                        let byte = self.buf[idx];
                        self.buf.push(byte);
                        self.pos = self.buf.len() % self.cap;
                        byte
                    } else {
                        let src_idx = (self.pos + self.cap - offset) % self.cap;
                        let byte = self.buf[src_idx];
                        self.buf[self.pos] = byte;
                        self.pos = (self.pos + 1) % self.cap;
                        byte
                    };
                    tmp[produced] = b;
                    produced += 1;
                    self.total_written = self.total_written.saturating_add(1);
                }
                self.emit(&tmp[..produced], w)?;
                len -= step;
            }
        }
        Ok(())
    }

    #[inline]
    fn emit(&mut self, bytes: &[u8], w: &mut dyn Write) -> Result<()> {
        if self.out_batch.len() + bytes.len() >= FLUSH_CHUNK {
            if !self.out_batch.is_empty() {
                w.write_all(&self.out_batch)?;
                self.out_batch.clear();
            }
            if bytes.len() >= FLUSH_CHUNK {
                w.write_all(bytes)?;
                return Ok(());
            }
        }
        self.out_batch.extend_from_slice(bytes);
        Ok(())
    }
}

/// Decode a FreeArc `rep` stream from `input` into `output`.
pub fn decode_rep_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let block_size = read_u32_le(input)? as usize;
    if block_size == 0 || block_size > MAX_REP_DICT_SIZE {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("rep invalid dictionary block_size: {block_size}"),
        });
    }

    let mut dict = RingDict::new(block_size);
    let mut block_buf: Vec<u8> = Vec::new();
    let mut total_out: u64 = 0;

    loop {
        let compr_size = read_u32_le(input)? as usize;
        if compr_size == 0 {
            break;
        }
        if compr_size < 8 || compr_size > MAX_REP_BLOCK_SIZE {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("rep invalid compressed block size: {compr_size}"),
            });
        }

        block_buf.resize(compr_size, 0);
        input.read_exact(&mut block_buf)?;

        let num_i32 = i32::from_le_bytes(block_buf[0..4].try_into().unwrap());
        if num_i32 < 0 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("rep negative match count: {num_i32}"),
            });
        }
        let num = num_i32 as usize;

        // Tables: num lens + num offsets + (num + 1) datalens = (3*num + 1) * 4 bytes after `num`.
        let tables_bytes = num
            .checked_mul(3)
            .and_then(|v| v.checked_add(1))
            .and_then(|v| v.checked_mul(4))
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| FarcError::CorruptedBlock {
                offset: 0,
                reason: "rep header table size overflow".to_string(),
            })?;
        if tables_bytes > compr_size {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "rep header tables ({tables_bytes} B) exceed block size ({compr_size} B)"
                ),
            });
        }

        let lens_off = 4;
        let offsets_off = lens_off + num * 4;
        let datalens_off = offsets_off + num * 4;
        let mut lit_pos = tables_bytes;

        let read_i32_at = |off: usize| -> i32 {
            i32::from_le_bytes(block_buf[off..off + 4].try_into().unwrap())
        };

        for i in 0..=num {
            let dlen_i32 = read_i32_at(datalens_off + i * 4);
            if dlen_i32 < 0 {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("rep negative literal length: {dlen_i32}"),
                });
            }
            let dlen = dlen_i32 as usize;
            let lit_end = lit_pos.checked_add(dlen).ok_or_else(|| FarcError::CorruptedBlock {
                offset: 0,
                reason: "rep literal slice overflow".to_string(),
            })?;
            if lit_end > compr_size {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: "rep literal slice exceeds block bounds".to_string(),
                });
            }
            if dlen > 0 {
                dict.push_literals(&block_buf[lit_pos..lit_end], output)?;
                total_out += dlen as u64;
                lit_pos = lit_end;
            }

            if i == num {
                break;
            }

            let mlen_i32 = read_i32_at(lens_off + i * 4);
            let moff_i32 = read_i32_at(offsets_off + i * 4);
            if mlen_i32 < 0 || moff_i32 <= 0 {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("rep invalid match (len={mlen_i32}, offset={moff_i32})"),
                });
            }
            let mlen = mlen_i32 as usize;
            let moff = moff_i32 as usize;
            dict.copy_match(moff, mlen, output)?;
            total_out += mlen as u64;
        }
    }

    dict.flush(output)?;
    Ok(total_out)
}

/// Native Rust FreeArc `rep` codec decoder.
pub struct RepCodec;

impl CodecDecoder for RepCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "rep".to_string(),
            kind: CodecKind::Native,
            available: true,
            description: "FreeArc REP long-range LZ77 deduplicator (pure Rust)".to_string(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        decode_rep_stream(input, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_rep_block(
        lens: &[i32],
        offsets: &[i32],
        datalens: &[i32],
        literals: &[u8],
    ) -> Vec<u8> {
        assert_eq!(lens.len(), offsets.len());
        assert_eq!(datalens.len(), lens.len() + 1);
        let mut blk = Vec::new();
        blk.extend_from_slice(&(lens.len() as i32).to_le_bytes());
        for &v in lens {
            blk.extend_from_slice(&v.to_le_bytes());
        }
        for &v in offsets {
            blk.extend_from_slice(&v.to_le_bytes());
        }
        for &v in datalens {
            blk.extend_from_slice(&v.to_le_bytes());
        }
        blk.extend_from_slice(literals);
        let mut out = Vec::with_capacity(4 + blk.len());
        out.extend_from_slice(&(blk.len() as u32).to_le_bytes());
        out.extend_from_slice(&blk);
        out
    }

    #[test]
    fn decodes_rep_matches_rle_overlap_and_ring_wrap() {
        // Small 16-byte ring buffer to exercise wrap-around and overlapping RLE match.
        let mut stream = Vec::new();
        stream.extend_from_slice(&16u32.to_le_bytes()); // block_size = 16

        // Block 1: literal "ABCD" (4), match off=4 len=8 => "ABCDABCD" (overlapping!),
        // literal "EFGH" (4), match off=12 len=4 => "ABCD", trailing literal "!" (1)
        let blk1 = build_rep_block(&[8, 4], &[4, 12], &[4, 4, 1], b"ABCDEFGH!");
        stream.extend_from_slice(&blk1);

        // Block 2: match off=5 len=5 (wraps across 16-byte ring: last 5 bytes are "ABCD!")
        let blk2 = build_rep_block(&[5], &[5], &[0, 0], b"");
        stream.extend_from_slice(&blk2);

        // EOF sentinel
        stream.extend_from_slice(&0u32.to_le_bytes());

        let mut out = Vec::new();
        let n = decode_rep_stream(&mut Cursor::new(&stream), &mut out).unwrap();
        let expected = b"ABCDABCDABCDEFGHABCD!ABCD!";
        assert_eq!(out, expected);
        assert_eq!(n as usize, expected.len());
    }

    #[test]
    fn rejects_corrupt_rep_headers_without_oom() {
        // Huge block_size + immediate EOF must succeed cleanly without allocating 1 GiB.
        let mut empty = Vec::new();
        empty.extend_from_slice(&(512 * 1024 * 1024u32).to_le_bytes());
        empty.extend_from_slice(&0u32.to_le_bytes());
        let mut out = Vec::new();
        assert_eq!(decode_rep_stream(&mut Cursor::new(&empty), &mut out).unwrap(), 0);

        // Zero block_size is invalid.
        let bad = 0u32.to_le_bytes();
        assert!(decode_rep_stream(&mut Cursor::new(&bad), &mut out).is_err());

        // Out-of-bounds match offset is rejected.
        let mut bad_off = Vec::new();
        bad_off.extend_from_slice(&64u32.to_le_bytes());
        bad_off.extend_from_slice(&build_rep_block(&[4], &[99], &[2, 0], b"hi"));
        bad_off.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode_rep_stream(&mut Cursor::new(&bad_off), &mut out).is_err());
    }
}
