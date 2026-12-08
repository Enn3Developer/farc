use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

/// `"SREP"` in little-endian (`0x50455253`).
pub const SREP_SIGNATURE: u32 = 0x5045_5253;

const SREP_FORMAT_VERSION1: u32 = 1; // IO-LZ, rounded matches
const _SREP_FORMAT_VERSION2: u32 = 2; // IO-LZ, unrounded matches
const SREP_FORMAT_VERSION3: u32 = 3; // Future-LZ (e.g. `srep:m3f` / `srep:m3yf`)
const SREP_FORMAT_VERSION4: u32 = 4; // Index-LZ (requires seekable footer)

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary spillover file automatically deleted on drop.
struct SpillFile {
    path: PathBuf,
    file: File,
    len: u64,
}

impl SpillFile {
    fn create() -> Result<Self> {
        let id = SPILL_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "farc_srep_spill_{}_{}.tmp",
            std::process::id(),
            id
        ));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        Ok(Self { path, file, len: 0 })
    }

    fn append(&mut self, data: &[u8]) -> Result<u64> {
        let offset = self.len;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(data)?;
        self.len += data.len() as u64;
        Ok(offset)
    }

    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(dst)?;
        Ok(())
    }
}

impl Drop for SpillFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Native Rust streaming decoder for Bulat Ziganshin's **SREP** (SuperREP).
///
/// Supports:
/// - **Future-LZ (v3, `srep:m3f` / `srep:m3yf`)**: 100% streaming with in-RAM priority queue of
///   future matches, zero temporary files on disk by default, and automatic RAII disk spillover
///   when `ram_limit_bytes` is exceeded.
/// - **IO-LZ (v1 & v2)**: history window with fast doubling LZ77 match copy and optional disk
///   spillover under `ram_limit_bytes`.
#[derive(Debug, Clone, Default)]
pub struct SrepCodec {
    ram_limit_bytes: Option<u64>,
}

impl SrepCodec {
    pub fn new() -> Self {
        Self {
            ram_limit_bytes: None,
        }
    }

    pub fn with_ram_limit_mb(ram_limit_mb: Option<u64>) -> Self {
        Self {
            ram_limit_bytes: ram_limit_mb.map(|mb| mb.saturating_mul(1024 * 1024)),
        }
    }

    pub fn with_ram_limit_bytes(ram_limit_bytes: Option<u64>) -> Self {
        Self { ram_limit_bytes }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum SavedMatch {
    /// Intra-block match: source bytes live inside the current block's `out_buf`.
    IntraBlock,
    /// Cross-block match held in RAM.
    InRam(Vec<u8>),
    /// Cross-block match spilled to the temporary spillover file.
    Spilled { offset: u64 },
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct FutureMatch {
    dest: u64,
    src: u64,
    len: usize,
    saved: SavedMatch,
}

impl Ord for FutureMatch {
    fn cmp(&self, other: &Self) -> Ordering {
        // Min-heap by `dest` (reversed for BinaryHeap).
        other
            .dest
            .cmp(&self.dest)
            .then_with(|| other.src.cmp(&self.src))
    }
}

impl PartialOrd for FutureMatch {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// History buffer for IO-LZ v1/v2 that keeps up to `ram_limit` bytes in RAM
/// and spills overflow blocks to an RAII temp file.
struct IoHistory {
    ram: Vec<u8>,
    spill: Option<SpillFile>,
    ram_limit: Option<u64>,
    total_len: u64,
}

impl IoHistory {
    fn new(ram_limit: Option<u64>) -> Self {
        Self {
            ram: Vec::new(),
            spill: None,
            ram_limit,
            total_len: 0,
        }
    }

    fn append(&mut self, data: &[u8]) -> Result<()> {
        let can_fit_ram = self
            .ram_limit
            .map(|lim| (self.ram.len() as u64).saturating_add(data.len() as u64) <= lim)
            .unwrap_or(true);

        if self.spill.is_none() && can_fit_ram {
            self.ram.extend_from_slice(data);
        } else {
            let spill = match self.spill.as_mut() {
                Some(s) => s,
                None => self.spill.insert(SpillFile::create()?),
            };
            spill.append(data)?;
        }
        self.total_len += data.len() as u64;
        Ok(())
    }

    fn read_range(&mut self, start: u64, dst: &mut [u8]) -> Result<()> {
        let ram_len = self.ram.len() as u64;
        let mut cur = start;
        let mut out_off = 0usize;

        if cur < ram_len {
            let take = ((ram_len - cur) as usize).min(dst.len());
            let s = cur as usize;
            dst[..take].copy_from_slice(&self.ram[s..s + take]);
            cur += take as u64;
            out_off += take;
        }

        if out_off < dst.len() {
            let spill = self.spill.as_mut().ok_or_else(|| FarcError::CorruptedBlock {
                offset: cur,
                reason: "SREP IO-LZ history out of bounds".to_string(),
            })?;
            spill.read_at(cur - ram_len, &mut dst[out_off..])?;
        }
        Ok(())
    }
}

/// Fast LZ77 match copy supporting overlapping `src..src+len` -> `dst..dst+len` ranges.
#[inline]
fn copy_lz_within(buf: &mut [u8], src: usize, dst: usize, len: usize) {
    if len == 0 {
        return;
    }
    let dist = dst - src;
    if dist >= len {
        buf.copy_within(src..src + len, dst);
        return;
    }
    // Overlapping copy using exponential doubling (much faster than byte-by-byte).
    buf.copy_within(src..src + dist, dst);
    let mut copied = dist;
    while copied < len {
        let step = copied.min(len - copied);
        buf.copy_within(dst..dst + step, dst + copied);
        copied += step;
    }
}

fn read_u32_slice_or_eof(input: &mut dyn Read, out: &mut [u32]) -> Result<usize> {
    let byte_len = out.len() * 4;
    let mut raw = vec![0u8; byte_len];
    let mut got = 0usize;
    while got < byte_len {
        let n = input.read(&mut raw[got..])?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if got == 0 {
        return Ok(0);
    }
    for (i, chunk) in raw[..got].chunks_exact(4).enumerate() {
        out[i] = u32::from_le_bytes(chunk.try_into().unwrap());
    }
    Ok(got)
}

#[inline]
fn decode_stat_match(
    stats: &[u32],
    cursor: &mut usize,
    future_lz: bool,
    round_matches: bool,
    base_len: u64,
    basic_pos: u64,
) -> (u64, u64, u64, usize) {
    let l1 = if round_matches { base_len } else { 1 };
    let lit_len = stats[*cursor] as u64;
    *cursor += 1;

    let mut offset = stats[*cursor] as u64;
    *cursor += 1;
    if !round_matches {
        offset += (stats[*cursor] as u64) << 32;
        *cursor += 1;
    }
    offset *= l1;

    let len = (stats[*cursor] as u64) * l1 + base_len;
    *cursor += 1;

    if future_lz {
        let src = basic_pos + lit_len;
        let dest = src + offset;
        (lit_len, src, dest, len as usize)
    } else {
        let dest = basic_pos + lit_len;
        let src = (dest / l1) * l1 - offset;
        (lit_len, src, dest, len as usize)
    }
}

impl CodecDecoder for SrepCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "srep".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust SREP (SuperREP) streaming deduplication decoder".to_string(),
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
        let mut header = [0u32; 4];
        let hdr_bytes = read_u32_slice_or_eof(input, &mut header)?;
        if hdr_bytes == 0 {
            return Ok(0);
        }
        if hdr_bytes < 16 {
            return Err(FarcError::UnexpectedEof("SREP archive header"));
        }

        if header[1] != SREP_SIGNATURE {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "invalid SREP signature: expected {SREP_SIGNATURE:#010x}, got {:#010x}",
                    header[1]
                ),
            });
        }

        let format_version = header[2] & 0xFF;
        let hash_num = (header[2] >> 8) & 0xFF;
        let hash_seed_size = ((header[2] >> 16) & 0xFF) as usize;
        let hash_size = if hash_num == 0 {
            0
        } else {
            (((header[2] >> 24) & 0xFF) + 16) as usize
        };
        let base_len = header[3] as u64;

        if format_version == SREP_FORMAT_VERSION4 {
            return Err(FarcError::UnsupportedCodec(
                "srep (Index-LZ v4 requires seekable footer; use Future-LZ v3 / IO-LZ v1-v2)"
                    .to_string(),
            ));
        }
        if !(SREP_FORMAT_VERSION1..=SREP_FORMAT_VERSION3).contains(&format_version) {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("unsupported SREP format version {format_version}"),
            });
        }

        // Skip optional hash seed bytes.
        if hash_seed_size > 0 {
            let mut seed = vec![0u8; hash_seed_size];
            input.read_exact(&mut seed)?;
        }

        let round_matches = format_version == SREP_FORMAT_VERSION1;
        let future_lz = format_version == SREP_FORMAT_VERSION3;
        let stats_per_match = if round_matches { 3usize } else { 4usize };

        let mut total_written = 0u64;
        let mut future_heap: BinaryHeap<FutureMatch> = BinaryHeap::new();
        let mut future_ram_used: u64 = 0;
        let mut future_spill: Option<SpillFile> = None;
        let mut io_history = IoHistory::new(self.ram_limit_bytes);
        let mut hash_discard = vec![0u8; hash_size];
        let mut stat_raw: Vec<u8> = Vec::new();
        let mut lit_buf: Vec<u8> = Vec::new();
        let mut out_buf: Vec<u8> = Vec::new();

        loop {
            let mut blk_hdr = [0u32; 3];
            let got = read_u32_slice_or_eof(input, &mut blk_hdr)?;
            if got == 0 {
                break;
            }
            if got >= 8 && blk_hdr[0] == 0 && blk_hdr[1] == 0 && future_heap.is_empty() {
                break;
            }
            if got < 12 {
                return Err(FarcError::UnexpectedEof("SREP block header"));
            }
            if hash_size > 0 {
                input.read_exact(&mut hash_discard)?;
            }

            let data_size = blk_hdr[0] as usize;
            let orig_size = blk_hdr[1] as usize;
            let stat_size = blk_hdr[2] as usize;

            if stat_size % 4 != 0 {
                return Err(FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: format!("SREP stat_size ({stat_size}) is not a multiple of 4"),
                });
            }

            stat_raw.resize(stat_size, 0);
            input.read_exact(&mut stat_raw)?;
            let stats: Vec<u32> = stat_raw
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();

            lit_buf.resize(data_size, 0);
            input.read_exact(&mut lit_buf)?;

            let block_start = total_written;
            let block_end = block_start + orig_size as u64;
            out_buf.resize(orig_size, 0);

            if future_lz {
                // Pass 1: register intra-block matches (dest < block_end).
                let mut cursor = 0usize;
                let mut block_pos = block_start;
                while stats.len().saturating_sub(cursor) >= stats_per_match {
                    let (_lit, src, dest, len) = decode_stat_match(
                        &stats,
                        &mut cursor,
                        true,
                        round_matches,
                        base_len,
                        block_pos,
                    );
                    if src < block_pos
                        || src >= block_end
                        || (len as u64) > block_end - src
                        || dest <= src
                    {
                        return Err(FarcError::CorruptedBlock {
                            offset: block_start,
                            reason: format!(
                                "invalid SREP Future-LZ match (src={src}, dest={dest}, len={len})"
                            ),
                        });
                    }
                    if dest < block_end {
                        future_heap.push(FutureMatch {
                            dest,
                            src,
                            len,
                            saved: SavedMatch::IntraBlock,
                        });
                    }
                    block_pos = src;
                }

                // Pass 2: materialize all matches with dest < block_end in ascending dest order.
                let mut in_pos = 0usize;
                let mut out_pos = 0usize;
                while let Some(top) = future_heap.peek() {
                    if top.dest >= block_end {
                        break;
                    }
                    let m = future_heap.pop().unwrap();
                    let cur_abs = block_start + out_pos as u64;
                    if m.dest < cur_abs {
                        return Err(FarcError::CorruptedBlock {
                            offset: cur_abs,
                            reason: format!(
                                "overlapping SREP Future-LZ dest {} < current {}",
                                m.dest, cur_abs
                            ),
                        });
                    }
                    let lit_len = (m.dest - cur_abs) as usize;
                    if in_pos + lit_len > lit_buf.len() || out_pos + lit_len + m.len > out_buf.len()
                    {
                        return Err(FarcError::CorruptedBlock {
                            offset: cur_abs,
                            reason: "SREP Future-LZ literal/match overflow".to_string(),
                        });
                    }

                    out_buf[out_pos..out_pos + lit_len]
                        .copy_from_slice(&lit_buf[in_pos..in_pos + lit_len]);
                    in_pos += lit_len;
                    out_pos += lit_len;

                    match m.saved {
                        SavedMatch::IntraBlock => {
                            let local_src = (m.src - block_start) as usize;
                            copy_lz_within(&mut out_buf, local_src, out_pos, m.len);
                        }
                        SavedMatch::InRam(saved_bytes) => {
                            future_ram_used = future_ram_used.saturating_sub(saved_bytes.len() as u64);
                            out_buf[out_pos..out_pos + m.len].copy_from_slice(&saved_bytes);
                        }
                        SavedMatch::Spilled { offset } => {
                            let spill = future_spill.as_mut().ok_or_else(|| {
                                FarcError::CorruptedBlock {
                                    offset: cur_abs,
                                    reason: "SREP spillover file missing".to_string(),
                                }
                            })?;
                            spill.read_at(offset, &mut out_buf[out_pos..out_pos + m.len])?;
                        }
                    }
                    out_pos += m.len;
                }

                // Trailing literals to end of block.
                let rem_in = lit_buf.len() - in_pos;
                let rem_out = out_buf.len() - out_pos;
                if rem_in != rem_out {
                    return Err(FarcError::CorruptedBlock {
                        offset: block_start,
                        reason: format!(
                            "SREP Future-LZ trailing length mismatch (in={rem_in}, out={rem_out})"
                        ),
                    });
                }
                out_buf[out_pos..].copy_from_slice(&lit_buf[in_pos..]);

                // Pass 3: save match bytes for matches destined for future blocks (dest >= block_end),
                // spilling transparently to disk if `ram_limit_bytes` would be exceeded.
                let mut cursor = 0usize;
                let mut block_pos = block_start;
                while stats.len().saturating_sub(cursor) >= stats_per_match {
                    let (_lit, src, dest, len) = decode_stat_match(
                        &stats,
                        &mut cursor,
                        true,
                        round_matches,
                        base_len,
                        block_pos,
                    );
                    if dest >= block_end {
                        let local_src = (src - block_start) as usize;
                        let match_slice = &out_buf[local_src..local_src + len];
                        let fits_ram = self
                            .ram_limit_bytes
                            .map(|lim| future_ram_used.saturating_add(len as u64) <= lim)
                            .unwrap_or(true);

                        let saved = if fits_ram {
                            future_ram_used += len as u64;
                            SavedMatch::InRam(match_slice.to_vec())
                        } else {
                            let spill = match future_spill.as_mut() {
                                Some(s) => s,
                                None => future_spill.insert(SpillFile::create()?),
                            };
                            let offset = spill.append(match_slice)?;
                            SavedMatch::Spilled { offset }
                        };

                        future_heap.push(FutureMatch {
                            dest,
                            src,
                            len,
                            saved,
                        });
                    }
                    block_pos = src;
                }

                output.write_all(&out_buf)?;
            } else {
                // IO-LZ (v1/v2)
                let mut cursor = 0usize;
                let mut in_pos = 0usize;
                let mut out_pos = 0usize;

                while stats.len().saturating_sub(cursor) >= stats_per_match {
                    let cur_abs = block_start + out_pos as u64;
                    let (lit_len_u64, mut src, dest, mut len) = decode_stat_match(
                        &stats,
                        &mut cursor,
                        false,
                        round_matches,
                        base_len,
                        cur_abs,
                    );
                    let lit_len = lit_len_u64 as usize;
                    if in_pos + lit_len > lit_buf.len()
                        || out_pos + lit_len + len > out_buf.len()
                        || src >= dest
                    {
                        return Err(FarcError::CorruptedBlock {
                            offset: cur_abs,
                            reason: "SREP IO-LZ match bounds error".to_string(),
                        });
                    }

                    out_buf[out_pos..out_pos + lit_len]
                        .copy_from_slice(&lit_buf[in_pos..in_pos + lit_len]);
                    in_pos += lit_len;
                    out_pos += lit_len;

                    // Copy part from previous blocks (stored in RAM or spilled to disk).
                    if src < block_start {
                        let from_hist = (len as u64).min(block_start - src) as usize;
                        io_history
                            .read_range(src, &mut out_buf[out_pos..out_pos + from_hist])?;
                        out_pos += from_hist;
                        src += from_hist as u64;
                        len -= from_hist;
                    }

                    // Copy remainder from current block.
                    if len > 0 {
                        let local_src = (src - block_start) as usize;
                        copy_lz_within(&mut out_buf, local_src, out_pos, len);
                        out_pos += len;
                    }
                }

                let rem_in = lit_buf.len() - in_pos;
                let rem_out = out_buf.len() - out_pos;
                if rem_in != rem_out {
                    return Err(FarcError::CorruptedBlock {
                        offset: block_start,
                        reason: format!(
                            "SREP IO-LZ trailing length mismatch (in={rem_in}, out={rem_out})"
                        ),
                    });
                }
                out_buf[out_pos..].copy_from_slice(&lit_buf[in_pos..]);
                io_history.append(&out_buf)?;
                output.write_all(&out_buf)?;
            }

            total_written = block_end;
        }

        Ok(total_written)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn build_two_block_future_lz_stream() -> (Vec<u8>, Vec<u8>) {
        // Block 0 (32 bytes): "AAAABBBBCCCCDDDD1111222233334444"
        //   Future match at src=0, len=16 -> dest=40 (inside Block 1)
        // Block 1 (32 bytes): "xxxxxxxx" + match("AAAABBBBCCCCDDDD", 16) + "yyyyyyyy"
        let blk0_orig = b"AAAABBBBCCCCDDDD1111222233334444";
        let blk1_orig = b"xxxxxxxxAAAABBBBCCCCDDDDyyyyyyyy";

        let mut stream = Vec::new();
        stream.extend_from_slice(&0x2605_1972u32.to_le_bytes());
        stream.extend_from_slice(&SREP_SIGNATURE.to_le_bytes());
        stream.extend_from_slice(&SREP_FORMAT_VERSION3.to_le_bytes());
        stream.extend_from_slice(&16u32.to_le_bytes());

        let stat0: [u32; 4] = [0, 40, 0, 0];
        stream.extend_from_slice(&(blk0_orig.len() as u32).to_le_bytes());
        stream.extend_from_slice(&(blk0_orig.len() as u32).to_le_bytes());
        stream.extend_from_slice(&16u32.to_le_bytes());
        for w in stat0 {
            stream.extend_from_slice(&w.to_le_bytes());
        }
        stream.extend_from_slice(blk0_orig);

        let blk1_lits = b"xxxxxxxxyyyyyyyy";
        stream.extend_from_slice(&(blk1_lits.len() as u32).to_le_bytes());
        stream.extend_from_slice(&(blk1_orig.len() as u32).to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(blk1_lits);

        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());

        let mut expected = Vec::new();
        expected.extend_from_slice(blk0_orig);
        expected.extend_from_slice(blk1_orig);
        (stream, expected)
    }

    #[test]
    fn decodes_srep_future_lz_cross_block_match() {
        let (stream, expected) = build_two_block_future_lz_stream();
        let codec = SrepCodec::new();
        let mut output = Vec::new();
        let written = codec
            .decode(&mut Cursor::new(&stream), &mut output, &[], None)
            .unwrap();
        assert_eq!(written, expected.len() as u64);
        assert_eq!(output, expected);
    }

    #[test]
    fn decodes_srep_future_lz_with_disk_spillover() {
        let (stream, expected) = build_two_block_future_lz_stream();
        // 4-byte RAM limit forces the 16-byte cross-block match onto the RAII spillover file.
        let codec = SrepCodec::with_ram_limit_bytes(Some(4));
        let mut output = Vec::new();
        let written = codec
            .decode(&mut Cursor::new(&stream), &mut output, &[], None)
            .unwrap();
        assert_eq!(written, expected.len() as u64);
        assert_eq!(output, expected);
    }
}
