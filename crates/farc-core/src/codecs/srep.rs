use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use super::srep_hash::SrepHasher;
use crate::error::{FarcError, Result};

/// `"SREP"` in little-endian (`0x50455253`).
pub const SREP_SIGNATURE: u32 = 0x5045_5253;

const SREP_FORMAT_VERSION1: u32 = 1; // IO-LZ, rounded matches
const _SREP_FORMAT_VERSION2: u32 = 2; // IO-LZ, unrounded matches
const SREP_FORMAT_VERSION3: u32 = 3; // Future-LZ (e.g. `srep:m3f` / `srep:m3yf`)
const SREP_FORMAT_VERSION4: u32 = 4; // Index-LZ (footer-indexed Future-LZ)
const SREP_FOOTER_VERSION1: u32 = 1;
/// Upper bound on a single SREP block's literal/original/stat buffer (256 MiB)
/// to prevent unbounded allocations from corrupted or adversarial headers.
const MAX_SREP_BLOCK_SIZE: usize = 256 * 1024 * 1024;
const INDEX_LZ_FOOTER_SIZE: usize = 24; // 6 x u32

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

/// Shared Future-LZ / Index-LZ state machine with transparent RAM-to-disk spillover.
struct FutureLzState {
    heap: BinaryHeap<FutureMatch>,
    ram_used: u64,
    spill: Option<SpillFile>,
    ram_limit_bytes: Option<u64>,
}

impl FutureLzState {
    fn new(ram_limit_bytes: Option<u64>) -> Self {
        Self {
            heap: BinaryHeap::new(),
            ram_used: 0,
            spill: None,
            ram_limit_bytes,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_block(
        &mut self,
        block_start: u64,
        orig_size: usize,
        stats: &[u32],
        lit_buf: &[u8],
        out_buf: &mut Vec<u8>,
        base_len: u64,
        round_matches: bool,
        stats_per_match: usize,
    ) -> Result<()> {
        let block_end = block_start + orig_size as u64;
        out_buf.resize(orig_size, 0);

        // Pass 1: register intra-block matches (dest < block_end).
        let mut cursor = 0usize;
        let mut block_pos = block_start;
        while stats.len().saturating_sub(cursor) >= stats_per_match {
            let (_lit, src, dest, len) = decode_stat_match(
                stats,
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
                self.heap.push(FutureMatch {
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
        while let Some(top) = self.heap.peek() {
            if top.dest >= block_end {
                break;
            }
            let m = self.heap.pop().unwrap();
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
            if in_pos + lit_len > lit_buf.len() || out_pos + lit_len + m.len > out_buf.len() {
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
                    copy_lz_within(out_buf, local_src, out_pos, m.len);
                }
                SavedMatch::InRam(saved_bytes) => {
                    self.ram_used = self.ram_used.saturating_sub(saved_bytes.len() as u64);
                    out_buf[out_pos..out_pos + m.len].copy_from_slice(&saved_bytes);
                }
                SavedMatch::Spilled { offset } => {
                    let spill = self.spill.as_mut().ok_or_else(|| FarcError::CorruptedBlock {
                        offset: cur_abs,
                        reason: "SREP spillover file missing".to_string(),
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
                stats,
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
                    .map(|lim| self.ram_used.saturating_add(len as u64) <= lim)
                    .unwrap_or(true);

                let saved = if fits_ram {
                    self.ram_used += len as u64;
                    SavedMatch::InRam(match_slice.to_vec())
                } else {
                    let spill = match self.spill.as_mut() {
                        Some(s) => s,
                        None => self.spill.insert(SpillFile::create()?),
                    };
                    let offset = spill.append(match_slice)?;
                    SavedMatch::Spilled { offset }
                };

                self.heap.push(FutureMatch {
                    dest,
                    src,
                    len,
                    saved,
                });
            }
            block_pos = src;
        }

        Ok(())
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
        let hash_size = (((header[2] >> 24) & 0xFF).wrapping_add(16) & 0xFF) as usize;
        let base_len = header[3] as u64;

        if !(SREP_FORMAT_VERSION1..=SREP_FORMAT_VERSION4).contains(&format_version) {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("unsupported SREP format version {format_version}"),
            });
        }

        // Read optional hash seed bytes and build the per-block verifier.
        let mut seed = vec![0u8; hash_seed_size];
        if hash_seed_size > 0 {
            input.read_exact(&mut seed)?;
        }
        let hasher = SrepHasher::from_header(hash_num, hash_size, &seed);

        // Index-LZ (v4): spool the body (RAM up to ram_limit_bytes, then RAII SpillFile),
        // read the trailing match index + footer, then run the Future-LZ decoder per block.
        if format_version == SREP_FORMAT_VERSION4 {
            let mut spool = IoHistory::new(self.ram_limit_bytes);
            let mut tmp = vec![0u8; 256 * 1024];
            loop {
                let n = input.read(&mut tmp)?;
                if n == 0 {
                    break;
                }
                spool.append(&tmp[..n])?;
            }
            let body_len = spool.total_len;
            if body_len < INDEX_LZ_FOOTER_SIZE as u64 {
                return Err(FarcError::UnexpectedEof("SREP Index-LZ v4 footer"));
            }

            let mut footer_raw = [0u8; INDEX_LZ_FOOTER_SIZE];
            spool.read_range(body_len - INDEX_LZ_FOOTER_SIZE as u64, &mut footer_raw)?;
            let mut footer = [0u32; 6];
            for (i, c) in footer_raw.chunks_exact(4).enumerate() {
                footer[i] = u32::from_le_bytes(c.try_into().unwrap());
            }

            if footer[4] != !SREP_SIGNATURE || footer[5] != !header[0] {
                return Err(FarcError::CorruptedBlock {
                    offset: body_len - INDEX_LZ_FOOTER_SIZE as u64,
                    reason: "invalid SREP Index-LZ v4 footer signature".to_string(),
                });
            }
            let footer_version = footer[3] & 0xFF;
            if footer_version != SREP_FOOTER_VERSION1 {
                return Err(FarcError::CorruptedBlock {
                    offset: body_len - INDEX_LZ_FOOTER_SIZE as u64,
                    reason: format!("unsupported SREP Index-LZ footer version {footer_version}"),
                });
            }

            let stat_size = (footer[0] as u64) | ((footer[1] as u64) << 32);
            let footer_size = footer[2] as u64;
            if footer_size < INDEX_LZ_FOOTER_SIZE as u64
                || !(footer_size - INDEX_LZ_FOOTER_SIZE as u64).is_multiple_of(4)
                || !stat_size.is_multiple_of(4)
                || stat_size.saturating_add(footer_size) > body_len
            {
                return Err(FarcError::CorruptedBlock {
                    offset: body_len - INDEX_LZ_FOOTER_SIZE as u64,
                    reason: format!(
                        "invalid SREP Index-LZ v4 footer geometry (stat_size={stat_size}, footer_size={footer_size}, body_len={body_len})"
                    ),
                });
            }

            let total_blocks = ((footer_size - INDEX_LZ_FOOTER_SIZE as u64) / 4) as usize;
            let stat_offset = body_len - footer_size - stat_size;
            let block_list_offset = body_len - footer_size;

            let mut all_stats_raw = vec![0u8; stat_size as usize];
            if !all_stats_raw.is_empty() {
                spool.read_range(stat_offset, &mut all_stats_raw)?;
            }
            let all_stats: Vec<u32> = all_stats_raw
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect();

            let mut block_stat_sizes_raw = vec![0u8; total_blocks * 4];
            if !block_stat_sizes_raw.is_empty() {
                spool.read_range(block_list_offset, &mut block_stat_sizes_raw)?;
            }
            let block_stat_sizes: Vec<usize> = block_stat_sizes_raw
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()) as usize)
                .collect();

            let mut future = FutureLzState::new(self.ram_limit_bytes);
            let mut total_written = 0u64;
            let mut spool_pos = 0u64;
            let mut stat_word_pos = 0usize;
            let mut lit_buf: Vec<u8> = Vec::new();
            let mut out_buf: Vec<u8> = Vec::new();
            let mut blk_hdr_raw = [0u8; 12];
            let mut hash_buf = vec![0u8; hash_size];

            for &blk_stat_bytes in &block_stat_sizes {
                if !blk_stat_bytes.is_multiple_of(4) {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!(
                            "SREP Index-LZ v4 block stat_size ({blk_stat_bytes}) is not a multiple of 4"
                        ),
                    });
                }
                let blk_stat_words = blk_stat_bytes / 4;
                if stat_word_pos + blk_stat_words > all_stats.len() {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: "SREP Index-LZ v4 stat table truncated".to_string(),
                    });
                }

                if spool_pos + 12 + hash_size as u64 > stat_offset {
                    return Err(FarcError::UnexpectedEof("SREP Index-LZ v4 block header"));
                }
                spool.read_range(spool_pos, &mut blk_hdr_raw)?;
                if hash_size > 0 {
                    spool.read_range(spool_pos + 12, &mut hash_buf)?;
                }
                spool_pos += 12 + hash_size as u64;

                let data_size = u32::from_le_bytes(blk_hdr_raw[0..4].try_into().unwrap()) as usize;
                let orig_size = u32::from_le_bytes(blk_hdr_raw[4..8].try_into().unwrap()) as usize;
                if data_size > MAX_SREP_BLOCK_SIZE || orig_size > MAX_SREP_BLOCK_SIZE {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!(
                            "SREP Index-LZ v4 block size exceeds safety bound (data={data_size}, orig={orig_size})"
                        ),
                    });
                }
                let inline_stat_size =
                    u32::from_le_bytes(blk_hdr_raw[8..12].try_into().unwrap()) as u64;
                spool_pos = spool_pos.saturating_add(inline_stat_size);

                if spool_pos + data_size as u64 > stat_offset {
                    return Err(FarcError::UnexpectedEof("SREP Index-LZ v4 block literals"));
                }
                lit_buf.resize(data_size, 0);
                if data_size > 0 {
                    spool.read_range(spool_pos, &mut lit_buf)?;
                }
                spool_pos += data_size as u64;

                let stats = &all_stats[stat_word_pos..stat_word_pos + blk_stat_words];
                stat_word_pos += blk_stat_words;

                future.decode_block(
                    total_written,
                    orig_size,
                    stats,
                    &lit_buf,
                    &mut out_buf,
                    base_len,
                    false,
                    4,
                )?;
                hasher.verify_block(&out_buf, &hash_buf, total_written)?;
                output.write_all(&out_buf)?;
                total_written += orig_size as u64;
            }

            return Ok(total_written);
        }

        let round_matches = format_version == SREP_FORMAT_VERSION1;
        let future_lz = format_version == SREP_FORMAT_VERSION3;
        let stats_per_match = if round_matches { 3usize } else { 4usize };

        let mut total_written = 0u64;
        let mut future = FutureLzState::new(self.ram_limit_bytes);
        let mut io_history = IoHistory::new(self.ram_limit_bytes);
        let mut hash_buf = vec![0u8; hash_size];
        let mut stat_raw: Vec<u8> = Vec::new();
        let mut lit_buf: Vec<u8> = Vec::new();
        let mut out_buf: Vec<u8> = Vec::new();

        loop {
            let mut blk_hdr = [0u32; 3];
            let got = read_u32_slice_or_eof(input, &mut blk_hdr)?;
            if got == 0 {
                break;
            }
            if got >= 8 && blk_hdr[0] == 0 && blk_hdr[1] == 0 && future.heap.is_empty() {
                break;
            }
            if got < 12 {
                return Err(FarcError::UnexpectedEof("SREP block header"));
            }
            if hash_size > 0 {
                input.read_exact(&mut hash_buf)?;
            }

            let data_size = blk_hdr[0] as usize;
            let orig_size = blk_hdr[1] as usize;
            let stat_size = blk_hdr[2] as usize;

            if !stat_size.is_multiple_of(4) {
                return Err(FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: format!("SREP stat_size ({stat_size}) is not a multiple of 4"),
                });
            }
            if data_size > MAX_SREP_BLOCK_SIZE
                || orig_size > MAX_SREP_BLOCK_SIZE
                || stat_size > MAX_SREP_BLOCK_SIZE
            {
                return Err(FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: format!(
                        "SREP block size exceeds safety bound (data={data_size}, orig={orig_size}, stat={stat_size})"
                    ),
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

            if future_lz {
                future.decode_block(
                    block_start,
                    orig_size,
                    &stats,
                    &lit_buf,
                    &mut out_buf,
                    base_len,
                    round_matches,
                    stats_per_match,
                )?;
                hasher.verify_block(&out_buf, &hash_buf, block_start)?;
                output.write_all(&out_buf)?;
            } else {
                // IO-LZ (v1/v2)
                out_buf.resize(orig_size, 0);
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
                hasher.verify_block(&out_buf, &hash_buf, block_start)?;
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
        let flags = SREP_FORMAT_VERSION3 | (super::super::srep_hash::HASH_NUM_NONE << 8) | (0xF0u32 << 24);
        stream.extend_from_slice(&flags.to_le_bytes());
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

    fn build_two_block_index_lz_v4_stream() -> (Vec<u8>, Vec<u8>) {
        let blk0_orig = b"AAAABBBBCCCCDDDD1111222233334444";
        let blk1_orig = b"xxxxxxxxAAAABBBBCCCCDDDDyyyyyyyy";
        let bulat_sig = 0x2605_1972u32;

        let mut stream = Vec::new();
        // Archive header (v4 = Index-LZ, hash_num = 0, base_len = 16)
        stream.extend_from_slice(&bulat_sig.to_le_bytes());
        stream.extend_from_slice(&SREP_SIGNATURE.to_le_bytes());
        let flags = SREP_FORMAT_VERSION4 | (super::super::srep_hash::HASH_NUM_NONE << 8) | (0xF0u32 << 24);
        stream.extend_from_slice(&flags.to_le_bytes());
        stream.extend_from_slice(&16u32.to_le_bytes());

        // Block 0: inline stat_size = 0, all 32 bytes literals
        stream.extend_from_slice(&(blk0_orig.len() as u32).to_le_bytes());
        stream.extend_from_slice(&(blk0_orig.len() as u32).to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(blk0_orig);

        // Block 1: inline stat_size = 0, 16 bytes literals
        let blk1_lits = b"xxxxxxxxyyyyyyyy";
        stream.extend_from_slice(&(blk1_lits.len() as u32).to_le_bytes());
        stream.extend_from_slice(&(blk1_orig.len() as u32).to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(blk1_lits);

        // Trailing stat table: Block 0 has 1 match (16 bytes), Block 1 has 0 matches
        let stat0: [u32; 4] = [0, 40, 0, 0];
        for w in stat0 {
            stream.extend_from_slice(&w.to_le_bytes());
        }

        // Block stat sizes array: [16, 0]
        stream.extend_from_slice(&16u32.to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());

        // Index-LZ footer (24 bytes): [stat_size_lo, stat_size_hi, footer_size, footer_ver, ~SREP, ~BULAT]
        let footer_size = (INDEX_LZ_FOOTER_SIZE + 2 * 4) as u32;
        stream.extend_from_slice(&16u32.to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(&footer_size.to_le_bytes());
        stream.extend_from_slice(&SREP_FOOTER_VERSION1.to_le_bytes());
        stream.extend_from_slice(&(!SREP_SIGNATURE).to_le_bytes());
        stream.extend_from_slice(&(!bulat_sig).to_le_bytes());

        let mut expected = Vec::new();
        expected.extend_from_slice(blk0_orig);
        expected.extend_from_slice(blk1_orig);
        (stream, expected)
    }

    #[test]
    fn decodes_srep_index_lz_v4_ram_and_spillover() {
        let (stream, expected) = build_two_block_index_lz_v4_stream();
        for limit in [None, Some(8)] {
            let codec = SrepCodec::with_ram_limit_bytes(limit);
            let mut output = Vec::new();
            let written = codec
                .decode(&mut Cursor::new(&stream), &mut output, &[], None)
                .unwrap();
            assert_eq!(written, expected.len() as u64);
            assert_eq!(output, expected);
        }
    }

    fn build_hashed_v3_stream(hash_num: u32, seed: &[u8], hash_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
        let hash_size_enc = (hash_bytes.len() as u32).wrapping_sub(16) & 0xFF;
        let flags = SREP_FORMAT_VERSION3
            | (hash_num << 8)
            | ((seed.len() as u32) << 16)
            | (hash_size_enc << 24);
        let mut stream = Vec::new();
        stream.extend_from_slice(&0x2605_1972u32.to_le_bytes());
        stream.extend_from_slice(&SREP_SIGNATURE.to_le_bytes());
        stream.extend_from_slice(&flags.to_le_bytes());
        stream.extend_from_slice(&16u32.to_le_bytes());
        stream.extend_from_slice(seed);

        stream.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        stream.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(hash_bytes);
        stream.extend_from_slice(payload);

        stream.extend_from_slice(&0u32.to_le_bytes());
        stream.extend_from_slice(&0u32.to_le_bytes());
        stream
    }

    #[test]
    fn verifies_all_srep_block_hashes_and_rejects_corruption() {
        use super::super::srep_hash::{
            HASH_NUM_MD5, HASH_NUM_SHA1, HASH_NUM_SHA512, HASH_NUM_SIPHASH, HASH_NUM_VMAC,
            VmacCtx, md5, sha1, sha512, siphash24,
        };

        // Cover > 4096 bytes so VMAC exercises multi-NH-block poly_step + tail.
        let payload: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(31) ^ (i >> 3)) as u8).collect();
        let vmac_key: [u8; 32] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let sip_key: [u8; 16] = core::array::from_fn(|i| (i * 11 + 5) as u8);

        let cases: Vec<(u32, Vec<u8>, Vec<u8>)> = vec![
            (HASH_NUM_MD5, vec![], md5(&payload).to_vec()),
            (HASH_NUM_SHA1, vec![], sha1(&payload).to_vec()),
            (HASH_NUM_SHA512, vec![], sha512(&payload).to_vec()),
            (HASH_NUM_VMAC, vmac_key.to_vec(), VmacCtx::new(&vmac_key).vhash_128(&payload).to_vec()),
            (HASH_NUM_SIPHASH, sip_key.to_vec(), siphash24(&sip_key, &payload).to_le_bytes().to_vec()),
        ];

        let codec = SrepCodec::new();
        for (hash_num, seed, digest) in cases {
            let valid = build_hashed_v3_stream(hash_num, &seed, &digest, &payload);
            let mut out = Vec::new();
            let n = codec.decode(&mut Cursor::new(&valid), &mut out, &[], None).unwrap();
            assert_eq!(n, payload.len() as u64);
            assert_eq!(out, payload);

            // Flip 1 bit in the stored hash -> must fail with CorruptedBlock.
            let mut bad_digest = digest.clone();
            bad_digest[0] ^= 0x01;
            let corrupt = build_hashed_v3_stream(hash_num, &seed, &bad_digest, &payload);
            let mut out2 = Vec::new();
            let err = codec.decode(&mut Cursor::new(&corrupt), &mut out2, &[], None).unwrap_err();
            assert!(matches!(err, FarcError::CorruptedBlock { .. }), "expected CorruptedBlock for hash_num={hash_num}, got {err:?}");
        }
    }
}
