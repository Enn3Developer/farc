//! Native Rust decoder for Razor12911's **XTool (`XTL0` / `xt3` / `xt2` / `xtl`)** precompressor.
//!
//! Implements the `XTL0` (`0x304C5458`) binary container format from `PrecompMain.pas`:
//! - Header: `magic("XTL0")`, `depth`, `method`, initial `resources`, `store_dd`, `compressed`
//!   (supports raw `0`, internal LZMA `1`, and internal SREP dedup when `store_dd > 0`).
//! - Chunk loop (`DecChunk`): per-block `LoadResources`, `stream_count`, `block_size`,
//!   18-byte packed `TStreamHeader` array, `EXTENDED_STREAM`, `NESTED_STREAM` (recursive),
//!   `DUPLICATED_STREAM` (in-memory ref-counted `DataMgr`), and raw gap interleaved copies.
//! - Native bit-exact stream restorers:
//!   - **ZLib (`zlib`)**: exact `deflateInit2` (`level`, `windowBits`, `memLevel`) via `libz-sys`.
//!   - **Preflate (`preflate`)**: exact deflate reconstruction by the pure-Rust preflate
//!     reencoder in [`super::preflate`] (a port of the code behind XTool's `preflate_dll.dll`).
//!   - **Zstd (`zstd`)**: exact `ZSTD_compress2` (`compressionLevel`, `windowLog`) via `zstd`.
//! - Streams are restored by a worker pool across chunk boundaries; output order is preserved.

use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::mem::MaybeUninit;
use std::sync::{Arc, Condvar, Mutex};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind, LzmaCodec};
use crate::codecs::SrepCodec;
use crate::error::{FarcError, Result};

/// XTool `XTL0` stream magic (`0x304C5458` LE).
pub const XTOOL_MAGIC: [u8; 4] = *b"XTL0";

const EXTENDED_STREAM: u8 = 1;
const NESTED_STREAM: u8 = 2;
const DUPLICATED_STREAM: u8 = 4;

#[inline]
fn get_bits(val: i32, start: u32, count: u32) -> i32 {
    let mask = if count >= 32 { u32::MAX } else { (1u32 << count) - 1 };
    (((val as u32) >> start) & mask) as i32
}

fn read_u8(r: &mut dyn Read) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_i32_le(r: &mut dyn Read) -> Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

fn read_u32_le(r: &mut dyn Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i64_le(r: &mut dyn Read) -> Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

fn copy_exact(r: &mut dyn Read, w: &mut dyn Write, mut len: usize) -> Result<()> {
    let mut buf = [0u8; 64 * 1024];
    while len > 0 {
        let take = len.min(buf.len());
        r.read_exact(&mut buf[..take])?;
        w.write_all(&buf[..take])?;
        len -= take;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct StreamHeader {
    kind: u8,
    old_size: i32,
    new_size: i32,
    _resource: i32,
    codec: u8,
    option: i32,
}

impl StreamHeader {
    fn read_from(r: &mut dyn Read) -> Result<Self> {
        let mut b = [0u8; 18];
        r.read_exact(&mut b)?;
        Ok(Self {
            kind: b[0],
            old_size: i32::from_le_bytes(b[1..5].try_into().unwrap()),
            new_size: i32::from_le_bytes(b[5..9].try_into().unwrap()),
            _resource: i32::from_le_bytes(b[9..13].try_into().unwrap()),
            codec: b[13],
            option: i32::from_le_bytes(b[14..18].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestorerFamily {
    Zlib,
    Zstd,
    Unsupported(u8),
}

/// Resolve an XTool `TStreamHeader.codec` byte to its restorer family.
///
/// XTool 0.7 (2023) assigns ZLib=6, LZ4=7, LZO=8, ZSTD=9; newer 2024+ builds (`xt3/xtool.exe`)
/// inserted an extra pre-codec shifting ZLib to 7. Using the header's `method` string resolves
/// both generations cleanly.
fn resolve_codec_family(codec_id: u8, method: &str) -> RestorerFamily {
    let m = method.to_ascii_lowercase();
    let has_zlib = m.contains("zlib") || m.contains("preflate") || m.contains("reflate");
    let has_zstd = m.contains("zstd");
    let has_lz4 = m.contains("lz4");

    match codec_id {
        6 => {
            if has_zlib {
                RestorerFamily::Zlib
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        7 => {
            if has_zlib && !has_lz4 {
                RestorerFamily::Zlib
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        9 | 10 if has_zstd => RestorerFamily::Zstd,
        _ => RestorerFamily::Unsupported(codec_id),
    }
}

/// Exact `zlib` raw deflate recompression (`deflateInit2` with `level`, `-windowBits`, `memLevel`).
fn restore_zlib_raw(input: &[u8], old_size: usize, option: i32) -> Result<Vec<u8>> {
    let lm = get_bits(option, 3, 7);
    let level = lm / 10;
    let mem_level = lm % 10;
    let window_bits = -(get_bits(option, 10, 3) + 8);

    let mut out = vec![0u8; old_size.max(64) + 64];
    unsafe {
        // Keep `z_stream` pinned in place: zlib stores back-pointers to its address inside `state`.
        let mut strm_uninit = Box::new(MaybeUninit::<libz_sys::z_stream>::zeroed());
        let strm_ptr = strm_uninit.as_mut_ptr();
        let ret = libz_sys::deflateInit2_(
            strm_ptr,
            level,
            libz_sys::Z_DEFLATED,
            window_bits,
            mem_level.clamp(1, 9),
            libz_sys::Z_DEFAULT_STRATEGY,
            libz_sys::zlibVersion(),
            std::mem::size_of::<libz_sys::z_stream>() as i32,
        );
        if ret != libz_sys::Z_OK {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("xtool zlib deflateInit2 failed (code {ret})"),
            });
        }

        (*strm_ptr).next_in = input.as_ptr() as *mut u8;
        (*strm_ptr).avail_in = input.len() as u32;
        let mut total_out = 0usize;

        loop {
            if total_out == out.len() {
                out.resize(out.len() * 2, 0);
            }
            (*strm_ptr).next_out = out[total_out..].as_mut_ptr();
            (*strm_ptr).avail_out = (out.len() - total_out) as u32;
            let status = libz_sys::deflate(strm_ptr, libz_sys::Z_FINISH);
            total_out = out.len() - (*strm_ptr).avail_out as usize;
            if status == libz_sys::Z_STREAM_END {
                break;
            }
            if status != libz_sys::Z_OK && status != libz_sys::Z_BUF_ERROR {
                libz_sys::deflateEnd(strm_ptr);
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("xtool zlib deflate failed (code {status})"),
                });
            }
        }
        libz_sys::deflateEnd(strm_ptr);
        out.truncate(total_out);
    }

    if out.len() != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "xtool zlib restored size mismatch: got {} expected {old_size}",
                out.len()
            ),
        });
    }
    Ok(out)
}

fn restore_zstd(input: &[u8], old_size: usize, option: i32) -> Result<Vec<u8>> {
    let raw_lvl = get_bits(option, 3, 5);
    let neg = get_bits(option, 8, 1) != 0;
    let level = if neg { -raw_lvl } else { raw_lvl };
    let window_log = get_bits(option, 9, 5) as u32;

    let mut comp = zstd::bulk::Compressor::new(level).map_err(|e| FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("xtool zstd init failed: {e}"),
    })?;
    if window_log > 0 {
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::WindowLog(window_log));
    }
    let out = comp.compress(input).map_err(|e| FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("xtool zstd compress failed: {e}"),
    })?;
    if out.len() != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "xtool zstd restored size mismatch: got {} expected {old_size}",
                out.len()
            ),
        });
    }
    Ok(out)
}

/// Exact deflate reconstruction from preflate's `unpacked + diff` (XTool `preflate` sub-codec).
fn restore_preflate(unpacked: &[u8], diff: &[u8], old_size: usize) -> Result<Vec<u8>> {
    match super::preflate::preflate_reencode(diff, unpacked) {
        Ok(out) if out.len() == old_size => Ok(out),
        Ok(out) => Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool preflate rebuilt {} of {old_size} bytes", out.len()),
        }),
        Err(e) => Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool preflate reencode failed: {e}"),
        }),
    }
}

fn restore_stream(
    family: RestorerFamily,
    input: &[u8],
    ext: Option<&[u8]>,
    sh: StreamHeader,
) -> Result<Vec<u8>> {
    let old_size = sh.old_size as usize;
    match family {
        RestorerFamily::Zlib => {
            let sub = get_bits(sh.option, 0, 3);
            match sub {
                0 => restore_zlib_raw(input, old_size, sh.option),
                1 => Err(FarcError::UnsupportedCodec("xtool:reflate".to_string())),
                2 => {
                    let diff = ext.ok_or_else(|| FarcError::CorruptedBlock {
                        offset: 0,
                        reason: "xtool preflate stream without reconstruction data".to_string(),
                    })?;
                    restore_preflate(input, diff, old_size)
                }
                3 => Err(FarcError::UnsupportedCodec("xtool:png".to_string())),
                other => Err(FarcError::UnsupportedCodec(format!("xtool:zlib_sub_{other}"))),
            }
        }
        RestorerFamily::Zstd => restore_zstd(input, old_size, sh.option),
        RestorerFamily::Unsupported(id) => Err(FarcError::UnsupportedCodec(format!(
            "xtool:codec_id_{id}"
        ))),
    }
}

/// Split a stream's block slice into (main, ext) and resolve nested XTool chunks, then restore it.
/// Pure function of its inputs, so streams can be restored on any thread.
fn restore_entry(method: &str, slice: &[u8], sh: StreamHeader) -> Result<Vec<u8>> {
    let raw_new_size = slice.len();
    let (mut main_bytes, mut ext_bytes): (&[u8], Option<&[u8]>) =
        if (sh.kind & EXTENDED_STREAM) != 0 {
            if raw_new_size < 4 {
                return Err(FarcError::UnexpectedEof("xtool ext_size"));
            }
            let ext_sz =
                u32::from_le_bytes(slice[raw_new_size - 4..].try_into().unwrap()) as usize;
            let main_sz = raw_new_size
                .checked_sub(ext_sz + 4)
                .ok_or(FarcError::UnexpectedEof("xtool extended stream"))?;
            (&slice[..main_sz], Some(&slice[main_sz..main_sz + ext_sz]))
        } else {
            (slice, None)
        };

    let mut nested_out = Vec::new();
    if (sh.kind & NESTED_STREAM) != 0 {
        let mut nested = XToolState::new(method.to_string(), -2);
        nested.dec_chunk(&mut Cursor::new(main_bytes), &mut nested_out, 1)?;
        let n_main = u32::from_le_bytes(nested_out[0..4].try_into().unwrap()) as usize;
        main_bytes = &nested_out[4..4 + n_main];
        let ext_off = 4 + n_main;
        if ext_off + 4 <= nested_out.len() {
            let n_ext =
                u32::from_le_bytes(nested_out[ext_off..ext_off + 4].try_into().unwrap()) as usize;
            ext_bytes = Some(&nested_out[ext_off + 4..ext_off + 4 + n_ext]);
        }
    }

    let family = resolve_codec_family(sh.codec, method);
    restore_stream(family, main_bytes, ext_bytes, sh)
}

struct XToolState {
    method: String,
    store_dd: i32,
    dd_entries: Vec<(i32, i32)>,
    dd_index1: i32,
    dd_index2: usize,
    dup_store: HashMap<i32, (Vec<u8>, i32)>,
}

impl XToolState {
    fn new(method: String, store_dd: i32) -> Self {
        Self {
            method,
            store_dd,
            dd_entries: Vec::new(),
            dd_index1: -1,
            dd_index2: 0,
            dup_store: HashMap::new(),
        }
    }

    fn load_resources(r: &mut dyn Read) -> Result<()> {
        let count = read_i32_le(r)?;
        if !(0..=65_536).contains(&count) {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("invalid XTool resource count: {count}"),
            });
        }
        let mut discard = [0u8; 8192];
        for _ in 0..count {
            let name_len = read_u8(r)? as usize;
            r.read_exact(&mut discard[..name_len])?;
            let sz = read_i32_le(r)?;
            if sz < 0 {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("negative XTool resource size: {sz}"),
                });
            }
            let mut rem = sz as usize;
            while rem > 0 {
                let take = rem.min(discard.len());
                r.read_exact(&mut discard[..take])?;
                rem -= take;
            }
        }
        Ok(())
    }

    /// Read the depth-0 dedup table (when present) and return the reader for the chunk stream.
    fn read_dd_table(&mut self, input: &mut dyn Read) -> Result<()> {
        let dd_count = read_u32_le(input)? as usize;
        if dd_count > 32_000_000 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("unreasonable XTool dedup table count: {dd_count}"),
            });
        }
        self.dd_entries.reserve(dd_count.min(65_536));
        for _ in 0..dd_count {
            let idx = read_i32_le(input)?;
            let cnt = read_i32_le(input)?;
            self.dd_entries.push((idx, cnt));
        }
        self.dd_index1 = -1;
        self.dd_index2 = 0;
        let _dd_mem_size = read_i64_le(input)?;
        Ok(())
    }

    /// Sequential chunk decoder; used for nested streams (`depth > 0`).
    fn dec_chunk(&mut self, input: &mut dyn Read, output: &mut dyn Write, depth: usize) -> Result<u64> {
        let mut written = 0u64;
        let mut stream_count = read_i32_le(input)?;
        while stream_count >= 0 {
            let block_size = read_i64_le(input)? as usize;
            if stream_count > 0 {
                let sc = stream_count as usize;
                let mut headers = Vec::with_capacity(sc);
                for _ in 0..sc {
                    headers.push(StreamHeader::read_from(input)?);
                }
                let mut block_data = vec![0u8; block_size];
                input.read_exact(&mut block_data)?;

                let mut pos = 0usize;
                for sh in headers {
                    let gap = read_u32_le(input)? as usize;
                    if gap > 0 {
                        copy_exact(input, output, gap)?;
                        written += gap as u64;
                    }
                    let n = sh.new_size as usize;
                    let slice = block_data
                        .get(pos..pos + n)
                        .ok_or(FarcError::UnexpectedEof("xtool stream block"))?;
                    pos += n;
                    if (sh.kind & DUPLICATED_STREAM) != 0 {
                        return Err(FarcError::UnsupportedCodec(format!(
                            "xtool duplicated stream inside nested chunk (depth {depth})"
                        )));
                    }
                    let restored = restore_entry(&self.method, slice, sh)?;
                    output.write_all(&restored)?;
                    written += restored.len() as u64;
                }
            }
            let tail_gap = read_u32_le(input)? as usize;
            if tail_gap > 0 {
                copy_exact(input, output, tail_gap)?;
                written += tail_gap as u64;
            }
            stream_count = read_i32_le(input)?;
        }
        Ok(written)
    }

    /// Parallel top-level decoder: chunks are read ahead while a worker pool restores their
    /// streams (across chunk boundaries); the calling thread writes everything back in order.
    fn dec_top(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
        if self.store_dd > -2 {
            self.read_dd_table(input)?;
        }

        // If `store_dd > 0`, the remainder of the stream is SREP-compressed.
        let mut srep_buf = Vec::new();
        let mut srep_cursor;
        let reader: &mut dyn Read = if self.store_dd > 0 {
            SrepCodec::new().decode(input, &mut srep_buf, &[], None)?;
            srep_cursor = Cursor::new(srep_buf.as_slice());
            &mut srep_cursor
        } else {
            input
        };
        Self::load_resources(reader)?;

        let workers = std::env::var("FARC_XTOOL_THREADS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
            .clamp(1, 64);
        let queue = JobQueue::default();
        let method = self.method.clone();

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| queue.run_worker(&method));
            }
            let res = self.pump_chunks(reader, output, &queue);
            queue.shutdown();
            res
        })
    }

    fn pump_chunks(
        &mut self,
        reader: &mut dyn Read,
        output: &mut dyn Write,
        queue: &JobQueue,
    ) -> Result<u64> {
        /// Upper bound of chunk data (blocks + raw gaps) buffered ahead of the writer.
        const MAX_INFLIGHT_BYTES: usize = 512 << 20;

        let mut written = 0u64;
        let mut pending: std::collections::VecDeque<Arc<Chunk>> = Default::default();
        let mut inflight = 0usize;

        let mut stream_count = read_i32_le(reader)?;
        while stream_count >= 0 {
            let chunk = Arc::new(Chunk::read(reader, stream_count as usize)?);
            for (idx, entry) in chunk.entries.iter().enumerate() {
                if (entry.header.kind & DUPLICATED_STREAM) == 0 {
                    queue.push(Job { chunk: Arc::clone(&chunk), idx });
                }
            }
            inflight += chunk.buffered_bytes();
            pending.push_back(chunk);

            Self::load_resources(reader)?;
            stream_count = read_i32_le(reader)?;

            while inflight > MAX_INFLIGHT_BYTES
                || pending.front().is_some_and(|c| c.is_ready())
            {
                let Some(front) = pending.pop_front() else { break };
                inflight -= front.buffered_bytes();
                written += self.write_chunk(&front, output)?;
            }
        }
        while let Some(front) = pending.pop_front() {
            written += self.write_chunk(&front, output)?;
        }
        Ok(written)
    }

    fn write_chunk(&mut self, chunk: &Chunk, output: &mut dyn Write) -> Result<u64> {
        let mut written = 0u64;
        for (idx, entry) in chunk.entries.iter().enumerate() {
            output.write_all(&entry.gap)?;
            written += entry.gap.len() as u64;

            if self.store_dd > -2 {
                self.dd_index1 += 1;
            }

            if (entry.header.kind & DUPLICATED_STREAM) != 0 {
                let key = entry.header.option;
                let remove = if let Some((data, rem)) = self.dup_store.get_mut(&key) {
                    output.write_all(data)?;
                    written += data.len() as u64;
                    *rem -= 1;
                    *rem <= 0
                } else {
                    return Err(FarcError::CorruptedBlock {
                        offset: 0,
                        reason: format!("xtool missing deduplicated stream {key}"),
                    });
                };
                if remove {
                    self.dup_store.remove(&key);
                }
                continue;
            }

            let restored = chunk.take_result(idx)?;
            if self.store_dd > -2
                && self.dd_index2 < self.dd_entries.len()
                && self.dd_index1 == self.dd_entries[self.dd_index2].0
            {
                let cnt = self.dd_entries[self.dd_index2].1;
                self.dup_store.insert(self.dd_index1, (restored.clone(), cnt));
                self.dd_index2 += 1;
            }
            output.write_all(&restored)?;
            written += restored.len() as u64;
        }
        output.write_all(&chunk.tail)?;
        written += chunk.tail.len() as u64;
        Ok(written)
    }
}

/// One stream of a buffered chunk.
struct ChunkEntry {
    header: StreamHeader,
    /// Byte range of this stream inside `Chunk::block`.
    range: std::ops::Range<usize>,
    /// Raw bytes copied verbatim before the restored stream.
    gap: Vec<u8>,
}

/// A fully buffered XTool chunk awaiting restoration.
struct Chunk {
    block: Vec<u8>,
    entries: Vec<ChunkEntry>,
    tail: Vec<u8>,
    results: Mutex<Vec<Option<Result<Vec<u8>>>>>,
    ready: Condvar,
}

impl Chunk {
    fn read(reader: &mut dyn Read, stream_count: usize) -> Result<Self> {
        let block_size = read_i64_le(reader)? as usize;
        let mut headers = Vec::with_capacity(stream_count);
        let mut block = Vec::new();
        if stream_count > 0 {
            for _ in 0..stream_count {
                headers.push(StreamHeader::read_from(reader)?);
            }
            block = vec![0u8; block_size];
            reader.read_exact(&mut block)?;
        }
        let mut entries = Vec::with_capacity(stream_count);
        let mut pos = 0usize;
        for header in headers {
            let gap_len = read_u32_le(reader)? as usize;
            let mut gap = vec![0u8; gap_len];
            reader.read_exact(&mut gap)?;
            let end = pos + header.new_size as usize;
            if end > block.len() {
                return Err(FarcError::UnexpectedEof("xtool stream block"));
            }
            entries.push(ChunkEntry { header, range: pos..end, gap });
            pos = end;
        }
        let tail_len = read_u32_le(reader)? as usize;
        let mut tail = vec![0u8; tail_len];
        reader.read_exact(&mut tail)?;
        let results = Mutex::new((0..entries.len()).map(|_| None).collect());
        Ok(Self { block, entries, tail, results, ready: Condvar::new() })
    }

    fn buffered_bytes(&self) -> usize {
        self.block.len() + self.tail.len() + self.entries.iter().map(|e| e.gap.len()).sum::<usize>()
    }

    fn store_result(&self, idx: usize, res: Result<Vec<u8>>) {
        self.results.lock().unwrap()[idx] = Some(res);
        self.ready.notify_all();
    }

    /// `true` once every stream in this chunk has finished restoring.
    fn is_ready(&self) -> bool {
        let g = self.results.lock().unwrap();
        g.iter().enumerate().all(|(i, r)| {
            (self.entries[i].header.kind & DUPLICATED_STREAM) != 0 || r.is_some()
        })
    }

    /// Block until stream `idx` is restored and take its bytes.
    fn take_result(&self, idx: usize) -> Result<Vec<u8>> {
        let mut guard = self.results.lock().unwrap();
        loop {
            if let Some(res) = guard[idx].take() {
                return res;
            }
            guard = self.ready.wait(guard).unwrap();
        }
    }
}

struct Job {
    chunk: Arc<Chunk>,
    idx: usize,
}

/// FIFO job queue shared by the restore workers (chunk order => earlier output finishes first).
#[derive(Default)]
struct JobQueue {
    state: Mutex<(std::collections::VecDeque<Job>, bool)>,
    available: Condvar,
}

impl JobQueue {
    fn push(&self, job: Job) {
        self.state.lock().unwrap().0.push_back(job);
        self.available.notify_one();
    }

    fn shutdown(&self) {
        let mut st = self.state.lock().unwrap();
        st.1 = true;
        st.0.clear();
        drop(st);
        self.available.notify_all();
    }

    fn run_worker(&self, method: &str) {
        loop {
            let job = {
                let mut st = self.state.lock().unwrap();
                loop {
                    if st.1 {
                        return;
                    }
                    if let Some(job) = st.0.pop_front() {
                        break job;
                    }
                    st = self.available.wait(st).unwrap();
                }
            };
            let entry = &job.chunk.entries[job.idx];
            let slice = &job.chunk.block[entry.range.clone()];
            let res = restore_entry(method, slice, entry.header);
            job.chunk.store_result(job.idx, res);
        }
    }
}

/// Decode an XTool (`XTL0`) precompressed stream into `output`.
pub fn decode_xtool_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut magic = [0u8; 4];
    match input.read(&mut magic[..1])? {
        0 => return Ok(0),
        _ => input.read_exact(&mut magic[1..])?,
    }
    if magic != XTOOL_MAGIC {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "unsupported XTool stream signature {:02x?} (expected 'XTL0')",
                magic
            ),
        });
    }

    let _depth = read_i32_le(input)?;
    let method_len = read_u8(input)? as usize;
    let mut method_bytes = vec![0u8; method_len];
    input.read_exact(&mut method_bytes)?;
    let method = String::from_utf8_lossy(&method_bytes).into_owned();

    XToolState::load_resources(input)?;
    let store_dd = read_i32_le(input)?;
    let compressed = read_u8(input)?;

    let mut state = XToolState::new(method, store_dd);
    match compressed {
        0 => state.dec_top(input, output),
        1 => {
            let mut decomp = Vec::new();
            LzmaCodec.decode(input, &mut decomp, &[], None)?;
            let mut cur = Cursor::new(decomp.as_slice());
            state.dec_top(&mut cur, output)
        }
        other => Err(FarcError::UnsupportedCodec(format!(
            "xtool_outer_compression_{other}"
        ))),
    }
}

/// Native Rust XTool (`XTL0`) decoder registered for `xtool` / `xt3*` / `xt2*` / `xtl`.
pub struct XToolCodec;

impl CodecDecoder for XToolCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "xtool".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust XTool (XTL0) precompressor decoder (zlib/preflate/zstd)"
                .to_string(),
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
        decode_xtool_stream(input, output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_synthetic_xtl0_raw_and_zlib_stream() {
        // Compress a sample with zlib level 6, windowBits -15, memLevel 8
        let payload = b"Hello XTool native Rust decoder! ".repeat(64);
        let option = 0 /* ZLIB_CODEC */ | ((6 * 10 + 8) << 3) | ((15 - 8) << 10);
        let z_bytes = restore_zlib_raw(&payload, 0, option);
        // First get exact compressed bytes via a helper
        let mut compressed = vec![0u8; payload.len() + 128];
        let comp_len = unsafe {
            let mut strm_uninit = Box::new(MaybeUninit::<libz_sys::z_stream>::zeroed());
            let strm_ptr = strm_uninit.as_mut_ptr();
            assert_eq!(
                libz_sys::deflateInit2_(
                    strm_ptr,
                    6,
                    libz_sys::Z_DEFLATED,
                    -15,
                    8,
                    libz_sys::Z_DEFAULT_STRATEGY,
                    libz_sys::zlibVersion(),
                    std::mem::size_of::<libz_sys::z_stream>() as i32,
                ),
                libz_sys::Z_OK
            );
            (*strm_ptr).next_in = payload.as_ptr() as *mut u8;
            (*strm_ptr).avail_in = payload.len() as u32;
            (*strm_ptr).next_out = compressed.as_mut_ptr();
            (*strm_ptr).avail_out = compressed.len() as u32;
            assert_eq!(libz_sys::deflate(strm_ptr, libz_sys::Z_FINISH), libz_sys::Z_STREAM_END);
            let n = compressed.len() - (*strm_ptr).avail_out as usize;
            libz_sys::deflateEnd(strm_ptr);
            n
        };
        compressed.truncate(comp_len);
        assert!(z_bytes.is_err()); // old_size=0 should fail size check

        // Build XTL0 stream wrapping: "HEAD" + compressed + "TAIL"
        let mut xtl = Vec::new();
        xtl.extend_from_slice(&XTOOL_MAGIC);
        xtl.extend_from_slice(&1i32.to_le_bytes()); // depth
        xtl.push(4);
        xtl.extend_from_slice(b"zlib"); // method
        xtl.extend_from_slice(&0i32.to_le_bytes()); // initial resources
        xtl.extend_from_slice(&(-2i32).to_le_bytes()); // store_dd = -2
        xtl.push(0); // compressed = 0
        xtl.extend_from_slice(&0i32.to_le_bytes()); // LoadResources
        xtl.extend_from_slice(&1i32.to_le_bytes()); // stream_count = 1
        xtl.extend_from_slice(&(payload.len() as i64).to_le_bytes()); // block_size
        // TStreamHeader (18 bytes)
        xtl.push(0); // kind = DEFAULT_STREAM
        xtl.extend_from_slice(&(compressed.len() as i32).to_le_bytes()); // old_size
        xtl.extend_from_slice(&(payload.len() as i32).to_le_bytes()); // new_size
        xtl.extend_from_slice(&(-1i32).to_le_bytes()); // resource
        xtl.push(6); // codec = ZLib
        xtl.extend_from_slice(&option.to_le_bytes());
        // block_data
        xtl.extend_from_slice(&payload);
        // gap before stream 0 ("HEAD")
        xtl.extend_from_slice(&4u32.to_le_bytes());
        xtl.extend_from_slice(b"HEAD");
        // tail gap ("TAIL")
        xtl.extend_from_slice(&4u32.to_le_bytes());
        xtl.extend_from_slice(b"TAIL");
        // EOF
        xtl.extend_from_slice(&0i32.to_le_bytes()); // LoadResources
        xtl.extend_from_slice(&(-1i32).to_le_bytes()); // stream_count = -1

        let mut out = Vec::new();
        let written = decode_xtool_stream(&mut Cursor::new(&xtl), &mut out).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"HEAD");
        expected.extend_from_slice(&compressed);
        expected.extend_from_slice(b"TAIL");
        assert_eq!(written as usize, expected.len());
        assert_eq!(out, expected);
    }

    #[test]
    fn decodes_synthetic_xtl0_zstd_stream() {
        let payload = b"Zstd XTool precompression test payload! ".repeat(80);
        let compressed = zstd::bulk::compress(&payload, 3).unwrap();
        let option: i32 = 0 /* ZSTD_CODEC */ | (3 << 3);

        let mut xtl = Vec::new();
        xtl.extend_from_slice(&XTOOL_MAGIC);
        xtl.extend_from_slice(&1i32.to_le_bytes());
        xtl.push(4);
        xtl.extend_from_slice(b"zstd");
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&(-2i32).to_le_bytes());
        xtl.push(0);
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&1i32.to_le_bytes());
        xtl.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        xtl.push(0);
        xtl.extend_from_slice(&(compressed.len() as i32).to_le_bytes());
        xtl.extend_from_slice(&(payload.len() as i32).to_le_bytes());
        xtl.extend_from_slice(&(-1i32).to_le_bytes());
        xtl.push(9); // ZSTD
        xtl.extend_from_slice(&option.to_le_bytes());
        xtl.extend_from_slice(&payload);
        xtl.extend_from_slice(&2u32.to_le_bytes());
        xtl.extend_from_slice(b"AA");
        xtl.extend_from_slice(&2u32.to_le_bytes());
        xtl.extend_from_slice(b"ZZ");
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&(-1i32).to_le_bytes());

        let mut out = Vec::new();
        decode_xtool_stream(&mut Cursor::new(&xtl), &mut out).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"AA");
        expected.extend_from_slice(&compressed);
        expected.extend_from_slice(b"ZZ");
        assert_eq!(out, expected);
    }

    /// Raw deflate with explicit zlib parameters (test helper).
    fn deflate_raw(data: &[u8], level: i32, mem_level: i32) -> Vec<u8> {
        deflate_raw_strategy(data, level, mem_level, libz_sys::Z_DEFAULT_STRATEGY)
    }


    struct FixtureCase {
        name: &'static str,
        len: usize,
        seed: u32,
        level: i32,
        mem: i32,
        strategy: i32,
    }

    /// Streams covered by `tests/fixtures/preflate/*.diff`: diffs made by the reference C++
    /// preflate (`preflate_decode`) from this zlib output. The `*_multi` ones were split into
    /// 64 KiB meta blocks, the rest use a single meta block.
    fn fixture_cases() -> Vec<FixtureCase> {
        let c = |name, len, seed, level, mem, strategy| FixtureCase { name, len, seed, level, mem, strategy };
        vec![
            c("l1_m8", 70_000, 1, 1, 8, 0),
            c("l3_m5", 90_000, 2, 3, 5, 0),
            c("l4_m7", 90_000, 3, 4, 7, 0),
            c("l6_m9", 120_000, 4, 6, 9, 0),
            c("l9_m8", 200_000, 5, 9, 8, 0),
            c("l7_filtered", 90_000, 7, 7, 8, 1),
            c("l6_huffonly", 60_000, 8, 6, 8, 2),
            c("l6_rle", 90_000, 9, 6, 8, 3),
            c("l9_fixed", 90_000, 10, 9, 8, 4),
            c("l9_multi", 300_000, 11, 9, 8, 0),
            c("l6_rle_multi", 200_000, 12, 6, 8, 3),
        ]
    }

    /// Deterministic mixed data: words, noise and byte runs (exercises the run "seq chain").
    fn fixture_data(len: usize, seed: u32) -> Vec<u8> {
        let words = [&b"texture "[..], b"mesh ", b"bloodborne ", b"yharnam ", b"\x00\x01\x02", b"lantern "];
        let mut x = seed.wrapping_mul(0x9e37_79b9) ^ 0x1234_5678;
        let mut data = Vec::with_capacity(len + 300);
        while data.len() < len {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            match x >> 29 {
                0 => data.extend(std::iter::repeat_n((x >> 8) as u8, 3 + (x >> 12) as usize % 300)),
                1 => data.extend((0..(x >> 16) as usize % 40).map(|i| (x >> (i % 24)) as u8)),
                _ => {
                    data.extend_from_slice(words[(x >> 24) as usize % words.len()]);
                    data.push((x >> 8) as u8);
                }
            }
        }
        data.truncate(len);
        data
    }

    fn deflate_raw_strategy(data: &[u8], level: i32, mem_level: i32, strategy: i32) -> Vec<u8> {
        let mut out = vec![0u8; data.len() + data.len() / 8 + 1024];
        unsafe {
            let mut strm = Box::new(MaybeUninit::<libz_sys::z_stream>::zeroed());
            let p = strm.as_mut_ptr();
            assert_eq!(
                libz_sys::deflateInit2_(
                    p,
                    level,
                    libz_sys::Z_DEFLATED,
                    -15,
                    mem_level,
                    strategy,
                    libz_sys::zlibVersion(),
                    std::mem::size_of::<libz_sys::z_stream>() as i32,
                ),
                libz_sys::Z_OK
            );
            (*p).next_in = data.as_ptr() as *mut u8;
            (*p).avail_in = data.len() as u32;
            (*p).next_out = out.as_mut_ptr();
            (*p).avail_out = out.len() as u32;
            assert_eq!(libz_sys::deflate(p, libz_sys::Z_FINISH), libz_sys::Z_STREAM_END);
            let n = (*p).total_out as usize;
            libz_sys::deflateEnd(p);
            out.truncate(n);
        }
        out
    }

    #[test]
    fn preflate_fixtures_rebuild_identical_deflate() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/preflate");
        for case in fixture_cases() {
            let diff = std::fs::read(format!("{dir}/{}.diff", case.name)).unwrap();
            let data = fixture_data(case.len, case.seed);
            let deflate = deflate_raw_strategy(&data, case.level, case.mem, case.strategy);
            let rebuilt = restore_preflate(&data, &diff, deflate.len())
                .unwrap_or_else(|e| panic!("{}: {e}", case.name));
            assert!(rebuilt == deflate, "{}: rebuilt deflate differs", case.name);
        }
    }

    /// Corrupt diffs (truncated, bit-flipped, noise) must fail or produce garbage, never panic
    /// (release builds abort on panic).
    #[test]
    fn preflate_survives_corrupt_diffs() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/preflate");
        let mut x = 0x2545_f491u32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for case in fixture_cases() {
            let diff = std::fs::read(format!("{dir}/{}.diff", case.name)).unwrap();
            let data = fixture_data(case.len.min(40_000), case.seed);
            for cut in [1, diff.len() / 3, diff.len().saturating_sub(1)] {
                let _ = super::super::preflate::preflate_reencode(&diff[..cut.min(diff.len())], &data);
            }
            for _ in 0..40 {
                let mut d = diff.clone();
                for _ in 0..1 + rnd() % 4 {
                    let i = rnd() as usize % d.len();
                    d[i] ^= 1 << (rnd() % 8);
                }
                let _ = super::super::preflate::preflate_reencode(&d, &data);
            }
        }
        for len in [1usize, 2, 7, 64, 600] {
            for _ in 0..50 {
                let d: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
                let data: Vec<u8> = (0..rnd() % 3000).map(|_| (rnd() % 7) as u8).collect();
                let _ = super::super::preflate::preflate_reencode(&d, &data);
            }
        }
    }

    #[test]
    fn preflate_rejects_wrong_size_and_garbage_diff() {
        let data = b"abcabcabcabcabc-preflate".repeat(100);
        let deflate = deflate_raw(&data, 6, 8);
        assert!(restore_preflate(&data, b"\xff\xff\xff\xff", deflate.len()).is_err());
    }
}

