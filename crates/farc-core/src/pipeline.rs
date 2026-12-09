use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};

use crate::codec::CodecRegistry;
use crate::crc::{Crc32Hasher, StreamingCrc32};
use crate::error::{FarcError, Result};
use crate::events::ProgressEvent;
use crate::format::{ArchiveMetadata, FileEntry};

/// Default chunk size (256 KiB) for in-RAM inter-stage streaming pipes.
const PIPE_CHUNK_SIZE: usize = 256 * 1024;
/// Number of in-flight chunks buffered per pipeline stage (16 * 256 KiB = 4 MiB per edge).
const PIPE_CHANNEL_BOUND: usize = 16;

/// Options controlling archive extraction.
#[derive(Debug, Clone)]
pub struct ExtractOptions {
    pub output_dir: PathBuf,
    pub threads: usize,
    pub ram_limit_mb: Option<u64>,
    pub verify_crc: bool,
    /// Optional glob patterns; when non-empty, only matching paths are written to disk.
    pub include_globs: Vec<String>,
    /// Optional glob patterns to exclude from extraction.
    pub exclude_globs: Vec<String>,
    /// Skip writing files that already exist on disk with the expected size.
    pub skip_existing: bool,
    /// Optional cooperative cancellation flag (e.g. set by SIGINT/SIGTERM handler).
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            output_dir: PathBuf::from("."),
            threads: 1,
            ram_limit_mb: None,
            verify_crc: true,
            include_globs: Vec::new(),
            exclude_globs: Vec::new(),
            skip_existing: false,
            cancel: None,
        }
    }
}

/// Summary returned after a successful extraction.
#[derive(Debug, Clone)]
pub struct ExtractReport {
    pub files_extracted: usize,
    pub files_skipped: usize,
    pub dirs_created: usize,
    pub total_bytes_written: u64,
    pub elapsed_ms: u64,
}

#[inline]
fn is_cancelled(cancel: &Option<Arc<AtomicBool>>) -> bool {
    cancel
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// Case-insensitive glob matcher supporting `*` (any chars except `/`), `**` (any chars including `/`),
/// and `?` (single char except `/`).
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern
        .replace('\\', "/")
        .to_ascii_lowercase()
        .chars()
        .collect();
    let t: Vec<char> = text
        .replace('\\', "/")
        .to_ascii_lowercase()
        .chars()
        .collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    if p.is_empty() {
        return t.is_empty();
    }
    if p.len() >= 2 && p[0] == '*' && p[1] == '*' {
        let rest = if p.len() >= 3 && p[2] == '/' {
            &p[3..]
        } else {
            &p[2..]
        };
        // `**/` matches zero or more path segments; `**` matches any sequence including `/`.
        for i in 0..=t.len() {
            if glob_match_slice(rest, &t[i..]) {
                return true;
            }
        }
        return false;
    }
    if p[0] == '*' {
        let rest = &p[1..];
        for i in 0..=t.len() {
            if glob_match_slice(rest, &t[i..]) {
                return true;
            }
            if i < t.len() && t[i] == '/' {
                break;
            }
        }
        return false;
    }
    if t.is_empty() {
        return false;
    }
    if (p[0] == '?' && t[0] != '/') || p[0] == t[0] {
        return glob_match_slice(&p[1..], &t[1..]);
    }
    false
}

fn should_extract_path(path: &str, options: &ExtractOptions) -> bool {
    let included = options.include_globs.is_empty()
        || options
            .include_globs
            .iter()
            .any(|g| glob_match(g, path));
    if !included {
        return false;
    }
    !options
        .exclude_globs
        .iter()
        .any(|g| glob_match(g, path))
}

/// Create a bounded in-memory pipe pair with a zero-allocation buffer recycling channel.
fn make_pipe() -> (PipeWriter, PipeReader) {
    let (data_tx, data_rx) = mpsc::sync_channel::<Vec<u8>>(PIPE_CHANNEL_BOUND);
    let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(PIPE_CHANNEL_BOUND + 2);
    (
        PipeWriter::new(data_tx, recycle_rx),
        PipeReader::new(data_rx, recycle_tx),
    )
}

/// Bounded in-memory pipe writer sending chunks to the next pipeline stage thread,
/// reusing returned buffers from downstream to avoid per-chunk heap allocations.
struct PipeWriter {
    tx: SyncSender<Vec<u8>>,
    recycle_rx: Receiver<Vec<u8>>,
    buf: Vec<u8>,
}

impl PipeWriter {
    fn new(tx: SyncSender<Vec<u8>>, recycle_rx: Receiver<Vec<u8>>) -> Self {
        Self {
            tx,
            recycle_rx,
            buf: Vec::with_capacity(PIPE_CHUNK_SIZE),
        }
    }

    fn take_reusable_buf(&self) -> Vec<u8> {
        match self.recycle_rx.try_recv() {
            Ok(mut b) => {
                b.clear();
                b
            }
            Err(_) => Vec::with_capacity(PIPE_CHUNK_SIZE),
        }
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let next_buf = self.take_reusable_buf();
            let chunk = std::mem::replace(&mut self.buf, next_buf);
            self.tx
                .send(chunk)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "downstream stage closed"))?;
        }
        Ok(())
    }
}

impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut offset = 0;
        while offset < data.len() {
            let space = PIPE_CHUNK_SIZE - self.buf.len();
            let take = space.min(data.len() - offset);
            self.buf.extend_from_slice(&data[offset..offset + take]);
            offset += take;
            if self.buf.len() >= PIPE_CHUNK_SIZE {
                self.flush_chunk()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        let _ = self.flush_chunk();
    }
}

/// Bounded in-memory pipe reader consuming chunks from the previous pipeline stage thread
/// and returning spent buffers back to the producer's pool.
struct PipeReader {
    rx: Receiver<Vec<u8>>,
    recycle_tx: SyncSender<Vec<u8>>,
    current: Vec<u8>,
    pos: usize,
}

impl PipeReader {
    fn new(rx: Receiver<Vec<u8>>, recycle_tx: SyncSender<Vec<u8>>) -> Self {
        Self {
            rx,
            recycle_tx,
            current: Vec::new(),
            pos: 0,
        }
    }

    fn recycle_current(&mut self) {
        if self.current.capacity() >= PIPE_CHUNK_SIZE {
            let spent = std::mem::take(&mut self.current);
            let _ = self.recycle_tx.try_send(spent);
        }
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.current.len() {
            self.recycle_current();
            match self.rx.recv() {
                Ok(chunk) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let avail = self.current.len() - self.pos;
        let take = avail.min(out.len());
        out[..take].copy_from_slice(&self.current[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        self.recycle_current();
    }
}

/// Sanitize an archive-relative path to prevent directory traversal (`..` / absolute paths).
fn safe_join(root: &Path, archive_path: &str) -> Result<PathBuf> {
    let mut out = root.to_path_buf();
    for comp in Path::new(archive_path).components() {
        match comp {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("unsafe path in archive: '{archive_path}'"),
                });
            }
        }
    }
    Ok(out)
}

/// Number of commands queued between the reader/CRC thread and the dedicated disk writer thread.
const DISK_WRITER_QUEUE_BOUND: usize = 32;

/// Command sent from the solid-block reader/CRC thread to the dedicated disk writer thread.
enum DiskCmd {
    CreateDir(PathBuf),
    OpenFile { path: PathBuf, size: u64 },
    Write(Vec<u8>),
    CloseFile,
}

/// Consumes a decompressed solid-block stream and slices it into individual files on disk,
/// verifying each file's CRC-32 on the fly while overlapping disk I/O on a dedicated writer thread.
fn write_solid_files<R: Read, F: FnMut(ProgressEvent)>(
    stream: &mut R,
    files: &[&FileEntry],
    options: &ExtractOptions,
    hasher: Option<&Crc32Hasher>,
    total_archive_orig: u64,
    bytes_written_so_far: &mut u64,
    start_time: Instant,
    on_event: &mut F,
) -> Result<(usize, usize, usize)> {
    std::thread::scope(|scope| {
        let (cmd_tx, cmd_rx) = mpsc::sync_channel::<DiskCmd>(DISK_WRITER_QUEUE_BOUND);
        let (recycle_tx, recycle_rx) = mpsc::sync_channel::<Vec<u8>>(DISK_WRITER_QUEUE_BOUND);

        let writer_handle = scope.spawn(move || -> Result<()> {
            let mut created_dirs: HashSet<PathBuf> = HashSet::new();
            let mut current_file: Option<File> = None;
            let mut staged: Vec<u8> = Vec::with_capacity(PIPE_CHUNK_SIZE);

            let flush_staged =
                |file: &mut Option<File>, staged: &mut Vec<u8>| -> io::Result<()> {
                    if !staged.is_empty() {
                        if let Some(f) = file.as_mut() {
                            f.write_all(staged)?;
                        }
                        staged.clear();
                    }
                    Ok(())
                };

            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    DiskCmd::CreateDir(dir) => {
                        if created_dirs.insert(dir.clone()) {
                            fs::create_dir_all(&dir)?;
                        }
                    }
                    DiskCmd::OpenFile { path, size } => {
                        flush_staged(&mut current_file, &mut staged)?;
                        if let Some(parent) = path.parent()
                            && !parent.as_os_str().is_empty()
                            && !created_dirs.contains(parent)
                        {
                            fs::create_dir_all(parent)?;
                            created_dirs.insert(parent.to_path_buf());
                        }
                        let file = File::create(&path)?;
                        if size > 0 {
                            let _ = file.set_len(size);
                        }
                        current_file = Some(file);
                    }
                    DiskCmd::Write(buf) => {
                        if let Some(f) = current_file.as_mut() {
                            if staged.is_empty() && buf.len() >= PIPE_CHUNK_SIZE / 2 {
                                f.write_all(&buf)?;
                            } else if staged.len() + buf.len() <= PIPE_CHUNK_SIZE {
                                staged.extend_from_slice(&buf);
                            } else {
                                if !staged.is_empty() {
                                    f.write_all(&staged)?;
                                    staged.clear();
                                }
                                if buf.len() >= PIPE_CHUNK_SIZE / 2 {
                                    f.write_all(&buf)?;
                                } else {
                                    staged.extend_from_slice(&buf);
                                }
                            }
                        }
                        if buf.capacity() >= PIPE_CHUNK_SIZE {
                            let _ = recycle_tx.try_send(buf);
                        }
                    }
                    DiskCmd::CloseFile => {
                        flush_staged(&mut current_file, &mut staged)?;
                        if let Some(mut f) = current_file.take() {
                            f.flush()?;
                        }
                    }
                }
            }

            flush_staged(&mut current_file, &mut staged)?;
            if let Some(mut f) = current_file.take() {
                f.flush()?;
            }
            Ok(())
        });

        let mut files_extracted = 0usize;
        let mut files_skipped = 0usize;
        let mut dirs_created = 0usize;
        let mut skip_buf = vec![0u8; PIPE_CHUNK_SIZE];
        let mut last_progress = Instant::now();
        let mut writer_disconnected = false;

        let reader_res: Result<()> = (|| {
            for entry in files {
                if is_cancelled(&options.cancel) {
                    return Err(FarcError::Cancelled);
                }

                let dest_path = safe_join(&options.output_dir, &entry.path)?;
                let selected = should_extract_path(&entry.path, options);

                if entry.is_dir {
                    if selected {
                        if cmd_tx.send(DiskCmd::CreateDir(dest_path)).is_err() {
                            writer_disconnected = true;
                            return Ok(());
                        }
                        dirs_created += 1;
                    }
                    continue;
                }

                let already_exists = selected
                    && options.skip_existing
                    && fs::metadata(&dest_path)
                        .map(|m| m.is_file() && m.len() == entry.size)
                        .unwrap_or(false);

                let write_this_file = selected && !already_exists;

                if write_this_file
                    && cmd_tx
                        .send(DiskCmd::OpenFile {
                            path: dest_path,
                            size: entry.size,
                        })
                        .is_err()
                {
                    writer_disconnected = true;
                    return Ok(());
                }

                let mut crc_acc: Option<StreamingCrc32> = if write_this_file && options.verify_crc {
                    hasher.map(Crc32Hasher::streaming)
                } else {
                    None
                };

                let mut remaining = entry.size;
                while remaining > 0 {
                    if is_cancelled(&options.cancel) {
                        return Err(FarcError::Cancelled);
                    }
                    let want = (remaining as usize).min(PIPE_CHUNK_SIZE);

                    let n = if write_this_file {
                        let mut buf = recycle_rx
                            .try_recv()
                            .unwrap_or_else(|_| Vec::with_capacity(PIPE_CHUNK_SIZE));
                        buf.resize(want, 0);
                        let n = stream.read(&mut buf[..want])?;
                        if n == 0 {
                            return Err(FarcError::UnexpectedEof("solid data block stream"));
                        }
                        buf.truncate(n);
                        if let Some(ref mut acc) = crc_acc {
                            acc.update(&buf);
                        }
                        if cmd_tx.send(DiskCmd::Write(buf)).is_err() {
                            writer_disconnected = true;
                            return Ok(());
                        }
                        n
                    } else {
                        let n = stream.read(&mut skip_buf[..want])?;
                        if n == 0 {
                            return Err(FarcError::UnexpectedEof("solid data block stream"));
                        }
                        n
                    };

                    remaining -= n as u64;
                    *bytes_written_so_far += n as u64;

                    if last_progress.elapsed() >= Duration::from_millis(100) {
                        let elapsed_s = start_time.elapsed().as_secs_f64().max(1e-6);
                        let mb_s = (*bytes_written_so_far as f64 / (1024.0 * 1024.0)) / elapsed_s;
                        on_event(ProgressEvent::Progress {
                            bytes_read: *bytes_written_so_far,
                            bytes_written: *bytes_written_so_far,
                            total_bytes: Some(total_archive_orig),
                            throughput_mb_s: mb_s,
                        });
                        last_progress = Instant::now();
                    }
                }

                if write_this_file {
                    if cmd_tx.send(DiskCmd::CloseFile).is_err() {
                        writer_disconnected = true;
                        return Ok(());
                    }

                    let crc_verified = if let Some(acc) = crc_acc {
                        let actual = acc.finalize();
                        if actual != entry.crc32 {
                            return Err(FarcError::CrcMismatch {
                                expected: entry.crc32,
                                actual,
                            });
                        }
                        true
                    } else {
                        false
                    };

                    files_extracted += 1;
                    on_event(ProgressEvent::FileExtracted {
                        path: entry.path.clone(),
                        size: entry.size,
                        crc_verified,
                    });
                } else {
                    files_skipped += 1;
                }
            }
            Ok(())
        })();

        // Close the command channel so the writer thread flushes and exits cleanly.
        drop(cmd_tx);
        let writer_res = match writer_handle.join() {
            Ok(res) => res,
            Err(_) => Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: "disk writer thread panicked".to_string(),
            }),
        };

        reader_res?;
        writer_res?;
        if writer_disconnected {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: "disk writer thread exited unexpectedly".to_string(),
            });
        }

        Ok((files_extracted, files_skipped, dirs_created))
    })
}

/// Pick the error to report for a failed solid-block pipeline.
///
/// `upstream` holds the producer and codec stage errors in data-flow order. The first one that
/// is not just "downstream closed" (`BrokenPipe`) is the root cause; downstream EOFs and the file
/// writer's own error are consequences of it. If every upstream error is a `BrokenPipe`, the
/// consumer itself failed first (e.g. CRC mismatch, disk full) and its error wins.
fn select_root_cause<T>(upstream: Vec<FarcError>, consumer: Result<T>) -> Result<T> {
    let mut downstream_closed = None;
    for err in upstream {
        if !err.is_downstream_closed() {
            return Err(err);
        }
        downstream_closed.get_or_insert(err);
    }
    match (consumer, downstream_closed) {
        (Ok(_), Some(err)) => Err(err),
        (res, _) => res,
    }
}

/// Extract all solid blocks of an already-opened FreeArc archive using a multi-threaded
/// in-RAM streaming pipeline.
pub fn extract_archive<R, F>(
    reader: &mut R,
    meta: &ArchiveMetadata,
    registry: &CodecRegistry,
    options: &ExtractOptions,
    mut on_event: F,
) -> Result<ExtractReport>
where
    R: Read + Seek + Send,
    F: FnMut(ProgressEvent),
{
    let start_time = Instant::now();
    fs::create_dir_all(&options.output_dir)?;

    let hasher = meta.crc_poly.map(Crc32Hasher::from_poly);
    let mut total_files_extracted = 0usize;
    let mut total_files_skipped = 0usize;
    let mut total_dirs_created = 0usize;
    let mut total_bytes_written = 0u64;

    for block in &meta.data_blocks {
        if is_cancelled(&options.cancel) {
            return Err(FarcError::Cancelled);
        }

        let block_files: Vec<&FileEntry> = meta
            .files
            .iter()
            .filter(|f| f.data_block_index == block.index)
            .collect();

        if block_files.is_empty() {
            continue;
        }

        // Fast skip if no entry in this solid block matches the active include/exclude filters!
        let any_selected = block_files
            .iter()
            .any(|f| should_extract_path(&f.path, options));
        if !any_selected {
            total_files_skipped += block_files.iter().filter(|f| !f.is_dir).count();
            continue;
        }

        // Fast path for directory-only or 0-byte solid blocks (e.g. blk#0 `storing` in repacks).
        if block.comp_size == 0 && block.total_orig_size == 0 {
            let mut empty = io::empty();
            let (f_cnt, s_cnt, d_cnt) = write_solid_files(
                &mut empty,
                &block_files,
                options,
                hasher.as_ref(),
                meta.total_orig_size,
                &mut total_bytes_written,
                start_time,
                &mut on_event,
            )?;
            total_files_extracted += f_cnt;
            total_files_skipped += s_cnt;
            total_dirs_created += d_cnt;
            continue;
        }

        // Resolve all codecs in decompression order up front so missing codecs fail immediately.
        let stages: Vec<_> = block
            .compressor
            .decompression_order()
            .map(|spec| Ok((spec.clone(), registry.get(&spec.name)?)))
            .collect::<Result<Vec<_>>>()?;

        on_event(ProgressEvent::StageStarted {
            stage: format!("block#{}", block.index),
            codec: block.compressor.to_string(),
        });

        reader.seek(SeekFrom::Start(block.offset))?;
        let reader_ref: &mut R = &mut *reader;

        // Build a multi-threaded in-RAM streaming pipeline with pooled chunk buffers:
        //   [archive reader] -> stage 0 -> stage 1 -> ... -> [SolidFileWriter]
        let stage_count = stages.len();
        let (mut first_writer, first_reader) = make_pipe();

        let block_result: Result<(usize, usize, usize)> = std::thread::scope(|scope| {
            // Producer thread: streams exact `block.comp_size` bytes from archive into `first_writer`.
            let comp_size = block.comp_size;
            let cancel_prod = options.cancel.clone();
            let producer_handle = scope.spawn(move || -> Result<()> {
                let mut limited = reader_ref.take(comp_size);
                let mut buf = vec![0u8; PIPE_CHUNK_SIZE];
                loop {
                    if is_cancelled(&cancel_prod) {
                        return Err(FarcError::Cancelled);
                    }
                    let n = limited.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    first_writer.write_all(&buf[..n])?;
                }
                first_writer.flush()?;
                Ok(())
            });

            // Chain codec worker threads connected by bounded, buffer-pooled RAM pipes.
            let mut prev_reader = first_reader;
            let mut stage_handles = Vec::with_capacity(stage_count);

            for (idx, (spec, decoder)) in stages.into_iter().enumerate() {
                let (mut stage_out, next_reader) = make_pipe();
                let expected_orig = if idx + 1 == stage_count {
                    Some(block.total_orig_size)
                } else {
                    None
                };

                let mut stage_in = prev_reader;
                let block_index = block.index;
                let handle = scope.spawn(move || -> Result<u64> {
                    let started = Instant::now();
                    tracing::debug!(block = block_index, stage = idx, codec = %spec, "stage started");
                    let res = decoder
                        .decode(&mut stage_in, &mut stage_out, &spec.params, expected_orig)
                        .and_then(|written| {
                            stage_out.flush()?;
                            Ok(written)
                        });
                    match &res {
                        Ok(written) => tracing::debug!(
                            block = block_index,
                            stage = idx,
                            codec = %spec,
                            bytes_out = written,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "stage finished"
                        ),
                        Err(e) => tracing::debug!(
                            block = block_index,
                            stage = idx,
                            codec = %spec,
                            error = %e,
                            "stage failed"
                        ),
                    }
                    res.map_err(|e| FarcError::Stage {
                        index: idx,
                        codec: spec.to_string(),
                        source: Box::new(e),
                    })
                });

                stage_handles.push(handle);
                prev_reader = next_reader;
            }

            // Consumer (current thread): writes files to disk and verifies per-file CRC-32.
            let mut final_reader = prev_reader;
            let write_res = write_solid_files(
                &mut final_reader,
                &block_files,
                options,
                hasher.as_ref(),
                meta.total_orig_size,
                &mut total_bytes_written,
                start_time,
                &mut on_event,
            );

            // Drop final_reader so any upstream stage still writing gets BrokenPipe cleanly on error.
            drop(final_reader);

            // Join everything, then report the *root cause*: the most upstream failure that is not
            // merely a reaction to a downstream consumer closing its pipe. A dead worker in stage
            // k makes stage k+1 and the file writer see a truncated stream; reporting their EOF
            // instead of stage k's real error hides why extraction failed.
            let mut upstream_errors: Vec<FarcError> = Vec::new();
            match producer_handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => upstream_errors.push(e),
                Err(_) => upstream_errors.push(FarcError::CorruptedBlock {
                    offset: block.offset,
                    reason: "archive reader thread panicked".to_string(),
                }),
            }
            for (idx, handle) in stage_handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => upstream_errors.push(e),
                    Err(_) => upstream_errors.push(FarcError::Stage {
                        index: idx,
                        codec: block
                            .compressor
                            .decompression_order()
                            .nth(idx)
                            .map(ToString::to_string)
                            .unwrap_or_default(),
                        source: Box::new(FarcError::CorruptedBlock {
                            offset: block.offset,
                            reason: "codec stage thread panicked".to_string(),
                        }),
                    }),
                }
            }

            select_root_cause(upstream_errors, write_res)
        });

        let (f_cnt, s_cnt, d_cnt) = block_result?;
        total_files_extracted += f_cnt;
        total_files_skipped += s_cnt;
        total_dirs_created += d_cnt;
    }

    let elapsed_ms = start_time.elapsed().as_millis() as u64;
    on_event(ProgressEvent::Completed {
        elapsed_ms,
        total_written: total_bytes_written,
    });

    Ok(ExtractReport {
        files_extracted: total_files_extracted,
        files_skipped: total_files_skipped,
        dirs_created: total_dirs_created,
        total_bytes_written,
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use crate::format::{ARC_MAGIC, compute_crc32, open_archive};

    use super::*;

    fn write_freearc_int(out: &mut Vec<u8>, value: u64) {
        if value < (1 << 7) {
            out.push((value << 1) as u8);
        } else if value < (1 << 14) {
            let v = ((value << 2) | 1) as u16;
            out.extend_from_slice(&v.to_le_bytes());
        } else {
            out.push(0xFF);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    const FILE1: &[u8] = b"first file payload - blazingly fast!";
    const FILE2: &[u8] = b"second file payload in nested dir!";

    /// Minimal 2-file FreeArc archive whose solid data block declares `data_method`
    /// (payload stored raw, so any chain that passes bytes through reproduces it).
    fn build_two_file_archive(data_method: &str) -> (Vec<u8>, u64) {
        let mut archive = Vec::new();
        archive.extend_from_slice(&ARC_MAGIC);
        archive.extend_from_slice(&[0x00, 0x00, 0x06, 0x07]);

        let (file1, file2) = (FILE1, FILE2);
        let data_offset = archive.len() as u64;
        archive.extend_from_slice(file1);
        archive.extend_from_slice(file2);
        let comp_size = (file1.len() + file2.len()) as u64;

        let dir_offset = archive.len() as u64;
        let mut dir_buf = Vec::new();
        write_freearc_int(&mut dir_buf, 1); // 1 solid block
        write_freearc_int(&mut dir_buf, 2); // 2 files in solid block
        dir_buf.extend_from_slice(data_method.as_bytes());
        dir_buf.push(0);
        write_freearc_int(&mut dir_buf, dir_offset - data_offset);
        write_freearc_int(&mut dir_buf, comp_size);
        write_freearc_int(&mut dir_buf, 2); // 2 dirs
        dir_buf.extend_from_slice(b"\0");
        dir_buf.extend_from_slice(b"nested/dir\0");
        dir_buf.extend_from_slice(b"a.txt\0");
        dir_buf.extend_from_slice(b"b.txt\0");
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, 1);
        write_freearc_int(&mut dir_buf, file1.len() as u64);
        write_freearc_int(&mut dir_buf, file2.len() as u64);
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_buf.push(0);
        dir_buf.push(0);
        dir_buf.extend_from_slice(&compute_crc32(file1).to_le_bytes());
        dir_buf.extend_from_slice(&compute_crc32(file2).to_le_bytes());
        let dir_crc = compute_crc32(&dir_buf);
        archive.extend_from_slice(&dir_buf);

        let footer_offset = archive.len() as u64;
        let mut footer_buf = Vec::new();
        write_freearc_int(&mut footer_buf, 1);
        write_freearc_int(&mut footer_buf, 3); // DIR_BLOCK
        footer_buf.extend_from_slice(b"storing\0");
        write_freearc_int(&mut footer_buf, footer_offset - dir_offset);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        footer_buf.extend_from_slice(&dir_crc.to_le_bytes());
        footer_buf.push(0);
        write_freearc_int(&mut footer_buf, 0);
        let footer_crc = compute_crc32(&footer_buf);
        archive.extend_from_slice(&footer_buf);

        let mut descr = Vec::new();
        descr.extend_from_slice(&ARC_MAGIC);
        write_freearc_int(&mut descr, 4); // FOOTER_BLOCK
        descr.extend_from_slice(b"storing\0");
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        descr.extend_from_slice(&footer_crc.to_le_bytes());
        let descr_crc = compute_crc32(&descr);
        descr.extend_from_slice(&descr_crc.to_le_bytes());
        archive.extend_from_slice(&descr);
        (archive, comp_size)
    }

    #[test]
    fn extracts_multi_file_storing_archive_with_crc_verification() {
        let (archive, comp_size) = build_two_file_archive("storing");
        let (file1, file2) = (FILE1, FILE2);

        let registry = CodecRegistry::with_builtins();
        let mut cursor = Cursor::new(archive);
        let meta = open_archive(&mut cursor, &registry).unwrap();

        let tmp_dir = std::env::temp_dir().join(format!("farc_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);

        let opts = ExtractOptions {
            output_dir: tmp_dir.clone(),
            threads: 2,
            ram_limit_mb: None,
            verify_crc: true,
            ..Default::default()
        };

        let mut events = Vec::new();
        let report = extract_archive(&mut cursor, &meta, &registry, &opts, |ev| events.push(ev))
            .unwrap();

        assert_eq!(report.files_extracted, 2);
        assert_eq!(report.total_bytes_written, comp_size);
        assert_eq!(fs::read(tmp_dir.join("a.txt")).unwrap(), file1);
        assert_eq!(fs::read(tmp_dir.join("nested/dir/b.txt")).unwrap(), file2);
        assert!(events.iter().any(|e| matches!(e, ProgressEvent::Completed { .. })));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    /// Test codec that consumes a few bytes and then dies, like a crashed external worker.
    struct DyingCodec;

    impl crate::codec::CodecDecoder for DyingCodec {
        fn info(&self) -> crate::codec::CodecInfo {
            crate::codec::CodecInfo {
                name: "dying".to_string(),
                kind: crate::codec::CodecKind::Native,
                description: "test codec that fails mid-stream".to_string(),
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
            let mut buf = [0u8; 4];
            input.read_exact(&mut buf)?;
            output.write_all(&buf)?;
            Err(FarcError::CorruptedBlock {
                offset: 4,
                reason: "worker exited with code 53".to_string(),
            })
        }
    }

    #[test]
    fn reports_failing_upstream_stage_instead_of_downstream_eof() {
        // Compression order `storing+dying` => decompression: dying (stage 0) -> storing (stage 1).
        // Stage 0 dies after 4 bytes; stage 1 and the file writer then see a truncated stream.
        let (archive, _) = build_two_file_archive("storing+dying");
        let mut registry = CodecRegistry::with_builtins();
        registry.register(Arc::new(DyingCodec));
        let mut cursor = Cursor::new(archive);
        let meta = open_archive(&mut cursor, &registry).unwrap();

        let tmp_dir = std::env::temp_dir().join(format!("farc_test_dying_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let opts = ExtractOptions {
            output_dir: tmp_dir.clone(),
            verify_crc: true,
            ..Default::default()
        };

        let err = extract_archive(&mut cursor, &meta, &registry, &opts, |_| {}).unwrap_err();
        let _ = fs::remove_dir_all(&tmp_dir);

        match &err {
            FarcError::Stage { index, codec, source } => {
                assert_eq!(*index, 0);
                assert_eq!(codec, "dying");
                assert!(matches!(**source, FarcError::CorruptedBlock { .. }), "{source:?}");
            }
            other => panic!("expected stage #0 'dying' error, got: {other}"),
        }
        assert!(err.to_string().contains("worker exited with code 53"), "{err}");
    }

    #[test]
    fn root_cause_prefers_consumer_error_over_upstream_broken_pipe() {
        let broken = || {
            FarcError::Stage {
                index: 1,
                codec: "rz".to_string(),
                source: Box::new(FarcError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "downstream stage closed",
                ))),
            }
        };
        let crc = || FarcError::CrcMismatch { expected: 1, actual: 2 };

        // Consumer failed first (CRC) and upstream stages only saw the pipe close.
        let res: Result<()> = select_root_cause(vec![broken()], Err(crc()));
        assert!(matches!(res, Err(FarcError::CrcMismatch { .. })));

        // A real upstream error wins over the consumer's EOF.
        let res: Result<()> = select_root_cause(
            vec![broken(), FarcError::UnsupportedCodec("x".into())],
            Err(FarcError::UnexpectedEof("solid data block stream")),
        );
        assert!(matches!(res, Err(FarcError::UnsupportedCodec(_))));

        // Consumer OK but a stage still broke: keep reporting it (old behaviour).
        let res: Result<()> = select_root_cause(vec![broken()], Ok(()));
        assert!(res.unwrap_err().is_downstream_closed());
    }

    #[test]
    fn blocks_path_traversal() {
        let root = Path::new("/tmp/farc_safe_root");
        assert!(safe_join(root, "../etc/passwd").is_err());
        assert!(safe_join(root, "/etc/passwd").is_err());
        assert_eq!(
            safe_join(root, "sub/file.bin").unwrap(),
            PathBuf::from("/tmp/farc_safe_root/sub/file.bin")
        );
    }

    #[test]
    fn glob_matcher_handles_wildcards_and_recursive_paths() {
        assert!(glob_match("*.dll", "zlibwapi.dll"));
        assert!(!glob_match("*.dll", "xt/zlibwapi.dll"));
        assert!(glob_match("**/*.dll", "xt/zlibwapi.dll"));
        assert!(glob_match("xt3/*", "xt3/xtool.exe"));
        assert!(glob_match("**/XTOOL.EXE", "xt3/xtool.exe"));
        assert!(glob_match("file_?.bin", "file_1.bin"));
        assert!(!glob_match("file_?.bin", "file_10.bin"));
    }
}
