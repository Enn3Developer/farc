use std::collections::{HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::codec::CodecRegistry;
use crate::crc::{Crc32Hasher, StreamingCrc32};
use crate::error::{FarcError, Result};
use crate::events::ProgressEvent;
use crate::format::{ArchiveMetadata, FileEntry};

/// Default chunk size (256 KiB) for in-RAM inter-stage streaming pipes.
const PIPE_CHUNK_SIZE: usize = 256 * 1024;
/// Number of in-flight chunks buffered per pipeline stage (16 * 256 KiB = 4 MiB per edge).
const PIPE_CHANNEL_BOUND: usize = 16;

/// Policy when an extracted file path already exists on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverwriteMode {
    /// Overwrite existing files unconditionally (default).
    #[default]
    Always,
    /// Skip files that already exist on disk.
    Skip,
    /// Overwrite only when the archive entry's modification time is strictly newer.
    Newer,
    /// Fail with `io::ErrorKind::AlreadyExists` if any target file already exists.
    Error,
}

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
    /// Policy for handling existing files on disk.
    pub overwrite: OverwriteMode,
    /// Preserve file modification timestamps (`mtime`) from the archive (default: `true`).
    pub preserve_mtime: bool,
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
            overwrite: OverwriteMode::Always,
            preserve_mtime: true,
            cancel: None,
        }
    }
}

/// Summary returned after a successful extraction.
#[derive(Debug, Clone)]
pub struct ExtractReport {
    /// Extracted files whose content starts with a known binary-patch signature
    /// ([`crate::postprocess::is_patch_signature`]); input for installer post-processing.
    pub patch_files: Vec<PathBuf>,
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

/// FreeArc/7-Zip filter semantics: a pattern without a path separator (e.g. `*.mp3`) matches
/// the file name in any directory; patterns with a separator match the full path.
fn filter_matches(pattern: &str, path: &str) -> bool {
    if glob_match(pattern, path) {
        return true;
    }
    if pattern.contains(['/', '\\']) {
        return false;
    }
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    glob_match(pattern, name)
}

fn should_extract_path(path: &str, options: &ExtractOptions) -> bool {
    let included = options.include_globs.is_empty()
        || options
            .include_globs
            .iter()
            .any(|g| filter_matches(g, path));
    if !included {
        return false;
    }
    !options
        .exclude_globs
        .iter()
        .any(|g| filter_matches(g, path))
}

/// Maximum sleep interval while blocked on a full/empty pipe when cancellation is enabled.
const PIPE_CANCEL_POLL: Duration = Duration::from_millis(15);

struct PipeState {
    queue: VecDeque<Vec<u8>>,
    recycle: Vec<Vec<u8>>,
    writer_closed: bool,
    reader_closed: bool,
}

struct PipeShared {
    state: Mutex<PipeState>,
    not_empty: Condvar,
    not_full: Condvar,
    cancel: Option<Arc<AtomicBool>>,
}

/// Create a bounded in-memory pipe pair with a zero-allocation buffer recycling pool
/// and prompt unblocking when `cancel` is triggered.
fn make_pipe(cancel: Option<Arc<AtomicBool>>) -> (PipeWriter, PipeReader) {
    let shared = Arc::new(PipeShared {
        state: Mutex::new(PipeState {
            queue: VecDeque::with_capacity(PIPE_CHANNEL_BOUND),
            recycle: Vec::with_capacity(PIPE_CHANNEL_BOUND + 2),
            writer_closed: false,
            reader_closed: false,
        }),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
        cancel,
    });
    (
        PipeWriter::new(Arc::clone(&shared)),
        PipeReader::new(shared),
    )
}

/// Bounded in-memory pipe writer sending chunks to the next pipeline stage thread,
/// reusing returned buffers from downstream to avoid per-chunk heap allocations.
struct PipeWriter {
    shared: Arc<PipeShared>,
    buf: Vec<u8>,
}

impl PipeWriter {
    fn new(shared: Arc<PipeShared>) -> Self {
        Self {
            shared,
            buf: Vec::with_capacity(PIPE_CHUNK_SIZE),
        }
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while guard.queue.len() >= PIPE_CHANNEL_BOUND && !guard.reader_closed {
            if is_cancelled(&self.shared.cancel) {
                guard.writer_closed = true;
                self.shared.not_empty.notify_all();
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled"));
            }
            if self.shared.cancel.is_some() {
                let (g, _) = self
                    .shared
                    .not_full
                    .wait_timeout(guard, PIPE_CANCEL_POLL)
                    .unwrap_or_else(|e| e.into_inner());
                guard = g;
            } else {
                guard = self
                    .shared
                    .not_full
                    .wait(guard)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }
        if is_cancelled(&self.shared.cancel) {
            guard.writer_closed = true;
            self.shared.not_empty.notify_all();
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled"));
        }
        if guard.reader_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "downstream stage closed",
            ));
        }
        let next_buf = match guard.recycle.pop() {
            Some(mut b) => {
                b.clear();
                b
            }
            None => Vec::with_capacity(PIPE_CHUNK_SIZE),
        };
        let chunk = std::mem::replace(&mut self.buf, next_buf);
        guard.queue.push_back(chunk);
        self.shared.not_empty.notify_one();
        Ok(())
    }
}

impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if is_cancelled(&self.shared.cancel) {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled"));
        }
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
        if !is_cancelled(&self.shared.cancel) {
            let _ = self.flush_chunk();
        }
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.writer_closed = true;
        self.shared.not_empty.notify_all();
    }
}

/// Bounded in-memory pipe reader consuming chunks from the previous pipeline stage thread
/// and returning spent buffers back to the producer's pool.
struct PipeReader {
    shared: Arc<PipeShared>,
    current: Vec<u8>,
    pos: usize,
}

impl PipeReader {
    fn new(shared: Arc<PipeShared>) -> Self {
        Self {
            shared,
            current: Vec::new(),
            pos: 0,
        }
    }

    fn recycle_into(state: &mut PipeState, buf: &mut Vec<u8>) {
        if buf.capacity() >= PIPE_CHUNK_SIZE && state.recycle.len() < PIPE_CHANNEL_BOUND + 2 {
            let spent = std::mem::take(buf);
            state.recycle.push(spent);
        } else {
            buf.clear();
        }
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.current.len() {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            Self::recycle_into(&mut guard, &mut self.current);
            while guard.queue.is_empty() && !guard.writer_closed {
                if is_cancelled(&self.shared.cancel) {
                    guard.reader_closed = true;
                    self.shared.not_full.notify_all();
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled"));
                }
                if self.shared.cancel.is_some() {
                    let (g, _) = self
                        .shared
                        .not_empty
                        .wait_timeout(guard, PIPE_CANCEL_POLL)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = g;
                } else {
                    guard = self
                        .shared
                        .not_empty
                        .wait(guard)
                        .unwrap_or_else(|e| e.into_inner());
                }
            }
            if is_cancelled(&self.shared.cancel) {
                guard.reader_closed = true;
                self.shared.not_full.notify_all();
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "cancelled"));
            }
            match guard.queue.pop_front() {
                Some(chunk) => {
                    self.shared.not_full.notify_one();
                    self.current = chunk;
                    self.pos = 0;
                }
                None => return Ok(0),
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
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::recycle_into(&mut guard, &mut self.current);
        guard.reader_closed = true;
        self.shared.not_full.notify_all();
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
    CloseFile { mtime: Option<u32> },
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
    patch_files: &mut Vec<PathBuf>,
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
                    DiskCmd::CloseFile { mtime } => {
                        flush_staged(&mut current_file, &mut staged)?;
                        if let Some(mut f) = current_file.take() {
                            f.flush()?;
                            if let Some(ts) = mtime
                                && ts > 0
                            {
                                let _ = f.set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(ts)));
                            }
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

                let skip_due_to_existing = if !selected {
                    false
                } else {
                    let existing_meta = fs::metadata(&dest_path).ok();
                    match (options.overwrite, existing_meta) {
                        (OverwriteMode::Error, Some(_)) => {
                            return Err(FarcError::Io(io::Error::new(
                                io::ErrorKind::AlreadyExists,
                                format!("target file already exists: {}", dest_path.display()),
                            )));
                        }
                        (OverwriteMode::Skip, Some(m)) if m.is_file() => true,
                        (OverwriteMode::Newer, Some(m)) if m.is_file() => {
                            if entry.mtime == 0 {
                                true
                            } else {
                                let archive_time =
                                    UNIX_EPOCH + Duration::from_secs(u64::from(entry.mtime));
                                m.modified()
                                    .map(|disk_time| disk_time >= archive_time)
                                    .unwrap_or(false)
                            }
                        }
                        (OverwriteMode::Always, Some(m))
                            if options.skip_existing && m.is_file() && m.len() == entry.size =>
                        {
                            true
                        }
                        _ => false,
                    }
                };

                let write_this_file = selected && !skip_due_to_existing;
                let sniff_path = write_this_file.then(|| dest_path.clone());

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
                        if remaining == entry.size
                            && let Some(path) = &sniff_path
                            && crate::postprocess::is_patch_signature(&buf)
                        {
                            patch_files.push(path.clone());
                        }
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
                    if cmd_tx.send(DiskCmd::CloseFile { mtime: options.preserve_mtime.then_some(entry.mtime) }).is_err() {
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

/// Discard exactly `count` bytes from a forward-only stream, honoring cooperative cancellation.
fn skip_exact<R: Read>(
    reader: &mut R,
    mut count: u64,
    cancel: &Option<Arc<AtomicBool>>,
) -> Result<()> {
    let mut discard = [0u8; 64 * 1024];
    while count > 0 {
        if is_cancelled(cancel) {
            return Err(FarcError::Cancelled);
        }
        let want = (count as usize).min(discard.len());
        let n = reader.read(&mut discard[..want])?;
        if n == 0 {
            return Err(FarcError::UnexpectedEof("skipping archive stream gap"));
        }
        count -= n as u64;
    }
    Ok(())
}

/// Returns `true` if at least one entry in `meta.data_blocks[block_index]` matches the active
/// `include_globs` / `exclude_globs` in `options`.
///
/// Useful for streaming downloaders calling [`extract_block_from_reader`] so filtered-out solid
/// blocks can be skipped before downloading them.
pub fn block_has_selected_files(
    meta: &ArchiveMetadata,
    block_index: usize,
    options: &ExtractOptions,
) -> bool {
    meta.files
        .iter()
        .filter(|f| f.data_block_index == block_index)
        .any(|f| should_extract_path(&f.path, options))
}

/// Core solid-block pipeline runner reading up to `block.comp_size` compressed bytes sequentially
/// from `reader` (no `Seek` required).
///
/// Returns `(files_extracted, files_skipped, dirs_created, compressed_bytes_consumed)`.
#[allow(clippy::too_many_arguments)]
fn extract_single_block_stream<R, F>(
    reader: &mut R,
    block: &crate::format::DataBlockInfo,
    block_files: &[&FileEntry],
    registry: &CodecRegistry,
    options: &ExtractOptions,
    hasher: Option<&Crc32Hasher>,
    total_archive_orig: u64,
    total_bytes_written: &mut u64,
    start_time: Instant,
    on_event: &mut F,
    patch_files: &mut Vec<PathBuf>,
) -> Result<(usize, usize, usize, u64)>
where
    R: Read + Send,
    F: FnMut(ProgressEvent),
{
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

    let reader_ref: &mut R = &mut *reader;

    // Build a multi-threaded in-RAM streaming pipeline with pooled chunk buffers:
    //   [archive reader] -> stage 0 -> stage 1 -> ... -> [SolidFileWriter]
    let stage_count = stages.len();
    let (mut first_writer, first_reader) = make_pipe(options.cancel.clone());

    std::thread::scope(|scope| {
        // Producer thread: streams at most `block.comp_size` bytes from archive into `first_writer`.
        let comp_size = block.comp_size;
        let cancel_prod = options.cancel.clone();
        let producer_handle = scope.spawn(move || -> (u64, Result<()>) {
            let mut limited = reader_ref.take(comp_size);
            let mut buf = vec![0u8; PIPE_CHUNK_SIZE];
            let res = (|| -> Result<()> {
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
            })();
            let consumed = comp_size - limited.limit();
            (consumed, res)
        });

        // Chain codec worker threads connected by bounded, buffer-pooled RAM pipes.
        let mut prev_reader = first_reader;
        let mut stage_handles = Vec::with_capacity(stage_count);

        for (idx, (spec, decoder)) in stages.into_iter().enumerate() {
            let (mut stage_out, next_reader) = make_pipe(options.cancel.clone());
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
            block_files,
            options,
            hasher,
            total_archive_orig,
            total_bytes_written,
            start_time,
            on_event,
            patch_files,
        );

        // Drop final_reader so any upstream stage still writing gets BrokenPipe cleanly on error.
        drop(final_reader);

        // Join everything, then report the *root cause*: the most upstream failure that is not
        // merely a reaction to a downstream consumer closing its pipe.
        let mut upstream_errors: Vec<FarcError> = Vec::new();
        let mut comp_consumed = 0u64;
        match producer_handle.join() {
            Ok((consumed, Ok(()))) => {
                comp_consumed = consumed;
            }
            Ok((consumed, Err(e))) => {
                comp_consumed = consumed;
                upstream_errors.push(e);
            }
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

        if is_cancelled(&options.cancel) && (write_res.is_err() || !upstream_errors.is_empty()) {
            return Err(FarcError::Cancelled);
        }
        let (f_cnt, s_cnt, d_cnt) = select_root_cause(upstream_errors, write_res)?;
        Ok((f_cnt, s_cnt, d_cnt, comp_consumed))
    })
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
    let mut patch_files: Vec<PathBuf> = Vec::new();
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
        if !block_files
            .iter()
            .any(|f| should_extract_path(&f.path, options))
        {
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
                &mut patch_files,
            )?;
            total_files_extracted += f_cnt;
            total_files_skipped += s_cnt;
            total_dirs_created += d_cnt;
            continue;
        }

        reader.seek(SeekFrom::Start(block.offset))?;
        let (f_cnt, s_cnt, d_cnt, _consumed) = extract_single_block_stream(
            reader,
            block,
            &block_files,
            registry,
            options,
            hasher.as_ref(),
            meta.total_orig_size,
            &mut total_bytes_written,
            start_time,
            &mut on_event,
            &mut patch_files,
        )?;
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
        patch_files,
        files_extracted: total_files_extracted,
        files_skipped: total_files_skipped,
        dirs_created: total_dirs_created,
        total_bytes_written,
        elapsed_ms,
    })
}

/// Phase 2 (per-block) of the 2-phase streaming API: extract a single solid block
/// (`block_index`) from a forward-only `Read + Send` stream (no `Seek` required).
///
/// The caller must position `reader` at `meta.data_blocks[block_index].offset` (e.g. via an
/// HTTP `Range` request or a BitTorrent sequential piece stream). At most `block.comp_size`
/// compressed bytes are consumed from `reader`.
///
/// If no files in this block match `options.include_globs` / `options.exclude_globs`, no bytes
/// are read from `reader` and the block's non-directory files are counted in `files_skipped`.
pub fn extract_block_from_reader<R, F>(
    reader: &mut R,
    meta: &ArchiveMetadata,
    block_index: usize,
    registry: &CodecRegistry,
    options: &ExtractOptions,
    mut on_event: F,
) -> Result<ExtractReport>
where
    R: Read + Send,
    F: FnMut(ProgressEvent),
{
    let block = meta
        .data_blocks
        .get(block_index)
        .ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "data block index {block_index} out of bounds (archive has {} data blocks)",
                meta.data_blocks.len()
            ),
        })?;

    let start_time = Instant::now();
    let mut patch_files: Vec<PathBuf> = Vec::new();
    fs::create_dir_all(&options.output_dir)?;

    if is_cancelled(&options.cancel) {
        return Err(FarcError::Cancelled);
    }

    let hasher = meta.crc_poly.map(Crc32Hasher::from_poly);
    let mut total_bytes_written = 0u64;

    let block_files: Vec<&FileEntry> = meta
        .files
        .iter()
        .filter(|f| f.data_block_index == block.index)
        .collect();

    let (files_extracted, files_skipped, dirs_created) = if block_files.is_empty() {
        (0, 0, 0)
    } else if !block_files
        .iter()
        .any(|f| should_extract_path(&f.path, options))
    {
        (0, block_files.iter().filter(|f| !f.is_dir).count(), 0)
    } else if block.comp_size == 0 && block.total_orig_size == 0 {
        let mut empty = io::empty();
        write_solid_files(
            &mut empty,
            &block_files,
            options,
            hasher.as_ref(),
            block.total_orig_size,
            &mut total_bytes_written,
            start_time,
            &mut on_event,
            &mut patch_files,
        )?
    } else {
        let (f_cnt, s_cnt, d_cnt, _consumed) = extract_single_block_stream(
            reader,
            block,
            &block_files,
            registry,
            options,
            hasher.as_ref(),
            block.total_orig_size,
            &mut total_bytes_written,
            start_time,
            &mut on_event,
            &mut patch_files,
        )?;
        (f_cnt, s_cnt, d_cnt)
    };

    let elapsed_ms = start_time.elapsed().as_millis() as u64;
    on_event(ProgressEvent::Completed {
        elapsed_ms,
        total_written: total_bytes_written,
    });

    Ok(ExtractReport {
        patch_files,
        files_extracted,
        files_skipped,
        dirs_created,
        total_bytes_written,
        elapsed_ms,
    })
}

/// Phase 2 (full-archive) of the 2-phase streaming API: extract an entire FreeArc archive
/// sequentially from a single forward-only `Read + Send` byte stream starting at archive
/// offset `0` (no `Seek` required).
///
/// Combine with [`crate::open_archive_from_tail`] to decompress while downloading:
/// 1. Fetch the trailing bytes of the archive (e.g. last 256 KiB–2 MiB via HTTP `Range` or
///    BitTorrent last-piece priority) and call [`crate::open_archive_from_tail`].
/// 2. Stream the archive from byte `0` through this function. Leading headers, inter-block
///    gaps, and filtered-out blocks are skipped sequentially without seeking.
pub fn extract_archive_from_stream<R, F>(
    reader: &mut R,
    meta: &ArchiveMetadata,
    registry: &CodecRegistry,
    options: &ExtractOptions,
    mut on_event: F,
) -> Result<ExtractReport>
where
    R: Read + Send,
    F: FnMut(ProgressEvent),
{
    let start_time = Instant::now();
    let mut patch_files: Vec<PathBuf> = Vec::new();
    fs::create_dir_all(&options.output_dir)?;

    let hasher = meta.crc_poly.map(Crc32Hasher::from_poly);
    let mut total_files_extracted = 0usize;
    let mut total_files_skipped = 0usize;
    let mut total_dirs_created = 0usize;
    let mut total_bytes_written = 0u64;

    // Handle 0-byte / directory-only blocks first without advancing `stream_pos`, because FreeArc
    // may place their nominal offset at the end of the archive (e.g. `DIR_BLOCK` offset).
    let mut stream_blocks: Vec<&crate::format::DataBlockInfo> = Vec::new();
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

        if block.comp_size == 0 && block.total_orig_size == 0 {
            if !block_files
                .iter()
                .any(|f| should_extract_path(&f.path, options))
            {
                total_files_skipped += block_files.iter().filter(|f| !f.is_dir).count();
                continue;
            }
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
                &mut patch_files,
            )?;
            total_files_extracted += f_cnt;
            total_files_skipped += s_cnt;
            total_dirs_created += d_cnt;
        } else {
            stream_blocks.push(block);
        }
    }

    // Process all non-empty blocks in ascending byte-offset order over the forward-only stream.
    stream_blocks.sort_by_key(|b| b.offset);
    let mut stream_pos: u64 = 0;

    for block in stream_blocks {
        if is_cancelled(&options.cancel) {
            return Err(FarcError::Cancelled);
        }

        if block.offset < stream_pos {
            return Err(FarcError::CorruptedBlock {
                offset: block.offset,
                reason: format!(
                    "overlapping data block #{} (offset {:#x} < current stream position {:#x})",
                    block.index, block.offset, stream_pos
                ),
            });
        }

        // Skip leading archive header / SFX stub / inter-block gap.
        let gap = block.offset - stream_pos;
        if gap > 0 {
            skip_exact(reader, gap, &options.cancel)?;
            stream_pos += gap;
        }

        let block_files: Vec<&FileEntry> = meta
            .files
            .iter()
            .filter(|f| f.data_block_index == block.index)
            .collect();

        if !block_files
            .iter()
            .any(|f| should_extract_path(&f.path, options))
        {
            skip_exact(reader, block.comp_size, &options.cancel)?;
            stream_pos += block.comp_size;
            total_files_skipped += block_files.iter().filter(|f| !f.is_dir).count();
            continue;
        }

        let (f_cnt, s_cnt, d_cnt, consumed) = extract_single_block_stream(
            reader,
            block,
            &block_files,
            registry,
            options,
            hasher.as_ref(),
            meta.total_orig_size,
            &mut total_bytes_written,
            start_time,
            &mut on_event,
            &mut patch_files,
        )?;

        // Drain any unconsumed trailing bytes of this block so `stream_pos` stays aligned
        // with the next solid block in the stream.
        if consumed < block.comp_size {
            skip_exact(reader, block.comp_size - consumed, &options.cancel)?;
        }
        stream_pos += block.comp_size;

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
        patch_files,
        files_extracted: total_files_extracted,
        files_skipped: total_files_skipped,
        dirs_created: total_dirs_created,
        total_bytes_written,
        elapsed_ms,
    })
}


/// Discover sequential sibling archive volumes for multi-volume repacks.
///
/// Recognizes common FreeArc / FitGirl naming schemes:
/// - Numbered stem before extension: `fg-01.bin`, `fg-02.bin`, ..., `fg-10.bin` (also `_01`, `.01`, `part1.arc`)
/// - Numeric extension: `archive.001`, `archive.002`, ..., `archive.010`
///
/// Returns matching sibling paths sorted in natural numeric order (e.g. `1, 2, ..., 10`).
/// If `first` does not match a numbered pattern or no siblings exist, returns `vec![first.to_path_buf()]`.
pub fn discover_volumes(first: &Path) -> Vec<PathBuf> {
    let Some(file_name) = first.file_name().and_then(|n| n.to_str()) else {
        return vec![first.to_path_buf()];
    };
    let parent = match first.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    // Case 1: numeric extension (e.g. archive.001, archive.bin.001)
    if let Some((stem, ext)) = file_name.rsplit_once('.')
        && !ext.is_empty()
        && ext.bytes().all(|b| b.is_ascii_digit())
    {
        let mut found: Vec<(u64, PathBuf)> = Vec::new();
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_file() {
                    continue;
                }
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && let Some((s, e)) = name.rsplit_once('.')
                    && s == stem
                    && !e.is_empty()
                    && e.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(num) = e.parse::<u64>()
                {
                    found.push((num, p));
                }
            }
        }
        if !found.is_empty() {
            found.sort_by_key(|(n, _)| *n);
            return found.into_iter().map(|(_, p)| p).collect();
        }
        return vec![first.to_path_buf()];
    }

    // Case 2: trailing digits in stem before extension (e.g. fg-01.bin, data_1.arc)
    if let Some((stem, ext)) = file_name.rsplit_once('.') {
        let digit_start = stem
            .rfind(|c: char| !c.is_ascii_digit())
            .map(|i| i + 1)
            .unwrap_or(0);
        if digit_start > 0 && digit_start < stem.len() {
            let prefix = &stem[..digit_start];
            let ext_lower = ext.to_ascii_lowercase();
            let mut found: Vec<(u64, PathBuf)> = Vec::new();
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    if let Some(name) = p.file_name().and_then(|n| n.to_str())
                        && let Some((s, e)) = name.rsplit_once('.')
                        && e.to_ascii_lowercase() == ext_lower
                        && let Some(rest) = s.strip_prefix(prefix)
                        && !rest.is_empty()
                        && rest.bytes().all(|b| b.is_ascii_digit())
                        && let Ok(num) = rest.parse::<u64>()
                    {
                        found.push((num, p));
                    }
                }
            }
            if !found.is_empty() {
                found.sort_by_key(|(n, _)| *n);
                return found.into_iter().map(|(_, p)| p).collect();
            }
        }
    }

    vec![first.to_path_buf()]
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
        assert!(filter_matches("*.mp3", "soundtrack/original/mp3/01 Main Theme.mp3"));
        assert!(filter_matches("*.MP3", "a\\b.mp3"));
        assert!(!filter_matches("mp3/*.mp3", "soundtrack/original/mp3/01.mp3"));
        assert!(filter_matches("**/mp3/*.mp3", "soundtrack/original/mp3/01.mp3"));
    }

    /// Forward-only reader (intentionally does NOT implement `Seek`) that yields small chunks
    /// to simulate a network / BitTorrent streaming source.
    struct ChunkedStreamReader {
        data: Vec<u8>,
        pos: usize,
        max_chunk: usize,
    }

    impl Read for ChunkedStreamReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let avail = self.data.len().saturating_sub(self.pos);
            if avail == 0 {
                return Ok(0);
            }
            let take = avail.min(buf.len()).min(self.max_chunk);
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    /// Build a 3-block synthetic archive:
    /// - blk#0: directory-only (comp_size = 0, total_orig_size = 0)
    /// - blk#1: `a/one.txt`
    /// - blk#2: `b/two.txt`
    fn build_multiblock_archive() -> Vec<u8> {
        let mut archive = Vec::new();
        archive.extend_from_slice(&ARC_MAGIC);
        archive.extend_from_slice(&[0x00, 0x00, 0x06, 0x07]);

        let blk1_offset = archive.len() as u64;
        archive.extend_from_slice(FILE1);

        // Inter-block padding gap (13 bytes) to verify sequential gap skipping.
        archive.extend_from_slice(&[0x55u8; 13]);

        let blk2_offset = archive.len() as u64;
        archive.extend_from_slice(FILE2);

        let dir_offset = archive.len() as u64;
        let mut dir_buf = Vec::new();
        write_freearc_int(&mut dir_buf, 3); // 3 solid blocks
        write_freearc_int(&mut dir_buf, 1); // blk#0: 1 dir entry
        write_freearc_int(&mut dir_buf, 1); // blk#1: 1 file
        write_freearc_int(&mut dir_buf, 1); // blk#2: 1 file
        dir_buf.extend_from_slice(b"storing\0storing\0storing\0");
        // Relative offsets from dir_offset: blk#0 sits at dir_offset (rel = 0), just like FitGirl repacks!
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, dir_offset - blk1_offset);
        write_freearc_int(&mut dir_buf, dir_offset - blk2_offset);
        // Comp sizes
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, FILE1.len() as u64);
        write_freearc_int(&mut dir_buf, FILE2.len() as u64);
        // Dirs
        write_freearc_int(&mut dir_buf, 3);
        dir_buf.extend_from_slice(b"\0a\0b\0");
        // Names
        dir_buf.extend_from_slice(b"empty_dir\0one.txt\0two.txt\0");
        // Dir indices
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, 1);
        write_freearc_int(&mut dir_buf, 2);
        // Sizes
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, FILE1.len() as u64);
        write_freearc_int(&mut dir_buf, FILE2.len() as u64);
        // mtimes
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        // is_dir flags
        dir_buf.push(1);
        dir_buf.push(0);
        dir_buf.push(0);
        // CRCs
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_buf.extend_from_slice(&compute_crc32(FILE1).to_le_bytes());
        dir_buf.extend_from_slice(&compute_crc32(FILE2).to_le_bytes());
        let dir_crc = compute_crc32(&dir_buf);
        archive.extend_from_slice(&dir_buf);

        let footer_offset = archive.len() as u64;
        let mut footer_buf = Vec::new();
        write_freearc_int(&mut footer_buf, 1);
        write_freearc_int(&mut footer_buf, 3);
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
        write_freearc_int(&mut descr, 4);
        descr.extend_from_slice(b"storing\0");
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        descr.extend_from_slice(&footer_crc.to_le_bytes());
        let descr_crc = compute_crc32(&descr);
        descr.extend_from_slice(&descr_crc.to_le_bytes());
        archive.extend_from_slice(&descr);

        archive
    }

    #[test]
    fn two_phase_streaming_extracts_multiblock_without_seek() {
        let archive = build_multiblock_archive();
        let total_size = archive.len() as u64;
        let registry = CodecRegistry::with_builtins();

        // Phase 1: parse metadata from tail slice.
        let meta = crate::format::open_archive_from_tail(&archive, total_size, &registry).unwrap();
        assert_eq!(meta.data_blocks.len(), 3);

        // Phase 2 (full stream): extract from a non-Seek chunked stream starting at byte 0.
        let tmp_dir =
            std::env::temp_dir().join(format!("farc_test_stream_full_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let opts = ExtractOptions {
            output_dir: tmp_dir.clone(),
            verify_crc: true,
            ..Default::default()
        };

        let mut stream = ChunkedStreamReader {
            data: archive.clone(),
            pos: 0,
            max_chunk: 7,
        };
        let report =
            extract_archive_from_stream(&mut stream, &meta, &registry, &opts, |_| {}).unwrap();
        assert_eq!(report.files_extracted, 2);
        assert_eq!(report.files_skipped, 0);
        assert_eq!(report.dirs_created, 1);
        assert!(tmp_dir.join("empty_dir").is_dir());
        assert_eq!(fs::read(tmp_dir.join("a/one.txt")).unwrap(), FILE1);
        assert_eq!(fs::read(tmp_dir.join("b/two.txt")).unwrap(), FILE2);
        let _ = fs::remove_dir_all(&tmp_dir);

        // Phase 2 (per-block + glob filter): skip blk#1 without reading it, extract only blk#2.
        let tmp_dir2 =
            std::env::temp_dir().join(format!("farc_test_stream_blk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir2);
        let opts2 = ExtractOptions {
            output_dir: tmp_dir2.clone(),
            verify_crc: true,
            include_globs: vec!["b/*".to_string()],
            ..Default::default()
        };
        assert!(!block_has_selected_files(&meta, 1, &opts2));
        assert!(block_has_selected_files(&meta, 2, &opts2));

        let blk2 = &meta.data_blocks[2];
        let mut blk2_stream = ChunkedStreamReader {
            data: archive[blk2.offset as usize..(blk2.offset + blk2.comp_size) as usize].to_vec(),
            pos: 0,
            max_chunk: 5,
        };
        let report2 =
            extract_block_from_reader(&mut blk2_stream, &meta, 2, &registry, &opts2, |_| {})
                .unwrap();
        assert_eq!(report2.files_extracted, 1);
        assert_eq!(fs::read(tmp_dir2.join("b/two.txt")).unwrap(), FILE2);
        assert!(!tmp_dir2.join("a/one.txt").exists());
        let _ = fs::remove_dir_all(&tmp_dir2);
    }

    #[test]
    fn cancelled_blocked_pipe_unblocks_immediately() {
        // 1. Blocked PipeReader (empty pipe)
        let cancel_r = Arc::new(AtomicBool::new(false));
        let (_w, mut r) = make_pipe(Some(Arc::clone(&cancel_r)));
        let cancel_trigger = Arc::clone(&cancel_r);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            cancel_trigger.store(true, Ordering::Relaxed);
        });
        let started = Instant::now();
        let mut buf = [0u8; 16];
        let err = r.read(&mut buf).unwrap_err();
        t.join().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
        assert!(started.elapsed() < Duration::from_millis(500));

        // 2. Blocked PipeWriter (full pipe)
        let cancel_w = Arc::new(AtomicBool::new(false));
        let (mut w, _r) = make_pipe(Some(Arc::clone(&cancel_w)));
        let chunk = vec![0xAAu8; PIPE_CHUNK_SIZE];
        for _ in 0..PIPE_CHANNEL_BOUND {
            w.write_all(&chunk).unwrap();
        }
        let cancel_trigger2 = Arc::clone(&cancel_w);
        let t2 = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            cancel_trigger2.store(true, Ordering::Relaxed);
        });
        let started2 = Instant::now();
        let err2 = w.write_all(&chunk).unwrap_err();
        t2.join().unwrap();
        assert_eq!(err2.kind(), io::ErrorKind::ConnectionAborted);
        assert!(started2.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn preserves_mtime_and_enforces_overwrite_modes() {
        let dir = std::env::temp_dir().join(format!(
            "farc_meta_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let archive_mtime: u32 = 1_700_000_000;
        let (arc_bytes, _) = build_two_file_archive("storing");
        let registry = CodecRegistry::with_builtins();
        let mut cursor = std::io::Cursor::new(&arc_bytes);
        let mut meta = crate::format::open_archive(&mut cursor, &registry).unwrap();
        for f in &mut meta.files {
            f.mtime = archive_mtime;
        }

        // 1. Extract with preserve_mtime = true
        let opts = ExtractOptions {
            output_dir: dir.clone(),
            preserve_mtime: true,
            ..Default::default()
        };
        extract_archive(&mut cursor, &meta, &registry, &opts, |_| {}).unwrap();
        let target = dir.join("a.txt");
        assert_eq!(fs::read(&target).unwrap(), FILE1);
        let disk_mtime = fs::metadata(&target)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(disk_mtime, u64::from(archive_mtime));

        // 2. OverwriteMode::Error must fail on existing file
        let err_opts = ExtractOptions {
            output_dir: dir.clone(),
            overwrite: OverwriteMode::Error,
            ..Default::default()
        };
        let err = extract_archive(&mut cursor, &meta, &registry, &err_opts, |_| {}).unwrap_err();
        assert!(matches!(err, FarcError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists));

        // 3. OverwriteMode::Skip skips existing files without modifying content
        fs::write(&target, b"custom").unwrap();
        let skip_opts = ExtractOptions {
            output_dir: dir.clone(),
            overwrite: OverwriteMode::Skip,
            ..Default::default()
        };
        let rep = extract_archive(&mut cursor, &meta, &registry, &skip_opts, |_| {}).unwrap();
        assert_eq!(rep.files_skipped, 2);
        assert_eq!(fs::read(&target).unwrap(), b"custom");

        // 4. OverwriteMode::Newer skips when disk file is newer than archive_mtime
        let newer_opts = ExtractOptions {
            output_dir: dir.clone(),
            overwrite: OverwriteMode::Newer,
            ..Default::default()
        };
        let rep2 = extract_archive(&mut cursor, &meta, &registry, &newer_opts, |_| {}).unwrap();
        assert_eq!(rep2.files_skipped, 2);
        assert_eq!(fs::read(&target).unwrap(), b"custom");

        // Backdate a.txt -> OverwriteMode::Newer overwrites a.txt while skipping b.txt
        let f = fs::OpenOptions::new().write(true).open(&target).unwrap();
        f.set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(archive_mtime - 100)))
            .unwrap();
        drop(f);
        let rep3 = extract_archive(&mut cursor, &meta, &registry, &newer_opts, |_| {}).unwrap();
        assert_eq!(rep3.files_extracted, 1);
        assert_eq!(rep3.files_skipped, 1);
        assert_eq!(fs::read(&target).unwrap(), FILE1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovers_numbered_multi_volume_archives_in_numeric_order() {
        let dir = std::env::temp_dir().join(format!(
            "farc_vol_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        for name in ["fg-02.bin", "fg-10.bin", "fg-01.bin", "fg-03.bin", "fg-selective.bin"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let vols = discover_volumes(&dir.join("fg-01.bin"));
        let names: Vec<String> = vols
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["fg-01.bin", "fg-02.bin", "fg-03.bin", "fg-10.bin"]);

        for name in ["game.002", "game.001", "game.010"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let vols2 = discover_volumes(&dir.join("game.001"));
        let names2: Vec<String> = vols2
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names2, vec!["game.001", "game.002", "game.010"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
