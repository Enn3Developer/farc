use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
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
}

/// Summary returned after a successful extraction.
#[derive(Debug, Clone)]
pub struct ExtractReport {
    pub files_extracted: usize,
    pub dirs_created: usize,
    pub total_bytes_written: u64,
    pub elapsed_ms: u64,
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

/// Consumes a decompressed solid-block stream and slices it into individual files on disk,
/// verifying each file's CRC-32 on the fly.
fn write_solid_files<R: Read, F: FnMut(ProgressEvent)>(
    stream: &mut R,
    files: &[&FileEntry],
    options: &ExtractOptions,
    hasher: Option<&Crc32Hasher>,
    total_archive_orig: u64,
    bytes_written_so_far: &mut u64,
    start_time: Instant,
    on_event: &mut F,
) -> Result<(usize, usize)> {
    let mut files_extracted = 0usize;
    let mut dirs_created = 0usize;
    let mut io_buf = vec![0u8; PIPE_CHUNK_SIZE];
    let mut last_progress = Instant::now();

    for entry in files {
        let dest_path = safe_join(&options.output_dir, &entry.path)?;

        if entry.is_dir {
            fs::create_dir_all(&dest_path)?;
            dirs_created += 1;
            continue;
        }

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let file = File::create(&dest_path)?;
        if entry.size > 0 {
            let _ = file.set_len(entry.size);
        }
        let mut writer = BufWriter::with_capacity(PIPE_CHUNK_SIZE, file);
        let mut crc_acc: Option<StreamingCrc32> = if options.verify_crc {
            hasher.map(Crc32Hasher::streaming)
        } else {
            None
        };

        let mut remaining = entry.size;
        while remaining > 0 {
            let want = (remaining as usize).min(io_buf.len());
            let n = stream.read(&mut io_buf[..want])?;
            if n == 0 {
                return Err(FarcError::UnexpectedEof("solid data block stream"));
            }
            let chunk = &io_buf[..n];
            writer.write_all(chunk)?;
            if let Some(ref mut acc) = crc_acc {
                acc.update(chunk);
            }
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

        writer.flush()?;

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
    }

    Ok((files_extracted, dirs_created))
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
    let mut total_dirs_created = 0usize;
    let mut total_bytes_written = 0u64;

    for block in &meta.data_blocks {
        let block_files: Vec<&FileEntry> = meta
            .files
            .iter()
            .filter(|f| f.data_block_index == block.index)
            .collect();

        if block_files.is_empty() {
            continue;
        }

        // Fast path for directory-only or 0-byte solid blocks (e.g. blk#0 `storing` in repacks).
        if block.comp_size == 0 && block.total_orig_size == 0 {
            let mut empty = io::empty();
            let (f_cnt, d_cnt) = write_solid_files(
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

        let block_result: Result<(usize, usize)> = std::thread::scope(|scope| {
            // Producer thread: streams exact `block.comp_size` bytes from archive into `first_writer`.
            let comp_size = block.comp_size;
            let producer_handle = scope.spawn(move || -> Result<()> {
                let mut limited = reader_ref.take(comp_size);
                let mut buf = vec![0u8; PIPE_CHUNK_SIZE];
                loop {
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
                let handle = scope.spawn(move || -> Result<u64> {
                    let written =
                        decoder.decode(&mut stage_in, &mut stage_out, &spec.params, expected_orig)?;
                    stage_out.flush()?;
                    Ok(written)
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

            let prod_res = producer_handle
                .join()
                .map_err(|_| FarcError::CorruptedBlock {
                    offset: block.offset,
                    reason: "archive reader thread panicked".to_string(),
                })?;

            for handle in stage_handles {
                let stage_res = handle.join().map_err(|_| FarcError::CorruptedBlock {
                    offset: block.offset,
                    reason: "codec stage thread panicked".to_string(),
                })?;
                if write_res.is_ok() {
                    stage_res?;
                }
            }

            if write_res.is_ok() {
                prod_res?;
            }

            write_res
        });

        let (f_cnt, d_cnt) = block_result?;
        total_files_extracted += f_cnt;
        total_dirs_created += d_cnt;
    }

    let elapsed_ms = start_time.elapsed().as_millis() as u64;
    on_event(ProgressEvent::Completed {
        elapsed_ms,
        total_written: total_bytes_written,
    });

    Ok(ExtractReport {
        files_extracted: total_files_extracted,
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

    #[test]
    fn extracts_multi_file_storing_archive_with_crc_verification() {
        let mut archive = Vec::new();
        archive.extend_from_slice(&ARC_MAGIC);
        archive.extend_from_slice(&[0x00, 0x00, 0x06, 0x07]);

        let file1 = b"first file payload - blazingly fast!";
        let file2 = b"second file payload in nested dir!";
        let data_offset = archive.len() as u64;
        archive.extend_from_slice(file1);
        archive.extend_from_slice(file2);
        let comp_size = (file1.len() + file2.len()) as u64;

        let dir_offset = archive.len() as u64;
        let mut dir_buf = Vec::new();
        write_freearc_int(&mut dir_buf, 1); // 1 solid block
        write_freearc_int(&mut dir_buf, 2); // 2 files in solid block
        dir_buf.extend_from_slice(b"storing\0");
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
}
