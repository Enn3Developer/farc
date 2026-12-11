//! Content-driven post-processing of extracted files: binary patches and nested archives.
//!
//! Repacks sometimes ship a binary diff plus the data it applies to, and the installer
//! rebuilds the real files from them. Nothing here looks at the installer or at file names:
//!
//! 1. Patch files are recognised by their signature while the pipeline writes them
//!    ([`is_patch_signature`], collected in [`ExtractReport::patch_files`]) — no extra reads.
//! 2. HDiffPatch: the base is the extracted file whose size equals the base size recorded in
//!    the patch header (a metadata-only scan). Ties are broken by preferring the file the
//!    patch is named after; a remaining tie is an error, never a guess. VCDIFF/xdelta3 records
//!    no source size, so candidates at least as large as the referenced source extent are
//!    verified with the per-window Adler-32 (see [`apply_vcdiff_patch`]).
//! 3. If no file has the right size, known lossless *base derivations* are tried on plausible
//!    candidates — currently a chain of Ogg Vorbis streams turned into the FSB5 bank FitGirl
//!    installers build from it ([`crate::codecs::fsb5`]) — again accepted only on an exact
//!    size match.
//! 4. A patch result that is a FreeArc archive is unpacked into the output directory (its own
//!    CRCs validate the whole chain) and queued for the same treatment; any other result
//!    replaces its base. Consumed patches, bases and temporaries are deleted.
//!
//! Without patches in the output this does nothing at all.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use crate::codec::CodecRegistry;
use crate::codecs::fsb5::{looks_like_ogg, ogg_to_fsb5};
use crate::codecs::hdiff::{HDIFF13_MAGIC, HDIFFSF20_MAGIC, apply_hdiff, peek_hdiff_old_size};
use crate::codecs::bsdiff::{apply_bsdiff, is_bsdiff};
use crate::codecs::vcdiff::{VCDIFF_MAGIC, apply_vcdiff, inspect_vcdiff};
use crate::error::{FarcError, Result};
use crate::events::ProgressEvent;
use crate::format::{ARC_MAGIC, open_archive};
use crate::pipeline::{ExtractOptions, ExtractReport, extract_archive};

/// What [`apply_installer_patches`] did.
#[derive(Debug, Clone, Default)]
pub struct PostprocessReport {
    /// Patch files that were applied (and removed).
    pub patches_applied: Vec<PathBuf>,
    /// Patch files left in place because their base is not among the extracted files (e.g. only
    /// some volumes were extracted).
    pub patches_skipped: Vec<PathBuf>,
    /// Totals for nested archives unpacked from patch results.
    pub nested: Option<ExtractReport>,
}

/// `true` if `prefix` (the first bytes of a file) starts with a supported patch signature.
pub fn is_patch_signature(prefix: &[u8]) -> bool {
    prefix.starts_with(HDIFF13_MAGIC)
        || prefix.starts_with(HDIFFSF20_MAGIC)
        || is_bsdiff(prefix)
        || (prefix.len() >= 4 && prefix[..3] == VCDIFF_MAGIC && prefix[3] == 0)
}

/// Apply a VCDIFF patch: candidates are files at least as large as the source extent, tried
/// in preference order (xdelta3 app-header name, the file the patch is named after, then by
/// size); each window's Adler-32 rejects a wrong source. Without checksums the source must be
/// unambiguous.
fn apply_vcdiff_patch(
    patch: &Path,
    files: &[(PathBuf, u64)],
    pending: &VecDeque<PathBuf>,
    result_path: &Path,
) -> Result<Option<PathBuf>> {
    let delta = fs::read(patch)?;
    let info = inspect_vcdiff(&delta)?;
    let named_after = patch.with_extension("");
    let mut candidates: Vec<&(PathBuf, u64)> = files
        .iter()
        .filter(|(p, len)| p != patch && !pending.contains(p) && *len >= info.source_extent)
        .collect();
    let rank = |p: &Path| -> u8 {
        let name_hit = info
            .source_name
            .as_deref()
            .is_some_and(|n| p.file_name().is_some_and(|f| f.to_string_lossy().eq_ignore_ascii_case(n.rsplit(['/', '\\']).next().unwrap_or(n))));
        if name_hit { 0 } else if p == named_after { 1 } else { 2 }
    };
    candidates.sort_by_key(|(p, len)| (rank(p), *len - info.source_extent));
    if candidates.is_empty() {
        return Ok(None);
    }
    if !info.checksummed {
        let preferred: Vec<_> = candidates.iter().filter(|(p, _)| rank(p) < 2).collect();
        candidates = match (preferred.as_slice(), candidates.len()) {
            ([one], _) => vec![**one],
            ([], 1) => candidates,
            _ => {
                return Err(corrupt(format!(
                    "{}: VCDIFF without checksums and no unambiguous source among {} candidates",
                    patch.display(),
                    candidates.len()
                )));
            }
        };
    }
    for (path, _) in candidates.iter().take(32) {
        let source = fs::read(path)?;
        let mut out = BufWriter::with_capacity(4 << 20, File::create(result_path)?);
        match apply_vcdiff(&source, &delta, &mut out) {
            Ok(_) => {
                out.flush()?;
                return Ok(Some(path.clone()));
            }
            Err(FarcError::UnsupportedCodec(e)) => return Err(FarcError::UnsupportedCodec(e)),
            Err(_) if info.checksummed => continue,
            Err(e) => return Err(e),
        }
    }
    // Every checksum failed: the real source is not among the extracted files.
    let _ = fs::remove_file(result_path);
    Ok(None)
}

/// Apply a bsdiff patch. The format records neither the source size nor a checksum, so the
/// source must be unambiguous: the file the patch is named after (`x` for `x.bsdiff`), or the
/// only other file at least as large as the highest old offset the patch reads.
fn apply_bsdiff_patch(patch: &Path, files: &[(PathBuf, u64)], pending: &VecDeque<PathBuf>, result_path: &Path) -> Result<Option<PathBuf>> {
    let data = fs::read(patch)?;
    let named_after = patch.with_extension("");
    let others: Vec<&PathBuf> = files
        .iter()
        .filter(|(p, _)| p != patch && !pending.contains(p))
        .map(|(p, _)| p)
        .collect();
    let source = match others.iter().find(|p| ***p == named_after) {
        Some(p) => (*p).clone(),
        None if others.len() == 1 => others[0].clone(),
        // No size or checksum to go by: without an unambiguous source, leave the patch alone.
        None => return Ok(None),
    };
    let old = fs::read(&source)?;
    let mut out = BufWriter::with_capacity(4 << 20, File::create(result_path)?);
    apply_bsdiff(&old, &data, &mut out)?;
    out.flush()?;
    Ok(Some(source))
}

fn corrupt(reason: String) -> FarcError {
    FarcError::CorruptedBlock { offset: 0, reason }
}

fn collect_files(dir: &Path, out: &mut Vec<(PathBuf, u64)>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            collect_files(&entry.path(), out)?;
        } else if ty.is_file() {
            out.push((entry.path(), entry.metadata()?.len()));
        }
    }
    Ok(())
}

fn read_prefix(path: &Path, n: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(n);
    File::open(path)?.take(n as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Pick the patch base and return `(base path, base bytes)`.
fn find_base(
    patch: &Path,
    old_size: u64,
    files: &[(PathBuf, u64)],
    pending: &VecDeque<PathBuf>,
) -> Result<Option<(PathBuf, Vec<u8>)>> {
    let named_after = patch.with_extension("");
    let candidates: Vec<&(PathBuf, u64)> = files
        .iter()
        .filter(|(p, _)| p != patch && !pending.contains(p))
        .collect();

    let exact: Vec<&PathBuf> = candidates.iter().filter(|(_, len)| *len == old_size).map(|(p, _)| p).collect();
    let pick = match exact.as_slice() {
        [only] => Some((*only).clone()),
        [] => None,
        many => match many.iter().find(|p| ***p == named_after) {
            Some(p) => Some((*p).clone()),
            None => {
                return Err(corrupt(format!(
                    "{}: {} extracted files have the patch base size {old_size}; refusing to guess",
                    patch.display(),
                    many.len()
                )));
            }
        },
    };
    if let Some(path) = pick {
        let data = fs::read(&path)?;
        return Ok(Some((path, data)));
    }

    // Derived bases: an Ogg Vorbis chain is a few percent larger than its FSB5 bank.
    let mut derived = Vec::new();
    for (path, len) in &candidates {
        if *len < old_size || *len > old_size + old_size / 8 + 4096 {
            continue;
        }
        if !looks_like_ogg(&read_prefix(path, 4)?) {
            continue;
        }
        if let Ok(fsb) = ogg_to_fsb5(&fs::read(path)?)
            && fsb.len() as u64 == old_size
        {
            derived.push((path.clone(), fsb));
        }
    }
    match derived.len() {
        1 => Ok(derived.pop()),
        0 => Ok(None),
        n => Err(corrupt(format!(
            "{}: {n} derived candidates match the patch base size {old_size}; refusing to guess",
            patch.display()
        ))),
    }
}

fn skip<F: FnMut(ProgressEvent)>(report: &mut PostprocessReport, on_event: &mut F, patch: PathBuf) {
    on_event(ProgressEvent::Warning {
        message: format!(
            "patch {} left unapplied: its base file is not among the extracted files",
            patch.display()
        ),
    });
    report.patches_skipped.push(patch);
}

fn add_report(acc: &mut Option<ExtractReport>, r: &ExtractReport) {
    match acc {
        Some(a) => {
            a.files_extracted += r.files_extracted;
            a.files_skipped += r.files_skipped;
            a.dirs_created += r.dirs_created;
            a.total_bytes_written += r.total_bytes_written;
            a.elapsed_ms += r.elapsed_ms;
        }
        None => *acc = Some(r.clone()),
    }
}

/// Apply the binary patches found during extraction (see the module docs).
///
/// `patch_files` is the union of [`ExtractReport::patch_files`] over all extracted volumes;
/// call this once after the last volume (also in streaming mode, since a patch and its base
/// may come from different volumes).
pub fn apply_installer_patches<F>(
    registry: &CodecRegistry,
    opts: &ExtractOptions,
    patch_files: &[PathBuf],
    mut on_event: F,
) -> Result<PostprocessReport>
where
    F: FnMut(ProgressEvent),
{
    let mut report = PostprocessReport::default();
    let mut queue: VecDeque<PathBuf> = patch_files.iter().cloned().collect();
    let mut temp_index = 0usize;

    while let Some(patch) = queue.pop_front() {
        if !patch.is_file() {
            continue;
        }
        let head = read_prefix(&patch, 4096)?;
        if !is_patch_signature(&head) {
            continue;
        }
        let mut files = Vec::new();
        collect_files(&opts.output_dir, &mut files)?;
        temp_index += 1;
        let result_path = opts.output_dir.join(format!(".farc-patch-{temp_index}.tmp"));

        let base_path = if let Some(old_size) = peek_hdiff_old_size(&head) {
            on_event(ProgressEvent::StageStarted {
                stage: format!("patch {}", patch.display()),
                codec: "hdiff".to_string(),
            });
            let Some((base_path, base)) = find_base(&patch, old_size, &files, &queue)? else {
                skip(&mut report, &mut on_event, patch);
                continue;
            };
            let mut out = BufWriter::with_capacity(4 << 20, File::create(&result_path)?);
            let mut reader = BufReader::with_capacity(4 << 20, File::open(&patch)?);
            apply_hdiff(&base, &mut reader, &mut out)?;
            out.flush()?;
            Some(base_path)
        } else if is_bsdiff(&head) {
            on_event(ProgressEvent::StageStarted {
                stage: format!("patch {}", patch.display()),
                codec: "bsdiff".to_string(),
            });
            apply_bsdiff_patch(&patch, &files, &queue, &result_path)?
        } else {
            on_event(ProgressEvent::StageStarted {
                stage: format!("patch {}", patch.display()),
                codec: "vcdiff".to_string(),
            });
            apply_vcdiff_patch(&patch, &files, &queue, &result_path)?
        };
        let Some(base_path) = base_path else {
            skip(&mut report, &mut on_event, patch);
            continue;
        };

        if read_prefix(&result_path, 4)? == ARC_MAGIC {
            let mut file = BufReader::with_capacity(256 * 1024, File::open(&result_path)?);
            let meta = open_archive(&mut file, registry)?;
            on_event(ProgressEvent::ArchiveOpened {
                path: result_path.display().to_string(),
                archive_size: meta.archive_size,
                block_count: meta.data_blocks.len(),
            });
            let nested = extract_archive(&mut file, &meta, registry, opts, &mut on_event)?;
            add_report(&mut report.nested, &nested);
            queue.extend(nested.patch_files.iter().cloned());
            drop(file);
            fs::remove_file(&result_path)?;
            fs::remove_file(&base_path)?;
        } else {
            fs::rename(&result_path, &base_path)?;
        }
        fs::remove_file(&patch)?;
        report.patches_applied.push(patch);
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::hdiff::tests::{build, pack_tag};
    use crate::codecs::vcdiff::tests::delta;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("farc-post-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        dir
    }

    fn opts(dir: &Path) -> ExtractOptions {
        ExtractOptions { output_dir: dir.to_path_buf(), ..Default::default() }
    }

    #[test]
    fn hdiff_patch_finds_base_by_size_and_updates_it() {
        let dir = temp_dir("hdiff");
        let old: Vec<u8> = (0..64u8).collect();
        fs::write(dir.join("sub/data.bin"), &old).unwrap();
        fs::write(dir.join("other.bin"), [7u8; 10]).unwrap();
        let mut ctrl = Vec::new();
        pack_tag(19, 2, 0, &mut ctrl);
        let patch = build(64, 20, &[(10, 4, 16)], b"NEW!", &ctrl, &[]);
        // Name unrelated to the base: matching is by content, not by name.
        let patch_path = dir.join("update.patch");
        fs::write(&patch_path, &patch).unwrap();
        assert!(is_patch_signature(&patch));
        let report = apply_installer_patches(&CodecRegistry::with_builtins(), &opts(&dir), std::slice::from_ref(&patch_path), |_| {}).unwrap();
        assert_eq!(report.patches_applied, vec![patch_path.clone()]);
        let mut expected = b"NEW!".to_vec();
        expected.extend_from_slice(&old[10..26]);
        assert_eq!(fs::read(dir.join("sub/data.bin")).unwrap(), expected);
        assert!(!patch_path.exists());
        assert_eq!(fs::read(dir.join("other.bin")).unwrap(), [7u8; 10]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hdiff_refuses_ambiguous_bases() {
        let dir = temp_dir("ambiguous");
        fs::write(dir.join("a.bin"), [1u8; 64]).unwrap();
        fs::write(dir.join("b.bin"), [2u8; 64]).unwrap();
        let mut ctrl = Vec::new();
        pack_tag(3, 2, 0, &mut ctrl);
        let patch_path = dir.join("x.diff");
        fs::write(&patch_path, build(64, 4, &[(0, 0, 4)], b"", &ctrl, &[])).unwrap();
        let err = apply_installer_patches(&CodecRegistry::with_builtins(), &opts(&dir), std::slice::from_ref(&patch_path), |_| {});
        assert!(err.is_err());
        assert_eq!(fs::read(dir.join("a.bin")).unwrap(), [1u8; 64]);
        assert!(patch_path.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn vcdiff_source_is_chosen_by_checksum() {
        let dir = temp_dir("vcdiff");
        let source = b"0123456789abcdefghij".to_vec();
        fs::write(dir.join("decoy.bin"), b"ZZZZZZZZZZZZZZZZZZZZ").unwrap();
        fs::write(dir.join("sub/real.dat"), &source).unwrap();
        let mut target = b"xy".to_vec();
        target.extend_from_slice(&source[5..15]);
        target.extend_from_slice(&[b'z'; 7]);
        let patch_path = dir.join("p.vcdiff");
        fs::write(&patch_path, delta(20, b"xy", 5, 10, (7, b'z'), true, &target)).unwrap();
        apply_installer_patches(&CodecRegistry::with_builtins(), &opts(&dir), &[patch_path], |_| {}).unwrap();
        assert_eq!(fs::read(dir.join("sub/real.dat")).unwrap(), target);
        assert_eq!(fs::read(dir.join("decoy.bin")).unwrap(), b"ZZZZZZZZZZZZZZZZZZZZ");
        fs::remove_dir_all(&dir).unwrap();
    }
}
