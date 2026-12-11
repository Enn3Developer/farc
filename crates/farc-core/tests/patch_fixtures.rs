//! Binary patches produced by the real tools (`hdiffz` from HDiffPatch, `xdelta3` 3.2.2) for
//! the same `old.bin` → `new.bin` pair: every format and compressor variant must rebuild
//! `new.bin` exactly.

use std::io::Cursor;
use std::path::Path;

use farc_core::codecs::bsdiff::{apply_bsdiff, is_bsdiff};
use farc_core::codecs::hdiff::apply_hdiff;
use farc_core::codecs::vcdiff::{VCDIFF_MAGIC, apply_vcdiff};
use farc_core::postprocess::is_patch_signature;

fn apply(old: &[u8], patch: &[u8]) -> farc_core::Result<Vec<u8>> {
    let mut out = Vec::new();
    if is_bsdiff(patch) {
        apply_bsdiff(old, patch, &mut out)?;
    } else if patch[..3] == VCDIFF_MAGIC {
        apply_vcdiff(old, patch, &mut out)?;
    } else {
        apply_hdiff(old, &mut Cursor::new(patch), &mut out)?;
    }
    Ok(out)
}

#[test]
fn real_tool_patches_rebuild_the_target() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/patches");
    let old = std::fs::read(dir.join("old.bin")).unwrap();
    let new = std::fs::read(dir.join("new.bin")).unwrap();
    let mut checked = 0;
    let mut entries: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with(".bin") {
            continue;
        }
        let patch = std::fs::read(&path).unwrap();
        assert!(is_patch_signature(&patch), "{name}: signature not recognised");
        let out = apply(&old, &patch).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(out == new, "{name}: output differs");
        // A wrong source must never yield silent garbage when the format can tell.
        if name.starts_with("xd3_") && !name.contains("nochk") {
            let mut wrong = old.clone();
            wrong[old.len() / 2] ^= 0x55;
            if let Ok(out) = apply(&wrong, &patch) {
                assert!(out == new, "{name}: corrupted source accepted");
            }
        }
        checked += 1;
    }
    assert!(checked >= 16, "only {checked} fixtures found");
}

#[test]
fn truncated_real_patches_never_panic() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/patches");
    let old = std::fs::read(dir.join("old.bin")).unwrap();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "bin") {
            continue;
        }
        let patch = std::fs::read(&path).unwrap();
        for cut in (0..patch.len()).step_by(7) {
            let _ = apply(&old, &patch[..cut.max(4)]);
        }
        for i in (0..patch.len()).step_by(13) {
            let mut bad = patch.clone();
            bad[i] ^= 0xa5;
            let _ = apply(&old, &bad);
        }
    }
}
