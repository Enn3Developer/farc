//! MpzSlimmer streams made by the original tool (`mpz.exe c`) must decode to the exact
//! original MP3 files, directly and through the registered FreeArc codec.

use std::io::Cursor;
use std::path::PathBuf;

use farc_core::CodecRegistry;
use farc_core::codecs::mpz::{decode_mpz, decode_mpz_with_limit};

fn fixtures() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mpz");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "mpz") {
            let orig = path.with_extension("");
            out.push((
                orig.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&path).unwrap(),
                std::fs::read(&orig).unwrap(),
            ));
        }
    }
    out.sort();
    assert!(out.len() >= 6, "missing mpz fixtures");
    out
}

#[test]
fn decodes_reference_streams() {
    for (name, mpz, want) in fixtures() {
        assert_eq!(decode_mpz(&mpz).unwrap(), want, "{name}");
    }
}

#[test]
fn registered_codec_matches() {
    let registry = CodecRegistry::with_builtins();
    let codec = registry.get("mpz").unwrap();
    for (name, mpz, want) in fixtures() {
        let mut out = Vec::new();
        let n = codec
            .decode(&mut Cursor::new(&mpz), &mut out, &[], Some(want.len() as u64))
            .unwrap();
        assert_eq!(n as usize, want.len(), "{name}");
        assert_eq!(out, want, "{name}");
    }
}

#[test]
fn output_limit_is_enforced_and_truncation_does_not_panic() {
    for (name, mpz, want) in fixtures() {
        if want.len() > 1 {
            assert!(decode_mpz_with_limit(&mpz, want.len() - 1).is_err(), "{name}: limit");
        }
        for cut in [0, 4, 15, mpz.len() / 2] {
            // truncated streams may fail or not, but must never panic
            let _ = decode_mpz(&mpz[..cut.min(mpz.len())]);
        }
    }
}
