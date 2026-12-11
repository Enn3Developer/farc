//! Precomp 0.4.8 and packJPG fixtures produced by the original tools:
//! - `fixtures/packjpg/*.pjg`: packJPG payloads paired with their source JPGs;
//! - `fixtures/pcf/mix.pcf`: PDF, PNG, ZIP, GZIP, SWF, raw zlib/deflate streams;
//! - `fixtures/pcf/mjpg-pjg.pcf`: Motion-JPEG (no DHT) frames stored with packJPG.

use std::io::Cursor;
use std::path::{Path, PathBuf};

use farc_core::codecs::{packjpg, precomp};

fn fixtures(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(sub)
}

#[test]
fn packjpg_fixtures_bit_exact() {
    let mut files: Vec<_> = std::fs::read_dir(fixtures("packjpg"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "pjg"))
        .collect();
    files.sort();
    assert!(files.len() >= 10, "fixtures missing");
    for p in files {
        let pjg = std::fs::read(&p).unwrap();
        let want = std::fs::read(p.with_extension("jpg")).unwrap();
        let got = packjpg::decompress(&pjg).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        assert!(got == want, "{}: mismatch", p.display());
    }
}

#[test]
fn packjpg_corrupt_inputs_do_not_panic() {
    let mut seed: u64 = 12345;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for e in std::fs::read_dir(fixtures("packjpg")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|e| e != "pjg") {
            continue;
        }
        let d = std::fs::read(&p).unwrap();
        for l in 0..d.len().min(64) {
            let _ = packjpg::decompress(&d[..l]);
        }
        for _ in 0..100 {
            let mut m = d.clone();
            let i = (rnd() as usize) % m.len();
            m[i] ^= 1 << (rnd() % 8);
            let _ = packjpg::decompress(&m);
        }
    }
}

fn check_pcf(pcf: &str, expected: &str) {
    let input = std::fs::read(fixtures("pcf").join(pcf)).unwrap();
    let want = std::fs::read(fixtures("pcf").join(expected)).unwrap();
    for threads in [1, 4] {
        let mut out = Vec::new();
        precomp::decode_pcf_stream_with_threads(&mut Cursor::new(&input), &mut out, threads)
            .unwrap_or_else(|e| panic!("{pcf} ({threads} threads): {e}"));
        assert!(out == want, "{pcf} ({threads} threads): output differs");
    }
}

#[test]
fn pcf_deflate_stream_types() {
    check_pcf("mix.pcf", "mix.bin");
}

#[test]
fn pcf_motion_jpeg_with_packjpg() {
    check_pcf("mjpg-pjg.pcf", "mjpg.bin");
}

#[test]
fn truncated_pcf_never_panics() {
    let input = std::fs::read(fixtures("pcf").join("mjpg-pjg.pcf")).unwrap();
    for cut in (0..input.len()).step_by(input.len() / 97 + 1) {
        let _ = precomp::decode_pcf_stream_with_threads(&mut Cursor::new(&input[..cut]), &mut Vec::new(), 1);
    }
}
