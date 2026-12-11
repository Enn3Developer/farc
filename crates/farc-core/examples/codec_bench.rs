//! Single-thread throughput of farc's general-purpose codecs, for comparison with the C tools.
//!
//! - `codec_bench gzip <file.gz> <expected>`  — inflate (gzip wrapper)
//! - `codec_bench bzip2 <file.bz2> <expected>` — bzip2 decompression
//! - `codec_bench lz4hc <raw> <level>`          — LZ4HC block compression (`lz4 -<level>` equivalent)
//! - `codec_bench patch <old> <patch> <expected>` — HDiff / VCDIFF / bsdiff application
//!
//! Prints `MB/s` over the decompressed (or input, for lz4hc) size, best of 3 runs.

use std::io::Cursor;
use std::time::Instant;

use farc_core::codecs::{bsdiff, bzip2, hdiff, inflate, lz4, vcdiff};

fn best_of<T>(n: usize, mut f: impl FnMut() -> T) -> (T, f64) {
    let mut best = f64::MAX;
    let mut last = None;
    for _ in 0..n {
        let t = Instant::now();
        last = Some(f());
        best = best.min(t.elapsed().as_secs_f64());
    }
    (last.unwrap(), best)
}

fn report(what: &str, bytes: usize, secs: f64) {
    println!("{what}: {} bytes in {:.3}s = {:.1} MB/s", bytes, secs, bytes as f64 / secs / 1e6);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("gzip") => {
            let data = std::fs::read(&a[2]).unwrap();
            let expected = std::fs::read(&a[3]).unwrap();
            let (out, s) = best_of(3, || inflate::inflate_gzip(&data, expected.len()).unwrap());
            assert!(out == expected, "inflate mismatch");
            report("inflate", out.len(), s);
        }
        Some("bzip2") => {
            let data = std::fs::read(&a[2]).unwrap();
            let expected = std::fs::read(&a[3]).unwrap();
            let (out, s) = best_of(3, || bzip2::decompress(&data, expected.len()).unwrap());
            assert!(out == expected, "bzip2 mismatch");
            report("bzip2", out.len(), s);
        }
        Some("lz4hc") => {
            let data = std::fs::read(&a[2]).unwrap();
            let level: i32 = a[3].parse().unwrap();
            let (out, s) = best_of(1, || lz4::compress_hc(&data, level, 0, lz4::Version::V1_8_3));
            report(&format!("lz4hc -{level} ({} -> {} bytes)", data.len(), out.len()), data.len(), s);
            if let Some(path) = a.get(4) {
                std::fs::write(path, &out).unwrap();
            }
        }
        Some("patch") => {
            let old = std::fs::read(&a[2]).unwrap();
            let patch = std::fs::read(&a[3]).unwrap();
            let expected = std::fs::read(&a[4]).unwrap();
            let (out, s) = best_of(3, || {
                let mut out = Vec::with_capacity(expected.len());
                if bsdiff::is_bsdiff(&patch) {
                    bsdiff::apply_bsdiff(&old, &patch, &mut out).unwrap();
                } else if patch[..3] == vcdiff::VCDIFF_MAGIC {
                    vcdiff::apply_vcdiff(&old, &patch, &mut out).unwrap();
                } else {
                    hdiff::apply_hdiff(&old, &mut Cursor::new(&patch), &mut out).unwrap();
                }
                out
            });
            assert!(out == expected, "patch mismatch");
            report("patch", out.len(), s);
        }
        _ => eprintln!("usage: see source"),
    }
}
