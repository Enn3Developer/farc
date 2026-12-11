//! Apply a binary patch (HDiffPatch or VCDIFF/xdelta3) and compare with the expected file.
//!
//! `cargo run --release -p farc-core --example patch_check -- <old> <patch> <expected>`

use std::io::Cursor;
use std::time::Instant;

use farc_core::codecs::bsdiff::{apply_bsdiff, is_bsdiff};
use farc_core::codecs::hdiff::apply_hdiff;
use farc_core::codecs::vcdiff::{VCDIFF_MAGIC, apply_vcdiff, inspect_vcdiff};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: patch_check <old> <patch> <expected>");
        std::process::exit(2);
    }
    let old = std::fs::read(&args[1]).unwrap();
    let patch = std::fs::read(&args[2]).unwrap();
    let expected = std::fs::read(&args[3]).unwrap();
    let t = Instant::now();
    let mut out = Vec::new();
    let res = if is_bsdiff(&patch) {
        apply_bsdiff(&old, &patch, &mut out)
    } else if patch.len() >= 4 && patch[..3] == VCDIFF_MAGIC {
        if let Ok(info) = inspect_vcdiff(&patch) {
            eprintln!("vcdiff: {info:?}");
        }
        apply_vcdiff(&old, &patch, &mut out)
    } else {
        apply_hdiff(&old, &mut Cursor::new(&patch), &mut out)
    };
    match res {
        Ok(_) if out == expected => println!("OK {} bytes in {:?}", out.len(), t.elapsed()),
        Ok(_) => {
            let i = out.iter().zip(&expected).position(|(a, b)| a != b).unwrap_or(out.len().min(expected.len()));
            println!("MISMATCH at {i} (got {} bytes, expected {})", out.len(), expected.len());
            std::process::exit(1);
        }
        Err(e) => {
            println!("ERROR {e}");
            std::process::exit(1);
        }
    }
}
