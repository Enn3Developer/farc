//! `mpz_check <chunk_dir> <ref_dir>`: decode every `<chunk_dir>/*.bin` MpzSlimmer stream
//! single-threaded and compare it with `<ref_dir>/<stem>.out` (output of the original tool).

use std::time::Instant;

use farc_core::codecs::mpz::decode_mpz;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: mpz_check <chunk_dir> <ref_dir>");
        std::process::exit(2);
    }
    let mut chunks: Vec<_> = std::fs::read_dir(&args[1])
        .expect("chunk dir")
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "bin"))
        .collect();
    chunks.sort();
    let (mut ok, mut secs, mut bytes) = (0, 0.0, 0usize);
    for path in &chunks {
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let input = std::fs::read(path).expect("chunk");
        let want = std::fs::read(format!("{}/{stem}.out", args[2])).expect("reference");
        let t = Instant::now();
        let got = decode_mpz(&input);
        let dt = t.elapsed().as_secs_f64();
        secs += dt;
        bytes += want.len();
        let matched = got.as_ref().is_ok_and(|g| *g == want);
        ok += usize::from(matched);
        let status = match &got {
            Ok(_) if matched => "MATCH".to_string(),
            Ok(g) => format!("MISMATCH ({} bytes)", g.len()),
            Err(e) => format!("ERROR {e}"),
        };
        println!("{stem} {dt:.3}s {status}");
    }
    println!(
        "matched {ok}/{} in {secs:.1}s ({:.1} MB/s)",
        chunks.len(),
        bytes as f64 / secs / 1e6
    );
    if ok != chunks.len() {
        std::process::exit(1);
    }
}
