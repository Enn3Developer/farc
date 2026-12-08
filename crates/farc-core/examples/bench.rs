use std::io::Cursor;
use std::time::Instant;

use farc_core::{
    CRC32_POLY_IEEE, CRC32_POLY_REPACK_FG, CodecRegistry, Crc32Hasher, SREP_SIGNATURE,
};

fn bench_mib_s(name: &str, bytes: usize, f: impl FnOnce()) {
    let start = Instant::now();
    f();
    let secs = start.elapsed().as_secs_f64().max(1e-9);
    let mib_s = (bytes as f64 / (1024.0 * 1024.0)) / secs;
    println!("{name:<28} {:>8.1} MiB/s  ({:.2} ms)", mib_s, secs * 1000.0);
}

fn main() {
    let registry = CodecRegistry::with_builtins();
    let buf_64m = vec![0x5Au8; 64 * 1024 * 1024];

    println!("farc-core native throughput benchmark (64 MiB payloads):");
    println!("--------------------------------------------------------");

    let ieee = Crc32Hasher::from_poly(CRC32_POLY_IEEE);
    bench_mib_s("CRC-32 IEEE (SIMD)", buf_64m.len(), || {
        std::hint::black_box(ieee.hash(&buf_64m));
    });

    let custom = Crc32Hasher::from_poly(CRC32_POLY_REPACK_FG);
    bench_mib_s("CRC-32 Repack (0x0895171b)", buf_64m.len(), || {
        std::hint::black_box(custom.hash(&buf_64m));
    });

    let storing = registry.get("storing").unwrap();
    bench_mib_s("storing decode", buf_64m.len(), || {
        let mut input = Cursor::new(buf_64m.as_slice());
        let mut sink = std::io::sink();
        std::hint::black_box(storing.decode(&mut input, &mut sink, &[], None).unwrap());
    });

    // Benchmark 4x4 parallel wrapper over 16 x 4 MiB stored chunks = 64 MiB
    let mut stream_4x4 = Vec::with_capacity(buf_64m.len() + 1024);
    stream_4x4.extend_from_slice(&0u32.to_le_bytes());
    let chunk_sz = 4 * 1024 * 1024;
    for chunk in buf_64m.chunks(chunk_sz) {
        stream_4x4.extend_from_slice(&(chunk.len() as i32).to_le_bytes());
        stream_4x4.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        stream_4x4.extend_from_slice(chunk);
    }
    let four_by_four = registry.get("4x4").unwrap();
    bench_mib_s("4x4 parallel (storing)", buf_64m.len(), || {
        let mut input = Cursor::new(stream_4x4.as_slice());
        let mut sink = std::io::sink();
        let params = vec!["b4m".to_string(), "storing".to_string()];
        std::hint::black_box(
            four_by_four
                .decode(&mut input, &mut sink, &params, None)
                .unwrap(),
        );
    });

    // Benchmark SREP Future-LZ v3 streaming (8 x 8 MiB blocks = 64 MiB)
    let mut srep_stream = Vec::with_capacity(buf_64m.len() + 4096);
    srep_stream.extend_from_slice(&0x2605_1972u32.to_le_bytes());
    srep_stream.extend_from_slice(&SREP_SIGNATURE.to_le_bytes());
    srep_stream.extend_from_slice(&3u32.to_le_bytes()); // Future-LZ v3
    srep_stream.extend_from_slice(&32u32.to_le_bytes()); // base_len
    let blk_sz = 8 * 1024 * 1024;
    for chunk in buf_64m.chunks(blk_sz) {
        srep_stream.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        srep_stream.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        srep_stream.extend_from_slice(&0u32.to_le_bytes());
        srep_stream.extend_from_slice(chunk);
    }
    srep_stream.extend_from_slice(&0u32.to_le_bytes());
    srep_stream.extend_from_slice(&0u32.to_le_bytes());

    let srep = registry.get("srep").unwrap();
    bench_mib_s("SREP v3 Future-LZ stream", buf_64m.len(), || {
        let mut input = Cursor::new(srep_stream.as_slice());
        let mut sink = std::io::sink();
        std::hint::black_box(srep.decode(&mut input, &mut sink, &[], None).unwrap());
    });

    let exe = registry.get("exe").unwrap();
    bench_mib_s("exe (x86 BCJ) decode", buf_64m.len(), || {
        let mut input = Cursor::new(buf_64m.as_slice());
        let mut sink = std::io::sink();
        std::hint::black_box(exe.decode(&mut input, &mut sink, &[], None).unwrap());
    });
}
