# farc

A blazingly fast, headless, cross-platform **FreeArc (`.arc` / `.bin`)** unpacker and repack decompression pipeline written in Rust.

## Features

- **Full FreeArc container support**: `FOOTER_BLOCK`, `DIR_BLOCK`, solid blocks, SFX offsets and
  method chains (`xt3azp+xt+srep:m3yf+magic2`, `srep:m3yf+4x4:b128mb:rzw`, ...).
- **CRC-32 auto-detection**: IEEE and repack-fork polynomials (e.g. `0x0895171B`), `--crc-poly`,
  `--ignore-crc`; every extracted file is verified.
- **Native decoders**, all pure Rust (no Wine, no external processes, no C/C++ or DLL code
  besides the `libz`/`zstd` libraries used to re-deflate streams):
  - `storing`, `lzma`, `delta`, `4x4`, `exe`/`bcj`, `dispack070`
  - `srep` (Future-LZ v3, IO-LZ v1/v2, Index-LZ v4, RAM limit + disk spillover)
  - `rz`/`rzs`/`rzw` (Razor), `lolz`/`magic2` (LOLZ v22c4b incl. DXT/2D media filters)
  - `xtool` `XTL0` (`xt3*`, `xt2*`, `xtl`): zlib, zstd and **preflate** (Rust port of Dirk
    Steinke's preflate reencoder), restored by a parallel worker pool
  - `xt` (XTool 0.9 `precomp`): container plus **reflate** (Rust port of Shelwien's closed-source
    `hif2raw`, reverse engineered from the DLL and verified bit-exact against it)
- **Multi-threaded streaming pipeline** with bounded in-RAM pipes, dedicated disk writer,
  root-cause error reporting (`stage #N 'codec' failed: ...`) and `RUST_LOG=debug` tracing.
- **External worker bridge (`farc-cls`)** for anything still missing: `arc.ini`
  `[External compressor:*]` (stdio and temp-file workers), Windows-style paths, Wine on Unix.
- **Headless / CLI-first**: `--json`, `--json-events` (NDJSON), exit codes `0` OK, `1` I/O,
  `3` CRC/corruption, `4` unsupported/missing codec, `130` cancelled.

## Usage

```bash
# Build optimized release binary
cargo build --release

# Inspect archive structure, CRC polynomial, and compression chains
./target/release/farc inspect archive.bin
./target/release/farc inspect archive.bin --json

# List files inside an archive
./target/release/farc list archive.bin --limit 50
./target/release/farc list archive.bin --json

# Extract with native + external arc.ini codecs and NDJSON progress events
./target/release/farc --plugin-dir ./plugins --json-events extract -o ./out archive.bin

# FitGirl-style repack with built-in decoders only: no plugin dir, arc.ini or .exe workers
./target/release/farc extract -o ./game fg-01.bin

# Fastest local build
RUSTFLAGS="-C target-cpu=native" cargo build --release

# Run native throughput benchmark (64 MiB payloads)
cargo run --release -p farc-core --example bench
```
