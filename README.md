# farc

A blazingly fast, headless, cross-platform **FreeArc (`.arc` / `.bin`)** unpacker and repack decompression pipeline written in Rust.

## Features (v0.1.0 — Milestone 1)

- **Full FreeArc container support**: parses `FOOTER_BLOCK`, `DIR_BLOCK`, solid data blocks, SFX offsets, and method chains (`xtool+srep:m3yf+lolz`, `4x4:b128mb:rzw`, etc.).
- **Automatic CRC-32 detection**: supports both SIMD-accelerated IEEE 802.3 (`0xEDB88320`) and custom repack fork polynomials (e.g. `0x0895171B`), plus `--crc-poly <hex>` and `--ignore-crc`.
- **Native Rust codecs**:
  - `storing` — 256 KiB streaming copy
  - `lzma` — FreeArc raw LZMA1 stream decoder
  - `delta` — FreeArc binary table filter (`unreorder_table` + `undiff_table`)
  - `4x4` — parallel multi-threaded block wrapper with ordered reassembly
  - `srep` — streaming Future-LZ v3 (`srep:m3f`/`m3yf`, zero temp files) and IO-LZ v1/v2
- **In-RAM multi-thread streaming pipeline**: bounded channels between codec stages, `BufWriter` 256 KiB disk output, file pre-allocation, path-traversal protection, and per-file CRC-32 verification.
- **External worker bridge (`farc-cls`)**: parses FreeArc `arc.ini` (`[External compressor:*]` + aliases), runs both `<stdin>/<stdout>` streaming workers and `$$arcpackedfile$$.tmp` / `$$arcdatafile$$.tmp` workers (RAII cleanup), with automatic **Wine** execution for `.exe` workers on Linux/macOS.
- **Headless / CLI-first**: `--json`, `--json-events` (NDJSON progress stream on stdout, logs on stderr), and standardized exit codes (`0` = OK, `1` = I/O/runtime error, `3` = CRC/corruption error, `4` = unsupported/missing codec).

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

# Run native throughput benchmark (64 MiB payloads)
cargo run --release -p farc-core --example bench
```
