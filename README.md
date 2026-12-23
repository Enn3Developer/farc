# farc

[![Crates.io](https://img.shields.io/crates/v/farc.svg)](https://crates.io/crates/farc)
[![docs.rs](https://img.shields.io/docsrs/farc-core)](https://docs.rs/farc-core)
[![CI](https://github.com/Enn3Developer/farc/actions/workflows/ci.yml/badge.svg)](https://github.com/Enn3Developer/farc/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/crates/l/farc.svg)](#license)

A blazingly fast, cross-platform **FreeArc (`.arc` / `.bin`)** unpacker and repack decompression pipeline written in **pure Rust**.

`farc` unpacks modern multi-stage repacks (such as FitGirl-style `xt3azp+xt+srep:m3yf+magic2` and `srep:m3yf+4x4:b128mb:rzw` archives) **natively on Linux, macOS, and Windows** — no Wine, no `.exe` workers, no closed-source Windows DLLs.

> **Using `farc` from an AI agent, launcher, script, or as a Rust library?**
> See **[AGENTS.md](AGENTS.md)** for the headless CLI contract (`--json` / `--json-events`), exit codes, environment variables, and `farc-core` / `farc-cls` Rust API examples.

---

## Highlights

- **100% Native FitGirl Repack Pipeline**: built-in pure-Rust decoders for `lolz`/`magic2`, `rz`/`rzs`/`rzw`, `srep`, `xtool` (`XTL0` + **preflate**), `xt` (XTool 0.9 + **reflate**), `4x4`, `dispack070`, `exe`/`bcj`, `delta`, `lzma`, and `storing`.
- **3.2x faster than the official FitGirl installer (and less RAM)**: unpacks a full **31.6 GB / 34,088-file** repack in **~6 minutes** with **11.94 GiB peak RSS** on a 6-core Ryzen 5 7600 — vs **19m 49s** and **14.68 GiB peak RSS** for FitGirl's `setup.exe` under Wine 11.23.
- **Full Integrity Verification**: auto-detects both standard IEEE 802.3 (`0xEDB88320`) and custom repack-fork CRC-32 polynomials, plus pure-Rust SREP per-block hash verification (VMAC-128, SipHash-2-4, MD5, SHA-1, SHA-512).
- **Multi-Threaded Streaming Pipeline**: bounded cancellable in-RAM inter-stage pipes, dedicated disk writer thread, `mtime` preservation, `--overwrite` control, path-traversal protection, and optional SREP disk spillover (`--ram-limit-mb`).
- **Headless, Multi-Volume & Script-Ready**: versioned `--json` / `--json-events` (`schema_version: 1`), multi-volume auto-extraction (`--auto-volumes` / `fg-*.bin`), selective extraction (`--filter`, `--exclude`, `--skip-existing`), standardized exit codes, and optional C ABI (`libfarc`).
- **External Fallback**: optional `arc.ini` / `cls-*.dll` / `cls-*.so` bridge (`farc-cls`) with Wine support for any legacy or exotic external compressor.

---

## Real-World Benchmark

Full end-to-end extraction of a 4-volume FitGirl repack (**34,088 files, 31.6 GB unpacked, full CRC-32 verification**) on an **AMD Ryzen 5 7600 (6C/12T, NVMe)** built with `RUSTFLAGS="-C target-cpu=native"`:

| Volume | Method Chain | Unpacked Size | Time | Throughput |
|---|---|---:|---:|---:|
| `fg-01.bin` | `xt3azp+xt+srep:m3yf+magic2` | 25.79 GiB (28,346 files) | 351–360 s | ~74 MiB/s |
| `fg-02.bin` | `srep:m3yf+4x4:b128mb:rzw` | 3.49 GiB (504 files) | 6.9 s | ~520 MiB/s |
| `fg-03.bin` | `srep:m3yf+dispack070+delta+rzs` | 517.13 MiB (5,229 files) | 6.3 s | ~82 MiB/s |
| `fg-04.bin` | `srep:m3yf+dispack070+delta+rzs` | 7.71 MiB (9 files) | 0.11 s | ~70 MiB/s |
| **Total (`farc`, Pure Rust)** | **All 4 volumes, zero Wine/DLLs** | **31.6 GB (34,088 files)** | **~6m 04s** | **11.94 GiB peak RSS** |
| *Reference (FitGirl `setup.exe`)* | *Inno Setup + `unarc.dll` (Wine 11.23 `/VERYSILENT`)* | *31.6 GB (34,085 files)* | *19m 49s (1,189 s)* | *14.68 GiB peak RSS* |

---

## Quick Start

### Install

- **Pre-built binaries (no Rust toolchain required)**: download the latest release archive for **Linux**, **macOS**, or **Windows** from **[GitHub Releases](https://github.com/Enn3Developer/farc/releases)** and put `farc` (or `farc.exe`) in your `PATH`.
- **From crates.io** (requires Rust 1.85+):

```bash
cargo install farc
```

### Build from Source

Requires Rust 1.85+ (edition 2024):

```bash
git clone https://github.com/Enn3Developer/farc.git
cd farc

# Portable release build
cargo build --release

# Fastest local build (enables AVX2 / AVX-512 / NEON for your CPU)
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

The binary is at `./target/release/farc`.

### Common Commands

```bash
# Extract an archive (all native codecs, CRC-32 + SREP hash verified)
farc extract -o ./output fg-01.bin

# Auto-discover and extract a full multi-volume repack (fg-01.bin .. fg-04.bin)
farc extract --auto-volumes -o ./output fg-01.bin

# Extract on a 8-16 GB RAM machine (spill SREP history to disk above 1 GiB)
farc extract --ram-limit-mb 1024 -o ./output fg-01.bin

# Inspect archive metadata, solid blocks, and method chains
farc inspect fg-01.bin

# List files inside an archive
farc list fg-01.bin

# Selective extraction with globs (skip existing files)
farc extract -o ./output --filter "*.dll" --exclude "*debug*" --skip-existing archive.bin

# Dry-run: validate container & plan pipeline without writing to disk
farc extract --dry-run -o ./output archive.bin

# List all built-in native codecs (and any discovered CLS plugins)
farc codecs
```

---

## Native Codecs

All built-in codecs are implemented in pure Rust (with `libz-sys` / `zstd` only for exact stream recompression in XTool):

| Codec / Aliases | Description |
|---|---|
| `storing` | Streaming raw copy |
| `lzma` | FreeArc raw LZMA1 stream decoder |
| `delta` | Binary table filter (`unreorder_table` + `undiff_table`) |
| `4x4` | Parallel multi-threaded block wrapper with ordered reassembly |
| `exe` / `bcj` | x86 E8/E9 relative call/jump filter |
| `dispack070` | x86 executable instruction filter |
| `srep` | Future-LZ v3 (`m3f`/`m3yf`), IO-LZ v1/v2, Index-LZ v4 + disk spillover |
| `rz` / `rzs` / `rzw` | Razor (2-way rANS, FSM, 14-bit adaptive CDFs) |
| `lolz` / `magic2` / `magic2l` | LOLZ v22c4b (Core LZ, Literal Mixer, DXT1/3/5 & 2D image predictors, `mtt1` multithreading) |
| `xtool` / `xtl` / `xt2*` / `xt3*` | XTool `XTL0` container + ZLib, Zstd, LZ4, AES, pure-Rust **Oodle** (Kraken levels 1/3/4/5, Mermaid level 6), and pure-Rust **preflate** (with SIMD-accelerated match caches) |
| `doodle*m` / `doodle*k` | Oodle precompressor streams, recompressed with the pure-Rust Oodle encoder |
| `bz3` / `bz3s` | bzip3 (BWT + LZP + context-mixing arithmetic coder) |
| `atrac9` | ATRAC9 audio recompression (`A9SOL12!` streams) |
| `fmp4` | H.264 recompression in MP4 files (progressive 8-bit 4:2:0 / monochrome CABAC) |
| `msc` | MSC multimedia container (TAK audio packets) |
| `xt` | Legacy XTool 0.9 `precomp` container + pure-Rust **reflate** (`hif2raw`) |

Need an unsupported external compressor? Pass `--arc-ini ./arc.ini --plugin-dir ./plugins` (and optionally `--wine-bin wine` on Linux/macOS).

---

## Project Structure

- `crates/farc-core` — FreeArc container parser, streaming pipeline, CRC-32, and all native codecs.
- `crates/farc-cls` — External `arc.ini` worker runner and native `ClsMain` ABI plugin host.
- `crates/farc-cli` — Headless-first CLI binary (`farc`).
- `crates/farc-c` — Optional C ABI (`libfarc` shared/static library + `include/farc.h`).

For AI agents, automation, NDJSON schemas, and Rust library integration, read **[AGENTS.md](AGENTS.md)**.
For roadmap and completed milestones, see **[TODO.md](TODO.md)**.

## License

Dual-licensed under **MIT OR Apache-2.0**.

The brotli decoder and its dictionary (`crates/farc-core/src/codecs/brotli`) derive from Google's brotli, which is available under the [MIT license](crates/farc-core/src/codecs/brotli/LICENSE).
