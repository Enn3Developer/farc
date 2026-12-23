# farc — Roadmap & TODO

## Completed Milestones

### v1.0.0 — Pure-Rust FreeArc & Repack Pipeline (3.2x faster than FitGirl `setup.exe`) ✅

- **Container & Metadata (`farc-core::format`)**
  - [x] Full `FOOTER_BLOCK` & `DIR_BLOCK` parsing (relative offsets, solid block mapping, locked flag, comments, LZMA1 control-block decoding).
  - [x] Auto-detected CRC-32 verification: standard IEEE (`0xEDB88320`) + custom repack polynomials (e.g. `0x0895171B`) with slice-by-8 acceleration (2.64 GiB/s).
  - [x] Selective extraction (`--filter`, `--exclude`, `--skip-existing`) with fast-skip of unselected solid blocks and path-traversal protection.

- **Pure-Rust Native Codecs (`farc-core::codecs`, 0 `unsafe` in native decoders)**
  - [x] `storing`, `lzma` (FreeArc raw LZMA1), `delta`, `4x4` (parallel multi-threaded wrapper), `exe`/`bcj`, `dispack070`.
  - [x] `srep`: streaming Future-LZ v3 (`m3f`/`m3yf`), IO-LZ v1/v2, Index-LZ v4, and configurable `--ram-limit-mb` disk spillover.
  - [x] `rz` / `rzs` / `rzw` (Razor): 2-way 32-bit rANS, 256-state FSM, 14-bit adaptive CDFs, dedup, x86/x64 filter, Core LZ/ROLZ, and all 16 special media modes.
  - [x] `xtool` (`XTL0` / `xt2` / `xt3` / `xt3azp`): full `XTL0` container, exact zlib/zstd restorer, and pure-Rust **preflate** reencoder with lazy flat SIMD `head8`/`suf8`/`prev16` match caches (>2.1x speedup, 122.6 MiB/s) and 512 MiB streaming cap.
  - [x] `xt` (XTool 0.9 `precomp`): container parser + pure-Rust **reflate** (`hif2raw`) decoder, bit-exact across 54.7 GB of real streams.
  - [x] `lolz` / `magic2` / `magic2l` (LOLZ v22c4b): multi-threaded `mtt1` chunk pool, rANS + 2-model CDF mixer, Core LZ, DXT1/3/5 and 2D image filters, unrolled CDF4/DXT grids, and tuned peak RSS (~11.94 GiB on 25.8 GiB `fg-01.bin`).

- **Streaming Pipeline, Headless CLI & External Bridge (`farc`, `farc-cls`)**
  - [x] Multi-threaded in-RAM streaming pipeline with pooled 256 KiB chunk buffers, dedicated async disk writer thread, and upstream root-cause error reporting (`stage #N 'codec' failed`).
  - [x] Headless CLI contract: `--json`, `--json-events` (NDJSON), standardized exit codes (`0`, `1`, `3`, `4`, `130`), and cooperative `SIGINT`/`SIGTERM` cancellation.
  - [x] External fallback (`farc-cls`): `arc.ini` worker runner (stdio + temp-file RAII + Wine bridge on Unix) and native `ClsMain` dynamic library host.
  - [x] Verified 1v1 benchmark vs FitGirl `setup.exe` (31.6 GB / 34,088 files, full CRC-32, Ryzen 5 7600): **6m 04s / 11.94 GiB peak RSS** vs **19m 49s / 14.68 GiB peak RSS** (**3.2x faster, -2.74 GiB RAM**).
  - [x] Dual-licensed (`MIT OR Apache-2.0`), human [README.md](README.md), agent/developer [AGENTS.md](AGENTS.md), and GitHub Actions CI + Release workflows (Linux x86_64, macOS aarch64, Windows x86_64).

---

### v1.1.0 — 2-Phase Streaming API & crates.io Release ✅

- [x] **2-phase streaming API for unpack-while-downloading (`farc-core`)**:
  - `open_archive_from_tail` / `open_archive_from_tail_with_options` with exact `FarcError::NeedMoreTailBytes { required_offset, tail_start }` retry feedback (HTTP `Range` / BitTorrent last-piece priority).
  - `extract_archive_from_stream`, `extract_block_from_reader`, and `block_has_selected_files` (`R: Read + Send`, no `Seek` required).
  - Documented with launcher integration examples in [AGENTS.md](AGENTS.md).
- [x] **Published to crates.io** (`farc`, `farc-core`, `farc-cls`) with GitHub Actions **Trusted Publishing (OIDC)** for automated future releases.
- [x] **Cross-platform CI green** across Linux, macOS (APFS case-insensitive test fix), and Windows.

---

### v1.2.0 — Multi-Volume, SREP Hash Verification, Metadata, C ABI & Hardening ✅

- [x] **Multi-volume auto-extraction**: extract multiple archives in one command (`farc extract -o ./out fg-*.bin`) or auto-discover sequential sibling volumes via `--auto-volumes` (`-V`) and `farc_core::discover_volumes`.
- [x] **Versioned JSON/NDJSON schema (`schema_version: 1`)**: every `--json` response and `--json-events` NDJSON line now carries `"schema_version": 1` (`farc_core::SCHEMA_VERSION`).
- [x] **Immediate cancellation on blocked pipes**: replaced `mpsc::sync_channel` in the inter-stage RAM pipeline with a `Condvar`-backed cancellable ring pipe that unblocks stalled producers/consumers within milliseconds on `SIGINT`/`SIGTERM`.
- [x] **Metadata preservation & overwrite modes**: restores file `mtime` by default (`--no-preserve-mtime` to opt out) and adds `--overwrite always|skip|newer|error` (`OverwriteMode`).
- [x] **SREP block hash verification**: pure-Rust, zero-`unsafe` per-block verification for all SREP 3.93 hash algorithms (**VMAC-128/VHASH**, **SipHash-2-4**, **MD5**, **SHA-1**, **SHA-512**), bit-exact against real FitGirl repacks.
- [x] **Optional C ABI (`libfarc` / `crates/farc-c`)**: shared (`cdylib`) and static (`staticlib`) library + `crates/farc-c/include/farc.h` for embedding in C/C++/Python/C#/Go/Zig launchers with JSON metadata and cancellable progress callbacks.
- [x] **Fuzzing & corruption hardening**: deterministic adversarial corruption test suite across all parsers/codecs (`crates/farc-core/tests/corruption_hardening.rs`), `cargo-fuzz` targets under `fuzz/`, and hardened allocation bounds in `xtool` and `srep`.

---

### v1.3.0 — Pure-Rust Codec Expansion (`xt2png`, XTool LZ4/Reflate, `rep`, `mm`, `ppmd`, `tor`) ✅

- [x] **XTool `png` (`xt2png`), `reflate`, `lz4` & wildcard alias routing**:
  - Automatic routing for all `xt2*`, `xt3*`, `xtl*`, and `xtool*` repack profiles (fixing `xt2png` in real FitGirl repacks such as *DOOM I + II Enhanced*) while preserving explicit `--arc-ini` overrides and `xt` (`Xt09Codec`).
  - Pure-Rust, zero-`unsafe` `xtool:png` (`PrecompZLib.pas::DecodePNG`) IDAT chunk re-interleaver.
  - Wired native pure-Rust `reflate` (`hif2raw`) engine into `XTL0` (`xtool:reflate`).
  - Pure-Rust `xtool:lz4` restorer (`lz4`, `lz4hc`, `lz4f`) + XTool Zstd prefix-dictionary diff patcher (`DecodePatch`, option bit 31).
- [x] **Legacy FreeArc codecs (100% pure Rust, zero `unsafe`)**:
  - `rep`: long-range LZ77 deduplicator with lazy circular dictionary (anti-OOM).
  - `mm`: 8/16/24/32-bit multimedia channel-delta filter + passthrough mode.
  - `ppmd`: PPMd Variant I rev. 1 (PPMd8) statistical decoder with FreeArc parameter parsing (`order`, `mem`, `r0`/`r1`).
  - `tor` (`tornado`): full Tornado LZ77 decoder supporting all 4 entropy backends (`BYTECODER`, `BITCODER`, `HUFCODER`, `ARICODER`) and `DataTables` undiffing.
- [x] **Adversarial corruption hardening**: all new codecs verified under `ulimit -v 1 GiB` with zero panics and zero OOMs.

---

### v1.4.0 (unreleased) — Installer-level codecs & binary-patch post-processing ✅

- [x] **Full native extraction of the DREDGE FitGirl repack** (4 volumes, 348/348 MD5 + bonus CRC, ~38.5 s).
- [x] **New pure-Rust, zero-`unsafe` codecs**:
  - `oggre` / `mpzz` (ProFrager OGGRE lossless Ogg Vorbis recompression), bit-exact and faster than the original.
  - `mpz` (MpzSlimmer lossless MP3 recompression, also inside `4x4`), hand-written decoder, ~1.8× the original.
  - `precomp` / `pref` (precomp 0.4.8 PCF: deflate via preflate, JPG via packJPG or brunsli, parallel stream restore).
  - packJPG rewrite (~1.8× the C++ original), brunsli, brotli, bzip2, raw/zlib/gzip inflate.
  - LZ4 / LZ4HC / LZ4F compressors bit-exact per upstream version class (1.8.2–1.10.0) for XTool `lz4` restore.
  - `bz3` / `bz3s`: bzip3 decoder written from the format.
  - `atrac9`: rebuilds ATRAC9 superframes from separated fields, bit-exact with the original decoder.
  - `fmp4`: H.264 CABAC recompression in MP4 files; headers parsed by `h264-reader`, own macroblock layer and CABAC encoder.
  - `msc`: MSC multimedia container with a TAK 2.x decoder of its own (8/16/24-bit, up to 16 channels).
  - Oodle encoder (Mermaid level 6, Kraken levels 1/3/4/5), bit-exact with `oo2core_7`, for `doodle*` and XTool `oodle` streams.
  - XTool AES streams (`xt3pk`) with keys from the stream's resources.
- [x] **LOLZ `ldmf`** long-distance matches in `mtt0` streams (no sample with actual matches tested yet).
- [x] **LOLZ `mtt0`** single-thread streams and **`rzw`/`rzwb` length-framed blocks**.
- [x] **Binary-patch post-processing** (`apply_installer_patches`, `--no-postprocess`): HDiffPatch (`HDIFF13`, `HDIFFSF20`, all compressors), VCDIFF/xdelta3 (LZMA, DJW, FGK secondary), BSDIFF40/BSDIFF43; patches found by signature, bases by metadata/checksum, Ogg→FSB5 base derivation, recursive FreeArc results. No installer parsing.
- [x] **Parallel multi-volume extraction** (`-j/--jobs`) under a RAM budget; `--filter` patterns without `/` match the basename.

---

## Upcoming Roadmap (`v1.4.0`+)

### CLI & Container Features
- [ ] **Encrypted archives**: FreeArc header/block decryption (AES / Twofish / Serpent) via `--password`, `FARC_PASSWORD`, or stdin.

### Additional Codecs & Performance
- [ ] **More Oodle encoders**: Selkie, Leviathan, Hydra, and other Kraken/Mermaid levels.
- [ ] **Media recompressors**: `fmp4` with interlaced, PCM, CAVLC or 4:2:2+ video; `msc` packets for textures, bitmaps, MP3, OptimFROG and TAK 1.x; `atrac9` containers before `A9SOL12!`.
- [ ] **Legacy LOLZ modes**: `cm_mode != 0`, `ldmf` with `mtt1`, `rolz_mode != 0`, and `media_mode 9..=13` (currently supported via `--arc-ini`).
- [ ] **Optional high-speed LZMA1/LZMA2**: evaluate a `fast-lzma` feature flag (`liblzma` / `lzma-rust2`) for very large LZMA solid blocks.

### Ecosystem & Embeddings
- [ ] **Reproducible benchmark harness**: automated script comparing `farc` vs `unarc` / FitGirl `setup.exe` (wall time, MiB/s, peak RSS).
