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

## Upcoming Roadmap (`v1.2.0`+)

### CLI & Container Features
- [ ] **Multi-volume auto-extraction**: extract `fg-01.bin`, `fg-02.bin`, ... sequences in a single `farc extract` invocation.
- [ ] **Encrypted archives**: FreeArc header/block decryption (AES / Twofish / Serpent) via `--password`, `FARC_PASSWORD`, or stdin.
- [ ] **Metadata preservation**: restore file `mtime` and Unix permissions, plus `--overwrite` control.
- [ ] **Versioned JSON/NDJSON schema (`schema_version: 1`)**: formal stability contract for external launchers and GUIs.

### Pipeline & Reliability
- [ ] **Immediate cancellation on blocked pipes**: wake threads blocked on in-RAM pipeline channels immediately on `SIGINT`/`SIGTERM`.
- [ ] **Fuzzing & corruption hardening**: `cargo-fuzz` targets for `MemoryBuffer`, `FOOTER_BLOCK`, `DIR_BLOCK`, `delta`, `4x4`, and `srep`.
- [ ] **SREP block hash verification**: optional verification of SREP block checksums (VMAC / Blake2 / MD5).

### Additional Codecs & Performance
- [ ] **XTool extensions**: optional LZ4 / Oodle (`ooz`) and `png` plugins, plus wiring the native `reflate` engine into `XTL0` sub-codecs.
- [ ] **Legacy FreeArc codecs**: `tor` (Tornado), `rep`, `mm` (multimedia), and `ppmd` for broad historical `.arc` compatibility.
- [ ] **Legacy LOLZ modes**: `cm_mode != 0`, `ldmf`, `rolz_mode != 0`, and `media_mode 9..=13` (currently supported via `--arc-ini`).
- [ ] **Optional high-speed LZMA1/LZMA2**: evaluate a `fast-lzma` feature flag (`liblzma` / `lzma-rust2`) for very large LZMA solid blocks.

### Ecosystem & Embeddings
- [ ] **Reproducible benchmark harness**: automated script comparing `farc` vs `unarc` / FitGirl `setup.exe` (wall time, MiB/s, peak RSS).
- [ ] **Optional C ABI (`libfarc`)**: shared library for direct embedding in C/C++/Python/Electron launchers without spawning the CLI.
