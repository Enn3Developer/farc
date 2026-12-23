# AGENTS.md — Using `farc` from Agents, Scripts & Rust Code

This document is the technical reference for AI agents, launchers, CI scripts, and Rust developers integrating **`farc`**. For a human-oriented overview, see [README.md](README.md).

---

## 1. CLI Quick Reference

Binary: `farc` (`crates/farc-cli`).

| Subcommand | Purpose | Example |
|---|---|---|
| `inspect <ARCHIVE>` | Dump footer, control blocks, solid data blocks, method chains, and detected CRC-32 polynomial | `farc --json inspect fg-01.bin` |
| `list <ARCHIVE>` | List all files and directories (`-n <N>` to limit output, `0` = all) | `farc --json list -n 50 fg-01.bin` |
| `parse-chain <CHAIN>` | Parse and validate a FreeArc method chain string | `farc --json parse-chain "xt3azp+xt+srep:m3yf+magic2"` |
| `codecs` | List built-in native codecs and any discovered external CLS plugins | `farc --json codecs` |
| `extract -o <DIR> <ARCHIVES>...` | Extract one or more archives (supports multi-volume sets and `--auto-volumes`) | `farc --json-events extract -V -o ./out fg-01.bin` |

### Global Options

- `--json` — Emit a single machine-readable JSON document to `stdout` (logs go to `stderr`).
- `--json-events` — Emit newline-delimited JSON (**NDJSON**) progress events to `stdout`.
- `--plugin-dir <DIR>` (`FARC_PLUGIN_DIR`) — Directory with `cls-*.dll` / `cls-*.so` / `cls-*_x64.exe` external plugins.
- `--arc-ini <PATH>` (`FARC_ARC_INI`) — Path to a FreeArc `arc.ini` defining `[External compressor:*]` workers.
- `--wine-bin <BIN>` (`FARC_WINE_BIN`, default `wine`) — Wine/Proton binary for `.exe` workers on Unix.
- `--prefer-external` — Prefer external `arc.ini` workers over native Rust codecs.
- `--ignore-crc` — Skip CRC-32 validation on archive control blocks.
- `--crc-poly <HEX>` — Force a reflected CRC-32 polynomial (e.g. `0x0895171b`).

### `extract` Options

- `-o, --output <DIR>` — Destination directory (required).
- `-V, --auto-volumes` — Automatically discover and extract sequential sibling volumes (e.g. `fg-01.bin` → `fg-01..fg-04.bin` or `archive.001..004`).
- `-t, --threads <N>` — Max worker threads (defaults to logical CPU count).
- `--ram-limit-mb <MIB>` — Soft RAM budget in MiB for SREP deduplication history (spills transparently to a temp file on disk when exceeded).
- `--verify-crc` — Verify per-file CRC-32 checksums during extraction.
- `--filter <GLOB>` — Include only matching paths (repeatable, e.g. `--filter "*.dll"`).
- `--exclude <GLOB>` — Exclude matching paths (repeatable, e.g. `--exclude "*.bik"`).
- `--skip-existing` — Skip writing files that already exist on disk with the expected size.
- `--overwrite <MODE>` — Policy for existing files: `always` (default), `skip`, `newer`, or `error`.
- `--no-preserve-mtime` — Do not restore archive modification timestamps (`mtime` is preserved by default).
- `--dry-run` — Validate container(s) and plan extraction without writing files.
- `--no-postprocess` — Skip binary-patch post-processing (see below).

### Binary-patch post-processing

Some repacks ship a binary diff next to the data it applies to. While writing files, the
pipeline recognises patches by **signature only** (HDiffPatch `HDIFF13&`, raw or
zlib/lzma/lzma2/7zXZ/zstd-compressed; VCDIFF/xdelta3, including LZMA secondary compression)
and lists them in `ExtractReport::patch_files` at no extra I/O cost. After the last volume the
CLI calls `apply_installer_patches`, which:

1. picks the patch base among the extracted files by the exact base size stored in the patch
   (metadata only), or — for VCDIFF, which stores no source size — by verifying the
   per-window Adler-32; ties without a checksum are an error, never a guess;
2. tries known lossless base derivations only if no file matches (currently Ogg Vorbis chain
   → FSB5 bank, as built by FitGirl installers);
3. unpacks a patch result that is a FreeArc archive (CRC-verified, recursively), otherwise
   replaces the base with it, and deletes the consumed intermediates.

No installer executable or script is parsed. Without patches in the output nothing runs.

---

## 2. Headless / Automation Contract

### Exit Codes

Always branch on the process exit code rather than scraping human text:

| Exit Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | Generic I/O or runtime error |
| `3` | CRC-32 mismatch, invalid signature, unexpected EOF, or corrupted block |
| `4` | Unsupported or missing codec / missing external worker executable |
| `130` | Cancelled by `SIGINT` / `SIGTERM` |

### NDJSON Progress Events (`--json-events`) & Versioned Schema

Every `--json` response and every `--json-events` NDJSON line includes `"schema_version": 1` (`farc_core::SCHEMA_VERSION`). When `--json-events` is passed, every line on `stdout` is a self-contained JSON object tagged by `"event"` (`snake_case`). Diagnostic logs (`RUST_LOG`) are always written to `stderr`.

```json
{"schema_version":1,"event":"archive_opened","path":"fg-01.bin","archive_size":13734521849,"block_count":2}
{"schema_version":1,"event":"stage_started","stage":"block_1_stage_0","codec":"magic2"}
{"schema_version":1,"event":"progress","bytes_read":536870912,"bytes_written":268435456,"total_bytes":27694822243,"throughput_mb_s":74.5}
{"schema_version":1,"event":"file_extracted","path":"data/file001.bin","size":1048576,"crc_verified":true}
{"schema_version":1,"event":"warning","message":"..."}
{"schema_version":1,"event":"completed","elapsed_ms":359881,"total_written":27694822243}
{"schema_version":1,"event":"failed","error":"stage #3 'xt3azp' failed: ..."}
```

### Diagnostics & Logging

Enable per-stage timing and worker diagnostics via `RUST_LOG` on `stderr`:

```bash
RUST_LOG=farc_core::pipeline=debug farc extract -o ./out fg-01.bin
```

Pipeline errors report the **root-cause upstream stage** (`stage #N 'codec' failed: ...`) rather than cascading downstream `UnexpectedEof` / `BrokenPipe` errors.

### Tuning Environment Variables

| Variable | Effect | Default |
|---|---|---|
| `FARC_LOLZ_THREADS` | Worker threads for `lolz` / `magic2` `mtt1` chunks (`1..=16`) | `min(cpus, 8)` |
| `FARC_XTOOL_THREADS` | Worker threads for `xtool` (`XTL0` / `preflate`) stream restoration (`1..=64`) | `cpus` |
| `FARC_XT_THREADS` | Worker threads for `xt` (XTool 0.9 `reflate`) stream restoration (`1..=64`) | `cpus` |
| `FARC_PLUGIN_DIR` | Same as `--plugin-dir` | unset |
| `FARC_ARC_INI` | Same as `--arc-ini` | unset |
| `FARC_WINE_BIN` | Same as `--wine-bin` | `wine` |

**Memory note for constrained hosts (8–16 GB RAM)**: pass `--ram-limit-mb 1024` (and optionally `FARC_LOLZ_THREADS=4`) when unpacking huge 25+ GB `magic2+srep+xt3azp` archives.

---

## 3. Using `farc-core` as a Rust Library

Add `farc-core` (and optionally `farc-cls` for external `arc.ini` / CLS plugins) from [crates.io](https://crates.io/crates/farc-core) in `Cargo.toml`:

```toml
[dependencies]
farc-core = "1.3"
# Optional: external arc.ini / cls-*.dll / cls-*.so bridge
farc-cls = "1.3"
```

*(For the CLI binary: `cargo install farc`.)*

### Inspect & Extract an Archive

```rust
use std::fs::File;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use farc_core::{
    CodecRegistry, ExtractOptions, ProgressEvent, SrepCodec, extract_archive, open_archive,
};

fn unpack(archive_path: &str, out_dir: &str) -> farc_core::Result<()> {
    // 1. Build codec registry (all native codecs included)
    let mut registry = CodecRegistry::with_builtins();

    // Optional: cap SREP RAM at 1 GiB (spills to temp file on disk)
    registry.register(Arc::new(SrepCodec::with_ram_limit_mb(Some(1024))));

    // 2. Open and parse archive metadata (auto-detects CRC-32 polynomial)
    let mut file = File::open(archive_path)?;
    let meta = open_archive(&mut file, &registry)?;
    println!("Files: {}, Solid blocks: {}", meta.total_files, meta.data_blocks.len());

    // 3. Configure extraction (supports globs, CRC verification, cooperative cancellation)
    let cancel = Arc::new(AtomicBool::new(false));
    let opts = ExtractOptions {
        output_dir: PathBuf::from(out_dir),
        threads: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
        ram_limit_mb: Some(1024),
        verify_crc: true,
        include_globs: vec![],        // e.g. vec!["*.dll".into()]
        exclude_globs: vec![],        // e.g. vec!["*.bik".into()]
        skip_existing: false,
        overwrite: farc_core::OverwriteMode::Always,
        preserve_mtime: true,
        cancel: Some(Arc::clone(&cancel)),
    };

    // 4. Extract with structured progress callback
    let report = extract_archive(&mut file, &meta, &registry, &opts, |event| match event {
        ProgressEvent::Progress { bytes_written, total_bytes, throughput_mb_s, .. } => {
            eprintln!("written={bytes_written}/{total_bytes:?} ({throughput_mb_s:.1} MiB/s)");
        }
        ProgressEvent::Completed { elapsed_ms, total_written } => {
            eprintln!("done: {total_written} bytes in {elapsed_ms} ms");
        }
        _ => {}
    })?;

    println!("Extracted {} files ({} skipped)", report.files_extracted, report.files_skipped);
    Ok(())
}
```

### 2-Phase Streaming API (Unpack While Downloading)

FreeArc stores its footer and directory blocks at the **end** of each `.arc` / `.bin` file, while all native codecs (`lolz`, `srep`, `xtool`/`preflate`, `xt09`, `rz`, `lzma`, `zstd`) decode forward-only. `farc-core` exposes a 2-phase streaming API so Rust/Tauri launchers can decompress in real time while downloading (Steam-style) over **HTTP `Range`** or **BitTorrent** (e.g. `librqbit` with last-piece priority + sequential download), without requiring `Seek` on the download stream or storing the compressed `.bin` on disk:

1. **Phase 1 — Parse index from tail bytes**: `open_archive_from_tail(tail, archive_size, &registry)` (or `open_archive_from_tail_with_options`). Fetch the last ~256 KiB–2 MiB of the archive first. If the `FOOTER_BLOCK` or a `DIR_BLOCK` starts earlier than `tail`, it returns `Err(FarcError::NeedMoreTailBytes { required_offset, tail_start })` so you can fetch `required_offset..EOF` in a single retry.
2. **Phase 2 — Stream solid blocks without `Seek`**:
   - **Full archive from byte `0`**: `extract_archive_from_stream(&mut stream, &meta, &registry, &opts, on_event)` — accepts any `R: Read + Send` (e.g. a blocking channel/ring-buffer fed by `reqwest` or `librqbit`). Leading headers, inter-block gaps, 0-byte directory blocks, and glob-filtered blocks are handled automatically without seeking.
   - **Per-block selective streaming**: check `block_has_selected_files(&meta, idx, &opts)`, then fetch only the byte range `block.offset .. block.offset + block.comp_size` and pass a forward-only `R: Read + Send` to `extract_block_from_reader(&mut block_stream, &meta, idx, &registry, &opts, on_event)`.

```rust
use std::io::Read;
use std::path::PathBuf;
use farc_core::{
    CodecRegistry, ExtractOptions, FarcError, ProgressEvent,
    extract_archive_from_stream, open_archive_from_tail,
};

/// Example: unpack an archive while downloading over HTTP Range or BitTorrent.
fn stream_unpack<F, R>(
    total_size: u64,
    mut fetch_tail_from: F,
    mut body_stream: R,
    out_dir: &str,
) -> farc_core::Result<()>
where
    F: FnMut(u64) -> farc_core::Result<Vec<u8>>, // returns bytes [offset..total_size]
    R: Read + Send,                               // forward-only stream from byte 0 (no Seek!)
{
    let registry = CodecRegistry::with_builtins();

    // Phase 1: fetch trailing 512 KiB and parse metadata (retry once if DIR_BLOCK starts earlier)
    let initial_start = total_size.saturating_sub(512 * 1024);
    let tail = fetch_tail_from(initial_start)?;
    let meta = match open_archive_from_tail(&tail, total_size, &registry) {
        Ok(m) => m,
        Err(FarcError::NeedMoreTailBytes { required_offset, .. }) => {
            let full_tail = fetch_tail_from(required_offset)?;
            open_archive_from_tail(&full_tail, total_size, &registry)?
        }
        Err(e) => return Err(e),
    };

    // Phase 2: stream from byte 0 while downloading; `body_stream.read()` applies backpressure
    let opts = ExtractOptions {
        output_dir: PathBuf::from(out_dir),
        verify_crc: true,
        ..Default::default()
    };
    extract_archive_from_stream(&mut body_stream, &meta, &registry, &opts, |ev| {
        if let ProgressEvent::Progress { bytes_written, total_bytes, throughput_mb_s, .. } = ev {
            eprintln!("streamed={bytes_written}/{total_bytes:?} ({throughput_mb_s:.1} MiB/s)");
        }
    })?;
    Ok(())
}
```

> **Launcher integration notes**:
> - **Post-processing**: collect `ExtractReport::patch_files` from every volume and call `farc_core::apply_installer_patches(&registry, &opts, &patch_files, on_event)` once after the last one — a patch and its base may live in different volumes, so it cannot run mid-download.
> - **RAM lifetime on slow links**: large `magic2+srep+xt3azp` solid blocks hold ~11–12 GiB RSS (or less with `SrepCodec::with_ram_limit_mb(Some(1024))` + `FARC_LOLZ_THREADS=4`) for the entire duration of the solid block download. Consider gating stream-unpacking behind a RAM/bandwidth heuristic or user toggle.
> - **Pause / resume**: decompression cannot resume mid-way through a solid block if prior compressed bytes were discarded; either restart from the interrupted solid block's `offset` or keep the current block on disk until `ProgressEvent::Completed` (with `verify_crc: true`).

### Registering External `arc.ini` / CLS Plugins (`farc-cls`)

```rust
use std::path::Path;
use farc_cls::{
    WorkerOptions, parse_arc_ini, register_external_codecs, register_native_cls_plugins,
};
use farc_core::CodecRegistry;

fn register_plugins(
    registry: &mut CodecRegistry,
    arc_ini: &Path,
    plugin_dir: &Path,
) -> std::io::Result<()> {
    // 1. Load native cls-*.so / cls-*.dylib / cls-*.dll plugins (ClsMain ABI)
    register_native_cls_plugins(registry, plugin_dir, false);

    // 2. Load [External compressor:*] definitions from arc.ini
    let content = std::fs::read_to_string(arc_ini)?;
    if let Ok(configs) = parse_arc_ini(&content) {
        let opts = WorkerOptions {
            base_dir: Some(plugin_dir.to_path_buf()),
            wine_bin: "wine".to_string(),
            cancel: None,
        };
        register_external_codecs(registry, configs, &opts, false);
    }
    Ok(())
}
```

### Key Public Types (`farc-core`)

- `open_archive` / `open_archive_with_options` → `Result<ArchiveMetadata>`
- `open_archive_from_tail` / `open_archive_from_tail_with_options` → `Result<ArchiveMetadata>` (Phase 1 streaming; returns `FarcError::NeedMoreTailBytes { required_offset, tail_start }` if tail is too short)
- `extract_archive` → `Result<ExtractReport>` (`Read + Seek + Send`)
- `extract_archive_from_stream` / `extract_block_from_reader` → `Result<ExtractReport>` (Phase 2 streaming, `Read + Send`, no `Seek`)
- `block_has_selected_files` → `bool` (pre-filter solid blocks before downloading)
- `CodecRegistry::with_builtins()` / `register()` / `register_alias()`
- `CodecDecoder` trait — implement to plug in custom streaming codecs (`decode(&self, input: &mut dyn Read, output: &mut dyn Write, params: &[String], orig_size: Option<u64>) -> Result<u64>`).
- `FarcError` — call `.root_cause()` to unwrap `FarcError::Stage` layers when mapping errors to exit codes.

---

## 4. Workspace Architecture & Contributor Guidelines

```text
crates/
├── farc-core/
│   ├── src/
│   │   ├── format.rs        # FreeArc FOOTER_BLOCK / DIR_BLOCK / solid block parser
│   │   ├── method.rs        # Method chain parser ("xt3azp+xt+srep:m3yf+magic2")
│   │   ├── pipeline.rs      # Multi-threaded in-RAM streaming pipeline + async disk writer
│   │   ├── crc.rs           # Slice-by-8 CRC-32 (IEEE + custom polynomials)
│   │   ├── events.rs        # ProgressEvent (NDJSON)
│   │   ├── error.rs         # FarcError + Stage root-cause unwrapping
│   │   └── codecs/
│   │       ├── lolz/        # LOLZ v22c4b (rANS, Core LZ, DXT1/3/5, 2D image, mtt1)
│   │       ├── preflate/    # Pure-Rust preflate reencoder (flat SIMD head8/suf8/prev16)
│   │       ├── reflate.rs   # Pure-Rust Shelwien hif2raw
│   │       ├── xtool.rs     # XTool XTL0 container + zlib/preflate/zstd/lz4/oodle/aes workers
│   │       ├── oodle/       # Oodle Mermaid/Kraken encoder, bit-exact with oo2core_7 (doodle*, xtool)
│   │       ├── bzip3.rs     # bzip3 (bz3, bz3s)
│   │       ├── atrac9/      # ATRAC9 superframe writer (atrac9)
│   │       ├── fmp4/        # H.264 CABAC recompression in MP4 files (fmp4)
│   │       ├── msc.rs       # MSC multimedia container with TAK audio (msc)
│   │       ├── tak.rs       # TAK lossless audio decoder (inside msc)
│   │       ├── xt09.rs      # XTool 0.9 precomp container
│   │       ├── rz.rs        # Razor (2-way rANS, FSM, 14-bit CDFs)
│   │       ├── srep.rs      # SREP v1/v2/v3/v4 + RAM spillover
│   │       ├── four_by_four.rs
│   │       ├── dispack.rs
│   │       ├── exe.rs
│   │       └── delta.rs
│   └── tests/fixtures/      # Preflate bit-exact reconstruction fixtures
├── farc-cls/                # arc.ini external worker runner + ClsMain ABI host
└── farc-cli/                # CLI entrypoint (clap + tracing + NDJSON)
```

### Engineering Rules for Agents Working on This Repo

1. **Zero `unsafe` in native codecs**: keep all decoders in `crates/farc-core/src/codecs/` safe Rust (the only `unsafe` in `farc-core` is the `libz-sys` C FFI call in `xtool.rs`).
2. **Zero compiler warnings & 100% passing tests** before every commit:
   ```bash
   cargo test --workspace
   cargo build --release --workspace
   ```
3. **Verify bit-exactness on real archives**: any optimization to `preflate`, `reflate`, `lolz`, `rz`, or `srep` must preserve identical CRC-32 output.
4. **Keep `TODO.md` in sync** when completing roadmap items or updating benchmarks.

---

## 5. Optional C ABI (`libfarc`)

To embed `farc` directly into C, C++, Python (`ctypes`), C# (`DllImport`), Go (`cgo`), or Zig launchers without spawning a subprocess, build `crates/farc-c`:

```bash
cargo build --release -p farc-c
# Produces target/release/libfarc.{so,dylib,a} (or farc.dll)
# C header: crates/farc-c/include/farc.h
```

Key C functions (see `crates/farc-c/include/farc.h` for full signatures and error codes):
- `farc_open(path)` / `farc_close(handle)` — open/close an archive handle.
- `farc_file_count(handle)`, `farc_block_count(handle)`, `farc_total_orig_size(handle)`.
- `farc_inspect_json(handle, &json_out)` + `farc_free_string(json_out)` — versioned JSON metadata (`schema_version: 1`).
- `farc_extract(handle, output_dir, &options, callback, user_data)` — streams versioned JSON progress events; returning non-zero from `callback` cancels extraction promptly.
- `farc_last_error()` — thread-local error message string.
