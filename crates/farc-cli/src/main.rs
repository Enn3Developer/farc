use std::collections::HashSet;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use clap::{Parser, Subcommand, ValueEnum};
use farc_cls::{
    WorkerOptions, discover_plugins, parse_arc_ini, register_external_codecs,
    register_native_cls_plugins,
};
use farc_core::{
    CRC32_POLY_IEEE, CodecKind, CodecRegistry, Crc32Mode, ExtractOptions, FarcError, MethodChain,
    OpenOptions, OverwriteMode, ProgressEvent, SCHEMA_VERSION, SrepCodec, discover_volumes,
    apply_installer_patches, extract_archive, open_archive_with_options,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliOverwriteMode {
    Always,
    Skip,
    Newer,
    Error,
}

impl From<CliOverwriteMode> for OverwriteMode {
    fn from(m: CliOverwriteMode) -> Self {
        match m {
            CliOverwriteMode::Always => OverwriteMode::Always,
            CliOverwriteMode::Skip => OverwriteMode::Skip,
            CliOverwriteMode::Newer => OverwriteMode::Newer,
            CliOverwriteMode::Error => OverwriteMode::Error,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "farc",
    version,
    about = "Blazingly fast, headless, cross-platform FreeArc (.arc) unpacker"
)]
struct Cli {
    /// Emit machine-readable JSON output to stdout (versioned with schema_version: 1).
    #[arg(long, global = true)]
    json: bool,

    /// Emit NDJSON progress events to stdout (versioned with schema_version: 1).
    #[arg(long, global = true)]
    json_events: bool,

    /// Directory containing external CLS plugins (cls-*.dll / cls-*.so / cls-*_x64.exe).
    #[arg(long, env = "FARC_PLUGIN_DIR", global = true)]
    plugin_dir: Option<PathBuf>,

    /// Path to a FreeArc arc.ini defining [External compressor:*] workers.
    #[arg(long, env = "FARC_ARC_INI", global = true)]
    arc_ini: Option<PathBuf>,

    /// Wine/Proton binary used on Linux/macOS to run Windows .exe external workers.
    #[arg(long, env = "FARC_WINE_BIN", default_value = "wine", global = true)]
    wine_bin: PathBuf,

    /// Prefer external arc.ini workers over native Rust codecs (default: keep native Rust codecs).
    #[arg(long, global = true)]
    prefer_external: bool,

    /// Skip CRC-32 validation on archive control blocks.
    #[arg(long, global = true)]
    ignore_crc: bool,

    /// Force a specific reflected CRC-32 polynomial in hex (e.g. 0x0895171b).
    #[arg(long, global = true)]
    crc_poly: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect a FreeArc (.arc / .bin) archive footer, control blocks, and solid data blocks.
    Inspect {
        /// Path to the .arc / .bin archive file.
        archive: PathBuf,
    },

    /// List all files and directories contained in a FreeArc (.arc / .bin) archive.
    List {
        /// Path to the .arc / .bin archive file.
        archive: PathBuf,

        /// Maximum number of entries to print (0 = unlimited).
        #[arg(short = 'n', long, default_value_t = 0)]
        limit: usize,
    },

    /// Parse and validate a FreeArc method chain string (e.g. "xtool+srep:m3f+lolz:dtb1").
    ParseChain {
        /// Method chain string as stored in FreeArc headers.
        chain: String,
    },

    /// List built-in native codecs and discovered external CLS plugins.
    Codecs,

    /// Extract one or more FreeArc archives (supports multi-volume sets and headless mode).
    Extract {
        /// Path(s) to .arc / .bin archive file(s) (e.g. fg-01.bin or fg-*.bin).
        #[arg(required = true)]
        archives: Vec<PathBuf>,

        /// Automatically discover and extract sequential sibling volumes (e.g. fg-01.bin -> fg-01..fg-04.bin).
        #[arg(short = 'V', long = "auto-volumes")]
        auto_volumes: bool,

        /// Destination output directory.
        #[arg(short = 'o', long = "output")]
        output: PathBuf,

        /// Maximum worker threads (defaults to available logical CPU cores).
        #[arg(short = 't', long = "threads")]
        threads: Option<usize>,

        /// Soft RAM budget in MiB for deduplication/decoding stages (e.g. SREP).
        #[arg(long = "ram-limit-mb")]
        ram_limit_mb: Option<u64>,

        /// Verify CRC-32 checksums during extraction.
        #[arg(long, default_value_t = true)]
        verify_crc: bool,

        /// Only extract paths matching these glob patterns (repeatable, e.g. --filter "*.dll").
        #[arg(long = "filter")]
        filter: Vec<String>,

        /// Exclude paths matching these glob patterns (repeatable, e.g. --exclude "*.bik").
        #[arg(long = "exclude")]
        exclude: Vec<String>,

        /// Skip writing files that already exist on disk with the expected size.
        #[arg(long)]
        skip_existing: bool,

        /// Overwrite policy for existing files on disk (always, skip, newer, error).
        #[arg(long, value_enum, default_value_t = CliOverwriteMode::Always)]
        overwrite: CliOverwriteMode,

        /// Do not restore file modification timestamps (mtime) from archive metadata.
        #[arg(long = "no-preserve-mtime")]
        no_preserve_mtime: bool,

        /// Inspect and plan the extraction pipeline without writing files.
        #[arg(long)]
        dry_run: bool,

        /// Maximum number of volumes extracted concurrently. Default: as many as the available
        /// memory allows (estimated from each volume's largest solid block).
        #[arg(short = 'j', long = "jobs")]
        jobs: Option<usize>,

        /// Do not run binary-patch post-processing (patch files and the nested archives they build).
        #[arg(long = "no-postprocess")]
        no_postprocess: bool,
    },
}

/// Memory the extractor may plan for when running volumes concurrently: 60% of the currently
/// available RAM (Linux `MemAvailable`); unknown platforms get `0`, i.e. one volume at a time.
fn memory_budget_bytes() -> u64 {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemAvailable:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map(|kb| kb * 1024 / 10 * 6)
        .unwrap_or(0)
}

fn emit_event(event: &ProgressEvent, json_events: bool) {
    if json_events && let Ok(line) = serde_json::to_string(&event.versioned()) {
        println!("{line}");
    }
}

fn format_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.2} MiB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Standardized headless exit codes for external launchers and scripts:
/// - `0`: success
/// - `1`: I/O or general runtime error
/// - `3`: corrupted archive or CRC-32 mismatch
/// - `4`: unsupported or missing codec
/// - `130`: cancelled by SIGINT / SIGTERM
fn exit_code_for_error(err: &(dyn std::error::Error + 'static)) -> ExitCode {
    if let Some(farc_err) = err.downcast_ref::<FarcError>() {
        return match farc_err.root_cause() {
            FarcError::CrcMismatch { .. }
            | FarcError::CorruptedBlock { .. }
            | FarcError::InvalidSignature
            | FarcError::FooterNotFound
            | FarcError::UnexpectedEof(_)
            | FarcError::NeedMoreTailBytes { .. } => ExitCode::from(3),
            FarcError::UnsupportedCodec(_) | FarcError::InvalidMethodChain { .. } => {
                ExitCode::from(4)
            }
            FarcError::Cancelled => ExitCode::from(130),
            FarcError::Io(_) => ExitCode::from(1),
            FarcError::Stage { .. } => unreachable!("root_cause() unwraps Stage"),
        };
    }
    ExitCode::FAILURE
}

fn expand_volume_list(inputs: Vec<PathBuf>, auto_volumes: bool) -> Vec<PathBuf> {
    if !auto_volumes {
        return inputs;
    }
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::new();
    for path in inputs {
        for vol in discover_volumes(&path) {
            let key = std::fs::canonicalize(&vol).unwrap_or_else(|_| vol.clone());
            if seen.insert(key) {
                out.push(vol);
            }
        }
    }
    out
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr)
        .init();

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            exit_code_for_error(err.as_ref())
        }
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    {
        let flag = Arc::clone(&cancel_flag);
        let _ = ctrlc::set_handler(move || {
            flag.store(true, Ordering::SeqCst);
        });
    }

    let mut registry = CodecRegistry::with_builtins();

    // Auto-load native in-process CLS shared libraries (`cls-*.so`/`dylib`/`dll`) if present.
    if let Some(ref dir) = cli.plugin_dir {
        register_native_cls_plugins(&mut registry, dir, cli.prefer_external);
    }

    // Auto-load external codecs from --arc-ini or <plugin-dir>/arc.ini if present.
    let ini_path = cli.arc_ini.clone().or_else(|| {
        cli.plugin_dir
            .as_ref()
            .map(|d| d.join("arc.ini"))
            .filter(|p| p.is_file())
    });

    if let Some(ref path) = ini_path {
        let content = std::fs::read_to_string(path)?;
        let configs = parse_arc_ini(&content)?;
        let base_dir = cli
            .plugin_dir
            .clone()
            .or_else(|| path.parent().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("."));
        let worker_opts = WorkerOptions {
            base_dir,
            wine_bin: cli.wine_bin.clone(),
            cancel: Some(Arc::clone(&cancel_flag)),
        };
        register_external_codecs(&mut registry, configs, &worker_opts, cli.prefer_external);
    }
    let crc_mode = if cli.ignore_crc {
        Crc32Mode::Disabled
    } else if let Some(ref poly_str) = cli.crc_poly {
        let cleaned = poly_str.trim().trim_start_matches("0x").trim_start_matches("0X");
        let poly = u32::from_str_radix(cleaned, 16)?;
        Crc32Mode::Poly(poly)
    } else {
        Crc32Mode::Auto
    };
    let open_opts = OpenOptions { crc_mode };

    match cli.command {
        Commands::Inspect { archive } => {
            let file = File::open(&archive)?;
            let mut reader = BufReader::with_capacity(256 * 1024, file);
            let meta = open_archive_with_options(&mut reader, &registry, open_opts)?;

            if cli.json {
                let mut val = serde_json::to_value(&meta)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("schema_version".to_string(), serde_json::json!(SCHEMA_VERSION));
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                let ratio = if meta.total_orig_size > 0 {
                    (meta.total_comp_size as f64 / meta.total_orig_size as f64) * 100.0
                } else {
                    0.0
                };
                println!("Archive:      {}", archive.display());
                println!("Size:         {}", format_bytes(meta.archive_size));
                if meta.sfx_size > 0 {
                    println!("SFX stub:     {}", format_bytes(meta.sfx_size));
                }
                match meta.crc_poly {
                    Some(p) if p == CRC32_POLY_IEEE => println!("CRC-32 poly:  {p:#010x} (IEEE 802.3)"),
                    Some(p) => println!("CRC-32 poly:  {p:#010x} (custom repack)"),
                    None => println!("CRC-32 poly:  disabled"),
                }
                println!("Locked:       {}", meta.locked);
                println!("Files:        {}", meta.total_files);
                println!(
                    "Uncompressed: {} -> Compressed: {} ({:.2}%)",
                    format_bytes(meta.total_orig_size),
                    format_bytes(meta.total_comp_size),
                    ratio
                );
                println!("Control blocks ({}):", meta.control_blocks.len());
                for b in &meta.control_blocks {
                    println!(
                        "  - {:?} @ {:#x} | {} -> {} | {}",
                        b.block_type,
                        b.offset,
                        format_bytes(b.comp_size),
                        format_bytes(b.orig_size),
                        b.compressor
                    );
                }
                println!("Solid data blocks ({}):", meta.data_blocks.len());
                for b in &meta.data_blocks {
                    println!(
                        "  - #{:<3} @ {:#x} | {} files | {} -> {} | {}",
                        b.index,
                        b.offset,
                        b.file_count,
                        format_bytes(b.comp_size),
                        format_bytes(b.total_orig_size),
                        b.compressor
                    );
                }
            }
        }

        Commands::List { archive, limit } => {
            let file = File::open(&archive)?;
            let mut reader = BufReader::with_capacity(256 * 1024, file);
            let meta = open_archive_with_options(&mut reader, &registry, open_opts)?;

            let entries = if limit > 0 && limit < meta.files.len() {
                &meta.files[..limit]
            } else {
                &meta.files[..]
            };

            if cli.json {
                let payload = serde_json::json!({
                    "schema_version": SCHEMA_VERSION,
                    "archive": archive,
                    "total_files": meta.files.len(),
                    "entries": entries,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                for f in entries {
                    let kind = if f.is_dir { "D" } else { "F" };
                    println!(
                        "{kind} {:>12}  {:08x}  blk#{:<3}  {}",
                        f.size, f.crc32, f.data_block_index, f.path
                    );
                }
                if limit > 0 && limit < meta.files.len() {
                    println!("... ({} more entries omitted)", meta.files.len() - limit);
                }
            }
        }

        Commands::ParseChain { chain } => {
            let parsed = MethodChain::parse(&chain)?;
            if cli.json {
                let mut val = serde_json::to_value(&parsed)?;
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("schema_version".to_string(), serde_json::json!(SCHEMA_VERSION));
                }
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("Compression order:   {parsed}");
                let decomp: Vec<String> = parsed
                    .decompression_order()
                    .map(ToString::to_string)
                    .collect();
                println!("Decompression order: {}", decomp.join(" -> "));
            }
        }

        Commands::Codecs => {
            let mut codecs = registry.list();
            if let Some(ref dir) = cli.plugin_dir {
                codecs.extend(discover_plugins(dir)?);
            }

            if cli.json {
                let payload = serde_json::json!({
                    "schema_version": SCHEMA_VERSION,
                    "codecs": codecs,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                for codec in &codecs {
                    println!(
                        "{:<12} [{:?}] {} (available: {})",
                        codec.name, codec.kind, codec.description, codec.available
                    );
                }
            }
        }

        Commands::Extract {
            archives,
            auto_volumes,
            output,
            threads,
            ram_limit_mb,
            verify_crc,
            filter,
            exclude,
            skip_existing,
            overwrite,
            no_preserve_mtime,
            dry_run,
            jobs,
            no_postprocess,
        } => {
            let volumes = expand_volume_list(archives, auto_volumes);
            let worker_threads = threads.unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
            });

            if let Some(limit_mb) = ram_limit_mb {
                let is_native_srep = registry
                    .get("srep")
                    .map(|c| c.info().kind == CodecKind::Native)
                    .unwrap_or(true);
                if is_native_srep {
                    registry.register(std::sync::Arc::new(SrepCodec::with_ram_limit_mb(Some(
                        limit_mb,
                    ))));
                }
            }

            if dry_run {
                let mut vol_plans = Vec::with_capacity(volumes.len());
                let mut total_files = 0usize;
                let mut total_orig_size = 0u64;
                for archive in &volumes {
                    let file = File::open(archive)?;
                    let mut reader = BufReader::with_capacity(256 * 1024, file);
                    let meta = open_archive_with_options(&mut reader, &registry, open_opts)?;
                    emit_event(
                        &ProgressEvent::ArchiveOpened {
                            path: archive.display().to_string(),
                            archive_size: meta.archive_size,
                            block_count: meta.data_blocks.len(),
                        },
                        cli.json_events,
                    );
                    total_files += meta.total_files;
                    total_orig_size += meta.total_orig_size;
                    if !cli.json && !cli.json_events {
                        println!(
                            "Dry run OK: {} -> {} ({} files, {} solid blocks, {} threads, verify_crc={})",
                            archive.display(),
                            output.display(),
                            meta.total_files,
                            meta.data_blocks.len(),
                            worker_threads,
                            verify_crc
                        );
                    }
                    vol_plans.push(serde_json::json!({
                        "archive": archive,
                        "data_blocks": meta.data_blocks,
                        "total_files": meta.total_files,
                        "total_orig_size": meta.total_orig_size,
                    }));
                }
                if cli.json {
                    let plan = serde_json::json!({
                        "schema_version": SCHEMA_VERSION,
                        "archive": volumes.first(),
                        "volumes": vol_plans,
                        "output": output,
                        "threads": worker_threads,
                        "ram_limit_mb": ram_limit_mb,
                        "verify_crc": verify_crc,
                        "dry_run": true,
                        "total_files": total_files,
                        "total_orig_size": total_orig_size,
                    });
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                }
                return Ok(());
            }

            let extract_opts = ExtractOptions {
                output_dir: output.clone(),
                threads: worker_threads,
                ram_limit_mb,
                verify_crc: verify_crc && !cli.ignore_crc,
                include_globs: filter,
                exclude_globs: exclude,
                skip_existing,
                overwrite: overwrite.into(),
                preserve_mtime: !no_preserve_mtime,
                cancel: Some(Arc::clone(&cancel_flag)),
            };

            let overall_start = Instant::now();
            let mut total_files_extracted = 0usize;
            let mut total_files_skipped = 0usize;
            let mut total_dirs_created = 0usize;
            let mut total_bytes_written = 0u64;
            let mut volume_summaries = Vec::with_capacity(volumes.len());
            let mut patch_files: Vec<PathBuf> = Vec::new();

            // Volumes are independent archives: extract them concurrently, admitting a volume
            // only while the sum of the running volumes' largest solid blocks fits in the
            // memory budget (a volume that is too big on its own runs alone).
            let mut metas = Vec::with_capacity(volumes.len());
            for archive in &volumes {
                let mut reader = BufReader::with_capacity(256 * 1024, File::open(archive)?);
                metas.push(open_archive_with_options(&mut reader, &registry, open_opts)?);
            }
            let estimates: Vec<u64> = metas
                .iter()
                .map(|m| m.data_blocks.iter().map(|b| b.total_orig_size).max().unwrap_or(0).max(64 << 20))
                .collect();
            let max_jobs = jobs.unwrap_or(volumes.len()).max(1);
            let budget = if jobs.is_some() { u64::MAX } else { memory_budget_bytes() };
            let gate = std::sync::Mutex::new((0usize, 0u64)); // (running, reserved bytes)
            let gate_cv = std::sync::Condvar::new();
            let json_events = cli.json_events;
            let results: Vec<farc_core::Result<farc_core::ExtractReport>> = std::thread::scope(|scope| {
                let handles: Vec<_> = volumes
                    .iter()
                    .zip(&metas)
                    .zip(&estimates)
                    .map(|((archive, meta), &est)| {
                        let (gate, gate_cv, registry, extract_opts, cancel) =
                            (&gate, &gate_cv, &registry, &extract_opts, &cancel_flag);
                        scope.spawn(move || {
                            {
                                let mut g = gate.lock().unwrap();
                                while g.0 > 0 && (g.0 >= max_jobs || g.1.saturating_add(est) > budget) {
                                    g = gate_cv.wait(g).unwrap();
                                }
                                g.0 += 1;
                                g.1 = g.1.saturating_add(est);
                            }
                            let res = (|| {
                                if cancel.load(Ordering::SeqCst) {
                                    return Err(FarcError::Cancelled);
                                }
                                let mut reader = BufReader::with_capacity(256 * 1024, File::open(archive)?);
                                emit_event(
                                    &ProgressEvent::ArchiveOpened {
                                        path: archive.display().to_string(),
                                        archive_size: meta.archive_size,
                                        block_count: meta.data_blocks.len(),
                                    },
                                    json_events,
                                );
                                extract_archive(&mut reader, meta, registry, extract_opts, |ev| {
                                    emit_event(&ev, json_events);
                                })
                            })();
                            if res.is_err() {
                                // Stop the other volumes promptly; the first real error wins.
                                cancel.store(true, Ordering::SeqCst);
                            }
                            let mut g = gate.lock().unwrap();
                            g.0 -= 1;
                            g.1 = g.1.saturating_sub(est);
                            gate_cv.notify_all();
                            res
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().expect("volume thread panicked")).collect()
            });

            if let Some(err) = results
                .iter()
                .filter_map(|r| r.as_ref().err())
                .find(|e| !matches!(e, FarcError::Cancelled))
                .or_else(|| results.iter().find_map(|r| r.as_ref().err()))
            {
                emit_event(&ProgressEvent::Failed { error: err.to_string() }, cli.json_events);
                return Err(err.to_string().into());
            }
            for (archive, report) in volumes.iter().zip(results.into_iter().map(Result::unwrap)) {
                patch_files.extend(report.patch_files.iter().cloned());
                total_files_extracted += report.files_extracted;
                total_files_skipped += report.files_skipped;
                total_dirs_created += report.dirs_created;
                total_bytes_written += report.total_bytes_written;
                volume_summaries.push(serde_json::json!({
                    "archive": archive,
                    "files_extracted": report.files_extracted,
                    "files_skipped": report.files_skipped,
                    "dirs_created": report.dirs_created,
                    "total_bytes_written": report.total_bytes_written,
                    "elapsed_ms": report.elapsed_ms,
                }));
                if !cli.json && !cli.json_events && volumes.len() > 1 {
                    println!(
                        "[{}] Extracted {} files ({} skipped, {} dirs, {}) in {} ms",
                        archive.display(),
                        report.files_extracted,
                        report.files_skipped,
                        report.dirs_created,
                        format_bytes(report.total_bytes_written),
                        report.elapsed_ms,
                    );
                }
            }

            if !no_postprocess && !patch_files.is_empty() {
                let json_events = cli.json_events;
                let post = apply_installer_patches(&registry, &extract_opts, &patch_files, |ev| {
                    emit_event(&ev, json_events);
                });
                match post {
                    Ok(post) => {
                        if let Some(nested) = &post.nested {
                            total_files_extracted += nested.files_extracted;
                            total_files_skipped += nested.files_skipped;
                            total_dirs_created += nested.dirs_created;
                            total_bytes_written += nested.total_bytes_written;
                        }
                        if !cli.json && !cli.json_events {
                            for diff in &post.patches_applied {
                                println!("[post] applied patch {}", diff.display());
                            }
                            for diff in &post.patches_skipped {
                                println!("[post] warning: patch {} left unapplied (its base file was not extracted)", diff.display());
                            }
                        }
                    }
                    Err(err) => {
                        emit_event(
                            &ProgressEvent::Failed {
                                error: err.to_string(),
                            },
                            cli.json_events,
                        );
                        return Err(err.into());
                    }
                }
            }

            let total_elapsed_ms = overall_start.elapsed().as_millis() as u64;
            if cli.json {
                let summary = serde_json::json!({
                    "schema_version": SCHEMA_VERSION,
                    "archive": volumes.first(),
                    "volumes": volume_summaries,
                    "output": output,
                    "files_extracted": total_files_extracted,
                    "files_skipped": total_files_skipped,
                    "dirs_created": total_dirs_created,
                    "total_bytes_written": total_bytes_written,
                    "elapsed_ms": total_elapsed_ms,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else if !cli.json_events {
                let mb_s = if total_elapsed_ms > 0 {
                    (total_bytes_written as f64 / (1024.0 * 1024.0))
                        / (total_elapsed_ms as f64 / 1000.0)
                } else {
                    0.0
                };
                println!(
                    "Extracted {} files ({} skipped, {} dirs, {}) in {} ms ({:.1} MiB/s) -> {}",
                    total_files_extracted,
                    total_files_skipped,
                    total_dirs_created,
                    format_bytes(total_bytes_written),
                    total_elapsed_ms,
                    mb_s,
                    output.display()
                );
            }
        }
    }

    Ok(())
}
