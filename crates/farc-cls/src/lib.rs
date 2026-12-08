//! Cross-platform FreeArc CLS (Compressor Library Standard) & external worker bridge.
//!
//! Repack archives frequently rely on external codecs (`cls-lolz`, `cls-xtool`, `rzs`, `rzw`,
//! `dispack070`, etc.) configured via `arc.ini` or standalone worker binaries. This crate
//! isolates plugin discovery, `arc.ini` parsing, and platform-specific worker execution
//! (native on Windows/Unix, transparent Wine/Proton bridge for `.exe` workers on Linux/macOS)
//! so `farc-core` stays pure, portable Rust.

pub mod cls_host;
pub use cls_host::{NativeClsCodec, native_cls_extension};

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use farc_core::{CodecDecoder, CodecInfo, CodecKind, CodecRegistry, FarcError, Result as CoreResult};
use serde::{Deserialize, Serialize};
use thiserror::Error;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ClsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid arc.ini syntax at line {line}: {reason}")]
    InvalidConfig { line: usize, reason: String },
}

/// Execution mode for external repack workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerRuntime {
    /// Native OS binary or shared library.
    Native,
    /// Windows `.exe` worker invoked via Wine or Proton on Linux/macOS.
    Wine,
}

/// Parsed `[External compressor:<name>]` entry from a FreeArc `arc.ini`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCodecConfig {
    pub name: String,
    pub unpack_cmd: Option<String>,
    pub pack_cmd: Option<String>,
    pub runtime: WorkerRuntime,
    pub binary_path: Option<PathBuf>,
}

/// Configuration for running external worker processes.
#[derive(Debug, Clone)]
pub struct WorkerOptions {
    /// Base directory to resolve relative worker executables from (e.g. `--plugin-dir` or `arc.ini` dir).
    pub base_dir: PathBuf,
    /// Wine/Proton executable path used on Unix when running `.exe` workers (default: `"wine"`).
    pub wine_bin: PathBuf,
    /// Optional cooperative cancellation flag (kills child worker processes cleanly when set).
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for WorkerOptions {
    fn default() -> Self {
        Self {
            base_dir: PathBuf::from("."),
            wine_bin: PathBuf::from("wine"),
            cancel: None,
        }
    }
}

#[inline]
fn is_cancelled(cancel: &Option<Arc<AtomicBool>>) -> bool {
    cancel
        .as_ref()
        .is_some_and(|flag| flag.load(Ordering::Relaxed))
}

/// RAII temporary directory guard ensuring temp files are cleaned up even on errors.
struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> io::Result<Self> {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "farc_{prefix}_{}_{id}",
            std::process::id()
        ));
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Split a FreeArc `unpackcmd` line into tokens respecting simple double-quoted arguments.
fn split_cmd_tokens(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in cmd.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// External CLI worker implementing [`CodecDecoder`].
///
/// Supports both:
/// - **Streaming stdio mode** (`<stdin>` / `<stdout>` in `unpackcmd`, zero temp files)
/// - **Temp-file mode** (`$$arcpackedfile$$.tmp` / `$$arcdatafile$$.tmp` with RAII cleanup)
pub struct ExternalProcessCodec {
    config: ExternalCodecConfig,
    options: WorkerOptions,
}

impl ExternalProcessCodec {
    pub fn new(config: ExternalCodecConfig, options: WorkerOptions) -> Self {
        Self { config, options }
    }

    fn resolve_program(&self, raw_prog: &str) -> (PathBuf, WorkerRuntime) {
        let candidate = self.options.base_dir.join(raw_prog);
        let prog_path = if candidate.is_file() {
            candidate
        } else {
            let exe_candidate = self.options.base_dir.join(format!("{raw_prog}.exe"));
            if exe_candidate.is_file() {
                exe_candidate
            } else {
                PathBuf::from(raw_prog)
            }
        };

        let is_exe = prog_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"));

        let runtime = if cfg!(windows) || !is_exe {
            WorkerRuntime::Native
        } else {
            WorkerRuntime::Wine
        };

        (prog_path, runtime)
    }

    fn build_command(&self, prog_path: &Path, runtime: WorkerRuntime, args: &[String]) -> Command {
        match runtime {
            WorkerRuntime::Native => {
                let mut cmd = Command::new(prog_path);
                cmd.args(args);
                cmd
            }
            WorkerRuntime::Wine => {
                let mut cmd = Command::new(&self.options.wine_bin);
                cmd.env("WINEDEBUG", "-all");
                cmd.arg(prog_path);
                cmd.args(args);
                cmd
            }
        }
    }
}

impl CodecDecoder for ExternalProcessCodec {
    fn info(&self) -> CodecInfo {
        let cmd_desc = self
            .config
            .unpack_cmd
            .as_deref()
            .unwrap_or("<no unpackcmd>");
        CodecInfo {
            name: self.config.name.clone(),
            kind: CodecKind::ExternalProcess,
            description: format!("External arc.ini worker ({cmd_desc})"),
            available: self.config.unpack_cmd.is_some(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        _orig_size: Option<u64>,
    ) -> CoreResult<u64> {
        let unpack_cmd = self
            .config
            .unpack_cmd
            .as_deref()
            .ok_or_else(|| FarcError::UnsupportedCodec(self.config.name.clone()))?;

        let raw_tokens = split_cmd_tokens(unpack_cmd);
        if raw_tokens.is_empty() {
            return Err(FarcError::UnsupportedCodec(self.config.name.clone()));
        }

        let (prog_path, runtime) = self.resolve_program(&raw_tokens[0]);
        let uses_packed_file = unpack_cmd.contains("$$arcpackedfile$$");
        let uses_data_file = unpack_cmd.contains("$$arcdatafile$$");
        let uses_temp_files = uses_packed_file || uses_data_file;

        let option_str = params.join(":");

        if !uses_temp_files {
            // Streaming stdio mode (`<stdin>` / `<stdout>`): zero temp files!
            let args: Vec<String> = raw_tokens[1..]
                .iter()
                .filter(|t| *t != "<stdin>" && *t != "<stdout>")
                .map(|t| {
                    t.replace("{option}", &option_str)
                        .replace("$$arcoption$$", &option_str)
                })
                .filter(|t| !t.is_empty())
                .collect();

            let mut cmd = self.build_command(&prog_path, runtime, &args);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "failed to spawn external codec '{}' ({}): {e}",
                    self.config.name,
                    prog_path.display()
                ),
            })?;

            let mut child_stdin = child.stdin.take().unwrap();
            let mut child_stdout = child.stdout.take().unwrap();
            let mut child_stderr = child.stderr.take().unwrap();

            let written_res: CoreResult<u64> = std::thread::scope(|scope| {
                // Drain stderr in background so worker never deadlocks on stderr pipe.
                let stderr_handle = scope.spawn(move || {
                    let mut err_text = String::new();
                    let _ = child_stderr.read_to_string(&mut err_text);
                    err_text
                });

                // Copy child_stdout -> output on a worker thread? Wait: `output` is not Send,
                // so we copy `input -> child_stdin` on the current thread? No, `input` isn't Send
                // either — buffer in chunks using a background stdout reader thread that returns
                // chunks via channel so both pipes stay concurrently drained with zero deadlock!
                let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(8);
                let stdin_handle = scope.spawn(move || -> io::Result<()> {
                    while let Ok(chunk) = in_rx.recv() {
                        if let Err(e) = child_stdin.write_all(&chunk) {
                            if e.kind() == io::ErrorKind::BrokenPipe {
                                break;
                            }
                            return Err(e);
                        }
                    }
                    drop(child_stdin);
                    Ok(())
                });

                let (out_tx, out_rx) = std::sync::mpsc::sync_channel::<io::Result<Vec<u8>>>(16);
                let stdout_handle = scope.spawn(move || {
                    let mut buf = vec![0u8; 256 * 1024];
                    loop {
                        match child_stdout.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if out_tx.send(Ok(buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                let _ = out_tx.send(Err(e));
                                break;
                            }
                        }
                    }
                });

                let mut in_buf = vec![0u8; 256 * 1024];
                let mut total_written = 0u64;
                let mut pending_in: Option<Vec<u8>> = None;
                let mut input_eof = false;

                while !input_eof || pending_in.is_some() {
                    if is_cancelled(&self.options.cancel) {
                        drop(in_tx);
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdin_handle.join();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(FarcError::Cancelled);
                    }

                    // Always drain any ready output chunks first so stdout never stalls.
                    while let Ok(chunk_res) = out_rx.try_recv() {
                        let chunk = chunk_res?;
                        output.write_all(&chunk)?;
                        total_written += chunk.len() as u64;
                    }

                    if pending_in.is_none() && !input_eof {
                        let n = input.read(&mut in_buf)?;
                        if n == 0 {
                            input_eof = true;
                        } else {
                            pending_in = Some(in_buf[..n].to_vec());
                        }
                    }

                    if let Some(chunk) = pending_in.take() {
                        match in_tx.try_send(chunk) {
                            Ok(()) => {}
                            Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                                pending_in = Some(returned);
                                // Wait briefly for downstream output so we never busy-spin or deadlock.
                                match out_rx.recv_timeout(std::time::Duration::from_millis(2)) {
                                    Ok(chunk_res) => {
                                        let out_chunk = chunk_res?;
                                        output.write_all(&out_chunk)?;
                                        total_written += out_chunk.len() as u64;
                                    }
                                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                                }
                            }
                            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                                break;
                            }
                        }
                    }
                }
                drop(in_tx);

                loop {
                    if is_cancelled(&self.options.cancel) {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdin_handle.join();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(FarcError::Cancelled);
                    }
                    match out_rx.recv_timeout(std::time::Duration::from_millis(50)) {
                        Ok(chunk_res) => {
                            let chunk = chunk_res?;
                            output.write_all(&chunk)?;
                            total_written += chunk.len() as u64;
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }

                let _ = stdin_handle.join();
                let _ = stdout_handle.join();
                let stderr_text = stderr_handle.join().unwrap_or_default();
                let status = child.wait()?;
                if !status.success() {
                    return Err(FarcError::CorruptedBlock {
                        offset: 0,
                        reason: format!(
                            "external codec '{}' exited with {status}: {}",
                            self.config.name,
                            stderr_text.trim()
                        ),
                    });
                }

                Ok(total_written)
            });

            written_res
        } else {
            // Temp-file mode (`$$arcpackedfile$$.tmp` / `$$arcdatafile$$.tmp`).
            let temp_dir = TempDirGuard::create(&self.config.name)?;
            let packed_base = temp_dir.path().join("packed");
            let data_base = temp_dir.path().join("data");
            let packed_file = temp_dir.path().join("packed.tmp");
            let data_file = temp_dir.path().join("data.tmp");

            {
                let f = File::create(&packed_file)?;
                let mut writer = BufWriter::with_capacity(256 * 1024, f);
                io::copy(input, &mut writer)?;
                writer.flush()?;
            }

            let packed_base_str = packed_base.to_string_lossy();
            let data_base_str = data_base.to_string_lossy();

            let args: Vec<String> = raw_tokens[1..]
                .iter()
                .map(|t| {
                    t.replace("$$arcpackedfile$$", &packed_base_str)
                        .replace("$$arcdatafile$$", &data_base_str)
                        .replace("{option}", &option_str)
                        .replace("$$arcoption$$", &option_str)
                })
                .filter(|t| !t.is_empty())
                .collect();

            let mut cmd = self.build_command(&prog_path, runtime, &args);
            cmd.current_dir(&self.options.base_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "failed to execute external codec '{}' ({}): {e}",
                    self.config.name,
                    prog_path.display()
                ),
            })?;

            let mut child_stderr = child.stderr.take().unwrap();
            let stderr_thread = std::thread::spawn(move || {
                let mut err = String::new();
                let _ = child_stderr.read_to_string(&mut err);
                err
            });

            let status = loop {
                if is_cancelled(&self.options.cancel) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stderr_thread.join();
                    return Err(FarcError::Cancelled);
                }
                if let Some(st) = child.try_wait()? {
                    break st;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            };

            let err_msg = stderr_thread.join().unwrap_or_default();
            if !status.success() {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!(
                        "external codec '{}' exited with {status}: {}",
                        self.config.name,
                        err_msg.trim()
                    ),
                });
            }

            let f = File::open(&data_file)?;
            let mut reader = BufReader::with_capacity(256 * 1024, f);
            let total_written = io::copy(&mut reader, output)?;
            Ok(total_written)
        }
    }
}

/// Register all external codecs from a parsed `arc.ini` into a [`CodecRegistry`].
///
/// By default (`override_native = false`), native Rust codecs (`storing`, `lzma`, `delta`, `srep`,
/// `4x4`) are preserved so they run in-process at full speed.
pub fn register_external_codecs(
    registry: &mut CodecRegistry,
    configs: BTreeMap<String, ExternalCodecConfig>,
    options: &WorkerOptions,
    override_native: bool,
) -> usize {
    let mut registered = 0usize;
    for (name, cfg) in configs {
        if !override_native && registry.get(&name).is_ok() {
            continue;
        }
        registry.register(Arc::new(ExternalProcessCodec::new(cfg, options.clone())));
        registered += 1;
    }
    registered
}

/// Discover and load native in-process CLS shared libraries (`cls-*.so` / `cls-*.dylib` / `cls-*.dll`)
/// matching the host OS from `plugin_dir`, registering them into `registry`.
pub fn register_native_cls_plugins(
    registry: &mut CodecRegistry,
    plugin_dir: &Path,
    override_native: bool,
) -> usize {
    let entries = match fs::read_dir(plugin_dir) {
        Ok(e) => e,
        Err(_) => return 0,
    };
    let target_ext = native_cls_extension();
    let mut loaded = 0usize;

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(target_ext));
        if !ext_ok {
            continue;
        }
        let stem = match path.file_stem().and_then(|s| s.to_str()) {
            Some(s) => s,
            None => continue,
        };
        let lower = stem.to_ascii_lowercase();
        let Some(codec_name) = lower.strip_prefix("cls-") else {
            continue;
        };
        if !override_native && registry.get(codec_name).is_ok() {
            continue;
        }
        if let Ok(cls_codec) = NativeClsCodec::load(&path, codec_name.to_string()) {
            registry.register(Arc::new(cls_codec));
            loaded += 1;
        }
    }

    loaded
}

/// Discover CLS plugins (`cls-*.dll`, `cls-*.so`, `cls-*_x64.exe`) inside a directory.
pub fn discover_plugins(dir: &Path) -> std::io::Result<Vec<CodecInfo>> {
    let mut found = Vec::new();
    if !dir.exists() {
        return Ok(found);
    }

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = file_name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("cls-") {
            let codec_name = rest
                .trim_end_matches(".dll")
                .trim_end_matches(".so")
                .trim_end_matches(".dylib")
                .trim_end_matches(".exe")
                .trim_end_matches("_x64")
                .trim_end_matches("_x86");

            if !codec_name.is_empty() {
                found.push(CodecInfo {
                    name: codec_name.to_string(),
                    kind: CodecKind::ExternalCls,
                    description: format!("External CLS plugin ({})", path.display()),
                    available: true,
                });
            }
        }
    }

    found.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(found)
}

/// Parser for FreeArc `arc.ini` `[External compressor:<name1,name2,...>]` sections.
pub fn parse_arc_ini(content: &str) -> Result<BTreeMap<String, ExternalCodecConfig>, ClsError> {
    let mut configs: BTreeMap<String, ExternalCodecConfig> = BTreeMap::new();
    let mut current_keys: Vec<String> = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            let section = &line[1..line.len() - 1];
            let lower_sec = section.to_ascii_lowercase();
            if lower_sec.starts_with("external compressor:") {
                let raw_names = &section["external compressor:".len()..];
                current_keys.clear();
                for alias in raw_names.split(',') {
                    let key = alias.trim().to_ascii_lowercase();
                    if key.is_empty() {
                        continue;
                    }
                    configs.entry(key.clone()).or_insert_with(|| ExternalCodecConfig {
                        name: key.clone(),
                        unpack_cmd: None,
                        pack_cmd: None,
                        runtime: if cfg!(windows) {
                            WorkerRuntime::Native
                        } else {
                            WorkerRuntime::Wine
                        },
                        binary_path: None,
                    });
                    current_keys.push(key);
                }
            } else {
                current_keys.clear();
            }
            continue;
        }

        if !current_keys.is_empty() {
            let Some((k, v)) = line.split_once('=') else {
                return Err(ClsError::InvalidConfig {
                    line: idx + 1,
                    reason: format!("expected key = value, got '{line}'"),
                });
            };
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trimmed = v.trim().to_string();
            for key in &current_keys {
                if let Some(entry) = configs.get_mut(key) {
                    match k_lower.as_str() {
                        "unpackcmd" => entry.unpack_cmd = Some(v_trimmed.clone()),
                        "packcmd" => entry.pack_cmd = Some(v_trimmed.clone()),
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(configs)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_external_compressor_sections_and_aliases() {
        let ini = r#"
; Sample repack arc.ini
[External compressor:srep]
header = 0
unpackcmd = srep -d - - <stdin> <stdout>

[External compressor:rzs,rzw]
unpackcmd = rz.exe e $$arcpackedfile$$.tmp $$arcdatafile$$.tmp
"#;
        let parsed = parse_arc_ini(ini).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed["srep"].unpack_cmd.as_deref(),
            Some("srep -d - - <stdin> <stdout>")
        );
        assert!(parsed.contains_key("rzs"));
        assert!(parsed.contains_key("rzw"));
    }

    #[cfg(unix)]
    #[test]
    fn runs_streaming_stdio_external_worker() {
        let ini = r#"
[External compressor:mockcat]
unpackcmd = cat <stdin> <stdout>
"#;
        let configs = parse_arc_ini(ini).unwrap();
        let mut registry = CodecRegistry::with_builtins();
        let added = register_external_codecs(&mut registry, configs, &WorkerOptions::default(), false);
        assert_eq!(added, 1);

        let codec = registry.get("mockcat").unwrap();
        let payload = b"streaming through external worker with zero temp files!";
        let mut input = Cursor::new(payload.as_slice());
        let mut output = Vec::new();
        let written = codec.decode(&mut input, &mut output, &[], None).unwrap();

        assert_eq!(written, payload.len() as u64);
        assert_eq!(output, payload);
    }

    #[cfg(unix)]
    #[test]
    fn runs_tempfile_external_worker() {
        let ini = r#"
[External compressor:mockcp]
unpackcmd = cp $$arcpackedfile$$.tmp $$arcdatafile$$.tmp
"#;
        let configs = parse_arc_ini(ini).unwrap();
        let mut registry = CodecRegistry::with_builtins();
        register_external_codecs(&mut registry, configs, &WorkerOptions::default(), false);

        let codec = registry.get("mockcp").unwrap();
        let payload = b"tempfile worker roundtrip with automatic RAII cleanup!";
        let mut input = Cursor::new(payload.as_slice());
        let mut output = Vec::new();
        let written = codec.decode(&mut input, &mut output, &[], None).unwrap();

        assert_eq!(written, payload.len() as u64);
        assert_eq!(output, payload);
    }
}
