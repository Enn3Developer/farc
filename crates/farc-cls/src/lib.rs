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

    /// Resolve the worker program named in `unpackcmd` against `base_dir`.
    ///
    /// `arc.ini` files are written for Windows: paths use `\` separators (`xt\xtool.exe`) and
    /// rely on case-insensitive lookup. On Unix both are handled here, so the resolved path is an
    /// existing absolute file and the worker does not depend on farc's current directory.
    fn resolve_program(&self, raw_prog: &str) -> CoreResult<(PathBuf, WorkerRuntime)> {
        let is_exe_name = |p: &Path| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        };

        let found = resolve_in_dir(&self.options.base_dir, raw_prog).or_else(|| {
            resolve_in_dir(&self.options.base_dir, &format!("{raw_prog}.exe"))
        });

        let prog_path = match found {
            Some(p) => p,
            // A `.exe` worker must ship with the repack: there is no PATH lookup under Wine.
            None if cfg!(not(windows)) && is_exe_name(Path::new(&normalize_separators(raw_prog))) => {
                return Err(FarcError::UnsupportedCodec(format!(
                    "{}: worker '{raw_prog}' not found in plugin dir '{}'",
                    self.config.name,
                    self.options.base_dir.display()
                )));
            }
            // Plain command name (e.g. `cat`, `srep`): let the OS search PATH.
            None => PathBuf::from(normalize_separators(raw_prog)),
        };

        let runtime = if cfg!(windows) || !is_exe_name(&prog_path) {
            WorkerRuntime::Native
        } else {
            WorkerRuntime::Wine
        };

        Ok((prog_path, runtime))
    }

    fn build_command(&self, prog_path: &Path, runtime: WorkerRuntime, args: &[String]) -> Command {
        let mut cmd = match runtime {
            WorkerRuntime::Native => Command::new(prog_path),
            WorkerRuntime::Wine => {
                let mut cmd = Command::new(&self.options.wine_bin);
                cmd.env("WINEDEBUG", "-all");
                cmd.arg(prog_path);
                cmd
            }
        };
        cmd.args(args);
        // Workers resolve sidecar files (DLLs, configs, sub-tools) relative to their own folder.
        cmd.current_dir(&self.options.base_dir);
        // Own process group, so `kill_worker` also reaches helpers a wrapper may have spawned.
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        tracing::debug!(
            codec = %self.config.name,
            ?runtime,
            program = %prog_path.display(),
            ?args,
            cwd = %self.options.base_dir.display(),
            "spawning external worker"
        );
        cmd
    }

    fn worker_failed(&self, status: std::process::ExitStatus, stderr: &[u8]) -> FarcError {
        let tail = stderr_tail(stderr);
        tracing::debug!(codec = %self.config.name, %status, stderr = %tail, "external worker failed");
        FarcError::CorruptedBlock {
            offset: 0,
            reason: if tail.is_empty() {
                format!("external codec '{}' exited with {status} (no stderr output)", self.config.name)
            } else {
                format!("external codec '{}' exited with {status}: {tail}", self.config.name)
            },
        }
    }
}

/// Forcefully stop a worker and everything in its process group (Unix), so no orphan keeps
/// running or keeps farc's pipes open.
fn kill_worker(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        if let Ok(pgid) = i32::try_from(child.id()) {
            // SAFETY: plain syscall; a negative pid targets the worker's own process group,
            // created by `process_group(0)` at spawn time.
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

// ---------------------------------------------------------------------------------------------
// Worker pipe I/O that does not rely on EOF.
//
// A pipe only reports EOF once *every* process holding the other end has closed it. Wine breaks
// that assumption: the first Wine worker starts `wineserver`, which inherits the worker's stdio
// and keeps those pipe ends open for as long as any Wine process runs (e.g. the next `xt3` stage).
// Waiting for EOF there hangs forever, so the worker is considered finished once it has *exited*
// and its pipes are drained. Writes to stdin are non-blocking for the same reason.
// ---------------------------------------------------------------------------------------------

/// Poll interval while waiting on worker pipes.
const PIPE_POLL_MS: i32 = 50;
/// Upper bound of buffered worker stderr (only the tail is ever reported).
const STDERR_KEEP: usize = 64 * 1024;

#[cfg(unix)]
trait PipeFd: std::os::fd::AsRawFd {}
#[cfg(unix)]
impl<T: std::os::fd::AsRawFd> PipeFd for T {}
#[cfg(not(unix))]
trait PipeFd {}
#[cfg(not(unix))]
impl<T> PipeFd for T {}

/// Wait up to [`PIPE_POLL_MS`] for `events` on `fd`; `true` when ready (including HUP/ERR).
#[cfg(unix)]
fn poll_pipe(fd: &impl std::os::fd::AsRawFd, events: libc::c_short) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        // SAFETY: one valid pollfd for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, PIPE_POLL_MS) };
        if rc >= 0 {
            return Ok(rc > 0);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Read the next chunk of worker output. `Ok(0)` means the stream is complete: either real EOF,
/// or the worker has exited and nothing is left queued in the pipe.
fn read_worker_pipe<R: Read + PipeFd>(
    pipe: &mut R,
    buf: &mut [u8],
    exited: &AtomicBool,
) -> io::Result<usize> {
    loop {
        #[cfg(unix)]
        {
            // Sample the flag *before* polling: whatever the worker wrote before exiting is
            // already queued, so "exited, then empty poll" really means the stream is done.
            let gone = exited.load(Ordering::Acquire);
            if !poll_pipe(pipe, libc::POLLIN)? {
                if gone {
                    return Ok(0);
                }
                continue;
            }
        }
        #[cfg(not(unix))]
        let _ = exited;
        match pipe.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            res => return res,
        }
    }
}

/// Write `data` to the worker's stdin. Returns `Ok(false)` when the worker is gone and will
/// never read again (exited or closed stdin); the caller then stops feeding it.
fn write_worker_pipe<W: Write + PipeFd>(
    pipe: &mut W,
    data: &[u8],
    exited: &AtomicBool,
) -> io::Result<bool> {
    let mut off = 0;
    while off < data.len() {
        match pipe.write(&data[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if exited.load(Ordering::Acquire) {
                    return Ok(false);
                }
                #[cfg(unix)]
                poll_pipe(pipe, libc::POLLOUT)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Make the worker's stdin non-blocking so a full pipe never parks the feeding thread.
#[cfg(unix)]
fn set_nonblocking(fd: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    // SAFETY: fcntl on a pipe fd we own.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Collect worker stderr until it is complete, keeping only the last [`STDERR_KEEP`] bytes.
fn collect_worker_stderr<R: Read + PipeFd>(mut pipe: R, exited: &AtomicBool) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    while let Ok(n) = read_worker_pipe(&mut pipe, &mut buf, exited) {
        if n == 0 {
            break;
        }
        kept.extend_from_slice(&buf[..n]);
        if kept.len() > STDERR_KEEP {
            kept.drain(..kept.len() - STDERR_KEEP);
        }
    }
    kept
}

/// Record whether the worker has exited (non-blocking).
fn note_worker_exit(child: &mut std::process::Child, exited: &AtomicBool) {
    if !exited.load(Ordering::Relaxed) && matches!(child.try_wait(), Ok(Some(_))) {
        exited.store(true, Ordering::Release);
    }
}

/// Convert Windows `\` separators from `arc.ini` to the host separator.
fn normalize_separators(raw: &str) -> String {
    if cfg!(windows) {
        raw.to_string()
    } else {
        raw.replace('\\', "/")
    }
}

/// Find `rel` (an `arc.ini`-style relative path) inside `dir`, matching each path component
/// case-insensitively like Windows does. Returns an absolute path to an existing file.
fn resolve_in_dir(dir: &Path, rel: &str) -> Option<PathBuf> {
    let rel = normalize_separators(rel);
    let rel_path = Path::new(&rel);
    if rel_path.is_absolute() {
        return rel_path.is_file().then(|| rel_path.to_path_buf());
    }

    let exact = dir.join(rel_path);
    let found = if exact.is_file() {
        exact
    } else {
        let mut cur = dir.to_path_buf();
        for comp in rel_path.components() {
            let std::path::Component::Normal(name) = comp else {
                return None;
            };
            let direct = cur.join(name);
            if direct.exists() {
                cur = direct;
                continue;
            }
            let wanted = name.to_str()?.to_ascii_lowercase();
            let hit = fs::read_dir(&cur).ok()?.flatten().find(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.to_ascii_lowercase() == wanted)
            })?;
            cur = hit.path();
        }
        if !cur.is_file() {
            return None;
        }
        cur
    };
    // `absolute`, not `canonicalize`: keep symlinked worker names as written.
    Some(std::path::absolute(&found).unwrap_or(found))
}

/// Last few KiB of a worker's stderr, decoded lossily (Wine workers often emit CP-1252 text).
fn stderr_tail(stderr: &[u8]) -> String {
    const MAX_TAIL: usize = 4096;
    let start = stderr.len().saturating_sub(MAX_TAIL);
    let text = String::from_utf8_lossy(&stderr[start..]);
    let text = text.trim();
    if start > 0 {
        format!("...{text}")
    } else {
        text.to_string()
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

        let (prog_path, runtime) = self.resolve_program(&raw_tokens[0])?;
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
            let child_stderr = child.stderr.take().unwrap();
            #[cfg(unix)]
            set_nonblocking(&child_stdin)?;
            // Set once the worker process has exited; pipe I/O then stops waiting for EOF.
            let exited = AtomicBool::new(false);

            let written_res: CoreResult<u64> = std::thread::scope(|scope| {
                let exited = &exited;
                // Drain stderr in background so the worker never blocks on a full stderr pipe.
                let stderr_handle = scope.spawn(move || collect_worker_stderr(child_stderr, exited));

                // `input`/`output` are not `Send`, so the current thread pumps them while two
                // helper threads move bytes into the worker's stdin and out of its stdout.
                let (in_tx, in_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(8);
                let stdin_handle = scope.spawn(move || -> io::Result<()> {
                    while let Ok(chunk) = in_rx.recv() {
                        if !write_worker_pipe(&mut child_stdin, &chunk, exited)? {
                            break;
                        }
                    }
                    drop(child_stdin);
                    Ok(())
                });

                let (out_tx, out_rx) = std::sync::mpsc::sync_channel::<io::Result<Vec<u8>>>(16);
                let stdout_handle = scope.spawn(move || {
                    let mut buf = vec![0u8; 256 * 1024];
                    loop {
                        match read_worker_pipe(&mut child_stdout, &mut buf, exited) {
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

                // Pump input -> worker stdin and worker stdout -> output. Every early exit (cancel,
                // downstream closed, upstream read error) goes through the single exit point below,
                // which kills the worker *before* the scope joins the pump threads: a worker that
                // stopped reading (Wine ignores EPIPE and sleeps) would otherwise block forever.
                let child_ref = &mut child;
                let pump = || -> CoreResult<u64> {
                    let in_tx = in_tx;
                    let out_rx = out_rx;
                    let child = child_ref;
                    let mut in_buf = vec![0u8; 256 * 1024];
                    let mut total_written = 0u64;
                    let mut pending_in: Option<Vec<u8>> = None;
                    let mut input_eof = false;

                    while !input_eof || pending_in.is_some() {
                        if is_cancelled(&self.options.cancel) {
                            return Err(FarcError::Cancelled);
                        }
                        note_worker_exit(child, exited);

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
                                    // Wait briefly for output so we never busy-spin or deadlock.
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
                                // Worker stopped reading stdin (exited): stop feeding, collect status.
                                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => break,
                            }
                        }
                    }
                    drop(in_tx);

                    loop {
                        if is_cancelled(&self.options.cancel) {
                            return Err(FarcError::Cancelled);
                        }
                        note_worker_exit(child, exited);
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
                    Ok(total_written)
                };
                let pump_res = pump();

                if let Err(ref e) = pump_res {
                    tracing::debug!(codec = %self.config.name, error = %e, "killing external worker after pipeline error");
                    kill_worker(&mut child);
                }
                // Reap first, then flag the exit so the pipe threads stop waiting for an EOF that
                // a surviving `wineserver` may never deliver.
                let status = child.wait();
                exited.store(true, Ordering::Release);
                let _ = stdin_handle.join();
                let _ = stdout_handle.join();
                let stderr_bytes = stderr_handle.join().unwrap_or_default();
                let total_written = pump_res?;
                let status = status?;
                if !status.success() {
                    return Err(self.worker_failed(status, &stderr_bytes));
                }
                tracing::debug!(codec = %self.config.name, bytes_out = total_written, "external worker finished");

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
            // stdout is not consumed in temp-file mode: piping it would block a chatty worker.
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());

            let mut child = cmd.spawn().map_err(|e| FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "failed to execute external codec '{}' ({}): {e}",
                    self.config.name,
                    prog_path.display()
                ),
            })?;

            let child_stderr = child.stderr.take().unwrap();
            let exited = Arc::new(AtomicBool::new(false));
            let stderr_thread = {
                let exited = Arc::clone(&exited);
                std::thread::spawn(move || collect_worker_stderr(child_stderr, &exited))
            };

            let status = loop {
                if is_cancelled(&self.options.cancel) {
                    kill_worker(&mut child);
                    let _ = child.wait();
                    exited.store(true, Ordering::Release);
                    let _ = stderr_thread.join();
                    return Err(FarcError::Cancelled);
                }
                match child.try_wait() {
                    Ok(Some(st)) => break st,
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                    Err(e) => {
                        kill_worker(&mut child);
                        let _ = child.wait();
                        exited.store(true, Ordering::Release);
                        let _ = stderr_thread.join();
                        return Err(e.into());
                    }
                }
            };
            exited.store(true, Ordering::Release);

            let err_bytes = stderr_thread.join().unwrap_or_default();
            if !status.success() {
                return Err(self.worker_failed(status, &err_bytes));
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
    fn temp_plugin_dir(tag: &str) -> TempDirGuard {
        TempDirGuard::create(&format!("test_{tag}")).unwrap()
    }

    #[cfg(unix)]
    fn codec_from_ini(ini: &str, base_dir: &Path) -> Arc<dyn CodecDecoder> {
        let configs = parse_arc_ini(ini).unwrap();
        let name = configs.keys().next().unwrap().clone();
        let mut registry = CodecRegistry::with_builtins();
        let opts = WorkerOptions {
            base_dir: base_dir.to_path_buf(),
            ..WorkerOptions::default()
        };
        register_external_codecs(&mut registry, configs, &opts, false);
        registry.get(&name).unwrap()
    }

    /// `arc.ini` written for Windows: `\` separators, different letter case, and a worker that
    /// needs its own folder as cwd. Must work regardless of farc's current directory.
    #[cfg(unix)]
    #[test]
    fn resolves_windows_style_worker_path_and_runs_in_plugin_dir() {
        let dir = temp_plugin_dir("winpath");
        fs::create_dir_all(dir.path().join("xt")).unwrap();
        // Symlink to /bin/sh instead of writing an executable: writing+exec'ing a fresh file
        // races with fork() in parallel tests (ETXTBSY).
        std::os::unix::fs::symlink("/bin/sh", dir.path().join("xt/tool.sh")).unwrap();
        fs::write(dir.path().join("marker"), b"").unwrap();

        // Fails unless cwd is the plugin dir (where `marker` lives), like xtool loading its DLLs.
        let ini = "[External compressor:xtest]\n\
                   unpackcmd = XT\\Tool.sh -c \"[ -f marker ] || exit 7; cat\" <stdin> <stdout>\n";
        let codec = codec_from_ini(ini, dir.path());

        let payload = b"routed through a backslash, case-mismatched worker path";
        let mut output = Vec::new();
        let written = codec
            .decode(&mut Cursor::new(payload.as_slice()), &mut output, &[], None)
            .unwrap();
        assert_eq!(written, payload.len() as u64);
        assert_eq!(output, payload);

        let resolved = resolve_in_dir(dir.path(), "XT\\Tool.sh").unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.is_file());
        // On case-insensitive filesystems (e.g. macOS APFS), `dir.join("XT/Tool.sh").is_file()`
        // succeeds directly and preserves the requested casing, so compare case-insensitively.
        assert!(
            resolved
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with("xt/tool.sh"),
            "unexpected resolved path: {}",
            resolved.display()
        );
    }

    #[cfg(unix)]
    #[test]
    fn missing_exe_worker_is_reported_before_spawning() {
        let dir = temp_plugin_dir("missing");
        let ini = "[External compressor:xt_ext]\nunpackcmd = xt\\xtool.exe d - - <stdin> <stdout>\n";
        let codec = codec_from_ini(ini, dir.path());

        let err = codec
            .decode(&mut Cursor::new(&b"data"[..]), &mut Vec::new(), &[], None)
            .unwrap_err();
        assert!(matches!(err, FarcError::UnsupportedCodec(_)), "{err:?}");
        let msg = err.to_string();
        assert!(msg.contains("xt\\xtool.exe") && msg.contains("not found"), "{msg}");
    }

    #[cfg(unix)]
    #[test]
    fn failing_streaming_worker_reports_exit_code_and_stderr() {
        let dir = temp_plugin_dir("failing");
        let ini = "[External compressor:boom]\n\
                   unpackcmd = sh -c \"echo 'cannot open input' >&2; exit 53\" <stdin> <stdout>\n";
        let codec = codec_from_ini(ini, dir.path());

        let big = vec![0u8; 4 * 1024 * 1024]; // larger than a pipe buffer: exercises BrokenPipe
        let err = codec
            .decode(&mut Cursor::new(big.as_slice()), &mut Vec::new(), &[], None)
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("'boom'") && msg.contains("53"), "{msg}");
        assert!(msg.contains("cannot open input"), "{msg}");
    }

    /// Regression: downstream stage fails while the worker has stopped reading but is still
    /// alive (xtool under Wine sleeps instead of dying on EPIPE). farc used to return from the
    /// pump without killing the worker and then block forever joining the stdin thread.
    #[cfg(unix)]
    #[test]
    fn downstream_failure_kills_stalled_worker_instead_of_hanging() {
        struct ClosedDownstream;
        impl Write for ClosedDownstream {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "downstream stage closed"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let dir = temp_plugin_dir("stalled");
        // Copies a little, then lingers in a grandchild without reading stdin or exiting.
        let ini = "[External compressor:stall]\n\
                   unpackcmd = sh -c \"head -c 1000; sleep 1000\" <stdin> <stdout>\n";
        let codec = codec_from_ini(ini, dir.path());

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let big = vec![7u8; 8 * 1024 * 1024];
            let res = codec.decode(&mut Cursor::new(big.as_slice()), &mut ClosedDownstream, &[], None);
            let _ = tx.send(res.map_err(|e| e.to_string()));
        });

        let res = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("external codec hung after downstream failure (worker not killed)");
        let msg = res.unwrap_err();
        assert!(msg.contains("downstream stage closed"), "{msg}");
    }

    /// Regression: the first Wine worker starts `wineserver`, which inherits the worker's stdio
    /// and keeps the pipes open after the worker exits. farc waited for an EOF that never came
    /// (observed on fg-01: `xt` finished, `xt3azp` then starved forever). A detached lingering
    /// grandchild reproduces it without Wine.
    #[cfg(unix)]
    #[test]
    fn worker_exit_completes_stream_even_if_a_survivor_holds_stdio() {
        let dir = temp_plugin_dir("survivor");
        let ini = "[External compressor:linger]\n\
                   unpackcmd = sh -c \"head -c 100; setsid sleep 5 & exit 0\" <stdin> <stdout>\n";
        let codec = codec_from_ini(ini, dir.path());

        let started = std::time::Instant::now();
        let input = vec![b'z'; 1024 * 1024];
        let mut output = Vec::new();
        let written = codec
            .decode(&mut Cursor::new(input.as_slice()), &mut output, &[], None)
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(written, 100);
        assert_eq!(output, vec![b'z'; 100]);
        assert!(elapsed < std::time::Duration::from_secs(3), "waited for survivor EOF: {elapsed:?}");
    }

    #[cfg(unix)]
    #[test]
    fn tempfile_worker_exit_completes_even_if_a_survivor_holds_stderr() {
        let dir = temp_plugin_dir("survivor_tmp");
        let ini = "[External compressor:lingertmp]\n\
                   unpackcmd = sh -c \"cp $$arcpackedfile$$.tmp $$arcdatafile$$.tmp; setsid sleep 5 & exit 0\"\n";
        let codec = codec_from_ini(ini, dir.path());

        let started = std::time::Instant::now();
        let payload = b"temp-file worker whose helper outlives it";
        let mut output = Vec::new();
        codec
            .decode(&mut Cursor::new(payload.as_slice()), &mut output, &[], None)
            .unwrap();
        assert_eq!(output, payload);
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn stderr_tail_is_lossy_and_bounded() {
        assert_eq!(stderr_tail(b"  plain error \n"), "plain error");
        // CP-1252 bytes from Wine must not wipe out the message.
        assert!(stderr_tail(b"Fehler: Datei \xe4ffnen").contains("Fehler: Datei"));
        let huge = vec![b'x'; 10_000];
        let tail = stderr_tail(&huge);
        assert!(tail.starts_with("...") && tail.len() <= 4096 + 3);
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
