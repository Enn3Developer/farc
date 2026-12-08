//! Native in-process host for FreeArc **CLS (Compression Library Standard)** plugins
//! (`cls-*.dll` on Windows, `cls-*.so` on Linux, `cls-*.dylib` on macOS) via `libloading`.
//!
//! Implements the standard `ClsMain(int op, CLS_CALLBACK callback, void* instance)` C ABI
//! defined in FreeArc's `cls.h`, eliminating child-process spawn overhead for native plugins.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use farc_core::{CodecDecoder, CodecInfo, CodecKind, FarcError, Result as CoreResult};
use libloading::Library;

// Standard FreeArc CLS operation codes (`cls.h`)
const CLS_DECOMPRESS: c_int = 2;

// Standard FreeArc CLS callback operation codes (`cls.h`)
const CLS_FULL_READ: c_int = 1;
const CLS_FULL_WRITE: c_int = 2;
const CLS_PARTIAL_READ: c_int = 3;
const CLS_PARTIAL_WRITE: c_int = 4;
const CLS_MALLOC: c_int = 5;
const CLS_FREE: c_int = 6;
const CLS_GET_PARAMSTR: c_int = 7;
const CLS_SET_PARAMSTR: c_int = 8;
const CLS_THREADS: c_int = 9;
const CLS_MEMORY: c_int = 10;

// Standard FreeArc CLS return codes (`cls.h`)
const CLS_OK: c_int = 0;
const CLS_ERROR_NOT_IMPLEMENTED: c_int = -2;
const CLS_ERROR_READ: c_int = -4;
const CLS_ERROR_WRITE: c_int = -5;

type ClsCallback = unsafe extern "C" fn(
    instance: *mut c_void,
    op: c_int,
    ptr: *mut c_void,
    n: c_int,
) -> c_int;

type ClsMainFn =
    unsafe extern "C" fn(op: c_int, callback: ClsCallback, instance: *mut c_void) -> c_int;

struct ClsInstance<'a> {
    input: &'a mut dyn Read,
    output: &'a mut dyn Write,
    params: String,
    written: u64,
    threads: c_int,
    memory_mb: c_int,
    last_error: Option<String>,
}

unsafe extern "C" fn cls_callback(
    instance: *mut c_void,
    op: c_int,
    ptr: *mut c_void,
    n: c_int,
) -> c_int {
    if instance.is_null() {
        return CLS_ERROR_NOT_IMPLEMENTED;
    }
    let ctx = unsafe { &mut *(instance as *mut ClsInstance<'_>) };

    match op {
        CLS_FULL_READ => {
            if n <= 0 || ptr.is_null() {
                return 0;
            }
            let buf = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, n as usize) };
            let mut total = 0usize;
            while total < buf.len() {
                match ctx.input.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(got) => total += got,
                    Err(e) => {
                        ctx.last_error = Some(format!("CLS read error: {e}"));
                        return CLS_ERROR_READ;
                    }
                }
            }
            total as c_int
        }
        CLS_PARTIAL_READ => {
            if n <= 0 || ptr.is_null() {
                return 0;
            }
            let buf = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, n as usize) };
            match ctx.input.read(buf) {
                Ok(got) => got as c_int,
                Err(e) => {
                    ctx.last_error = Some(format!("CLS partial read error: {e}"));
                    CLS_ERROR_READ
                }
            }
        }
        CLS_FULL_WRITE | CLS_PARTIAL_WRITE => {
            if n <= 0 || ptr.is_null() {
                return 0;
            }
            let buf = unsafe { std::slice::from_raw_parts(ptr as *const u8, n as usize) };
            match ctx.output.write_all(buf) {
                Ok(()) => {
                    ctx.written += n as u64;
                    n
                }
                Err(e) => {
                    ctx.last_error = Some(format!("CLS write error: {e}"));
                    CLS_ERROR_WRITE
                }
            }
        }
        CLS_GET_PARAMSTR => {
            if ptr.is_null() || n <= 0 {
                return CLS_ERROR_NOT_IMPLEMENTED;
            }
            let bytes = ctx.params.as_bytes();
            let copy_len = bytes.len().min((n as usize).saturating_sub(1));
            let dst = unsafe { std::slice::from_raw_parts_mut(ptr as *mut u8, n as usize) };
            dst[..copy_len].copy_from_slice(&bytes[..copy_len]);
            dst[copy_len] = 0;
            CLS_OK
        }
        CLS_SET_PARAMSTR => {
            if !ptr.is_null() {
                if let Ok(s) = unsafe { CStr::from_ptr(ptr as *const c_char) }.to_str() {
                    ctx.params = s.to_string();
                }
            }
            CLS_OK
        }
        CLS_THREADS => ctx.threads,
        CLS_MEMORY => ctx.memory_mb,
        CLS_MALLOC | CLS_FREE => CLS_ERROR_NOT_IMPLEMENTED,
        _ => CLS_ERROR_NOT_IMPLEMENTED,
    }
}

/// Native in-process CLS dynamic library codec (`cls-*.so` / `cls-*.dylib` / `cls-*.dll`).
pub struct NativeClsCodec {
    name: String,
    path: PathBuf,
    _lib: Arc<Library>,
    cls_main: ClsMainFn,
}

// SAFETY: `Library` holds an OS dynamic library handle and `cls_main` is a stateless C function
// pointer invoked with a stack-local `ClsInstance` per decode call.
unsafe impl Send for NativeClsCodec {}
unsafe impl Sync for NativeClsCodec {}

impl NativeClsCodec {
    /// Load a native CLS shared library and resolve its `ClsMain` symbol.
    pub fn load(path: &Path, codec_name: String) -> CoreResult<Self> {
        let lib = unsafe { Library::new(path) }.map_err(|e| FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("failed to load native CLS library {}: {e}", path.display()),
        })?;

        let cls_main: ClsMainFn = unsafe {
            let sym: libloading::Symbol<'_, ClsMainFn> =
                lib.get(b"ClsMain\0").map_err(|e| FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("CLS library {} missing ClsMain symbol: {e}", path.display()),
                })?;
            *sym
        };

        Ok(Self {
            name: codec_name,
            path: path.to_path_buf(),
            _lib: Arc::new(lib),
            cls_main,
        })
    }
}

impl CodecDecoder for NativeClsCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: self.name.clone(),
            kind: CodecKind::ExternalCls,
            description: format!("Native in-process CLS plugin ({})", self.path.display()),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        _orig_size: Option<u64>,
    ) -> CoreResult<u64> {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get() as c_int)
            .unwrap_or(1);

        let mut instance = ClsInstance {
            input,
            output,
            params: params.join(":"),
            written: 0,
            threads,
            memory_mb: 512,
            last_error: None,
        };

        let rc = unsafe {
            (self.cls_main)(
                CLS_DECOMPRESS,
                cls_callback,
                (&mut instance as *mut ClsInstance<'_>) as *mut c_void,
            )
        };

        if rc != CLS_OK {
            let detail = instance
                .last_error
                .unwrap_or_else(|| format!("ClsMain returned error code {rc}"));
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("native CLS codec '{}' failed: {detail}", self.name),
            });
        }

        Ok(instance.written)
    }
}

/// Returns the native shared-library extension for the current target OS (`so`, `dylib`, or `dll`).
pub fn native_cls_extension() -> &'static str {
    if cfg!(target_os = "windows") {
        "dll"
    } else if cfg!(target_os = "macos") {
        "dylib"
    } else {
        "so"
    }
}
