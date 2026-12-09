//! Optional C ABI (`libfarc`) exposing `farc-core` to C, C++, Python, C#, Go, and Zig callers.

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use farc_core::{
    ArchiveMetadata, CodecRegistry, ExtractOptions, FarcError, OpenOptions, OverwriteMode,
    SCHEMA_VERSION, SrepCodec, extract_archive, open_archive_with_options,
};

pub const FARC_OK: i32 = 0;
pub const FARC_ERR_IO: i32 = 1;
pub const FARC_ERR_INVALID_ARG: i32 = 2;
pub const FARC_ERR_CORRUPT: i32 = 3;
pub const FARC_ERR_UNSUPPORTED_CODEC: i32 = 4;
pub const FARC_ERR_CANCELLED: i32 = 130;

pub const FARC_OVERWRITE_ALWAYS: i32 = 0;
pub const FARC_OVERWRITE_SKIP: i32 = 1;
pub const FARC_OVERWRITE_NEWER: i32 = 2;
pub const FARC_OVERWRITE_ERROR: i32 = 3;

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_last_error(msg: impl Into<String>) {
    let s = msg.into().replace('\0', " ");
    let cs = CString::new(s).unwrap_or_else(|_| CString::new("unknown error").unwrap());
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(cs));
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = None);
}

fn map_error(err: &FarcError) -> i32 {
    set_last_error(err.to_string());
    match err.root_cause() {
        FarcError::CrcMismatch { .. }
        | FarcError::CorruptedBlock { .. }
        | FarcError::InvalidSignature
        | FarcError::FooterNotFound
        | FarcError::UnexpectedEof(_)
        | FarcError::NeedMoreTailBytes { .. } => FARC_ERR_CORRUPT,
        FarcError::UnsupportedCodec(_) | FarcError::InvalidMethodChain { .. } => {
            FARC_ERR_UNSUPPORTED_CODEC
        }
        FarcError::Cancelled => FARC_ERR_CANCELLED,
        FarcError::Io(_) => FARC_ERR_IO,
        FarcError::Stage { .. } => unreachable!("root_cause unwraps Stage"),
    }
}

/// Opaque archive handle exposed to C callers.
pub struct FarcArchive {
    path: PathBuf,
    meta: ArchiveMetadata,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FarcExtractOptions {
    pub threads: u32,
    pub ram_limit_mb: u64,
    pub verify_crc: i32,
    pub preserve_mtime: i32,
    pub overwrite_mode: i32,
}

pub type FarcProgressCallback = Option<unsafe extern "C" fn(*const c_char, *mut c_void) -> i32>;

#[unsafe(no_mangle)]
pub extern "C" fn farc_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

#[unsafe(no_mangle)]
pub extern "C" fn farc_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| match slot.borrow().as_ref() {
        Some(cs) => cs.as_ptr(),
        None => ptr::null(),
    })
}

/// # Safety
/// `s` must be either null or a pointer previously returned by a `libfarc` function
/// documented to transfer ownership (e.g. `farc_inspect_json`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_free_string(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: pointer was allocated via CString::into_raw in this library.
        unsafe {
            drop(CString::from_raw(s));
        }
    }
}

/// # Safety
/// `archive_path` must be a valid, null-terminated UTF-8 string pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_open(archive_path: *const c_char) -> *mut FarcArchive {
    clear_last_error();
    if archive_path.is_null() {
        set_last_error("archive_path is null");
        return ptr::null_mut();
    }
    let path_str = match unsafe { CStr::from_ptr(archive_path) }.to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("archive_path is not valid UTF-8");
            return ptr::null_mut();
        }
    };
    let path = PathBuf::from(path_str);
    let file = match File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(e.to_string());
            return ptr::null_mut();
        }
    };
    let mut reader = BufReader::with_capacity(256 * 1024, file);
    let registry = CodecRegistry::with_builtins();
    match open_archive_with_options(&mut reader, &registry, OpenOptions::default()) {
        Ok(meta) => Box::into_raw(Box::new(FarcArchive { path, meta })),
        Err(e) => {
            let _ = map_error(&e);
            ptr::null_mut()
        }
    }
}

/// # Safety
/// `archive` must be null or a pointer returned by `farc_open` not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_close(archive: *mut FarcArchive) {
    if !archive.is_null() {
        unsafe {
            drop(Box::from_raw(archive));
        }
    }
}

/// # Safety
/// `archive` must be null or a valid pointer returned by `farc_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_file_count(archive: *const FarcArchive) -> usize {
    if archive.is_null() {
        return 0;
    }
    unsafe { (*archive).meta.total_files }
}

/// # Safety
/// `archive` must be null or a valid pointer returned by `farc_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_total_orig_size(archive: *const FarcArchive) -> u64 {
    if archive.is_null() {
        return 0;
    }
    unsafe { (*archive).meta.total_orig_size }
}

/// # Safety
/// `archive` must be null or a valid pointer returned by `farc_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_block_count(archive: *const FarcArchive) -> usize {
    if archive.is_null() {
        return 0;
    }
    unsafe { (*archive).meta.data_blocks.len() }
}

/// # Safety
/// `archive` must be a valid handle from `farc_open`; `out_json` must be a valid non-null pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_inspect_json(
    archive: *const FarcArchive,
    out_json: *mut *mut c_char,
) -> i32 {
    clear_last_error();
    if archive.is_null() || out_json.is_null() {
        set_last_error("null pointer argument");
        return FARC_ERR_INVALID_ARG;
    }
    let meta = unsafe { &(*archive).meta };
    let mut val = match serde_json::to_value(meta) {
        Ok(v) => v,
        Err(e) => {
            set_last_error(e.to_string());
            return FARC_ERR_IO;
        }
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert("schema_version".to_string(), serde_json::json!(SCHEMA_VERSION));
    }
    let json = match serde_json::to_string(&val) {
        Ok(s) => s,
        Err(e) => {
            set_last_error(e.to_string());
            return FARC_ERR_IO;
        }
    };
    match CString::new(json) {
        Ok(cs) => {
            unsafe {
                *out_json = cs.into_raw();
            }
            FARC_OK
        }
        Err(e) => {
            set_last_error(e.to_string());
            FARC_ERR_IO
        }
    }
}

/// # Safety
/// `archive` must be a valid handle from `farc_open`; `output_dir` must be a valid UTF-8 C string;
/// `options` may be null; `on_event` (if non-null) must be safe to call on the calling thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn farc_extract(
    archive: *mut FarcArchive,
    output_dir: *const c_char,
    options: *const FarcExtractOptions,
    on_event: FarcProgressCallback,
    user_data: *mut c_void,
) -> i32 {
    clear_last_error();
    if archive.is_null() || output_dir.is_null() {
        set_last_error("null pointer argument");
        return FARC_ERR_INVALID_ARG;
    }
    let out_str = match unsafe { CStr::from_ptr(output_dir) }.to_str() {
        Ok(s) => s,
        Err(_) => {
            set_last_error("output_dir is not valid UTF-8");
            return FARC_ERR_INVALID_ARG;
        }
    };
    let arch = unsafe { &*archive };

    let mut registry = CodecRegistry::with_builtins();
    let cancel = Arc::new(AtomicBool::new(false));

    let mut opts = ExtractOptions {
        output_dir: PathBuf::from(out_str),
        threads: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
        cancel: Some(Arc::clone(&cancel)),
        ..Default::default()
    };

    if !options.is_null() {
        let c_opts = unsafe { *options };
        if c_opts.threads > 0 {
            opts.threads = c_opts.threads as usize;
        }
        if c_opts.ram_limit_mb > 0 {
            opts.ram_limit_mb = Some(c_opts.ram_limit_mb);
            registry.register(Arc::new(SrepCodec::with_ram_limit_mb(Some(
                c_opts.ram_limit_mb,
            ))));
        }
        opts.verify_crc = c_opts.verify_crc != 0;
        opts.preserve_mtime = c_opts.preserve_mtime != 0;
        opts.overwrite = match c_opts.overwrite_mode {
            FARC_OVERWRITE_ALWAYS => OverwriteMode::Always,
            FARC_OVERWRITE_SKIP => OverwriteMode::Skip,
            FARC_OVERWRITE_NEWER => OverwriteMode::Newer,
            FARC_OVERWRITE_ERROR => OverwriteMode::Error,
            other => {
                set_last_error(format!("invalid overwrite_mode: {other}"));
                return FARC_ERR_INVALID_ARG;
            }
        };
    }

    let file = match File::open(&arch.path) {
        Ok(f) => f,
        Err(e) => {
            set_last_error(e.to_string());
            return FARC_ERR_IO;
        }
    };
    let mut reader = BufReader::with_capacity(256 * 1024, file);

    let res = extract_archive(&mut reader, &arch.meta, &registry, &opts, |ev| {
        if let Some(cb) = on_event
            && let Ok(line) = serde_json::to_string(&ev.versioned())
            && let Ok(cs) = CString::new(line)
        {
            let stop = unsafe { cb(cs.as_ptr(), user_data) };
            if stop != 0 {
                cancel.store(true, Ordering::SeqCst);
            }
        }
    });

    match res {
        Ok(_) => FARC_OK,
        Err(e) => map_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicUsize;

    fn write_freearc_int(out: &mut Vec<u8>, value: u64) {
        if value < (1 << 7) {
            out.push((value << 1) as u8);
        } else if value < (1 << 14) {
            let v = ((value << 2) | 1) as u16;
            out.extend_from_slice(&v.to_le_bytes());
        } else {
            out.push(0xFF);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    fn build_minimal_arc(payload: &[u8]) -> Vec<u8> {
        let mut archive = Vec::new();
        archive.extend_from_slice(&farc_core::ARC_MAGIC);
        archive.extend_from_slice(&[0x00, 0x00, 0x06, 0x07]);
        let data_offset = archive.len() as u64;
        archive.extend_from_slice(payload);
        let comp_size = payload.len() as u64;

        let dir_offset = archive.len() as u64;
        let mut dir_buf = Vec::new();
        write_freearc_int(&mut dir_buf, 1);
        write_freearc_int(&mut dir_buf, 1);
        dir_buf.extend_from_slice(b"storing\0");
        write_freearc_int(&mut dir_buf, dir_offset - data_offset);
        write_freearc_int(&mut dir_buf, comp_size);
        write_freearc_int(&mut dir_buf, 1);
        dir_buf.extend_from_slice(b"\0");
        dir_buf.extend_from_slice(b"hello.txt\0");
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, payload.len() as u64);
        dir_buf.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        dir_buf.push(0);
        dir_buf.extend_from_slice(&farc_core::compute_crc32(payload).to_le_bytes());
        let dir_crc = farc_core::compute_crc32(&dir_buf);
        archive.extend_from_slice(&dir_buf);

        let footer_offset = archive.len() as u64;
        let mut footer_buf = Vec::new();
        write_freearc_int(&mut footer_buf, 1);
        write_freearc_int(&mut footer_buf, 3);
        footer_buf.extend_from_slice(b"storing\0");
        write_freearc_int(&mut footer_buf, footer_offset - dir_offset);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        footer_buf.extend_from_slice(&dir_crc.to_le_bytes());
        footer_buf.push(0);
        write_freearc_int(&mut footer_buf, 0);
        let footer_crc = farc_core::compute_crc32(&footer_buf);
        archive.extend_from_slice(&footer_buf);

        let mut descr = Vec::new();
        descr.extend_from_slice(&farc_core::ARC_MAGIC);
        write_freearc_int(&mut descr, 4);
        descr.extend_from_slice(b"storing\0");
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        descr.extend_from_slice(&footer_crc.to_le_bytes());
        let descr_crc = farc_core::compute_crc32(&descr);
        descr.extend_from_slice(&descr_crc.to_le_bytes());
        archive.extend_from_slice(&descr);
        archive
    }

    unsafe extern "C" fn count_events(event_json: *const c_char, user_data: *mut c_void) -> i32 {
        let s = unsafe { CStr::from_ptr(event_json) }.to_str().unwrap();
        assert!(s.contains("\"schema_version\":1"));
        let counter = unsafe { &*(user_data as *const AtomicUsize) };
        counter.fetch_add(1, Ordering::Relaxed);
        0
    }

    #[test]
    fn c_abi_open_inspect_extract_roundtrip() {
        let dir = std::env::temp_dir().join(format!("farc_c_abi_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let arc_path = dir.join("test.arc");
        let out_dir = dir.join("out");
        let payload = b"hello from libfarc C ABI!";
        fs::write(&arc_path, build_minimal_arc(payload)).unwrap();

        let c_arc = CString::new(arc_path.to_str().unwrap()).unwrap();
        let c_out = CString::new(out_dir.to_str().unwrap()).unwrap();

        unsafe {
            assert!(!farc_version().is_null());
            let handle = farc_open(c_arc.as_ptr());
            assert!(!handle.is_null(), "farc_open failed");
            assert_eq!(farc_file_count(handle), 1);
            assert_eq!(farc_block_count(handle), 1);
            assert_eq!(farc_total_orig_size(handle), payload.len() as u64);

            let mut json_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(farc_inspect_json(handle, &mut json_ptr), FARC_OK);
            assert!(!json_ptr.is_null());
            let json_str = CStr::from_ptr(json_ptr).to_str().unwrap();
            assert!(json_str.contains("\"schema_version\":1"));
            farc_free_string(json_ptr);

            let counter = AtomicUsize::new(0);
            let opts = FarcExtractOptions {
                threads: 1,
                ram_limit_mb: 0,
                verify_crc: 1,
                preserve_mtime: 1,
                overwrite_mode: FARC_OVERWRITE_ALWAYS,
            };
            let rc = farc_extract(
                handle,
                c_out.as_ptr(),
                &opts,
                Some(count_events),
                (&counter as *const AtomicUsize).cast_mut().cast::<c_void>(),
            );
            assert_eq!(rc, FARC_OK);
            assert!(counter.load(Ordering::Relaxed) >= 2);
            assert_eq!(fs::read(out_dir.join("hello.txt")).unwrap(), payload);

            farc_close(handle);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
