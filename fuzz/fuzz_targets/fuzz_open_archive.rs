#![no_main]
use std::io::Cursor;
use libfuzzer_sys::fuzz_target;
use farc_core::{CodecRegistry, open_archive, open_archive_from_tail};

fuzz_target!(|data: &[u8]| {
    let reg = CodecRegistry::with_builtins();
    let _ = open_archive(&mut Cursor::new(data), &reg);
    let _ = open_archive_from_tail(data, data.len() as u64, &reg);
});
