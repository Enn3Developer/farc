#![no_main]
use std::io::Cursor;
use libfuzzer_sys::fuzz_target;
use farc_core::CodecRegistry;

fuzz_target!(|data: &[u8]| {
    let reg = CodecRegistry::with_builtins();
    if let Ok(decoder) = reg.get("xtool") {
        let mut sink = std::io::sink();
        let _ = decoder.decode(&mut Cursor::new(data), &mut sink, &[], Some(64 * 1024));
    }
});
