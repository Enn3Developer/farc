//! Rebuild an installer patch result: `ogg → fsb5` base, then apply an `HDIFF13&` diff.
//!
//! `cargo run --release -p farc-core --example fsb5_hdiff -- <base> <diff> <out>`
//!
//! If `<base>` is an Ogg chain it is converted to FSB5 first; `FSB5_ONLY=1` writes the
//! converted base to `<out>` instead of applying the diff.

use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::time::Instant;

use farc_core::codecs::fsb5::{looks_like_ogg, ogg_to_fsb5};
use farc_core::codecs::hdiff::apply_hdiff;

fn main() -> farc_core::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: fsb5_hdiff <base> <diff> <out>");
        std::process::exit(2);
    }
    let t = Instant::now();
    let mut base = std::fs::read(&args[1])?;
    if looks_like_ogg(&base) {
        base = ogg_to_fsb5(&base)?;
        eprintln!("ogg→fsb5: {} bytes in {:?}", base.len(), t.elapsed());
    }
    let mut out = BufWriter::with_capacity(4 << 20, File::create(&args[3])?);
    if std::env::var_os("FSB5_ONLY").is_some() {
        out.write_all(&base)?;
    } else {
        let t = Instant::now();
        let mut diff = BufReader::with_capacity(4 << 20, File::open(&args[2])?);
        let n = apply_hdiff(&base, &mut diff, &mut out)?;
        eprintln!("hdiff: {n} bytes in {:?}", t.elapsed());
    }
    out.flush()?;
    Ok(())
}
