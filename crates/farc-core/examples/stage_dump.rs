//! Dump the intermediate stream of a solid block after running only its first decode stages.
//!
//! `cargo run --release -p farc-core --example stage_dump -- <archive> <block> <stages> <out>`
//!
//! `<stages>` is how many codecs (in decompression order) to run; `0` dumps the raw block.
//! Example: for `mpzz+srep`, `1` runs only `srep` and writes the `mpzz` input.

use std::fs::File;
use std::io::{BufWriter, Cursor, Read, Seek, SeekFrom, Write};

use farc_core::{CodecRegistry, open_archive};

fn main() -> farc_core::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!("usage: stage_dump <archive> <block> <stages> <out>");
        std::process::exit(2);
    }
    let block: usize = args[2].parse().expect("block index");
    let stages: usize = args[3].parse().expect("stage count");
    let registry = CodecRegistry::with_builtins();
    let mut file = File::open(&args[1])?;
    let meta = open_archive(&mut file, &registry)?;
    let info = &meta.data_blocks[block];
    let mut buf = vec![0u8; info.comp_size as usize];
    file.seek(SeekFrom::Start(info.offset))?;
    file.read_exact(&mut buf)?;
    let chain: Vec<_> = info.compressor.decompression_order().collect();
    for spec in chain.iter().take(stages) {
        let codec = registry.get(&spec.name)?;
        let mut out = Vec::new();
        let t = std::time::Instant::now();
        codec.decode(&mut Cursor::new(&buf), &mut out, &spec.params, None)?;
        eprintln!("{}: {} -> {} bytes in {:?}", spec.name, buf.len(), out.len(), t.elapsed());
        buf = out;
    }
    let mut w = BufWriter::new(File::create(&args[4])?);
    w.write_all(&buf)?;
    w.flush()?;
    Ok(())
}
