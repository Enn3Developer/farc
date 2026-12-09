//! Decode a raw codec stream and compare it byte-for-byte against a reference output.
//!
//! `cargo run --release -p farc-core --example stream_check -- <codec> <input> <reference>`
//! (`<codec>` is any registered name, e.g. `xt3azp`). Stops at the first mismatch.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::time::Instant;

use farc_core::CodecRegistry;

struct Compare<R: Read> {
    reference: R,
    offset: u64,
    buf: Vec<u8>,
    started: Instant,
    last_report: Instant,
    /// `FARC_BENCH_LIMIT` (bytes): stop and report once this much output was verified.
    limit: Option<u64>,
}

impl<R: Read> Write for Compare<R> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.resize(data.len(), 0);
        self.reference.read_exact(&mut self.buf)?;
        if self.buf != data {
            let i = self.buf.iter().zip(data).position(|(a, b)| a != b).unwrap();
            let at = self.offset + i as u64;
            eprintln!(
                "MISMATCH at output offset {at} ({at:#x}): got {:02x?} expected {:02x?}",
                &data[i..(i + 16).min(data.len())],
                &self.buf[i..(i + 16).min(data.len())]
            );
            std::process::exit(2);
        }
        self.offset += data.len() as u64;
        if self.limit.is_some_and(|limit| self.offset >= limit) {
            println!(
                "BENCH {:.3} GiB identical in {:.2}s",
                self.offset as f64 / (1u64 << 30) as f64,
                self.started.elapsed().as_secs_f64()
            );
            std::process::exit(0);
        }
        if self.last_report.elapsed().as_secs() >= 10 {
            let s = self.started.elapsed().as_secs_f64();
            eprintln!("  {:.2} GiB ok, {:.1} MiB/s", self.offset as f64 / (1u64 << 30) as f64, self.offset as f64 / 1048576.0 / s);
            self.last_report = Instant::now();
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!("usage: stream_check <codec> <input> <reference>");
        std::process::exit(1);
    }
    let registry = CodecRegistry::with_builtins();
    let codec = registry.get(&args[1]).expect("unknown codec");
    let mut input = BufReader::with_capacity(4 << 20, File::open(&args[2]).unwrap());
    let reference = BufReader::with_capacity(4 << 20, File::open(&args[3]).unwrap());
    let started = Instant::now();
    let limit = std::env::var("FARC_BENCH_LIMIT").ok().and_then(|v| v.parse().ok());
    let mut cmp = Compare { reference, offset: 0, buf: Vec::new(), started, last_report: started, limit };
    let res = codec.decode(&mut input, &mut cmp, &[], None);
    let s = started.elapsed().as_secs_f64();
    match res {
        Ok(n) => {
            let mut rest = [0u8; 1];
            let extra = cmp.reference.read(&mut rest).unwrap_or(0);
            println!(
                "OK {n} bytes identical in {s:.1}s ({:.1} MiB/s){}",
                n as f64 / 1048576.0 / s,
                if extra > 0 { " BUT reference has more data" } else { "" }
            );
        }
        Err(e) => {
            println!("ERROR after {} bytes ({s:.1}s): {e}", cmp.offset);
            std::process::exit(3);
        }
    }
}
