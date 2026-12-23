//! Streams that are restored by *re-compressing* them with Oodle (`doodle*`, XTool `kraken` /
//! `mermaid`).
//!
//! Repackers replace Oodle data by its decompressed form and store only the encoder
//! settings, so unpacking has to reproduce the output of the original Oodle encoder bit by bit.
//! The submodules are a port of the encoder in `oo2core_7_win64.dll` (Oodle 2.7), including the
//! places where it is less than optimal. Settings that no known archive uses are rejected.
//!
//! # `doodle*` container (`oo2rec`)
//! A sequence of chunks, all integers little-endian:
//! * `i32` stream count; negative ends the data;
//! * count 0: `i32` size and that many raw bytes;
//! * otherwise per stream `i8` compression level and `i32` size, then `i64` total size and the
//!   decompressed streams back to back, then `count + 1` raw runs (`i32` size, bytes). The output
//!   is run, stream, run, ..., stream, run.
//!
//! The codec name selects the compressor: `doodle9k` Kraken, `doodle9m` Mermaid, `doodle9s` Selkie.

mod arrays;
mod bits;
mod block;
mod buckets;
mod cost;
mod histogram;
mod huffman;
mod kraken;
mod mermaid;
mod multi;
mod rle;
mod sort;
mod tans;
mod trie;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

/// Number of equal bytes from `a` and `b` on, up to `end` for `a`, which is the larger one.
fn match_len(data: &[u8], a: usize, b: usize, end: usize) -> usize {
    if a >= end {
        return 0;
    }
    let (x, y) = (&data[a..end], &data[b..b + (end - a)]);
    let mut len = 0;
    for (p, q) in x.chunks_exact(8).zip(y.chunks_exact(8)) {
        let word = |s: &[u8]| s.iter().rev().fold(0u64, |v, &b| v << 8 | u64::from(b));
        let difference = word(p) ^ word(q);
        if difference != 0 {
            return len + (difference.trailing_zeros() / 8) as usize;
        }
        len += 8;
    }
    len + x[len..].iter().zip(&y[len..]).take_while(|(p, q)| p == q).count()
}

/// `OodleLZ_Compressor` values used by precompressors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum OodleCompressor {
    Kraken = 8,
    Mermaid = 9,
    Selkie = 11,
    Hydra = 12,
    Leviathan = 13,
}

/// Default of the encoder setting `spaceSpeedTradeoffBytes`.
pub(crate) const DEFAULT_TRADEOFF: i32 = 256;

/// Compress `raw` exactly like the original encoder.
pub(crate) fn compress(
    compressor: OodleCompressor,
    level: i32,
    tradeoff: i32,
    raw: &[u8],
) -> Result<Vec<u8>> {
    let coded = block::compress(compressor, level, tradeoff, raw);
    coded.ok_or_else(|| {
        FarcError::UnsupportedCodec(format!(
            "Oodle {compressor:?} level {level} for {} bytes, tradeoff {tradeoff}",
            raw.len()
        ))
    })
}

/// Names under which [`DoodleCodec`] is registered, by compressor. The names for Selkie
/// (`doodle9s` etc.) are left to external codecs because there is no encoder for it here.
pub(crate) const DOODLE_NAMES: [(OodleCompressor, [&str; 5]); 2] = [
    (OodleCompressor::Kraken, ["doodle9k", "doodle8k", "doodle7k", "doodle6k", "doodle9ka"]),
    (OodleCompressor::Mermaid, ["doodle9m", "doodle8m", "doodle7m", "doodle6m", "doodle9ma"]),
];

/// Data buffered ahead of the writer before reading pauses.
const MAX_INFLIGHT_BYTES: usize = 512 << 20;

pub struct DoodleCodec {
    compressor: OodleCompressor,
}

impl DoodleCodec {
    pub(crate) fn new(compressor: OodleCompressor) -> Self {
        Self { compressor }
    }
}

fn corrupted(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock { offset: 0, reason: format!("doodle: {}", reason.into()) }
}

fn read_i32(input: &mut dyn Read) -> Result<i32> {
    let mut b = [0u8; 4];
    input.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

/// Read exactly `size` bytes without trusting `size` for the allocation.
fn read_bytes(input: &mut dyn Read, size: usize) -> Result<Vec<u8>> {
    let mut data = Vec::with_capacity(size.min(1 << 20));
    input.take(size as u64).read_to_end(&mut data)?;
    if data.len() != size {
        return Err(FarcError::UnexpectedEof("doodle data"));
    }
    Ok(data)
}

fn read_run(input: &mut dyn Read) -> Result<Vec<u8>> {
    let size = usize::try_from(read_i32(input)?).map_err(|_| corrupted("negative run size"))?;
    read_bytes(input, size)
}

/// Output in stream order; restored streams arrive through a channel of their own.
enum Piece {
    Raw(Vec<u8>),
    Stream { size: usize, result: Receiver<Result<Vec<u8>>> },
}

impl Piece {
    fn size(&self) -> usize {
        match self {
            Piece::Raw(data) => data.len(),
            Piece::Stream { size, .. } => *size,
        }
    }
}

struct Job {
    level: i32,
    chunk: Arc<Vec<u8>>,
    range: std::ops::Range<usize>,
    result: SyncSender<Result<Vec<u8>>>,
}

#[derive(Default)]
struct JobQueue {
    /// Pending jobs and whether no more will follow.
    state: Mutex<(VecDeque<Job>, bool)>,
    changed: Condvar,
}

impl JobQueue {
    fn push(&self, job: Job) {
        self.state.lock().unwrap().0.push_back(job);
        self.changed.notify_one();
    }

    fn pop(&self) -> Option<Job> {
        let mut state = self.state.lock().unwrap();
        loop {
            if state.1 {
                return None;
            }
            if let Some(job) = state.0.pop_front() {
                return Some(job);
            }
            state = self.changed.wait(state).unwrap();
        }
    }
}

/// Stops the workers however the decoding loop ends.
struct ShutdownOnDrop<'a>(&'a JobQueue);

impl Drop for ShutdownOnDrop<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.1 = true;
        }
        self.0.changed.notify_all();
    }
}

struct Writer<'a> {
    output: &'a mut dyn Write,
    pending: VecDeque<Piece>,
    inflight: usize,
    written: u64,
}

impl Writer<'_> {
    fn push(&mut self, piece: Piece) {
        self.inflight += piece.size();
        self.pending.push_back(piece);
    }

    /// Write finished pieces in order; waits for unfinished ones while more than `keep` bytes
    /// are buffered.
    fn drain(&mut self, keep: usize) -> Result<()> {
        while let Some(front) = self.pending.front() {
            let restored = match front {
                Piece::Raw(_) => None,
                Piece::Stream { result, .. } => match result.try_recv() {
                    Ok(data) => Some(data?),
                    Err(_) if self.inflight <= keep => return Ok(()),
                    Err(_) => Some(result.recv().map_err(|_| corrupted("worker terminated"))??),
                },
            };
            self.inflight -= front.size();
            match (restored, self.pending.pop_front()) {
                (Some(data), _) | (None, Some(Piece::Raw(data))) => {
                    self.output.write_all(&data)?;
                    self.written += data.len() as u64;
                }
                _ => unreachable!("streams always yield restored data"),
            }
        }
        Ok(())
    }
}

fn read_chunks(input: &mut dyn Read, writer: &mut Writer<'_>, queue: &JobQueue) -> Result<()> {
    loop {
        // The reference encoder always writes the end marker, its decoder requires it.
        let count = match usize::try_from(read_i32(input)?) {
            Ok(count) => count,
            Err(_) => return Ok(()),
        };
        if count > 0 {
            let mut streams = Vec::new();
            let mut sum = 0usize;
            for _ in 0..count {
                let mut level = [0u8; 1];
                input.read_exact(&mut level)?;
                let size = usize::try_from(read_i32(input)?)
                    .map_err(|_| corrupted("negative stream size"))?;
                streams.push((i32::from(i8::from_le_bytes(level)), sum..sum + size));
                sum += size;
            }
            let mut total = [0u8; 8];
            input.read_exact(&mut total)?;
            if u64::from_le_bytes(total) != sum as u64 {
                return Err(corrupted("stream sizes do not add up"));
            }
            let chunk = Arc::new(read_bytes(input, sum)?);
            for (level, range) in streams {
                writer.push(Piece::Raw(read_run(input)?));
                let (result, receiver) = mpsc::sync_channel(1);
                writer.push(Piece::Stream { size: range.len(), result: receiver });
                queue.push(Job { level, chunk: Arc::clone(&chunk), range, result });
            }
        }
        writer.push(Piece::Raw(read_run(input)?));
        writer.drain(MAX_INFLIGHT_BYTES)?;
    }
}

impl CodecDecoder for DoodleCodec {
    fn info(&self) -> CodecInfo {
        let i = DOODLE_NAMES.iter().position(|(c, _)| *c == self.compressor).unwrap_or(0);
        CodecInfo {
            name: DOODLE_NAMES[i].1[0].to_string(),
            kind: CodecKind::Native,
            description: format!(
                "Native Rust oo2rec recompressor (Oodle {:?})",
                self.compressor
            ),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get());
        let queue = JobQueue::default();
        std::thread::scope(|scope| {
            let _shutdown = ShutdownOnDrop(&queue);
            for _ in 0..workers {
                scope.spawn(|| {
                    while let Some(job) = queue.pop() {
                        let raw = &job.chunk[job.range.clone()];
                        // Fails only if the writer gave up, which also ends the queue.
                        let _ = job.result.send(compress(
                            self.compressor,
                            job.level,
                            DEFAULT_TRADEOFF,
                            raw,
                        ));
                    }
                });
            }
            let mut writer = Writer { output, pending: VecDeque::new(), inflight: 0, written: 0 };
            read_chunks(input, &mut writer, &queue)?;
            writer.drain(0)?;
            // `drain(0)` returns early only on empty streams that are not finished yet.
            while !writer.pending.is_empty() {
                std::thread::yield_now();
                writer.drain(0)?;
            }
            Ok(writer.written)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        let mut s = Vec::new();
        let run = |s: &mut Vec<u8>, data: &[u8]| {
            s.extend((data.len() as i32).to_le_bytes());
            s.extend(data);
        };
        s.extend(0i32.to_le_bytes());
        run(&mut s, b"raw-only chunk;");
        s.extend(2i32.to_le_bytes());
        for (level, size) in [(6u8, 3i32), (6, 0)] {
            s.push(level);
            s.extend(size.to_le_bytes());
        }
        s.extend(3i64.to_le_bytes());
        s.extend(b"abc");
        run(&mut s, b"<");
        run(&mut s, b"");
        run(&mut s, b">");
        s.extend((-1i32).to_le_bytes());
        s
    }

    fn decode(data: &[u8]) -> Result<Vec<u8>> {
        let codec = DoodleCodec::new(OodleCompressor::Mermaid);
        let mut out = Vec::new();
        let n = codec.decode(&mut &data[..], &mut out, &[], None)?;
        assert_eq!(n, out.len() as u64);
        Ok(out)
    }

    #[test]
    fn interleaves_runs_and_recompressed_streams() {
        assert_eq!(decode(&sample()).unwrap(), b"raw-only chunk;<\xcc\x0aabc>");
    }

    #[test]
    fn truncated_or_inconsistent_input_is_an_error() {
        let good = sample();
        for len in 0..good.len() {
            assert!(decode(&good[..len]).is_err(), "prefix of {len} bytes");
        }
        let mut bad = good.clone();
        bad[37] ^= 1; // total stream size
        assert!(decode(&bad).is_err());
    }

    /// Text, records, noise, and copies of them.
    fn generated_data() -> Vec<u8> {
        const WORDS: [&str; 8] =
            ["stream ", "offset ", "literal ", "match ", "the ", "of ", "entropy ", "\n"];
        const LEN: usize = 300_000;
        let mut state = 0x2545_f491u32;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        let mut out = Vec::new();
        while out.len() < LEN {
            let (kind, n) = (random() % 4, random() % 600);
            match kind {
                0 => {
                    for _ in 0..n / 8 {
                        out.extend_from_slice(WORDS[random() as usize % 8].as_bytes());
                    }
                }
                1 => {
                    for i in 0..n / 8 {
                        out.extend_from_slice(&(i as u16 * 3).to_le_bytes());
                        out.extend_from_slice(&((random() % 50) as u16).to_le_bytes());
                        out.extend_from_slice(&(0x3f80_0000 + random() % 1000).to_le_bytes());
                    }
                }
                2 => out.extend((0..n).map(|_| random() as u8)),
                _ if out.len() > n as usize => {
                    let start = random() as usize % (out.len() - n as usize);
                    out.extend_from_within(start..start + n as usize);
                }
                _ => {}
            }
        }
        out.truncate(LEN);
        out
    }

    /// Sizes and checksums are those of the output of Oodle 2.7.
    #[test]
    fn output_equals_that_of_the_original_encoder() {
        use OodleCompressor::{Kraken, Mermaid};
        let data = generated_data();
        assert_eq!(crc32fast::hash(&data), 0x489d_2aad);
        for (compressor, level, len, size, crc) in [
            (Mermaid, 6, 300_000, 132_221, 0x37e4_bcb5),
            (Mermaid, 6, 65_536, 28_915, 0x02e5_15f6),
            (Mermaid, 6, 5_000, 2_172, 0x713d_8304),
            (Kraken, 1, 300_000, 145_436, 0x2f58_f54c),
            (Kraken, 1, 65_536, 32_002, 0x5cd4_bb21),
            (Kraken, 1, 5_000, 2_302, 0xcd42_1183),
            (Kraken, 3, 300_000, 141_185, 0x81aa_6920),
            (Kraken, 3, 65_536, 30_997, 0x3b93_3a5e),
            (Kraken, 3, 5_000, 2_163, 0xa685_6900),
            (Kraken, 4, 300_000, 139_741, 0xac5d_8284),
            (Kraken, 4, 65_536, 29_901, 0x7c7e_dac1),
            (Kraken, 4, 5_000, 2_165, 0xfa16_0ecb),
            (Kraken, 5, 300_000, 134_956, 0xf375_f019),
            (Kraken, 5, 65_536, 29_156, 0x9e2e_dd29),
            (Kraken, 5, 5_000, 2_103, 0x8da4_e77c),
        ] {
            let coded = compress(compressor, level, DEFAULT_TRADEOFF, &data[..len]).unwrap();
            let got = (coded.len(), crc32fast::hash(&coded));
            assert_eq!(got, (size, crc), "{compressor:?} level {level}, {len} bytes");
        }
    }

    #[test]
    fn unsupported_settings_are_an_error() {
        let codec = |c, level| compress(c, level, DEFAULT_TRADEOFF, b"data");
        assert!(codec(OodleCompressor::Mermaid, 4).is_err());
        assert!(codec(OodleCompressor::Leviathan, 5).is_err());
        assert!(compress(OodleCompressor::Kraken, 5, 0, b"data").is_err());
    }
}
