//! Decoder for the legacy XTool 0.9 `precomp` container (`xt` in FitGirl-era `arc.ini`:
//! `xt\xtool.exe d:precomp:t100p - -`), reverse engineered from real repack data.
//!
//! Layout (little endian):
//! ```text
//! u32 chunk_size                       (0x08000000)
//! repeat:
//!   i32 count                          (< 0 terminates the stream)
//!   if count > 0:
//!     count x { u8 codec, u8 level, u32 size }   stream records
//!     i64 block_size                   (= sum of record sizes)
//!     block[block_size]                one part per record, in order
//!     count x { u32 gap, gap raw bytes, <restored stream> }
//!   u32 tail, tail raw bytes
//! part (codec 1 = reflate):
//!   u24 hif_size, u8 (unused here), u32 deflate_size, hif[hif_size], raw[...]
//! ```
//! Reflate streams are rebuilt by [`super::reflate`], a pure-Rust port of Shelwien's
//! `hif2raw`. Streams are restored by a worker pool; output order is preserved.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

const CODEC_REFLATE: u8 = 1;
/// Upper bound for chunk data read ahead of the writer.
const MAX_INFLIGHT_BYTES: usize = 256 << 20;

fn rd<const N: usize>(r: &mut dyn Read) -> Result<[u8; N]> {
    let mut b = [0u8; N];
    r.read_exact(&mut b)?;
    Ok(b)
}

fn read_vec(r: &mut dyn Read, n: usize) -> Result<Vec<u8>> {
    if n > MAX_INFLIGHT_BYTES {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xt buffer size {n} exceeds safety limit"),
        });
    }
    let mut v = vec![0u8; n];
    r.read_exact(&mut v)?;
    Ok(v)
}

struct Record {
    codec: u8,
    level: u8,
    range: std::ops::Range<usize>,
    gap: Vec<u8>,
}

struct Chunk {
    block: Vec<u8>,
    records: Vec<Record>,
    tail: Vec<u8>,
    results: Mutex<Vec<Option<Result<Vec<u8>>>>>,
    ready: Condvar,
}

impl Chunk {
    fn read(r: &mut dyn Read, count: usize) -> Result<Self> {
        if count > 16_000_000 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("xt record count {count} exceeds safety limit"),
            });
        }
        let mut records = Vec::with_capacity(count.min(4096));
        let mut block = Vec::new();
        if count > 0 {
            let mut pos = 0usize;
            for _ in 0..count {
                let [codec, level] = rd::<2>(r)?;
                let size = u32::from_le_bytes(rd(r)?) as usize;
                let end = pos.checked_add(size).ok_or_else(|| FarcError::CorruptedBlock {
                    offset: 0,
                    reason: "xt record size overflow".to_string(),
                })?;
                records.push(Record { codec, level, range: pos..end, gap: Vec::new() });
                pos = end;
            }
            let block_size = i64::from_le_bytes(rd(r)?);
            if block_size < 0 || block_size as usize != pos {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("xt block size {block_size} != record total {pos}"),
                });
            }
            block = read_vec(r, pos)?;
            for rec in &mut records {
                let gap = u32::from_le_bytes(rd(r)?) as usize;
                rec.gap = read_vec(r, gap)?;
            }
        }
        let tail = u32::from_le_bytes(rd(r)?) as usize;
        let tail = read_vec(r, tail)?;
        let results = Mutex::new((0..records.len()).map(|_| None).collect());
        Ok(Self { block, records, tail, results, ready: Condvar::new() })
    }

    fn buffered(&self) -> usize {
        self.block.len() + self.tail.len() + self.records.iter().map(|r| r.gap.len()).sum::<usize>()
    }

    fn take(&self, idx: usize) -> Result<Vec<u8>> {
        let mut g = self.results.lock().unwrap();
        loop {
            if let Some(res) = g[idx].take() {
                return res;
            }
            g = self.ready.wait(g).unwrap();
        }
    }
}

/// Rebuilds one stream of an xt chunk from its block part (`codec`, `level` from its record).
pub trait PartRestorer: Sync {
    fn restore_part(&self, codec: u8, level: u8, part: &[u8]) -> Result<Vec<u8>>;
}

/// The real restorer: reflate parts rebuilt by the pure-Rust `hif2raw` port.
pub struct Reflate;

impl PartRestorer for Reflate {
    fn restore_part(&self, codec: u8, level: u8, part: &[u8]) -> Result<Vec<u8>> {
        if codec != CODEC_REFLATE {
            return Err(FarcError::UnsupportedCodec(format!("xt: stream codec {codec}")));
        }
        if part.len() < 8 {
            return Err(FarcError::UnexpectedEof("xt reflate stream header"));
        }
        let hif_len = (u32::from_le_bytes(part[0..4].try_into().unwrap()) & 0x00ff_ffff) as usize;
        let deflate_len = u32::from_le_bytes(part[4..8].try_into().unwrap()) as usize;
        let hif = part.get(8..8 + hif_len).ok_or(FarcError::UnexpectedEof("xt reflate hif data"))?;
        super::reflate::hif2raw(level, &part[8 + hif_len..], hif, deflate_len)
            .map_err(|reason| FarcError::CorruptedBlock { offset: 0, reason: format!("xt reflate: {reason}") })
    }
}

/// Pending `(chunk, stream index)` jobs plus the shutdown flag.
type QueueState = (VecDeque<(Arc<Chunk>, usize)>, bool);

#[derive(Default)]
struct Queue {
    st: Mutex<QueueState>,
    cv: Condvar,
}

impl Queue {
    fn push(&self, job: (Arc<Chunk>, usize)) {
        self.st.lock().unwrap().0.push_back(job);
        self.cv.notify_one();
    }
    fn stop(&self) {
        let mut g = self.st.lock().unwrap();
        g.1 = true;
        g.0.clear();
        drop(g);
        self.cv.notify_all();
    }
    fn work(&self, h: &dyn PartRestorer) {
        loop {
            let (chunk, idx) = {
                let mut g = self.st.lock().unwrap();
                loop {
                    if g.1 {
                        return;
                    }
                    if let Some(j) = g.0.pop_front() {
                        break j;
                    }
                    g = self.cv.wait(g).unwrap();
                }
            };
            let rec = &chunk.records[idx];
            let res = h.restore_part(rec.codec, rec.level, &chunk.block[rec.range.clone()]);
            chunk.results.lock().unwrap()[idx] = Some(res);
            chunk.ready.notify_all();
        }
    }
}

/// Decode a full xt 0.9 stream.
pub fn decode_xt09(h: &dyn PartRestorer, input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut first = [0u8; 4];
    if input.read(&mut first[..1])? == 0 {
        return Ok(0);
    }
    input.read_exact(&mut first[1..])?;

    let workers = std::env::var("FARC_XT_THREADS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
        })
        .clamp(1, 64);
    let queue = Queue::default();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            std::thread::Builder::new()
                .name("farc-xt".into())
                .spawn_scoped(scope, || queue.work(h))
                .expect("spawn xt worker");
        }
        let res = (|| -> Result<u64> {
            let mut written = 0u64;
            let mut pending: VecDeque<Arc<Chunk>> = VecDeque::new();
            let mut inflight = 0usize;
            let write = |c: &Chunk, out: &mut dyn Write| -> Result<u64> {
                let mut n = 0u64;
                for (idx, rec) in c.records.iter().enumerate() {
                    out.write_all(&rec.gap)?;
                    let data = c.take(idx)?;
                    out.write_all(&data)?;
                    n += (rec.gap.len() + data.len()) as u64;
                }
                out.write_all(&c.tail)?;
                Ok(n + c.tail.len() as u64)
            };
            loop {
                let count = i32::from_le_bytes(rd(input)?);
                if count < 0 {
                    break;
                }
                let chunk = Arc::new(Chunk::read(input, count as usize)?);
                for idx in 0..chunk.records.len() {
                    queue.push((Arc::clone(&chunk), idx));
                }
                inflight += chunk.buffered();
                pending.push_back(chunk);
                while inflight > MAX_INFLIGHT_BYTES {
                    let Some(c) = pending.pop_front() else { break };
                    inflight -= c.buffered();
                    written += write(&c, output)?;
                }
            }
            while let Some(c) = pending.pop_front() {
                written += write(&c, output)?;
            }
            Ok(written)
        })();
        queue.stop();
        res
    })
}

/// `xt` codec: XTool 0.9 container with pure-Rust reflate.
pub struct Xt09Codec;

impl CodecDecoder for Xt09Codec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "xt".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust XTool 0.9 precomp container decoder (reflate)".to_string(),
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
        decode_xt09(&Reflate, input, output)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Fake restorer: "rebuilds" a part by reversing it (any deterministic mapping will do).
    struct Reverse;
    impl PartRestorer for Reverse {
        fn restore_part(&self, codec: u8, _level: u8, part: &[u8]) -> Result<Vec<u8>> {
            if codec != CODEC_REFLATE {
                return Err(FarcError::UnsupportedCodec(format!("codec {codec}")));
            }
            Ok(part.iter().rev().copied().collect())
        }
    }

    fn chunk(out: &mut Vec<u8>, streams: &[(&[u8], &[u8])], tail: &[u8]) {
        out.extend_from_slice(&(streams.len() as i32).to_le_bytes());
        if !streams.is_empty() {
            for (part, _) in streams {
                out.extend_from_slice(&[CODEC_REFLATE, 6]);
                out.extend_from_slice(&(part.len() as u32).to_le_bytes());
            }
            let total: usize = streams.iter().map(|(p, _)| p.len()).sum();
            out.extend_from_slice(&(total as i64).to_le_bytes());
            for (part, _) in streams {
                out.extend_from_slice(part);
            }
            for (_, gap) in streams {
                out.extend_from_slice(&(gap.len() as u32).to_le_bytes());
                out.extend_from_slice(gap);
            }
        }
        out.extend_from_slice(&(tail.len() as u32).to_le_bytes());
        out.extend_from_slice(tail);
    }

    #[test]
    fn decodes_container_with_gaps_streams_and_tail_in_order() {
        let mut s = 0x0800_0000u32.to_le_bytes().to_vec();
        chunk(&mut s, &[], b"raw-only chunk|");
        chunk(&mut s, &[(b"OLLEH", b"gap0|"), (b"!DLROW", b"|gap1|")], b"|tail");
        // Many small streams across several chunks exercise ordering of the worker pool.
        let parts: Vec<Vec<u8>> = (0..200).map(|i| format!("{i:04}").into_bytes()).collect();
        let streams: Vec<(&[u8], &[u8])> = parts.iter().map(|p| (p.as_slice(), &b","[..])).collect();
        chunk(&mut s, &streams, b".");
        s.extend_from_slice(&(-1i32).to_le_bytes());

        let mut out = Vec::new();
        let n = decode_xt09(&Reverse, &mut Cursor::new(&s), &mut out).unwrap();
        let mut expect = b"raw-only chunk|gap0|HELLO|gap1|WORLD!|tail".to_vec();
        for p in &parts {
            expect.push(b',');
            expect.extend(p.iter().rev());
        }
        expect.push(b'.');
        assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(&expect));
        assert_eq!(n, expect.len() as u64);
    }

    #[test]
    fn rejects_inconsistent_block_size_and_unknown_codec() {
        let mut s = 0x0800_0000u32.to_le_bytes().to_vec();
        s.extend_from_slice(&1i32.to_le_bytes());
        s.extend_from_slice(&[CODEC_REFLATE, 6, 4, 0, 0, 0]);
        s.extend_from_slice(&5i64.to_le_bytes()); // != 4
        assert!(decode_xt09(&Reverse, &mut Cursor::new(&s), &mut Vec::new()).is_err());

        let mut s = 0x0800_0000u32.to_le_bytes().to_vec();
        s.extend_from_slice(&1i32.to_le_bytes());
        s.extend_from_slice(&[9, 6, 1, 0, 0, 0]);
        s.extend_from_slice(&1i64.to_le_bytes());
        s.extend_from_slice(b"x");
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.extend_from_slice(&(-1i32).to_le_bytes());
        let err = decode_xt09(&Reverse, &mut Cursor::new(&s), &mut Vec::new()).unwrap_err();
        assert!(err.to_string().contains("codec 9"), "{err}");
    }

    #[test]
    fn empty_input_is_empty_output() {
        assert_eq!(decode_xt09(&Reverse, &mut Cursor::new(&[][..]), &mut Vec::new()).unwrap(), 0);
    }
}

