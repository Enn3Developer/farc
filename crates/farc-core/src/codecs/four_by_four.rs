use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind, CodecRegistry};
use crate::error::{FarcError, Result};
use crate::method::MethodChain;

const FOUR_BY_FOUR_VERSION: u32 = 0;

/// Native multi-threaded implementation of FreeArc's `4x4` parallel block wrapper (`C_4x4.cpp`).
///
/// Format:
/// - `u32` LE version (`0`)
/// - Repeated blocks until EOF:
///   - `i32` LE `out_size` (`-1` means stored uncompressed block)
///   - `u32` LE `in_size`
///   - `[u8; in_size]` compressed (or stored) payload
///
/// Independent chunks are decoded in parallel across worker threads and reassembled in
/// exact sequential order.
type CodecMap = RwLock<BTreeMap<String, Arc<dyn CodecDecoder>>>;

pub struct FourByFourCodec {
    registry: Weak<CodecMap>,
}

impl FourByFourCodec {
    pub fn new(registry: Weak<CodecMap>) -> Self {
        Self { registry }
    }
}

/// Extract `4x4`-specific options (such as `:t<N>`) and the inner method chain
/// from parameters like `["b128mb", "rzw"]` or `["b64mb", "t4", "lzma", "d1m"]`.
pub fn parse_4x4_params(params: &[String]) -> Result<(Option<usize>, MethodChain)> {
    let mut threads: Option<usize> = None;
    let mut inner_start = 0usize;

    for (idx, p) in params.iter().enumerate() {
        let lower = p.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix('t') {
            if let Ok(t) = rest.parse::<usize>() {
                if t > 0 {
                    threads = Some(t);
                }
                inner_start = idx + 1;
                continue;
            }
        }
        // 4x4 options: b<size>, i<0|1>, e<extra>, r<ratio>
        let is_4x4_opt = (lower.starts_with('b')
            || lower.starts_with('i')
            || lower.starts_with('e')
            || lower.starts_with('r'))
            && lower
                .as_bytes()
                .get(1)
                .is_some_and(|b| b.is_ascii_digit());

        if is_4x4_opt {
            inner_start = idx + 1;
        } else {
            break;
        }
    }

    if inner_start >= params.len() {
        return Err(FarcError::InvalidMethodChain {
            input: params.join(":"),
            reason: "4x4 requires an inner compression method (e.g. 4x4:b128mb:lzma)".to_string(),
        });
    }

    let inner_str = params[inner_start..].join(":");
    let inner_chain = MethodChain::parse(&inner_str)?;
    Ok((threads, inner_chain))
}

fn read_i32_le_or_eof(input: &mut dyn Read) -> Result<Option<i32>> {
    let mut buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = input.read(&mut buf[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(FarcError::UnexpectedEof("4x4 block header"));
        }
        read += n;
    }
    Ok(Some(i32::from_le_bytes(buf)))
}

struct ChunkJob {
    seq: usize,
    out_size: i32,
    payload: Vec<u8>,
}

struct ChunkResult {
    seq: usize,
    data: Result<Vec<u8>>,
}

impl CodecDecoder for FourByFourCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "4x4".to_string(),
            kind: CodecKind::Native,
            description: "Native multi-threaded FreeArc 4x4 parallel block wrapper".to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        let (param_threads, inner_chain) = parse_4x4_params(params)?;
        let registry_map = self.registry.upgrade().ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: "4x4 codec registry was dropped".to_string(),
        })?;
        let registry = CodecRegistry::from_weak(registry_map);

        // Validate inner codecs up front so missing external codecs (e.g. rzw) fail immediately.
        for spec in &inner_chain.stages {
            let _ = registry.get(&spec.name)?;
        }

        // Read 4-byte version header.
        let mut ver_buf = [0u8; 4];
        match input.read(&mut ver_buf[..1])? {
            0 => return Ok(0),
            _ => input.read_exact(&mut ver_buf[1..])?,
        }
        let version = u32::from_le_bytes(ver_buf);
        if version != FOUR_BY_FOUR_VERSION {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("unsupported 4x4 format version {version}"),
            });
        }

        let num_workers = param_threads
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| n.get())
                    .unwrap_or(1)
            })
            .max(1);

        let (job_tx, job_rx) = mpsc::sync_channel::<ChunkJob>(num_workers * 2);
        let job_rx = Arc::new(Mutex::new(job_rx));
        let (res_tx, res_rx) = mpsc::sync_channel::<ChunkResult>(num_workers * 2);

        let total_written: Result<u64> = std::thread::scope(|scope| {
            // Spawn parallel decoder workers.
            for _ in 0..num_workers {
                let rx = Arc::clone(&job_rx);
                let tx = res_tx.clone();
                let reg = registry.clone();
                let chain = inner_chain.clone();

                scope.spawn(move || loop {
                    let job = {
                        let guard = rx.lock().unwrap();
                        guard.recv()
                    };
                    let Ok(job) = job else {
                        break;
                    };

                    let decoded = if job.out_size == -1 {
                        Ok(job.payload)
                    } else if job.out_size < 0 {
                        Err(FarcError::CorruptedBlock {
                            offset: 0,
                            reason: format!("invalid 4x4 out_size {}", job.out_size),
                        })
                    } else {
                        reg.decode_block(&chain, &job.payload, job.out_size as u64)
                    };

                    if tx
                        .send(ChunkResult {
                            seq: job.seq,
                            data: decoded,
                        })
                        .is_err()
                    {
                        break;
                    }
                });
            }
            drop(res_tx);

            // Current thread reads chunks, dispatches to workers, and drains ready results
            // in strict sequence order into `output` (no `Send` bound needed on `input`/`output`).
            let mut next_seq = 0usize;
            let mut pending: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
            let mut written = 0u64;
            let mut seq = 0usize;
            let mut read_err: Option<FarcError> = None;

            let drain_ready = |res_rx: &mpsc::Receiver<ChunkResult>,
                               pending: &mut BTreeMap<usize, Vec<u8>>,
                               next_seq: &mut usize,
                               written: &mut u64,
                               output: &mut dyn Write|
             -> Result<()> {
                while let Ok(res) = res_rx.try_recv() {
                    let data = res.data?;
                    pending.insert(res.seq, data);
                    while let Some(chunk) = pending.remove(next_seq) {
                        output.write_all(&chunk)?;
                        *written += chunk.len() as u64;
                        *next_seq += 1;
                    }
                }
                Ok(())
            };

            loop {
                drain_ready(&res_rx, &mut pending, &mut next_seq, &mut written, output)?;
                match read_i32_le_or_eof(input) {
                    Ok(Some(out_size)) => {
                        let mut in_buf = [0u8; 4];
                        if let Err(e) = input.read_exact(&mut in_buf) {
                            read_err = Some(e.into());
                            break;
                        }
                        let in_size = u32::from_le_bytes(in_buf) as usize;
                        let mut payload = vec![0u8; in_size];
                        if let Err(e) = input.read_exact(&mut payload) {
                            read_err = Some(e.into());
                            break;
                        }
                        if job_tx
                            .send(ChunkJob {
                                seq,
                                out_size,
                                payload,
                            })
                            .is_err()
                        {
                            break;
                        }
                        seq += 1;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        read_err = Some(e);
                        break;
                    }
                }
            }
            drop(job_tx);

            while let Ok(res) = res_rx.recv() {
                let data = res.data?;
                pending.insert(res.seq, data);
                while let Some(chunk) = pending.remove(&next_seq) {
                    output.write_all(&chunk)?;
                    written += chunk.len() as u64;
                    next_seq += 1;
                }
            }

            if let Some(err) = read_err {
                return Err(err);
            }
            Ok(written)
        });

        total_written
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn parses_4x4_inner_method() {
        let (threads, chain) =
            parse_4x4_params(&["b128mb".into(), "t4".into(), "lzma".into(), "d1m".into()]).unwrap();
        assert_eq!(threads, Some(4));
        assert_eq!(chain.to_string(), "lzma:d1m");
    }

    #[test]
    fn decodes_parallel_4x4_stored_and_inner_chunks() {
        let registry = CodecRegistry::with_builtins();
        let codec = registry.get("4x4").unwrap();

        let chunk0 = b"chunk zero - stored uncompressed!";
        let chunk1 = b"chunk one - decoded via storing inner codec!";
        let chunk2 = b"chunk two - verifying strict sequence reassembly!";

        let mut stream = Vec::new();
        stream.extend_from_slice(&0u32.to_le_bytes()); // version 0

        // Chunk 0: out_size = -1 (stored)
        stream.extend_from_slice(&(-1i32).to_le_bytes());
        stream.extend_from_slice(&(chunk0.len() as u32).to_le_bytes());
        stream.extend_from_slice(chunk0);

        // Chunk 1: decoded via inner `storing`
        stream.extend_from_slice(&(chunk1.len() as i32).to_le_bytes());
        stream.extend_from_slice(&(chunk1.len() as u32).to_le_bytes());
        stream.extend_from_slice(chunk1);

        // Chunk 2: decoded via inner `storing`
        stream.extend_from_slice(&(chunk2.len() as i32).to_le_bytes());
        stream.extend_from_slice(&(chunk2.len() as u32).to_le_bytes());
        stream.extend_from_slice(chunk2);

        let mut input = Cursor::new(stream);
        let mut output = Vec::new();
        let params = vec!["b64k".to_string(), "t4".to_string(), "storing".to_string()];
        let written = codec.decode(&mut input, &mut output, &params, None).unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(chunk0);
        expected.extend_from_slice(chunk1);
        expected.extend_from_slice(chunk2);

        assert_eq!(written, expected.len() as u64);
        assert_eq!(output, expected);
    }
}
