//! Native decoder for `msc` ("multi stream compressor") containers.
//!
//! The packer cuts recognised media out of the data and stores it with a specialised compressor.
//!
//! # Stream
//! `"MSC "`, `u32` version (1), then packets until EOF: a byte with the packet type in the low
//! nibble and the number of size bytes minus one in the high nibble, the packet size
//! (little-endian) and that many bytes.
//!
//! # Packets
//! * 0: data copied through.
//! * 3: a WAV file. `u8` packer, `u16` header size, the header with the `RIFF` and `WAVE` tags
//!   blanked out, packed samples.
//! * 6: bare PCM samples. A flag byte (low nibble: packer, bit 4: the samples start at an odd
//!   position, bit 5: the blocks are 4 instead of 2 bytes), the unaligned bytes, of which one
//!   goes before the samples and the others after them, packed samples.
//!
//! The only supported audio packer is TAK (0); packer 9 means that there are no packed samples.
//! Packets for textures, bitmaps and MP3 need compressors without an open description and are
//! reported as unsupported.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::sync::mpsc::{self, Receiver};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

use super::tak::decode_tak;

const MAGIC: &[u8; 4] = b"MSC ";
/// Largest packed audio packet that is accepted; it has to be held in memory.
const MAX_AUDIO: u64 = 1 << 30;
/// Packed audio that is read ahead of the writer.
const MAX_QUEUED: usize = 64 << 20;

pub struct MscCodec;

fn corrupted(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("msc: {}", reason.into()),
    }
}

fn unsupported(what: impl std::fmt::Display) -> FarcError {
    FarcError::UnsupportedCodec(format!("msc ({what})"))
}

/// Packet type and size, or `None` at the end of the data.
fn read_packet_header(input: &mut dyn Read) -> Result<Option<(u8, u64)>> {
    let mut tag = [0u8];
    loop {
        match input.read(&mut tag) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let size_len = usize::from(tag[0] >> 4) + 1;
    let mut size = [0u8; 8];
    input.read_exact(
        size.get_mut(..size_len)
            .ok_or_else(|| corrupted("invalid packet size"))?,
    )?;
    Ok(Some((tag[0] & 15, u64::from_le_bytes(size))))
}

/// An audio packet, split into the bytes around the samples and the packed samples.
struct Audio {
    before: Vec<u8>,
    packed: Option<Vec<u8>>,
    after: Vec<u8>,
}

fn split_samples(packer: u8, data: &[u8]) -> Result<Option<Vec<u8>>> {
    match packer {
        0 => Ok(Some(data.to_vec())),
        9 if data.is_empty() => Ok(None),
        9 => Err(corrupted("unexpected data after an unpacked audio header")),
        1 => Err(unsupported("OptimFROG audio")),
        _ => Err(unsupported(format_args!("audio packer {packer}"))),
    }
}

impl Audio {
    fn wav(data: &[u8]) -> Result<Self> {
        let err = || corrupted("truncated WAV packet");
        let (&[packer, lo, hi], rest) = data.split_first_chunk().ok_or_else(err)?;
        let (header, rest) = rest
            .split_at_checked(u16::from_le_bytes([lo, hi]).into())
            .ok_or_else(err)?;
        let mut before = header.to_vec();
        before
            .get_mut(0..4)
            .ok_or_else(err)?
            .copy_from_slice(b"RIFF");
        before
            .get_mut(8..12)
            .ok_or_else(err)?
            .copy_from_slice(b"WAVE");
        Ok(Self {
            before,
            packed: split_samples(packer, rest)?,
            after: Vec::new(),
        })
    }

    fn pcm(data: &[u8]) -> Result<Self> {
        let err = || corrupted("truncated audio packet");
        let (&flags, rest) = data.split_first().ok_or_else(err)?;
        let unaligned = usize::from(flags >> 3 & 2) << (flags >> 5 & 1);
        let (edge, rest) = rest.split_at_checked(unaligned).ok_or_else(err)?;
        let (before, after) = edge.split_at(edge.len().min(1));
        Ok(Self {
            before: before.to_vec(),
            packed: split_samples(flags & 15, rest)?,
            after: after.to_vec(),
        })
    }

    fn unpack(self) -> Result<Vec<u8>> {
        let mut out = self.before;
        if let Some(packed) = self.packed {
            decode_tak(&packed, &mut out)?;
        }
        out.extend_from_slice(&self.after);
        Ok(out)
    }
}

/// Unpacked audio in stream order, limited by the packed size.
#[derive(Default)]
struct Queue {
    jobs: VecDeque<(usize, Receiver<Result<Vec<u8>>>)>,
    bytes: usize,
}

impl Queue {
    /// Write queued audio until at most `limit` packed bytes remain queued.
    fn drain(&mut self, limit: usize, output: &mut dyn Write) -> Result<u64> {
        let mut written = 0;
        while self.bytes > limit {
            let Some((size, job)) = self.jobs.pop_front() else {
                break;
            };
            self.bytes -= size;
            let data = job.recv().map_err(|_| corrupted("audio worker failed"))??;
            output.write_all(&data)?;
            written += data.len() as u64;
        }
        Ok(written)
    }
}

/// Decode a complete `msc` container and return the number of bytes written.
pub fn decode_msc_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut head = [0u8; 8];
    input.read_exact(&mut head)?;
    let (magic, version) = head.split_at(4);
    if magic != MAGIC {
        return Err(corrupted("missing signature"));
    }
    if version != 1u32.to_le_bytes() {
        return Err(unsupported("container version"));
    }

    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(16);
    std::thread::scope(|scope| {
        let mut queue = Queue::default();
        let mut written = 0u64;
        let mut buffer = vec![0u8; 256 << 10];
        while let Some((kind, size)) = read_packet_header(input)? {
            match kind {
                0 => {
                    written += queue.drain(0, output)?;
                    let mut left = size;
                    while left != 0 {
                        let n = left.min(buffer.len() as u64) as usize;
                        input.read_exact(&mut buffer[..n])?;
                        output.write_all(&buffer[..n])?;
                        left -= n as u64;
                    }
                    written += size;
                }
                3 | 6 => {
                    if size > MAX_AUDIO {
                        return Err(corrupted("audio packet is too large"));
                    }
                    let mut data = Vec::new();
                    (&mut *input).take(size).read_to_end(&mut data)?;
                    if data.len() as u64 != size {
                        return Err(FarcError::UnexpectedEof("msc packet"));
                    }
                    let audio = if kind == 3 {
                        Audio::wav(&data)?
                    } else {
                        Audio::pcm(&data)?
                    };
                    if queue.jobs.len() >= workers {
                        let limit = queue.bytes - queue.jobs[0].0;
                        written += queue.drain(limit, output)?;
                    }
                    let (tx, rx) = mpsc::channel();
                    scope.spawn(move || tx.send(audio.unpack()));
                    queue.bytes += data.len();
                    queue.jobs.push_back((data.len(), rx));
                    written += queue.drain(MAX_QUEUED, output)?;
                }
                1 => return Err(unsupported("DXT textures")),
                2 => return Err(unsupported("DDS textures")),
                4 => return Err(unsupported("MP3 audio")),
                5 => return Err(unsupported("bitmaps")),
                _ => return Err(corrupted(format!("unknown packet type {kind}"))),
            }
        }
        written += queue.drain(0, output)?;
        output.flush()?;
        Ok(written)
    })
}

impl CodecDecoder for MscCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "msc".to_string(),
            kind: CodecKind::Native,
            description: "Native MSC multimedia container decoder (TAK audio)".to_string(),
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
        decode_msc_stream(input, output)
    }
}
