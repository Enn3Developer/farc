//! `atrac9`: ATRAC9 audio with the entropy coding taken apart.
//!
//! The stream is a list of blocks that can be unpacked independently. Each has a directory of
//! stored runs and groups of ATRAC9 superframes, followed by the data of all of them: one lane
//! per header field, scale factor, coefficient size and codebook ([`lanes`]). Superframes are
//! put back together bit by bit ([`frame`]).

mod codebook;
mod codes;
mod frame;
mod lanes;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::mpsc::{self, Receiver};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

use codebook::CODEBOOKS;
use frame::{Config, FrameWriter};
use lanes::{Bytes, LANES, Lanes, SYMBOL_LANES};

const MAGIC: &[u8; 8] = b"A9SOL12!";
/// Earlier versions of the format and the variant without solid blocks.
const OTHER_MAGICS: [&[u8; 8]; 4] = [b"A9SOL09!", b"A9SOL10!", b"A9SOL11!", b"A9PRE08!"];

const HEADER: usize = 0x2A0;
const MAX_BLOCK: u32 = 0x200_0000;
const MAX_DIRECTORY: u32 = 0x80_0000;
const MAX_SUPERFRAMES: u32 = 0x4_0000;
/// Unpacked bytes that may be in flight at the same time.
const MAX_QUEUED: u64 = 256 << 20;

fn corrupted(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("atrac9: {}", reason.into()),
    }
}

fn unsupported(what: impl std::fmt::Display) -> FarcError {
    FarcError::UnsupportedCodec(format!("atrac9 ({what})"))
}

struct Block {
    size: usize,
    directory: Vec<u8>,
    /// The lanes and the stored runs, back to back.
    data: Vec<u8>,
    /// Sizes in `data`.
    sizes: Vec<usize>,
    /// Spectrum lanes that are Huffman coded as a whole.
    coded: u64,
}

impl Block {
    /// Returns `None` at the end of the stream.
    fn read(input: &mut dyn Read) -> Result<Option<Self>> {
        let mut head = [0; HEADER];
        input.read_exact(&mut head[..8])?;
        if head[..8] == [0xFF, 0, 0, 0, 0, 0, 0, 0] {
            return Ok(None);
        }
        input.read_exact(&mut head[8..])?;
        let words: Vec<u32> = head
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect();
        let (size, directory) = (words[1], words[2]);
        if head[0] != 2 || head[15] != 0 {
            return Err(corrupted("invalid block"));
        }
        if !(1..=MAX_BLOCK).contains(&size) || !(1..=MAX_DIRECTORY).contains(&directory) {
            return Err(corrupted("invalid block size"));
        }
        let sizes: Vec<usize> = words[4..].iter().map(|&n| n as usize).collect();
        let total = sizes.iter().fold(0u64, |sum, &n| sum + n as u64);
        if total > u64::from(size) * 12 + 0x10_0000 {
            return Err(corrupted("invalid lane size"));
        }

        let mut read = |len: u64| -> Result<Vec<u8>> {
            let mut data = Vec::new();
            (&mut *input).take(len).read_to_end(&mut data)?;
            if data.len() as u64 != len {
                return Err(FarcError::UnexpectedEof("atrac9 block"));
            }
            Ok(data)
        };
        Ok(Some(Self {
            size: size as usize,
            directory: read(u64::from(directory))?,
            data: read(total)?,
            sizes,
            coded: u64::from(words[0] >> 8) | u64::from(words[3]) << 24,
        }))
    }

    fn unpack(&self) -> Result<Vec<u8>> {
        let mut data = Bytes::new(&self.data);
        let mut lanes = Vec::with_capacity(self.sizes.len());
        // Unpacked symbols are bytes, so there must not be more of them than coefficients.
        let mut room = self.size * 12 + 0x10_0000;
        for (i, &size) in self.sizes.iter().enumerate() {
            let lane = data.take(size)?;
            let symbols = i.checked_sub(5).filter(|&i| i < SYMBOL_LANES);
            lanes.push(match symbols {
                Some(i) if self.coded >> i & 1 != 0 => {
                    let mut codes = Bytes::new(lane);
                    let count = codes.word()? as usize;
                    room = room
                        .checked_sub(count)
                        .ok_or_else(|| corrupted("lane is too long"))?;
                    let ranks = CODEBOOKS[i].read_ranks(&lane[4..], count);
                    ranks
                        .ok_or_else(|| corrupted("invalid symbol lane"))?
                        .into()
                }
                _ => std::borrow::Cow::Borrowed(lane),
            });
        }
        let mut lanes: Vec<Bytes> = lanes.iter().map(|lane| Bytes::new(lane)).collect();
        let (stored, lanes) = lanes.split_last_mut().expect("the header has a fixed size");

        let mut out = Vec::with_capacity(self.size);
        let mut directory = Bytes::new(&self.directory);
        while !directory.is_empty() {
            let kind = directory.word()?;
            let room = self.size - out.len();
            if kind == 0 {
                let run = stored.take(directory.word()? as usize)?;
                if run.len() > room {
                    return Err(corrupted("block is too long"));
                }
                out.extend_from_slice(run);
            } else if kind == 1 {
                unpack_superframes(&mut directory, lanes, room, &mut out)?;
            } else {
                return Err(corrupted("invalid directory"));
            }
        }
        if out.len() != self.size || !stored.is_empty() || !lanes.iter().all(Bytes::is_empty) {
            return Err(corrupted("size mismatch"));
        }
        Ok(out)
    }
}

/// Unpacks a group of superframes to at most `room` bytes.
fn unpack_superframes(
    directory: &mut Bytes<'_>,
    lanes: &mut [Bytes<'_>],
    room: usize,
    out: &mut Vec<u8>,
) -> Result<()> {
    let word = directory.word()?.to_le_bytes();
    let config = Config::parse(word)?;
    let size = directory.word()? as usize;
    let header = directory.take(HEADER - 12)?;
    let header: Vec<u32> = header
        .chunks_exact(4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .collect();
    let count = header[0];
    if size != config.size || !(1..=MAX_SUPERFRAMES).contains(&count) {
        return Err(corrupted("invalid superframe size"));
    }
    if count as usize * size > room {
        return Err(corrupted("block is too long"));
    }

    // Lane 1 is unused in this version. Lane 3 is measured in bits.
    let mut data = [&[][..]; LANES];
    let sizes = [count, 0, header[2], header[4].div_ceil(8), header[5]];
    let sizes = sizes.iter().chain(&header[7..]);
    for ((slot, lane), &size) in data.iter_mut().zip(lanes).zip(sizes) {
        *slot = lane.take(size as usize)?;
    }
    let mut lanes = Lanes::new(&header, data)?;
    let mut writer = FrameWriter::new(config);
    for &kind in lanes.kinds {
        match kind {
            0 => out.extend_from_slice(lanes.stored.take(size)?),
            1 => writer.superframe(&mut lanes, out)?,
            _ => return Err(corrupted("invalid superframe type")),
        }
    }
    if !lanes.is_done() {
        return Err(corrupted("unused data"));
    }
    Ok(())
}

/// Unpacked blocks in stream order.
#[derive(Default)]
struct Queue {
    jobs: VecDeque<(u64, Receiver<Result<Vec<u8>>>)>,
    bytes: u64,
}

impl Queue {
    /// Writes blocks until at most `jobs` jobs and `bytes` bytes remain.
    fn drain(&mut self, jobs: usize, bytes: u64, output: &mut dyn Write) -> Result<u64> {
        let mut written = 0;
        while self.jobs.len() > jobs || self.bytes > bytes {
            let Some((size, job)) = self.jobs.pop_front() else {
                break;
            };
            self.bytes -= size;
            let data = job.recv().map_err(|_| corrupted("worker failed"))??;
            output.write_all(&data)?;
            written += size;
        }
        Ok(written)
    }
}

/// Decode a complete `atrac9` stream and return the number of bytes written.
pub fn decode_atrac9_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(if OTHER_MAGICS.contains(&&magic) {
            unsupported(format!("version {}", magic.escape_ascii()))
        } else {
            corrupted("missing signature")
        });
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(16);
    std::thread::scope(|scope| {
        let mut queue = Queue::default();
        let mut written = 0;
        while let Some(block) = Block::read(input)? {
            let size = block.size as u64;
            written += queue.drain(workers - 1, MAX_QUEUED - size, output)?;
            let (tx, rx) = mpsc::channel();
            queue.bytes += size;
            queue.jobs.push_back((size, rx));
            scope.spawn(move || tx.send(block.unpack()));
        }
        Ok(written + queue.drain(0, 0, output)?)
    })
}

/// Decoder of the `atrac9` method.
pub struct Atrac9Codec;

impl CodecDecoder for Atrac9Codec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "atrac9".to_string(),
            kind: CodecKind::Native,
            description: "Native atrac9 (ATRAC9 audio recompression) decoder".to_string(),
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
        decode_atrac9_stream(input, output)
    }
}
