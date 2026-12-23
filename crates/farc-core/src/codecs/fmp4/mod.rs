//! `fmp4`: MP4 files whose H.264 slice data was taken out of CABAC and modelled again.
//!
//! The container is a list of records, either stored or packed. A packed record keeps everything
//! but the CABAC payload of the slices verbatim; the payload is split into one lane of bins per
//! context, while coefficients go through adaptive models of their own ([`model`]). Unpacking
//! follows the macroblock syntax ([`slice`]) to find out which lane the next bin comes from and
//! codes the bins again ([`cabac`]).

mod cabac;
mod init;
mod model;
mod slice;

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::sync::mpsc::{self, Receiver, Sender};

use h264_reader::Context;
use h264_reader::avcc::AvcDecoderConfigurationRecord;
use h264_reader::nal::pps::PicParameterSet;
use h264_reader::nal::slice::SliceHeader;
use h264_reader::nal::sps::SeqParameterSet;
use h264_reader::nal::{NalHeader, UnitType};
use h264_reader::rbsp::{BitReader, ByteReader};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

use cabac::Lane;
use model::{LevelModel, SignificanceModel};
use slice::{Frame, LANES, SIGN_LANES, Source, encode_slice};

const MAGIC: &[u8; 8] = b"H264PC01";
const RECORD_HEADER: usize = 25;
/// Limit of a packed record, before and after unpacking.
const MAX_CORE: u64 = 0x2000_0000;
/// Unpacked bytes that may be in flight at the same time.
const MAX_QUEUED: u64 = 1 << 30;
/// Longest stored record that is read ahead, and how many records may wait.
const MAX_QUEUED_COPY: u64 = 1 << 20;
const MAX_JOBS: usize = 1024;

fn corrupted(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("fmp4: {}", reason.into()),
    }
}

fn unsupported(what: impl std::fmt::Display) -> FarcError {
    FarcError::UnsupportedCodec(format!("fmp4 ({what})"))
}

/// Cursor over a packed record.
struct Fields<'a> {
    data: &'a [u8],
}

impl<'a> Fields<'a> {
    fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, tail) = self
            .data
            .split_at_checked(len)
            .ok_or(FarcError::UnexpectedEof("fmp4 record"))?;
        self.data = tail;
        Ok(head)
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.bytes(1)?[0];
            value |= u64::from(byte & 0x7F) << shift;
            if byte < 0x80 {
                return Ok(value);
            }
        }
        Err(corrupted("invalid number"))
    }

    /// A number that must not be larger than `limit`.
    fn number(&mut self, limit: u64) -> Result<usize> {
        let value = self.varint()?;
        if value > limit {
            return Err(corrupted("number out of range"));
        }
        Ok(value as usize)
    }

    fn sized(&mut self) -> Result<&'a [u8]> {
        let len = self.number(MAX_CORE)?;
        self.bytes(len)
    }

    /// Lanes are stored sparsely, by increasing index.
    fn lanes(&mut self, slots: usize) -> Result<Vec<Lane<'a>>> {
        let mut lanes = vec![Lane::default(); slots];
        let mut index = 0u64;
        for _ in 0..self.number(0x4002)? {
            index = index.saturating_add(self.varint()?);
            let bits = self.number(MAX_CORE * 8)?;
            let data = self.bytes(bits.div_ceil(8))?;
            let lane = usize::try_from(index).ok().and_then(|i| lanes.get_mut(i));
            *lane.ok_or_else(|| corrupted("invalid lane"))? = Lane::new(data, bits);
        }
        Ok(lanes)
    }
}

/// Where the CABAC data of a slice goes and how it differs from what the encoder makes of it.
struct SliceData<'a> {
    /// Verbatim bytes in front of the slice data.
    literal: &'a [u8],
    /// Size without emulation prevention bytes.
    cabac_size: usize,
    /// Alternating distances and byte values.
    patches: &'a [u8],
    /// Distances between emulation prevention bytes.
    escapes: Vec<u32>,
}

impl SliceData<'_> {
    fn finish(&self, mut cabac: Vec<u8>, out: &mut Vec<u8>) -> Result<()> {
        cabac.resize(self.cabac_size, 0);
        let mut patches = Fields { data: self.patches };
        let mut at = 0u64;
        while !patches.data.is_empty() {
            at = at.saturating_add(patches.varint()?);
            let byte = patches.bytes(1)?[0];
            let slot = usize::try_from(at).ok().and_then(|at| cabac.get_mut(at));
            *slot.ok_or_else(|| corrupted("invalid patch"))? = byte;
        }
        let mut rest = cabac.as_slice();
        for &distance in &self.escapes {
            let (head, tail) = rest
                .split_at_checked(distance as usize)
                .ok_or_else(|| corrupted("invalid escape"))?;
            out.extend_from_slice(head);
            out.push(3);
            rest = tail;
        }
        out.extend_from_slice(rest);
        Ok(())
    }
}

/// Keeps track of the NAL units of a file while it is rebuilt from front to back.
struct Units {
    context: Context,
    length_size: usize,
    /// Position and size of the access units, by position.
    packets: VecDeque<(usize, usize)>,
    /// Next NAL unit, and end of the access unit it belongs to.
    next: usize,
    packet_end: usize,
    /// No slice of the current access unit was seen yet.
    new_picture: bool,
}

impl Units {
    /// Returns the start of the slice whose data goes to the end of `out`, and whether it is
    /// the first of its picture. Parameter sets in front of it are taken in.
    fn find_slice(&mut self, out: &[u8]) -> Result<(usize, bool)> {
        loop {
            if self.next + self.length_size >= self.packet_end {
                let (start, size) = self
                    .packets
                    .pop_front()
                    .ok_or_else(|| corrupted("slice outside of packets"))?;
                (self.next, self.packet_end) = (start, start.saturating_add(size));
                self.new_picture = true;
                continue;
            }
            let start = self.next + self.length_size;
            let prefix = out.get(self.next..start);
            let prefix = prefix.ok_or_else(|| corrupted("slice outside of packets"))?;
            let size = prefix.iter().fold(0usize, |n, &b| n << 8 | usize::from(b));
            self.next = start.saturating_add(size);
            if self.next > out.len() {
                if start >= out.len() {
                    return Err(corrupted("slice without a header"));
                }
                return Ok((start, std::mem::take(&mut self.new_picture)));
            }
            self.parameter_set(&out[start..self.next]);
        }
    }

    /// Parameter sets may also be sent between the slices. Broken ones are ignored until a
    /// slice refers to them.
    fn parameter_set(&mut self, unit: &[u8]) {
        let Some(&first) = unit.first() else { return };
        let bits = BitReader::new(ByteReader::skipping_h264_header(unit));
        match NalHeader::new(first).map(|header| header.nal_unit_type()) {
            Ok(UnitType::SeqParameterSet) => {
                if let Ok(sps) = SeqParameterSet::from_bits(bits) {
                    self.context.put_seq_param_set(sps);
                }
            }
            Ok(UnitType::PicParameterSet) => {
                if let Ok(pps) = PicParameterSet::from_bits(&self.context, bits) {
                    self.context.put_pic_param_set(pps);
                }
            }
            _ => {}
        }
    }
}

fn unpack_core(data: &[u8], raw_size: u64) -> Result<Vec<u8>> {
    let mut fields = Fields { data };
    match fields.bytes(4)? {
        b"H4E3" => {}
        magic => return Err(unsupported(format!("variant {}", magic.escape_ascii()))),
    }
    if fields.varint()? != raw_size {
        return Err(corrupted("size mismatch"));
    }
    let raw_size = raw_size as usize;
    let (_width, _height) = (fields.varint()?, fields.varint()?);
    let model = fields.varint()?;
    if model != 32 {
        return Err(unsupported(format!("model {model}")));
    }

    let config = AvcDecoderConfigurationRecord::try_from(fields.sized()?)
        .map_err(|e| corrupted(format!("invalid decoder configuration: {e:?}")))?;
    let mut units = Units {
        context: config
            .create_context()
            .map_err(|e| corrupted(format!("invalid parameter sets: {e:?}")))?,
        length_size: usize::from(config.length_size_minus_one()) + 1,
        packets: VecDeque::new(),
        next: 0,
        packet_end: 0,
        new_picture: true,
    };
    let mut position = 0;
    for _ in 0..fields.number(MAX_CORE)? {
        position += fields.number(MAX_CORE)?;
        let size = fields.number(MAX_CORE)?;
        if position > raw_size || size > raw_size - position {
            return Err(corrupted("packet outside of the file"));
        }
        units.packets.push_back((position, size));
    }

    let mut slices = Vec::new();
    let mut position = 0;
    for _ in 0..fields.number(MAX_CORE)? {
        let literal = fields.sized()?;
        let size = fields.number(MAX_CORE)?;
        let cabac_size = fields.number(size as u64)?;
        let patches = fields.sized()?;
        let escapes = fields.number((size - cabac_size) as u64)?;
        if cabac_size + escapes != size {
            return Err(corrupted("invalid slice size"));
        }
        let escapes = (0..escapes)
            .map(|_| Ok(fields.number(size as u64)? as u32))
            .collect::<Result<_>>()?;
        position += literal.len() + size;
        if position > raw_size {
            return Err(corrupted("slice outside of the file"));
        }
        slices.push(SliceData {
            literal,
            cabac_size,
            patches,
            escapes,
        });
    }
    let trailer = fields.bytes(raw_size - position)?;

    let lanes = fields.lanes(LANES)?;
    // Of the coefficient lanes only the block count (999) and the arithmetic code of the
    // significance maps (1000) are used by this model.
    let (mut index, mut significance) = (0u64, None);
    for _ in 0..fields.number(0x400)? {
        index = index.saturating_add(fields.varint()?);
        let lane = fields.sized()?;
        match index {
            999 => {}
            1000 => significance = Some(lane),
            _ => return Err(corrupted("unexpected coefficient lane")),
        }
    }
    let _level_count = fields.varint()?;
    let levels = fields.sized()?;
    let signs = fields.lanes(SIGN_LANES)?;
    if !fields.data.is_empty() {
        return Err(corrupted("trailing data"));
    }

    let mut out = Vec::with_capacity(raw_size.min(data.len().saturating_mul(4)));
    if !slices.is_empty() {
        let mut source = Source {
            lanes,
            signs,
            significance: SignificanceModel::new(significance.unwrap_or_default()),
            levels: LevelModel::new(levels),
        };
        let mut frame = Frame::default();
        for slice in &slices {
            out.extend_from_slice(slice.literal);
            let (start, new_picture) = units.find_slice(&out)?;
            // The parser insists on data after the header; stand in for the missing payload.
            let unit = [&out[start..], &[0xFF; 4]].concat();
            let header = NalHeader::new(unit[0]).map_err(|_| corrupted("invalid NAL unit"))?;
            let mut bits = BitReader::new(ByteReader::skipping_h264_header(unit.as_slice()));
            let (parsed, sps, pps) =
                SliceHeader::from_bits(&units.context, &mut bits, header, None)
                    .map_err(|e| corrupted(format!("invalid slice header: {e:?}")))?;
            let cabac = encode_slice(
                &mut source,
                &mut frame,
                new_picture,
                (&parsed, sps, pps),
                slice.cabac_size,
            )?;
            slice.finish(cabac, &mut out)?;
        }
        if !source.lanes.iter().chain(&source.signs).all(Lane::is_done) {
            return Err(corrupted("unused bins"));
        }
    }
    out.extend_from_slice(trailer);
    Ok(out)
}

struct Record {
    kind: u8,
    raw_size: u64,
    size: u64,
    raw_crc: u32,
    crc: u32,
}

impl Record {
    fn read(input: &mut dyn Read) -> Result<Self> {
        let mut head = [0; RECORD_HEADER];
        input.read_exact(&mut head)?;
        let long = |at| u64::from_le_bytes(std::array::from_fn(|i| head[at + i]));
        let short = |at| u32::from_le_bytes(std::array::from_fn(|i| head[at + i]));
        Ok(Self {
            kind: head[0],
            raw_size: long(1),
            size: long(9),
            raw_crc: short(17),
            crc: short(21),
        })
    }

    fn unpack(&self, data: &[u8]) -> Result<Vec<u8>> {
        check_crc(self.crc, crc32fast::hash(data))?;
        let out = unpack_core(data, self.raw_size)?;
        check_crc(self.raw_crc, crc32fast::hash(&out))?;
        Ok(out)
    }
}

fn check_crc(expected: u32, actual: u32) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(FarcError::CrcMismatch { expected, actual })
    }
}

fn copy_record(record: &Record, input: &mut dyn Read, output: &mut dyn Write) -> Result<()> {
    if record.size != record.raw_size {
        return Err(corrupted("size mismatch"));
    }
    let mut buffer = vec![0; 256 << 10];
    let mut crc = crc32fast::Hasher::new();
    let mut left = record.size;
    while left != 0 {
        let n = left.min(buffer.len() as u64) as usize;
        input.read_exact(&mut buffer[..n])?;
        crc.update(&buffer[..n]);
        output.write_all(&buffer[..n])?;
        left -= n as u64;
    }
    check_crc(record.raw_crc, crc.finalize())
}

/// Unpacked records in stream order.
#[derive(Default)]
struct Queue {
    jobs: VecDeque<Job>,
    bytes: u64,
    /// Jobs that are more than a copy.
    packed: usize,
}

struct Job {
    size: u64,
    packed: bool,
    data: Receiver<Result<Vec<u8>>>,
}

impl Queue {
    fn push(&mut self, size: u64, packed: bool) -> Sender<Result<Vec<u8>>> {
        let (tx, data) = mpsc::channel();
        self.bytes += size;
        self.packed += usize::from(packed);
        self.jobs.push_back(Job { size, packed, data });
        tx
    }

    /// Writes records until at most `packed` packed ones and `bytes` bytes remain.
    fn drain(&mut self, packed: usize, bytes: u64, output: &mut dyn Write) -> Result<u64> {
        let mut written = 0;
        while self.packed > packed || self.bytes > bytes || self.jobs.len() > MAX_JOBS {
            let Some(job) = self.jobs.pop_front() else {
                break;
            };
            self.bytes -= job.size;
            self.packed -= usize::from(job.packed);
            let data = job.data.recv().map_err(|_| corrupted("worker failed"))??;
            output.write_all(&data)?;
            written += job.size;
        }
        Ok(written)
    }

    fn finish(&mut self, output: &mut dyn Write) -> Result<u64> {
        self.drain(0, 0, output)
    }
}

/// Decode a complete `fmp4` stream and return the number of bytes written.
pub fn decode_fmp4_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(corrupted("missing signature"));
    }
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(16);
    std::thread::scope(|scope| {
        let mut queue = Queue::default();
        let mut written = 0;
        loop {
            let record = Record::read(input)?;
            match record.kind {
                // Short stored records must not hold up the packed ones around them.
                0 if record.raw_size <= MAX_QUEUED_COPY => {
                    written += queue.drain(workers, MAX_QUEUED, output)?;
                    let mut data = Vec::with_capacity(record.raw_size as usize);
                    copy_record(&record, input, &mut data)?;
                    // Cannot fail, the queue holds the receiver.
                    let _ = queue.push(record.raw_size, false).send(Ok(data));
                }
                0 => {
                    written += queue.finish(output)?;
                    copy_record(&record, input, output)?;
                    written += record.raw_size;
                }
                1 => {
                    if record.size > MAX_CORE || record.raw_size > MAX_CORE {
                        return Err(corrupted("record is too large"));
                    }
                    let room = MAX_QUEUED - record.raw_size;
                    written += queue.drain(workers - 1, room, output)?;
                    let mut data = Vec::new();
                    (&mut *input).take(record.size).read_to_end(&mut data)?;
                    if data.len() as u64 != record.size {
                        return Err(FarcError::UnexpectedEof("fmp4 record"));
                    }
                    let tx = queue.push(record.raw_size, true);
                    scope.spawn(move || tx.send(record.unpack(&data)));
                }
                0xFF => return Ok(written + queue.finish(output)?),
                kind => return Err(corrupted(format!("unknown record type {kind}"))),
            }
        }
    })
}

/// Decoder of the `fmp4` method.
pub struct Fmp4Codec;

impl CodecDecoder for Fmp4Codec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "fmp4".to_string(),
            kind: CodecKind::Native,
            description: "Native fmp4 (H.264 CABAC recompression) decoder".to_string(),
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
        decode_fmp4_stream(input, output)
    }
}
