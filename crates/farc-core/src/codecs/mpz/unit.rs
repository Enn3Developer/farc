//! The unit loop of the decoder: unit flags, verbatim
//! sections with their ancillary-bit and byte-run models, and the output of
//! queued frames.
//!
//! # Units
//! The coded stream is a sequence of *units*; one call of the unit decoder
//! decodes one unit and reports whether the stream continues:
//!
//! ```text
//! unit    := section* (frame | end)
//! frame   := flag(0)  Process + frame writer
//! section := flag(1)  ancillary  [flush of all queued frames]  run
//! end     := flag(1)  ancillary  [flush]  (bytes still allowed <= 0)
//! run     := byte* END_OF_RUN
//! ```
//!
//! The *flag* is one adaptive bit ([`UnitModel::section_flag`]).  A section
//! stands for non-MP3 data between frames: first the ancillary bits of the
//! last frame (the stuffing between the end of its Huffman data and the end
//! of the frame) are decoded and put back into the frame writer's buffer,
//! then every frame still waiting in the writer's queue is output (the
//! writer normally keeps the last frames back because later frames may
//! still put main data into them; at a discontinuity nothing can), and then
//! the verbatim bytes follow.  The end of the stream is a section at which
//! the number of bytes the header allows ([`Mp3::output_remaining`]) is no
//! longer positive; then the unit decoder returns `false` and the rest of the
//! input is copied to the output by the caller.
//!
//! # Models (all adaptive [`Bit`]s, see `rc.rs`)
//! * section flag: one bit, rate `R28`, eps 16;
//! * verbatim byte: a 9-bit binary tree over `0..=256` (256 = end of run),
//!   order 0 (no context), rate `R250`, eps 163;
//! * ancillary length, coded only if a frame precedes the section: a bit
//!   "length = the free space the frame leaves in the reservoir" (rate `R28`,
//!   eps 16), else the length in bytes as an 11-bit tree over `0..0x7a2`
//!   (rate `R28`, eps 16), turned into bits so that the frame's main data
//!   plus the ancillary bits end on a byte boundary;
//! * ancillary bits: one bit per ancillary bit, context = byte index
//!   (capped at 127), bit index within the byte, parity of the ancillary
//!   bits coded inside frames since the last section, and the last 7 bits;
//!   a context that was never used starts as a copy of the same context of
//!   the previous byte index; rate `R20`, eps 16.  Process uses
//!   the same models for the ancillary bits in front of each frame
//!   ([`AncillaryModel::decode_frame_ancillary`]).

use super::mp3::{Ancillary, Mp3, ANCILLARY_LEN, QUEUE_LEN, WRITE_BUF_LEN};
use super::rc::{tree_bounded, Bit, RangeDecoder, Rates, R20, R250, R28};
use super::stream::Decoder;

/// Symbol of the verbatim-byte tree that ends a run.
const END_OF_RUN: u32 = 256;

/// Upper bound (exclusive) of the ancillary length in bytes (11-bit tree).
const ANCILLARY_LENGTH_BOUND: i32 = 0x7a2;

/// Byte positions with their own ancillary contexts (later bytes share the
/// last one).
const ANCILLARY_POSITIONS: usize = 128;

/// Ancillary bit contexts `[byte index][bit index][parity][last 7 bits]`.
type AncillaryContexts = [[[[Bit; 128]; 2]; 8]; ANCILLARY_POSITIONS];

/// The decoder's output stream: bytes written so far and the size limit
/// (`original size + input size`, capped by the caller's limit).
pub(crate) struct Output {
    pub(crate) data: Vec<u8>,
    limit: usize,
}

impl Output {
    pub(crate) fn new(limit: usize) -> Self {
        Output { data: Vec::new(), limit }
    }

    pub(crate) fn len(&self) -> usize {
        self.data.len()
    }

    /// `fputc` on the output stream.
    #[inline]
    pub(crate) fn put(&mut self, b: u8) -> Result<(), String> {
        if self.data.len() >= self.limit {
            return Err(Self::limit_error());
        }
        self.data.push(b);
        Ok(())
    }

    pub(crate) fn put_slice(&mut self, d: &[u8]) -> Result<(), String> {
        if d.len() > self.limit - self.data.len() {
            return Err(Self::limit_error());
        }
        self.data.extend_from_slice(d);
        Ok(())
    }

    fn limit_error() -> String {
        "mpz: output exceeds limit".into()
    }
}

/// The frame part of a unit: Process (`process.rs`) and the frame writer
/// (`writer.rs`).  The unit loop calls `process` and then
/// `write_frame` once per frame unit.
pub(crate) trait FrameCodec {
    /// Process: decode the next frame into `mp3`
    /// (header, side info, scale factors, spectrum, ancillary bits and
    /// [`Ancillary::expected_bits`]).  The ancillary part is
    /// [`AncillaryModel::decode_frame_ancillary`]; the `part2_3_length`
    /// model sets [`AncillaryModel::frame_bits`].
    fn process(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        mp3: &mut Mp3,
        ancillary: &mut AncillaryModel,
    ) -> Result<(), String>;

    /// Serialise the frame in `mp3` into
    /// the writer's buffer and queue, outputting the frames that are
    /// complete (see [`output_oldest_frame`]).
    fn write_frame(&mut self, mp3: &mut Mp3, out: &mut Output) -> Result<(), String>;
}

/// Models of the unit loop kept in the front end's driver object (not in
/// the model object): pointers at driver `+4` and `+8`, allocated and
/// initialised by init.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct UnitModel {
    /// Driver `[+4]` 1 = a section follows, 0 = a frame (rate `R28`, eps 16).
    pub(crate) section_flag: Bit,
    /// Driver `[+8]` (0x200 slots) Verbatim byte, 9-bit tree in heap order
    /// (node 1 = root; slot 0 unused), symbols `0..=256` (rate `R250`, eps
    /// 163).
    pub(crate) byte_tree: [Bit; 512],
}

impl UnitModel {
    pub(crate) fn new() -> Self {
        UnitModel { section_flag: Bit::default(), byte_tree: [Bit::default(); 512] }
    }
}

/// Models and state of the ancillary bits (model object `0x6fefc..0x171f10`,
/// shared by the unit loop and Process).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AncillaryModel {
    /// Main-data bits (Σ `part2_3_length`) of the frame decoded
    /// last, set by the `part2_3_length` model during Process; -1 at init and after a
    /// section.
    pub(crate) frame_bits: i32,
    /// [`Self::frame_bits`] of the frame whose ancillary bits are
    /// coded next (copied by Process after its ancillary bits); -1 = no
    /// frame, nothing to code.  Its low 3 bits align the ancillary length.
    pub(crate) pending_frame_bits: i32,
    /// Ancillary bits coded inside frames (by Process) since the
    /// last section; its parity selects the context set.  Zeroed by init
    /// and by every section.
    pub(crate) coded_bits: i32,
    /// "The ancillary length equals [`Ancillary::expected_bits`]"
    /// (rate `R28`, eps 16).
    pub(crate) fills_reservoir: Bit,
    /// Otherwise the length in bytes: 11-bit tree in heap order,
    /// values `0..0x7a2` (rate `R28`, eps 16).
    pub(crate) length_tree: Box<[Bit; 2048]>,
    /// Bit contexts `[min(byte, 127)][bit][parity][last 7 bits]`
    /// (rate `R20`, eps 16).
    pub(crate) contexts: Box<AncillaryContexts>,
}

impl AncillaryModel {
    /// Fresh model.
    pub(crate) fn new() -> Self {
        let contexts: Box<[[[[Bit; 128]; 2]; 8]]> =
            vec![[[[Bit::default(); 128]; 2]; 8]; ANCILLARY_POSITIONS].into_boxed_slice();
        let length_tree: Box<[Bit]> = vec![Bit::default(); 2048].into_boxed_slice();
        AncillaryModel {
            frame_bits: -1,
            pending_frame_bits: -1,
            coded_bits: 0,
            fills_reservoir: Bit::default(),
            length_tree: length_tree.try_into().expect("2048 slots"),
            contexts: contexts.try_into().expect("128 positions"),
        }
    }

    /// Ancillary length in bits of the pending frame (requires
    /// `pending_frame_bits >= 0`).
    fn decode_length(&mut self, rc: &mut RangeDecoder, rates: &Rates, expected_bits: i32) -> i32 {
        let t = &rates.t[R28];
        if rc.bit(&mut self.fills_reservoir, t, 16) != 0 {
            return expected_bits;
        }
        let bytes = tree_bounded(rc, &mut self.length_tree[..], 11, -1, ANCILLARY_LENGTH_BOUND, t, 16);
        bytes as i32 * 8 + (self.pending_frame_bits.wrapping_neg() & 7)
    }

    /// Decode `anc.bits` ancillary bits into `anc.bytes`, MSB first (a
    /// partial last byte holds its bits in its high bits).
    fn decode_bits(&mut self, rc: &mut RangeDecoder, rates: &Rates, anc: &mut Ancillary) -> Result<(), String> {
        let bits = anc.bits;
        if bits <= 0 {
            return Ok(());
        }
        let bits = bits as usize;
        let nbytes = bits.div_ceil(8);
        if nbytes > ANCILLARY_LEN {
            return Err(format!("mpz: ancillary data of {bits} bits"));
        }
        let t = &rates.t[R20];
        let parity = (self.coded_bits & 1) as usize;
        let mut history = 0usize;
        for (i, out) in anc.bytes[..nbytes].iter_mut().enumerate() {
            let pos = i.min(ANCILLARY_POSITIONS - 1);
            let mut byte = 0u8;
            for j in 0..(bits - 8 * i).min(8) {
                let h = history & 0x7f;
                if i > 0 && self.contexts[pos][j][parity][h].n == 1 {
                    self.contexts[pos][j][parity][h] = self.contexts[pos - 1][j][parity][h];
                }
                let bit = rc.bit(&mut self.contexts[pos][j][parity][h], t, 16);
                byte |= (bit as u8) << (7 - j);
                history = history << 1 | bit as usize;
            }
            *out = byte;
        }
        Ok(())
    }

    /// Start of a section: the ancillary bits of
    /// the last frame into `anc` (`bits` = -1 if there is no such frame),
    /// then reset the per-frame-run state.
    pub(crate) fn decode_section_ancillary(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        anc: &mut Ancillary,
    ) -> Result<(), String> {
        anc.bits = if self.pending_frame_bits < 0 {
            -1
        } else {
            self.decode_length(rc, rates, anc.expected_bits)
        };
        self.decode_bits(rc, rates, anc)?;
        self.coded_bits = 0;
        self.frame_bits = -1;
        self.pending_frame_bits = -1;
        Ok(())
    }

    /// The ancillary bits in front of a frame, as decoded by
    /// Process (normal mode, after the `part2_3_length` model has set
    /// [`Self::frame_bits`] for the new frame): the
    /// stuffing that follows the previous frame's Huffman data.
    pub(crate) fn decode_frame_ancillary(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        anc: &mut Ancillary,
    ) -> Result<(), String> {
        anc.bits = if self.pending_frame_bits < 0 {
            -1
        } else {
            self.decode_length(rc, rates, anc.expected_bits)
        };
        self.pending_frame_bits = self.frame_bits;
        if anc.bits > 0 {
            self.decode_bits(rc, rates, anc)?;
            self.coded_bits = self.coded_bits.wrapping_add(anc.bits);
        }
        Ok(())
    }
}

/// OR `v` (at most 8 significant bits) into the writer buffer at bit
/// position `pos` (byte `pos >> 3`, shifted by `pos & 7`).
fn or_bits(buf: &mut [u8; WRITE_BUF_LEN], pos: i32, v: u32) -> Result<(), String> {
    let bad = || format!("mpz: ancillary bits outside the frame buffer (bit {pos})");
    let i = usize::try_from(pos >> 3).map_err(|_| bad())?;
    let v = v << (pos & 7);
    *buf.get_mut(i).ok_or_else(bad)? |= v as u8;
    if v >> 8 != 0 {
        *buf.get_mut(i + 1).ok_or_else(bad)? |= (v >> 8) as u8;
    }
    Ok(())
}

/// Put the section's ancillary bits back into the writer buffer, right above
/// the write cursor: bits
/// `bit_pos .. bit_pos + bits` are the tail of the last written frame's
/// main-data area, in stream order from the highest position down.  The
/// cursor itself does not move.
fn place_ancillary(mp3: &mut Mp3) -> Result<(), String> {
    let anc = &mp3.ancillary;
    let bits = anc.bits;
    if bits <= 0 {
        return Ok(());
    }
    let buf = &mut mp3.writer.buf;
    let mut pos = mp3.writer.bit_pos.checked_add(bits).ok_or("mpz: ancillary bit count overflow")?;
    let full = ((bits - 1) / 8) as usize;
    for &b in &anc.bytes[..full] {
        pos -= 8;
        or_bits(buf, pos, b as u32)?;
    }
    let rest = bits - 8 * full as i32;
    pos -= rest;
    let last = *anc.bytes.get(full).ok_or("mpz: ancillary data too long")?;
    or_bits(buf, pos, (last >> (bits.wrapping_neg() & 7)) as u32)
}

/// Output the oldest frame of the writer's queue: its header and side info,
/// then its main data from the buffer (read downwards from
/// [`super::mp3::BitWriter::flush_pos`]).  Bytes are only output while
/// [`Mp3::output_remaining`] is nonzero; the queue advances regardless.
/// Used by the unit loop and by the frame writer.
pub(crate) fn output_oldest_frame(mp3: &mut Mp3, out: &mut Output) -> Result<(), String> {
    let q = &mut mp3.queue;
    q.frames_written = q.frames_written.wrapping_add(1);
    let slot = &q.slots[q.read as usize % QUEUE_LEN];
    for k in 0..slot.head_len.max(0) as usize {
        if mp3.output_remaining != 0 {
            out.put(*slot.head.get(k).ok_or("mpz: queued frame header too long")?)?;
            mp3.output_remaining -= 1;
        }
    }
    let flush = mp3.writer.flush_pos;
    for k in 0..slot.main_len.max(0) {
        if mp3.output_remaining != 0 {
            let b = usize::try_from(flush.wrapping_sub(k))
                .ok()
                .and_then(|i| mp3.writer.buf.get(i))
                .ok_or("mpz: queued frame outside the frame buffer")?;
            out.put(*b)?;
            mp3.output_remaining -= 1;
        }
    }
    mp3.writer.flush_pos = flush.wrapping_sub(slot.main_len);
    q.read = (q.read + 1) % QUEUE_LEN as u16;
    Ok(())
}

/// Extra units (frames plus sections) a stream may decode beyond one per
/// output byte before it is rejected as corrupt.  Valid streams decode far
/// fewer units than they output bytes: every frame is eventually output
/// with at least its 4-byte header, the writer holds back at most
/// [`QUEUE_LEN`] frames, and a section stands for at least one verbatim
/// byte or ends the stream.  A corrupt stream can loop without output
/// (empty sections, or frames once the header's byte budget is used up);
/// the bound stops it after a bounded amount of work, and the total work is
/// otherwise proportional to the (limited) output.
const UNIT_SLACK: u64 = 1 << 14;

impl<C: FrameCodec> Decoder<'_, C> {
    /// Decode one unit.  `Ok(true)`: a frame was decoded and
    /// more units follow; `Ok(false)`: end of the stream (call
    /// [`Decoder::finish`]).
    pub(crate) fn decode_unit(&mut self) -> Result<bool, String> {
        loop {
            self.steps += 1;
            if self.steps > UNIT_SLACK + self.out.len() as u64 {
                return Err("mpz: corrupt stream (units without output)".into());
            }
            if self.rc.bit(&mut self.units.section_flag, &self.rates.t[R28], 16) == 0 {
                self.codec.process(&mut self.rc, &self.rates, &mut self.mp3, &mut self.ancillary)?;
                self.codec.write_frame(&mut self.mp3, &mut self.out)?;
                self.frames += 1;
                return Ok(true);
            }
            self.ancillary.decode_section_ancillary(&mut self.rc, &self.rates, &mut self.mp3.ancillary)?;
            if self.mp3.queue.read != self.mp3.queue.write {
                place_ancillary(&mut self.mp3)?;
                while self.mp3.queue.read != self.mp3.queue.write {
                    output_oldest_frame(&mut self.mp3, &mut self.out)?;
                }
            }
            // The format tests the unsigned counter as a signed value.
            if self.mp3.output_remaining as i32 <= 0 {
                return Ok(false);
            }
            self.decode_run()?;
        }
    }

    /// A run of verbatim bytes up to [`END_OF_RUN`].
    /// The byte budget is decremented without check (it was positive when
    /// the run started).
    fn decode_run(&mut self) -> Result<(), String> {
        let t = &self.rates.t[R250];
        loop {
            let sym = tree_bounded(&mut self.rc, &mut self.units.byte_tree, 9, -1, END_OF_RUN as i32 + 1, t, 163);
            if sym == END_OF_RUN {
                return Ok(());
            }
            self.out.put(sym as u8)?;
            self.mp3.output_remaining = self.mp3.output_remaining.wrapping_sub(1);
        }
    }
}
