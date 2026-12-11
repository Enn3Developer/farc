//! The `.mpz` container: header, decoder set-up, the unit loop and the end
//! of the stream.

use super::mp3::Mp3;
use super::rc::{RangeDecoder, Rates};
use super::unit::{AncillaryModel, FrameCodec, Output, UnitModel};

/// Magic of a stored stream (the body is the original, bit-inverted).
pub(crate) const MAGIC_STORED: u32 = 0x0005_0405;
/// Magic of a coded stream.
pub(crate) const MAGIC_CODED: u32 = 0x0105_0405;
/// Size of the coded stream's header; the range decoder starts after it.
pub(crate) const HEADER_LEN: usize = 16;

/// Header of a coded stream: four little-endian u32 after the magic
/// `0x01050405`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamHeader {
    /// Size of the original file; caps the bytes the frame writer and the
    /// unit loop may output ([`Mp3::output_remaining`]).
    pub(crate) original_size: u32,
    /// Number of MP3 frames as counted by the encoder (not used by the
    /// decoder).
    pub(crate) frame_count: u32,
    /// Encoder options: bit 0 selects derived side info, the rest (`>> 1`)
    /// the interleave mode of Process; the reference streams use neither
    /// (see `SpectralMode`).
    pub(crate) flags: u32,
}

/// What the first bytes of the input say.
pub(crate) enum Container<'a> {
    /// Magic `0x00050405`: the body, bit-inverted.
    Stored(&'a [u8]),
    Coded(StreamHeader),
}

fn word(input: &[u8], at: usize) -> Option<u32> {
    let b = input.get(at..at + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub(crate) fn parse_container(input: &[u8]) -> Result<Container<'_>, String> {
    let magic = word(input, 0).ok_or("mpz: input too short")?;
    match magic {
        MAGIC_STORED => Ok(Container::Stored(&input[4..])),
        MAGIC_CODED => {
            let field = |k: usize| word(input, 4 * k).ok_or("mpz: truncated header");
            Ok(Container::Coded(StreamHeader {
                original_size: field(1)?,
                frame_count: field(2)?,
                flags: field(3)?,
            }))
        }
        _ => Err(format!("mpz: bad magic {magic:08x}")),
    }
}

/// The decoder: range decoder, `MP3` state, unit models and the frame
/// models behind `C`.
pub(crate) struct Decoder<'a, C> {
    /// Range decoder over the whole input.
    pub(crate) rc: RangeDecoder<'a>,
    /// Adaptation-rate tables.
    pub(crate) rates: Rates,
    /// The `MP3` state (frame, writer, queue).
    pub(crate) mp3: Mp3,
    /// Ancillary-bit models.
    pub(crate) ancillary: AncillaryModel,
    /// Unit flag and verbatim byte models.
    pub(crate) units: UnitModel,
    /// Frame decoder (Process + writer) and the models it owns.
    pub(crate) codec: C,
    pub(crate) out: Output,
    /// Frames decoded (counted after each frame unit).
    pub(crate) frames: u32,
    /// Units and sections decoded, for the work bound (`decode_unit`).
    pub(crate) steps: u64,
}

impl<'a, C: FrameCodec> Decoder<'a, C> {
    /// Set up decoding of a coded stream: every adaptive bit starts at
    /// `(0x4000, 1)`, and
    /// * the `MP3` part: output budget = original size, empty writer buffer
    ///   (`bit_pos` 0x3e000, `flush_pos` 0x7bff), empty queue,
    ///   `expected_bits` -1, `reservoir_reset`, the LSF scale-factor tables
    ///   ([`Mp3::new`]);
    /// * the ancillary state ([`AncillaryModel::new`]);
    /// * the Process / spectral state (the eight coefficient models, the
    ///   mode flags from the header, the rate-control counters), owned by
    ///   the codec `C`;
    /// * the range decoder (range `0xffffffff`, code = the first five bytes
    ///   after the header).
    pub(crate) fn new(
        input: &'a [u8],
        header: &StreamHeader,
        max_output: usize,
        codec: C,
    ) -> Result<Self, String> {
        let size = header.original_size as usize;
        if size > max_output {
            return Err(format!("mpz: original size {size} exceeds limit {max_output}"));
        }
        let mut out = Output::new(size.saturating_add(input.len()).min(max_output));
        let _ = out.data.try_reserve(size);
        Ok(Decoder {
            rc: RangeDecoder::new(input, HEADER_LEN),
            rates: Rates::new(),
            mp3: Mp3::new(header.original_size),
            ancillary: AncillaryModel::new(),
            units: UnitModel::new(),
            codec,
            out,
            frames: 0,
            steps: 0,
        })
    }

    /// End of the stream: the input bytes after the
    /// range decoder's position are copied to the output.
    pub(crate) fn finish(mut self) -> Result<Vec<u8>, String> {
        let rest = self.rc.rest();
        self.out.put_slice(rest)?;
        Ok(self.out.data)
    }
}

/// Decode a complete `.mpz` stream with the frame models made by
/// `make_codec` from the header.
pub(crate) fn decode_with<C: FrameCodec>(
    input: &[u8],
    max_output: usize,
    make_codec: impl FnOnce(&StreamHeader) -> C,
) -> Result<Vec<u8>, String> {
    match parse_container(input)? {
        Container::Stored(body) => {
            if body.len() > max_output {
                return Err("mpz: output exceeds limit".into());
            }
            Ok(body.iter().map(|b| !b).collect())
        }
        Container::Coded(header) => {
            let codec = make_codec(&header);
            let mut d = Decoder::new(input, &header, max_output, codec)?;
            while d.decode_unit()? {}
            d.finish()
        }
    }
}
