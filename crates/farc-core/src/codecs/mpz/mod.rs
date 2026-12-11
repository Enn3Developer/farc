//! Hand-written MpzSlimmer decoder.
//!
//! # The `.mpz` format
//! MpzSlimmer recompresses MP3 files losslessly: MP3 frames are re-coded
//! field by field with adaptive binary context models and a range coder,
//! anything else is coded as verbatim bytes; decoding re-creates the exact
//! original bitstream.
//!
//! ## Container (`stream.rs`)
//! A stream starts with a little-endian u32 magic:
//! * `0x00050405` *stored*: the rest of the input is the original with every
//!   byte inverted (`!b`);
//! * `0x01050405` *coded*: three more u32 follow, `original_size`,
//!   `frame_count` (informational) and `flags` (Process mode bits, 0 in all
//!   reference streams), then the range-coded data from offset 16.  Input
//!   bytes the range decoder has not consumed when the end marker is
//!   decoded are copied to the output unchanged.
//!
//! Output is limited to `original_size + input length` (and to the caller's
//! limit); exceeding it is an error.
//!
//! ## Range coder and models (`rc.rs`)
//! LZMA-style range decoder (32-bit range, byte-wise renormalisation, 5
//! start bytes); all symbols are binary decisions or bit trees of adaptive
//! bits with state-dependent learning rates.
//!
//! ## Units (`unit.rs`)
//! The coded data is a sequence of units, each one flag bit: 0 = an MP3
//! frame, 1 = a section of non-MP3 data (ancillary bits of the last frame,
//! output of all frames the writer still holds back, then a run of verbatim
//! bytes ended by an end-of-run symbol).  A section at which the header's
//! byte budget is used up ends the stream.
//!
//! ## Frames
//! Process (`process.rs`) decodes one frame into the `MP3`
//! object (`mp3.rs`: header, side info, scale factors, the 2×2×576
//! quantised spectrum, ancillary bits):
//! * header fields and side info are predicted from the previous frame
//!   (`sideinfo.rs`: per-field adaptive bits / bounded bit trees, block-type
//!   state machine, scfsi and scale-factor contexts from the previous
//!   granule and neighbouring bands);
//! * the spectrum (`spectral.rs`, `spectral_coef.rs`) is coded line by line:
//!   the run extents (last non-zero line, start of the ±1 tail) and
//!   `big_values` first, then per line a zero flag, a binarised magnitude
//!   and a sign, each an adaptive bit refined by an interpolating APM, with
//!   contexts from the previous granules' values at the same line, the
//!   previous lines, the scale factor and the band.  Huffman `table_select`
//!   and region counts are coded relative to the encoder's cheapest table,
//!   which the decoder re-derives from the spectrum (`spectral_tables.rs`);
//! * `part2_3_length` is recomputed from the spectrum and the Huffman code
//!   lengths, plus a coded correction (`part23.rs`); ancillary bits (data
//!   after the Huffman data inside main data) are coded with their own model
//!   (`unit.rs`).
//!
//! The frame writer (`writer.rs`) serialises the frame with the ISO 11172-3
//! code tables (`huffman.rs`): header, optional CRC, side info, scale factors
//! and Huffman data, with the main data placed back into the bit reservoir
//! of earlier frames.  Frames are queued and output once no later frame can
//! put main data into them (the reservoir reaches back at most 511 bytes), so
//! output lags behind decoding by a few frames (8 at 320 kbps).
//!
//! Only the decode direction exists.  No floating point is involved.

pub(crate) mod huffman;
pub(crate) mod mp3;
pub(crate) mod part23;
pub(crate) mod process;
pub(crate) mod rc;
pub(crate) mod sideinfo;
pub(crate) mod spectral;
pub(crate) mod spectral_coef;
pub(crate) mod spectral_tables;
pub(crate) mod stream;
pub(crate) mod unit;
pub(crate) mod writer;

/// Default output limit of [`decode_mpz`] (1 GiB).
pub const DEFAULT_MAX_OUTPUT: usize = 1 << 30;

/// Decode a complete `.mpz` stream (output limit [`DEFAULT_MAX_OUTPUT`]).
pub fn decode_mpz(input: &[u8]) -> Result<Vec<u8>, String> {
    decode_mpz_with_limit(input, DEFAULT_MAX_OUTPUT)
}

/// Decode a complete `.mpz` stream; fails if the output would exceed
/// `max_output` bytes (or `original_size + input.len()`), or on corrupt
/// input.  Never panics; the work is bounded by the output size (see
/// `unit::UNIT_SLACK`).
pub fn decode_mpz_with_limit(input: &[u8], max_output: usize) -> Result<Vec<u8>, String> {
    stream::decode_with(input, max_output, process::Codec::new)
}

/// FreeArc codec `mpz`: one MpzSlimmer stream per block (FitGirl runs it
/// inside `4x4`, one stream per chunk).
pub struct MpzCodec;

impl crate::codec::CodecDecoder for MpzCodec {
    fn info(&self) -> crate::codec::CodecInfo {
        crate::codec::CodecInfo {
            name: "mpz".to_string(),
            kind: crate::codec::CodecKind::Native,
            available: true,
            description: "MpzSlimmer lossless MP3 recompression (pure Rust)".to_string(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn std::io::Read,
        output: &mut dyn std::io::Write,
        _params: &[String],
        orig_size: Option<u64>,
    ) -> crate::error::Result<u64> {
        let mut raw = Vec::new();
        input.read_to_end(&mut raw)?;
        let limit = orig_size
            .map_or(DEFAULT_MAX_OUTPUT, |n| usize::try_from(n).unwrap_or(usize::MAX));
        let out = decode_mpz_with_limit(&raw, limit).map_err(|e| {
            crate::error::FarcError::CorruptedBlock { offset: 0, reason: format!("mpz: {e}") }
        })?;
        output.write_all(&out)?;
        Ok(out.len() as u64)
    }
}
