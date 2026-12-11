//! The `MP3` base-class object of MpzSlimmer: frame header, side info,
//! scale factors and spectrum of the frame being coded, plus the frame
//! writer's state (bit reservoir buffer, queue of frames waiting for output).
//!
//! On the decode path `Process` (`process.rs`) fills these fields from the
//! model and the frame writer (`writer.rs`) serialises them.
//!
//! The side-info fields use the ISO 11172-3 / 13818-3 field widths.  The
//! writer shifts values into the bitstream unmasked, so every decoder that
//! fills a field must keep it within its width; this holds for all
//! reference streams.
//!
//! Per frame the header, side info, scale factors and spectrum are cleared,
//! decoded, and then emitted by the writer.
//!
//! The frame writer keeps the output in [`BitWriter::buf`] *backwards*: the
//! write cursor [`BitWriter::bit_pos`] decreases, so reading the buffer from
//! high to low addresses gives the MP3 stream.  Header + side info of a frame
//! are moved out of the buffer into a [`PendingFrame`] slot right after they
//! are written, which leaves only main data (bit reservoir) in the buffer;
//! frames are output once no later frame can still put main data into them.


/// Size of [`BitWriter::buf`].
pub(crate) const WRITE_BUF_LEN: usize = 0x8000;
/// Size of [`Ancillary::bytes`].
pub(crate) const ANCILLARY_LEN: usize = 0x1000;
/// Number of [`FrameQueue::slots`] (indices are 9-bit).
pub(crate) const QUEUE_LEN: usize = 512;
/// Capacity of [`PendingFrame::head`] (header 4 + CRC 2 + side info <= 32).
pub(crate) const HEAD_CAP: usize = 40;
/// Spectral lines per granule and channel.
pub(crate) const LINES: usize = 576;

/// MPEG audio frame header: the u32 whose big-endian bytes are the four
/// header bytes of the stream (so little-endian byte 3 is 0xff, byte 2 holds
/// ID/layer/protection, byte 1 bitrate/sampling frequency/padding/private,
/// byte 0 mode..emphasis).  The writer emits it as 32 bits.
///
/// The optional CRC (protection_bit == 0) is not a decode-path field:
/// The writer emits the low 16 bits of this word as a placeholder after the
/// header and, once the side info is written, overwrites the placeholder in
/// the buffer with a CRC-16 it computes itself (poly 0x8005, init 0xffff, over
/// header bytes 2..3 and the side info).  Protected frames do not occur in
/// the reference data, so this path is untested.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct FrameHeader(pub(crate) u32);

impl FrameHeader {
    /// 11-bit frame sync (0x7ff in every frame that reaches the writer).
    #[allow(dead_code)] // completes the header description
    pub(crate) fn sync(self) -> u32 {
        self.0 >> 21
    }
    /// Bit 20: 1 for MPEG-1/2, 0 for MPEG-2.5 (selects the sampling-rate row).
    pub(crate) fn not_mpeg25(self) -> bool {
        self.0 >> 20 & 1 != 0
    }
    /// `ID` (bit 19): 1 = MPEG-1 (2 granules), 0 = MPEG-2/2.5 LSF (1 granule).
    pub(crate) fn is_mpeg1(self) -> bool {
        self.0 >> 19 & 1 != 0
    }
    /// `layer` (bits 17..19): 1 = Layer III.
    #[allow(dead_code)] // completes the header description
    pub(crate) fn layer(self) -> u32 {
        self.0 >> 17 & 3
    }
    /// `protection_bit` (bit 16): 0 = a CRC follows the header.
    pub(crate) fn protection_bit(self) -> bool {
        self.0 >> 16 & 1 != 0
    }
    /// `bitrate_index` (bits 12..16).
    pub(crate) fn bitrate_index(self) -> u32 {
        self.0 >> 12 & 15
    }
    /// `sampling_frequency` (bits 10..12).
    pub(crate) fn sampling_frequency(self) -> u32 {
        self.0 >> 10 & 3
    }
    /// `padding_bit` (bit 9).
    pub(crate) fn padding_bit(self) -> bool {
        self.0 >> 9 & 1 != 0
    }
    /// `private_bit` (bit 8).
    #[allow(dead_code)] // completes the header description
    pub(crate) fn private_bit(self) -> bool {
        self.0 >> 8 & 1 != 0
    }
    /// `mode` (bits 6..8): 0 stereo, 1 joint stereo, 2 dual channel, 3 single channel.
    pub(crate) fn mode(self) -> u32 {
        self.0 >> 6 & 3
    }
    /// `mode_extension` (bits 4..6): bit 0 intensity stereo, bit 1 M/S stereo.
    pub(crate) fn mode_extension(self) -> u32 {
        self.0 >> 4 & 3
    }
    /// `copyright` (bit 3).
    #[allow(dead_code)] // completes the header description
    pub(crate) fn copyright(self) -> bool {
        self.0 >> 3 & 1 != 0
    }
    /// `original/home` (bit 2).
    #[allow(dead_code)] // completes the header description
    pub(crate) fn original(self) -> bool {
        self.0 >> 2 & 1 != 0
    }
    /// `emphasis` (bits 0..2).
    #[allow(dead_code)] // completes the header description
    pub(crate) fn emphasis(self) -> u32 {
        self.0 & 3
    }
    /// Number of channels (1 for single channel mode, else 2).
    pub(crate) fn channels(self) -> usize {
        if self.mode() == 3 { 1 } else { 2 }
    }
    /// Number of granules (2 for MPEG-1, 1 for MPEG-2/2.5).
    pub(crate) fn granules(self) -> usize {
        if self.is_mpeg1() { 2 } else { 1 }
    }
    /// Side-info length in bytes (32/17 MPEG-1, 17/9 LSF).
    pub(crate) fn side_info_len(self) -> usize {
        match (self.is_mpeg1(), self.channels()) {
            (true, 2) => 32,
            (true, _) => 17,
            (false, 2) => 17,
            (false, _) => 9,
        }
    }
}

/// Side info of one granule and channel, in bitstream order unless noted.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct GranuleChannel {
    /// Number of scale-factor bits (ISO `part2_length`: Σ slen
    /// over the coded scale factors, scfsi-shared bands excluded).  Not part
    /// of the bitstream: zeroed and (LSF) accumulated by Process itself,
    /// accumulated by the MPEG-1 scale-factor decoder, used by the
    /// `part2_3_length` model; the writer does not touch it.
    pub(crate) part2_length: u16,
    /// The 12-bit `part2_3_length` as written to the side info when
    /// [`SideInfo::part2_3_length_explicit`] is set (decoded verbatim by
    /// the `part2_3_length` model; [`Self::part2_3_length`] is then 0 and the main data is
    /// carried as [`Ancillary`] bits).
    pub(crate) coded_part2_3_length: u16,
    /// `part2_3_length` (12 bits): bits of scale factors + Huffman
    /// data.  Written to the side info unless `part2_3_length_explicit`;
    /// summed into [`SideInfo::total_part2_3_length`]; the main-data writers
    /// stop Huffman coding at this many bits.
    pub(crate) part2_3_length: u16,
    /// `big_values` (9 bits): pairs in the big-value region.
    pub(crate) big_values: u16,
    /// `global_gain` (8 bits).
    pub(crate) global_gain: u8,
    /// `scalefac_compress` (4 bits MPEG-1, 9 bits LSF; LSF looks
    /// it up in [`LSF_SLEN`] / [`LSF_SLEN_IS`]).
    pub(crate) scalefac_compress: u16,
    /// `window_switching_flag` (1 bit).
    pub(crate) window_switching_flag: bool,
    /// `block_type` (2 bits, only coded with window switching;
    /// 2 = short blocks).
    pub(crate) block_type: u8,
    /// `mixed_block_flag` (1 bit, only with window switching).
    pub(crate) mixed_block_flag: bool,
    /// `table_select[3]` (5 bits each).  With window switching only
    /// two are coded and the third is 0: the writer stores 0
    /// there; the model leaves it cleared.
    pub(crate) table_select: [u8; 3],
    /// `subblock_gain[3]` (3 bits each, only with window switching).
    pub(crate) subblock_gain: [u8; 3],
    /// `region0_count` (4 bits, coded without window switching).
    /// With window switching it is not coded and holds the implied value,
    /// 7 (MPEG-1, or LSF block_type != 2) or 5 (LSF block_type 2, also
    /// mixed).  The model stores it first; the writer
    /// stores it again.
    pub(crate) region0_count: u8,
    /// `region1_count` (3 bits, coded without window switching;
    /// 22 with it, set like `region0_count`).
    pub(crate) region1_count: u8,
    /// `preflag` (1 bit, coded for MPEG-1 only; for LSF the
    /// main-data writer sets it from bit 15 of the
    /// [`LSF_SLEN`] entry on every call, also while writing).
    pub(crate) preflag: bool,
    /// `scalefac_scale` (1 bit).
    pub(crate) scalefac_scale: bool,
    /// `count1table_select` (1 bit).
    pub(crate) count1table_select: bool,
}

/// Layer III side info (cleared by Process every frame).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub(crate) struct SideInfo {
    /// `main_data_begin` (9 bits MPEG-1, 8 bits LSF): bytes of this
    /// frame's main data that lie before the frame's own header.  Decoded by
    /// Process (also copied to `main_data_begin_used`), written to the side
    /// info by the writer.  (In derived-side-info mode Process instead sets
    /// both to `min(expected_bits / 8, 511)`; that mode does not occur in the
    /// reference data.)  Kept as i32: on corrupt input
    /// Process can produce values outside the field width, even negative
    /// ones, and the writer writes them unmasked.
    pub(crate) main_data_begin: i32,
    /// main_data_begin actually used for placing the main data.
    /// Process sets it equal to `main_data_begin` and uses it for
    /// [`Ancillary::expected_bits`]; the writer then overwrites it with 0
    /// while [`Mp3::reservoir_reset`] is set, else with `main_data_begin`,
    /// and starts the main data `8 * main_data_begin_used` bits above its
    /// entry [`BitWriter::bit_pos`].  i32 like `main_data_begin`.
    pub(crate) main_data_begin_used: i32,
    /// `private_bits` (MPEG-1: 5 bits mono / 3 stereo; LSF: 1 / 2).
    pub(crate) private_bits: u8,
    /// `scfsi[ch][band]` (1 bit each, MPEG-1 only).
    pub(crate) scfsi: [[bool; 4]; 2],
    /// Sum of `part2_3_length` over the frame's granules/channels;
    /// computed by the writer (zero before it).
    pub(crate) total_part2_3_length: u16,
    /// Set by the `part2_3_length` model when the frame's `part2_3_length` values
    /// are coded explicitly ([`GranuleChannel::coded_part2_3_length`]) instead
    /// of being implied by the Huffman data; such frames carry their main data
    /// verbatim as [`Ancillary`] bits.
    pub(crate) part2_3_length_explicit: bool,
    /// Per granule and channel side info, `[gr][ch]`.
    pub(crate) gc: [[GranuleChannel; 2]; 2],
}

/// Scale factors of one granule and channel (78 slots).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ScaleFactors {
    /// Slots 0..39.  MPEG-1: `scalefac_l[sfb]`, sfb 0..21 (mixed blocks: 0..8).
    /// LSF: *all* scale factors of the granule in bitstream order (the
    /// `nr_of_sfb` partitions of ISO 13818-3, at most 36), long or short.
    pub(crate) long: [u8; 39],
    /// Slots 39..78: MPEG-1 `scalefac_s[sfb][window]` (sfb 0..12, mixed:
    /// 3..12; slot `39 + 3*sfb + window`).  Unused for LSF.
    pub(crate) short: [[u8; 3]; 13],
}

impl Default for ScaleFactors {
    fn default() -> Self {
        ScaleFactors {
            long: [0; 39],
            short: [[0; 3]; 13],
        }
    }
}

/// The frame writer's bit reservoir.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct BitWriter {
    /// Output bytes, stored backwards (stream order = descending
    /// index).  A field of `n` bits is OR-ed in as a little-endian u32 at
    /// byte `(bit_pos - n) >> 3` shifted by `(bit_pos - n) & 7`, after which
    /// `bit_pos -= n`.  The writer zeroes the 0x800 bytes below the cursor
    /// before each frame (indices `(bit_pos-8)/8 - 0x800 ..= (bit_pos-8)/8`).
    /// Once `flush_pos < 0x4000` the lower half is copied
    /// onto the upper half and both positions move up by 0x4000 bytes.
    pub(crate) buf: Box<[u8; WRITE_BUF_LEN]>,
    /// Write cursor in bits into `buf` (decreasing; init 0x3e000).
    pub(crate) bit_pos: i32,
    /// Index in `buf` of the next byte to output (decreasing;
    /// init 0x7bff).
    pub(crate) flush_pos: i32,
}

/// Bits that are copied verbatim into the main-data area of a frame.
///
/// Normally these are the stuffing/ancillary bits between the end of the
/// previous frame's Huffman data and this frame's `main_data_begin` point:
/// the writer places them so that they end exactly at the main-data start.
/// For frames with [`SideInfo::part2_3_length_explicit`] no Huffman data is
/// written at all and the bits are placed to end at the frame's own data
/// start (the writer's `bit_pos` on entry) instead.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Ancillary {
    /// The bits, MSB first; a partial last byte holds its bits in
    /// its high bits (the unit decoder shifts them down when it places
    /// them).
    pub(crate) bytes: Box<[u8; ANCILLARY_LEN]>,
    /// Number of valid bits in `bytes`; -1 when none are coded
    /// (unit decoder / Process set -1 when the model has no ancillary state).
    pub(crate) bits: i32,
    /// Free bits the current frame leaves in the reservoir:
    /// `8 * (main_data_begin_used + frame bytes - 4 - CRC - side info) -
    /// Σ part2_3_length`, computed by Process before the writer runs (so with
    /// `main_data_begin_used == main_data_begin`); -1 at init.  The unit
    /// decoder and Process compare it with the next frame's `bits`.
    pub(crate) expected_bits: i32,
}

/// Header + side info of a frame waiting for output.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct PendingFrame {
    /// Header, CRC and side info bytes in stream order.
    pub(crate) head: [u8; HEAD_CAP],
    /// Valid bytes in `head` (4 + 2 if CRC + side-info length).
    pub(crate) head_len: i32,
    /// Main-data bytes of this frame (frame length - `head_len`); they
    /// are output from [`BitWriter::buf`] after `head`.
    pub(crate) main_len: i32,
}

impl Default for PendingFrame {
    fn default() -> Self {
        PendingFrame {
            head: [0; HEAD_CAP],
            head_len: 0,
            main_len: 0,
        }
    }
}

/// Frames written but not yet output (512-entry ring).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct FrameQueue {
    /// Ring slots.
    pub(crate) slots: Box<[PendingFrame; QUEUE_LEN]>,
    /// bits 0..9: next slot the writer fills.
    pub(crate) write: u16,
    /// bits 9..18: oldest slot not yet output.
    pub(crate) read: u16,
    /// Frames output so far (incremented per frame flushed by
    /// the writer or by the unit decoder's flush at every section).
    pub(crate) frames_written: u32,
}

/// The `MP3` part of the model object.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Mp3 {
    /// Header of the current frame.
    pub(crate) header: FrameHeader,
    /// Side info of the current frame.
    pub(crate) side: SideInfo,
    /// Scale factors, `[gr][ch]`.
    pub(crate) scalefac: [[ScaleFactors; 2]; 2],
    /// Quantised spectrum `is[gr][ch][576]` (i16; |value| <= 8206 =
    /// 15 + 2^13 - 1).  LSF frames use granule 0 only.
    pub(crate) spectrum: [[[i16; LINES]; 2]; 2],
    /// Size of the original file (read from the `.mpz` header by init).
    pub(crate) original_size: u32,
    /// Bytes that may still be output: init sets `original_size`.
    /// The writer's output loop emits a byte only while it is nonzero and decrements it per byte; the unit
    /// decoder decrements it per frame byte of its section flush and,
    /// unchecked, per verbatim byte.  Process sets it to
    /// 0xffffffff in derived-side-info mode (not in the reference data).
    pub(crate) output_remaining: u32,
    /// No previous main data is available (init sets it; the writer
    /// clears it after each frame): the next frame's main data starts at its own
    /// header ([`SideInfo::main_data_begin_used`] = 0).
    pub(crate) reservoir_reset: bool,
    /// Bit reservoir / output buffer.
    pub(crate) writer: BitWriter,
    /// Verbatim main-data bits.
    pub(crate) ancillary: Ancillary,
    /// Frames waiting for output.
    pub(crate) queue: FrameQueue,
}

impl Mp3 {
    /// State after init for a stream whose header gives the
    /// original size; all other fields zero.
    pub(crate) fn new(original_size: u32) -> Mp3 {
        Mp3 {
            header: FrameHeader::default(),
            side: SideInfo::default(),
            scalefac: [[ScaleFactors::default(); 2]; 2],
            spectrum: [[[0; LINES]; 2]; 2],
            original_size,
            output_remaining: original_size,
            reservoir_reset: true,
            writer: BitWriter {
                buf: Box::new([0; WRITE_BUF_LEN]),
                bit_pos: 0x3e000,
                flush_pos: 0x7bff,
            },
            ancillary: Ancillary {
                bytes: Box::new([0; ANCILLARY_LEN]),
                bits: 0,
                expected_bits: -1,
            },
            queue: FrameQueue {
                slots: Box::new([PendingFrame::default(); QUEUE_LEN]),
                write: 0,
                read: 0,
                frames_written: 0,
            },
        }
    }
}

/// LSF `scalefac_compress` table for all channels except the intensity
/// stereo right channel (ISO 13818-3 2.4.3.2).  Entry bits: 0..3 slen1, 3..6 slen2, 6..9 slen3, 9..12 slen4,
/// 12..15 `nr_of_sfb` table row (0..2 here), 15 preflag.
pub(crate) const LSF_SLEN: [u32; 512] = lsf_slen();

/// LSF table for the intensity-stereo right channel, indexed by
/// `scalefac_compress >> 1`; rows 3..5, no preflag.
pub(crate) const LSF_SLEN_IS: [u32; 256] = lsf_slen_is();

const fn slen4(a: u32, b: u32, c: u32, d: u32) -> u32 {
    a | b << 3 | c << 6 | d << 9
}

const fn lsf_slen() -> [u32; 512] {
    let mut t = [0u32; 512];
    let mut i = 0;
    while i < 400 {
        let (a, b, c, d) = (
            i as u32 / 80,
            i as u32 / 16 % 5,
            i as u32 / 4 % 4,
            i as u32 % 4,
        );
        t[i] = slen4(a, b, c, d);
        i += 1;
    }
    while i < 500 {
        let k = i as u32 - 400;
        t[i] = slen4(k / 20, k / 4 % 5, k % 4, 0) | 1 << 12;
        i += 1;
    }
    while i < 512 {
        let k = i as u32 - 500;
        t[i] = slen4(k / 3, k % 3, 0, 0) | 2 << 12 | 1 << 15;
        i += 1;
    }
    t
}

const fn lsf_slen_is() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 180 {
        let k = i as u32;
        t[i] = slen4(k / 36, k / 6 % 6, k % 6, 0) | 3 << 12;
        i += 1;
    }
    while i < 244 {
        let k = i as u32 - 180;
        t[i] = slen4(k / 16, k / 4 % 4, k % 4, 0) | 4 << 12;
        i += 1;
    }
    while i < 256 {
        let k = i as u32 - 244;
        t[i] = slen4(k / 3, k % 3, 0, 0) | 5 << 12;
        i += 1;
    }
    t
}
