//! Process: reconstructs one MP3 frame (header, side info, scale factors,
//! spectrum, ancillary bits) into [`Mp3`] for the frame writer.
//!
//! # Order of a frame
//! 1. clear header, side info, scale factors and spectrum;
//! 2. header and side info ([`HeaderModel`], [`SideInfoModel`]);
//! 3. scale factors ([`ScaleFactorModel`]);
//! 4. spectrum, `big_values`, region counts and `table_select`
//!    ([`SpectralModel::decode_frame`]);
//! 5. `part2_3_length` ([`Part23Model`]);
//! 6. ancillary bits ([`AncillaryModel`]) and `main_data_begin`
//!    ([`MainDataBeginModel`]); in the derived-side-info mode instead the
//!    smallest bitrate whose frame holds the data, `main_data_begin` from
//!    the free reservoir and zero ancillary bits;
//! 7. [`Ancillary::expected_bits`] for the next frame, and the rate
//!    bookkeeping ([`RateControl`]).
//!
//! # State shared with the unit decoder and the frame writer
//! Process reads [`Mp3::reservoir_reset`] (set by init / the writer),
//! reads and writes [`Ancillary`] (`bits`, `bytes`, `expected_bits`: the
//! unit decoder's end-of-stream code reads and writes them too), and in the
//! derived-side-info mode sets [`Mp3::output_remaining`] to `u32::MAX`.  The
//! ancillary model state ([`AncillaryModel`], owned by the unit loop and
//! passed in) is shared with the unit loop's sections: Process sets its
//! `frame_bits` (from the `part2_3_length` model) and decodes the
//! ancillary bits in front of each frame with it.
//!
//! [`Codec`] bundles the frame-level and spectral models as the unit loop's
//! [`FrameCodec`].

use super::mp3::{FrameHeader, LINES, Mp3, ScaleFactors, SideInfo};
#[cfg(doc)]
use super::mp3::Ancillary;
use super::part23::Part23Model;
use super::rc::{Bit, R28, RangeDecoder, Rates, tree_bounded};
use super::sideinfo::{HeaderModel, ScaleFactorModel, SideInfoModel};
use super::spectral::{SpectralMode, SpectralModel};
use super::stream::StreamHeader;
use super::unit::{AncillaryModel, FrameCodec, Output};

/// Layer III bitrates in bit/s, `[ID][bitrate_index]` (index 15 is
/// invalid and reads as 0).
pub(super) const BITRATE: [[u32; 16]; 2] = [
    [0, 8000, 16000, 24000, 32000, 40000, 48000, 56000, 64000, 80000, 96000, 112000, 128000, 144000, 160000, 0],
    [0, 32000, 40000, 48000, 56000, 64000, 80000, 96000, 112000, 128000, 160000, 192000, 224000, 256000, 320000, 0],
];

/// Sampling rates `[ID][header bit 20][sampling_frequency]`: MPEG-2.5,
/// MPEG-2, (invalid), MPEG-1.  0 = reserved.
pub(super) const SAMPLE_RATE: [[[u32; 4]; 2]; 2] = [
    [[11025, 12000, 8000, 0], [22050, 24000, 16000, 0]],
    [[0; 4], [44100, 48000, 32000, 0]],
];

fn sample_rate(h: FrameHeader) -> u32 {
    SAMPLE_RATE[h.is_mpeg1() as usize][h.not_mpeg25() as usize][h.sampling_frequency() as usize]
}

/// Samples per frame.
fn frame_samples(h: FrameHeader) -> i32 {
    if h.is_mpeg1() { 1152 } else { 576 }
}

/// Bytes of the main data area of the frame (frame length minus header,
/// CRC and side info) for a valid sampling rate.
fn main_data_bytes(h: FrameHeader, sample_rate: i32) -> i32 {
    let bitrate = BITRATE[h.is_mpeg1() as usize][h.bitrate_index() as usize] as i32;
    let frame = frame_samples(h) / 8 * bitrate / sample_rate + h.padding_bit() as i32;
    let overhead = 4 + if h.protection_bit() { 0 } else { 2 } + h.side_info_len() as i32;
    frame - overhead
}

/// Σ `part2_3_length` over the frame's granules and channels.
fn total_part2_3_length(mp3: &Mp3) -> i32 {
    let h = mp3.header;
    mp3.side.gc[..h.granules()]
        .iter()
        .flat_map(|g| &g[..h.channels()])
        .map(|gc| gc.part2_3_length as i32)
        .sum()
}

/// `main_data_begin` model.  The prediction is
/// where the previous frame's data ended: `(expected_bits - ancillary bits)
/// / 8` bytes before this frame (0 after a reservoir reset or before the
/// first frame); a flag (rate R28, eps 16) says whether it is wrong, then
/// the value is coded as Tree(9, 512) (rate R28, eps 16).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct MainDataBeginModel {
    /// "Differs from the prediction" flag.
    pub(crate) differs: Bit,
    /// The value, Tree(9, 512).
    pub(crate) value: Box<[Bit; 512]>,
}

/// Rate bookkeeping of the model: the two stream flags and the spectrum
/// budget (which matters only in modes the reference streams do not use).
/// Counters are the range coder's [`RangeDecoder::renorm_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RateControl {
    /// Stream flag (bit 0 of the stream's parameter word): the
    /// "derived side info" mode (bitrate, `big_values`, regions and tables
    /// derived instead of coded; no ancillary bits).
    pub(crate) derive_side_info: bool,
    /// Target bitrate in bit/s (rest of the parameter word);
    /// when positive, the spectrum is coded interleaved and cut off at
    /// [`Self::spectrum_budget`].
    pub(crate) target_bitrate: i32,
    /// Duration of the frames so far in ms (Σ per-frame
    /// `1000 t / 44100`, `t` = frame duration in 1/44100 s).
    pub(crate) elapsed_ms: u32,
    /// Byte-counter value at which the interleaved spectrum stops.
    pub(crate) spectrum_budget: i32,
    /// Byte counter after the last frame's spectral coefficients
    /// (written by the spectral model).
    pub(crate) coef_end: u32,
    /// Moving average of the coded bytes per frame, times 8
    /// (`avg += bytes - avg / 8`).
    pub(crate) frame_bytes_avg8: i32,
    /// Bytes the target bitrate allows so far minus the bytes
    /// coded so far.
    pub(crate) byte_surplus: i32,
}

impl RateControl {
    /// State after init from the stream's 32-bit parameter word.
    pub(crate) fn new(params: u32) -> Self {
        RateControl {
            derive_side_info: params & 1 != 0,
            target_bitrate: (params >> 1) as i32,
            elapsed_ms: 0,
            spectrum_budget: 0,
            coef_end: 0,
            frame_bytes_avg8: 0,
            byte_surplus: 0,
        }
    }

    /// Budget of the spectrum: from the end of the previous
    /// frame's coefficients the byte counter may grow by `share` = the
    /// target bitrate's bytes for this frame's duration (99999 without a
    /// target), plus `byte_surplus / (frame_bytes_avg8 / share + 1)`.
    /// Computed for every frame; returns the interleaving budget when a
    /// target is set.
    /// Fails on a division by zero (corrupt input).
    fn plan_spectrum(&mut self, frame_time: i32) -> Result<Option<i32>, String> {
        let start = self.coef_end as i32;
        let end = if self.target_bitrate > 0 {
            start.wrapping_add(((self.target_bitrate as u32).wrapping_mul(frame_time as u32) / 352_800) as i32)
        } else {
            start.wrapping_add(99_999)
        };
        let err = || "spectrum budget: division by zero".to_string();
        let ratio = self.frame_bytes_avg8.checked_div(end.wrapping_sub(start)).ok_or_else(err)?;
        let spread = self.byte_surplus.checked_div(ratio.wrapping_add(1)).ok_or_else(err)?;
        self.spectrum_budget = end.wrapping_add(spread);
        Ok((self.target_bitrate > 0).then_some(self.spectrum_budget))
    }

    /// Bookkeeping at the end of a frame; `prev_coef_end` is
    /// [`Self::coef_end`] before this frame, `counter` the byte counter now.
    fn end_frame(&mut self, frame_time: i32, prev_coef_end: u32, counter: u32) {
        let bits = (counter.wrapping_sub(prev_coef_end) as i32).wrapping_mul(8).wrapping_add(8);
        self.frame_bytes_avg8 =
            self.frame_bytes_avg8.wrapping_sub(self.frame_bytes_avg8 >> 3).wrapping_add(bits >> 3);
        let t = frame_time as u32;
        self.elapsed_ms = self.elapsed_ms.wrapping_add(t.wrapping_mul(1000) / 44100);
        let allowed = (self.elapsed_ms as i64).wrapping_mul(self.target_bitrate as i64) / 8 / 1000;
        self.byte_surplus = (allowed as i32).wrapping_sub(counter as i32);
    }
}

/// The frame-level model state except the spectral model.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct FrameModel {
    pub(crate) header: HeaderModel,
    pub(crate) side: SideInfoModel,
    pub(crate) scalefac: ScaleFactorModel,
    pub(crate) part23: Part23Model,
    pub(crate) main_data_begin: MainDataBeginModel,
    pub(crate) rate: RateControl,
}

impl FrameModel {
    /// State after init for a
    /// stream whose parameter word is `params` (bit 0: derived side info;
    /// bits 1..: target bitrate).
    pub(crate) fn new(params: u32) -> Self {
        FrameModel {
            header: HeaderModel::new(),
            side: SideInfoModel::new(),
            scalefac: ScaleFactorModel::new(),
            part23: Part23Model::new(),
            main_data_begin: MainDataBeginModel { differs: Bit::default(), value: Box::new([Bit::default(); 512]) },
            rate: RateControl::new(params),
        }
    }

    /// Decode one frame into `mp3`.
    ///
    /// Fails for corrupt input where the original would divide by zero
    /// (reserved sampling frequency, degenerate rate budget), read outside
    /// its tables, or produce side-info values that do not fit their
    /// fields; the model state is then unspecified.
    pub(crate) fn decode_frame(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        mp3: &mut Mp3,
        spectral: &mut SpectralModel,
        ancillary: &mut AncillaryModel,
    ) -> Result<(), String> {
        mp3.header = FrameHeader(0);
        mp3.side = SideInfo::default();
        mp3.scalefac = [[ScaleFactors::default(); 2]; 2];
        mp3.spectrum = [[[0; LINES]; 2]; 2];
        let derive = self.rate.derive_side_info;

        self.header.decode(rc, rates, mp3, derive);
        self.side.decode(rc, rates, mp3);
        let h = mp3.header;
        let sample_rate = sample_rate(h) as i32;
        if sample_rate == 0 {
            return Err("frame header: reserved sampling frequency".into());
        }
        // frame duration in 1/44100 s
        let frame_time = frame_samples(h) * 44100 / sample_rate;

        if h.is_mpeg1() {
            self.scalefac.decode_mpeg1(rc, rates, mp3);
        } else {
            self.scalefac.decode_lsf(rc, rates, mp3);
        }

        let prev_coef_end = self.rate.coef_end;
        let mode = SpectralMode { derive_side_info: derive, interleave_until: self.rate.plan_spectrum(frame_time)? };
        self.rate.coef_end = spectral.decode_frame(rc, rates, mp3, &mode)?;
        ancillary.frame_bits = self.part23.decode(rc, rates, mp3, derive)?;

        if derive {
            derive_main_data(mp3, sample_rate);
        } else {
            ancillary.decode_frame_ancillary(rc, rates, &mut mp3.ancillary)?;
            self.decode_main_data_begin(rc, rates, mp3);
        }

        let total = total_part2_3_length(mp3);
        let free_bytes = mp3.side.main_data_begin_used.wrapping_add(main_data_bytes(mp3.header, sample_rate));
        mp3.ancillary.expected_bits = free_bytes.wrapping_mul(8).wrapping_sub(total);
        self.rate.end_frame(frame_time, prev_coef_end, rc.renorm_bytes);
        Ok(())
    }

    /// `main_data_begin`, after the ancillary
    /// bits are known.
    fn decode_main_data_begin(&mut self, rc: &mut RangeDecoder, rates: &Rates, mp3: &mut Mp3) {
        let anc = &mp3.ancillary;
        let predicted = if anc.expected_bits == -1 || mp3.reservoir_reset {
            0
        } else {
            anc.expected_bits.wrapping_sub(anc.bits) / 8
        };
        let t = &rates.t[R28];
        let model = &mut self.main_data_begin;
        let mdb = if rc.bit(&mut model.differs, t, 16) == 1 {
            tree_bounded(rc, &mut model.value[..], 9, -1, 512, t, 16) as i32
        } else {
            predicted
        };
        // the prediction is not range-checked: unusual reservoir histories
        // give values outside the field, which the writer writes unmasked
        mp3.side.main_data_begin = mdb;
        mp3.side.main_data_begin_used = mdb;
    }
}

/// Derived-side-info mode: `main_data_begin` takes all free
/// reservoir bytes (at most 511), the rest of the free bits are zero
/// ancillary bits, and the bitrate index is the smallest (1..=14) whose
/// frame holds the granules' data (14 if none does).  Also disables the
/// output limit.
fn derive_main_data(mp3: &mut Mp3, sample_rate: i32) {
    let free = mp3.ancillary.expected_bits;
    let mdb = if free < 0 { 0 } else { (free >> 3).min(511) };
    mp3.side.main_data_begin = mdb;
    mp3.side.main_data_begin_used = mdb;
    let anc = &mut mp3.ancillary;
    anc.bits = if free < 0 { -1 } else { free - 8 * mdb };
    if anc.bits > 0 {
        let n = ((anc.bits as usize).div_ceil(8)).min(anc.bytes.len());
        anc.bytes[..n].fill(0);
    }
    mp3.output_remaining = u32::MAX;
    let total = total_part2_3_length(mp3);
    for index in 1..15 {
        mp3.header = FrameHeader(mp3.header.0 & !0xf000 | index << 12);
        let bytes = main_data_bytes(mp3.header, sample_rate).wrapping_add(mdb);
        if bytes.wrapping_mul(8).wrapping_sub(total) >= 0 {
            break;
        }
    }
}

/// The frame part of the decoder for the unit loop: Process
/// state (this module) plus the spectral model.
pub(crate) struct Codec {
    pub(crate) frame: FrameModel,
    pub(crate) spectral: SpectralModel,
}

impl Codec {
    /// Models after init for a stream with header `h`.
    pub(crate) fn new(h: &StreamHeader) -> Self {
        Codec { frame: FrameModel::new(h.flags), spectral: SpectralModel::new() }
    }
}

impl FrameCodec for Codec {
    fn process(
        &mut self,
        rc: &mut RangeDecoder,
        rates: &Rates,
        mp3: &mut Mp3,
        ancillary: &mut AncillaryModel,
    ) -> Result<(), String> {
        self.frame.decode_frame(rc, rates, mp3, &mut self.spectral, ancillary)
    }

    fn write_frame(&mut self, mp3: &mut Mp3, out: &mut Output) -> Result<(), String> {
        super::writer::write_frame(mp3, out)
    }
}
