//! Frame header, side-info and scale-factor models.
//!
//! Header and side info of a frame ([`HeaderModel::decode`],
//! [`SideInfoModel::decode`]), MPEG-1 scale factors
//! ([`ScaleFactorModel::decode_mpeg1`]) and LSF scale factors
//! ([`ScaleFactorModel::decode_lsf`]), built from [`RunBit`], plain adaptive
//! bits and [`tree_bounded`] with `lo = -1`.
//!
//! # Conventions
//! Every model here is a set of adaptive [`Bit`]s or bit trees.  Unless
//! noted otherwise a model uses rate table R28 (decay 28, i.e. it adapts
//! quickly) with floor `eps = 16`.  "Tree(n, hi)" is an `n`-bit binary tree
//! coding a value `0..hi` MSB first, one adaptive bit per tree node
//! (`node = 1 << depth | prefix`); bits whose value is forced by `hi` are
//! not coded.  The header and side-info fields are coded without reference
//! to the previous frame's values except where a "context" is listed: the
//! adaptive probabilities themselves carry the stream statistics.

use super::mp3::{FrameHeader, GranuleChannel, LSF_SLEN, LSF_SLEN_IS, Mp3};
use super::rc::{Bit, R28, R40, RangeDecoder, RateTable, Rates, tree_bounded};

/// Floor of all header / side-info bits.
const EPS: u32 = 16;

/// Bit-tree probabilities of a 4-bit scale factor (16 nodes).
type Tree16 = [Bit; 16];

/// Bit coded with a context of the current run length of equal bits
///
/// The probability used is `bits[run]`; `run` counts how many bits in a row
/// have had the same value (capped at 31).  After a change of value `run`
/// drops to 0, and the following bit always counts as "1 in a row".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RunBit {
    /// One adaptive bit per run length.
    pub(crate) bits: [Bit; 32],
    /// Current run length, `0..=31`.
    pub(crate) run: u32,
    /// Previous bit.
    pub(crate) last: u32,
}

impl RunBit {
    pub(crate) fn decode(&mut self, rc: &mut RangeDecoder, t: &RateTable, eps: u32) -> u32 {
        // run <= 31 always; the mask only documents the array bound
        let bit = rc.bit(&mut self.bits[(self.run & 31) as usize], t, eps);
        if self.run < 31 {
            self.run += 1;
        }
        if self.run != 1 && bit != self.last {
            self.run = 0;
        }
        self.last = bit;
        bit
    }
}

/// Frame-header model: every header field is
/// coded on its own, in this order: emphasis, mode_extension, mode,
/// padding, sampling_frequency, protection, ID, (MPEG-2.5 bit), bitrate,
/// original, copyright, private bit, then the side info's `private_bits`.
/// Sync and layer are not coded (always 0x7ff and Layer III).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeaderModel {
    /// emphasis: Tree(2, 4).
    pub(crate) emphasis: [Bit; 4],
    /// original/home bit.
    pub(crate) original: Bit,
    /// copyright bit.
    pub(crate) copyright: Bit,
    /// mode_extension: Tree(2, 4) (coded for every mode).
    pub(crate) mode_extension: [Bit; 4],
    /// mode: Tree(2, 4).
    pub(crate) mode: [Bit; 4],
    /// private bit.
    pub(crate) private_bit: Bit,
    /// padding bit, coded with its run length as context (the
    /// padding pattern of a CBR stream is periodic).
    pub(crate) padding: RunBit,
    /// sampling_frequency: Tree(2, 4).
    pub(crate) sampling_frequency: [Bit; 4],
    /// bitrate_index: Tree(4, 16).
    pub(crate) bitrate_index: [Bit; 16],
    /// protection_bit.
    pub(crate) protection: Bit,
    /// ID (1 = MPEG-1).
    pub(crate) mpeg1: Bit,
    /// header bit 20 (0 = MPEG-2.5), coded only when ID = 0.
    pub(crate) not_mpeg25: Bit,
    /// side-info `private_bits`: Tree(5, 32), five bits whatever
    /// the field's real width.
    pub(crate) private_bits: [Bit; 32],
}

impl HeaderModel {
    /// Fresh model.
    pub(crate) fn new() -> Self {
        let b = Bit::default();
        HeaderModel {
            emphasis: [b; 4],
            original: b,
            copyright: b,
            mode_extension: [b; 4],
            mode: [b; 4],
            private_bit: b,
            padding: RunBit::default(),
            sampling_frequency: [b; 4],
            bitrate_index: [b; 16],
            protection: b,
            mpeg1: b,
            not_mpeg25: b,
            private_bits: [b; 32],
        }
    }

    /// Decode the header into `mp3.header` and `mp3.side.private_bits`
    /// (both cleared by the caller).
    ///
    /// With `derive_side_info` bitrate, original,
    /// copyright and the private bits are not coded: the bitrate index is set
    /// to 14 (Process later picks the smallest that fits) and the others
    /// are 0.
    pub(crate) fn decode(&mut self, rc: &mut RangeDecoder, rates: &Rates, mp3: &mut Mp3, derive_side_info: bool) {
        let t = &rates.t[R28];
        let tree2 = |rc: &mut RangeDecoder, probs: &mut [Bit; 4]| tree_bounded(rc, probs, 2, -1, 4, t, EPS);
        let emphasis = tree2(rc, &mut self.emphasis);
        let mode_extension = tree2(rc, &mut self.mode_extension);
        let mode = tree2(rc, &mut self.mode);
        let padding = self.padding.decode(rc, t, EPS);
        let sampling_frequency = tree2(rc, &mut self.sampling_frequency);
        let protection = rc.bit(&mut self.protection, t, EPS);
        let mpeg1 = rc.bit(&mut self.mpeg1, t, EPS);
        let not_mpeg25 = if mpeg1 == 1 { 1 } else { rc.bit(&mut self.not_mpeg25, t, EPS) };
        // sync (11 bits), Layer III (layer field 01)
        let mut h = 0xffe0_0000 | not_mpeg25 << 20 | mpeg1 << 19 | 1 << 17 | protection << 16;
        h |= sampling_frequency << 10 | padding << 9 | mode << 6 | mode_extension << 4 | emphasis;
        if derive_side_info {
            h |= 14 << 12;
            mp3.side.private_bits = 0;
        } else {
            let bitrate_index = tree_bounded(rc, &mut self.bitrate_index, 4, -1, 16, t, EPS);
            let original = rc.bit(&mut self.original, t, EPS);
            let copyright = rc.bit(&mut self.copyright, t, EPS);
            let private_bit = rc.bit(&mut self.private_bit, t, EPS);
            h |= bitrate_index << 12 | private_bit << 8 | copyright << 3 | original << 2;
            mp3.side.private_bits = tree_bounded(rc, &mut self.private_bits, 5, -1, 32, t, EPS) as u8;
        }
        mp3.header = FrameHeader(h);
    }
}

/// Side-info model: `scfsi` (MPEG-1), then
/// per granule and channel `global_gain`, `scalefac_compress`,
/// `window_switching_flag`, `preflag` (MPEG-1), `scalefac_scale`,
/// `count1table_select` and, with window switching, `block_type`,
/// `mixed_block_flag` and `subblock_gain[3]`.
///
/// Not coded here: `part2_3_length` ([`super::part23`]), `big_values`,
/// `region0_count`, `region1_count`, `table_select` (spectral model,
/// derived from the decoded spectrum), `main_data_begin` (Process).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SideInfoModel {
    /// scfsi bit, index `prev_band * 16 + prev_frame * 8 +
    /// ch * 4 + band`: context = the previous band's scfsi in this frame (0 for
    /// band 0) and this band's scfsi in the previous MPEG-1 frame.
    pub(crate) scfsi: [Bit; 32],
    /// scfsi of the previous MPEG-1 frame `[ch][band]` (bytes).
    pub(crate) scfsi_prev: [[bool; 4]; 2],
    /// global_gain: Tree(8, 256), shared by all granules and
    /// channels.
    pub(crate) global_gain: Box<[Bit; 256]>,
    /// MPEG-1 scalefac_compress: Tree(4, 16) per channel.
    pub(crate) scalefac_compress: [[Bit; 16]; 2],
    /// LSF scalefac_compress: Tree(9, 512) per channel.
    pub(crate) scalefac_compress_lsf: Box<[[Bit; 512]; 2]>,
    /// window_switching_flag `[block_state != 0][ch]` (see
    /// [`Self::block_state`]).
    pub(crate) window_switching: [[Bit; 2]; 2],
    /// preflag `[scalefac_compress][ch]` (MPEG-1 only).
    pub(crate) preflag: [[Bit; 2]; 16],
    /// scalefac_scale `[scalefac_compress & 15][previous][ch]`,
    /// `previous` = this granule/channel's scalefac_scale in the previous
    /// frame.
    pub(crate) scalefac_scale: [[[Bit; 2]; 2]; 16],
    /// scalefac_scale history `[gr][ch]`: a byte shift register
    /// of the coded values (only bit 0 is used as context).
    pub(crate) scalefac_scale_hist: [[u8; 2]; 2],
    /// count1table_select `[scalefac_scale][ch]`.
    pub(crate) count1table_select: [[Bit; 2]; 2],
    /// "block_type differs from the prediction" flag.
    pub(crate) block_type_differs: RunBit,
    /// block_type when it differs: Tree(2, 4).
    pub(crate) block_type: [Bit; 4],
    /// Predicted block type, a small window-sequence state
    /// machine: before each window-switching granule of channel 0 it
    /// advances `0 -> 1 -> 2` (normal -> start -> short, then stays); a
    /// coded nonzero block type resets it to 0, a coded block type 0
    /// increments it; after channel 1 a state of 3 (stop) wraps to 0.
    pub(crate) block_state: u8,
    /// mixed_block_flag.
    pub(crate) mixed_block: Bit,
    /// `subblock_gain[w]`: Tree(3, 8) per window.
    pub(crate) subblock_gain: [[Bit; 8]; 3],
}

impl SideInfoModel {
    /// State after the model constructor / init.
    pub(crate) fn new() -> Self {
        let b = Bit::default();
        SideInfoModel {
            scfsi: [b; 32],
            scfsi_prev: [[false; 4]; 2],
            global_gain: Box::new([b; 256]),
            scalefac_compress: [[b; 16]; 2],
            scalefac_compress_lsf: Box::new([[b; 512]; 2]),
            window_switching: [[b; 2]; 2],
            preflag: [[b; 2]; 16],
            scalefac_scale: [[[b; 2]; 2]; 16],
            scalefac_scale_hist: [[0; 2]; 2],
            count1table_select: [[b; 2]; 2],
            block_type_differs: RunBit::default(),
            block_type: [b; 4],
            block_state: 0,
            mixed_block: b,
            subblock_gain: [[b; 8]; 3],
        }
    }

    /// Decode the side info of the frame whose header is in `mp3`.
    pub(crate) fn decode(&mut self, rc: &mut RangeDecoder, rates: &Rates, mp3: &mut Mp3) {
        let t = &rates.t[R28];
        let h = mp3.header;
        let (mpeg1, nch) = (h.is_mpeg1(), h.channels());
        if mpeg1 {
            for ch in 0..nch {
                let mut prev_band = 0;
                for band in 0..4 {
                    let prev_frame = self.scfsi_prev[ch][band] as usize;
                    let ctx = prev_band * 16 + prev_frame * 8 + ch * 4 + band;
                    let bit = rc.bit(&mut self.scfsi[ctx], t, EPS);
                    mp3.side.scfsi[ch][band] = bit == 1;
                    self.scfsi_prev[ch][band] = bit == 1;
                    prev_band = bit as usize;
                }
            }
        }
        for (gr, gcs) in mp3.side.gc[..h.granules()].iter_mut().enumerate() {
            for (ch, gc) in gcs[..nch].iter_mut().enumerate() {
                self.decode_granule_channel(rc, t, gc, mpeg1, gr, ch);
            }
        }
    }

    fn decode_granule_channel(
        &mut self,
        rc: &mut RangeDecoder,
        t: &RateTable,
        gc: &mut GranuleChannel,
        mpeg1: bool,
        gr: usize,
        ch: usize,
    ) {
        gc.global_gain = tree_bounded(rc, &mut self.global_gain[..], 8, -1, 256, t, EPS) as u8;
        gc.scalefac_compress = if mpeg1 {
            tree_bounded(rc, &mut self.scalefac_compress[ch], 4, -1, 16, t, EPS)
        } else {
            tree_bounded(rc, &mut self.scalefac_compress_lsf[ch], 9, -1, 512, t, EPS)
        } as u16;
        let sfc = (gc.scalefac_compress & 15) as usize;
        let ws = rc.bit(&mut self.window_switching[(self.block_state != 0) as usize][ch], t, EPS);
        gc.window_switching_flag = ws == 1;
        if mpeg1 {
            gc.preflag = rc.bit(&mut self.preflag[sfc][ch], t, EPS) == 1;
        }
        let hist = &mut self.scalefac_scale_hist[gr][ch];
        let ss = rc.bit(&mut self.scalefac_scale[sfc][(*hist & 1) as usize][ch], t, EPS);
        *hist = hist.wrapping_mul(2).wrapping_add(ss as u8);
        gc.scalefac_scale = ss == 1;
        gc.count1table_select = rc.bit(&mut self.count1table_select[ss as usize][ch], t, EPS) == 1;
        if !gc.window_switching_flag {
            return;
        }
        if ch == 0 && self.block_state < 2 {
            self.block_state += 1;
        }
        if self.block_type_differs.decode(rc, t, EPS) == 1 {
            let bt = tree_bounded(rc, &mut self.block_type, 2, -1, 4, t, EPS) as u8;
            gc.block_type = bt;
            if bt != 0 {
                self.block_state = 0;
            } else {
                self.block_state = self.block_state.wrapping_add(1);
            }
        } else {
            gc.block_type = self.block_state;
        }
        if ch == 1 && self.block_state == 3 {
            self.block_state = 0;
        }
        gc.mixed_block_flag = rc.bit(&mut self.mixed_block, t, EPS) == 1;
        for (w, probs) in self.subblock_gain.iter_mut().enumerate() {
            gc.subblock_gain[w] = tree_bounded(rc, probs, 3, -1, 8, t, EPS) as u8;
        }
    }
}

/// MPEG-1 `slen1` by `scalefac_compress` (ISO 11172-3).
pub(crate) const SLEN1: [u8; 16] = [0, 0, 0, 0, 3, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 4];
/// MPEG-1 `slen2` by `scalefac_compress`.
pub(crate) const SLEN2: [u8; 16] = [0, 1, 2, 3, 0, 1, 2, 3, 1, 2, 3, 1, 2, 3, 2, 3];

/// LSF `nr_of_sfb[row][block kind][partition]` (ISO 13818-3,
/// 2.4.3.2).  `row` comes from
/// [`LSF_SLEN`] / [`LSF_SLEN_IS`] (bits 12..15), block kind is 0 for long,
/// 1 for short and 2 for mixed blocks.
pub(crate) const LSF_NR_OF_SFB: [[[u8; 4]; 3]; 6] = [
    [[6, 5, 5, 5], [9, 9, 9, 9], [6, 9, 9, 9]],
    [[6, 5, 7, 3], [9, 9, 12, 6], [6, 9, 12, 6]],
    [[11, 10, 0, 0], [18, 18, 0, 0], [15, 18, 0, 0]],
    [[7, 7, 7, 0], [12, 12, 12, 0], [6, 15, 12, 0]],
    [[6, 6, 6, 3], [12, 9, 9, 6], [6, 12, 9, 6]],
    [[8, 8, 5, 0], [15, 12, 9, 0], [6, 18, 9, 0]],
];

/// Floor of the scale-factor bits (MPEG-1 / LSF).
const EPS_SF_MPEG1: u32 = 128;
const EPS_SF_LSF: u32 = 64;

/// Scale-factor model.  A scale factor of `slen` bits is coded as a
/// Tree(n, 1 << slen) (n = 4 for MPEG-1, 7 for LSF: the leading bits that
/// the bound forces to 0 cost nothing), rate R40.  Scale factors in a band
/// shared with granule 0 (`scfsi`) are copied, not coded.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ScaleFactorModel {
    /// MPEG-1 long blocks, `[slen & 3][previous][ch][sfb]` (16
    /// nodes each): context = the scale factor's width (slen 4 shares the
    /// slot of the impossible slen 0), the previously decoded scale factor
    /// of this granule/channel (0 at sfb 0; bands copied by scfsi do not
    /// change it), the channel and the band.
    pub(crate) long: Box<[[[[Tree16; 21]; 2]; 16]; 4]>,
    /// MPEG-1 mixed blocks, long part (sfb 0..8): `[ch][sfb]`.
    pub(crate) mixed_long: Box<[[[Bit; 16]; 8]; 2]>,
    /// MPEG-1 short blocks `[scalefac_compress][ch][sfb]`; the
    /// three windows of a band share the model.
    pub(crate) short: Box<[[[[Bit; 16]; 12]; 2]; 16]>,
    /// LSF, `[slot + 1][node]` (Tree(7)), `slot` = position of
    /// the scale factor in the granule (0..=35), shared by both channels.
    pub(crate) lsf: Box<[[Bit; 128]; 39]>,
}

/// `Box<T>` of a large array built on the heap.
fn boxed<T: Clone, const N: usize>(v: T) -> Box<[T; N]> {
    vec![v; N].into_boxed_slice().try_into().unwrap_or_else(|_| unreachable!())
}

impl ScaleFactorModel {
    pub(crate) fn new() -> Self {
        let b = Bit::default();
        ScaleFactorModel {
            long: boxed([[[[b; 16]; 21]; 2]; 16]),
            mixed_long: Box::new([[[b; 16]; 8]; 2]),
            short: boxed([[[b; 16]; 12]; 2]),
            lsf: boxed([b; 128]),
        }
    }

    /// MPEG-1 scale factors of both granules; also sets
    /// `part2_length` (Σ slen of the coded scale factors).
    ///
    /// Long blocks: sfb 0..21 in the four scfsi bands 0..6, 6..11, 11..16,
    /// 16..21 (slen1 below sfb 11, slen2 from 11).  Short blocks: sfb 0..12
    /// (mixed: long sfb 0..8 with slen1, then short sfb 3..12) by windows,
    /// slen1 below sfb 6.
    pub(crate) fn decode_mpeg1(&mut self, rc: &mut RangeDecoder, rates: &Rates, mp3: &mut Mp3) {
        let t = &rates.t[R40];
        let nch = mp3.header.channels();
        for gr in 0..2 {
            for ch in 0..nch {
                let gc = &mut mp3.side.gc[gr][ch];
                let sfc = (gc.scalefac_compress & 15) as usize;
                let (slen1, slen2) = (SLEN1[sfc] as u32, SLEN2[sfc] as u32);
                gc.part2_length = 0;
                if gc.block_type == 2 {
                    let sf = &mut mp3.scalefac[gr][ch];
                    let mut first_short = 0;
                    if gc.mixed_block_flag {
                        for sfb in 0..8 {
                            sf.long[sfb] =
                                tree_bounded(rc, &mut self.mixed_long[ch][sfb], 4, -1, 1 << slen1, t, EPS_SF_MPEG1) as u8;
                        }
                        gc.part2_length += 8 * slen1 as u16;
                        first_short = 3;
                    }
                    for sfb in first_short..12 {
                        let slen = if sfb < 6 { slen1 } else { slen2 };
                        let probs = &mut self.short[sfc][ch][sfb];
                        for s in &mut sf.short[sfb] {
                            *s = tree_bounded(rc, probs, 4, -1, 1 << slen, t, EPS_SF_MPEG1) as u8;
                            gc.part2_length += slen as u16;
                        }
                    }
                } else {
                    let mut prev = 0usize;
                    for (band, bounds) in [0..6, 6..11, 11..16, 16..21].into_iter().enumerate() {
                        if gr == 1 && mp3.side.scfsi[ch][band] {
                            for sfb in bounds {
                                mp3.scalefac[1][ch].long[sfb] = mp3.scalefac[0][ch].long[sfb];
                            }
                            continue;
                        }
                        for sfb in bounds {
                            let slen = if sfb < 11 { slen1 } else { slen2 };
                            let probs = &mut self.long[(slen & 3) as usize][prev][ch][sfb];
                            let v = tree_bounded(rc, probs, 4, -1, 1 << slen, t, EPS_SF_MPEG1);
                            mp3.scalefac[gr][ch].long[sfb] = v as u8;
                            gc.part2_length += slen as u16;
                            prev = v as usize;
                        }
                    }
                }
            }
        }
    }

    /// MPEG-2/2.5 (LSF) scale factors of the frame's granule; sets `part2_length`.
    ///
    /// `scalefac_compress` selects slen1..4 and a `nr_of_sfb` row through
    /// [`LSF_SLEN`] (or, for the right channel when `mode_extension` has
    /// the intensity bit, [`LSF_SLEN_IS`] with `scalefac_compress >> 1`;
    /// MpzSlimmer does not check that the mode is joint stereo).  The scale
    /// factors of the four partitions are stored consecutively in
    /// `scalefac.long`; partitions with slen 0 are skipped (left 0).
    pub(crate) fn decode_lsf(&mut self, rc: &mut RangeDecoder, rates: &Rates, mp3: &mut Mp3) {
        let t = &rates.t[R40];
        let h = mp3.header;
        let intensity = h.mode_extension() & 1 != 0;
        for ch in 0..h.channels() {
            let gc = &mut mp3.side.gc[0][ch];
            let sfc = gc.scalefac_compress as usize & 511;
            let mut e = if intensity && ch == 1 { LSF_SLEN_IS[sfc >> 1] } else { LSF_SLEN[sfc] };
            let kind = match (gc.block_type == 2, gc.mixed_block_flag) {
                (false, _) => 0,
                (true, false) => 1,
                (true, true) => 2,
            };
            let row = ((e >> 12) & 7) as usize;
            gc.part2_length = 0;
            let mut slot = 0;
            // rows are 0..=5 by construction of the tables
            for &n in &LSF_NR_OF_SFB[row.min(5)][kind] {
                let n = n as usize;
                let slen = e & 7;
                e >>= 3;
                if slen != 0 {
                    for k in slot..slot + n {
                        let v = tree_bounded(rc, &mut self.lsf[k + 1], 7, -1, 1 << slen, t, EPS_SF_LSF);
                        mp3.scalefac[0][ch].long[k] = v as u8;
                        gc.part2_length += slen as u16;
                    }
                }
                slot += n;
            }
        }
    }
}
