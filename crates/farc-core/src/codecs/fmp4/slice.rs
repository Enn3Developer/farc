//! Macroblock layer of CABAC coded slices (clause 7.3.5 of ITU-T H.264).
//!
//! Only the syntax is followed: every bin is taken from the packed lanes or rebuilt from the
//! coefficient models and handed to the CABAC encoder. No samples are reconstructed.

use h264_reader::nal::pps::PicParameterSet;
use h264_reader::nal::slice::{NumRefIdxActive, SliceFamily, SliceHeader};
use h264_reader::nal::sps::{ChromaFormat, FrameMbsFlags, SeqParameterSet};

use crate::error::Result;

use super::cabac::{Encoder, Lane};
use super::model::{LevelModel, SignificanceModel};
use super::{corrupted, unsupported};

/// Lane indices past the 1024 context lanes.
const BYPASS_LANE: usize = 0x2000;
const TERMINATE_LANE: usize = 0x2001;
pub(super) const LANES: usize = 0x2002;
pub(super) const SIGN_LANES: usize = 6;

/// Largest frame of any H.264 level (6.2), in macroblocks.
const MAX_MACROBLOCKS: usize = 139_264;
/// Coefficient blocks tracked per macroblock.
const BLOCKS: usize = 64;

#[rustfmt::skip]
static SIG_COEFF_8X8: [u8; 63] = [
    0, 1, 2, 3, 4, 5, 5, 4, 4, 3, 3, 4, 4, 4, 5, 5,
    4, 4, 4, 4, 3, 3, 6, 7, 7, 7, 8, 9, 10, 9, 8, 7,
    7, 6, 11, 12, 13, 11, 6, 7, 8, 9, 14, 10, 9, 8, 6, 11,
    12, 13, 11, 6, 9, 14, 10, 9, 11, 12, 13, 11, 14, 10, 12,
];

#[rustfmt::skip]
static LAST_COEFF_8X8: [u8; 63] = [
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    3, 3, 3, 3, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4, 4, 4,
    5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7, 8, 8, 8,
];

/// First contexts of `significant_coeff_flag`, `last_significant_coeff_flag` and
/// `coeff_abs_level_minus1` by block category.
static SIG_BASE: [usize; 6] = [105, 120, 134, 149, 152, 402];
static LAST_BASE: [usize; 6] = [166, 181, 195, 210, 213, 417];
static ABS_BASE: [usize; 6] = [227, 237, 247, 257, 266, 426];

/// Bits of [`Macroblock::coded`] above the 16 luma blocks (in raster order).
const CODED_CHROMA_AC: [u32; 2] = [16, 20];
const CODED_LUMA_DC: u32 = 24;
const CODED_CHROMA_DC: [u32; 2] = [25, 26];

/// What later macroblocks need to know about a macroblock.
#[derive(Clone, Copy, Default)]
struct Macroblock {
    /// Slice the macroblock belongs to; 0 is no slice.
    slice: u32,
    skipped: bool,
    intra: bool,
    /// Intra with a macroblock type other than `I_NxN`.
    intra_16x16: bool,
    /// `B_Skip` or `B_Direct_16x16`.
    direct: bool,
    transform_8x8: bool,
    chroma_mode: bool,
    cbp_luma: u8,
    cbp_chroma: u8,
    /// Coded block flags.
    coded: u32,
    /// Per list, the 8x8 blocks with a reference index above 0.
    refs: [u8; 2],
    /// Per list and 4x4 block, the (clamped) absolute motion vector differences.
    mvd: [[[u8; 2]; 16]; 2],
}

/// A rectangle in units of 4x4 blocks.
type Part = (usize, usize, usize, usize);

/// The partitions of a macroblock or sub-macroblock of `size` 4x4 blocks:
/// whole, two rows, two columns, or quarters.
fn partitions(shape: usize, size: usize) -> &'static [Part] {
    match (size, shape) {
        (4, 0) => &[(0, 0, 4, 4)],
        (4, 1) => &[(0, 0, 4, 2), (0, 2, 4, 2)],
        (4, 2) => &[(0, 0, 2, 4), (2, 0, 2, 4)],
        (4, _) => &[(0, 0, 2, 2), (2, 0, 2, 2), (0, 2, 2, 2), (2, 2, 2, 2)],
        (_, 0) => &[(0, 0, 2, 2)],
        (_, 1) => &[(0, 0, 2, 1), (0, 1, 2, 1)],
        (_, 2) => &[(0, 0, 1, 2), (1, 0, 1, 2)],
        _ => &[(0, 0, 1, 1), (1, 0, 1, 1), (0, 1, 1, 1), (1, 1, 1, 1)],
    }
}

/// Column and row of the 4x4 luma block `index` in decoding order.
fn block_position(index: usize) -> (usize, usize) {
    (
        (index & 1) | (index >> 1 & 2),
        (index >> 1 & 1) | (index >> 2 & 2),
    )
}

fn block_index(x: usize, y: usize) -> usize {
    (x & 1) | (y & 1) << 1 | (x >> 1) << 2 | (y >> 1) << 3
}

enum MbType {
    IntraNxN,
    Intra16x16 {
        cbp_luma: u8,
        cbp_chroma: u8,
    },
    Direct,
    /// Partition shape and, per partition, the reference lists used (bit 0 and 1).
    Inter {
        shape: usize,
        lists: [u8; 2],
    },
    Inter8x8,
}

/// The packed bins and coefficients of all slices of a file.
pub(super) struct Source<'a> {
    pub lanes: Vec<Lane<'a>>,
    pub signs: Vec<Lane<'a>>,
    pub significance: SignificanceModel<'a>,
    pub levels: LevelModel<'a>,
}

/// State kept between the slices of a picture.
#[derive(Default)]
pub(super) struct Frame {
    width: usize,
    height: usize,
    macroblocks: Vec<Macroblock>,
    /// Category + 1 and non-zero mask of every coefficient block.
    tags: Vec<u8>,
    masks: Vec<u64>,
    slice: u32,
}

impl Frame {
    /// Starts a new picture.
    fn reset(&mut self, sps: &SeqParameterSet) -> Result<()> {
        let width = sps.pic_width_in_mbs_minus1 as usize + 1;
        let height = sps.pic_height_in_map_units_minus1 as usize + 1;
        if width
            .checked_mul(height)
            .is_none_or(|n| n > MAX_MACROBLOCKS)
        {
            return Err(corrupted("invalid frame size"));
        }
        self.tags.clear();
        self.tags.resize(width * height * BLOCKS, 0);
        if (self.width, self.height) != (width, height) {
            self.macroblocks = vec![Macroblock::default(); width * height];
            self.masks = vec![0; width * height * BLOCKS];
            (self.width, self.height) = (width, height);
        }
        Ok(())
    }
}

struct SliceCoder<'s, 'a> {
    source: &'s mut Source<'a>,
    encoder: Encoder,
    frame: &'s mut Frame,
    family: SliceFamily,
    /// Active reference indices per list.
    references: [u32; 2],
    chroma: bool,
    transform_8x8_mode: bool,
    direct_8x8_inference: bool,
    qp: i32,
    /// Whether the previous macroblock had a non-zero `mb_qp_delta`.
    qp_changed: bool,
    address: usize,
    current: Macroblock,
    left: Option<Macroblock>,
    top: Option<Macroblock>,
}

/// Rebuilds the CABAC data of one slice.
pub(super) fn encode_slice(
    source: &mut Source<'_>,
    frame: &mut Frame,
    new_picture: bool,
    (header, sps, pps): (&SliceHeader, &SeqParameterSet, &PicParameterSet),
    size_hint: usize,
) -> Result<Vec<u8>> {
    if !matches!(sps.frame_mbs_flags, FrameMbsFlags::Frames) {
        return Err(unsupported("interlaced H.264"));
    }
    if !pps.entropy_coding_mode_flag || pps.slice_groups.is_some() {
        return Err(unsupported("H.264 without CABAC or with slice groups"));
    }
    let chroma = match sps.chroma_info.chroma_format {
        ChromaFormat::Monochrome => false,
        ChromaFormat::YUV420 => true,
        _ => return Err(unsupported("H.264 chroma format")),
    };
    if sps.chroma_info.bit_depth_luma_minus8 != 0 || sps.chroma_info.bit_depth_chroma_minus8 != 0 {
        return Err(unsupported("H.264 bit depth"));
    }
    let family = header.slice_type.family;
    let table = match (family, header.cabac_init_idc) {
        (SliceFamily::I, _) => 0,
        (SliceFamily::P | SliceFamily::B, Some(idc @ 0..=2)) => idc as usize + 1,
        (SliceFamily::P | SliceFamily::B, _) => return Err(corrupted("invalid cabac_init_idc")),
        _ => return Err(unsupported("H.264 switching slices")),
    };
    let references = match header.num_ref_idx_active {
        Some(NumRefIdxActive::P {
            num_ref_idx_l0_active_minus1: a,
        }) => [a, 0],
        Some(NumRefIdxActive::B {
            num_ref_idx_l0_active_minus1: a,
            num_ref_idx_l1_active_minus1: b,
        }) => [a, b],
        None => [
            pps.num_ref_idx_l0_default_active_minus1,
            pps.num_ref_idx_l1_default_active_minus1,
        ],
    };
    let qp = 26i32
        .saturating_add(pps.pic_init_qp_minus26)
        .saturating_add(header.slice_qp_delta);
    if !(0..=51).contains(&qp) {
        return Err(corrupted("invalid slice quantiser"));
    }
    if new_picture || frame.macroblocks.is_empty() {
        frame.reset(sps)?;
    }
    frame.slice += 1;

    let mut coder = SliceCoder {
        source,
        encoder: Encoder::new(table, qp, size_hint),
        frame,
        family,
        references,
        chroma,
        transform_8x8_mode: pps
            .extension
            .as_ref()
            .is_some_and(|e| e.transform_8x8_mode_flag),
        direct_8x8_inference: sps.direct_8x8_inference_flag,
        qp,
        qp_changed: false,
        address: header.first_mb_in_slice as usize,
        current: Macroblock::default(),
        left: None,
        top: None,
    };
    while !coder.macroblock()? {}
    Ok(coder.encoder.finish())
}

impl SliceCoder<'_, '_> {
    #[inline]
    fn bin(&mut self, ctx: usize) -> Result<bool> {
        let bit = self.source.lanes[ctx].next()?;
        self.encoder.encode(ctx, bit);
        Ok(bit)
    }

    /// A bin as an integer, to build up numbers.
    #[inline]
    fn bit(&mut self, ctx: usize) -> Result<usize> {
        self.bin(ctx).map(usize::from)
    }

    fn bypass(&mut self) -> Result<bool> {
        let bit = self.source.lanes[BYPASS_LANE].next()?;
        self.encoder.bypass(bit);
        Ok(bit)
    }

    fn terminate(&mut self) -> Result<bool> {
        let bit = self.source.lanes[TERMINATE_LANE].next()?;
        self.encoder.terminate(bit);
        Ok(bit)
    }

    /// Context increment `condTermFlagA + weight * condTermFlagB`; macroblocks outside of the
    /// slice do not count.
    fn around(&self, weight: usize, test: impl Fn(&Macroblock) -> bool) -> usize {
        usize::from(self.left.as_ref().is_some_and(&test))
            + weight * usize::from(self.top.as_ref().is_some_and(&test))
    }

    /// Codes one macroblock and `end_of_slice_flag`.
    fn macroblock(&mut self) -> Result<bool> {
        let (address, width) = (self.address, self.frame.width);
        if address >= self.frame.macroblocks.len() {
            return Err(corrupted("slice runs past the end of the picture"));
        }
        let slice = self.frame.slice;
        let neighbour = |available: bool, back: usize| {
            available
                .then(|| self.frame.macroblocks[address - back])
                .filter(|other| other.slice == slice)
        };
        self.left = neighbour(!address.is_multiple_of(width), 1);
        self.top = neighbour(address >= width, width);
        self.current = Macroblock {
            slice,
            ..Default::default()
        };

        let inter_slice = self.family != SliceFamily::I;
        if inter_slice {
            let base = if self.family == SliceFamily::P {
                11
            } else {
                24
            };
            let ctx = base + self.around(1, |mb| !mb.skipped);
            self.current.skipped = self.bin(ctx)?;
        }
        if self.current.skipped {
            self.current.direct = self.family == SliceFamily::B;
            self.qp_changed = false;
        } else {
            self.macroblock_layer()?;
        }
        self.frame.macroblocks[address] = self.current;
        self.address += 1;
        self.terminate()
    }

    fn macroblock_layer(&mut self) -> Result<()> {
        let mb_type = match self.family {
            SliceFamily::P => self.mb_type_p()?,
            SliceFamily::B => self.mb_type_b()?,
            _ => self.mb_type_intra(3, true)?,
        };
        let mut may_use_8x8 = self.transform_8x8_mode;
        let mut coded_pattern = true;
        match mb_type {
            MbType::IntraNxN => {
                self.current.intra = true;
                if may_use_8x8 {
                    self.transform_size()?;
                    may_use_8x8 = false;
                }
                let blocks = if self.current.transform_8x8 { 4 } else { 16 };
                for _ in 0..blocks {
                    if !self.bin(68)? {
                        for _ in 0..3 {
                            self.bin(69)?;
                        }
                    }
                }
                self.chroma_mode()?;
            }
            MbType::Intra16x16 {
                cbp_luma,
                cbp_chroma,
            } => {
                self.current.intra = true;
                self.current.intra_16x16 = true;
                self.current.cbp_luma = cbp_luma;
                self.current.cbp_chroma = cbp_chroma;
                may_use_8x8 = false;
                coded_pattern = false;
                self.chroma_mode()?;
            }
            MbType::Direct => {
                self.current.direct = true;
                may_use_8x8 &= self.direct_8x8_inference;
            }
            MbType::Inter { shape, lists } => {
                let parts = partitions(shape, 4);
                for list in 0..2 {
                    for (&part, &used) in parts.iter().zip(&lists) {
                        if used >> list & 1 != 0 {
                            self.reference(list, part)?;
                        }
                    }
                }
                for list in 0..2 {
                    for (&part, &used) in parts.iter().zip(&lists) {
                        if used >> list & 1 != 0 {
                            self.motion_vector(list, part)?;
                        }
                    }
                }
            }
            MbType::Inter8x8 => may_use_8x8 &= self.sub_macroblocks()?,
        }

        if coded_pattern {
            self.coded_block_pattern()?;
        }
        if self.current.cbp_luma != 0 && may_use_8x8 {
            self.transform_size()?;
        }
        if self.current.cbp_luma != 0 || self.current.cbp_chroma != 0 || self.current.intra_16x16 {
            self.qp_delta()?;
            self.residual()
        } else {
            self.qp_changed = false;
            Ok(())
        }
    }

    /// Macroblock types of I slices, or the suffix used in other slices.
    fn mb_type_intra(&mut self, base: usize, intra_slice: bool) -> Result<MbType> {
        let extra = usize::from(intra_slice);
        let (first, base) = if intra_slice {
            (base + self.around(1, |mb| mb.intra_16x16), base + 2)
        } else {
            (base, base)
        };
        if !self.bin(first)? {
            return Ok(MbType::IntraNxN);
        }
        if self.terminate()? {
            return Err(unsupported("H.264 PCM macroblocks"));
        }
        let cbp_luma = if self.bin(base + 1)? { 15 } else { 0 };
        let cbp_chroma = if self.bin(base + 2)? {
            1 + self.bit(base + 2 + extra)? as u8
        } else {
            0
        };
        self.bin(base + 3 + extra)?;
        self.bin(base + 3 + 2 * extra)?;
        Ok(MbType::Intra16x16 {
            cbp_luma,
            cbp_chroma,
        })
    }

    fn mb_type_p(&mut self) -> Result<MbType> {
        if self.bin(14)? {
            return self.mb_type_intra(17, false);
        }
        let shape = if self.bin(15)? {
            2 - self.bit(17)?
        } else if self.bin(16)? {
            return Ok(MbType::Inter8x8);
        } else {
            0
        };
        Ok(MbType::Inter {
            shape,
            lists: [1, 1],
        })
    }

    fn mb_type_b(&mut self) -> Result<MbType> {
        let ctx = 27 + self.around(1, |mb| !mb.direct);
        if !self.bin(ctx)? {
            return Ok(MbType::Direct);
        }
        if !self.bin(27 + 3)? {
            let list = 1 + self.bit(27 + 5)? as u8;
            return Ok(MbType::Inter {
                shape: 0,
                lists: [list; 2],
            });
        }
        let mut code = self.bit(27 + 4)?;
        for _ in 0..3 {
            code = code * 2 + self.bit(27 + 5)?;
        }
        let kind = match code {
            0 => {
                return Ok(MbType::Inter {
                    shape: 0,
                    lists: [3; 2],
                });
            }
            1..=7 => code + 3,
            13 => return self.mb_type_intra(32, false),
            14 => 11,
            15 => return Ok(MbType::Inter8x8),
            _ => code * 2 + self.bit(27 + 5)? - 4,
        };
        // Types 4 to 21 alternate between two rows and two columns.
        const LISTS: [[u8; 2]; 9] = [
            [1, 1],
            [2, 2],
            [1, 2],
            [2, 1],
            [1, 3],
            [2, 3],
            [3, 1],
            [3, 2],
            [3, 3],
        ];
        Ok(MbType::Inter {
            shape: 1 + kind % 2,
            lists: LISTS[(kind - 4) / 2],
        })
    }

    /// `sub_mb_pred`; returns whether the 8x8 transform stays possible.
    fn sub_macroblocks(&mut self) -> Result<bool> {
        let mut subs = [(0, 0); 4];
        let mut allows_8x8 = true;
        for sub in &mut subs {
            *sub = if self.family == SliceFamily::P {
                let shape = if self.bin(21)? {
                    0
                } else if !self.bin(22)? {
                    1
                } else {
                    3 - self.bit(23)?
                };
                (shape, 1)
            } else {
                self.sub_type_b()?
            };
            allows_8x8 &= if sub.1 == 0 {
                self.direct_8x8_inference
            } else {
                sub.0 == 0
            };
        }
        let quarters = partitions(3, 4);
        for list in 0..2 {
            for (&part, sub) in quarters.iter().zip(&subs) {
                if sub.1 >> list & 1 != 0 {
                    self.reference(list, part)?;
                }
            }
        }
        for list in 0..2 {
            for (&(left, top, ..), sub) in quarters.iter().zip(&subs) {
                if sub.1 >> list & 1 != 0 {
                    for &(x, y, w, h) in partitions(sub.0, 2) {
                        self.motion_vector(list, (left + x, top + y, w, h))?;
                    }
                }
            }
        }
        Ok(allows_8x8)
    }

    /// Shape and reference lists of a sub-macroblock of a B slice; no list means direct.
    fn sub_type_b(&mut self) -> Result<(usize, u8)> {
        const TYPES: [(usize, u8); 13] = [
            (0, 0),
            (0, 1),
            (0, 2),
            (0, 3),
            (1, 1),
            (2, 1),
            (1, 2),
            (2, 2),
            (1, 3),
            (2, 3),
            (3, 1),
            (3, 2),
            (3, 3),
        ];
        let kind = if !self.bin(36)? {
            0
        } else if !self.bin(37)? {
            1 + self.bit(39)?
        } else {
            let mut kind = 3;
            if self.bin(38)? {
                if self.bin(39)? {
                    return Ok(TYPES[11 + self.bit(39)?]);
                }
                kind = 7;
            }
            kind += 2 * self.bit(39)?;
            kind + self.bit(39)?
        };
        Ok(TYPES[kind])
    }

    fn transform_size(&mut self) -> Result<()> {
        let ctx = 399 + self.around(1, |mb| mb.transform_8x8);
        self.current.transform_8x8 = self.bin(ctx)?;
        Ok(())
    }

    fn chroma_mode(&mut self) -> Result<()> {
        if self.chroma {
            let ctx = 64 + self.around(1, |mb| mb.chroma_mode);
            self.current.chroma_mode = self.bin(ctx)?;
            if self.current.chroma_mode && self.bin(67)? {
                self.bin(67)?;
            }
        }
        Ok(())
    }

    fn reference(&mut self, list: usize, (x, y, w, h): Part) -> Result<()> {
        if self.references[list] == 0 {
            return Ok(());
        }
        let refs = |mb: &Option<Macroblock>| mb.map_or(0, |mb| mb.refs[list]);
        let own = self.current.refs[list];
        let (col, row) = (x / 2, y / 2);
        let a = if col > 0 {
            own >> (row * 2)
        } else {
            refs(&self.left) >> (row * 2 + 1)
        } & 1;
        let b = if row > 0 {
            own >> col
        } else {
            refs(&self.top) >> (col + 2)
        } & 1;
        let mut ctx = usize::from(a + 2 * b);
        let mut index = 0;
        while self.bin(54 + ctx)? {
            index += 1;
            ctx = (ctx >> 2) + 4;
            if index >= 32 {
                return Err(corrupted("invalid reference index"));
            }
        }
        if index > 0 {
            for row in row..(y + h) / 2 {
                for col in col..(x + w) / 2 {
                    self.current.refs[list] |= 1 << (row * 2 + col);
                }
            }
        }
        Ok(())
    }

    fn motion_vector(&mut self, list: usize, (x, y, w, h): Part) -> Result<()> {
        let mvd = |mb: &Option<Macroblock>, i: usize| mb.map_or([0; 2], |mb| mb.mvd[list][i]);
        let own = &self.current.mvd[list];
        let a = if x > 0 {
            own[y * 4 + x - 1]
        } else {
            mvd(&self.left, y * 4 + 3)
        };
        let b = if y > 0 {
            own[y * 4 + x - 4]
        } else {
            mvd(&self.top, 12 + x)
        };
        let mut value = [0; 2];
        for i in 0..2 {
            value[i] = self.motion_component(40 + 7 * i, u32::from(a[i]) + u32::from(b[i]))?;
        }
        for row in y..y + h {
            self.current.mvd[list][row * 4 + x..][..w].fill(value);
        }
        Ok(())
    }

    /// Returns the absolute difference, clamped to what the contexts can tell apart.
    fn motion_component(&mut self, base: usize, around: u32) -> Result<u8> {
        if !self.bin(base + usize::from(around > 2) + usize::from(around > 32))? {
            return Ok(0);
        }
        let mut value = 1u8;
        while value < 9 && self.bin(base + 2 + usize::from(value.min(4)))? {
            value += 1;
        }
        if value == 9 {
            let mut k = 3;
            while self.bypass()? {
                value = value.saturating_add(1 << k.min(6));
                k += 1;
                if k > 24 {
                    return Err(corrupted("invalid motion vector"));
                }
            }
            for k in (0..k).rev() {
                if self.bypass()? {
                    value = value.saturating_add(1 << k.min(6));
                }
            }
        }
        self.bypass()?;
        Ok(value.min(64))
    }

    fn coded_block_pattern(&mut self) -> Result<()> {
        let outside = |mb: &Option<Macroblock>| mb.map_or(15, |mb| mb.cbp_luma);
        let (left, top) = (outside(&self.left), outside(&self.top));
        let mut luma = 0u8;
        for i in 0..4 {
            let a = if i & 1 != 0 {
                luma >> (i - 1)
            } else {
                left >> (i + 1)
            } & 1;
            let b = if i & 2 != 0 {
                luma >> (i - 2)
            } else {
                top >> (i + 2)
            } & 1;
            let bit = self.bin(73 + usize::from(a ^ 1) + 2 * usize::from(b ^ 1))?;
            luma |= u8::from(bit) << i;
        }
        self.current.cbp_luma = luma;
        if self.chroma {
            let ctx = 77 + self.around(2, |mb| mb.cbp_chroma != 0);
            if self.bin(ctx)? {
                let ctx = 81 + self.around(2, |mb| mb.cbp_chroma == 2);
                self.current.cbp_chroma = 1 + u8::from(self.bin(ctx)?);
            }
        }
        Ok(())
    }

    fn qp_delta(&mut self) -> Result<()> {
        let mut ctx = usize::from(self.qp_changed);
        let mut code = 0i32;
        while self.bin(60 + ctx)? {
            ctx = 2 + (ctx >> 1);
            code += 1;
            if code > 104 {
                return Err(corrupted("invalid mb_qp_delta"));
            }
        }
        self.qp_changed = code != 0;
        let delta = if code & 1 != 0 {
            (code + 1) / 2
        } else {
            -(code / 2)
        };
        self.qp = (self.qp + delta).rem_euclid(52);
        Ok(())
    }

    fn residual(&mut self) -> Result<()> {
        let intra_16x16 = self.current.intra_16x16;
        if intra_16x16 {
            let ctx = self.coded_around(|mb| mb.coded >> CODED_LUMA_DC);
            if self.block(0, 48, 16, Some(ctx))? {
                self.current.coded |= 1 << CODED_LUMA_DC;
            }
        }
        for quarter in 0..4 {
            if self.current.cbp_luma >> quarter & 1 == 0 {
                continue;
            }
            let first = quarter * 4;
            if self.current.transform_8x8 {
                self.block(5, first, 64, None)?;
                let (x, y) = block_position(first);
                self.current.coded |= 0x33 << (y * 4 + x);
                continue;
            }
            for index in first..first + 4 {
                let (x, y) = block_position(index);
                let own = self.current.coded;
                let intra = u32::from(self.current.intra);
                let outside = |mb: &Option<Macroblock>, bit| mb.map_or(intra, |mb| mb.coded >> bit);
                let at = y * 4 + x;
                let a = if x > 0 {
                    own >> (at - 1)
                } else {
                    outside(&self.left, at + 3)
                } & 1;
                let b = if y > 0 {
                    own >> (at - 4)
                } else {
                    outside(&self.top, at + 12)
                } & 1;
                let (cat, max) = if intra_16x16 { (1, 15) } else { (2, 16) };
                if self.block(cat, index, max, Some((a + 2 * b) as usize))? {
                    self.current.coded |= 1 << at;
                }
            }
        }
        if self.current.cbp_chroma != 0 {
            for (plane, bit) in CODED_CHROMA_DC.into_iter().enumerate() {
                let ctx = self.coded_around(|mb| mb.coded >> bit);
                if self.block(3, 49 + plane, 4, Some(ctx))? {
                    self.current.coded |= 1 << bit;
                }
            }
        }
        if self.current.cbp_chroma == 2 {
            for (plane, base) in CODED_CHROMA_AC.into_iter().enumerate() {
                for index in 0..4 {
                    let own = self.current.coded >> base;
                    let intra = u32::from(self.current.intra);
                    let outside = |mb: &Option<Macroblock>, bit| {
                        mb.map_or(intra, |mb| mb.coded >> (base + bit))
                    };
                    let a = if index & 1 != 0 {
                        own >> (index - 1)
                    } else {
                        outside(&self.left, index + 1)
                    } & 1;
                    let b = if index & 2 != 0 {
                        own >> (index - 2)
                    } else {
                        outside(&self.top, index + 2)
                    } & 1;
                    let n = 16 + plane * 16 + index as usize;
                    if self.block(4, n, 15, Some((a + 2 * b) as usize))? {
                        self.current.coded |= 1 << (base + index);
                    }
                }
            }
        }
        Ok(())
    }

    /// Context of the coded block flag of a DC block; `coded` gives the flag in bit 0.
    fn coded_around(&self, coded: impl Fn(&Macroblock) -> u32) -> usize {
        let flag = |mb: &Option<Macroblock>| {
            mb.as_ref()
                .map_or(self.current.intra, |mb| coded(mb) & 1 != 0)
        };
        usize::from(flag(&self.left)) + 2 * usize::from(flag(&self.top))
    }

    /// Non-zero masks of the blocks left of and above block `n`, as far as they have the same
    /// category. The models look across slices.
    fn neighbour_masks(&self, cat: usize, n: usize, max: u32) -> (u64, u64) {
        // Block number, and whether it is in the neighbouring macroblock.
        let (left, top) = match n {
            0..16 if max == 64 => ((n ^ 4, n & 4 == 0), (n ^ 8, n & 8 == 0)),
            0..16 => {
                let (x, y) = block_position(n);
                (
                    (block_index((x + 3) % 4, y), x == 0),
                    (block_index(x, (y + 3) % 4), y == 0),
                )
            }
            16..48 => ((n ^ 1, n & 1 == 0), (n ^ 2, n & 2 == 0)),
            _ => ((n, true), (n, true)),
        };
        let mask = |(n, outside): (usize, bool), exists: bool, back: usize| {
            if outside && !exists {
                return 0;
            }
            let mb = if outside {
                self.address - back
            } else {
                self.address
            };
            let at = mb * BLOCKS + n;
            if usize::from(self.frame.tags[at]) == cat + 1 {
                self.frame.masks[at]
            } else {
                0
            }
        };
        let width = self.frame.width;
        (
            mask(left, !self.address.is_multiple_of(width), 1),
            mask(top, self.address >= width, width),
        )
    }

    /// Codes `residual_block_cabac` and returns whether the block has any coefficients.
    /// Without `coded_ctx` there is no coded block flag and the block is not empty.
    fn block(&mut self, cat: usize, n: usize, max: u32, coded_ctx: Option<usize>) -> Result<bool> {
        if let Some(ctx) = coded_ctx
            && !self.bin(85 + 4 * cat + ctx)?
        {
            return Ok(false);
        }
        let (left, top) = self.neighbour_masks(cat, n, max);
        let mask = self.source.significance.decode(cat, max, left, top)?;
        let at = self.address * BLOCKS + n;
        self.frame.tags[at] = cat as u8 + 1;
        self.frame.masks[at] = mask;

        let bank = usize::from(self.current.intra) + if self.qp < 24 { 2 } else { 0 };
        let mut levels = [0; 64];
        let mut signs = 0u64;
        let count = self
            .source
            .levels
            .decode(cat, max, bank, mask, &mut levels)?;
        for i in 0..count {
            signs |= u64::from(self.source.signs[cat].next()?) << i;
        }

        let last = 63 - mask.leading_zeros();
        for i in 0..(max - 1).min(last + 1) {
            let (sig, end) = match cat {
                5 => (SIG_COEFF_8X8[i as usize], LAST_COEFF_8X8[i as usize]),
                _ => (i as u8, i as u8),
            };
            let set = mask >> i & 1 != 0;
            self.encoder.encode(SIG_BASE[cat] + usize::from(sig), set);
            if set {
                self.encoder
                    .encode(LAST_BASE[cat] + usize::from(end), i == last);
            }
        }

        let (mut ones, mut larger) = (0, 0);
        for i in (0..count).rev() {
            let first = if larger != 0 { 0 } else { (1 + ones).min(4) };
            let base = ABS_BASE[cat];
            let level = levels[i];
            self.encoder.encode(base + first, level > 1);
            if level > 1 {
                let ctx = base + 5 + larger.min(4 - usize::from(cat == 3));
                for _ in 2..level.min(15) {
                    self.encoder.encode(ctx, true);
                }
                if level < 15 {
                    self.encoder.encode(ctx, false);
                } else {
                    self.level_suffix(level - 15);
                }
                larger += 1;
            } else {
                ones += 1;
            }
            self.encoder.bypass(signs >> i & 1 != 0);
        }
        Ok(true)
    }

    /// Exp-Golomb code of order 0.
    fn level_suffix(&mut self, value: u32) {
        let bits = (value + 1).ilog2();
        for _ in 0..bits {
            self.encoder.bypass(true);
        }
        self.encoder.bypass(false);
        for i in (0..bits).rev() {
            self.encoder.bypass((value + 1) >> i & 1 != 0);
        }
    }
}
