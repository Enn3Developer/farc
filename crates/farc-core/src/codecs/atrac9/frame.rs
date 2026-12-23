//! ATRAC9 superframes, written bit by bit from the fields in the lanes.
//!
//! This is the bitstream syntax of the ATRAC9 decoder run backwards: the scale factors are known
//! beforehand, so they are coded with whatever method the stream used, and they decide how the
//! coefficients that follow are coded.

use crate::error::Result;

use super::codebook::{CODEBOOKS, DELTAS, DISTANCES};
use super::lanes::{COEFFICIENT_BITS, Lanes, SCALE_FACTOR_LANES, SymbolContext};
use super::{corrupted, unsupported};

/// Lanes of the header fields.
mod field {
    pub const GRADIENT_MODE: usize = 0;
    pub const GRADIENT_START: usize = 1;
    pub const GRADIENT_START_VALUE: usize = 2;
    pub const CURVE_START: usize = 3;
    pub const CURVE_END: usize = 4;
    pub const CURVE_START_VALUE: usize = 5;
    pub const CURVE_END_VALUE: usize = 6;
    pub const GRADIENT_BOUNDARY: usize = 7;
    pub const EXTENSION_MODE_SECOND: usize = 8;
    pub const EXTENSION_RESERVED: usize = 9;
    pub const HAS_EXTENSION: usize = 10;
    pub const UNUSED_EXTENSION_MODE: usize = 11;
    pub const UNUSED_EXTENSION_SIZE: usize = 12;
    pub const UNUSED_EXTENSION: usize = 13;
    pub const EXTENSION_MODE: usize = 14;
    pub const EXTENSION_SIZE: usize = 15;
    pub const EXTENSION_VALUE: usize = 16;
    pub const SCALE_FACTOR_MODE: usize = 17;
    pub const WEIGHTS: usize = 18;
    pub const WEIGHTED_BASE: usize = 19;
    pub const WEIGHTED_BITS: usize = 20;
    pub const PLAIN_BITS: usize = 21;
    pub const PLAIN_BASE: usize = 22;
    pub const DISTANCE_BITS: usize = 23;
    pub const OFFSET: usize = 24;
    pub const OFFSET_BITS: usize = 25;
    pub const NOT_FIRST: usize = 26;
    pub const REUSE_BANDS: usize = 27;
    pub const LFE_COEFFICIENT: usize = 28;
    pub const BANDS: usize = 29;
    pub const STEREO_BANDS: usize = 30;
    pub const BAND_EXTENSION: usize = 31;
    pub const EXTENSION_BANDS: usize = 32;
    pub const PRIMARY_CHANNEL: usize = 33;
    pub const HAS_STEREO_SIGNS: usize = 34;
    pub const STEREO_SIGN: usize = 35;
    pub const BLOCK_PADDING: usize = 36;
    pub const SUPERFRAME_PADDING: usize = 37;
}

#[derive(Clone, Copy, PartialEq)]
enum BlockKind {
    Mono,
    Stereo,
    Lfe,
}

use BlockKind::{Lfe, Mono, Stereo};

/// Blocks of a frame by channel configuration.
static LAYOUTS: [&[BlockKind]; 6] = [
    &[Mono],
    &[Mono, Mono],
    &[Stereo],
    &[Stereo, Mono, Lfe, Stereo],
    &[Stereo, Mono, Lfe, Stereo, Stereo],
    &[Stereo, Stereo],
];
const MAX_BLOCKS: usize = 5;

/// Most quantisation units of a channel.
const UNITS: usize = SCALE_FACTOR_LANES;

/// Bands to quantisation units.
static BAND_UNITS: [u8; 19] = [
    0, 4, 8, 10, 12, 13, 14, 15, 16, 18, 20, 21, 22, 23, 24, 25, 26, 28, 30,
];

/// Highest number of bands by sample rate index.
static MAX_BANDS: [u8; 16] = [8, 8, 12, 12, 12, 18, 18, 18, 8, 8, 12, 12, 12, 16, 16, 16];

/// Coefficients of a quantisation unit.
static UNIT_SIZES: [u8; UNITS] = [
    2, 2, 2, 2, 2, 2, 2, 2, 4, 4, 4, 4, 8, 8, 8, 8, 8, 8, 8, 8, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16,
];

/// Group of a quantisation unit, by its size.
pub(super) fn unit_group(unit: usize) -> usize {
    match unit {
        0..8 => 0,
        8..12 => 1,
        12..20 => 2,
        _ => 3,
    }
}

static GRADIENT_CURVE: [u8; 48] = [
    1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 18, 19, 20,
    21, 22, 23, 24, 25, 26, 26, 27, 27, 28, 28, 28, 29, 29, 29, 29, 30, 30, 30, 30,
];

#[rustfmt::skip]
static SCALE_FACTOR_WEIGHTS: [[u8; UNITS]; 8] = [
    [0, 0, 0, 1, 1, 2, 2, 2, 2, 2, 2, 3, 2, 3, 3, 4, 4, 4, 4, 4, 4, 5, 5, 6, 6, 7, 7, 8, 10, 12],
    [3, 2, 2, 1, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1, 1, 1, 1, 1, 1, 2, 3, 3, 4, 5, 7, 10],
    [0, 2, 4, 5, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 7, 7, 7, 8, 9, 12],
    [0, 1, 1, 2, 2, 2, 3, 3, 3, 3, 3, 4, 4, 4, 5, 5, 5, 6, 6, 6, 6, 7, 8, 8, 10, 11, 11, 12, 13, 13],
    [0, 2, 2, 3, 3, 4, 4, 5, 4, 5, 5, 5, 5, 6, 7, 8, 8, 8, 8, 9, 9, 9, 10, 10, 11, 12, 12, 13, 13, 14],
    [1, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 3, 3, 3, 4, 4, 5, 6, 7, 7, 9, 11],
    [0, 5, 8, 10, 11, 11, 12, 12, 12, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 12, 12, 12, 12, 13, 15],
    [0, 2, 3, 4, 5, 6, 6, 7, 7, 8, 8, 8, 9, 9, 10, 10, 10, 11, 11, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 15],
];

/// Sizes of the band extension values, by mode and extension band group.
static EXTENSION_VALUES: [[&[u8]; 6]; 5] = [
    [&[], &[], &[], &[5, 4, 3, 3], &[4, 4, 3, 4], &[4, 5]],
    [&[]; 6],
    [&[], &[], &[], &[6, 6], &[6, 6], &[6]],
    [&[], &[], &[], &[4, 4], &[4, 4], &[4, 4]],
    [&[3], &[3], &[3], &[], &[], &[]],
];

/// The fields of the configuration word that matter here.
#[derive(Clone, Copy)]
pub(super) struct Config {
    layout: &'static [BlockKind],
    sample_rate: usize,
    frames: usize,
    /// Bytes per superframe.
    pub size: usize,
}

impl Config {
    pub(super) fn parse(word: [u8; 4]) -> Result<Self> {
        let layout = LAYOUTS.get(usize::from(word[1] >> 1 & 7));
        let (Some(&layout), 0xFE, 0, 0) = (layout, word[0], word[1] & 1, word[3] & 8) else {
            return Err(corrupted("invalid ATRAC9 configuration"));
        };
        let index = word[3] >> 3 & 3;
        let frame = (usize::from(word[2]) << 3 | usize::from(word[3] >> 5)) + 1;
        let size = frame << index;
        if size > 0x2000 {
            return Err(unsupported("superframe size"));
        }
        Ok(Self {
            layout,
            sample_rate: usize::from(word[1] >> 4),
            frames: 1 << index,
            size,
        })
    }

    /// Whether the sample rate is one of the high ones, which have fewer bands.
    fn high_rate(&self) -> bool {
        self.sample_rate >= 8
    }
}

/// Appends bits to a byte vector, most significant first.
struct BitWriter<'o> {
    out: &'o mut Vec<u8>,
    bits: u64,
    count: u32,
    total: usize,
}

impl BitWriter<'_> {
    /// `value` must fit in `len` bits, `len` in 32.
    #[inline]
    fn put(&mut self, value: u32, len: u32) {
        self.bits = self.bits << len | u64::from(value);
        self.count += len;
        self.total += len as usize;
        if self.count >= 32 {
            self.count -= 32;
            let word = (self.bits >> self.count) as u32;
            self.out.extend_from_slice(&word.to_be_bytes());
        }
    }

    /// Flushes the last bits; their number must be a multiple of 8.
    fn finish(mut self) {
        while self.count >= 8 {
            self.count -= 8;
            self.out.push((self.bits >> self.count) as u8);
        }
    }
}

/// Block parameters that later frames of a superframe may refer to.
#[derive(Clone, Copy, Default)]
struct Block {
    has_bands: bool,
    band_extension: bool,
    /// Quantisation units: coded, coded by the secondary channel, and with scale factors.
    units: usize,
    stereo_units: usize,
    extended_units: usize,
    /// Number of valid scale factors of the previous frame.
    previous_units: usize,
    scale_factors: [[i32; UNITS + 1]; 2],
}

/// Rebuilds superframes. Scale factors are predicted across superframes.
pub(super) struct FrameWriter {
    config: Config,
    predictions: [[[u8; UNITS]; 2]; MAX_BLOCKS],
}

impl FrameWriter {
    pub(super) fn new(config: Config) -> Self {
        Self {
            config,
            predictions: Default::default(),
        }
    }

    /// Appends one superframe to `out`.
    pub(super) fn superframe(&mut self, lanes: &mut Lanes<'_>, out: &mut Vec<u8>) -> Result<()> {
        let mut blocks = [Block::default(); MAX_BLOCKS];
        let total = self.config.size * 8;
        let mut state = BlockWriter {
            config: self.config,
            lanes,
            bits: BitWriter {
                out,
                bits: 0,
                count: 0,
                total: 0,
            },
        };
        for _ in 0..self.config.frames {
            for (i, &kind) in self.config.layout.iter().enumerate() {
                state.block(kind, i, &mut blocks[i], &mut self.predictions[i])?;
                while !state.bits.total.is_multiple_of(8) {
                    state.field(field::BLOCK_PADDING, 1)?;
                }
                if state.bits.total > total {
                    return Err(corrupted("frame is too long"));
                }
            }
        }
        while state.bits.total < total {
            state.field(field::SUPERFRAME_PADDING, 1)?;
        }
        state.bits.finish();
        Ok(())
    }
}

struct BlockWriter<'w, 'a> {
    config: Config,
    lanes: &'w mut Lanes<'a>,
    bits: BitWriter<'w>,
}

impl BlockWriter<'_, '_> {
    /// Copies a header field of up to 8 bits.
    #[inline]
    fn field(&mut self, lane: usize, len: u32) -> Result<usize> {
        let value = u32::from(self.lanes.fields[lane].byte()?);
        self.checked(value, len)
    }

    fn flag(&mut self, lane: usize) -> Result<bool> {
        Ok(self.field(lane, 1)? != 0)
    }

    /// Copies a field of up to 32 bits that takes as many bytes as necessary.
    fn wide_field(&mut self, lane: usize, len: u32) -> Result<()> {
        let mut value = 0;
        for i in 0..len.div_ceil(8) {
            value |= u32::from(self.lanes.fields[lane].byte()?) << (8 * i);
        }
        self.checked(value, len)?;
        Ok(())
    }

    #[inline]
    fn checked(&mut self, value: u32, len: u32) -> Result<usize> {
        if u64::from(value) >> len != 0 {
            return Err(corrupted("field out of range"));
        }
        self.bits.put(value, len);
        Ok(value as usize)
    }

    fn block(
        &mut self,
        kind: BlockKind,
        index: usize,
        block: &mut Block,
        predictions: &mut [[u8; UNITS]; 2],
    ) -> Result<()> {
        let first = !self.flag(field::NOT_FIRST)?;
        let reuse = self.flag(field::REUSE_BANDS)?;
        if kind == Lfe {
            for _ in 0..2 {
                let value = u32::from(self.lanes.lfe_scale_factors.byte()?);
                self.checked(value, 5)?;
            }
            for _ in 0..4 {
                self.wide_field(field::LFE_COEFFICIENT, if reuse { 9 } else { 5 })?;
            }
            return Ok(());
        }
        let stereo = kind == Stereo;
        if !reuse {
            self.bands(stereo, block)?;
        } else if first || !block.has_bands {
            return Err(corrupted("missing band parameters"));
        }
        let (gradient, mode, boundary) = self.gradient(block.units)?;

        let mut primary = 0;
        if stereo {
            primary = self.field(field::PRIMARY_CHANNEL, 1)?;
            if self.flag(field::HAS_STEREO_SIGNS)? {
                for _ in block.stereo_units..block.units {
                    self.flag(field::STEREO_SIGN)?;
                }
            }
        }
        self.extension(stereo, block)?;

        for channel in 0..if stereo { 2 } else { 1 } {
            self.scale_factors(first, channel, block, &mut predictions[channel])?;
            let coded = if channel == primary {
                block.units
            } else {
                block.stereo_units
            };
            let mut factors = block.scale_factors[channel];
            let bits = coefficient_bits(&factors, &gradient, mode, boundary, block.units);
            // Units past the end look like the last one to the codebook selection.
            factors[coded] = factors[coded - 1];
            self.spectrum(&factors, &bits[..coded], index * 2 + channel)?;
        }
        block.previous_units = if block.band_extension {
            block.extended_units
        } else {
            block.units
        };
        Ok(())
    }

    fn bands(&mut self, stereo: bool, block: &mut Block) -> Result<()> {
        let (minimum, extension_limit) = if self.config.high_rate() {
            (1, 16)
        } else {
            (3, 18)
        };
        let bands = self.field(field::BANDS, 4)? + minimum;
        if bands > usize::from(MAX_BANDS[self.config.sample_rate]) {
            return Err(corrupted("invalid band count"));
        }
        let stereo_bands = if stereo {
            self.field(field::STEREO_BANDS, 4)? + minimum
        } else {
            bands
        };
        if stereo_bands > bands {
            return Err(corrupted("invalid stereo band"));
        }
        block.band_extension = self.flag(field::BAND_EXTENSION)?;
        let mut extended = bands;
        if block.band_extension {
            extended = self.field(field::EXTENSION_BANDS, 4)? + minimum;
            if extended < bands || extended > extension_limit {
                return Err(corrupted("invalid extension band"));
            }
        }
        block.units = usize::from(BAND_UNITS[bands]);
        block.stereo_units = usize::from(BAND_UNITS[stereo_bands]);
        block.extended_units = usize::from(BAND_UNITS[extended]);
        block.has_bands = true;
        Ok(())
    }

    /// Returns the gradient by unit, its mode and its boundary.
    fn gradient(&mut self, units: usize) -> Result<([i32; 48], usize, usize)> {
        let mode = self.field(field::GRADIENT_MODE, 2)?;
        let (start, end, start_value, end_value);
        if mode != 0 {
            start = self.field(field::GRADIENT_START, 5)?;
            start_value = self.field(field::GRADIENT_START_VALUE, 5)? as i32;
            (end, end_value) = (31, 31);
        } else {
            start = self.field(field::CURVE_START, 6)?;
            end = self.field(field::CURVE_END, 6)? + 1;
            start_value = self.field(field::CURVE_START_VALUE, 5)? as i32;
            end_value = self.field(field::CURVE_END_VALUE, 5)? as i32;
        }
        let boundary = self.field(field::GRADIENT_BOUNDARY, 4)?;
        if boundary > units || end > 31 || start >= end {
            return Err(corrupted("invalid gradient"));
        }

        let mut gradient = [end_value; 48];
        gradient[..end].fill(start_value);
        let (count, difference) = (end - start, end_value - start_value);
        // Equal values should give a flat gradient, but the packer adds one, so it has to be the
        // same here.
        let sign = if difference < 0 { -1 } else { 1 };
        for (i, value) in gradient[start..end].iter_mut().enumerate() {
            let point = i32::from(GRADIENT_CURVE[i * 48 / count]);
            *value = start_value + sign * (point * (difference.abs() - 1) / 31 + 1);
        }
        Ok((gradient, mode, boundary))
    }

    fn extension(&mut self, stereo: bool, block: &Block) -> Result<()> {
        let mut modes = [4; 2];
        let mut group = 0;
        if block.band_extension {
            group = match block.units {
                13..=15 => block.units - 13,
                16 | 17 => 3,
                18 | 19 => 4,
                20 => 5,
                _ => return Err(corrupted("invalid band extension")),
            };
            if stereo {
                let mode = self.field(field::EXTENSION_MODE_SECOND, 2)?;
                modes[1] = if group > 2 { mode } else { 4 };
            } else {
                self.flag(field::EXTENSION_RESERVED)?;
            }
        }
        if !self.flag(field::HAS_EXTENSION)? {
            return Ok(());
        }
        if !block.band_extension {
            self.field(field::UNUSED_EXTENSION_MODE, 2)?;
            let len = self.field(field::UNUSED_EXTENSION_SIZE, 5)?;
            return self.wide_field(field::UNUSED_EXTENSION, len as u32);
        }
        let mode = self.field(field::EXTENSION_MODE, 2)?;
        modes[0] = if group > 2 { mode } else { 4 };
        if self.field(field::EXTENSION_SIZE, 5)? != 0 {
            for &mode in &modes[..if stereo { 2 } else { 1 }] {
                for &len in EXTENSION_VALUES[mode][group] {
                    self.field(field::EXTENSION_VALUE, u32::from(len))?;
                }
            }
        }
        Ok(())
    }

    /// Restores the scale factors from the previous ones and codes them.
    fn scale_factors(
        &mut self,
        first: bool,
        channel: usize,
        block: &mut Block,
        predictions: &mut [u8; UNITS],
    ) -> Result<()> {
        let count = block.extended_units;
        let mut values = [0i32; UNITS + 1];
        for i in 0..count {
            let byte = self.lanes.scale_factors[i].byte()?;
            if byte > 31 {
                return Err(corrupted("invalid scale factor"));
            }
            let difference = if byte & 1 != 0 {
                !(byte >> 1)
            } else {
                byte >> 1
            };
            predictions[i] = predictions[i].wrapping_add(difference) & 31;
            values[i] = i32::from(predictions[i]);
        }
        let previous = std::mem::replace(&mut block.scale_factors[channel], values);
        let values = &values[..count];
        let shared = count.min(block.previous_units);

        match (self.field(field::SCALE_FACTOR_MODE, 2)?, channel) {
            (0, _) => {
                let weights = &SCALE_FACTOR_WEIGHTS[self.field(field::WEIGHTS, 3)?];
                let base = self.field(field::WEIGHTED_BASE, 5)? as i32;
                let bits = self.field(field::WEIGHTED_BITS, 2)? as u32 + 3;
                self.deltas(
                    values
                        .iter()
                        .zip(weights)
                        .map(|(&v, &w)| v - base + i32::from(w)),
                    bits,
                )
            }
            (1, 0) => {
                let bits = self.field(field::PLAIN_BITS, 2)? as u32 + 2;
                let base = if bits < 5 {
                    self.field(field::PLAIN_BASE, 5)? as i32
                } else {
                    0
                };
                for &value in values {
                    self.scale_factor(value - base, bits)?;
                }
                Ok(())
            }
            (1, _) => self.distances(values, &block.scale_factors[0][..count]),
            (2, _) if channel != 0 => self.offsets(values, &block.scale_factors[0][..count]),
            (_, _) if first => Err(corrupted("missing previous scale factors")),
            (3, 0) => self.offsets(values, &previous[..shared]),
            _ => self.distances(values, &previous[..shared]),
        }
    }

    /// A plain scale factor; fails if it does not fit.
    fn scale_factor(&mut self, value: i32, bits: u32) -> Result<()> {
        if value >> bits != 0 {
            return Err(corrupted("scale factor out of range"));
        }
        self.bits.put(value as u32, bits);
        Ok(())
    }

    /// Codes each value relative to the one before it.
    fn deltas(&mut self, values: impl Iterator<Item = i32>, bits: u32) -> Result<()> {
        let codebook = &DELTAS[bits as usize - 1];
        let mut previous = None;
        for value in values {
            if let Some(previous) = previous.replace(value) {
                if value >> bits != 0 {
                    return Err(corrupted("scale factor out of range"));
                }
                let delta: i32 = (value - previous) & ((1 << bits) - 1);
                self.code(codebook.get(delta as usize))?;
            } else {
                self.scale_factor(value, bits)?;
            }
        }
        Ok(())
    }

    /// Codes values relative to those of another frame or channel, which may have fewer.
    fn distances(&mut self, values: &[i32], base: &[i32]) -> Result<()> {
        let codebook = &DISTANCES[self.field(field::DISTANCE_BITS, 2)?];
        for (value, base) in values.iter().zip(base) {
            self.code(codebook.get((value - base + 16) as usize))?;
        }
        self.remaining(&values[base.len()..])
    }

    /// Codes the differences to other values relative to each other.
    fn offsets(&mut self, values: &[i32], base: &[i32]) -> Result<()> {
        let offset = self.field(field::OFFSET, 5)? as i32 - 16;
        let bits = self.field(field::OFFSET_BITS, 2)? as u32 + 1;
        self.deltas(
            values
                .iter()
                .zip(base)
                .map(|(value, base)| value - base - offset),
            bits,
        )?;
        self.remaining(&values[base.len()..])
    }

    fn remaining(&mut self, values: &[i32]) -> Result<()> {
        values
            .iter()
            .try_for_each(|&value| self.scale_factor(value, 5))
    }

    #[inline]
    fn code(&mut self, code: Option<(u32, u32)>) -> Result<()> {
        let (len, code) = code.ok_or_else(|| corrupted("value without a code"))?;
        self.bits.put(code, len);
        Ok(())
    }

    /// Codes the coefficients of a channel. `precisions` holds one less than the size of the
    /// coefficients of each unit; what exceeds 16 bits goes into a second pass.
    fn spectrum(
        &mut self,
        factors: &[i32; UNITS + 1],
        precisions: &[i32],
        channel: usize,
    ) -> Result<()> {
        let high_rate = self.config.high_rate();
        let second_set = if high_rate {
            [false; UNITS]
        } else {
            second_codebooks(factors, precisions.len())
        };
        for (unit, &precision) in precisions.iter().enumerate() {
            let bits = precision.min(COEFFICIENT_BITS as i32 - 1) as u32 + 1;
            let size = u32::from(UNIT_SIZES[unit]);
            if high_rate || bits > 7 {
                self.coefficients(unit, bits, size)?;
                continue;
            }
            let curvature = 2 * factors[unit] - factors[unit.saturating_sub(1)] - factors[unit + 1];
            let context = SymbolContext {
                unit,
                channel,
                shape: match curvature {
                    ..=-3 => 0,
                    -2..=2 => 1,
                    _ => 2,
                },
            };
            let set = if second_set[unit] { 24 } else { 0 };
            let index = set + (bits as usize - 2) * 4 + unit_group(unit);
            let encoder = &CODEBOOKS[index].encoder;
            for _ in 0..size / super::codebook::values_per_symbol(index) {
                let symbol = self.lanes.symbols[index].next(index, &context)?;
                self.code(encoder.get(symbol))?;
            }
        }
        for (unit, &precision) in precisions.iter().enumerate() {
            let fine = precision - (COEFFICIENT_BITS as i32 - 1);
            if fine > 0 {
                self.coefficients(unit, fine as u32 + 1, u32::from(UNIT_SIZES[unit]))?;
            }
        }
        Ok(())
    }

    /// Codes plain signed coefficients. They are stored as zigzag numbers, with the upper 8 bits
    /// as a byte and the rest in a common bit stream.
    fn coefficients(&mut self, unit: usize, bits: u32, count: u32) -> Result<()> {
        if bits as usize > COEFFICIENT_BITS {
            return Err(corrupted("invalid coefficient size"));
        }
        let upper = bits.min(8);
        for _ in 0..count {
            let byte = u32::from(self.lanes.coefficients[bits as usize - 1].next(unit)?);
            if byte >> upper != 0 {
                return Err(corrupted("coefficient out of range"));
            }
            let value = byte << (bits - upper) | self.lanes.low_bits.read(bits - upper)?;
            let value = if value & 1 != 0 {
                !(value >> 1)
            } else {
                value >> 1
            };
            self.bits.put(value & ((1 << bits) - 1), bits);
        }
        Ok(())
    }
}

/// Precision of the coefficients of each unit; one less than their size in bits.
fn coefficient_bits(
    factors: &[i32; UNITS + 1],
    gradient: &[i32; 48],
    mode: usize,
    boundary: usize,
    units: usize,
) -> [i32; UNITS] {
    let mut boost = [0; UNITS];
    if mode != 0 {
        for i in 1..units {
            let step = factors[i] - factors[i - 1];
            let (at, size) = if step > 0 { (i, step) } else { (i - 1, -step) };
            boost[at] += (size - 1).clamp(0, 5);
        }
    }
    std::array::from_fn(|i| {
        let precision = factors[i] - gradient[i] + boost[i];
        let precision = match mode {
            _ if precision <= 0 => 1,
            0 => precision,
            1 => precision / 2,
            2 => precision * 3 / 8,
            _ => precision / 4,
        };
        precision.max(1) + i32::from(i < boundary)
    })
}

/// Units that stick out of their surroundings use the second set of codebooks.
fn second_codebooks(factors: &[i32; UNITS + 1], count: usize) -> [bool; UNITS] {
    let mut second = [false; UNITS];
    let average = if count > 12 {
        (factors[..12].iter().sum::<i32>() + 6) / 12
    } else {
        0
    };
    for i in 8..count {
        let (previous, value, next) = (factors[i - 1], factors[i], factors[i + 1]);
        let above = value - previous.min(next);
        second[i] = above >= 3
            || 2 * value - previous - next >= 3
            || i >= 12 && above >= 2 && value >= average - i32::from(UNIT_SIZES[i] == 16);
    }
    second
}
