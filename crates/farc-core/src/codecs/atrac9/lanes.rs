//! The separated streams ("lanes") of a block of superframes.

use crate::error::{FarcError, Result};

use super::codebook::{CODEBOOKS, values_per_symbol};
use super::frame::unit_group;
use super::{corrupted, unsupported};

pub(super) const FIELD_LANES: usize = 38;
pub(super) const SCALE_FACTOR_LANES: usize = 30;
pub(super) const SYMBOL_LANES: usize = 48;
/// Largest size of a plain coefficient, each of which has a lane.
pub(super) const COEFFICIENT_BITS: usize = 16;

fn exhausted() -> FarcError {
    FarcError::UnexpectedEof("atrac9 lane")
}

#[derive(Clone, Copy, Default)]
pub(super) struct Bytes<'a> {
    data: &'a [u8],
}

impl<'a> Bytes<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    #[inline]
    pub(super) fn byte(&mut self) -> Result<u8> {
        let (&first, rest) = self.data.split_first().ok_or_else(exhausted)?;
        self.data = rest;
        Ok(first)
    }

    pub(super) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self.data.split_at_checked(len).ok_or_else(exhausted)?;
        self.data = rest;
        Ok(head)
    }

    pub(super) fn word(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub(super) fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Splits into `count` parts; the sizes of all but the last are stored in front.
    fn split(mut self, count: usize) -> Result<Vec<&'a [u8]>> {
        let sizes = (1..count)
            .map(|_| self.word())
            .collect::<Result<Vec<u32>>>()?;
        let mut parts = sizes
            .iter()
            .map(|&size| self.take(size as usize))
            .collect::<Result<Vec<_>>>()?;
        parts.push(self.data);
        Ok(parts)
    }
}

/// Bits, most significant first.
#[derive(Clone, Copy, Default)]
pub(super) struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Bits<'a> {
    /// `end` is limited to the size of `data`.
    pub(super) fn new(data: &'a [u8], end: usize) -> Self {
        Self {
            data,
            pos: 0,
            end: end.min(data.len() * 8),
        }
    }

    /// Reads up to 8 bits.
    #[inline]
    pub(super) fn read(&mut self, len: u32) -> Result<u32> {
        if len == 0 {
            return Ok(0);
        }
        if self.end - self.pos < len as usize {
            return Err(exhausted());
        }
        let at = self.pos >> 3;
        let next = self.data.get(at + 1).copied().unwrap_or(0);
        let window = u32::from(u16::from_be_bytes([self.data[at], next]));
        let value = window >> (16 - (self.pos & 7) as u32 - len) & ((1 << len) - 1);
        self.pos += len as usize;
        Ok(value)
    }

    fn is_done(&self) -> bool {
        self.pos.div_ceil(8) == self.data.len()
    }
}

/// What the choice of a segment may depend on.
pub(super) struct SymbolContext {
    pub unit: usize,
    /// Channel number, with two for every block.
    pub channel: usize,
    /// Whether the scale factor is below (0), in line with (1) or above its neighbours (2).
    pub shape: usize,
}

#[derive(Clone, Copy)]
enum Segments {
    Single,
    UnitRange,
    Unit,
    Channel,
    Shape,
    UnitRangeAndShape,
}

impl Segments {
    fn from_id(id: u8) -> Result<Self> {
        Ok(match id {
            0 => Self::Single,
            1 => Self::UnitRange,
            2 => Self::Unit,
            3 => Self::Channel,
            4 => Self::Shape,
            5 => Self::UnitRangeAndShape,
            _ => return Err(corrupted("invalid lane mode")),
        })
    }

    fn count(self) -> usize {
        match self {
            Self::Single => 1,
            Self::UnitRange => 4,
            Self::Unit => SCALE_FACTOR_LANES,
            Self::Channel => 10,
            Self::Shape => 3,
            Self::UnitRangeAndShape => 12,
        }
    }

    #[inline]
    fn select(self, context: &SymbolContext) -> usize {
        match self {
            Self::Single => 0,
            Self::UnitRange => context.unit >> 3,
            Self::Unit => context.unit,
            Self::Channel => context.channel,
            Self::Shape => context.shape,
            Self::UnitRangeAndShape => (context.unit >> 3) * 3 + context.shape,
        }
    }
}

/// Symbols of one spectrum codebook.
pub(super) enum Symbols<'a> {
    /// One byte per symbol, its rank by energy.
    Ranks(Segmented<Bytes<'a>>),
    /// Codes of the codebook itself.
    Codes(Segmented<Bits<'a>>),
    /// Non-zero flags, magnitudes and signs of the single coefficients.
    Split {
        flags: Bits<'a>,
        magnitudes: Bytes<'a>,
        signs: Bits<'a>,
    },
}

/// The parts of a lane and how to choose between them.
pub(super) struct Segmented<T> {
    kind: Segments,
    parts: Vec<T>,
}

impl<'a> Symbols<'a> {
    /// `coded` tells whether a lane without a mode of its own holds codes.
    fn new(index: usize, lane: &'a [u8], mode: u8, coded: bool) -> Result<Self> {
        if mode == 0x40 {
            return Self::split(index, lane);
        }
        let kind = Segments::from_id(mode & 0x7F)?;
        let parts = Bytes::new(lane).split(kind.count())?;
        Ok(if coded || mode & 0x80 != 0 {
            let parts = parts
                .into_iter()
                .map(|part| Bits::new(part, usize::MAX))
                .collect();
            Self::Codes(Segmented { kind, parts })
        } else {
            let parts = parts.into_iter().map(Bytes::new).collect();
            Self::Ranks(Segmented { kind, parts })
        })
    }

    fn split(index: usize, lane: &'a [u8]) -> Result<Self> {
        let mut lane = Bytes::new(lane);
        let (symbols, nonzero) = (lane.word()? as usize, lane.word()? as usize);
        let count = symbols.saturating_mul(values_per_symbol(index) as usize);
        let flags = Bits::new(lane.take(count.div_ceil(8))?, count);
        let magnitudes = lane.take(nonzero)?;
        // The most negative value has no positive counterpart and so no sign.
        let largest = (1u8 << (index % 24 / 4 + 1)) - 1;
        let signs = magnitudes.iter().filter(|&&m| m != largest).count();
        if lane.data.len() != signs.div_ceil(8) {
            return Err(corrupted("invalid sign bits"));
        }
        let signs = Bits::new(lane.data, signs);
        Ok(Self::Split {
            flags,
            magnitudes: Bytes::new(magnitudes),
            signs,
        })
    }

    #[inline]
    pub(super) fn next(&mut self, index: usize, context: &SymbolContext) -> Result<usize> {
        match self {
            Self::Ranks(Segmented { kind, parts }) => {
                let rank = parts[kind.select(context)].byte()?;
                let symbol = CODEBOOKS[index].by_rank.get(usize::from(rank));
                symbol
                    .map(|&s| usize::from(s))
                    .ok_or_else(|| corrupted("invalid symbol"))
            }
            Self::Codes(Segmented { kind, parts }) => {
                let part = &mut parts[kind.select(context)];
                let symbol = CODEBOOKS[index].read(part.data, &mut part.pos, part.end);
                symbol.map(usize::from).ok_or_else(exhausted)
            }
            Self::Split {
                flags,
                magnitudes,
                signs,
            } => {
                let bits = index % 24 / 4 + 2;
                let mut symbol = 0;
                for i in 0..values_per_symbol(index) as usize {
                    if flags.read(1)? != 0 {
                        let magnitude = usize::from(magnitudes.byte()?) + 1;
                        let half = 1 << (bits - 1);
                        if magnitude > half {
                            return Err(corrupted("coefficient out of range"));
                        }
                        let negative = magnitude == half || signs.read(1)? != 0;
                        let value = if negative {
                            (half * 2) - magnitude
                        } else {
                            magnitude
                        };
                        symbol |= value << (i * bits);
                    }
                }
                Ok(symbol)
            }
        }
    }

    fn is_done(&self) -> bool {
        match self {
            Self::Ranks(segments) => segments.parts.iter().all(Bytes::is_empty),
            Self::Codes(segments) => segments.parts.iter().all(Bits::is_done),
            Self::Split {
                flags,
                magnitudes,
                signs,
            } => flags.is_done() && magnitudes.is_empty() && signs.is_done(),
        }
    }
}

/// Upper bytes of the plain coefficients of one size.
pub(super) struct Coefficients<'a> {
    kind: u32,
    parts: Vec<Bytes<'a>>,
}

impl<'a> Coefficients<'a> {
    fn new(lane: &'a [u8], kind: u32) -> Result<Self> {
        let count = match kind {
            0 => 1,
            3 => SCALE_FACTOR_LANES,
            _ => 4,
        };
        let parts = Bytes::new(lane)
            .split(count)?
            .into_iter()
            .map(Bytes::new)
            .collect();
        Ok(Self { kind, parts })
    }

    #[inline]
    pub(super) fn next(&mut self, unit: usize) -> Result<u8> {
        let part = match self.kind {
            0 => 0,
            1 => unit >> 3,
            2 => unit_group(unit),
            _ => unit,
        };
        self.parts[part].byte()
    }
}

/// All lanes of a block.
pub(super) struct Lanes<'a> {
    /// One byte per superframe: 1 if it is taken apart, 0 if it is stored.
    pub kinds: &'a [u8],
    pub lfe_scale_factors: Bytes<'a>,
    /// Lower bits of coefficients of more than 8 bits.
    pub low_bits: Bits<'a>,
    /// Stored superframes.
    pub stored: Bytes<'a>,
    pub symbols: Vec<Symbols<'a>>,
    pub fields: Vec<Bytes<'a>>,
    pub scale_factors: Vec<Bytes<'a>>,
    pub coefficients: Vec<Coefficients<'a>>,
}

/// Number of lanes in a block.
pub(super) const LANES: usize = 5 + SYMBOL_LANES + 64 + SCALE_FACTOR_LANES + COEFFICIENT_BITS;

impl<'a> Lanes<'a> {
    /// Distributes the data of a block. `header` holds the words of the block header, starting
    /// with the number of superframes.
    pub(super) fn new(header: &[u32], data: [&'a [u8]; LANES]) -> Result<Self> {
        // Words 1, 3 and 6 are the lane mask, flags, and segment kinds of the coefficients.
        let (flags, kinds) = (header[3], header[6]);
        if flags & 0xFF00_00FC != 0 {
            return Err(unsupported("block flags"));
        }
        let packed = flags & 1 != 0;
        let plain_lanes = u64::from(flags >> 8 & 0xFFFF) << 32 | u64::from(header[1]);

        let mut rest = data.into_iter();
        let mut next = |count: usize| rest.by_ref().take(count).collect::<Vec<_>>();
        let head = next(5);
        let symbols = next(SYMBOL_LANES);
        let fields = next(64);
        let scale_factors = next(SCALE_FACTOR_LANES);
        let coefficients = next(COEFFICIENT_BITS);

        let mut modes = [0; SYMBOL_LANES];
        if flags & 2 != 0 {
            let stored: &[u8] = fields[FIELD_LANES];
            if stored.len() != modes.len() {
                return Err(corrupted("invalid lane modes"));
            }
            modes.copy_from_slice(stored);
        } else if !fields[FIELD_LANES].is_empty() {
            return Err(corrupted("unexpected lane"));
        }
        if fields[FIELD_LANES + 1..]
            .iter()
            .any(|lane| !lane.is_empty())
        {
            return Err(corrupted("unexpected lane"));
        }

        Ok(Self {
            kinds: head[0],
            lfe_scale_factors: Bytes::new(head[2]),
            low_bits: Bits::new(head[3], header[4] as usize),
            stored: Bytes::new(head[4]),
            symbols: symbols
                .into_iter()
                .enumerate()
                .map(|(i, lane)| {
                    let coded = packed && modes[i] == 0 && plain_lanes >> i & 1 == 0;
                    Symbols::new(i, lane, modes[i], coded)
                })
                .collect::<Result<_>>()?,
            fields: fields[..FIELD_LANES]
                .iter()
                .map(|&lane| Bytes::new(lane))
                .collect(),
            scale_factors: scale_factors.into_iter().map(Bytes::new).collect(),
            coefficients: coefficients
                .into_iter()
                .enumerate()
                .map(|(i, lane)| Coefficients::new(lane, kinds >> (2 * i) & 3))
                .collect::<Result<_>>()?,
        })
    }

    /// Whether everything was used.
    pub(super) fn is_done(&self) -> bool {
        self.lfe_scale_factors.is_empty()
            && self.stored.is_empty()
            && self.low_bits.is_done()
            && self.symbols.iter().all(Symbols::is_done)
            && self
                .fields
                .iter()
                .chain(&self.scale_factors)
                .all(Bytes::is_empty)
            && self
                .coefficients
                .iter()
                .all(|c| c.parts.iter().all(Bytes::is_empty))
    }
}
