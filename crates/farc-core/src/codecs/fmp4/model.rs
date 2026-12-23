//! Adaptive binary models for transform coefficients: which ones are non-zero (from the masks of
//! the neighbouring blocks) and how large they are.

use crate::error::Result;

use super::corrupted;

/// Neighbouring coefficients inside a block: two scan positions and how many of them count.
type Near = (u8, u8, u8);

#[rustfmt::skip]
static NEAR_15: [Near; 15] = [
    (0, 0, 0), (0, 0, 0), (1, 1, 1), (1, 0, 2), (0, 0, 1), (4, 4, 1),
    (3, 4, 2), (2, 3, 2), (2, 2, 1), (8, 7, 2), (7, 6, 2), (6, 5, 2),
    (10, 11, 2), (9, 10, 2), (13, 12, 2),
];

#[rustfmt::skip]
static NEAR_16: [Near; 16] = [
    (0, 0, 0), (0, 0, 1), (0, 0, 1), (2, 2, 1), (2, 1, 2), (1, 1, 1),
    (5, 5, 1), (4, 5, 2), (3, 4, 2), (3, 3, 1), (9, 8, 2), (8, 7, 2),
    (7, 6, 2), (11, 12, 2), (10, 11, 2), (14, 13, 2),
];

#[rustfmt::skip]
static NEAR_64: [Near; 64] = [
    (0, 0, 0), (0, 0, 1), (0, 0, 1), (2, 0, 1), (2, 1, 2), (1, 0, 1),
    (5, 0, 1), (4, 5, 2), (3, 4, 2), (3, 0, 1), (9, 0, 1), (9, 8, 2),
    (8, 7, 2), (7, 6, 2), (6, 0, 1), (14, 0, 1), (13, 14, 2), (12, 13, 2),
    (11, 12, 2), (10, 11, 2), (10, 0, 1), (20, 0, 1), (20, 19, 2), (19, 18, 2),
    (18, 17, 2), (17, 16, 2), (16, 15, 2), (15, 0, 1), (27, 0, 1), (26, 27, 2),
    (25, 26, 2), (24, 25, 2), (23, 24, 2), (22, 23, 2), (21, 22, 2), (21, 0, 1),
    (35, 34, 2), (34, 33, 2), (33, 32, 2), (32, 31, 2), (31, 30, 2), (30, 29, 2),
    (29, 28, 2), (41, 42, 2), (40, 41, 2), (39, 40, 2), (38, 39, 2), (37, 38, 2),
    (36, 37, 2), (48, 47, 2), (47, 46, 2), (46, 45, 2), (45, 44, 2), (44, 43, 2),
    (52, 53, 2), (51, 52, 2), (50, 51, 2), (49, 50, 2), (57, 56, 2), (56, 55, 2),
    (55, 54, 2), (59, 60, 2), (58, 59, 2), (62, 61, 2),
];

/// Binary arithmetic decoder driven by pairs of occurrence counts.
struct ArithDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    last: u8,
    value: u64,
    range: u64,
}

impl<'a> ArithDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut decoder = Self {
            data,
            pos: 0,
            last: 0,
            value: 0,
            range: 1 << 63,
        };
        for _ in 0..8 {
            decoder.shift_in();
        }
        decoder
    }

    /// The code has 63 bits before the first shift, so `value` straddles the input bytes.
    #[inline]
    fn shift_in(&mut self) {
        let byte = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        self.value = (self.value << 8) | u64::from((self.last << 7) | (byte >> 1));
        self.last = byte;
    }

    #[inline]
    fn decode(&mut self, counts: &mut [u16; 2], limit: u16) -> bool {
        let one = self.range / u64::from(counts[0] + counts[1]) * u64::from(counts[1]);
        let zero = self.range - one;
        let bit = self.value >= zero;
        if bit {
            self.value -= zero;
            self.range = one;
        } else {
            self.range = zero;
        }
        if self.range < 1 << 51 {
            while self.range < 1 << 55 {
                self.range <<= 8;
                self.shift_in();
            }
        }
        counts[usize::from(bit)] += 1;
        if counts[0] + counts[1] >= limit {
            counts[0] = counts[0].div_ceil(2);
            counts[1] = counts[1].div_ceil(2);
        }
        bit
    }
}

/// Bucket for the number of non-zero coefficients of a block.
#[inline]
fn count_class(count: u32) -> usize {
    match count {
        0..=2 => count.saturating_sub(1) as usize,
        3..=5 => 2,
        _ => 3,
    }
}

const COUNT_CONTEXTS: usize = 0x2000;
const LEVEL_CONTEXTS: usize = 0x41C00;

pub(super) struct SignificanceModel<'a> {
    decoder: ArithDecoder<'a>,
    counts: Vec<[u16; 2]>,
}

impl<'a> SignificanceModel<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            decoder: ArithDecoder::new(data),
            // 6 categories, 64 positions, 65 remaining counts, 48 neighbourhoods each.
            counts: vec![[0; 2]; COUNT_CONTEXTS + 6 * 64 * 65 * 48],
        }
    }

    /// Returns the bit mask (by scan position) of the non-zero coefficients of a block of
    /// category `cat` with `max` coefficients.
    pub(super) fn decode(&mut self, cat: usize, max: u32, left: u64, top: u64) -> Result<u64> {
        let near = (left.count_ones() + top.count_ones()).div_ceil(2);
        let near = match near {
            0..=4 => near as usize,
            5..=8 => 5,
            9..=16 => 6,
            _ => 7,
        };
        let width = max.next_power_of_two().trailing_zeros();
        let mut node = 1;
        for _ in 0..width {
            let slot = &mut self.counts[node + (near + cat * 8) * 64];
            if slot[0] == 0 {
                *slot = [16, 16];
            }
            node = node * 2 + usize::from(self.decoder.decode(slot, 0x60));
        }
        let count = node as u32 - (1 << width) + 1;
        if count > max {
            return Err(corrupted("invalid coefficient count"));
        }

        let class = count_class(count);
        let mut remaining = count;
        let mut mask = 0u64;
        for i in 0..max {
            if remaining == 0 {
                break;
            }
            let left_over = max - i;
            let set = remaining == left_over || {
                let near = match max {
                    15 => Some(NEAR_15[i as usize]),
                    16 => Some(NEAR_16[i as usize]),
                    64 => Some(NEAR_64[i as usize]),
                    _ => None,
                };
                let inner = match near {
                    Some((_, _, 0)) => 0,
                    Some((a, _, 1)) => (mask >> a) & 1,
                    Some((a, b, _)) => ((mask >> a) & 1) + ((mask >> b) & 1),
                    None => (mask << 1 >> i) & 1,
                };
                let around = ((left >> i) & 1) + 2 * ((top >> i) & 1) + 4 * inner;
                let index = around as usize
                    + 12 * (class + 4 * (remaining + i * 65) as usize + cat * 0x1040 * 4);
                let slot = &mut self.counts[COUNT_CONTEXTS + index];
                if slot[0] == 0 {
                    let one = ((remaining << 5) / left_over).max(1) as u16;
                    *slot = [32u16.saturating_sub(one).max(1), one];
                }
                self.decoder.decode(slot, 0x50)
            };
            if set {
                mask |= 1 << i;
                remaining -= 1;
            }
        }
        Ok(mask)
    }
}

pub(super) struct LevelModel<'a> {
    decoder: ArithDecoder<'a>,
    counts: Vec<[u16; 2]>,
}

impl<'a> LevelModel<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self {
            decoder: ArithDecoder::new(data),
            counts: vec![[1; 2]; LEVEL_CONTEXTS * 4],
        }
    }

    /// Decodes the magnitudes of the coefficients in `mask`, in ascending scan order.
    /// `bank` (0 to 3) selects the statistics by prediction type and quantiser.
    pub(super) fn decode(
        &mut self,
        cat: usize,
        max: u32,
        bank: usize,
        mask: u64,
        levels: &mut [u32; 64],
    ) -> Result<usize> {
        let class = count_class(mask.count_ones());
        let mut previous = 0;
        let mut rest = mask;
        let mut count = 0;
        while rest != 0 {
            let i = rest.trailing_zeros() as usize;
            rest &= rest - 1;
            let place = if max == 64 { i >> 2 } else { i } + cat * 16;

            let base = (previous + (place * 4 + class) * 4) * 8;
            let mut level = 1;
            while level < 8 && self.bit(base + level as usize - 1, bank) {
                level += 1;
            }
            if level == 8 {
                let mut exponent = 0;
                while self.bit(0x1C000 + exponent + (place * 4 + previous) * 0x18, bank) {
                    exponent += 1;
                    if exponent >= 24 {
                        return Err(corrupted("invalid level"));
                    }
                }
                let mut extra = 1;
                for b in (0..exponent).rev() {
                    let bit = self.bit(0x21400 + place * 0x240 + exponent * 0x18 + b, bank);
                    extra = extra * 2 + u32::from(bit);
                }
                level = extra + 7;
            }
            levels[count] = level;
            count += 1;
            previous = match level {
                1 => 0,
                2 => 1,
                3..=5 => 2,
                _ => 3,
            };
        }
        Ok(count)
    }

    #[inline]
    fn bit(&mut self, index: usize, bank: usize) -> bool {
        self.decoder
            .decode(&mut self.counts[index * 4 + bank], 0x80)
    }
}
