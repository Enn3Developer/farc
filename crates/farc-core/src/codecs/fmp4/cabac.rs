//! H.264 CABAC arithmetic *encoder*, producing the same bytes as the encoder that wrote the
//! original stream (clause 9.3.4.2), and the per-context bin lanes that feed it.

use crate::error::Result;

use super::corrupted;
use super::init::CONTEXT_INIT;

/// `rangeTabLPS`, indexed by `pStateIdx` and `qCodIRangeIdx`.
#[rustfmt::skip]
static RANGE_LPS: [[u8; 4]; 64] = [
    [128, 176, 208, 240], [128, 167, 197, 227], [128, 158, 187, 216], [123, 150, 178, 205],
    [116, 142, 169, 195], [111, 135, 160, 185], [105, 128, 152, 175], [100, 122, 144, 166],
    [95, 116, 137, 158], [90, 110, 130, 150], [85, 104, 123, 142], [81, 99, 117, 135],
    [77, 94, 111, 128], [73, 89, 105, 122], [69, 85, 100, 116], [66, 80, 95, 110],
    [62, 76, 90, 104], [59, 72, 86, 99], [56, 69, 81, 94], [53, 65, 77, 89],
    [51, 62, 73, 85], [48, 59, 69, 80], [46, 56, 66, 76], [43, 53, 63, 72],
    [41, 50, 59, 69], [39, 48, 56, 65], [37, 45, 54, 62], [35, 43, 51, 59],
    [33, 41, 48, 56], [32, 39, 46, 53], [30, 37, 43, 50], [29, 35, 41, 48],
    [27, 33, 39, 45], [26, 31, 37, 43], [24, 30, 35, 41], [23, 28, 33, 39],
    [22, 27, 32, 37], [21, 26, 30, 35], [20, 24, 29, 33], [19, 23, 27, 31],
    [18, 22, 26, 30], [17, 21, 25, 28], [16, 20, 23, 27], [15, 19, 22, 25],
    [14, 18, 21, 24], [14, 17, 20, 23], [13, 16, 19, 22], [12, 15, 18, 21],
    [12, 14, 17, 20], [11, 14, 16, 19], [11, 13, 15, 18], [10, 12, 15, 17],
    [10, 12, 14, 16], [9, 11, 13, 15], [9, 11, 12, 14], [8, 10, 12, 14],
    [8, 9, 11, 13], [7, 9, 11, 12], [7, 9, 10, 12], [7, 8, 10, 11],
    [6, 8, 9, 11], [6, 7, 9, 10], [6, 7, 8, 9], [2, 2, 2, 2],
];

/// `transIdxLPS`.
static NEXT_LPS: [u8; 64] = [
    0, 0, 1, 2, 2, 4, 4, 5, 6, 7, 8, 9, 9, 11, 11, 12, 13, 13, 15, 15, 16, 16, 18, 18, 19, 19, 21,
    21, 22, 22, 23, 24, 24, 25, 26, 26, 27, 27, 28, 29, 29, 30, 30, 30, 31, 32, 32, 33, 33, 33, 34,
    34, 35, 35, 35, 36, 36, 36, 37, 37, 37, 38, 38, 63,
];

/// The arithmetic coder. `low` has 31 significant bits; finished digits of 16 bits are held back
/// in `pending` for as long as a carry could still change them.
pub(super) struct Encoder {
    low: u32,
    range: u32,
    pending: Vec<u16>,
    out: Vec<u8>,
    /// `pStateIdx << 1 | valMPS` per context.
    states: [u8; 1024],
}

impl Encoder {
    /// `table` selects the row of [`CONTEXT_INIT`].
    pub(super) fn new(table: usize, slice_qp: i32, size_hint: usize) -> Self {
        let qp = slice_qp.clamp(0, 51);
        let states = std::array::from_fn(|i| {
            let (m, n) = CONTEXT_INIT[table][i];
            let pre = (((i32::from(m) * qp) >> 4) + i32::from(n)).clamp(1, 126) as u8;
            if pre <= 63 {
                (63 - pre) << 1
            } else {
                ((pre - 64) << 1) | 1
            }
        });
        Self {
            low: 0,
            range: 0x1FE << 22,
            pending: Vec::new(),
            out: Vec::with_capacity(size_hint),
            states,
        }
    }

    #[inline]
    pub(super) fn encode(&mut self, ctx: usize, bit: bool) {
        let state = self.states[ctx];
        let (p, mps) = (usize::from(state >> 1) & 63, state & 1);
        let shift = 23 - self.range.leading_zeros();
        let lps = u32::from(RANGE_LPS[p][(self.range >> (shift + 6)) as usize & 3]) << shift;
        self.range -= lps;
        if bit == (mps != 0) {
            if p < 62 {
                self.states[ctx] = state + 2;
            }
        } else {
            self.low += self.range;
            self.range = lps;
            self.states[ctx] = (NEXT_LPS[p] << 1) | if p == 0 { mps ^ 1 } else { mps };
        }
        self.renormalise();
    }

    #[inline]
    pub(super) fn bypass(&mut self, bit: bool) {
        let half = self.range >> 1;
        self.range -= half;
        if bit {
            self.low += self.range;
            self.range = half;
        }
        self.renormalise();
    }

    #[inline]
    pub(super) fn terminate(&mut self, bit: bool) {
        let tail = 2 << (23 - self.range.leading_zeros());
        self.range -= tail;
        if bit {
            self.low += self.range;
            self.range = tail;
        }
        self.renormalise();
    }

    #[inline]
    fn renormalise(&mut self) {
        if self.range < 0x200 {
            self.put_digit();
        }
    }

    fn put_digit(&mut self) {
        self.propagate_carry();
        let digit = self.low >> 15;
        if digit == (self.low + self.range - 1) >> 15 {
            self.flush_pending();
            self.out.extend_from_slice(&(digit as u16).to_be_bytes());
        } else {
            self.pending.push(digit as u16);
        }
        self.low = (self.low & 0x7FFF) << 16;
        self.range <<= 16;
    }

    fn propagate_carry(&mut self) {
        if self.low >> 31 != 0 {
            for digit in self.pending.iter_mut().rev() {
                *digit = digit.wrapping_add(1);
                if *digit != 0 {
                    break;
                }
            }
            self.low &= 0x7FFF_FFFF;
        }
    }

    fn flush_pending(&mut self) {
        for digit in self.pending.drain(..) {
            self.out.extend_from_slice(&digit.to_be_bytes());
        }
    }

    /// Emits the shortest code inside the final interval.
    pub(super) fn finish(mut self) -> Vec<u8> {
        let (low, end) = (
            u64::from(self.low),
            u64::from(self.low) + u64::from(self.range),
        );
        for shift in (0..=30).rev() {
            let bit = 1u64 << shift;
            let code = (low | bit) & bit.wrapping_neg();
            if bit < u64::from(self.range) && low <= code && code < end {
                self.low = code as u32;
                break;
            }
        }
        while self.low != 0 {
            self.propagate_carry();
            self.flush_pending();
            self.out.push((self.low >> 23) as u8);
            self.low = (self.low & 0x7F_FFFF) << 8;
        }
        self.flush_pending();
        self.out
    }
}

/// One stream of bins, least significant bit first.
#[derive(Clone, Copy, Default)]
pub(super) struct Lane<'a> {
    data: &'a [u8],
    pos: usize,
    len: usize,
}

impl<'a> Lane<'a> {
    /// `data` must hold `len` bits.
    pub(super) fn new(data: &'a [u8], len: usize) -> Self {
        Self { data, pos: 0, len }
    }

    #[inline]
    pub(super) fn next(&mut self) -> Result<bool> {
        if self.pos >= self.len {
            return Err(corrupted("exhausted bin lane"));
        }
        let bit = (self.data[self.pos >> 3] >> (self.pos & 7)) & 1;
        self.pos += 1;
        Ok(bit != 0)
    }

    pub(super) fn is_done(&self) -> bool {
        self.pos == self.len
    }
}
