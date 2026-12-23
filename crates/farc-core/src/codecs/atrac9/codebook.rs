//! Lookup tables made from the codebooks in [`super::codes`].

use std::sync::LazyLock;

use super::codes::{SCALE_FACTOR_DELTAS, SCALE_FACTOR_DISTANCES, SPECTRUM};

pub(super) type Code = (u8, u8);

/// Longest code of the spectrum codebooks.
pub(super) const MAX_LEN: u32 = 10;

/// Symbol to code: length and bits. Unused symbols have length 0.
pub(super) struct Encoder([(u8, u16); 256]);

impl Encoder {
    fn new(codes: &[Code]) -> Self {
        let mut table = [(0, 0); 256];
        let mut start = 0u32;
        for &(symbol, len) in codes {
            table[usize::from(symbol)] = (len, (start >> (16 - len)) as u16);
            start += 1 << (16 - len);
        }
        Self(table)
    }

    #[inline]
    pub(super) fn get(&self, symbol: usize) -> Option<(u32, u32)> {
        let &(len, code) = self.0.get(symbol)?;
        (len != 0).then_some((u32::from(len), u32::from(code)))
    }
}

pub(super) struct Codebook {
    pub encoder: Encoder,
    /// Symbol and length by the next [`MAX_LEN`] bits; empty for unused codebooks.
    decoder: Vec<(u8, u8)>,
    /// Symbols from the least to the most energy, which is how they are stored as bytes.
    pub by_rank: Vec<u8>,
    rank: [u8; 256],
}

impl Codebook {
    /// `bits` is the size of a coefficient, of which `count` make up a symbol.
    fn new(codes: &[Code], bits: u32, count: u32) -> Self {
        let mut decoder = Vec::new();
        for &(symbol, len) in codes {
            decoder.resize(
                decoder.len() + (1 << (MAX_LEN - u32::from(len))),
                (symbol, len),
            );
        }
        let energy = |symbol: u8| -> i32 {
            (0..count)
                .map(|i| {
                    let value = i32::from(symbol) >> (i * bits) & ((1 << bits) - 1);
                    let value = if value >> (bits - 1) != 0 {
                        value - (1 << bits)
                    } else {
                        value
                    };
                    value * value
                })
                .sum()
        };
        let mut order: Vec<_> = codes
            .iter()
            .map(|&(symbol, len)| (energy(symbol), len, symbol))
            .collect();
        order.sort_unstable();
        let by_rank: Vec<u8> = order.into_iter().map(|(.., symbol)| symbol).collect();
        let mut rank = [0; 256];
        for (i, &symbol) in by_rank.iter().enumerate() {
            rank[usize::from(symbol)] = i as u8;
        }
        Self {
            encoder: Encoder::new(codes),
            decoder,
            by_rank,
            rank,
        }
    }

    /// Reads a symbol at bit `pos` of `data` and moves past it. `end` is in bits.
    #[inline]
    pub(super) fn read(&self, data: &[u8], pos: &mut usize, end: usize) -> Option<u8> {
        let at = *pos >> 3;
        let window = match data.get(at..at + 4) {
            Some(bytes) => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            None => (0..4).fold(0, |window, i| {
                window << 8 | u32::from(data.get(at + i).copied().unwrap_or(0))
            }),
        };
        let index = (window << (*pos & 7)) >> (32 - MAX_LEN);
        let &(symbol, len) = self.decoder.get(index as usize)?;
        *pos += usize::from(len);
        (*pos <= end).then_some(symbol)
    }

    /// Unpacks a whole lane of `count` codes to the ranks of their symbols.
    pub(super) fn read_ranks(&self, data: &[u8], count: usize) -> Option<Vec<u8>> {
        let end = data.len() * 8;
        // Every code takes a bit at least.
        if count > end {
            return None;
        }
        let mut pos = 0;
        let ranks = (0..count)
            .map(|_| {
                self.read(data, &mut pos, end)
                    .map(|s| self.rank[usize::from(s)])
            })
            .collect::<Option<Vec<u8>>>()?;
        (pos.div_ceil(8) == data.len()).then_some(ranks)
    }
}

/// Spectrum codebooks by set, bits per coefficient (from 2) and unit group.
pub(super) static CODEBOOKS: LazyLock<Vec<Codebook>> = LazyLock::new(|| {
    let layout = |i: usize| {
        let bits = 2 + (i % 24 / 4) as u32;
        (bits, values_per_symbol(i))
    };
    (0..SPECTRUM.len())
        .map(|i| {
            let (bits, count) = layout(i);
            Codebook::new(SPECTRUM[i], bits, count)
        })
        .collect()
});

/// Coefficients per symbol of a spectrum codebook.
#[inline]
pub(super) fn values_per_symbol(index: usize) -> u32 {
    match index % 24 {
        1..=3 => 4,
        0 | 4..=11 => 2,
        _ => 1,
    }
}

/// Codebooks for differences of adjacent scale factors, for 1 to 6 bits.
pub(super) static DELTAS: LazyLock<[Encoder; 6]> =
    LazyLock::new(|| SCALE_FACTOR_DELTAS.map(Encoder::new));

/// Codebooks for differences between channels or frames, for 2 to 5 bits.
pub(super) static DISTANCES: LazyLock<[Encoder; 4]> =
    LazyLock::new(|| SCALE_FACTOR_DISTANCES.map(Encoder::new));
