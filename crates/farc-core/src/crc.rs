use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Standard IEEE 802.3 CRC-32 reflected polynomial (standard FreeArc).
pub const CRC32_POLY_IEEE: u32 = 0xEDB8_8320;

/// Custom reflected CRC-32 polynomial observed in FitGirl/repack FreeArc forks.
pub const CRC32_POLY_REPACK_FG: u32 = 0x0895_171B;

/// Known reflected polynomials tried automatically in [`Crc32Mode::Auto`].
pub const KNOWN_POLYNOMIALS: &[u32] = &[CRC32_POLY_IEEE, CRC32_POLY_REPACK_FG];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Crc32Mode {
    /// Automatically detect standard IEEE (`0xEDB88320`) or known repack polynomials.
    #[default]
    Auto,
    /// Force a specific reflected CRC-32 polynomial.
    Poly(u32),
    /// Disable CRC-32 checks.
    Disabled,
}

/// Build an 8-table slice-by-8 lookup table (8 KiB, L1-resident) for any reflected CRC-32 polynomial.
fn build_slice_by_8_tables(poly: u32) -> Arc<[[u32; 256]; 8]> {
    let mut tables = Box::new([[0u32; 256]; 8]);

    for i in 0..256 {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ poly
            } else {
                c >> 1
            };
        }
        tables[0][i] = c;
    }

    for t in 1..8 {
        for i in 0..256 {
            let prev = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
        }
    }

    Arc::from(tables)
}

#[inline]
fn update_slice_by_8(mut crc: u32, data: &[u8], tables: &[[u32; 256]; 8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<8>();
    for chunk in chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = tables[7][(lo & 0xFF) as usize]
            ^ tables[6][((lo >> 8) & 0xFF) as usize]
            ^ tables[5][((lo >> 16) & 0xFF) as usize]
            ^ tables[4][(lo >> 24) as usize]
            ^ tables[3][(hi & 0xFF) as usize]
            ^ tables[2][((hi >> 8) & 0xFF) as usize]
            ^ tables[1][((hi >> 16) & 0xFF) as usize]
            ^ tables[0][(hi >> 24) as usize];
    }
    for &b in remainder {
        crc = tables[0][((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

/// Fast reflected CRC-32 hasher supporting both SIMD-accelerated IEEE (`crc32fast`)
/// and slice-by-8 custom polynomials.
#[derive(Debug, Clone)]
pub enum Crc32Hasher {
    Ieee,
    SliceBy8 {
        poly: u32,
        tables: Arc<[[u32; 256]; 8]>,
    },
}

impl Crc32Hasher {
    pub fn from_poly(poly: u32) -> Self {
        if poly == CRC32_POLY_IEEE {
            return Self::Ieee;
        }
        Self::SliceBy8 {
            poly,
            tables: build_slice_by_8_tables(poly),
        }
    }

    pub fn poly(&self) -> u32 {
        match self {
            Self::Ieee => CRC32_POLY_IEEE,
            Self::SliceBy8 { poly, .. } => *poly,
        }
    }

    pub fn hash(&self, data: &[u8]) -> u32 {
        match self {
            Self::Ieee => crc32fast::hash(data),
            Self::SliceBy8 { tables, .. } => {
                update_slice_by_8(0xFFFF_FFFF, data, tables) ^ 0xFFFF_FFFF
            }
        }
    }

    /// Create a zero-copy streaming CRC-32 accumulator backed by this hasher's tables.
    pub fn streaming(&self) -> StreamingCrc32 {
        match self {
            Self::Ieee => StreamingCrc32::Ieee(crc32fast::Hasher::new()),
            Self::SliceBy8 { tables, .. } => StreamingCrc32::SliceBy8 {
                tables: Arc::clone(tables),
                state: 0xFFFF_FFFF,
            },
        }
    }
}

/// Streaming CRC-32 accumulator supporting both SIMD IEEE (`crc32fast`) and slice-by-8 custom polynomials.
#[derive(Debug, Clone)]
pub enum StreamingCrc32 {
    Ieee(crc32fast::Hasher),
    SliceBy8 {
        tables: Arc<[[u32; 256]; 8]>,
        state: u32,
    },
}

impl StreamingCrc32 {
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Ieee(h) => h.update(data),
            Self::SliceBy8 { tables, state } => {
                *state = update_slice_by_8(*state, data, tables);
            }
        }
    }

    #[inline]
    pub fn finalize(self) -> u32 {
        match self {
            Self::Ieee(h) => h.finalize(),
            Self::SliceBy8 { state, .. } => state ^ 0xFFFF_FFFF,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference_crc32(poly: u32, data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if (crc & 1) != 0 {
                    (crc >> 1) ^ poly
                } else {
                    crc >> 1
                };
            }
        }
        crc ^ 0xFFFF_FFFF
    }

    #[test]
    fn verifies_repack_custom_polynomial() {
        let hasher = Crc32Hasher::from_poly(CRC32_POLY_REPACK_FG);
        assert_eq!(hasher.hash(b"ArC\x01\x00\x00\x06\x07"), 0xF664_DCE3);
    }

    #[test]
    fn verifies_ieee_polynomial() {
        let hasher = Crc32Hasher::from_poly(CRC32_POLY_IEEE);
        assert_eq!(hasher.hash(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn slice_by_8_matches_reference_across_lengths_and_streaming() {
        let mut data = Vec::with_capacity(4096);
        let mut x = 0x1234_5678u32;
        for _ in 0..4096 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            data.push((x >> 24) as u8);
        }

        let hasher = Crc32Hasher::from_poly(CRC32_POLY_REPACK_FG);
        for len in 0..=64 {
            let slice = &data[..len];
            assert_eq!(
                hasher.hash(slice),
                reference_crc32(CRC32_POLY_REPACK_FG, slice),
                "mismatch at len {len}"
            );
        }

        let full_expected = reference_crc32(CRC32_POLY_REPACK_FG, &data);
        assert_eq!(hasher.hash(&data), full_expected);

        // Verify streaming with awkward chunk sizes (3, 7, 13, 19...)
        let mut stream = hasher.streaming();
        let mut pos = 0;
        let mut step = 1;
        while pos < data.len() {
            let end = (pos + step).min(data.len());
            stream.update(&data[pos..end]);
            pos = end;
            step = (step * 3) % 37 + 1;
        }
        assert_eq!(stream.finalize(), full_expected);
    }
}
