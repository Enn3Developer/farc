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

/// Fast reflected CRC-32 hasher supporting both SIMD-accelerated IEEE and custom polynomials.
#[derive(Debug, Clone)]
pub enum Crc32Hasher {
    Ieee,
    Table { poly: u32, table: Box<[u32; 256]> },
}

impl Crc32Hasher {
    pub fn from_poly(poly: u32) -> Self {
        if poly == CRC32_POLY_IEEE {
            return Self::Ieee;
        }
        let mut table = Box::new([0u32; 256]);
        for (i, slot) in table.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if (c & 1) != 0 {
                    (c >> 1) ^ poly
                } else {
                    c >> 1
                };
            }
            *slot = c;
        }
        Self::Table { poly, table }
    }

    pub fn poly(&self) -> u32 {
        match self {
            Self::Ieee => CRC32_POLY_IEEE,
            Self::Table { poly, .. } => *poly,
        }
    }

    pub fn hash(&self, data: &[u8]) -> u32 {
        match self {
            Self::Ieee => crc32fast::hash(data),
            Self::Table { table, .. } => {
                let mut crc = 0xFFFF_FFFFu32;
                for &b in data {
                    crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
                }
                crc ^ 0xFFFF_FFFF
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
