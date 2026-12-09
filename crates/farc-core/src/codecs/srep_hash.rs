//! Pure-Rust, zero-`unsafe` block hash verifiers for SREP 3.93 streams.
//!
//! Matches `hash_descriptors[]` in Bulat Ziganshin's `srep.cpp`:
//! - `0`: MD5 (16 bytes, no seed)
//! - `1`: None (`-hash-`, skips `hash_size` bytes)
//! - `2`: SHA-1 (20 bytes, no seed)
//! - `3`: SHA-512 (64 bytes, no seed)
//! - `4`: VMAC-128 / VHASH (`VMAC_KEY_LEN=256`, `VMAC_TAG_LEN=128`, `VMAC_NHBYTES=4096`, 32-byte seed, 16-byte tag)
//! - `5`: SipHash-2-4 (16-byte seed, 8-byte tag)

use crate::error::{FarcError, Result};

pub const HASH_NUM_MD5: u32 = 0;
pub const HASH_NUM_NONE: u32 = 1;
pub const HASH_NUM_SHA1: u32 = 2;
pub const HASH_NUM_SHA512: u32 = 3;
pub const HASH_NUM_VMAC: u32 = 4;
pub const HASH_NUM_SIPHASH: u32 = 5;

/// Configured SREP per-block hash verifier.
pub enum SrepHasher {
    None,
    Md5,
    Sha1,
    Sha512,
    Vmac(Box<VmacCtx>),
    SipHash([u8; 16]),
}

impl SrepHasher {
    /// Construct a verifier from SREP archive header fields and optional seed bytes.
    /// Unknown or mismatched hash descriptors log a warning and fall back to `None`
    /// (matching reference `srep.cpp` behavior).
    pub fn from_header(hash_num: u32, hash_size: usize, seed: &[u8]) -> Self {
        match hash_num {
            HASH_NUM_NONE => Self::None,
            HASH_NUM_MD5 => {
                if seed.is_empty() && hash_size <= 16 {
                    Self::Md5
                } else {
                    tracing::warn!(
                        hash_num,
                        hash_size,
                        seed_len = seed.len(),
                        "SREP MD5 hash descriptor has unsupported size; skipping block verification"
                    );
                    Self::None
                }
            }
            HASH_NUM_SHA1 => {
                if seed.is_empty() && hash_size <= 20 {
                    Self::Sha1
                } else {
                    tracing::warn!(
                        hash_num,
                        hash_size,
                        seed_len = seed.len(),
                        "SREP SHA-1 hash descriptor has unsupported size; skipping block verification"
                    );
                    Self::None
                }
            }
            HASH_NUM_SHA512 => {
                if seed.is_empty() && hash_size <= 64 {
                    Self::Sha512
                } else {
                    tracing::warn!(
                        hash_num,
                        hash_size,
                        seed_len = seed.len(),
                        "SREP SHA-512 hash descriptor has unsupported size; skipping block verification"
                    );
                    Self::None
                }
            }
            HASH_NUM_VMAC => {
                if seed.len() == 32 && hash_size <= 16 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(seed);
                    Self::Vmac(Box::new(VmacCtx::new(&key)))
                } else {
                    tracing::warn!(
                        hash_num,
                        hash_size,
                        seed_len = seed.len(),
                        "SREP VMAC hash descriptor has unsupported key/tag size; skipping block verification"
                    );
                    Self::None
                }
            }
            HASH_NUM_SIPHASH => {
                if seed.len() == 16 && hash_size <= 8 {
                    let mut key = [0u8; 16];
                    key.copy_from_slice(seed);
                    Self::SipHash(key)
                } else {
                    tracing::warn!(
                        hash_num,
                        hash_size,
                        seed_len = seed.len(),
                        "SREP SipHash descriptor has unsupported key/tag size; skipping block verification"
                    );
                    Self::None
                }
            }
            other => {
                tracing::warn!(
                    hash_num = other,
                    hash_size,
                    "Unknown SREP block hash algorithm; skipping block verification"
                );
                Self::None
            }
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha512 => "sha512",
            Self::Vmac(_) => "vmac",
            Self::SipHash(_) => "siphash",
        }
    }

    /// Compute the block digest into `out` and compare the first `expected.len()` bytes.
    pub fn verify_block(&self, data: &[u8], expected: &[u8], block_offset: u64) -> Result<()> {
        if expected.is_empty() {
            return Ok(());
        }
        let mut computed = [0u8; 64];
        let digest_len = match self {
            Self::None => return Ok(()),
            Self::Md5 => {
                computed[..16].copy_from_slice(&md5(data));
                16
            }
            Self::Sha1 => {
                computed[..20].copy_from_slice(&sha1(data));
                20
            }
            Self::Sha512 => {
                computed[..64].copy_from_slice(&sha512(data));
                64
            }
            Self::Vmac(ctx) => {
                computed[..16].copy_from_slice(&ctx.vhash_128(data));
                16
            }
            Self::SipHash(key) => {
                computed[..8].copy_from_slice(&siphash24(key, data).to_le_bytes());
                8
            }
        };

        let cmp_len = expected.len().min(digest_len);
        if computed[..cmp_len] != expected[..cmp_len] {
            return Err(FarcError::CorruptedBlock {
                offset: block_offset,
                reason: format!("SREP block {} checksum mismatch", self.name()),
            });
        }
        Ok(())
    }
}

// ============================================================================
// MD5 (RFC 1321)
// ============================================================================

pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

    let compress = |st: &mut [u32; 4], block: &[u8; 64]| {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let [mut a, mut b, mut c, mut d] = *st;
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = temp;
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
    };

    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for chunk in chunks {
        compress(&mut state, chunk.try_into().unwrap());
    }

    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_blocks = if rem.len() < 56 { 1 } else { 2 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let len_off = total_blocks * 64 - 8;
    pad[len_off..len_off + 8].copy_from_slice(&bit_len.to_le_bytes());
    compress(&mut state, pad[0..64].try_into().unwrap());
    if total_blocks == 2 {
        compress(&mut state, pad[64..128].try_into().unwrap());
    }

    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

// ============================================================================
// SHA-1 (FIPS 180-4)
// ============================================================================

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];

    let compress = |st: &mut [u32; 5], block: &[u8; 64]| {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *st;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
    };

    let chunks = data.chunks_exact(64);
    let rem = chunks.remainder();
    for chunk in chunks {
        compress(&mut h, chunk.try_into().unwrap());
    }

    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_blocks = if rem.len() < 56 { 1 } else { 2 };
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let len_off = total_blocks * 64 - 8;
    pad[len_off..len_off + 8].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, pad[0..64].try_into().unwrap());
    if total_blocks == 2 {
        compress(&mut h, pad[64..128].try_into().unwrap());
    }

    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ============================================================================
// SHA-512 (FIPS 180-4)
// ============================================================================

pub fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];

    let mut h = [
        0x6a09e667f3bcc908u64,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];

    let compress = |st: &mut [u64; 8], block: &[u8; 128]| {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *st;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
        st[5] = st[5].wrapping_add(f);
        st[6] = st[6].wrapping_add(g);
        st[7] = st[7].wrapping_add(hh);
    };

    let chunks = data.chunks_exact(128);
    let rem = chunks.remainder();
    for chunk in chunks {
        compress(&mut h, chunk.try_into().unwrap());
    }

    let mut pad = [0u8; 256];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_blocks = if rem.len() < 112 { 1 } else { 2 };
    let bit_len = (data.len() as u128).wrapping_mul(8);
    let len_off = total_blocks * 128 - 16;
    pad[len_off..len_off + 16].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut h, pad[0..128].try_into().unwrap());
    if total_blocks == 2 {
        compress(&mut h, pad[128..256].try_into().unwrap());
    }

    let mut out = [0u8; 64];
    for i in 0..8 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ============================================================================
// SipHash-2-4
// ============================================================================

pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());

    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    macro_rules! sipround {
        () => {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13);
            v1 ^= v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16);
            v3 ^= v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21);
            v3 ^= v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17);
            v1 ^= v2;
            v2 = v2.rotate_left(32);
        };
    }

    let chunks = data.chunks_exact(8);
    let rem = chunks.remainder();
    for chunk in chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sipround!();
        sipround!();
        v0 ^= m;
    }

    let mut b = ((data.len() as u64) & 0xff) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= (byte as u64) << (i * 8);
    }
    v3 ^= b;
    sipround!();
    sipround!();
    v0 ^= b;

    v2 ^= 0xff;
    for _ in 0..4 {
        sipround!();
    }
    v0 ^ v1 ^ v2 ^ v3
}

// ============================================================================
// VMAC-128 / VHASH (AES-256, VMAC_NHBYTES = 4096) — matches SREP 3.93 vmac.c
// ============================================================================

const VMAC_NHBYTES: usize = 4096;
const VMAC_NH_WORDS: usize = VMAC_NHBYTES / 8; // 512
const P64: u64 = 0xffff_ffff_ffff_feff;
const M62: u64 = 0x3fff_ffff_ffff_ffff;
const M63: u64 = 0x7fff_ffff_ffff_ffff;
const M64: u64 = 0xffff_ffff_ffff_ffff;
const MPOLY: u64 = 0x1fff_ffff_1fff_ffff;

pub struct VmacCtx {
    nhkey: [u64; VMAC_NH_WORDS + 2],
    polykey: [u64; 4],
    l3key: [u64; 4],
}

impl VmacCtx {
    pub fn new(user_key: &[u8; 32]) -> Self {
        let rk = aes256_expand_key(user_key);
        let mut nhkey = [0u64; VMAC_NH_WORDS + 2];
        let mut polykey = [0u64; 4];
        let mut l3key = [0u64; 4];

        let mut input = [0u8; 16];
        input[0] = 0x80;
        let mut i = 0;
        while i < nhkey.len() {
            let out = aes256_encrypt_block(&input, &rk);
            nhkey[i] = u64::from_be_bytes(out[0..8].try_into().unwrap());
            nhkey[i + 1] = u64::from_be_bytes(out[8..16].try_into().unwrap());
            input[15] = input[15].wrapping_add(1);
            i += 2;
        }

        input = [0u8; 16];
        input[0] = 0xC0;
        i = 0;
        while i < polykey.len() {
            let out = aes256_encrypt_block(&input, &rk);
            polykey[i] = u64::from_be_bytes(out[0..8].try_into().unwrap()) & MPOLY;
            polykey[i + 1] = u64::from_be_bytes(out[8..16].try_into().unwrap()) & MPOLY;
            input[15] = input[15].wrapping_add(1);
            i += 2;
        }

        input = [0u8; 16];
        input[0] = 0xE0;
        i = 0;
        while i < l3key.len() {
            loop {
                let out = aes256_encrypt_block(&input, &rk);
                let a = u64::from_be_bytes(out[0..8].try_into().unwrap());
                let b = u64::from_be_bytes(out[8..16].try_into().unwrap());
                input[15] = input[15].wrapping_add(1);
                if a < P64 && b < P64 {
                    l3key[i] = a;
                    l3key[i + 1] = b;
                    break;
                }
            }
            i += 2;
        }

        Self {
            nhkey,
            polykey,
            l3key,
        }
    }

    /// Compute SREP's 128-bit VHASH digest (`[res_le, tagl_le]`).
    pub fn vhash_128(&self, data: &[u8]) -> [u8; 16] {
        let full_blocks = data.len() / VMAC_NHBYTES;
        let remaining = data.len() % VMAC_NHBYTES;
        let pkh = self.polykey[0];
        let pkl = self.polykey[1];
        let pkh2 = self.polykey[2];
        let pkl2 = self.polykey[3];

        let (mut ch, mut cl, mut ch2, mut cl2);

        if full_blocks > 0 {
            let (rh, rl, rh2, rl2) = nh_block_2(&data[..VMAC_NHBYTES], &self.nhkey);
            let (a_h, a_l) = add128(rh & M62, rl, pkh, pkl);
            let (b_h, b_l) = add128(rh2 & M62, rl2, pkh2, pkl2);
            ch = a_h;
            cl = a_l;
            ch2 = b_h;
            cl2 = b_l;

            for blk_idx in 1..full_blocks {
                let slice = &data[blk_idx * VMAC_NHBYTES..(blk_idx + 1) * VMAC_NHBYTES];
                let (rh, rl, rh2, rl2) = nh_block_2(slice, &self.nhkey);
                poly_step(&mut ch, &mut cl, pkh, pkl, rh & M62, rl);
                poly_step(&mut ch2, &mut cl2, pkh2, pkl2, rh2 & M62, rl2);
            }

            if remaining > 0 {
                let tail = &data[full_blocks * VMAC_NHBYTES..];
                let (rh, rl, rh2, rl2) = nh_tail_2(tail, &self.nhkey);
                poly_step(&mut ch, &mut cl, pkh, pkl, rh & M62, rl);
                poly_step(&mut ch2, &mut cl2, pkh2, pkl2, rh2 & M62, rl2);
            }
        } else if remaining > 0 {
            let (rh, rl, rh2, rl2) = nh_tail_2(data, &self.nhkey);
            let (a_h, a_l) = add128(rh & M62, rl, pkh, pkl);
            let (b_h, b_l) = add128(rh2 & M62, rl2, pkh2, pkl2);
            ch = a_h;
            cl = a_l;
            ch2 = b_h;
            cl2 = b_l;
        } else {
            ch = pkh;
            cl = pkl;
            ch2 = pkh2;
            cl2 = pkl2;
        }

        let rem_bits = (remaining as u64) * 8;
        let res = l3hash(ch, cl, self.l3key[0], self.l3key[1], rem_bits);
        let tagl = l3hash(ch2, cl2, self.l3key[2], self.l3key[3], rem_bits);

        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&res.to_le_bytes());
        out[8..16].copy_from_slice(&tagl.to_le_bytes());
        out
    }
}

#[inline(always)]
fn add128(ah: u64, al: u64, bh: u64, bl: u64) -> (u64, u64) {
    let sum = (((ah as u128) << 64) | (al as u128))
        .wrapping_add(((bh as u128) << 64) | (bl as u128));
    ((sum >> 64) as u64, sum as u64)
}

#[inline(always)]
fn mul64(a: u64, b: u64) -> (u64, u64) {
    let p = (a as u128) * (b as u128);
    ((p >> 64) as u64, p as u64)
}

#[inline]
fn nh_block_2(block: &[u8], kp: &[u64; VMAC_NH_WORDS + 2]) -> (u64, u64, u64, u64) {
    let mut sum1: u128 = 0;
    let mut sum2: u128 = 0;
    let mut ki = 0usize;
    for chunk in block.chunks_exact(16) {
        let m0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let m1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        sum1 = sum1.wrapping_add(
            (m0.wrapping_add(kp[ki]) as u128) * (m1.wrapping_add(kp[ki + 1]) as u128),
        );
        sum2 = sum2.wrapping_add(
            (m0.wrapping_add(kp[ki + 2]) as u128) * (m1.wrapping_add(kp[ki + 3]) as u128),
        );
        ki += 2;
    }
    (
        (sum1 >> 64) as u64,
        sum1 as u64,
        (sum2 >> 64) as u64,
        sum2 as u64,
    )
}

#[inline]
fn nh_tail_2(tail: &[u8], kp: &[u64; VMAC_NH_WORDS + 2]) -> (u64, u64, u64, u64) {
    let mut sum1: u128 = 0;
    let mut sum2: u128 = 0;
    let mut ki = 0usize;
    let chunks = tail.chunks_exact(16);
    let rem = chunks.remainder();
    for chunk in chunks {
        let m0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let m1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        sum1 = sum1.wrapping_add(
            (m0.wrapping_add(kp[ki]) as u128) * (m1.wrapping_add(kp[ki + 1]) as u128),
        );
        sum2 = sum2.wrapping_add(
            (m0.wrapping_add(kp[ki + 2]) as u128) * (m1.wrapping_add(kp[ki + 3]) as u128),
        );
        ki += 2;
    }
    if !rem.is_empty() {
        let mut buf = [0u8; 16];
        buf[..rem.len()].copy_from_slice(rem);
        let m0 = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let m1 = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        sum1 = sum1.wrapping_add(
            (m0.wrapping_add(kp[ki]) as u128) * (m1.wrapping_add(kp[ki + 1]) as u128),
        );
        sum2 = sum2.wrapping_add(
            (m0.wrapping_add(kp[ki + 2]) as u128) * (m1.wrapping_add(kp[ki + 3]) as u128),
        );
    }
    (
        (sum1 >> 64) as u64,
        sum1 as u64,
        (sum2 >> 64) as u64,
        sum2 as u64,
    )
}

#[inline]
fn poly_step(ah: &mut u64, al: &mut u64, kh: u64, kl: u64, mh: u64, ml: u64) {
    let (t3h, t3l) = mul64(*al, kh);
    let (t2h, t2l) = mul64(*ah, kl);
    let (t1h, t1l) = mul64(*ah, kh.wrapping_mul(2));
    let (mut rah, mut ral) = mul64(*al, kl);

    let (nh, nl) = add128(rah, ral, t1h, t1l);
    rah = nh;
    ral = nl;

    let (mut s2h, s2l) = add128(t2h, t2l, t3h, t3l);
    let (ns2h, nrah) = add128(s2h, rah, 0, s2l);
    s2h = ns2h.wrapping_mul(2).wrapping_add(nrah >> 63);
    rah = nrah & M63;

    let (nh, nl) = add128(rah, ral, mh, ml);
    let (nh, nl) = add128(nh, nl, 0, s2h);
    *ah = nh;
    *al = nl;
}

#[inline]
fn l3hash(mut p1: u64, mut p2: u64, k1: u64, k2: u64, len: u64) -> u64 {
    let mut t = p1 >> 63;
    p1 &= M63;
    let (np1, np2) = add128(p1, p2, len, t);
    p1 = np1;
    p2 = np2;

    t = u64::from(p1 > M63) + u64::from(p1 == M63 && p2 == M64);
    let (np1, np2) = add128(p1, p2, 0, t);
    p1 = np1 & M63;
    p2 = np2;

    t = p1.wrapping_add(p2 >> 32);
    t = t.wrapping_add(t >> 32);
    t = t.wrapping_add(u64::from((t as u32) > 0xffff_fffe));
    p1 = p1.wrapping_add(t >> 32);
    p2 = p2.wrapping_add(p1 << 32);

    p1 = p1.wrapping_add(k1);
    if p1 < k1 {
        p1 = p1.wrapping_add(257);
    }
    p2 = p2.wrapping_add(k2);
    if p2 < k2 {
        p2 = p2.wrapping_add(257);
    }

    let (mut rh, mut rl) = mul64(p1, p2);
    t = rh >> 56;
    let (nt, nrl) = add128(t, rl, 0, rh);
    t = nt;
    rl = nrl;
    rh <<= 8;
    let (nt, nrl) = add128(t, rl, 0, rh);
    t = nt;
    rl = nrl;
    t = t.wrapping_add(t << 8);
    rl = rl.wrapping_add(t);
    if rl < t {
        rl = rl.wrapping_add(257);
    }
    if rl >= P64 {
        rl = rl.wrapping_add(257);
    }
    rl
}

// ============================================================================
// Minimal pure-Rust AES-256 block cipher (used only once in VmacCtx::new)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes256_expand_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
    const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];
    let mut w = [[0u8; 4]; 60];
    for i in 0..8 {
        w[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                AES_SBOX[temp[1] as usize] ^ RCON[i / 8 - 1],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
                AES_SBOX[temp[0] as usize],
            ];
        } else if i % 8 == 4 {
            temp = [
                AES_SBOX[temp[0] as usize],
                AES_SBOX[temp[1] as usize],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - 8][j] ^ temp[j];
        }
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rk[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
        }
    }
    rk
}

#[inline(always)]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 }
}

fn aes256_encrypt_block(input: &[u8; 16], rk: &[[u8; 16]; 15]) -> [u8; 16] {
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for round in 1..=14 {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major state)
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];

        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];

        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];

        if round < 14 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= tmp ^ xtime(a0 ^ a1);
                s[i + 1] ^= tmp ^ xtime(a1 ^ a2);
                s[i + 2] ^= tmp ^ xtime(a2 ^ a3);
                s[i + 3] ^= tmp ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn md5_rfc1321_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn sha1_fips180_vectors() {
        assert_eq!(
            hex(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn sha512_fips180_vectors() {
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn siphash24_reference_vector() {
        // Official SipHash-2-4 test vector for key 00..0f, msg 00..0e (15 bytes)
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: [u8; 15] = core::array::from_fn(|i| i as u8);
        assert_eq!(siphash24(&key, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn aes256_fips197_vector() {
        // FIPS 197 Appendix C.3 AES-256 test vector
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let rk = aes256_expand_key(&key);
        let ct = aes256_encrypt_block(&pt, &rk);
        assert_eq!(hex(&ct), "8ea2b7ca516745bfeafc49904b496089");
    }
}
