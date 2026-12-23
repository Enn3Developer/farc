//! Native Rust decoder for Razor12911's **XTool (`XTL0` / `xt3` / `xt2` / `xtl`)** precompressor.
//!
//! Implements the `XTL0` (`0x304C5458`) binary container format from `PrecompMain.pas`:
//! - Header: `magic("XTL0")`, `depth`, `method`, initial `resources`, `store_dd`, `compressed`
//!   (supports raw `0`, internal LZMA `1`, and internal SREP dedup when `store_dd > 0`).
//! - Chunk loop (`DecChunk`): per-block `LoadResources`, `stream_count`, `block_size`,
//!   18-byte packed `TStreamHeader` array, `EXTENDED_STREAM`, `NESTED_STREAM` (recursive),
//!   `DUPLICATED_STREAM` (in-memory ref-counted `DataMgr`), and raw gap interleaved copies.
//! - Native bit-exact stream restorers:
//!   - **ZLib (`zlib`)**: exact `deflateInit2` (`level`, `windowBits`, `memLevel`) via `libz-sys`.
//!   - **Preflate (`preflate`)**: exact deflate reconstruction by the pure-Rust preflate
//!     reencoder in [`super::preflate`] (a port of the code behind XTool's `preflate_dll.dll`).
//!   - **Zstd (`zstd`)**: exact `ZSTD_compress2` (`compressionLevel`, `windowLog`) via `zstd`.
//!   - **Oodle (`kraken`, `mermaid`)**: exact recompression by the encoder port in
//!     [`super::oodle`].
//!   - **AES**: re-encryption with a key from the resource table.
//! - Streams are restored by a worker pool across chunk boundaries; output order is preserved.

use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::mem::MaybeUninit;
use std::sync::{Arc, Condvar, Mutex, RwLock};

use aes::Aes256Enc;
use aes::cipher::{BlockEncrypt, KeyInit};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind, LzmaCodec};
use crate::codecs::SrepCodec;
use crate::codecs::oodle::{self, OodleCompressor};
use crate::error::{FarcError, Result};

/// XTool `XTL0` stream magic (`0x304C5458` LE).
pub const XTOOL_MAGIC: [u8; 4] = *b"XTL0";

const EXTENDED_STREAM: u8 = 1;
const NESTED_STREAM: u8 = 2;
const DUPLICATED_STREAM: u8 = 4;

#[inline]
fn get_bits(val: i32, start: u32, count: u32) -> i32 {
    let mask = if count >= 32 { u32::MAX } else { (1u32 << count) - 1 };
    (((val as u32) >> start) & mask) as i32
}

fn read_u8(r: &mut dyn Read) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_i32_le(r: &mut dyn Read) -> Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

fn read_u32_le(r: &mut dyn Read) -> Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i64_le(r: &mut dyn Read) -> Result<i64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(i64::from_le_bytes(b))
}

fn copy_exact(r: &mut dyn Read, w: &mut dyn Write, mut len: usize) -> Result<()> {
    let mut buf = [0u8; 64 * 1024];
    while len > 0 {
        let take = len.min(buf.len());
        r.read_exact(&mut buf[..take])?;
        w.write_all(&buf[..take])?;
        len -= take;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
struct StreamHeader {
    kind: u8,
    old_size: i32,
    new_size: i32,
    resource: i32,
    codec: u8,
    option: i32,
}

impl StreamHeader {
    fn read_from(r: &mut dyn Read) -> Result<Self> {
        let mut b = [0u8; 18];
        r.read_exact(&mut b)?;
        Ok(Self {
            kind: b[0],
            old_size: i32::from_le_bytes(b[1..5].try_into().unwrap()),
            new_size: i32::from_le_bytes(b[5..9].try_into().unwrap()),
            resource: i32::from_le_bytes(b[9..13].try_into().unwrap()),
            codec: b[13],
            option: i32::from_le_bytes(b[14..18].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestorerFamily {
    Zlib,
    Lz4,
    Zstd,
    Oodle,
    Aes,
    Unsupported(u8),
}

/// Resolve an XTool `TStreamHeader.codec` byte to its restorer family.
///
/// XTool 0.7 (2023) assigns ZLib=6, LZ4=7, LZO=8, ZSTD=9; newer 2024+ builds (`xt3/xtool.exe`)
/// inserted an extra pre-codec shifting ZLib to 7. Using the header's `method` string resolves
/// both generations cleanly.
fn resolve_codec_family(codec_id: u8, method: &str) -> RestorerFamily {
    let m = method.to_ascii_lowercase();
    let has_zlib =
        m.contains("zlib") || m.contains("preflate") || m.contains("reflate") || m.contains("png");
    let has_zstd = m.contains("zstd");
    let has_lz4 = m.contains("lz4");
    let has_oodle =
        ["kraken", "mermaid", "selkie", "hydra", "leviathan"].iter().any(|name| m.contains(name));

    match codec_id {
        5 => {
            if has_zlib {
                RestorerFamily::Zlib
            } else if m.is_empty() {
                // Some builds (`xt3pk`) leave the method out.
                RestorerFamily::Aes
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        6 => {
            if has_zlib {
                RestorerFamily::Zlib
            } else if has_lz4 {
                // XTool 0.4/0.5 (without PrecompINIEx) assigns ZLib=5, LZ4=6, LZO=7, ZSTD=8.
                RestorerFamily::Lz4
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        7 => {
            if has_lz4 && !has_zlib {
                RestorerFamily::Lz4
            } else if has_zlib && !has_lz4 {
                RestorerFamily::Zlib
            } else if has_lz4 {
                // XTool 0.7 assigns ZLib=6, LZ4=7.
                RestorerFamily::Lz4
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        8 if has_lz4 => RestorerFamily::Lz4,
        9 | 10 if has_zstd => RestorerFamily::Zstd,
        10 if m.is_empty() => RestorerFamily::Oodle,
        10 | 11 if has_oodle => RestorerFamily::Oodle,
        _ => RestorerFamily::Unsupported(codec_id),
    }
}

/// Exact `zlib` raw deflate recompression (`deflateInit2` with `level`, `-windowBits`, `memLevel`).
fn restore_zlib_raw(input: &[u8], old_size: usize, option: i32) -> Result<Vec<u8>> {
    let lm = get_bits(option, 3, 7);
    let level = lm / 10;
    let mem_level = lm % 10;
    let window_bits = -(get_bits(option, 10, 3) + 8);

    let mut out = vec![0u8; old_size.max(64) + 64];
    unsafe {
        // Keep `z_stream` pinned in place: zlib stores back-pointers to its address inside `state`.
        let mut strm_uninit = Box::new(MaybeUninit::<libz_sys::z_stream>::zeroed());
        let strm_ptr = strm_uninit.as_mut_ptr();
        let ret = libz_sys::deflateInit2_(
            strm_ptr,
            level,
            libz_sys::Z_DEFLATED,
            window_bits,
            mem_level.clamp(1, 9),
            libz_sys::Z_DEFAULT_STRATEGY,
            libz_sys::zlibVersion(),
            std::mem::size_of::<libz_sys::z_stream>() as i32,
        );
        if ret != libz_sys::Z_OK {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("xtool zlib deflateInit2 failed (code {ret})"),
            });
        }

        (*strm_ptr).next_in = input.as_ptr() as *mut u8;
        (*strm_ptr).avail_in = input.len() as u32;
        let mut total_out = 0usize;

        loop {
            if total_out == out.len() {
                out.resize(out.len() * 2, 0);
            }
            (*strm_ptr).next_out = out[total_out..].as_mut_ptr();
            (*strm_ptr).avail_out = (out.len() - total_out) as u32;
            let status = libz_sys::deflate(strm_ptr, libz_sys::Z_FINISH);
            total_out = out.len() - (*strm_ptr).avail_out as usize;
            if status == libz_sys::Z_STREAM_END {
                break;
            }
            if status != libz_sys::Z_OK && status != libz_sys::Z_BUF_ERROR {
                libz_sys::deflateEnd(strm_ptr);
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: format!("xtool zlib deflate failed (code {status})"),
                });
            }
        }
        libz_sys::deflateEnd(strm_ptr);
        out.truncate(total_out);
    }

    if out.len() != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "xtool zlib restored size mismatch: got {} expected {old_size}",
                out.len()
            ),
        });
    }
    Ok(out)
}

fn restore_zstd(input: &[u8], old_size: usize, option: i32) -> Result<Vec<u8>> {
    let raw_lvl = get_bits(option, 3, 5);
    let neg = get_bits(option, 8, 1) != 0;
    let level = if neg { -raw_lvl } else { raw_lvl };
    let window_log = get_bits(option, 9, 5) as u32;

    let mut comp = zstd::bulk::Compressor::new(level).map_err(|e| FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("xtool zstd init failed: {e}"),
    })?;
    if window_log > 0 {
        let _ = comp.set_parameter(zstd::zstd_safe::CParameter::WindowLog(window_log));
    }
    let out = comp.compress(input).map_err(|e| FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("xtool zstd compress failed: {e}"),
    })?;
    if out.len() != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "xtool zstd restored size mismatch: got {} expected {old_size}",
                out.len()
            ),
        });
    }
    Ok(out)
}

/// Exact deflate reconstruction from preflate's `unpacked + diff` (XTool `preflate` sub-codec).
fn restore_preflate(unpacked: &[u8], diff: &[u8], old_size: usize) -> Result<Vec<u8>> {
    match super::preflate::preflate_reencode(diff, unpacked) {
        Ok(out) if out.len() == old_size => Ok(out),
        Ok(out) => Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool preflate rebuilt {} of {old_size} bytes", out.len()),
        }),
        Err(e) => Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool preflate reencode failed: {e}"),
        }),
    }
}

/// Exact deflate reconstruction via the pure-Rust `reflate` (`hif2raw`) engine
/// (XTool `reflate` sub-codec, `PrecompZLib.pas::REFLATE_CODEC`).
fn restore_reflate(unpacked: &[u8], hif: &[u8], old_size: usize, option: i32) -> Result<Vec<u8>> {
    let level = get_bits(option, 3, 7) as u8;
    super::reflate::hif2raw(level, unpacked, hif, old_size).map_err(|reason| {
        FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool reflate: {reason}"),
        }
    })
}

/// Pure-Rust port of `PrecompZLib.pas::DecodePNG` (XTool `png` sub-codec).
///
/// XTool's `EncodePNG` bumps the 8-byte PNG signature by +1 (LE u64), writes all
/// non-`IDAT` chunks verbatim, writes only the 8-byte header + 4-byte CRC for
/// each `IDAT` chunk, and appends all `IDAT` payloads contiguously after `IEND`
/// so a nested deflate/preflate/reflate pass can precompress them as one stream.
/// `restore_png` reverses this layout bit-for-bit.
fn restore_png(input: &[u8], old_size: usize) -> Result<Vec<u8>> {
    const PNG_SIG: u64 = 0x0A1A_0A0D_474E_5089;
    const PNG_SIG_ENCODED: u64 = PNG_SIG.wrapping_add(1);
    const PNG_HDR: [u8; 4] = *b"IHDR";
    const PNG_DAT: [u8; 4] = *b"IDAT";
    const PNG_END: [u8; 4] = *b"IEND";

    if input.len() < 16 || old_size < 16 {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: "xtool png stream too short".to_string(),
        });
    }
    let sig = u64::from_le_bytes(input[0..8].try_into().unwrap());
    if sig != PNG_SIG_ENCODED || input[12..16] != PNG_HDR {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: "xtool png invalid encoded PNG signature or missing IHDR".to_string(),
        });
    }

    // Pass 1: locate `IEND` and compute the start offset of the trailing `IDAT`
    // payload region (`read_pos`), validating every chunk length against bounds.
    let mut cur1: usize = 8;
    let mut cur2: usize = 8;
    let read_pos: usize;
    loop {
        if cur1.checked_add(8).is_none_or(|e| e > input.len()) {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: "xtool png truncated chunk header".to_string(),
            });
        }
        let chunk_len = u32::from_be_bytes(input[cur1..cur1 + 4].try_into().unwrap()) as usize;
        let tag = &input[cur1 + 4..cur1 + 8];
        let full_chunk = 8usize
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| FarcError::CorruptedBlock {
                offset: 0,
                reason: "xtool png chunk size overflow".to_string(),
            })?;
        if tag == PNG_END {
            cur1 = cur1.checked_add(full_chunk).ok_or_else(|| FarcError::CorruptedBlock {
                offset: 0,
                reason: "xtool png IEND offset overflow".to_string(),
            })?;
            cur2 = cur2.checked_add(full_chunk).ok_or_else(|| FarcError::CorruptedBlock {
                offset: 0,
                reason: "xtool png output size overflow".to_string(),
            })?;
            if cur1 > input.len() {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: "xtool png truncated IEND chunk".to_string(),
                });
            }
            read_pos = cur1;
            break;
        }
        let step1 = if tag == PNG_DAT { 12 } else { full_chunk };
        cur1 = cur1.checked_add(step1).ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: "xtool png offset overflow".to_string(),
        })?;
        cur2 = cur2.checked_add(full_chunk).ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: "xtool png output size overflow".to_string(),
        })?;
        if cur1 > input.len() || cur2 > old_size {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: "xtool png chunk exceeds stream bounds".to_string(),
            });
        }
    }

    if cur2 != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool png restored size mismatch: got {cur2} expected {old_size}"),
        });
    }

    // Pass 2: rebuild original PNG with restored signature and re-interleaved IDAT payloads.
    let mut out = vec![0u8; old_size];
    out[0..8].copy_from_slice(&PNG_SIG.to_le_bytes());
    let mut c1: usize = 8;
    let mut c2: usize = 8;
    let mut rp: usize = read_pos;
    loop {
        let chunk_len = u32::from_be_bytes(input[c1..c1 + 4].try_into().unwrap()) as usize;
        let tag = &input[c1 + 4..c1 + 8];
        let full_chunk = 8 + chunk_len + 4;
        if tag == PNG_END {
            out[c2..c2 + full_chunk].copy_from_slice(&input[c1..c1 + full_chunk]);
            break;
        }
        if tag == PNG_DAT {
            if rp.checked_add(chunk_len).is_none_or(|e| e > input.len()) {
                return Err(FarcError::CorruptedBlock {
                    offset: 0,
                    reason: "xtool png trailing IDAT payload truncated".to_string(),
                });
            }
            out[c2..c2 + 8].copy_from_slice(&input[c1..c1 + 8]);
            out[c2 + 8..c2 + 8 + chunk_len].copy_from_slice(&input[rp..rp + chunk_len]);
            out[c2 + 8 + chunk_len..c2 + 12 + chunk_len].copy_from_slice(&input[c1 + 8..c1 + 12]);
            rp += chunk_len;
            c1 += 12;
            c2 += full_chunk;
        } else {
            out[c2..c2 + full_chunk].copy_from_slice(&input[c1..c1 + full_chunk]);
            c1 += full_chunk;
            c2 += full_chunk;
        }
    }

    Ok(out)
}

fn restore_stream(
    family: RestorerFamily,
    input: &[u8],
    ext: Option<&[u8]>,
    sh: StreamHeader,
    ctx: &RestoreContext,
) -> Result<Vec<u8>> {
    let old_size = sh.old_size as usize;
    match family {
        RestorerFamily::Zlib => {
            let sub = get_bits(sh.option, 0, 3);
            match sub {
                0 => restore_zlib_raw(input, old_size, sh.option),
                1 => {
                    let hif = ext.ok_or_else(|| FarcError::CorruptedBlock {
                        offset: 0,
                        reason: "xtool reflate stream without hif reconstruction data".to_string(),
                    })?;
                    restore_reflate(input, hif, old_size, sh.option)
                }
                2 => {
                    let diff = ext.ok_or_else(|| FarcError::CorruptedBlock {
                        offset: 0,
                        reason: "xtool preflate stream without reconstruction data".to_string(),
                    })?;
                    restore_preflate(input, diff, old_size)
                }
                3 => restore_png(input, old_size),
                other => Err(FarcError::UnsupportedCodec(format!("xtool:zlib_sub_{other}"))),
            }
        }
        RestorerFamily::Lz4 => restore_lz4(input, ext, old_size, sh.option, ctx.legacy_v05),
        RestorerFamily::Zstd => restore_zstd(input, old_size, sh.option),
        RestorerFamily::Oodle => restore_oodle(input, ext, old_size, sh.option),
        RestorerFamily::Aes => restore_aes(input, old_size, sh, ctx),
        RestorerFamily::Unsupported(id) => Err(FarcError::UnsupportedCodec(format!(
            "xtool:codec_id_{id}"
        ))),
    }
}

/// Exact Oodle recompression. `option` holds the compressor, level, and encoder settings.
fn restore_oodle(input: &[u8], ext: Option<&[u8]>, old_size: usize, option: i32) -> Result<Vec<u8>> {
    let compressor = match get_bits(option, 0, 3) {
        1 => OodleCompressor::Kraken,
        2 => OodleCompressor::Mermaid,
        3 => OodleCompressor::Selkie,
        4 => OodleCompressor::Hydra,
        5 => OodleCompressor::Leviathan,
        other => return Err(FarcError::UnsupportedCodec(format!("xtool:oodle_sub_{other}"))),
    };
    let level = get_bits(option, 3, 4);
    let tradeoff = get_bits(option, 8, 11);
    // Bit 7 asks for checksums; the others are unknown except the last one.
    if get_bits(option, 7, 1) != 0 || get_bits(option, 19, 12) != 0 {
        return Err(FarcError::UnsupportedCodec(format!("xtool:oodle option {option:#x}")));
    }
    let coded = oodle::compress(compressor, level, tradeoff, input)?;
    if get_bits(option, 31, 1) != 0 {
        let patch = ext.ok_or(FarcError::UnexpectedEof("xtool oodle patch"))?;
        return decode_xtool_patch(patch, &coded, old_size);
    }
    if coded.len() != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool oodle size mismatch: got {} expected {old_size}", coded.len()),
        });
    }
    Ok(coded)
}

/// AES in ECB mode, with an incomplete block at the end XORed with the encrypted zero block.
fn encrypt_aes_ecb(cipher: &Aes256Enc, data: &[u8]) -> Vec<u8> {
    let whole = data.chunks_exact(16);
    let mut pad = aes::Block::default();
    cipher.encrypt_block(&mut pad);
    let tail: Vec<u8> = whole.remainder().iter().zip(&pad).map(|(byte, pad)| byte ^ pad).collect();
    let mut blocks: Vec<_> = whole.map(aes::Block::clone_from_slice).collect();
    cipher.encrypt_blocks(&mut blocks);
    let mut out = Vec::with_capacity(data.len());
    blocks.iter().for_each(|block| out.extend_from_slice(block));
    out.extend(tail);
    out
}

/// Encrypt again with AES-256 and a key from the resource table.
fn restore_aes(
    input: &[u8],
    old_size: usize,
    sh: StreamHeader,
    ctx: &RestoreContext,
) -> Result<Vec<u8>> {
    let corrupted = |reason: &str| FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("xtool aes stream {reason}"),
    };
    if sh.option != 1 {
        return Err(FarcError::UnsupportedCodec(format!("xtool:aes option {:#x}", sh.option)));
    }
    if input.len() != old_size {
        return Err(corrupted("changes its size"));
    }
    let resources = ctx.resources.read().unwrap();
    let key = usize::try_from(sh.resource).ok().and_then(|i| resources.get(i));
    let cipher = key
        .and_then(|key| Aes256Enc::new_from_slice(key).ok())
        .ok_or_else(|| corrupted("without a valid key"))?;
    drop(resources);
    Ok(encrypt_aes_ecb(&cipher, input))
}

/// Apply an XTool Zstd prefix-dictionary diff patch (`common/Utils.pas::DecodePatch`).
fn decode_xtool_patch(patch: &[u8], base: &[u8], expected_size: usize) -> Result<Vec<u8>> {
    let mut dec = zstd::bulk::Decompressor::with_dictionary(base).map_err(|e| {
        FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool patch decompressor init failed: {e}"),
        }
    })?;
    let out = dec.decompress(patch, expected_size).map_err(|e| {
        FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("xtool patch decompress failed: {e}"),
        }
    })?;
    if out.len() != expected_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "xtool patch restored size mismatch: got {} expected {expected_size}",
                out.len()
            ),
        });
    }
    Ok(out)
}

/// liblz4 release XTool's `liblz4.dll` was built from, learned from the first stream whose
/// recompression matches exactly (Dredge ships 1.8.3). Index into [`Lz4Version::ALL`].
static LZ4_VERSION_HINT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

/// Pure-Rust port of `PrecompLZ4.pas::LZ4Restore` (`lz4`, `lz4hc`, `lz4f` + optional patch).
///
/// The output must equal what the repacker's liblz4 produced, and liblz4's output changes
/// between releases, so unpatched streams try the last matching release first and then the
/// others until the size matches (the archive CRC validates the result). Patched streams
/// carry no size check and use the learned release.
fn restore_lz4(input: &[u8], ext: Option<&[u8]>, old_size: usize, option: i32, legacy_v05: bool) -> Result<Vec<u8>> {
    use super::lz4::{self, Version as Lz4Version};
    use std::sync::atomic::Ordering;
    let sub = if legacy_v05 { get_bits(option, 0, 5) } else { get_bits(option, 0, 3) };
    let compress = |version: Lz4Version| -> Result<Vec<u8>> {
        Ok(match sub {
            0 => {
                // LZ4_CODEC: acceleration = bits[7..14], block_kb = bits[15..28]
                let (accel, block_kb) = if legacy_v05 {
                    (1, 0)
                } else {
                    (get_bits(option, 7, 7).max(1), get_bits(option, 15, 13).max(0) as usize)
                };
                lz4::compress_fast(input, accel, block_kb, version)
            }
            1 => {
                // LZ4HC_CODEC: level = bits[3..7], block_kb = bits[15..28]
                let (level, block_kb) = if legacy_v05 {
                    (get_bits(option, 5, 7), 0)
                } else {
                    (get_bits(option, 3, 4), get_bits(option, 15, 13).max(0) as usize)
                };
                lz4::compress_hc(input, level, block_kb, version)
            }
            2 => {
                // LZ4F_CODEC: level = bits[3..7], blockMode = bit 14, blockSizeID = bits[15..28] + 4
                let level = get_bits(option, 3, 4);
                let block_mode = get_bits(option, 14, 1).max(0) as u32;
                let block_size_id = (get_bits(option, 15, 13).max(0) as u32).saturating_add(4);
                lz4::compress_frame(input, level, block_size_id, block_mode, version).unwrap_or_default()
            }
            other => return Err(FarcError::UnsupportedCodec(format!("xtool:lz4_sub_{other}"))),
        })
    };
    let hint = LZ4_VERSION_HINT.load(Ordering::Relaxed).min(Lz4Version::ALL.len() - 1);
    let mut recompressed = compress(Lz4Version::ALL[hint])?;
    if get_bits(option, 31, 1) == 0 && recompressed.len() != old_size {
        for (i, &v) in Lz4Version::ALL.iter().enumerate() {
            if i == hint {
                continue;
            }
            let cand = compress(v)?;
            if cand.len() == old_size {
                LZ4_VERSION_HINT.store(i, Ordering::Relaxed);
                recompressed = cand;
                break;
            }
        }
    }

    if get_bits(option, 31, 1) == 1 {
        let patch = ext.ok_or_else(|| FarcError::CorruptedBlock {
            offset: 0,
            reason: "xtool lz4 patched stream missing patch payload".to_string(),
        })?;
        return decode_xtool_patch(patch, &recompressed, old_size);
    }

    if recompressed.len() != old_size {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "xtool lz4 restored size mismatch: got {} expected {old_size}",
                recompressed.len()
            ),
        });
    }
    Ok(recompressed)
}

/// Split a stream's block slice into (main, ext) and resolve nested XTool chunks, then restore it.
/// Pure function of its inputs, so streams can be restored on any thread.
fn restore_entry(ctx: &Arc<RestoreContext>, slice: &[u8], sh: StreamHeader) -> Result<Vec<u8>> {
    let raw_new_size = slice.len();
    let (mut main_bytes, mut ext_bytes): (&[u8], Option<&[u8]>) =
        if (sh.kind & EXTENDED_STREAM) != 0 {
            if raw_new_size < 4 {
                return Err(FarcError::UnexpectedEof("xtool ext_size"));
            }
            let ext_sz =
                u32::from_le_bytes(slice[raw_new_size - 4..].try_into().unwrap()) as usize;
            let main_sz = raw_new_size
                .checked_sub(ext_sz + 4)
                .ok_or(FarcError::UnexpectedEof("xtool extended stream"))?;
            (&slice[..main_sz], Some(&slice[main_sz..main_sz + ext_sz]))
        } else {
            (slice, None)
        };

    let mut nested_out = Vec::new();
    if (sh.kind & NESTED_STREAM) != 0 {
        let mut nested = XToolState::new(Arc::clone(ctx), -2);
        nested.dec_chunk(&mut Cursor::new(main_bytes), &mut nested_out, 1)?;
        let split = |data| -> Option<(&[u8], &[u8])> {
            let (size, rest) = <[u8]>::split_first_chunk(data)?;
            rest.split_at_checked(u32::from_le_bytes(*size) as usize)
        };
        const TRUNCATED: FarcError = FarcError::UnexpectedEof("xtool nested stream");
        let (main, rest) = split(&nested_out).ok_or(TRUNCATED)?;
        main_bytes = main;
        if rest.len() >= 4 {
            ext_bytes = Some(split(rest).ok_or(TRUNCATED)?.0);
        }
    }

    let family = resolve_codec_family(sh.codec, &ctx.method);
    restore_stream(family, main_bytes, ext_bytes, sh, ctx)
}

/// What restoring a stream depends on besides the stream itself.
struct RestoreContext {
    method: String,
    legacy_v05: bool,
    /// Data the encoder stored out of band (e.g. cipher keys), addressed by index.
    resources: RwLock<Vec<Vec<u8>>>,
}

impl RestoreContext {
    /// Read a resource table; every chunk may add resources to those in the stream header.
    fn load_resources(&self, r: &mut dyn Read) -> Result<()> {
        let count = read_i32_le(r)?;
        if !(0..=65_536).contains(&count) {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("invalid XTool resource count: {count}"),
            });
        }
        for _ in 0..count {
            let name_len = read_u8(r)?;
            let mut name = vec![0u8; name_len as usize];
            r.read_exact(&mut name)?;
            let size = u64::try_from(read_i32_le(r)?).map_err(|_| FarcError::CorruptedBlock {
                offset: 0,
                reason: "negative XTool resource size".to_string(),
            })?;
            let mut data = Vec::new();
            if r.take(size).read_to_end(&mut data)? as u64 != size {
                return Err(FarcError::UnexpectedEof("xtool resource"));
            }
            self.resources.write().unwrap().push(data);
        }
        Ok(())
    }
}

/// Whether the data after the dedup table starts with an additional `i64`. What follows it is a
/// resource count, a stream count, and the size of a block if there are streams.
fn has_dd_mem_size(data: &[u8]) -> bool {
    let i32_at = |at: usize| i32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let i64_at = |at: usize| i64::from_le_bytes(data[at..at + 8].try_into().unwrap());
    if data.len() < 16 {
        return false;
    }
    // No resources but streams, rather than a size that is a multiple of 4 GiB.
    if i32_at(0) == 0 && i32_at(4) != 0 {
        return false;
    }
    let is_plausible = (0..1 << 40).contains(&i64_at(0)) && (0..=65_536).contains(&i32_at(8));
    if !is_plausible || i32_at(8) > 0 || data.len() < 24 {
        return is_plausible;
    }
    match i32_at(12) {
        -1 => true,
        0 => i64_at(16) == 0,
        1.. => (1..=1 << 32).contains(&i64_at(16)),
        _ => false,
    }
}

struct XToolState {
    ctx: Arc<RestoreContext>,
    store_dd: i32,
    legacy_v05: bool,
    dd_entries: Vec<(i32, i32)>,
    dd_index1: i32,
    dd_index2: usize,
    dup_store: HashMap<i32, (Vec<u8>, i32)>,
}

impl XToolState {
    fn new(ctx: Arc<RestoreContext>, store_dd: i32) -> Self {
        Self {
            legacy_v05: ctx.legacy_v05,
            ctx,
            store_dd,
            dd_entries: Vec::new(),
            dd_index1: -1,
            dd_index2: 0,
            dup_store: HashMap::new(),
        }
    }

    /// Read the depth-0 dedup table. Returns bytes that were read too far.
    fn read_dd_table(&mut self, input: &mut dyn Read) -> Result<Vec<u8>> {
        let dd_count = read_u32_le(input)? as usize;
        if dd_count > 32_000_000 {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("unreasonable XTool dedup table count: {dd_count}"),
            });
        }
        self.dd_entries.reserve(dd_count.min(65_536));
        for _ in 0..dd_count {
            let idx = read_i32_le(input)?;
            let cnt = read_i32_le(input)?;
            self.dd_entries.push((idx, cnt));
        }
        self.dd_index1 = -1;
        self.dd_index2 = 0;
        // Most versions store the memory use of deduplication here.
        if self.store_dd > 0 {
            read_i64_le(input)?;
            return Ok(Vec::new());
        }
        let mut peeked = Vec::new();
        input.take(24).read_to_end(&mut peeked)?;
        if has_dd_mem_size(&peeked) {
            peeked.drain(..8);
        }
        Ok(peeked)
    }

    /// Sequential chunk decoder; used for nested streams (`depth > 0`).
    fn dec_chunk(&mut self, input: &mut dyn Read, output: &mut dyn Write, depth: usize) -> Result<u64> {
        let mut written = 0u64;
        let mut stream_count = read_i32_le(input)?;
        while stream_count >= 0 {
            let block_size = if !self.legacy_v05 || stream_count > 0 {
                read_i64_le(input)? as usize
            } else {
                0
            };
            if stream_count > 0 {
                let sc = stream_count as usize;
                let mut headers = Vec::with_capacity(sc);
                for _ in 0..sc {
                    headers.push(StreamHeader::read_from(input)?);
                }
                let mut block_data = vec![0u8; block_size];
                input.read_exact(&mut block_data)?;

                let mut pos = 0usize;
                for sh in headers {
                    let gap = read_u32_le(input)? as usize;
                    if gap > 0 {
                        copy_exact(input, output, gap)?;
                        written += gap as u64;
                    }
                    let n = sh.new_size as usize;
                    let slice = block_data
                        .get(pos..pos + n)
                        .ok_or(FarcError::UnexpectedEof("xtool stream block"))?;
                    pos += n;
                    if (sh.kind & DUPLICATED_STREAM) != 0 {
                        return Err(FarcError::UnsupportedCodec(format!(
                            "xtool duplicated stream inside nested chunk (depth {depth})"
                        )));
                    }
                    let restored = restore_entry(&self.ctx, slice, sh)?;
                    output.write_all(&restored)?;
                    written += restored.len() as u64;
                }
            }
            let tail_gap = read_u32_le(input)? as usize;
            if tail_gap > 0 {
                copy_exact(input, output, tail_gap)?;
                written += tail_gap as u64;
            }
            stream_count = read_i32_le(input)?;
        }
        Ok(written)
    }

    /// Parallel top-level decoder: chunks are read ahead while a worker pool restores their
    /// streams (across chunk boundaries); the calling thread writes everything back in order.
    fn dec_top(&mut self, input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
        let mut peeked = Vec::new();
        if self.legacy_v05 {
            if self.store_dd != 0 {
                let mut lguid = [0u8; 16];
                input.read_exact(&mut lguid)?;
                let dd_count = read_u32_le(input)? as usize;
                if dd_count > 32_000_000 {
                    return Err(FarcError::CorruptedBlock {
                        offset: 0,
                        reason: format!("unreasonable XTool v0.5 dedup table count: {dd_count}"),
                    });
                }
                self.dd_entries.reserve(dd_count.min(65_536));
                for _ in 0..dd_count {
                    let idx = read_i32_le(input)?;
                    let cnt = read_i32_le(input)?;
                    self.dd_entries.push((idx, cnt));
                }
                self.dd_index1 = -1;
                self.dd_index2 = 0;
            }
        } else if self.store_dd > -2 {
            peeked = self.read_dd_table(input)?;
        }
        let input = &mut peeked.as_slice().chain(input);

        // If `!legacy_v05 && store_dd > 0`, the remainder of the stream is SREP-compressed.
        let mut srep_buf = Vec::new();
        let mut srep_cursor;
        let reader: &mut dyn Read = if !self.legacy_v05 && self.store_dd > 0 {
            SrepCodec::new().decode(input, &mut srep_buf, &[], None)?;
            srep_cursor = Cursor::new(srep_buf.as_slice());
            &mut srep_cursor
        } else {
            input
        };
        if !self.legacy_v05 {
            self.ctx.load_resources(reader)?;
        }

        let workers = std::env::var("FARC_XTOOL_THREADS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1))
            .clamp(1, 64);
        let queue = JobQueue::default();

        std::thread::scope(|scope| {
            for _ in 0..workers {
                let q = &queue;
                let ctx = Arc::clone(&self.ctx);
                scope.spawn(move || q.run_worker(&ctx));
            }
            let res = self.pump_chunks(reader, output, &queue);
            queue.shutdown();
            res
        })
    }

    fn pump_chunks(
        &mut self,
        reader: &mut dyn Read,
        output: &mut dyn Write,
        queue: &JobQueue,
    ) -> Result<u64> {
        /// Upper bound of chunk data (blocks + raw gaps) buffered ahead of the writer.
        const MAX_INFLIGHT_BYTES: usize = 512 << 20;

        let mut written = 0u64;
        let mut pending: std::collections::VecDeque<Arc<Chunk>> = Default::default();
        let mut inflight = 0usize;

        let mut stream_count = read_i32_le(reader)?;
        while stream_count >= 0 {
            let chunk = Arc::new(Chunk::read(reader, stream_count as usize, self.legacy_v05)?);
            for (idx, entry) in chunk.entries.iter().enumerate() {
                if (entry.header.kind & DUPLICATED_STREAM) == 0 {
                    queue.push(Job { chunk: Arc::clone(&chunk), idx });
                }
            }
            inflight += chunk.buffered_bytes();
            pending.push_back(chunk);

            if !self.legacy_v05 {
                self.ctx.load_resources(reader)?;
            }
            stream_count = read_i32_le(reader)?;

            while inflight > MAX_INFLIGHT_BYTES
                || pending.front().is_some_and(|c| c.is_ready())
            {
                let Some(front) = pending.pop_front() else { break };
                inflight -= front.buffered_bytes();
                written += self.write_chunk(&front, output)?;
            }
        }
        while let Some(front) = pending.pop_front() {
            written += self.write_chunk(&front, output)?;
        }
        Ok(written)
    }

    fn write_chunk(&mut self, chunk: &Chunk, output: &mut dyn Write) -> Result<u64> {
        let mut written = 0u64;
        for (idx, entry) in chunk.entries.iter().enumerate() {
            output.write_all(&entry.gap)?;
            written += entry.gap.len() as u64;

            if self.store_dd > -2 {
                self.dd_index1 += 1;
            }

            if (entry.header.kind & DUPLICATED_STREAM) != 0 {
                let key = entry.header.option;
                let remove = if let Some((data, rem)) = self.dup_store.get_mut(&key) {
                    output.write_all(data)?;
                    written += data.len() as u64;
                    *rem -= 1;
                    *rem <= 0
                } else {
                    return Err(FarcError::CorruptedBlock {
                        offset: 0,
                        reason: format!("xtool missing deduplicated stream {key}"),
                    });
                };
                if remove {
                    self.dup_store.remove(&key);
                }
                continue;
            }

            let restored = chunk.take_result(idx)?;
            if self.store_dd > -2
                && self.dd_index2 < self.dd_entries.len()
                && self.dd_index1 == self.dd_entries[self.dd_index2].0
            {
                let cnt = self.dd_entries[self.dd_index2].1;
                self.dup_store.insert(self.dd_index1, (restored.clone(), cnt));
                self.dd_index2 += 1;
            }
            output.write_all(&restored)?;
            written += restored.len() as u64;
        }
        output.write_all(&chunk.tail)?;
        written += chunk.tail.len() as u64;
        Ok(written)
    }
}

/// One stream of a buffered chunk.
struct ChunkEntry {
    header: StreamHeader,
    /// Byte range of this stream inside `Chunk::block`.
    range: std::ops::Range<usize>,
    /// Raw bytes copied verbatim before the restored stream.
    gap: Vec<u8>,
}

/// A fully buffered XTool chunk awaiting restoration.
struct Chunk {
    block: Vec<u8>,
    entries: Vec<ChunkEntry>,
    tail: Vec<u8>,
    results: Mutex<Vec<Option<Result<Vec<u8>>>>>,
    ready: Condvar,
}

impl Chunk {
    fn read(reader: &mut dyn Read, stream_count: usize, legacy_v05: bool) -> Result<Self> {
        let block_size = if !legacy_v05 || stream_count > 0 {
            read_i64_le(reader)? as usize
        } else {
            0
        };
        let mut headers = Vec::with_capacity(stream_count);
        let mut block = Vec::new();
        if stream_count > 0 {
            for _ in 0..stream_count {
                headers.push(StreamHeader::read_from(reader)?);
            }
            block = vec![0u8; block_size];
            reader.read_exact(&mut block)?;
        }
        let mut entries = Vec::with_capacity(stream_count);
        let mut pos = 0usize;
        for header in headers {
            let gap_len = read_u32_le(reader)? as usize;
            let mut gap = vec![0u8; gap_len];
            reader.read_exact(&mut gap)?;
            let end = pos + header.new_size as usize;
            if end > block.len() {
                return Err(FarcError::UnexpectedEof("xtool stream block"));
            }
            entries.push(ChunkEntry { header, range: pos..end, gap });
            pos = end;
        }
        let tail_len = read_u32_le(reader)? as usize;
        let mut tail = vec![0u8; tail_len];
        reader.read_exact(&mut tail)?;
        let results = Mutex::new((0..entries.len()).map(|_| None).collect());
        Ok(Self { block, entries, tail, results, ready: Condvar::new() })
    }

    fn buffered_bytes(&self) -> usize {
        self.block.len() + self.tail.len() + self.entries.iter().map(|e| e.gap.len()).sum::<usize>()
    }

    fn store_result(&self, idx: usize, res: Result<Vec<u8>>) {
        self.results.lock().unwrap()[idx] = Some(res);
        self.ready.notify_all();
    }

    /// `true` once every stream in this chunk has finished restoring.
    fn is_ready(&self) -> bool {
        let g = self.results.lock().unwrap();
        g.iter().enumerate().all(|(i, r)| {
            (self.entries[i].header.kind & DUPLICATED_STREAM) != 0 || r.is_some()
        })
    }

    /// Block until stream `idx` is restored and take its bytes.
    fn take_result(&self, idx: usize) -> Result<Vec<u8>> {
        let mut guard = self.results.lock().unwrap();
        loop {
            if let Some(res) = guard[idx].take() {
                return res;
            }
            guard = self.ready.wait(guard).unwrap();
        }
    }
}

struct Job {
    chunk: Arc<Chunk>,
    idx: usize,
}

/// FIFO job queue shared by the restore workers (chunk order => earlier output finishes first).
#[derive(Default)]
struct JobQueue {
    state: Mutex<(std::collections::VecDeque<Job>, bool)>,
    available: Condvar,
}

impl JobQueue {
    fn push(&self, job: Job) {
        self.state.lock().unwrap().0.push_back(job);
        self.available.notify_one();
    }

    fn shutdown(&self) {
        let mut st = self.state.lock().unwrap();
        st.1 = true;
        st.0.clear();
        drop(st);
        self.available.notify_all();
    }

    fn run_worker(&self, ctx: &Arc<RestoreContext>) {
        loop {
            let job = {
                let mut st = self.state.lock().unwrap();
                loop {
                    if st.1 {
                        return;
                    }
                    if let Some(job) = st.0.pop_front() {
                        break job;
                    }
                    st = self.available.wait(st).unwrap();
                }
            };
            let entry = &job.chunk.entries[job.idx];
            let slice = &job.chunk.block[entry.range.clone()];
            let res = restore_entry(ctx, slice, entry.header);
            job.chunk.store_result(job.idx, res);
        }
    }
}

/// Decode an XTool (`XTL0`) precompressed stream into `output`.
pub fn decode_xtool_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64> {
    let mut magic = [0u8; 4];
    match input.read(&mut magic[..1])? {
        0 => return Ok(0),
        _ => input.read_exact(&mut magic[1..])?,
    }
    if magic != XTOOL_MAGIC {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "unsupported XTool stream signature {:02x?} (expected 'XTL0')",
                magic
            ),
        });
    }

    // XTool 0.4/0.5 (`xt2*`) writes a 16-byte `DupGUID` immediately after `"XTL0"`
    // before `depth: i32`, uses a 1-byte `StoreDD` boolean (no outer `compressed` byte),
    // omits per-chunk resource tables, and omits `block_size` when `stream_count == 0`.
    let first_i32 = read_i32_le(input)?;
    let (legacy_v05, _depth) = if (0..=64).contains(&first_i32) {
        (false, first_i32)
    } else {
        let mut guid_rest = [0u8; 12];
        input.read_exact(&mut guid_rest)?;
        (true, read_i32_le(input)?)
    };
    let method_len = read_u8(input)? as usize;
    let mut method_bytes = vec![0u8; method_len];
    input.read_exact(&mut method_bytes)?;
    let method = String::from_utf8_lossy(&method_bytes).into_owned();

    let ctx = RestoreContext { method, legacy_v05, resources: Default::default() };
    ctx.load_resources(input)?;
    let (store_dd, compressed) = if legacy_v05 {
        (read_u8(input)? as i32, 0u8)
    } else {
        (read_i32_le(input)?, read_u8(input)?)
    };

    let mut state = XToolState::new(Arc::new(ctx), store_dd);
    match compressed {
        0 => state.dec_top(input, output),
        1 => {
            let mut decomp = Vec::new();
            LzmaCodec.decode(input, &mut decomp, &[], None)?;
            let mut cur = Cursor::new(decomp.as_slice());
            state.dec_top(&mut cur, output)
        }
        other => Err(FarcError::UnsupportedCodec(format!(
            "xtool_outer_compression_{other}"
        ))),
    }
}

/// Native Rust XTool (`XTL0`) decoder registered for `xtool` / `xt3*` / `xt2*` / `xtl`.
pub struct XToolCodec;

impl CodecDecoder for XToolCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "xtool".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust XTool (XTL0) precompressor decoder (zlib/preflate/zstd/oodle/aes)"
                .to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        decode_xtool_stream(input, output)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn decodes_synthetic_xtl0_raw_and_zlib_stream() {
        // Compress a sample with zlib level 6, windowBits -15, memLevel 8
        let payload = b"Hello XTool native Rust decoder! ".repeat(64);
        let option = 0 /* ZLIB_CODEC */ | ((6 * 10 + 8) << 3) | ((15 - 8) << 10);
        let z_bytes = restore_zlib_raw(&payload, 0, option);
        // First get exact compressed bytes via a helper
        let mut compressed = vec![0u8; payload.len() + 128];
        let comp_len = unsafe {
            let mut strm_uninit = Box::new(MaybeUninit::<libz_sys::z_stream>::zeroed());
            let strm_ptr = strm_uninit.as_mut_ptr();
            assert_eq!(
                libz_sys::deflateInit2_(
                    strm_ptr,
                    6,
                    libz_sys::Z_DEFLATED,
                    -15,
                    8,
                    libz_sys::Z_DEFAULT_STRATEGY,
                    libz_sys::zlibVersion(),
                    std::mem::size_of::<libz_sys::z_stream>() as i32,
                ),
                libz_sys::Z_OK
            );
            (*strm_ptr).next_in = payload.as_ptr() as *mut u8;
            (*strm_ptr).avail_in = payload.len() as u32;
            (*strm_ptr).next_out = compressed.as_mut_ptr();
            (*strm_ptr).avail_out = compressed.len() as u32;
            assert_eq!(libz_sys::deflate(strm_ptr, libz_sys::Z_FINISH), libz_sys::Z_STREAM_END);
            let n = compressed.len() - (*strm_ptr).avail_out as usize;
            libz_sys::deflateEnd(strm_ptr);
            n
        };
        compressed.truncate(comp_len);
        assert!(z_bytes.is_err()); // old_size=0 should fail size check

        // Build XTL0 stream wrapping: "HEAD" + compressed + "TAIL"
        let mut xtl = Vec::new();
        xtl.extend_from_slice(&XTOOL_MAGIC);
        xtl.extend_from_slice(&1i32.to_le_bytes()); // depth
        xtl.push(4);
        xtl.extend_from_slice(b"zlib"); // method
        xtl.extend_from_slice(&0i32.to_le_bytes()); // initial resources
        xtl.extend_from_slice(&(-2i32).to_le_bytes()); // store_dd = -2
        xtl.push(0); // compressed = 0
        xtl.extend_from_slice(&0i32.to_le_bytes()); // LoadResources
        xtl.extend_from_slice(&1i32.to_le_bytes()); // stream_count = 1
        xtl.extend_from_slice(&(payload.len() as i64).to_le_bytes()); // block_size
        // TStreamHeader (18 bytes)
        xtl.push(0); // kind = DEFAULT_STREAM
        xtl.extend_from_slice(&(compressed.len() as i32).to_le_bytes()); // old_size
        xtl.extend_from_slice(&(payload.len() as i32).to_le_bytes()); // new_size
        xtl.extend_from_slice(&(-1i32).to_le_bytes()); // resource
        xtl.push(6); // codec = ZLib
        xtl.extend_from_slice(&option.to_le_bytes());
        // block_data
        xtl.extend_from_slice(&payload);
        // gap before stream 0 ("HEAD")
        xtl.extend_from_slice(&4u32.to_le_bytes());
        xtl.extend_from_slice(b"HEAD");
        // tail gap ("TAIL")
        xtl.extend_from_slice(&4u32.to_le_bytes());
        xtl.extend_from_slice(b"TAIL");
        // EOF
        xtl.extend_from_slice(&0i32.to_le_bytes()); // LoadResources
        xtl.extend_from_slice(&(-1i32).to_le_bytes()); // stream_count = -1

        let mut out = Vec::new();
        let written = decode_xtool_stream(&mut Cursor::new(&xtl), &mut out).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"HEAD");
        expected.extend_from_slice(&compressed);
        expected.extend_from_slice(b"TAIL");
        assert_eq!(written as usize, expected.len());
        assert_eq!(out, expected);
    }

    /// The whole block is the example of FIPS 197.
    #[test]
    fn aes_tail_is_combined_with_the_encrypted_zero_block() {
        let key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let block: [u8; 16] = std::array::from_fn(|i| i as u8 * 0x11);
        let encrypted = encrypt_aes_ecb(&Aes256Enc::new(&key.into()), &[&block[..], b"abc"].concat());
        assert_eq!(
            encrypted,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, //
                0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89, //
                0x93, 0xf2, 0x63,
            ]
        );
    }

    /// Oodle inside AES as in `xt3pk`, with and without the size after the dedup table.
    #[test]
    fn restores_nested_aes_and_oodle_streams() {
        fn header(kind: u8, old: usize, new: usize, resource: i32, codec: u8, option: i32) -> Vec<u8> {
            let mut h = vec![kind];
            for v in [old as i32, new as i32, resource] {
                h.extend(v.to_le_bytes());
            }
            h.push(codec);
            h.extend(option.to_le_bytes());
            h
        }
        fn run(data: &[u8]) -> Vec<u8> {
            [&(data.len() as u32).to_le_bytes(), data].concat()
        }
        /// Stream count, size of the block, headers, block, and data around the streams.
        fn chunk(header: &[u8], block: &[u8], before: &[u8], after: &[u8]) -> Vec<u8> {
            let size = (block.len() as i64).to_le_bytes();
            [&1i32.to_le_bytes()[..], &size, header, block, &run(before), &run(after)].concat()
        }

        let plain = b"kraken stream ".repeat(100);
        let coded = oodle::compress(OodleCompressor::Kraken, 5, 256, &plain).unwrap();
        // The size of the main data comes before it. The last bytes are no complete AES block.
        let content = [&coded[..], &[7; 37]].concat();
        let size = (content.len() as u32).to_le_bytes();
        let oodle_header = header(0, coded.len(), plain.len(), -1, 10, 0x10029);
        let mut nested = chunk(&oodle_header, &plain, &size, &content[coded.len()..]);
        nested.extend((-1i32).to_le_bytes());

        let key = [0x5a; 32];
        let cipher = Aes256Enc::new(&key.into());
        let encrypted = encrypt_aes_ecb(&cipher, &content);
        assert_ne!(encrypted.len() % 16, 0);
        let expected = [b"<", &encrypted[..], b">"].concat();

        let aes_header = header(NESTED_STREAM, content.len(), nested.len(), 0, 5, 1);
        for dd_mem in [&[][..], &0i64.to_le_bytes(), &0x1234_5678i64.to_le_bytes()] {
            let mut stream = XTOOL_MAGIC.to_vec();
            stream.extend(2i32.to_le_bytes());
            stream.push(0); // no method
            stream.extend(1i32.to_le_bytes());
            stream.extend(b"\x03key");
            stream.extend(run(&key));
            stream.extend((-1i32).to_le_bytes());
            stream.push(0);
            stream.extend(0u32.to_le_bytes());
            stream.extend(dd_mem);
            stream.extend(0i32.to_le_bytes());
            stream.extend(chunk(&aes_header, &nested, b"<", b">"));
            stream.extend(0i32.to_le_bytes());
            stream.extend((-1i32).to_le_bytes());
            let mut out = Vec::new();
            decode_xtool_stream(&mut &stream[..], &mut out).unwrap();
            assert!(out == expected, "dd_mem {dd_mem:?}");
        }
    }

    #[test]
    fn decodes_synthetic_xtl0_zstd_stream() {
        let payload = b"Zstd XTool precompression test payload! ".repeat(80);
        let compressed = zstd::bulk::compress(&payload, 3).unwrap();
        let option: i32 = 0 /* ZSTD_CODEC */ | (3 << 3);

        let mut xtl = Vec::new();
        xtl.extend_from_slice(&XTOOL_MAGIC);
        xtl.extend_from_slice(&1i32.to_le_bytes());
        xtl.push(4);
        xtl.extend_from_slice(b"zstd");
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&(-2i32).to_le_bytes());
        xtl.push(0);
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&1i32.to_le_bytes());
        xtl.extend_from_slice(&(payload.len() as i64).to_le_bytes());
        xtl.push(0);
        xtl.extend_from_slice(&(compressed.len() as i32).to_le_bytes());
        xtl.extend_from_slice(&(payload.len() as i32).to_le_bytes());
        xtl.extend_from_slice(&(-1i32).to_le_bytes());
        xtl.push(9); // ZSTD
        xtl.extend_from_slice(&option.to_le_bytes());
        xtl.extend_from_slice(&payload);
        xtl.extend_from_slice(&2u32.to_le_bytes());
        xtl.extend_from_slice(b"AA");
        xtl.extend_from_slice(&2u32.to_le_bytes());
        xtl.extend_from_slice(b"ZZ");
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&(-1i32).to_le_bytes());

        let mut out = Vec::new();
        decode_xtool_stream(&mut Cursor::new(&xtl), &mut out).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(b"AA");
        expected.extend_from_slice(&compressed);
        expected.extend_from_slice(b"ZZ");
        assert_eq!(out, expected);
    }

    /// Raw deflate with explicit zlib parameters (test helper).
    pub(crate) fn deflate_raw(data: &[u8], level: i32, mem_level: i32) -> Vec<u8> {
        deflate_raw_strategy(data, level, mem_level, libz_sys::Z_DEFAULT_STRATEGY)
    }


    struct FixtureCase {
        name: &'static str,
        len: usize,
        seed: u32,
        level: i32,
        mem: i32,
        strategy: i32,
    }

    /// Streams covered by `tests/fixtures/preflate/*.diff`: diffs made by the reference C++
    /// preflate (`preflate_decode`) from this zlib output. The `*_multi` ones were split into
    /// 64 KiB meta blocks, the rest use a single meta block.
    fn fixture_cases() -> Vec<FixtureCase> {
        let c = |name, len, seed, level, mem, strategy| FixtureCase { name, len, seed, level, mem, strategy };
        vec![
            c("l1_m8", 70_000, 1, 1, 8, 0),
            c("l3_m5", 90_000, 2, 3, 5, 0),
            c("l4_m7", 90_000, 3, 4, 7, 0),
            c("l6_m9", 120_000, 4, 6, 9, 0),
            c("l9_m8", 200_000, 5, 9, 8, 0),
            c("l7_filtered", 90_000, 7, 7, 8, 1),
            c("l6_huffonly", 60_000, 8, 6, 8, 2),
            c("l6_rle", 90_000, 9, 6, 8, 3),
            c("l9_fixed", 90_000, 10, 9, 8, 4),
            c("l9_multi", 300_000, 11, 9, 8, 0),
            c("l6_rle_multi", 200_000, 12, 6, 8, 3),
        ]
    }

    /// Deterministic mixed data: words, noise and byte runs (exercises the run "seq chain").
    fn fixture_data(len: usize, seed: u32) -> Vec<u8> {
        let words = [&b"texture "[..], b"mesh ", b"bloodborne ", b"yharnam ", b"\x00\x01\x02", b"lantern "];
        let mut x = seed.wrapping_mul(0x9e37_79b9) ^ 0x1234_5678;
        let mut data = Vec::with_capacity(len + 300);
        while data.len() < len {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            match x >> 29 {
                0 => data.extend(std::iter::repeat_n((x >> 8) as u8, 3 + (x >> 12) as usize % 300)),
                1 => data.extend((0..(x >> 16) as usize % 40).map(|i| (x >> (i % 24)) as u8)),
                _ => {
                    data.extend_from_slice(words[(x >> 24) as usize % words.len()]);
                    data.push((x >> 8) as u8);
                }
            }
        }
        data.truncate(len);
        data
    }

    fn deflate_raw_strategy(data: &[u8], level: i32, mem_level: i32, strategy: i32) -> Vec<u8> {
        let mut out = vec![0u8; data.len() + data.len() / 8 + 1024];
        unsafe {
            let mut strm = Box::new(MaybeUninit::<libz_sys::z_stream>::zeroed());
            let p = strm.as_mut_ptr();
            assert_eq!(
                libz_sys::deflateInit2_(
                    p,
                    level,
                    libz_sys::Z_DEFLATED,
                    -15,
                    mem_level,
                    strategy,
                    libz_sys::zlibVersion(),
                    std::mem::size_of::<libz_sys::z_stream>() as i32,
                ),
                libz_sys::Z_OK
            );
            (*p).next_in = data.as_ptr() as *mut u8;
            (*p).avail_in = data.len() as u32;
            (*p).next_out = out.as_mut_ptr();
            (*p).avail_out = out.len() as u32;
            assert_eq!(libz_sys::deflate(p, libz_sys::Z_FINISH), libz_sys::Z_STREAM_END);
            let n = (*p).total_out as usize;
            libz_sys::deflateEnd(p);
            out.truncate(n);
        }
        out
    }

    #[test]
    fn preflate_fixtures_rebuild_identical_deflate() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/preflate");
        for case in fixture_cases() {
            let diff = std::fs::read(format!("{dir}/{}.diff", case.name)).unwrap();
            let data = fixture_data(case.len, case.seed);
            let deflate = deflate_raw_strategy(&data, case.level, case.mem, case.strategy);
            let rebuilt = restore_preflate(&data, &diff, deflate.len())
                .unwrap_or_else(|e| panic!("{}: {e}", case.name));
            assert!(rebuilt == deflate, "{}: rebuilt deflate differs", case.name);
        }
    }

    /// Corrupt diffs (truncated, bit-flipped, noise) must fail or produce garbage, never panic
    /// (release builds abort on panic).
    #[test]
    fn preflate_survives_corrupt_diffs() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/preflate");
        let mut x = 0x2545_f491u32;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        for case in fixture_cases() {
            let diff = std::fs::read(format!("{dir}/{}.diff", case.name)).unwrap();
            let data = fixture_data(case.len.min(40_000), case.seed);
            for cut in [1, diff.len() / 3, diff.len().saturating_sub(1)] {
                let _ = super::super::preflate::preflate_reencode(&diff[..cut.min(diff.len())], &data);
            }
            for _ in 0..40 {
                let mut d = diff.clone();
                for _ in 0..1 + rnd() % 4 {
                    let i = rnd() as usize % d.len();
                    d[i] ^= 1 << (rnd() % 8);
                }
                let _ = super::super::preflate::preflate_reencode(&d, &data);
            }
        }
        for len in [1usize, 2, 7, 64, 600] {
            for _ in 0..50 {
                let d: Vec<u8> = (0..len).map(|_| rnd() as u8).collect();
                let data: Vec<u8> = (0..rnd() % 3000).map(|_| (rnd() % 7) as u8).collect();
                let _ = super::super::preflate::preflate_reencode(&d, &data);
            }
        }
    }

    #[test]
    fn preflate_rejects_wrong_size_and_garbage_diff() {
        let data = b"abcabcabcabcabc-preflate".repeat(100);
        let deflate = deflate_raw(&data, 6, 8);
        assert!(restore_preflate(&data, b"\xff\xff\xff\xff", deflate.len()).is_err());
    }

    fn make_png_chunk(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + payload.len());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        // Synthetic CRC (XTool DecodePNG copies CRC verbatim without recomputing)
        out.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        out
    }

    fn encode_xtool_png(png: &[u8]) -> Vec<u8> {
        // Mirror PrecompZLib.pas::EncodePNG
        let mut out = Vec::with_capacity(png.len());
        let sig = u64::from_le_bytes(png[0..8].try_into().unwrap()).wrapping_add(1);
        out.extend_from_slice(&sig.to_le_bytes());
        let mut idat_payloads = Vec::new();
        let mut pos = 8;
        while pos < png.len() {
            let len = u32::from_be_bytes(png[pos..pos + 4].try_into().unwrap()) as usize;
            let tag = &png[pos + 4..pos + 8];
            let full = 8 + len + 4;
            if tag == b"IDAT" {
                out.extend_from_slice(&png[pos..pos + 8]);
                out.extend_from_slice(&png[pos + 8 + len..pos + full]);
                idat_payloads.extend_from_slice(&png[pos + 8..pos + 8 + len]);
            } else {
                out.extend_from_slice(&png[pos..pos + full]);
            }
            pos += full;
            if tag == b"IEND" {
                break;
            }
        }
        out.extend_from_slice(&idat_payloads);
        out
    }

    #[test]
    fn restore_png_roundtrip_multi_idat_and_xtl0_container() {
        // Build a synthetic PNG with IHDR, tEXt, two IDAT chunks, and IEND.
        let mut png = Vec::new();
        png.extend_from_slice(&0x0A1A_0A0D_474E_5089u64.to_le_bytes());
        png.extend_from_slice(&make_png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
        png.extend_from_slice(&make_png_chunk(b"tEXt", b"Comment\0farc-test"));
        png.extend_from_slice(&make_png_chunk(b"IDAT", b"first-idat-payload-bytes"));
        png.extend_from_slice(&make_png_chunk(b"IDAT", b"second-idat-chunk-1234567890"));
        png.extend_from_slice(&make_png_chunk(b"IEND", b""));

        let encoded = encode_xtool_png(&png);
        assert_eq!(encoded.len(), png.len());
        assert_ne!(encoded, png);

        // Direct restore_png check
        let restored = restore_png(&encoded, png.len()).unwrap();
        assert_eq!(restored, png);

        // Full XTL0 container check with method = "png+preflate" and codec_id = 6, option = 3 (PNG_CODEC)
        let mut xtl = Vec::new();
        xtl.extend_from_slice(&XTOOL_MAGIC);
        xtl.extend_from_slice(&1i32.to_le_bytes()); // depth
        let method = b"png+preflate";
        xtl.push(method.len() as u8);
        xtl.extend_from_slice(method);
        xtl.extend_from_slice(&0i32.to_le_bytes()); // resources count
        xtl.extend_from_slice(&(-2i32).to_le_bytes()); // store_dd
        xtl.push(0); // compressed = raw

        // One chunk containing [prefix gap][PNG stream][suffix gap]
        let prefix = b"HDR!";
        let suffix = b"!END";
        xtl.extend_from_slice(&0i32.to_le_bytes()); // chunk resources
        xtl.extend_from_slice(&1i32.to_le_bytes()); // stream_count = 1
        xtl.extend_from_slice(&(encoded.len() as i64).to_le_bytes()); // block_size
        // 18-byte TStreamHeader: kind=0, old_size, new_size, resource=0, codec=6 (ZLib), option=3 (PNG)
        xtl.push(0);
        xtl.extend_from_slice(&(png.len() as i32).to_le_bytes());
        xtl.extend_from_slice(&(encoded.len() as i32).to_le_bytes());
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.push(6);
        xtl.extend_from_slice(&3i32.to_le_bytes());
        // Stream block payload
        xtl.extend_from_slice(&encoded);
        // Interleaved raw gaps: prefix before stream 0, then suffix after stream 0
        xtl.extend_from_slice(&(prefix.len() as i32).to_le_bytes());
        xtl.extend_from_slice(prefix);
        xtl.extend_from_slice(&(suffix.len() as i32).to_le_bytes());
        xtl.extend_from_slice(suffix);
        // End-of-chunks sentinel (stream_count = -1)
        xtl.extend_from_slice(&0i32.to_le_bytes());
        xtl.extend_from_slice(&(-1i32).to_le_bytes());

        let mut decoded = Vec::new();
        decode_xtool_stream(&mut Cursor::new(&xtl), &mut decoded).unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(prefix);
        expected.extend_from_slice(&png);
        expected.extend_from_slice(suffix);
        assert_eq!(decoded, expected);

        // Corrupt PNG inputs must return Err, never panic
        assert!(restore_png(&encoded[..10], png.len()).is_err());
        assert!(restore_png(&encoded[..encoded.len() - 5], png.len()).is_err());
        let mut bad_sig = encoded.clone();
        bad_sig[0] ^= 0xFF;
        assert!(restore_png(&bad_sig, png.len()).is_err());
    }

    #[test]
    fn restore_lz4_fast_hc_frame_and_patched() {
        let payload = b"XTool LZ4 precompression test payload! ".repeat(64);

        // LZ4_CODEC (sub=0, accel=1, block_kb=0)
        let opt_fast: i32 = 0 | (1 << 7);
        let expected_fast = super::super::lz4::compress_fast(&payload, 1, 0, super::super::lz4::Version::V1_8_3);
        let got_fast = restore_lz4(&payload, None, expected_fast.len(), opt_fast, false).unwrap();
        assert_eq!(got_fast, expected_fast);

        // LZ4HC_CODEC (sub=1, level=6, block_kb=0)
        let opt_hc: i32 = 1 | (6 << 3);
        let expected_hc = super::super::lz4::compress_hc(&payload, 6, 0, super::super::lz4::Version::V1_8_3);
        let got_hc = restore_lz4(&payload, None, expected_hc.len(), opt_hc, false).unwrap();
        assert_eq!(got_hc, expected_hc);

        // LZ4F_CODEC (sub=2, level=4, block_mode=1, block_size_id=4 => raw 0)
        let opt_frame: i32 = 2 | (4 << 3) | (1 << 14);
        let expected_frame = super::super::lz4::compress_frame(&payload, 4, 4, 1, super::super::lz4::Version::V1_8_3).unwrap();
        let got_frame = restore_lz4(&payload, None, expected_frame.len(), opt_frame, false).unwrap();
        assert_eq!(got_frame, expected_frame);

        // Patched stream (bit 31 = 1) using Zstd dictionary patch against recompressed base
        let mut target = expected_fast.clone();
        target[5] ^= 0x55;
        let mut comp = zstd::bulk::Compressor::with_dictionary(1, &expected_fast).unwrap();
        let patch = comp.compress(&target).unwrap();
        let opt_patched: i32 = opt_fast | (1i32 << 31);
        let got_patched = restore_lz4(&payload, Some(&patch), target.len(), opt_patched, false).unwrap();
        assert_eq!(got_patched, target);
    }

    #[test]
    fn registry_routes_xt2png_and_xtool_variants() {
        let reg = crate::codec::CodecRegistry::with_builtins();
        for name in ["xt2png", "XT2PNG", "xt3png", "xt2lz4", "xt2custom", "xtool_png"] {
            let c = reg.get(name).unwrap_or_else(|e| panic!("failed for {name}: {e}"));
            assert_eq!(c.info().name, "xtool");
        }
        // `xt` must still resolve to Xt09Codec, not XToolCodec.
        assert_eq!(reg.get("xt").unwrap().info().name, "xt");
    }
}

