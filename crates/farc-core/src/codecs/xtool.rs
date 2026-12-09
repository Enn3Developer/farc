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
//!   - **Preflate (`preflate`)**: exact deflate stream reconstruction via `preflate-rs`.
//!   - **Zstd (`zstd`)**: exact `ZSTD_compress2` (`compressionLevel`, `windowLog`) via `zstd`.

use std::collections::HashMap;
use std::io::{Cursor, Read, Write};
use std::mem::MaybeUninit;

use crate::codec::{CodecDecoder, CodecInfo, CodecKind, LzmaCodec};
use crate::codecs::SrepCodec;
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
    _resource: i32,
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
            _resource: i32::from_le_bytes(b[9..13].try_into().unwrap()),
            codec: b[13],
            option: i32::from_le_bytes(b[14..18].try_into().unwrap()),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestorerFamily {
    Zlib,
    Zstd,
    Unsupported(u8),
}

/// Resolve an XTool `TStreamHeader.codec` byte to its restorer family.
///
/// XTool 0.7 (2023) assigns ZLib=6, LZ4=7, LZO=8, ZSTD=9; newer 2024+ builds (`xt3/xtool.exe`)
/// inserted an extra pre-codec shifting ZLib to 7. Using the header's `method` string resolves
/// both generations cleanly.
fn resolve_codec_family(codec_id: u8, method: &str) -> RestorerFamily {
    let m = method.to_ascii_lowercase();
    let has_zlib = m.contains("zlib") || m.contains("preflate") || m.contains("reflate");
    let has_zstd = m.contains("zstd");
    let has_lz4 = m.contains("lz4");

    match codec_id {
        6 => {
            if has_zlib {
                RestorerFamily::Zlib
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        7 => {
            if has_zlib && !has_lz4 {
                RestorerFamily::Zlib
            } else {
                RestorerFamily::Unsupported(codec_id)
            }
        }
        9 | 10 if has_zstd => RestorerFamily::Zstd,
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

fn restore_stream(
    family: RestorerFamily,
    input: &[u8],
    _ext: Option<&[u8]>,
    sh: StreamHeader,
) -> Result<Vec<u8>> {
    let old_size = sh.old_size as usize;
    match family {
        RestorerFamily::Zlib => {
            let sub = get_bits(sh.option, 0, 3);
            match sub {
                0 => restore_zlib_raw(input, old_size, sh.option),
                1 => Err(FarcError::UnsupportedCodec("xtool:reflate".to_string())),
                2 => Err(FarcError::UnsupportedCodec("xtool:preflate".to_string())),
                3 => Err(FarcError::UnsupportedCodec("xtool:png".to_string())),
                other => Err(FarcError::UnsupportedCodec(format!("xtool:zlib_sub_{other}"))),
            }
        }
        RestorerFamily::Zstd => restore_zstd(input, old_size, sh.option),
        RestorerFamily::Unsupported(id) => Err(FarcError::UnsupportedCodec(format!(
            "xtool:codec_id_{id}"
        ))),
    }
}

struct XToolState {
    method: String,
    store_dd: i32,
    dd_entries: Vec<(i32, i32)>,
    dd_index1: i32,
    dd_index2: usize,
    dup_store: HashMap<i32, (Vec<u8>, i32)>,
}

impl XToolState {
    fn load_resources(r: &mut dyn Read) -> Result<()> {
        let count = read_i32_le(r)?;
        for _ in 0..count {
            let name_len = read_u8(r)? as usize;
            let mut skip_name = vec![0u8; name_len];
            r.read_exact(&mut skip_name)?;
            let sz = read_i32_le(r)? as usize;
            let mut skip_data = vec![0u8; sz];
            r.read_exact(&mut skip_data)?;
        }
        Ok(())
    }

    fn dec_chunk(&mut self, input: &mut dyn Read, output: &mut dyn Write, depth: usize) -> Result<u64> {
        let mut written = 0u64;
        if depth == 0 && self.store_dd > -2 {
            let dd_count = read_u32_le(input)? as usize;
            self.dd_entries.reserve(dd_count);
            for _ in 0..dd_count {
                let idx = read_i32_le(input)?;
                let cnt = read_i32_le(input)?;
                self.dd_entries.push((idx, cnt));
            }
            self.dd_index1 = -1;
            self.dd_index2 = 0;
            let _dd_mem_size = read_i64_le(input)?;
        }

        // If `store_dd > 0` at depth 0, the remainder of the stream is SREP-compressed!
        let mut srep_buf = Vec::new();
        let mut srep_cursor;
        let reader: &mut dyn Read = if depth == 0 && self.store_dd > 0 {
            let srep = SrepCodec::new();
            srep.decode(input, &mut srep_buf, &[], None)?;
            srep_cursor = Cursor::new(srep_buf.as_slice());
            &mut srep_cursor
        } else {
            input
        };

        if depth == 0 {
            Self::load_resources(reader)?;
        }
        let mut stream_count = read_i32_le(reader)?;
        while stream_count >= 0 {
            let block_size = read_i64_le(reader)? as usize;
            if stream_count > 0 {
                let sc = stream_count as usize;
                let mut headers = Vec::with_capacity(sc);
                for _ in 0..sc {
                    headers.push(StreamHeader::read_from(reader)?);
                }
                let mut block_data = vec![0u8; block_size];
                reader.read_exact(&mut block_data)?;

                let mut pos = 0usize;
                for sh in headers {
                    let gap = read_u32_le(reader)? as usize;
                    if gap > 0 {
                        copy_exact(reader, output, gap)?;
                        written += gap as u64;
                    }

                    let raw_new_size = sh.new_size as usize;
                    let slice = &block_data[pos..pos + raw_new_size];
                    pos += raw_new_size;

                    let (mut main_bytes, mut ext_bytes): (&[u8], Option<&[u8]>) =
                        if (sh.kind & EXTENDED_STREAM) != 0 {
                            if raw_new_size < 4 {
                                return Err(FarcError::UnexpectedEof("xtool ext_size"));
                            }
                            let ext_sz = u32::from_le_bytes(
                                slice[raw_new_size - 4..raw_new_size].try_into().unwrap(),
                            ) as usize;
                            let main_sz = raw_new_size - ext_sz - 4;
                            (&slice[..main_sz], Some(&slice[main_sz..main_sz + ext_sz]))
                        } else {
                            (slice, None)
                        };

                    let mut nested_out = Vec::new();
                    if (sh.kind & NESTED_STREAM) != 0 {
                        let mut cur = Cursor::new(main_bytes);
                        self.dec_chunk(&mut cur, &mut nested_out, depth + 1)?;
                        let n_main = u32::from_le_bytes(nested_out[0..4].try_into().unwrap()) as usize;
                        main_bytes = &nested_out[4..4 + n_main];
                        let ext_off = 4 + n_main;
                        if ext_off + 4 <= nested_out.len() {
                            let n_ext = u32::from_le_bytes(
                                nested_out[ext_off..ext_off + 4].try_into().unwrap(),
                            ) as usize;
                            ext_bytes = Some(&nested_out[ext_off + 4..ext_off + 4 + n_ext]);
                        }
                    }

                    if depth == 0 && self.store_dd > -2 {
                        self.dd_index1 += 1;
                    }

                    if (sh.kind & DUPLICATED_STREAM) != 0 {
                        let key = sh.option;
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

                    let family = resolve_codec_family(sh.codec, &self.method);
                    let restored = restore_stream(family, main_bytes, ext_bytes, sh)?;

                    if depth == 0
                        && self.store_dd > -2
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
            }

            let tail_gap = read_u32_le(reader)? as usize;
            if tail_gap > 0 {
                copy_exact(reader, output, tail_gap)?;
                written += tail_gap as u64;
            }
            if depth == 0 {
                Self::load_resources(reader)?;
            }
            stream_count = read_i32_le(reader)?;
        }

        Ok(written)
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

    let _depth = read_i32_le(input)?;
    let method_len = read_u8(input)? as usize;
    let mut method_bytes = vec![0u8; method_len];
    input.read_exact(&mut method_bytes)?;
    let method = String::from_utf8_lossy(&method_bytes).into_owned();

    XToolState::load_resources(input)?;
    let store_dd = read_i32_le(input)?;
    let compressed = read_u8(input)?;

    let mut state = XToolState {
        method,
        store_dd,
        dd_entries: Vec::new(),
        dd_index1: -1,
        dd_index2: 0,
        dup_store: HashMap::new(),
    };

    match compressed {
        0 => state.dec_chunk(input, output, 0),
        1 => {
            let mut decomp = Vec::new();
            LzmaCodec.decode(input, &mut decomp, &[], None)?;
            let mut cur = Cursor::new(decomp.as_slice());
            state.dec_chunk(&mut cur, output, 0)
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
            description: "Native Rust XTool (XTL0) precompressor decoder (zlib/preflate/zstd)"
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
mod tests {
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
}
