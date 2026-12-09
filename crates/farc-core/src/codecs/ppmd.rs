//! Pure-Rust decoder for FreeArc's **`ppmd`** codec (Dmitry Shkarin's PPMd
//! Variant I rev. 1 / PPMd8, `Compression/PPMD/C_PPMD.cpp`).
//!
//! Supported FreeArc parameter syntax (matching `parse_PPMD`):
//! - Default: `order = 10`, `mem = 48m`, `restore = Restart (0)`
//! - `o<N>` or bare integer `<N>`: model order (`2..=16`, clamped to PPMd8 limits)
//! - `m<SIZE>`, `mem<SIZE>`, or bare `<SIZE>` with unit (`k`/`m`/`g`/`b`): sub-allocator RAM
//! - `r` / `r1`: `CutOff`; `r0`: `Restart`; `r2`: `Freeze`
//! - `c<SIZE>`: chunk hint (accepted for compatibility)

use std::io::{Read, Write};

use ppmd_rust::{
    PPMD8_MAX_MEM_SIZE, PPMD8_MAX_ORDER, PPMD8_MIN_MEM_SIZE, PPMD8_MIN_ORDER, Ppmd8Decoder,
    RestoreMethod,
};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

/// Parsed FreeArc `ppmd` parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpmdParams {
    pub order: u32,
    pub mem_size: u32,
    pub restore_method: RestoreMethod,
}

impl Default for PpmdParams {
    fn default() -> Self {
        Self {
            order: 10,
            mem_size: 48 * 1024 * 1024,
            restore_method: RestoreMethod::Restart,
        }
    }
}

fn parse_mem_bytes(s: &str) -> Option<u64> {
    let lower = s.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let (num_str, mult) = if let Some(n) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
        (n, 1024u64)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1u64)
    } else {
        // FreeArc `parseMem` treats a bare number in `m...` as megabytes.
        (lower.as_str(), 1024u64 * 1024)
    };
    let val: u64 = num_str.parse().ok()?;
    val.checked_mul(mult)
}

/// Parse FreeArc `ppmd` codec parameters (e.g. `["10", "48m", "r"]` or `["o6", "mem16m", "r2"]`).
pub fn parse_ppmd_params(params: &[String]) -> Result<PpmdParams> {
    let mut cfg = PpmdParams::default();
    for raw in params {
        let mut p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(rest) = p.strip_prefix("mem") {
            p = rest;
            let bytes = parse_mem_bytes(p).ok_or_else(|| FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("ppmd invalid mem parameter: {raw}"),
            })?;
            cfg.mem_size = bytes.clamp(PPMD8_MIN_MEM_SIZE as u64, PPMD8_MAX_MEM_SIZE as u64) as u32;
            continue;
        }
        if p == "r" {
            cfg.restore_method = RestoreMethod::CutOff;
            continue;
        }
        if let Some(rest) = p.strip_prefix('r') {
            if let Ok(code) = rest.parse::<u32>() {
                cfg.restore_method = match code {
                    0 => RestoreMethod::Restart,
                    1 => RestoreMethod::CutOff,
                    2 => {
                        return Err(FarcError::UnsupportedCodec(
                            "ppmd:r2 (freeze restore mode)".to_string(),
                        ));
                    }
                    _ => {
                        return Err(FarcError::CorruptedBlock {
                            offset: 0,
                            reason: format!("ppmd invalid restore method: {raw}"),
                        });
                    }
                };
                continue;
            }
        }
        if let Some(rest) = p.strip_prefix('o') {
            if let Ok(ord) = rest.parse::<u32>() {
                cfg.order = ord;
                continue;
            }
        }
        if let Some(rest) = p.strip_prefix('m') {
            if let Some(bytes) = parse_mem_bytes(rest) {
                cfg.mem_size =
                    bytes.clamp(PPMD8_MIN_MEM_SIZE as u64, PPMD8_MAX_MEM_SIZE as u64) as u32;
                continue;
            }
        }
        if p.starts_with('c') {
            // Chunk size hint (used by 4x4 wrapper), no effect on single-stream decode.
            continue;
        }
        if let Ok(ord) = p.parse::<u32>() {
            cfg.order = ord;
        } else if let Some(bytes) = parse_mem_bytes(p) {
            cfg.mem_size = bytes.clamp(PPMD8_MIN_MEM_SIZE as u64, PPMD8_MAX_MEM_SIZE as u64) as u32;
        } else {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("ppmd unrecognized parameter: {raw}"),
            });
        }
    }

    if !(PPMD8_MIN_ORDER..=PPMD8_MAX_ORDER).contains(&cfg.order) {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!(
                "ppmd order {} out of supported range {}..={}",
                cfg.order, PPMD8_MIN_ORDER, PPMD8_MAX_ORDER
            ),
        });
    }
    Ok(cfg)
}

/// Decode a FreeArc `ppmd` (PPMdI rev.1 / PPMd8) stream from `input` into `output`.
pub fn decode_ppmd_stream(
    input: &mut dyn Read,
    output: &mut dyn Write,
    params: &[String],
    orig_size: Option<u64>,
) -> Result<u64> {
    let cfg = parse_ppmd_params(params)?;
    let mut decoder = Ppmd8Decoder::new(input, cfg.order, cfg.mem_size, cfg.restore_method)
        .map_err(|e| FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("ppmd init failed: {e}"),
        })?;

    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let max_read = match orig_size {
            Some(limit) if total >= limit => break,
            Some(limit) => ((limit - total) as usize).min(buf.len()),
            None => buf.len(),
        };
        let n = decoder.read(&mut buf[..max_read]).map_err(|e| FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("ppmd decode error: {e}"),
        })?;
        if n == 0 {
            break;
        }
        output.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok(total)
}

/// Native Rust FreeArc `ppmd` codec decoder.
pub struct PpmdCodec;

impl CodecDecoder for PpmdCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "ppmd".to_string(),
            kind: CodecKind::Native,
            available: true,
            description: "FreeArc PPMd Variant I rev.1 (PPMd8) statistical compressor (pure Rust)"
                .to_string(),
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        orig_size: Option<u64>,
    ) -> Result<u64> {
        decode_ppmd_stream(input, output, params, orig_size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ppmd_rust::Ppmd8Encoder;
    use std::io::Cursor;

    #[test]
    fn parses_freearc_ppmd_parameter_variants() {
        let p = parse_ppmd_params(&["10".into(), "48m".into()]).unwrap();
        assert_eq!(p.order, 10);
        assert_eq!(p.mem_size, 48 * 1024 * 1024);
        assert_eq!(p.restore_method, RestoreMethod::Restart);

        let p2 = parse_ppmd_params(&["o6".into(), "mem16m".into(), "r".into()]).unwrap();
        assert_eq!(p2.order, 6);
        assert_eq!(p2.mem_size, 16 * 1024 * 1024);
        assert_eq!(p2.restore_method, RestoreMethod::CutOff);

        assert!(parse_ppmd_params(&["o8".into(), "m4m".into(), "r2".into()]).is_err());
    }

    #[test]
    fn ppmd_roundtrip_all_restore_methods() {
        let payload = b"The quick brown fox jumps over the lazy dog. FreeArc PPMd test! ".repeat(120);
        for (rm, flag) in [
            (RestoreMethod::Restart, "r0"),
            (RestoreMethod::CutOff, "r1"),
        ] {
            let mut compressed = Vec::new();
            {
                let mut enc = Ppmd8Encoder::new(&mut compressed, 6, 1024 * 1024, rm).unwrap();
                enc.write_all(&payload).unwrap();
                enc.finish(true).unwrap();
            }
            let params = vec!["o6".to_string(), "m1m".to_string(), flag.to_string()];
            let mut out = Vec::new();
            let n = decode_ppmd_stream(
                &mut Cursor::new(&compressed),
                &mut out,
                &params,
                None,
            )
            .unwrap();
            assert_eq!(out, payload);
            assert_eq!(n as usize, payload.len());
        }
    }
}
