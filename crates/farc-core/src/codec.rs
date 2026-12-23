use std::collections::BTreeMap;
use std::io::{BufReader, Cursor, Read, Write};
use std::sync::{Arc, RwLock};

use lzma_rs::decompress::{Options, UnpackedSize};
use serde::{Deserialize, Serialize};

use crate::codecs::{Atrac9Codec, Bzip3Codec, TorCodec, PpmdCodec, MmCodec, RepCodec,
    DeltaCodec, DisPackCodec, ExeCodec, Fmp4Codec, FourByFourCodec, LolzCodec, RzCodec, SrepCodec,
    MpzCodec, MscCodec, OggreCodec, PrecompCodec, XToolCodec, Xt09Codec,
};
use crate::codecs::oodle::{DOODLE_NAMES, DoodleCodec};
use crate::error::{FarcError, Result};
use crate::method::MethodChain;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecKind {
    Native,
    ExternalCls,
    ExternalProcess,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecInfo {
    pub name: String,
    pub kind: CodecKind,
    pub description: String,
    pub available: bool,
}

/// Streaming decoder interface implemented by both native Rust codecs and CLS/external bridges.
pub trait CodecDecoder: Send + Sync {
    fn info(&self) -> CodecInfo;

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        orig_size: Option<u64>,
    ) -> Result<u64>;
}

/// Built-in uncompressed pass-through (`storing`) codec using a 256 KiB buffer.
pub struct StoringCodec;

impl CodecDecoder for StoringCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "storing".to_string(),
            kind: CodecKind::Native,
            description: "Uncompressed pass-through stream copy".to_string(),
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
        let mut buf = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let n = input.read(&mut buf)?;
            if n == 0 {
                break;
            }
            output.write_all(&buf[..n])?;
            total += n as u64;
        }
        Ok(total)
    }
}

/// Built-in pure-Rust FreeArc LZMA1 decoder (`lzma:...`).
///
/// FreeArc stores raw LZMA1 streams without the standard 5-byte props + 8-byte size header;
/// properties (`lc`, `lp`, `pb`, `d`) are carried in the method chain string.
pub struct LzmaCodec;

fn parse_size_arg(raw: &str) -> Option<u32> {
    let lower = raw.to_ascii_lowercase();
    let (num_str, shift) = if let Some(s) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
        (s, 30u32)
    } else if let Some(s) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
        (s, 20u32)
    } else if let Some(s) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
        (s, 10u32)
    } else if let Some(s) = lower.strip_suffix('b') {
        (s, 0u32)
    } else {
        (lower.as_str(), 0u32)
    };

    let base: u64 = num_str.parse().ok()?;
    let bytes = base.checked_shl(shift)?;
    u32::try_from(bytes).ok()
}

impl CodecDecoder for LzmaCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "lzma".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust LZMA1 decoder (FreeArc raw stream)".to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        orig_size: Option<u64>,
    ) -> Result<u64> {
        let mut lc: u8 = 3;
        let mut lp: u8 = 0;
        let mut pb: u8 = 2;
        let mut dict_size: u32 = 8 * 1024 * 1024;

        for param in params {
            let p = param.to_ascii_lowercase();
            if let Some(rest) = p.strip_prefix("lc") {
                if let Ok(v) = rest.parse::<u8>() {
                    lc = v;
                }
            } else if let Some(rest) = p.strip_prefix("lp") {
                if let Ok(v) = rest.parse::<u8>() {
                    lp = v;
                }
            } else if let Some(rest) = p.strip_prefix("pb") {
                if let Ok(v) = rest.parse::<u8>() {
                    pb = v;
                }
            } else if let Some(rest) = p.strip_prefix('d') {
                if let Some(sz) = parse_size_arg(rest) {
                    dict_size = sz;
                }
            }
        }

        let prop_byte = (pb * 5 + lp) * 9 + lc;
        let mut header = [0u8; 5];
        header[0] = prop_byte;
        header[1..5].copy_from_slice(&dict_size.to_le_bytes());

        let chained = Cursor::new(header).chain(input);
        let mut buf_reader = BufReader::with_capacity(64 * 1024, chained);

        let options = Options {
            unpacked_size: UnpackedSize::UseProvided(orig_size),
            memlimit: None,
            allow_incomplete: false,
        };

        let mut counting = CountingWriter {
            inner: output,
            written: 0,
        };

        lzma_rs::lzma_decompress_with_options(&mut buf_reader, &mut counting, &options)
            .map_err(|e| FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("LZMA decompression failed: {e}"),
            })?;

        Ok(counting.written)
    }
}

struct CountingWriter<'a> {
    inner: &'a mut dyn Write,
    written: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Registry of available codecs (native + external CLS/process plugins).
#[derive(Clone, Default)]
pub struct CodecRegistry {
    codecs: Arc<RwLock<BTreeMap<String, Arc<dyn CodecDecoder>>>>,
}

impl CodecRegistry {
    pub fn with_builtins() -> Self {
        let mut registry = Self::default();
        registry.register(Arc::new(StoringCodec));
        registry.register(Arc::new(LzmaCodec));
        registry.register(Arc::new(DeltaCodec));
        let dispack = Arc::new(DisPackCodec);
        registry.register(dispack.clone());
        registry.register_alias("dispack", dispack);
        let exe = Arc::new(ExeCodec);
        registry.register(exe.clone());
        registry.register_alias("bcj", exe);
        registry.register(Arc::new(SrepCodec::new()));
        registry.register(Arc::new(RepCodec));
        registry.register(Arc::new(MmCodec));
        registry.register(Arc::new(PpmdCodec));
        let tor = Arc::new(TorCodec);
        registry.register(tor.clone());
        registry.register_alias("tornado", tor);
        let bz3 = Arc::new(Bzip3Codec);
        registry.register(bz3.clone());
        registry.register_alias("bz3s", bz3);
        let rz = Arc::new(RzCodec);
        registry.register(rz.clone());
        registry.register_alias("rzs", rz.clone());
        registry.register_alias("rzw", rz.clone());
        registry.register_alias("rzwb", rz);
        let precomp = Arc::new(PrecompCodec);
        registry.register(precomp.clone());
        registry.register_alias("pref", precomp);
        let oggre = Arc::new(OggreCodec);
        registry.register(oggre.clone());
        registry.register_alias("mpzz", oggre);
        registry.register(Arc::new(MpzCodec));
        registry.register(Arc::new(MscCodec));
        registry.register(Arc::new(Fmp4Codec));
        registry.register(Arc::new(Atrac9Codec));
        registry.register(Arc::new(Xt09Codec));
        for (compressor, names) in DOODLE_NAMES {
            let codec = Arc::new(DoodleCodec::new(compressor));
            for name in names {
                registry.register_alias(name, codec.clone());
            }
        }
        let xtool = Arc::new(XToolCodec);
        registry.register(xtool.clone());
        for alias in [
            "xtl", "xt2", "xt2p", "xt2png", "xt2z", "xt2lz4", "xt2zstd",
            "xt3", "xt3p", "xt3png", "xt3zp", "xt3azp", "xt3lz4", "xt3zstd",
        ] {
            registry.register_alias(alias, xtool.clone());
        }
        let lolz = Arc::new(LolzCodec::new());
        registry.register(lolz.clone());
        for alias in ["magic2", "magic2l"] {
            registry.register_alias(alias, lolz.clone());
        }
        let weak_map = Arc::downgrade(&registry.codecs);
        registry.register(Arc::new(FourByFourCodec::new(weak_map)));
        registry
    }

    pub fn from_weak(codecs: Arc<RwLock<BTreeMap<String, Arc<dyn CodecDecoder>>>>) -> Self {
        Self { codecs }
    }

    pub fn register(&mut self, codec: Arc<dyn CodecDecoder>) {
        let info = codec.info();
        self.codecs
            .write()
            .unwrap()
            .insert(info.name.to_lowercase(), codec);
    }

    pub fn register_alias(&mut self, alias: &str, codec: Arc<dyn CodecDecoder>) {
        self.codecs
            .write()
            .unwrap()
            .insert(alias.to_lowercase(), codec);
    }

    pub fn get(&self, name: &str) -> Result<Arc<dyn CodecDecoder>> {
        let lower = name.to_lowercase();
        let map = self.codecs.read().unwrap();
        if let Some(codec) = map.get(&lower) {
            return Ok(codec.clone());
        }
        // Repacks routinely name XTool arc.ini profiles after their flags
        // (e.g. `xt2png`, `xt2lz4`, `xt3png`, `xtool_zlib`). Route any
        // `xt2*` / `xt3*` / `xtl*` / `xtool*` name to the registered XTool
        // decoder unless explicitly overridden in the registry.
        if lower.starts_with("xt2")
            || lower.starts_with("xt3")
            || lower.starts_with("xtl")
            || lower.starts_with("xtool")
        {
            if let Some(xtool) = map.get("xtool") {
                return Ok(xtool.clone());
            }
        }
        Err(FarcError::UnsupportedCodec(name.to_string()))
    }

    pub fn list(&self) -> Vec<CodecInfo> {
        self.codecs
            .read()
            .unwrap()
            .values()
            .map(|c| c.info())
            .collect()
    }

    /// Decompress an in-memory block through a full FreeArc `MethodChain`
    /// (e.g. control blocks like `FOOTER_BLOCK` and `DIR_BLOCK`).
    pub fn decode_block(
        &self,
        chain: &MethodChain,
        compressed: &[u8],
        orig_size: u64,
    ) -> Result<Vec<u8>> {
        let mut current = compressed.to_vec();
        let stage_count = chain.stages.len();

        for (idx, stage) in chain.decompression_order().enumerate() {
            let decoder = self.get(&stage.name)?;
            let is_last = idx + 1 == stage_count;
            let expected_size = if is_last { Some(orig_size) } else { None };

            let mut input = Cursor::new(current.as_slice());
            let mut output = Vec::with_capacity(expected_size.unwrap_or(0) as usize);
            decoder.decode(&mut input, &mut output, &stage.params, expected_size)?;
            current = output;
        }

        Ok(current)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn storing_codec_roundtrip() {
        let registry = CodecRegistry::with_builtins();
        let codec = registry.get("storing").unwrap();
        let payload = b"blazingly fast freearc unpacking!";
        let mut input = Cursor::new(payload.as_slice());
        let mut output = Vec::new();

        let written = codec.decode(&mut input, &mut output, &[], None).unwrap();
        assert_eq!(written, payload.len() as u64);
        assert_eq!(output, payload);
    }

    #[test]
    fn parses_lzma_dict_sizes() {
        assert_eq!(parse_size_arg("1m"), Some(1024 * 1024));
        assert_eq!(parse_size_arg("64k"), Some(64 * 1024));
        assert_eq!(parse_size_arg("128mb"), Some(128 * 1024 * 1024));
        assert_eq!(parse_size_arg("4096"), Some(4096));
    }
}
