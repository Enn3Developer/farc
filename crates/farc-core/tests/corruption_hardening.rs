//! Adversarial fuzzing & corruption hardening tests for all parsers and native codecs.
//!
//! Feeds deterministic pseudo-random, truncated, bit-flipped, and header-spoofed inputs
//! to every parser and decoder in `farc-core`, verifying that malformed inputs NEVER
//! panic or trigger unbounded allocations.

use std::io::Cursor;

use farc_core::codecs::{SREP_SIGNATURE, SrepCodec, XTOOL_MAGIC};
use farc_core::{
    ARC_MAGIC, CodecDecoder, CodecRegistry, MethodChain, open_archive, open_archive_from_tail,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
    fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut v = vec![0u8; len];
        self.fill(&mut v);
        v
    }
}

/// Sink writer that caps output at `max_bytes` to avoid huge outputs from degenerate inputs.
struct CappedWriter {
    written: usize,
    max_bytes: usize,
}

impl CappedWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            written: 0,
            max_bytes,
        }
    }
}

impl std::io::Write for CappedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written >= self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "capped output",
            ));
        }
        let take = buf.len().min(self.max_bytes - self.written);
        self.written += take;
        Ok(take)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn archive_parser_survives_random_and_spoofed_inputs() {
    let mut rng = Rng::new(0xFA8C_0001_2026_1209);
    let registry = CodecRegistry::with_builtins();

    for len in [0usize, 1, 4, 15, 16, 32, 64, 256, 1024] {
        for _ in 0..8 {
            let mut data = rng.vec(len);
            let _ = open_archive(&mut Cursor::new(&data), &registry);
            let _ = open_archive_from_tail(&data, data.len() as u64, &registry);

            // Inject ARC_MAGIC near EOF to exercise footer descriptor parsing
            if data.len() >= 16 {
                let pos = data.len() - 16;
                data[pos..pos + 4].copy_from_slice(&ARC_MAGIC);
                let _ = open_archive(&mut Cursor::new(&data), &registry);
                let _ = open_archive_from_tail(&data, data.len() as u64, &registry);
            }
        }
    }
}

#[test]
fn method_chain_parser_survives_fuzz_strings() {
    let mut rng = Rng::new(0xFA8C_0002_CAFE_BABE);
    let edge_cases = [
        "",
        "+",
        "+++",
        ":",
        "a:",
        ":b",
        "4x4:b128mb:",
        "srep:m3f+lolz:dtb1:mc1023",
        "a+b+c+d+e+f+g+h+i+j",
        "\0\0\0",
    ];
    for s in edge_cases {
        let _ = MethodChain::parse(s);
    }
    for _ in 0..200 {
        let len = (rng.next_u64() % 64) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| 32 + (rng.next_u64() % 95) as u8).collect();
        let s = String::from_utf8_lossy(&bytes);
        let _ = MethodChain::parse(&s);
    }
}

#[test]
fn srep_codec_survives_corrupt_and_adversarial_headers() {
    let mut rng = Rng::new(0xFA8C_0003_5245_5000);
    let codec = SrepCodec::with_ram_limit_bytes(Some(64 * 1024));

    for version in 0u32..=6 {
        for _ in 0..16 {
            let body_len = (rng.next_u64() % 256) as usize;
            let mut data = Vec::with_capacity(16 + body_len);
            data.extend_from_slice(&0x2605_1972u32.to_le_bytes());
            data.extend_from_slice(&SREP_SIGNATURE.to_le_bytes());
            let flags = version | (((rng.next_u64() % 8) as u32) << 8);
            data.extend_from_slice(&flags.to_le_bytes());
            data.extend_from_slice(&16u32.to_le_bytes());
            data.extend_from_slice(&rng.vec(body_len));
            let mut out = CappedWriter::new(64 * 1024);
            let _ = codec.decode(&mut Cursor::new(&data), &mut out, &[], None);
        }
    }

    // Adversarial: huge orig_size / data_size / stat_size in block header must NOT OOM
    let mut evil = Vec::new();
    evil.extend_from_slice(&0x2605_1972u32.to_le_bytes());
    evil.extend_from_slice(&SREP_SIGNATURE.to_le_bytes());
    evil.extend_from_slice(&(3u32 | (1u32 << 8) | (0xF0u32 << 24)).to_le_bytes());
    evil.extend_from_slice(&16u32.to_le_bytes());
    // Block header with 0xFFFF_FFFF sizes and no following data
    evil.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    evil.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    evil.extend_from_slice(&0xFFFF_FFFCu32.to_le_bytes());
    let mut out = CappedWriter::new(64 * 1024);
    assert!(codec.decode(&mut Cursor::new(&evil), &mut out, &[], None).is_err());
}

#[test]
fn lolz_rz_xtool_xt09_survive_random_and_magic_prefixed_inputs() {
    let mut rng = Rng::new(0xFA8C_0004_D3C0_DE00);
    let reg = CodecRegistry::with_builtins();
    let lolz = reg.get("lolz").unwrap();
    let rz = reg.get("rz").unwrap();
    let xtool = reg.get("xtool").unwrap();
    let xt09 = reg.get("xt").unwrap();
    let f4 = reg.get("4x4").unwrap();
    let dispack = reg.get("dispack070").unwrap();
    let exe = reg.get("exe").unwrap();
    let delta = reg.get("delta").unwrap();
    let lzma = reg.get("lzma").unwrap();
    let rep = reg.get("rep").unwrap();
    let mm = reg.get("mm").unwrap();
    let ppmd = reg.get("ppmd").unwrap();
    let tor = reg.get("tor").unwrap();

    for i in 0..48 {
        let len = (rng.next_u64() % 256) as usize;
        let data = rng.vec(len);

        let _ = lolz.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = rz.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = xt09.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = f4.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = dispack.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = exe.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = delta.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = lzma.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = rep.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = mm.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        let _ = ppmd.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &["o6".into(), "m1m".into()], Some(1024));
        let _ = tor.decode(&mut Cursor::new(&data), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        for method in 1u8..=4u8 {
            let mut tbuf = Vec::with_capacity(6 + len);
            tbuf.push(method);
            tbuf.push(3);
            tbuf.extend_from_slice(&4096u32.to_le_bytes());
            tbuf.extend_from_slice(&data);
            let _ = tor.decode(&mut Cursor::new(&tbuf), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        }

        // XTL0 magic-prefixed fuzz input for XTool
        let mut xtl = Vec::with_capacity(4 + len);
        xtl.extend_from_slice(&XTOOL_MAGIC);
        xtl.extend_from_slice(&data);
        let _ = xtool.decode(&mut Cursor::new(&xtl), &mut CappedWriter::new(64 * 1024), &[], Some(1024));

        // Magic-prefixed RZ header fuzz
        if i % 4 == 0 {
            let mut rzd = Vec::with_capacity(16 + len);
            rzd.extend_from_slice(&(len as u32).to_le_bytes());
            rzd.extend_from_slice(&data);
            let _ = rz.decode(&mut Cursor::new(&rzd), &mut CappedWriter::new(64 * 1024), &[], Some(1024));
        }
    }
}
