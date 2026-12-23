//! Streams of the media recompressors `atrac9`, `fmp4` and `msc`.
//!
//! The fixtures are synthetic: `fixtures/atrac9` holds random but valid superframes of every
//! channel layout, `fixtures/fmp4` short encodes of a test pattern. The original decoders
//! unpack them to the same data, whose size and CRC-32 are listed here.

use std::path::PathBuf;

use farc_core::{CodecRegistry, Result};

const ATRAC9: [(&str, usize, u32); 6] = [
    ("mono", 4052, 0x61D8_AB1A),
    ("dual_mono", 4052, 0xDDE9_E6F6),
    ("stereo", 4052, 0xC9E1_7E97),
    ("surround51", 4007, 0x64A8_AE4B),
    ("surround71", 2678, 0x5A02_C7A0),
    ("quad", 3178, 0x70B7_365B),
];

/// Main profile with two slices per picture, High with 8x8 transforms, and monochrome.
const FMP4: [(&str, usize, u32); 3] = [
    ("main", 11379, 0xDB6E_3EF0),
    ("high", 23324, 0x0EF4_F890),
    ("gray", 8980, 0x53C5_6B6F),
];

/// Sine and noise as TAK files, named after sample rate and channel count. Between them they use
/// every kind of channel decorrelation and 8, 16 and 24-bit samples.
const TAK: [(&str, usize, u32); 5] = [
    ("8000_2", 9600, 0x538D_1F34),
    ("11025_1", 13230, 0x7C77_0B76),
    ("44100_2", 26460, 0xD9BF_E577),
    ("48000_6", 57600, 0x048B_AE51),
    ("96000_2", 57600, 0xDF6F_8328),
];

fn fixture(name: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    std::fs::read(dir.join(name)).unwrap()
}

fn decode(codec: &str, mut data: &[u8]) -> Result<Vec<u8>> {
    let registry = CodecRegistry::with_builtins();
    let mut out = Vec::new();
    let written = registry
        .get(codec)
        .unwrap()
        .decode(&mut data, &mut out, &[], None)?;
    assert_eq!(written, out.len() as u64);
    Ok(out)
}

#[test]
fn atrac9_matches_the_original() {
    for (name, size, crc) in ATRAC9 {
        let out = decode("atrac9", &fixture(&format!("atrac9/{name}.a9"))).unwrap();
        assert_eq!((out.len(), crc32fast::hash(&out)), (size, crc), "{name}");
    }
}

#[test]
fn fmp4_matches_the_original() {
    for (name, size, crc) in FMP4 {
        let out = decode("fmp4", &fixture(&format!("fmp4/{name}.fmp4"))).unwrap();
        assert_eq!((out.len(), crc32fast::hash(&out)), (size, crc), "{name}");
    }
}

/// Damage may go unnoticed where the format has no checksums, but must never cause a panic.
#[test]
fn damaged_streams_do_not_panic() {
    for (name, ..) in ATRAC9 {
        let data = fixture(&format!("atrac9/{name}.a9"));
        for at in (0..data.len()).step_by(data.len() / 150) {
            for flip in [0x01, 0x80, 0xFF] {
                let mut bad = data.clone();
                bad[at] ^= flip;
                let _ = decode("atrac9", &bad);
            }
            assert!(decode("atrac9", &data[..at]).is_err());
        }
    }
    for (name, _, crc) in FMP4 {
        let data = fixture(&format!("fmp4/{name}.fmp4"));
        // One packed record: signature, type, two sizes and two checksums, then the data.
        const START: usize = 8 + 25;
        let size = u64::from_le_bytes(data[17..25].try_into().unwrap()) as usize;
        for at in (START..START + size).step_by(size / 150) {
            for flip in [0x01, 0x80, 0xFF] {
                let mut bad = data.clone();
                bad[at] ^= flip;
                let sum = crc32fast::hash(&bad[START..START + size]);
                bad[START - 4..START].copy_from_slice(&sum.to_le_bytes());
                // Some bits do not matter; everything else fails the checksum of the output.
                if let Ok(out) = decode("fmp4", &bad) {
                    assert_eq!(crc32fast::hash(&out), crc, "{name} {at}");
                }
            }
            assert!(decode("fmp4", &data[..at]).is_err());
        }
    }
}

fn packet(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0x30 | kind];
    packet.extend_from_slice(&(data.len() as u32).to_le_bytes());
    packet.extend_from_slice(data);
    packet
}

/// An `msc` container with nothing but the given audio.
fn msc_audio(tak: &[u8]) -> Vec<u8> {
    [&b"MSC \x01\0\0\0"[..], &packet(6, &[&[0], tak].concat())].concat()
}

#[test]
fn tak_audio_matches_the_source() {
    for (name, size, crc) in TAK {
        let tak = fixture(&format!("tak/{name}.tak"));
        let out = decode("msc", &msc_audio(&tak)).unwrap();
        assert_eq!((out.len(), crc32fast::hash(&out)), (size, crc), "{name}");
    }
}

#[test]
fn msc_restores_the_surroundings_of_audio() {
    let tak = fixture("tak/44100_2.tak");
    let pcm = decode("msc", &msc_audio(&tak)).unwrap();

    let mut stream = b"MSC \x01\0\0\0".to_vec();
    stream.extend(packet(0, b"copied"));
    // Samples at an odd position: one byte goes in front of them and one after them.
    stream.extend(packet(6, &[&[0x10, b'<', b'>'][..], &tak].concat()));
    let header = b"\0\0\0\0size\0\0\0\0fmt data";
    let wav = [&[0, header.len() as u8, 0][..], header, &tak].concat();
    stream.extend(packet(3, &wav));

    let expected = [&b"copied<"[..], &pcm, b">RIFFsizeWAVEfmt data", &pcm].concat();
    assert!(decode("msc", &stream).unwrap() == expected);

    for at in (8..stream.len()).step_by(stream.len() / 200) {
        let mut bad = stream.clone();
        bad[at] ^= 0x41;
        let _ = decode("msc", &bad);
    }
}

#[test]
fn unsupported_variants_are_reported() {
    let unsupported = |codec: &str, data: &[u8]| {
        let error = decode(codec, data).unwrap_err();
        assert!(
            matches!(error, farc_core::FarcError::UnsupportedCodec(_)),
            "{error}"
        );
    };
    unsupported("atrac9", b"A9SOL11!\xFF\0\0\0\0\0\0\0");
    // OptimFROG audio and a packed texture.
    let msc = |packet: Vec<u8>| [&b"MSC \x01\0\0\0"[..], &packet].concat();
    unsupported("msc", &msc(packet(6, &[1, 0, 0])));
    unsupported("msc", &msc(packet(1, &[0; 16])));
}
