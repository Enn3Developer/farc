//! Ogg Vorbis → FMOD `FSB5` sample bank, bit-exact with the `ogg → fsb` converter shipped in
//! FitGirl installers (a libvorbis-based x64 console tool, `tool <in.ogg> <out.fsb>`).
//!
//! The tool accepts a concatenation of chained Ogg Vorbis streams and always emits **one**
//! FSB5 bank holding **one** Vorbis sample:
//!
//! - 60-byte header: `"FSB5"`, version `1`, `numSamples = 1`, sample-header size, name-table
//!   size `0`, data size, mode `15` (Vorbis), `1`, then 28 zero bytes.
//! - Sample header: `u64` mode bits (`hasChunks`, frequency index, `channels - 1`, data offset
//!   `0`, sample count = the largest final granule position of any stream), then a single
//!   `VORBISDATA` chunk (type 11): `crc32(setup header)`, the seek-table byte size, and one
//!   `(granule, data offset)` pair per Ogg page on which at least one audio packet completes
//!   (granule = that page's granule position, offset = start of the last audio packet
//!   completed on it). Zero-padded so the data starts on a 32-byte boundary.
//! - Data: every audio packet (all streams, header packets skipped) as `u16` length +
//!   payload, zero-padded to a multiple of 32 bytes.
//!
//! The converter keeps one global state, so the stream parameters and the setup-header CRC
//! are those of the **last** stream, while seek entries and packets accumulate across all
//! streams (granules restart per stream).

use crate::crc::{CRC32_POLY_IEEE, Crc32Hasher};
use crate::error::{FarcError, Result};

const FSB5_HEADER_LEN: usize = 60;
const CHUNK_VORBISDATA: u32 = 11;

fn corrupt(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("ogg→fsb5: {}", reason.into()),
    }
}

fn frequency_index(rate: u32) -> Option<u64> {
    Some(match rate {
        8000 => 1,
        11000 => 2,
        11025 => 3,
        16000 => 4,
        22050 => 5,
        24000 => 6,
        32000 => 7,
        44100 => 8,
        48000 => 9,
        96000 => 10,
        _ => return None,
    })
}

/// Returns `true` if `data` looks like the start of an Ogg bitstream.
pub fn looks_like_ogg(data: &[u8]) -> bool {
    data.starts_with(b"OggS")
}

/// Convert a concatenation of chained Ogg Vorbis streams into the converter's FSB5 bank.
pub fn ogg_to_fsb5(ogg: &[u8]) -> Result<Vec<u8>> {
    let mut data: Vec<u8> = Vec::with_capacity(ogg.len());
    let mut seek: Vec<u8> = Vec::new();
    let mut packet: Vec<u8> = Vec::new();
    let mut packet_index = 0usize;
    let mut stream_last_granule = 0u64;
    let mut max_last_granule = 0u64;
    let mut id_header: Option<Vec<u8>> = None;
    let mut setup_header: Option<Vec<u8>> = None;
    let mut streams = 0usize;

    let mut pos = 0usize;
    while pos < ogg.len() {
        let hdr = ogg
            .get(pos..pos + 27)
            .ok_or_else(|| corrupt(format!("truncated page header at {pos}")))?;
        if &hdr[0..4] != b"OggS" {
            return Err(corrupt(format!("missing OggS capture pattern at {pos}")));
        }
        let header_type = hdr[5];
        let granule = u64::from_le_bytes(hdr[6..14].try_into().unwrap());
        let segments = hdr[26] as usize;
        let lacing = ogg
            .get(pos + 27..pos + 27 + segments)
            .ok_or_else(|| corrupt(format!("truncated lacing table at {pos}")))?;
        let mut body = pos + 27 + segments;

        if header_type & 2 != 0 {
            if streams > 0 {
                max_last_granule = max_last_granule.max(stream_last_granule);
            }
            streams += 1;
            packet_index = 0;
            packet.clear();
        }

        let mut last_start: Option<usize> = None;
        for &lace in lacing {
            let seg = ogg
                .get(body..body + lace as usize)
                .ok_or_else(|| corrupt(format!("truncated page body at {pos}")))?;
            packet.extend_from_slice(seg);
            body += lace as usize;
            if lace < 255 {
                match packet_index {
                    0 => id_header = Some(packet.clone()),
                    1 => {}
                    2 => setup_header = Some(packet.clone()),
                    _ => {
                        let len = u16::try_from(packet.len())
                            .map_err(|_| corrupt(format!("packet of {} bytes", packet.len())))?;
                        last_start = Some(data.len());
                        data.extend_from_slice(&len.to_le_bytes());
                        data.extend_from_slice(&packet);
                    }
                }
                packet_index += 1;
                packet.clear();
            }
        }
        if let Some(offset) = last_start {
            let offset = u32::try_from(offset).map_err(|_| corrupt("data larger than 4 GiB"))?;
            seek.extend_from_slice(&(granule as u32).to_le_bytes());
            seek.extend_from_slice(&offset.to_le_bytes());
        }
        stream_last_granule = granule;
        pos = body;
    }
    max_last_granule = max_last_granule.max(stream_last_granule);

    let id = id_header.ok_or_else(|| corrupt("no Vorbis identification header"))?;
    let setup = setup_header.ok_or_else(|| corrupt("no Vorbis setup header"))?;
    if id.len() < 16 || id[0] != 1 || &id[1..7] != b"vorbis" {
        return Err(corrupt("first packet is not a Vorbis identification header"));
    }
    let channels = id[11] as u64;
    let rate = u32::from_le_bytes(id[12..16].try_into().unwrap());
    if !(1..=2).contains(&channels) {
        return Err(corrupt(format!("{channels} channels not supported")));
    }
    let freq = frequency_index(rate).ok_or_else(|| corrupt(format!("sample rate {rate}")))?;
    if max_last_granule >= 1 << 30 {
        return Err(corrupt("sample count exceeds 30 bits"));
    }

    let setup_crc = Crc32Hasher::from_poly(CRC32_POLY_IEEE).hash(&setup);
    let mut chunk = Vec::with_capacity(8 + seek.len());
    chunk.extend_from_slice(&setup_crc.to_le_bytes());
    chunk.extend_from_slice(&(seek.len() as u32).to_le_bytes());
    chunk.extend_from_slice(&seek);
    if chunk.len() >= 1 << 24 {
        return Err(corrupt("seek table too large"));
    }

    let mode = 1 | (freq << 1) | ((channels - 1) << 5) | (max_last_granule << 34);
    let mut sample_header = Vec::with_capacity(12 + chunk.len() + 32);
    sample_header.extend_from_slice(&mode.to_le_bytes());
    sample_header.extend_from_slice(&(((chunk.len() as u32) << 1) | (CHUNK_VORBISDATA << 25)).to_le_bytes());
    sample_header.extend_from_slice(&chunk);
    while !(FSB5_HEADER_LEN + sample_header.len()).is_multiple_of(32) {
        sample_header.push(0);
    }
    while !data.len().is_multiple_of(32) {
        data.push(0);
    }
    let data_len = u32::try_from(data.len()).map_err(|_| corrupt("data larger than 4 GiB"))?;

    let mut out = Vec::with_capacity(FSB5_HEADER_LEN + sample_header.len() + data.len());
    out.extend_from_slice(b"FSB5");
    for v in [1u32, 1, sample_header.len() as u32, 0, data_len, 15, 1] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&[0u8; 28]);
    out.extend_from_slice(&sample_header);
    out.extend_from_slice(&data);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(header_type: u8, granule: u64, packets: &[&[u8]], continued_last: bool) -> Vec<u8> {
        let mut lacing = Vec::new();
        let mut body = Vec::new();
        for (i, p) in packets.iter().enumerate() {
            let mut n = p.len();
            while n >= 255 {
                lacing.push(255);
                n -= 255;
            }
            if !(continued_last && i + 1 == packets.len()) {
                lacing.push(n as u8);
            }
            body.extend_from_slice(p);
        }
        let mut out = b"OggS".to_vec();
        out.push(0);
        out.push(header_type);
        out.extend_from_slice(&granule.to_le_bytes());
        out.extend_from_slice(&[0u8; 12]);
        out.push(lacing.len() as u8);
        out.extend_from_slice(&lacing);
        out.extend_from_slice(&body);
        out
    }

    fn id_header(rate: u32, channels: u8) -> Vec<u8> {
        let mut id = vec![1];
        id.extend_from_slice(b"vorbis");
        id.extend_from_slice(&[0, 0, 0, 0, channels]);
        id.extend_from_slice(&rate.to_le_bytes());
        id.extend_from_slice(&[0u8; 14]);
        id
    }

    #[test]
    fn builds_bank_with_seek_table_and_padding() {
        let id = id_header(44100, 2);
        let mut ogg = page(2, 0, &[&id], false);
        ogg.extend(page(0, 0, &[b"\x03vorbis-comment", b"\x05vorbis-setup"], false));
        ogg.extend(page(0, 100, &[&[7u8; 10], &[8u8; 300]], false));
        ogg.extend(page(4, 150, &[&[9u8; 5]], false));
        let fsb = ogg_to_fsb5(&ogg).unwrap();
        assert_eq!(&fsb[0..4], b"FSB5");
        assert_eq!(fsb.len() % 32, 0);
        let sh_len = u32::from_le_bytes(fsb[12..16].try_into().unwrap()) as usize;
        assert_eq!((60 + sh_len) % 32, 0);
        let mode = u64::from_le_bytes(fsb[60..68].try_into().unwrap());
        assert_eq!(mode >> 34, 150);
        assert_eq!((mode >> 1) & 15, 8);
        // Seek pairs: (100, offset of the 300-byte packet = 12), (150, 314).
        let pairs: Vec<u32> = fsb[80..96]
            .chunks(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(pairs, vec![100, 12, 150, 314]);
        let data = &fsb[60 + sh_len..];
        assert_eq!(&data[0..2], &10u16.to_le_bytes());
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(ogg_to_fsb5(b"OggS").is_err());
        assert!(ogg_to_fsb5(b"not an ogg stream at all, definitely").is_err());
        let mut truncated = page(2, 0, &[&id_header(44100, 2)], false);
        truncated.truncate(truncated.len() - 3);
        assert!(ogg_to_fsb5(&truncated).is_err());
    }
}
