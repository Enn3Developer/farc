//! PJG -> JPEG decoder (packJPG 2.5k format, as stored by precomp 0.4.8 for JPG streams that
//! were not compressed with brunsli). Written from scratch for speed; bit-exact with the
//! original packJPG.
//!
//! # The PJG format
//!
//! A PJG file losslessly re-encodes a baseline or progressive Huffman JPEG. It starts with
//! the magic `"JS"`, an optional settings block (byte `0x00`, then four noise thresholds and
//! four segment counts, one per component) and the format version byte (25 = packJPG 2.5).
//! Everything after that is one arithmetic-coded stream:
//!
//! 1. **Header** – all JPEG marker segments except SOI/EOI and the entropy-coded scan data,
//!    as a byte string. Each byte is coded with an order-1 model (context = previous byte),
//!    terminated by an end symbol (256). Standard Huffman tables are replaced by a two-byte
//!    reference and 8-bit quantisation tables are delta coded (see [`header`]).
//! 2. **Padding bit** – the value of the fill bits at the end of scans / restart intervals.
//! 3. **Restart errors** (flag + byte string) – for each scan, the number of surplus RST
//!    markers that followed the scan data in the original file.
//! 4. **Per component**, in frame order, the quantised DCT coefficients (see [`planes`]):
//!    * the *scan order*: the 63 AC positions sorted by how often they are non-zero;
//!    * the *high counts*: per block, how many of the 49 coefficients with x >= 1 and y >= 1
//!      are non-zero (context: average of two neighbouring blocks' counts);
//!    * the *high coefficients*, one frequency at a time over the whole image, in scan order.
//!      Each value is coded as a bit length (context: bit length of the weighted average of
//!      the already decoded neighbours at the same frequency, and the remaining-count class),
//!      the bits below the leading one (context: count class and bit position) and a sign
//!      (context: signs of the left and upper neighbour). The remaining count tells when a
//!      block has no more non-zero coefficients;
//!    * the *edge counts*: non-zero coefficients in the first row and first column of each
//!      block (context: high count and how far the high coefficients reach in x resp. y);
//!    * the *edge coefficients* (first row / column), alternating between the two; they are
//!      predicted from the neighbouring block across the edge (Lakhani's 1-D DCT relation).
//!      The prediction's bit length and the remaining count are the context of the bit
//!      length; bits above the per-component *noise threshold* use the prediction's
//!      magnitude as context, the rest only count and bit position; the sign uses the
//!      prediction's sign;
//!    * the *DC residuals* against a prediction from the neighbouring blocks' pixel edges.
//!
//!    Every model's statistics are halved after each frequency.
//! 5. **Trailing data** (flag + byte string) – whatever followed EOI in the original file.
//!
//! The arithmetic coder and the models are described in [`arith`].
//!
//! # Decoding
//!
//! [`decompress`] runs the passes above, turns DC residuals into DC values and re-encodes the
//! scans described by the header with the original Huffman tables ([`jpeg`]), reading blocks
//! from the coefficient planes through a small tile cache and writing the final JPEG bytes
//! (stuffing, restart markers, surplus RSTs, trailing data) in one pass.
//!
//! Corrupt input never panics: every index is checked, arithmetic that packJPG lets wrap
//! wraps explicitly, byte strings and image sizes are capped, and decoding stops with an
//! error once more than 64 bytes past the end of the input have been consumed.

mod arith;
mod header;
mod jpeg;
mod planes;
mod tables;

use arith::{corrupt, flag, ArithDecoder, Res, SymbolModel};

/// PJG magic bytes.
const MAGIC: [u8; 2] = *b"JS";
/// Format version written by packJPG 2.5.
const VERSION: u8 = 25;
/// Byte strings (header, restart errors, trailing data) are capped at this size.
const MAX_BYTES: usize = 1 << 30;

/// Decodes a byte string: order-1 model over bytes plus an end symbol.
fn decode_bytes(dec: &mut ArithDecoder) -> Res<Vec<u8>> {
    let mut model = SymbolModel::new(257, 256);
    let mut out = Vec::new();
    let mut prev = 0usize;
    loop {
        let c = model.decode1(dec, prev, 256)?;
        if c == 256 {
            break;
        }
        out.push(c as u8);
        prev = c;
        if out.len() % 4096 == 0 && (out.len() > MAX_BYTES || dec.exhausted()) {
            return corrupt("corrupt byte string");
        }
    }
    if dec.exhausted() {
        return corrupt("unexpected end of compressed data");
    }
    Ok(out)
}

/// Decompresses a PJG stream (as stored in precomp's JPG records) to the original JPEG.
pub fn decompress(pjg: &[u8]) -> Result<Vec<u8>, String> {
    if pjg.len() < 2 || pjg[..2] != MAGIC {
        if pjg.len() >= 2 && pjg[0] == 0xFF && pjg[1] == 0xD8 {
            return corrupt("input is a JPG, not a PJG");
        }
        return corrupt("filetype of input stream is unknown");
    }
    let mut pos = 2;
    let mut settings = None;
    loop {
        let Some(&code) = pjg.get(pos) else { return corrupt("unexpected end of file") };
        pos += 1;
        match code {
            0x00 => {
                let Some(s) = pjg.get(pos..pos + 8) else { return corrupt("unexpected end of file") };
                let mut noise = [0u8; 4];
                let mut segments = [0u8; 4];
                noise.copy_from_slice(&s[..4]);
                segments.copy_from_slice(&s[4..]);
                settings = Some((segments, noise));
                pos += 8;
            }
            VERSION => break,
            c if c >= 0x14 => return Err(format!("packJPG: incompatible file, use packjpg v{}.{}", c / 10, c % 10)),
            _ => return corrupt("unknown header code, use newer version of packjpg"),
        }
    }

    let mut dec = ArithDecoder::new(&pjg[pos..]);
    let mut hdr = decode_bytes(&mut dec)?;
    let pad = flag(&mut dec);
    let restart_errors = if flag(&mut dec) == 1 { Some(decode_bytes(&mut dec)?) } else { None };

    header::restore(&mut hdr)?;
    let mut frame = header::parse_frame(&hdr, settings)?;

    let mut planes = Vec::with_capacity(frame.comps.len());
    for comp in &frame.comps {
        planes.push(planes::decode_component(&mut dec, comp)?);
    }
    let garbage = if flag(&mut dec) == 1 { decode_bytes(&mut dec)? } else { Vec::new() };
    if dec.exhausted() {
        return corrupt("unexpected end of compressed data");
    }

    for (comp, p) in frame.comps.iter().zip(planes.iter_mut()) {
        planes::reconstruct_dc(comp, p);
    }

    let coded = pjg.len() * 2;
    let mut out = Vec::new();
    if out.try_reserve(hdr.len() + garbage.len() + coded + 1024).is_err() {
        return corrupt("out of memory");
    }
    let mut writer = jpeg::Writer { frame: &mut frame, planes: &planes, pad, restart_errors: restart_errors.as_deref() };
    writer.write(&hdr, &garbage, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(decompress(b"").is_err());
        assert!(decompress(b"JS").is_err());
        assert!(decompress(&[0xFF, 0xD8, 0, 0]).is_err());
        assert!(decompress(b"JS\x19\x00\x00\x00").is_err());
        assert!(decompress(b"JS\x00\x01\x02").is_err());
    }
}

