use std::io::{Read, Write};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::Result;

const BUFFER_SIZE: usize = 256 * 1024;
const MASK_TO_ALLOWED_STATUS: [bool; 8] = [true, true, true, false, true, false, false, false];
const MASK_TO_BIT_NUMBER: [u8; 8] = [0, 1, 2, 2, 3, 3, 3, 3];

#[inline]
fn test_86_ms_byte(b: u8) -> bool {
    b == 0x00 || b == 0xFF
}

/// Core LZMA SDK / FreeArc BCJ x86 branch/call/jump filter (`Bra86.c` `x86_Convert`).
///
/// When `encoding == false`, reverses absolute-to-relative conversion on `0xE8` (CALL)
/// and `0xE9` (JMP) x86 instructions. Returns the number of bytes processed; up to 4
/// trailing bytes may be left unprocessed for the next chunk boundary.
pub fn x86_convert(data: &mut [u8], ip: u32, state: &mut u32, encoding: bool) -> usize {
    let size = data.len();
    if size < 5 {
        return 0;
    }

    let ip = ip.wrapping_add(5);
    let mut prev_mask = *state & 0x7;
    let mut buffer_pos: usize = 0;
    let mut prev_pos: isize = -1;
    let limit = size - 4;

    loop {
        let mut p = buffer_pos;
        while p < limit && (data[p] & 0xFE) != 0xE8 {
            p += 1;
        }
        buffer_pos = p;
        if buffer_pos >= limit {
            break;
        }

        let d = (buffer_pos as isize) - prev_pos;
        prev_pos = buffer_pos as isize;
        if d > 3 {
            prev_mask = 0;
        } else {
            prev_mask = (prev_mask << ((d as u32) - 1)) & 0x7;
            if prev_mask != 0 {
                let b = data[buffer_pos + 4 - MASK_TO_BIT_NUMBER[prev_mask as usize] as usize];
                if !MASK_TO_ALLOWED_STATUS[prev_mask as usize] || test_86_ms_byte(b) {
                    buffer_pos += 1;
                    prev_mask = ((prev_mask << 1) & 0x7) | 1;
                    continue;
                }
            }
        }

        if test_86_ms_byte(data[buffer_pos + 4]) {
            let mut src = u32::from_le_bytes([
                data[buffer_pos + 1],
                data[buffer_pos + 2],
                data[buffer_pos + 3],
                data[buffer_pos + 4],
            ]);
            let pos_ip = ip.wrapping_add(buffer_pos as u32);
            let mut dest;
            loop {
                dest = if encoding {
                    pos_ip.wrapping_add(src)
                } else {
                    src.wrapping_sub(pos_ip)
                };
                if prev_mask == 0 {
                    break;
                }
                let index = (MASK_TO_BIT_NUMBER[prev_mask as usize] as u32) * 8;
                let b = (dest >> (24 - index)) as u8;
                if !test_86_ms_byte(b) {
                    break;
                }
                src = dest ^ ((1u32 << (32 - index)).wrapping_sub(1));
            }
            data[buffer_pos + 4] = if ((dest >> 24) & 1) != 0 { 0xFF } else { 0x00 };
            data[buffer_pos + 3] = (dest >> 16) as u8;
            data[buffer_pos + 2] = (dest >> 8) as u8;
            data[buffer_pos + 1] = dest as u8;
            buffer_pos += 5;
            prev_mask = 0;
        } else {
            buffer_pos += 1;
            prev_mask = ((prev_mask << 1) & 0x7) | 1;
        }
    }

    let d = (buffer_pos as isize) - prev_pos;
    *state = if d > 3 {
        0
    } else {
        (prev_mask << ((d as u32) - 1)) & 0x7
    };

    buffer_pos
}

/// Native Rust decoder for FreeArc's `exe` / `bcj` x86 executable filter (`C_BCJ.cpp`).
pub struct ExeCodec;

impl CodecDecoder for ExeCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "exe".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust x86 BCJ executable filter (E8/E9 CALL/JMP)".to_string(),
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
        let mut buf = vec![0u8; BUFFER_SIZE];
        let mut rem = 0usize;
        let mut ip: u32 = 0;
        let mut state: u32 = 0;
        let mut total_written: u64 = 0;

        loop {
            let n = input.read(&mut buf[rem..])?;
            let avail = rem + n;
            if n == 0 {
                if avail > 0 {
                    // Final flush: convert any remaining >= 5 byte tail, then write all remaining bytes.
                    let processed = x86_convert(&mut buf[..avail], ip, &mut state, false);
                    let _ = processed;
                    output.write_all(&buf[..avail])?;
                    total_written += avail as u64;
                }
                break;
            }

            let processed = x86_convert(&mut buf[..avail], ip, &mut state, false);
            if processed > 0 {
                output.write_all(&buf[..processed])?;
                total_written += processed as u64;
                ip = ip.wrapping_add(processed as u32);
                let leftover = avail - processed;
                buf.copy_within(processed..avail, 0);
                rem = leftover;
            } else {
                rem = avail;
                if rem == buf.len() {
                    // Safety valve (never reached for BUFFER_SIZE >= 5)
                    output.write_all(&buf[..rem])?;
                    total_written += rem as u64;
                    rem = 0;
                }
            }
        }

        Ok(total_written)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    /// Reader yielding small chunks to stress boundary carry-over across calls.
    struct ChunkedReader<'a> {
        data: &'a [u8],
        pos: usize,
        chunk: usize,
    }

    impl<'a> Read for ChunkedReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let rem = self.data.len() - self.pos;
            if rem == 0 {
                return Ok(0);
            }
            let take = rem.min(self.chunk).min(buf.len());
            buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
            self.pos += take;
            Ok(take)
        }
    }

    #[test]
    fn roundtrip_exe_x86_filter_single_and_chunked() {
        // Synthetic x86-like payload with dense E8 (CALL) and E9 (JMP) instructions,
        // both forward (0x00 MSByte) and backward (0xFF MSByte), plus false positives.
        let mut original = Vec::with_capacity(64 * 1024);
        let mut rng = 0xCAFE_BABEu32;
        for i in 0..(64 * 1024) {
            rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
            let b = (rng >> 24) as u8;
            original.push(b);
            if i % 31 == 0 {
                // Inject a valid CALL rel32 (forward)
                original.extend_from_slice(&[0xE8, 0x12, 0x34, 0x00, 0x00]);
            } else if i % 47 == 0 {
                // Inject a valid JMP rel32 (backward)
                original.extend_from_slice(&[0xE9, 0xAC, 0xFE, 0xFF, 0xFF]);
            }
        }

        // Encode in one shot using x86_convert(encoding = true)
        let mut encoded = original.clone();
        let mut enc_state = 0u32;
        let _ = x86_convert(&mut encoded, 0, &mut enc_state, true);
        assert_ne!(encoded, original, "filter must transform E8/E9 targets");

        // Decode in full buffer
        let codec = ExeCodec;
        let mut out_full = Vec::new();
        let written = codec
            .decode(&mut Cursor::new(&encoded), &mut out_full, &[], None)
            .unwrap();
        assert_eq!(written as usize, original.len());
        assert_eq!(out_full, original);

        // Decode with tiny 7-byte chunks to verify cross-boundary state & carry-over
        let mut out_chunked = Vec::new();
        let mut reader = ChunkedReader {
            data: &encoded,
            pos: 0,
            chunk: 7,
        };
        let written_chunked = codec
            .decode(&mut reader, &mut out_chunked, &[], None)
            .unwrap();
        assert_eq!(written_chunked as usize, original.len());
        assert_eq!(out_chunked, original);
    }
}
