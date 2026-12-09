use std::io::{Read, Write};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

/// Maximum table element width supported by FreeArc's Delta filter.
const MAX_ELEMENT_SIZE: usize = 64;

/// Native Rust implementation of FreeArc's binary table `delta` filter (`Delta.cpp`).
pub struct DeltaCodec;

fn read_u32_le_or_eof(input: &mut dyn Read) -> Result<Option<u32>> {
    let mut buf = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = input.read(&mut buf[read..])?;
        if n == 0 {
            if read == 0 {
                return Ok(None);
            }
            return Err(FarcError::UnexpectedEof("delta block header"));
        }
        read += n;
    }
    Ok(Some(u32::from_le_bytes(buf)))
}

fn read_u32_le(input: &mut dyn Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    input.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

const MAX_DELTA_U32_COUNT: usize = 64 * 1024 * 1024;

fn read_u32_vec(input: &mut dyn Read, count: usize) -> Result<Vec<u32>> {
    if count > MAX_DELTA_U32_COUNT {
        return Err(FarcError::CorruptedBlock {
            offset: 0,
            reason: format!("delta table count {count} exceeds safety limit"),
        });
    }
    let mut raw = vec![0u8; count * 4];
    input.read_exact(&mut raw)?;
    Ok(raw
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect())
}

fn decode_type(mut ty: u32) -> Result<(usize, [bool; MAX_ELEMENT_SIZE], [bool; MAX_ELEMENT_SIZE])> {
    let mut do_diff = [false; MAX_ELEMENT_SIZE];
    let mut immutable = [false; MAX_ELEMENT_SIZE];
    let mut n = 0usize;

    while ty > 1 {
        if n >= MAX_ELEMENT_SIZE {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("delta element width exceeds {MAX_ELEMENT_SIZE}"),
            });
        }
        let imm = (ty & 1) != 0;
        immutable[n] = imm;
        do_diff[n] = !imm;
        ty >>= 1;
        n += 1;
    }

    Ok((n, do_diff, immutable))
}

fn unreorder_table(
    n: usize,
    table: &mut [u8],
    rows: usize,
    immutable: &[bool; MAX_ELEMENT_SIZE],
    scratch: &mut Vec<u8>,
) {
    let imm_columns: usize = immutable[..n].iter().filter(|&&v| v).count();
    if imm_columns == 0 || imm_columns == n {
        return;
    }

    let total = n * rows;
    scratch.clear();
    scratch.extend_from_slice(&table[..total]);

    let mut q_imm = 0usize;
    let mut q_mut = imm_columns * rows;
    let mut p = 0usize;
    for _ in 0..rows {
        for &is_imm in &immutable[..n] {
            if is_imm {
                table[p] = scratch[q_imm];
                q_imm += 1;
            } else {
                table[p] = scratch[q_mut];
                q_mut += 1;
            }
            p += 1;
        }
    }
}

fn undiff_table(n: usize, table: &mut [u8], rows: usize, do_diff: &[bool; MAX_ELEMENT_SIZE]) {
    if rows <= 1 || n == 0 {
        return;
    }

    for row in 1..rows {
        let cur = row * n;
        let prev = cur - n;
        let mut carry: u16 = 0;
        for col in 0..n {
            if do_diff[col] {
                let sum = table[cur + col] as u16 + table[prev + col] as u16 + carry;
                table[cur + col] = sum as u8;
                carry = sum >> 8;
            } else {
                carry = 0;
            }
        }
    }
}

impl CodecDecoder for DeltaCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "delta".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust FreeArc binary table delta filter".to_string(),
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
        let mut total_written = 0u64;
        let mut data_buf = Vec::new();
        let mut reorder_scratch = Vec::new();

        while let Some(data_size) = read_u32_le_or_eof(input)? {
            let table_size = read_u32_le(input)? as usize;
            if table_size % 4 != 0 {
                return Err(FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: format!("delta table_size ({table_size}) is not a multiple of 4"),
                });
            }
            let num_tables = table_size / 4;
            let t_skip = read_u32_vec(input, num_tables)?;
            let t_type = read_u32_vec(input, num_tables)?;
            let t_rows = read_u32_vec(input, num_tables)?;

            let data_len = data_size as usize;
            data_buf.resize(data_len, 0);
            input.read_exact(&mut data_buf)?;

            let mut pos = 0usize;
            for i in 0..num_tables {
                let skip = t_skip[i] as usize;
                let rows = t_rows[i] as usize;
                let (n, do_diff, immutable) = decode_type(t_type[i])?;

                pos = pos.checked_add(skip).ok_or_else(|| FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: "delta table skip overflow".to_string(),
                })?;

                let span = n.checked_mul(rows).ok_or_else(|| FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: "delta table span overflow".to_string(),
                })?;

                let end = pos.checked_add(span).ok_or_else(|| FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: "delta table end overflow".to_string(),
                })?;

                if end > data_buf.len() {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!(
                            "delta table slice {pos}..{end} exceeds block size {}",
                            data_buf.len()
                        ),
                    });
                }

                let slice = &mut data_buf[pos..end];
                unreorder_table(n, slice, rows, &immutable, &mut reorder_scratch);
                undiff_table(n, slice, rows, &do_diff);
                pos = end;
            }

            output.write_all(&data_buf)?;
            total_written += data_len as u64;
        }

        Ok(total_written)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn decodes_delta_table_with_reordered_immutable_column() {
        // Original 3-byte table (4 rows):
        // col 0..1: 16-bit LE counter (1000, 1005, 1010, 1015) [mutable/diffed]
        // col 2: constant 0x7F [immutable]
        let original: Vec<u8> = [1000u16, 1005, 1010, 1015]
            .into_iter()
            .flat_map(|v| {
                let b = v.to_le_bytes();
                [b[0], b[1], 0x7F]
            })
            .collect();

        // Diffed: row 0 = [e8, 03, 7f], rows 1..3 = [05, 00, 7f]
        // Reordered (immutable col 2 first, then mutable cols 0..1):
        let mut encoded_table = vec![0x7F, 0x7F, 0x7F, 0x7F];
        encoded_table.extend_from_slice(&[0xE8, 0x03, 0x05, 0x00, 0x05, 0x00, 0x05, 0x00]);

        // type = (1 << 3) | (1 << 2) = 0b1100 = 12 (N=3, col 2 immutable)
        let ty: u32 = (1 << 3) | (1 << 2);
        let mut stream = Vec::new();
        stream.extend_from_slice(&(encoded_table.len() as u32).to_le_bytes()); // data_size
        stream.extend_from_slice(&4u32.to_le_bytes()); // table_size (1 table * 4)
        stream.extend_from_slice(&0u32.to_le_bytes()); // t_skip[0]
        stream.extend_from_slice(&ty.to_le_bytes()); // t_type[0]
        stream.extend_from_slice(&4u32.to_le_bytes()); // t_rows[0]
        stream.extend_from_slice(&encoded_table);

        let codec = DeltaCodec;
        let mut input = Cursor::new(stream);
        let mut output = Vec::new();
        let written = codec.decode(&mut input, &mut output, &[], None).unwrap();

        assert_eq!(written, original.len() as u64);
        assert_eq!(output, original);
    }
}
