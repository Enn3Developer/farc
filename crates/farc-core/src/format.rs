use std::io::{Read, Seek, SeekFrom};

use serde::{Deserialize, Serialize};

use crate::codec::CodecRegistry;
use crate::crc::{Crc32Hasher, Crc32Mode, KNOWN_POLYNOMIALS};
use crate::error::{FarcError, Result};
use crate::method::MethodChain;

/// FreeArc archive signature: `"ArC\x01"`.
pub const ARC_MAGIC: [u8; 4] = *b"ArC\x01";

/// Maximum distance from EOF to scan backwards for a FreeArc footer descriptor
/// (`MAX_FOOTER_DESCRIPTOR_SIZE` in `ArcStructure.h`).
pub const MAX_FOOTER_DESCRIPTOR_SIZE: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockType {
    Descr,
    Header,
    Data,
    Dir,
    Footer,
    Recovery,
    Unknown(u64),
}

impl From<u64> for BlockType {
    fn from(value: u64) -> Self {
        match value {
            0 => Self::Descr,
            1 => Self::Header,
            2 => Self::Data,
            3 => Self::Dir,
            4 => Self::Footer,
            5 => Self::Recovery,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDescriptor {
    pub block_type: BlockType,
    pub compressor: MethodChain,
    pub offset: u64,
    pub orig_size: u64,
    pub comp_size: u64,
    pub crc32: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataBlockInfo {
    pub index: usize,
    pub compressor: MethodChain,
    pub offset: u64,
    pub comp_size: u64,
    pub file_count: usize,
    pub total_orig_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub mtime: u32,
    pub is_dir: bool,
    pub crc32: u32,
    pub data_block_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMetadata {
    pub archive_size: u64,
    pub sfx_size: u64,
    pub footer_descriptor_offset: u64,
    pub footer_block: BlockDescriptor,
    pub crc_poly: Option<u32>,
    pub locked: bool,
    pub comment: String,
    pub control_blocks: Vec<BlockDescriptor>,
    pub data_blocks: Vec<DataBlockInfo>,
    pub files: Vec<FileEntry>,
    pub total_files: usize,
    pub total_orig_size: u64,
    pub total_comp_size: u64,
}

/// Cursor over a verified in-memory FreeArc control buffer (`MEMORY_BUFFER` in `ArcStructure.h`).
pub struct MemoryBuffer<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> MemoryBuffer<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        if self.pos.checked_add(n).is_none_or(|end| end > self.data.len()) {
            return Err(FarcError::UnexpectedEof("skip"));
        }
        self.pos += n;
        Ok(())
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        if self.remaining() < 1 {
            return Err(FarcError::UnexpectedEof("u8"));
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        if self.remaining() < 4 {
            return Err(FarcError::UnexpectedEof("u32"));
        }
        let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(FarcError::UnexpectedEof("byte slice"));
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    /// FreeArc variable-length unsigned integer (`MEMORY_BUFFER::readInteger` in `ArcStructure.h`).
    ///
    /// Uses trailing 1-bits in the first byte to encode byte length (1..=9 bytes).
    pub fn read_integer(&mut self) -> Result<u64> {
        let first = self.read_u8()?;
        let trailing_ones = first.trailing_ones() as usize;

        if trailing_ones == 8 {
            // 0xFF prefix followed by raw 64-bit little-endian integer.
            let bytes = self.read_bytes(8)?;
            return Ok(u64::from_le_bytes(bytes.try_into().unwrap()));
        }

        let extra_bytes = trailing_ones;
        let mut raw = [0u8; 8];
        raw[0] = first;
        if extra_bytes > 0 {
            let rest = self.read_bytes(extra_bytes)?;
            raw[1..1 + extra_bytes].copy_from_slice(rest);
        }

        let shift = trailing_ones + 1;
        let val = u64::from_le_bytes(raw) >> shift;
        Ok(val)
    }

    pub fn read_cstring(&mut self) -> Result<String> {
        let slice = &self.data[self.pos..];
        let Some(nul) = slice.iter().position(|&b| b == 0) else {
            return Err(FarcError::UnexpectedEof("null-terminated string"));
        };
        let s = String::from_utf8_lossy(&slice[..nul]).into_owned();
        self.pos += nul + 1;
        Ok(s)
    }

    pub fn read_block_descriptor(&mut self) -> Result<BlockDescriptor> {
        let block_type = BlockType::from(self.read_integer()?);
        let comp_str = self.read_cstring()?;
        let compressor = MethodChain::parse(&comp_str)?;
        let offset = self.read_integer()?;
        let orig_size = self.read_integer()?;
        let comp_size = self.read_integer()?;
        let crc32 = self.read_u32()?;

        Ok(BlockDescriptor {
            block_type,
            compressor,
            offset,
            orig_size,
            comp_size,
            crc32,
        })
    }
}

/// Compute standard IEEE CRC-32 using SIMD-accelerated `crc32fast`.
pub fn compute_crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenOptions {
    pub crc_mode: Crc32Mode,
}

/// Locate the `FOOTER_BLOCK` local descriptor by scanning backwards from EOF
/// up to `MAX_FOOTER_DESCRIPTOR_SIZE` bytes (matching `FindFooterDescriptor` in `ArcStructure.h`).
///
/// Returns `(descriptor_offset, footer_block_descriptor, detected_crc_hasher)`.
pub fn find_footer_descriptor<R: Read + Seek>(
    reader: &mut R,
    crc_mode: Crc32Mode,
) -> Result<(u64, BlockDescriptor, Option<Crc32Hasher>)> {
    let archive_size = reader.seek(SeekFrom::End(0))?;
    if archive_size < 16 {
        return Err(FarcError::InvalidSignature);
    }

    let scan_len = archive_size.min(MAX_FOOTER_DESCRIPTOR_SIZE) as usize;
    let scan_start = archive_size - scan_len as u64;
    reader.seek(SeekFrom::Start(scan_start))?;

    let mut tail = vec![0u8; scan_len];
    reader.read_exact(&mut tail)?;

    for idx in (0..=tail.len().saturating_sub(4)).rev() {
        if tail[idx..idx + 4] == ARC_MAGIC {
            let descr_pos = scan_start + idx as u64;
            let descr_slice = &tail[idx..];
            if descr_slice.len() < 12 {
                continue;
            }

            // Last 4 bytes of the descriptor are its CRC-32.
            let payload_len = descr_slice.len() - 4;
            let expected_crc =
                u32::from_le_bytes(descr_slice[payload_len..].try_into().unwrap());

            let detected_hasher = match crc_mode {
                Crc32Mode::Disabled => None,
                Crc32Mode::Poly(poly) => {
                    let hasher = Crc32Hasher::from_poly(poly);
                    let actual_crc = hasher.hash(&descr_slice[..payload_len]);
                    if actual_crc != expected_crc {
                        return Err(FarcError::CrcMismatch {
                            expected: expected_crc,
                            actual: actual_crc,
                        });
                    }
                    Some(hasher)
                }
                Crc32Mode::Auto => {
                    let mut matched = None;
                    let mut first_actual = 0u32;
                    for (i, &poly) in KNOWN_POLYNOMIALS.iter().enumerate() {
                        let hasher = Crc32Hasher::from_poly(poly);
                        let actual = hasher.hash(&descr_slice[..payload_len]);
                        if i == 0 {
                            first_actual = actual;
                        }
                        if actual == expected_crc {
                            matched = Some(hasher);
                            break;
                        }
                    }
                    let Some(hasher) = matched else {
                        return Err(FarcError::CrcMismatch {
                            expected: expected_crc,
                            actual: first_actual,
                        });
                    };
                    Some(hasher)
                }
            };

            let mut buf = MemoryBuffer::new(&descr_slice[..payload_len]);
            let _sign = buf.read_u32()?;
            let block_type = BlockType::from(buf.read_integer()?);
            if block_type != BlockType::Footer {
                return Err(FarcError::FooterNotFound);
            }
            let comp_str = buf.read_cstring()?;
            let compressor = MethodChain::parse(&comp_str)?;
            let orig_size = buf.read_integer()?;
            let comp_size = buf.read_integer()?;
            let crc32 = buf.read_u32()?;

            if orig_size == 0 || comp_size == 0 || comp_size > descr_pos {
                return Err(FarcError::CorruptedBlock {
                    offset: descr_pos,
                    reason: format!(
                        "invalid footer sizes (orig={orig_size}, comp={comp_size}, descr_pos={descr_pos})"
                    ),
                });
            }

            let footer_pos = descr_pos - comp_size;
            return Ok((
                descr_pos,
                BlockDescriptor {
                    block_type,
                    compressor,
                    offset: footer_pos,
                    orig_size,
                    comp_size,
                    crc32,
                },
                detected_hasher,
            ));
        }
    }

    Err(FarcError::FooterNotFound)
}

fn read_compressed_control_block<R: Read + Seek>(
    reader: &mut R,
    registry: &CodecRegistry,
    desc: &BlockDescriptor,
    hasher: Option<&Crc32Hasher>,
) -> Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(desc.offset))?;
    let mut compressed = vec![0u8; desc.comp_size as usize];
    reader.read_exact(&mut compressed)?;

    let decompressed = registry.decode_block(&desc.compressor, &compressed, desc.orig_size)?;
    if decompressed.len() as u64 != desc.orig_size {
        return Err(FarcError::CorruptedBlock {
            offset: desc.offset,
            reason: format!(
                "decompressed control block size mismatch (expected {}, got {})",
                desc.orig_size,
                decompressed.len()
            ),
        });
    }

    if let Some(h) = hasher {
        let actual_crc = h.hash(&decompressed);
        if actual_crc != desc.crc32 {
            return Err(FarcError::CrcMismatch {
                expected: desc.crc32,
                actual: actual_crc,
            });
        }
    }

    Ok(decompressed)
}

/// Open and fully parse a FreeArc (`.arc` / `.bin`) archive with default options (`Crc32Mode::Auto`).
pub fn open_archive<R: Read + Seek>(
    reader: &mut R,
    registry: &CodecRegistry,
) -> Result<ArchiveMetadata> {
    open_archive_with_options(reader, registry, OpenOptions::default())
}

/// Open and fully parse a FreeArc (`.arc` / `.bin`) archive with explicit [`OpenOptions`].
pub fn open_archive_with_options<R: Read + Seek>(
    reader: &mut R,
    registry: &CodecRegistry,
    options: OpenOptions,
) -> Result<ArchiveMetadata> {
    let archive_size = reader.seek(SeekFrom::End(0))?;
    let (footer_descriptor_offset, footer_block, hasher) =
        find_footer_descriptor(reader, options.crc_mode)?;

    let footer_raw =
        read_compressed_control_block(reader, registry, &footer_block, hasher.as_ref())?;
    let mut fbuf = MemoryBuffer::new(&footer_raw);

    let num_control = fbuf.read_integer()? as usize;
    let mut control_blocks = Vec::with_capacity(num_control);
    for _ in 0..num_control {
        let mut desc = fbuf.read_block_descriptor()?;
        // Footer stores offsets relative backwards from `footer_block.offset`.
        desc.offset = footer_block
            .offset
            .checked_sub(desc.offset)
            .ok_or_else(|| FarcError::CorruptedBlock {
                offset: footer_block.offset,
                reason: "control block relative offset underflow".to_string(),
            })?;
        control_blocks.push(desc);
    }

    let sfx_size = control_blocks.first().map(|b| b.offset).unwrap_or(0);
    let locked = fbuf.read_u8()? != 0;

    // UCS-4 legacy comment
    let ucs4_len = fbuf.read_integer()? as usize;
    let mut comment = String::new();
    if ucs4_len > 0 {
        let raw_chars = fbuf.read_bytes(ucs4_len * 4)?;
        for chunk in raw_chars.chunks_exact(4) {
            let code = u32::from_le_bytes(chunk.try_into().unwrap());
            if let Some(ch) = char::from_u32(code) {
                comment.push(ch);
            }
        }
    }

    // Optional recovery record settings + UTF-8 comment
    if !fbuf.eof() {
        let _rr_settings = fbuf.read_cstring()?;
    }
    if !fbuf.eof() {
        let utf8_len = fbuf.read_integer()? as usize;
        if utf8_len > 0 && fbuf.remaining() >= utf8_len {
            let raw_utf8 = fbuf.read_bytes(utf8_len)?;
            comment = String::from_utf8_lossy(raw_utf8).into_owned();
        }
    }

    // Parse all DIR_BLOCK control blocks to collect solid data blocks & file entries.
    let mut data_blocks = Vec::new();
    let mut files = Vec::new();

    for ctrl in &control_blocks {
        if ctrl.block_type != BlockType::Dir {
            continue;
        }
        let dir_raw = read_compressed_control_block(reader, registry, ctrl, hasher.as_ref())?;
        let mut dbuf = MemoryBuffer::new(&dir_raw);

        let num_blocks = dbuf.read_integer()? as usize;
        let mut block_file_counts = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            block_file_counts.push(dbuf.read_integer()? as usize);
        }

        let mut compressors = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            let s = dbuf.read_cstring()?;
            compressors.push(MethodChain::parse(&s)?);
        }

        let mut offsets = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            offsets.push(dbuf.read_integer()?);
        }

        let mut compsizes = Vec::with_capacity(num_blocks);
        for _ in 0..num_blocks {
            compsizes.push(dbuf.read_integer()?);
        }

        let base_block_index = data_blocks.len();
        for i in 0..num_blocks {
            let abs_pos = ctrl.offset.checked_sub(offsets[i]).ok_or_else(|| {
                FarcError::CorruptedBlock {
                    offset: ctrl.offset,
                    reason: format!("data block {i} offset underflow"),
                }
            })?;
            data_blocks.push(DataBlockInfo {
                index: base_block_index + i,
                compressor: compressors[i].clone(),
                offset: abs_pos,
                comp_size: compsizes[i],
                file_count: block_file_counts[i],
                total_orig_size: 0,
            });
        }

        let dir_total_files: usize = block_file_counts.iter().sum();

        let num_dirs = dbuf.read_integer()? as usize;
        let mut dirs = Vec::with_capacity(num_dirs);
        for _ in 0..num_dirs {
            let d = dbuf.read_cstring()?.replace('\\', "/");
            dirs.push(d);
        }

        let mut names = Vec::with_capacity(dir_total_files);
        for _ in 0..dir_total_files {
            names.push(dbuf.read_cstring()?);
        }

        let mut dir_indices = Vec::with_capacity(dir_total_files);
        for _ in 0..dir_total_files {
            dir_indices.push(dbuf.read_integer()? as usize);
        }

        let mut sizes = Vec::with_capacity(dir_total_files);
        for _ in 0..dir_total_files {
            sizes.push(dbuf.read_integer()?);
        }

        let mut mtimes = Vec::with_capacity(dir_total_files);
        for _ in 0..dir_total_files {
            mtimes.push(dbuf.read_u32()?);
        }

        let mut is_dirs = Vec::with_capacity(dir_total_files);
        for _ in 0..dir_total_files {
            is_dirs.push(dbuf.read_u8()? != 0);
        }

        let mut crcs = Vec::with_capacity(dir_total_files);
        for _ in 0..dir_total_files {
            crcs.push(dbuf.read_u32()?);
        }

        // Map each file back to its solid block index and accumulate total uncompressed size.
        let mut file_cursor = 0usize;
        for (local_blk_idx, &count) in block_file_counts.iter().enumerate() {
            let global_blk_idx = base_block_index + local_blk_idx;
            for _ in 0..count {
                let i = file_cursor;
                file_cursor += 1;

                let dir_part = dirs.get(dir_indices[i]).map(String::as_str).unwrap_or("");
                let full_path = if dir_part.is_empty() {
                    names[i].clone()
                } else {
                    format!("{dir_part}/{}", names[i])
                };

                data_blocks[global_blk_idx].total_orig_size += sizes[i];
                files.push(FileEntry {
                    path: full_path,
                    size: sizes[i],
                    mtime: mtimes[i],
                    is_dir: is_dirs[i],
                    crc32: crcs[i],
                    data_block_index: global_blk_idx,
                });
            }
        }
    }

    let total_files = files.len();
    let total_orig_size = files.iter().map(|f| f.size).sum();
    let total_comp_size = data_blocks.iter().map(|b| b.comp_size).sum();

    Ok(ArchiveMetadata {
        archive_size,
        sfx_size,
        footer_descriptor_offset,
        footer_block,
        crc_poly: hasher.as_ref().map(Crc32Hasher::poly),
        locked,
        comment,
        control_blocks,
        data_blocks,
        files,
        total_files,
        total_orig_size,
        total_comp_size,
    })
}

/// Virtual `Read + Seek` view over only the trailing bytes `[tail_start .. archive_size]`
/// of a FreeArc archive. Any seek/read before `tail_start` records the required offset so
/// callers can fetch the exact missing range in a single retry.
struct TailSliceReader<'a> {
    tail: &'a [u8],
    archive_size: u64,
    tail_start: u64,
    pos: u64,
    missing_offset: Option<u64>,
}

impl<'a> TailSliceReader<'a> {
    fn new(tail: &'a [u8], archive_size: u64) -> Result<Self> {
        let tail_len = tail.len() as u64;
        if tail_len > archive_size {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!(
                    "tail slice ({tail_len} bytes) exceeds archive_size ({archive_size} bytes)"
                ),
            });
        }
        Ok(Self {
            tail,
            archive_size,
            tail_start: archive_size - tail_len,
            pos: archive_size - tail_len,
            missing_offset: None,
        })
    }
}

impl Read for TailSliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.archive_size {
            return Ok(0);
        }
        if self.pos < self.tail_start {
            self.missing_offset = Some(self.pos);
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "tail slice does not cover requested offset",
            ));
        }
        let local_pos = (self.pos - self.tail_start) as usize;
        let avail = self.tail.len().saturating_sub(local_pos);
        let take = avail.min(buf.len());
        buf[..take].copy_from_slice(&self.tail[local_pos..local_pos + take]);
        self.pos += take as u64;
        Ok(take)
    }
}

impl Seek for TailSliceReader<'_> {
    fn seek(&mut self, style: SeekFrom) -> std::io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(delta) => self.archive_size as i128 + delta as i128,
            SeekFrom::Current(delta) => self.pos as i128 + delta as i128,
        };
        if target < 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid seek to a negative position",
            ));
        }
        let target = target as u64;
        if target < self.tail_start {
            self.missing_offset = Some(target);
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "tail slice does not cover requested offset",
            ));
        }
        self.pos = target;
        Ok(self.pos)
    }
}

/// Phase 1 of the 2-phase streaming API: open and parse a FreeArc archive using only its
/// trailing bytes (`[archive_size - tail.len() .. archive_size]`), with default [`OpenOptions`].
///
/// Designed for download-while-unpacking launchers (HTTP `Range` or BitTorrent last-piece
/// priority): fetch the last ~256 KiB–2 MiB of the archive first, call this function, and if a
/// `FOOTER_BLOCK` or `DIR_BLOCK` starts earlier than `tail`, retry once after fetching from
/// [`FarcError::NeedMoreTailBytes::required_offset`] to EOF.
pub fn open_archive_from_tail(
    tail: &[u8],
    archive_size: u64,
    registry: &CodecRegistry,
) -> Result<ArchiveMetadata> {
    open_archive_from_tail_with_options(tail, archive_size, registry, OpenOptions::default())
}

/// Phase 1 of the 2-phase streaming API with explicit [`OpenOptions`].
///
/// See [`open_archive_from_tail`] for usage details.
pub fn open_archive_from_tail_with_options(
    tail: &[u8],
    archive_size: u64,
    registry: &CodecRegistry,
    options: OpenOptions,
) -> Result<ArchiveMetadata> {
    if archive_size < 16 {
        return Err(FarcError::InvalidSignature);
    }
    let mut reader = TailSliceReader::new(tail, archive_size)?;
    let tail_start = reader.tail_start;
    match open_archive_with_options(&mut reader, registry, options) {
        Ok(meta) => Ok(meta),
        Err(err) => {
            if let Some(required_offset) = reader.missing_offset {
                return Err(FarcError::NeedMoreTailBytes {
                    required_offset,
                    tail_start,
                });
            }
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn write_freearc_int(out: &mut Vec<u8>, value: u64) {
        if value < (1 << 7) {
            out.push((value << 1) as u8);
        } else if value < (1 << 14) {
            let v = ((value << 2) | 1) as u16;
            out.extend_from_slice(&v.to_le_bytes());
        } else {
            out.push(0xFF);
            out.extend_from_slice(&value.to_le_bytes());
        }
    }

    #[test]
    fn decodes_freearc_variable_integers() {
        // 0x08 -> 4 (FOOTER_BLOCK), 0x64 -> 50, 0x7a -> 61
        let data = [0x08u8, 0x64, 0x7a, 0xFF, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0];
        let mut buf = MemoryBuffer::new(&data);
        assert_eq!(buf.read_integer().unwrap(), 4);
        assert_eq!(buf.read_integer().unwrap(), 50);
        assert_eq!(buf.read_integer().unwrap(), 61);
        assert_eq!(buf.read_integer().unwrap(), 0x12345678);
    }

    #[test]
    fn opens_synthetic_storing_archive_end_to_end() {
        let mut archive = Vec::new();
        // Leading archive magic + version (8 bytes)
        archive.extend_from_slice(&ARC_MAGIC);
        archive.extend_from_slice(&[0x00, 0x00, 0x06, 0x07]);

        // Solid data block payload (11 bytes: "hello world")
        let data_offset = archive.len() as u64;
        let payload = b"hello world";
        archive.extend_from_slice(payload);

        // DIR_BLOCK (uncompressed via `storing`)
        let dir_offset = archive.len() as u64;
        let mut dir_buf = Vec::new();
        write_freearc_int(&mut dir_buf, 1); // num_blocks
        write_freearc_int(&mut dir_buf, 1); // num_of_files[0]
        dir_buf.extend_from_slice(b"storing\0"); // compressor[0]
        write_freearc_int(&mut dir_buf, dir_offset - data_offset); // relative offset
        write_freearc_int(&mut dir_buf, payload.len() as u64); // comp_size
        write_freearc_int(&mut dir_buf, 1); // num_dirs
        dir_buf.extend_from_slice(b"sub\0"); // dirs[0]
        dir_buf.extend_from_slice(b"hello.txt\0"); // name[0]
        write_freearc_int(&mut dir_buf, 0); // dir_index[0]
        write_freearc_int(&mut dir_buf, payload.len() as u64); // size[0]
        dir_buf.extend_from_slice(&0u32.to_le_bytes()); // mtime[0]
        dir_buf.push(0); // is_dir[0]
        dir_buf.extend_from_slice(&compute_crc32(payload).to_le_bytes()); // crc[0]
        let dir_crc = compute_crc32(&dir_buf);
        archive.extend_from_slice(&dir_buf);

        // FOOTER_BLOCK (uncompressed via `storing`)
        let footer_offset = archive.len() as u64;
        let mut footer_buf = Vec::new();
        write_freearc_int(&mut footer_buf, 1); // 1 control block (DIR_BLOCK)
        write_freearc_int(&mut footer_buf, 3); // DIR_BLOCK
        footer_buf.extend_from_slice(b"storing\0");
        write_freearc_int(&mut footer_buf, footer_offset - dir_offset);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        footer_buf.extend_from_slice(&dir_crc.to_le_bytes());
        footer_buf.push(0); // locked = false
        write_freearc_int(&mut footer_buf, 0); // comment len = 0
        let footer_crc = compute_crc32(&footer_buf);
        archive.extend_from_slice(&footer_buf);

        // FOOTER_BLOCK_LOCAL_DESCRIPTOR
        let mut descr = Vec::new();
        descr.extend_from_slice(&ARC_MAGIC);
        write_freearc_int(&mut descr, 4); // FOOTER_BLOCK
        descr.extend_from_slice(b"storing\0");
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        descr.extend_from_slice(&footer_crc.to_le_bytes());
        let descr_crc = compute_crc32(&descr);
        descr.extend_from_slice(&descr_crc.to_le_bytes());
        archive.extend_from_slice(&descr);

        let registry = CodecRegistry::with_builtins();
        let mut cursor = Cursor::new(archive);
        let meta = open_archive(&mut cursor, &registry).unwrap();

        assert_eq!(meta.total_files, 1);
        assert_eq!(meta.files[0].path, "sub/hello.txt");
        assert_eq!(meta.files[0].size, 11);
        assert_eq!(meta.files[0].crc32, compute_crc32(payload));
        assert_eq!(meta.data_blocks.len(), 1);
        assert_eq!(meta.data_blocks[0].offset, data_offset);
    }

    #[test]
    fn rejects_non_arc_data() {
        let registry = CodecRegistry::with_builtins();
        let mut cursor = Cursor::new(b"not a freearc file at all".to_vec());
        assert!(matches!(
            open_archive(&mut cursor, &registry),
            Err(FarcError::FooterNotFound)
        ));
    }

    #[test]
    fn opens_archive_from_tail_with_need_more_bytes_retry() {
        // Build a synthetic archive with a large 8 KiB data payload so the footer + dir block
        // live strictly in the trailing bytes of the file.
        let mut archive = Vec::new();
        archive.extend_from_slice(&ARC_MAGIC);
        archive.extend_from_slice(&[0x00, 0x00, 0x06, 0x07]);

        let data_offset = archive.len() as u64;
        let payload = vec![0xABu8; 8192];
        archive.extend_from_slice(&payload);

        let dir_offset = archive.len() as u64;
        let mut dir_buf = Vec::new();
        write_freearc_int(&mut dir_buf, 1);
        write_freearc_int(&mut dir_buf, 1);
        dir_buf.extend_from_slice(b"storing\0");
        write_freearc_int(&mut dir_buf, dir_offset - data_offset);
        write_freearc_int(&mut dir_buf, payload.len() as u64);
        write_freearc_int(&mut dir_buf, 1);
        dir_buf.extend_from_slice(b"stream\0");
        dir_buf.extend_from_slice(b"blob.bin\0");
        write_freearc_int(&mut dir_buf, 0);
        write_freearc_int(&mut dir_buf, payload.len() as u64);
        dir_buf.extend_from_slice(&0u32.to_le_bytes());
        dir_buf.push(0);
        dir_buf.extend_from_slice(&compute_crc32(&payload).to_le_bytes());
        let dir_crc = compute_crc32(&dir_buf);
        archive.extend_from_slice(&dir_buf);

        let footer_offset = archive.len() as u64;
        let mut footer_buf = Vec::new();
        write_freearc_int(&mut footer_buf, 1);
        write_freearc_int(&mut footer_buf, 3);
        footer_buf.extend_from_slice(b"storing\0");
        write_freearc_int(&mut footer_buf, footer_offset - dir_offset);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        write_freearc_int(&mut footer_buf, dir_buf.len() as u64);
        footer_buf.extend_from_slice(&dir_crc.to_le_bytes());
        footer_buf.push(0);
        write_freearc_int(&mut footer_buf, 0);
        let footer_crc = compute_crc32(&footer_buf);
        archive.extend_from_slice(&footer_buf);

        let mut descr = Vec::new();
        descr.extend_from_slice(&ARC_MAGIC);
        write_freearc_int(&mut descr, 4);
        descr.extend_from_slice(b"storing\0");
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        write_freearc_int(&mut descr, footer_buf.len() as u64);
        descr.extend_from_slice(&footer_crc.to_le_bytes());
        let descr_crc = compute_crc32(&descr);
        descr.extend_from_slice(&descr_crc.to_le_bytes());
        archive.extend_from_slice(&descr);

        let total_size = archive.len() as u64;
        let registry = CodecRegistry::with_builtins();

        // 1. Tail shorter than MAX_FOOTER_DESCRIPTOR_SIZE asks for exact required_offset.
        let tiny_tail = &archive[archive.len() - 64..];
        let err = open_archive_from_tail(tiny_tail, total_size, &registry).unwrap_err();
        let required_offset = match err {
            FarcError::NeedMoreTailBytes { required_offset, tail_start } => {
                assert_eq!(tail_start, total_size - 64);
                assert!(required_offset < tail_start);
                required_offset
            }
            other => panic!("expected NeedMoreTailBytes, got {other:?}"),
        };

        // 2. Retrying with bytes from `required_offset..EOF` succeeds without reading the 8 KiB payload.
        let tail = &archive[required_offset as usize..];
        let meta = open_archive_from_tail(tail, total_size, &registry).unwrap();
        assert_eq!(meta.archive_size, total_size);
        assert_eq!(meta.total_files, 1);
        assert_eq!(meta.files[0].path, "stream/blob.bin");
        assert_eq!(meta.data_blocks[0].offset, data_offset);
        assert_eq!(meta.data_blocks[0].comp_size, payload.len() as u64);

        // 3. Passing a tail larger than archive_size is rejected cleanly.
        assert!(matches!(
            open_archive_from_tail(&archive, total_size - 1, &registry),
            Err(FarcError::CorruptedBlock { .. })
        ));
    }
}
