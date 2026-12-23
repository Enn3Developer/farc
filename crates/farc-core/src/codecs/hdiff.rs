//! Pure-Rust applier for HDiffPatch `HDIFF13&` diffs (`hpatchz oldFile diffFile outNewFile`),
//! ported from `libHDiffPatch/HPatch/patch.c` (v2.5.3, MIT).
//!
//! Layout: `"HDIFF13&" compressType "\0"`, eleven packed integers (new size, old size, cover
//! count, then raw/compressed sizes of the cover buffer, RLE control buffer, RLE code buffer
//! and new-data diff), followed by those four buffers. Covers copy `old[oldPos..+len]` into
//! the new file and the bytes between covers come verbatim from the new-data diff. A
//! byte-RLE stream spanning the whole new file is *added* to the covered bytes.
//!
//! Each of the four buffers may be stored raw or compressed with the diff's `compressType`
//! (`zlib`/`pzlib`, `lzma`, `lzma2`, `7zXZ`, `zstd`, `bz2`). The diff is consumed strictly
//! sequentially, so any `Read` works; an uncompressed new-data diff is streamed, compressed
//! buffers are decoded in memory.

use std::io::{Read, Write};

use crate::error::{FarcError, Result};

pub const HDIFF13_MAGIC: &[u8; 8] = b"HDIFF13&";
/// Single-compressed-stream format (`hdiffz -SD`).
pub const HDIFFSF20_MAGIC: &[u8; 10] = b"HDIFFSF20&";

const RLE_TYPE_BITS: u32 = 2;
const SIGN_TAG_BITS: u32 = 1;
/// Upper bound for the in-memory side buffers (covers + RLE); the new-data diff is streamed.
const MAX_SIDE_BUFFER: u64 = 4 << 30;

fn corrupt(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("hdiff: {}", reason.into()),
    }
}

/// Decoded `HDIFF13&` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HDiffInfo {
    pub compress_type: String,
    pub new_size: u64,
    pub old_size: u64,
    pub cover_count: u64,
    pub cover_buf_size: u64,
    pub rle_ctrl_size: u64,
    pub rle_code_size: u64,
    pub new_diff_size: u64,
    compressed: [u64; 4],
}

fn read_byte(r: &mut dyn Read) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_packed(r: &mut dyn Read) -> Result<u64> {
    let mut code = read_byte(r)?;
    let mut value = (code & 0x7f) as u64;
    while code & 0x80 != 0 {
        if value >> 57 != 0 {
            return Err(corrupt("packed integer overflow"));
        }
        code = read_byte(r)?;
        value = (value << 7) | (code & 0x7f) as u64;
    }
    Ok(value)
}

/// `hpatch_unpackUIntWithTag` over an in-memory buffer.
fn unpack_tag(buf: &[u8], pos: &mut usize, tag_bits: u32) -> Result<u64> {
    let mut code = *buf.get(*pos).ok_or_else(|| corrupt("truncated packed integer"))?;
    *pos += 1;
    let mut value = (code as u64) & ((1u64 << (7 - tag_bits)) - 1);
    if code & (1 << (7 - tag_bits)) != 0 {
        loop {
            if value >> 57 != 0 {
                return Err(corrupt("packed integer overflow"));
            }
            code = *buf.get(*pos).ok_or_else(|| corrupt("truncated packed integer"))?;
            *pos += 1;
            value = (value << 7) | (code & 0x7f) as u64;
            if code & 0x80 == 0 {
                break;
            }
        }
    }
    Ok(value)
}

/// Read and validate the header; leaves `r` positioned at the cover buffer.
pub fn read_hdiff_info(r: &mut dyn Read) -> Result<HDiffInfo> {
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic)?;
    if &magic != HDIFF13_MAGIC {
        return Err(corrupt("missing HDIFF13& signature"));
    }
    let mut compress_type = Vec::new();
    loop {
        let b = read_byte(r)?;
        if b == 0 {
            break;
        }
        compress_type.push(b);
        if compress_type.len() > 256 {
            return Err(corrupt("compress type not NUL-terminated"));
        }
    }
    let mut v = [0u64; 11];
    for slot in &mut v {
        *slot = read_packed(r)?;
    }
    Ok(HDiffInfo {
        compress_type: String::from_utf8_lossy(&compress_type).into_owned(),
        new_size: v[0],
        old_size: v[1],
        cover_count: v[2],
        cover_buf_size: v[3],
        rle_ctrl_size: v[5],
        rle_code_size: v[7],
        new_diff_size: v[9],
        compressed: [v[4], v[6], v[8], v[10]],
    })
}

/// Peek at a diff's header without consuming more than the header bytes.
pub fn peek_hdiff_info(prefix: &[u8]) -> Option<HDiffInfo> {
    read_hdiff_info(&mut std::io::Cursor::new(prefix)).ok()
}

/// Base ("old") size required by an `HDIFF13&` or `HDIFFSF20&` diff, from its first bytes.
pub fn peek_hdiff_old_size(prefix: &[u8]) -> Option<u64> {
    if prefix.starts_with(HDIFFSF20_MAGIC) {
        read_single_info(&mut std::io::Cursor::new(prefix)).ok().map(|i| i.old_size)
    } else {
        peek_hdiff_info(prefix).map(|i| i.old_size)
    }
}

/// Decoded `HDIFFSF20&` header.
#[derive(Debug, Clone)]
struct SingleInfo {
    compress_type: String,
    new_size: u64,
    old_size: u64,
    cover_count: u64,
    step_mem_size: u64,
    uncompressed_size: u64,
    compressed_size: u64,
}

fn read_single_info(r: &mut dyn Read) -> Result<SingleInfo> {
    let mut magic = [0u8; 10];
    r.read_exact(&mut magic)?;
    if &magic != HDIFFSF20_MAGIC {
        return Err(corrupt("missing HDIFFSF20& signature"));
    }
    let mut compress_type = Vec::new();
    loop {
        let b = read_byte(r)?;
        if b == 0 {
            break;
        }
        compress_type.push(b);
        if compress_type.len() > 256 {
            return Err(corrupt("compress type not NUL-terminated"));
        }
    }
    let mut v = [0u64; 6];
    for slot in &mut v {
        *slot = read_packed(r)?;
    }
    if v[5] > v[4] {
        return Err(corrupt("compressed size exceeds uncompressed size"));
    }
    Ok(SingleInfo {
        compress_type: String::from_utf8_lossy(&compress_type).into_owned(),
        new_size: v[0],
        old_size: v[1],
        cover_count: v[2],
        step_mem_size: v[3],
        uncompressed_size: v[4],
        compressed_size: v[5],
    })
}

/// `rle0_decoder_t`: alternating runs of "add nothing" and "add these bytes".
struct Rle0<'a> {
    code: &'a [u8],
    pos: usize,
    len0: u64,
    lenv: u64,
    need0: bool,
}

impl<'a> Rle0<'a> {
    fn new(code: &'a [u8]) -> Self {
        Self { code, pos: 0, len0: 0, lenv: 0, need0: true }
    }

    fn add(&mut self, buf: &mut [u8]) -> Result<()> {
        let mut at = 0usize;
        while at < buf.len() {
            if self.len0 > 0 {
                let n = self.len0.min((buf.len() - at) as u64) as usize;
                self.len0 -= n as u64;
                at += n;
            } else if self.lenv > 0 {
                let n = self.lenv.min((buf.len() - at) as u64) as usize;
                let src = self.code.get(self.pos..self.pos + n).ok_or_else(|| corrupt("RLE0 data exhausted"))?;
                for (b, s) in buf[at..at + n].iter_mut().zip(src) {
                    *b = b.wrapping_add(*s);
                }
                self.pos += n;
                self.lenv -= n as u64;
                at += n;
            } else if self.need0 {
                self.need0 = false;
                self.len0 = unpack_tag(self.code, &mut self.pos, 0)?;
            } else {
                self.need0 = true;
                self.lenv = unpack_tag(self.code, &mut self.pos, 0)?;
                if self.lenv > (self.code.len() - self.pos) as u64 {
                    return Err(corrupt("RLE0 run exceeds its buffer"));
                }
            }
        }
        Ok(())
    }
}

/// Apply an `HDIFFSF20&` (single compressed stream, `hdiffz -SD`) diff.
fn apply_hdiff_single(old: &[u8], diff: &mut dyn Read, out: &mut dyn Write) -> Result<u64> {
    let info = read_single_info(diff)?;
    if info.old_size != old.len() as u64 {
        return Err(corrupt(format!("old file is {} bytes, diff expects {}", old.len(), info.old_size)));
    }
    if info.step_mem_size > MAX_SIDE_BUFFER {
        return Err(corrupt("step buffer unreasonably large"));
    }
    let mut unpacked;
    let mut limited;
    let stream: &mut dyn Read = if info.compressed_size > 0 {
        let packed = read_side_buffer(diff, info.compressed_size, "compressed diff stream")?;
        unpacked = std::io::Cursor::new(decompress_buffer(&info.compress_type, &packed, info.uncompressed_size)?);
        &mut unpacked
    } else {
        limited = diff.take(info.uncompressed_size);
        &mut limited
    };

    let mut covers_left = info.cover_count;
    let (mut old_pos, mut new_pos, mut length) = (0u64, 0u64, 0u64);
    let mut step = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    while covers_left > 0 {
        let cover_size = read_packed(stream)?;
        let rle_size = read_packed(stream)?;
        let total = cover_size.checked_add(rle_size).filter(|&t| t <= info.step_mem_size)
            .ok_or_else(|| corrupt("step larger than stepMemSize"))?;
        step.resize(total as usize, 0);
        stream.read_exact(&mut step)?;
        let (covers, rle) = step.split_at(cover_size as usize);
        let mut rle0 = Rle0::new(rle);
        let mut cp = 0usize;
        while cp < covers.len() {
            let last_old_end = old_pos.checked_add(length).ok_or_else(|| corrupt("cover overflow"))?;
            let last_new_end = new_pos.checked_add(length).ok_or_else(|| corrupt("cover overflow"))?;
            let negative = covers[cp] >> 7 != 0;
            let inc = unpack_tag(covers, &mut cp, SIGN_TAG_BITS)?;
            old_pos = if negative { last_old_end.checked_sub(inc) } else { last_old_end.checked_add(inc) }
                .ok_or_else(|| corrupt("cover old position out of range"))?;
            new_pos = last_new_end.checked_add(unpack_tag(covers, &mut cp, 0)?).ok_or_else(|| corrupt("cover overflow"))?;
            length = unpack_tag(covers, &mut cp, 0)?;
            if new_pos.checked_add(length).is_none_or(|e| e > info.new_size)
                || old_pos.checked_add(length).is_none_or(|e| e > info.old_size)
            {
                return Err(corrupt("cover outside old/new data"));
            }
            // New bytes between covers come inline from the stream.
            let mut gap = new_pos - last_new_end;
            while gap > 0 {
                let n = gap.min(buf.len() as u64) as usize;
                stream.read_exact(&mut buf[..n])?;
                out.write_all(&buf[..n])?;
                gap -= n as u64;
            }
            covers_left = covers_left.checked_sub(1).ok_or_else(|| corrupt("more covers than declared"))?;
            if length == 0 {
                if covers_left != 0 {
                    return Err(corrupt("empty cover before the last one"));
                }
                continue;
            }
            let mut at = old_pos as usize;
            let end = (old_pos + length) as usize;
            while at < end {
                let n = (end - at).min(buf.len());
                buf[..n].copy_from_slice(&old[at..at + n]);
                rle0.add(&mut buf[..n])?;
                out.write_all(&buf[..n])?;
                at += n;
            }
        }
    }
    let mut extra = [0u8; 1];
    if stream.read(&mut extra)? != 0 {
        return Err(corrupt("trailing data in diff stream"));
    }
    Ok(info.new_size)
}

/// Byte-RLE "add" stream (`_TBytesRle_load_stream`).
struct RleAdder<'a> {
    ctrl: &'a [u8],
    ctrl_pos: usize,
    code: &'a [u8],
    code_pos: usize,
    set_len: u64,
    set_value: u8,
    copy_len: u64,
}

impl<'a> RleAdder<'a> {
    fn new(ctrl: &'a [u8], code: &'a [u8]) -> Self {
        Self { ctrl, ctrl_pos: 0, code, code_pos: 0, set_len: 0, set_value: 0, copy_len: 0 }
    }

    /// Advance over `len` new-file bytes; when `data` is given, add the RLE bytes to it.
    fn apply(&mut self, mut data: Option<&mut [u8]>, len: usize) -> Result<()> {
        let mut done = 0usize;
        while done < len {
            if self.set_len > 0 {
                let n = (self.set_len.min((len - done) as u64)) as usize;
                if let Some(buf) = data.as_deref_mut()
                    && self.set_value != 0
                {
                    for b in &mut buf[done..done + n] {
                        *b = b.wrapping_add(self.set_value);
                    }
                }
                self.set_len -= n as u64;
                done += n;
                continue;
            }
            if self.copy_len > 0 {
                let n = (self.copy_len.min((len - done) as u64)) as usize;
                let src = self
                    .code
                    .get(self.code_pos..self.code_pos + n)
                    .ok_or_else(|| corrupt("RLE code buffer exhausted"))?;
                if let Some(buf) = data.as_deref_mut() {
                    for (b, s) in buf[done..done + n].iter_mut().zip(src) {
                        *b = b.wrapping_add(*s);
                    }
                }
                self.code_pos += n;
                self.copy_len -= n as u64;
                done += n;
                continue;
            }
            let Some(&first) = self.ctrl.get(self.ctrl_pos) else {
                return Err(corrupt("RLE control buffer exhausted"));
            };
            let kind = first >> (8 - RLE_TYPE_BITS);
            let length = unpack_tag(self.ctrl, &mut self.ctrl_pos, RLE_TYPE_BITS)?
                .checked_add(1)
                .ok_or_else(|| corrupt("RLE length overflow"))?;
            match kind {
                0 => {
                    self.set_len = length;
                    self.set_value = 0;
                }
                1 => {
                    self.set_len = length;
                    self.set_value = 255;
                }
                2 => {
                    self.set_value = *self
                        .code
                        .get(self.code_pos)
                        .ok_or_else(|| corrupt("RLE code buffer exhausted"))?;
                    self.code_pos += 1;
                    self.set_len = length;
                }
                _ => self.copy_len = length,
            }
        }
        Ok(())
    }

    fn is_finished(&self) -> bool {
        self.set_len == 0
            && self.copy_len == 0
            && self.ctrl_pos == self.ctrl.len()
            && self.code_pos == self.code.len()
    }
}

fn read_side_buffer(r: &mut dyn Read, size: u64, what: &str) -> Result<Vec<u8>> {
    if size > MAX_SIDE_BUFFER {
        return Err(corrupt(format!("{what} of {size} bytes is unreasonably large")));
    }
    let mut buf = vec![0u8; size as usize];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn copy_diff(
    diff: &mut dyn Read,
    out: &mut dyn Write,
    rle: &mut RleAdder<'_>,
    buf: &mut [u8],
    mut n: u64,
) -> Result<()> {
    while n > 0 {
        let step = n.min(buf.len() as u64) as usize;
        diff.read_exact(&mut buf[..step])?;
        rle.apply(None, step)?;
        out.write_all(&buf[..step])?;
        n -= step as u64;
    }
    Ok(())
}

/// Decode one HDiffPatch plugin-compressed buffer (`decompress_plugin_demo.h` framings).
fn decompress_buffer(compress_type: &str, data: &[u8], size: u64) -> Result<Vec<u8>> {
    let limit = usize::try_from(size).map_err(|_| corrupt("buffer too large"))?;
    let unsupported = || FarcError::UnsupportedCodec(format!("hdiff compressType '{compress_type}'"));
    let lzma_err = |e: lzma_rs::error::Error| corrupt(format!("{compress_type}: {e}"));
    let out = match compress_type {
        "zlib" | "pzlib" => {
            let (&wbits, body) = data.split_first().ok_or_else(|| corrupt("empty zlib buffer"))?;
            match wbits as i8 {
                -15..=-8 => super::inflate::inflate_raw(body, limit)?.0,
                8..=15 => super::inflate::inflate_zlib(body, limit)?,
                24..=31 => super::inflate::inflate_gzip(body, limit)?,
                _ => return Err(corrupt("invalid zlib windowBits")),
            }
        }
        "lzma" => {
            let (&props_len, rest) = data.split_first().ok_or_else(|| corrupt("empty lzma buffer"))?;
            if props_len != 5 || rest.len() < 5 {
                return Err(corrupt("lzma props must be 5 bytes"));
            }
            let mut stream = Vec::with_capacity(rest.len() + 8);
            stream.extend_from_slice(&rest[..5]);
            stream.extend_from_slice(&size.to_le_bytes());
            stream.extend_from_slice(&rest[5..]);
            let mut out = Vec::with_capacity(limit);
            lzma_rs::lzma_decompress(&mut std::io::Cursor::new(stream), &mut out).map_err(lzma_err)?;
            out
        }
        "lzma2" => {
            let body = data.get(1..).ok_or_else(|| corrupt("empty lzma2 buffer"))?;
            let mut out = Vec::with_capacity(limit);
            lzma_rs::lzma2_decompress(&mut std::io::Cursor::new(body), &mut out).map_err(lzma_err)?;
            out
        }
        "7zXZ" => {
            let mut out = Vec::with_capacity(limit);
            lzma_rs::xz_decompress(&mut std::io::Cursor::new(data), &mut out).map_err(lzma_err)?;
            out
        }
        "zstd" => zstd::stream::decode_all(data).map_err(|e| corrupt(format!("zstd: {e}")))?,
        "bz2" | "bzip2" | "pbz2" | "pbzip2" => super::bzip2::decompress(data, limit)?,
        _ => return Err(unsupported()),
    };
    if out.len() as u64 != size {
        return Err(corrupt(format!("{compress_type} buffer decoded to {} bytes, expected {size}", out.len())));
    }
    Ok(out)
}

fn read_buffer(r: &mut dyn Read, info: &HDiffInfo, raw: u64, compressed: u64, what: &str) -> Result<Vec<u8>> {
    if compressed == 0 {
        return read_side_buffer(r, raw, what);
    }
    let packed = read_side_buffer(r, compressed, what)?;
    decompress_buffer(&info.compress_type, &packed, raw)
}

/// Apply an `HDIFF13&` or `HDIFFSF20&` diff to `old`, streaming the new file into `out`.
pub fn apply_hdiff(old: &[u8], diff: &mut dyn Read, out: &mut dyn Write) -> Result<u64> {
    let mut magic = [0u8; 10];
    diff.read_exact(&mut magic[..8])?;
    if &magic[..8] == HDIFF13_MAGIC {
        return apply_hdiff13(old, &mut std::io::Cursor::new(&magic[..8]).chain(diff), out);
    }
    diff.read_exact(&mut magic[8..])?;
    if &magic == HDIFFSF20_MAGIC {
        return apply_hdiff_single(old, &mut std::io::Cursor::new(&magic[..]).chain(diff), out);
    }
    Err(corrupt("unknown HDiffPatch signature"))
}

fn apply_hdiff13(old: &[u8], diff: &mut dyn Read, out: &mut dyn Write) -> Result<u64> {
    let info = read_hdiff_info(diff)?;
    if info.old_size != old.len() as u64 {
        return Err(corrupt(format!(
            "old file is {} bytes, diff expects {}",
            old.len(),
            info.old_size
        )));
    }
    let [c_cover, c_ctrl, c_code, c_diff] = info.compressed;
    let covers = read_buffer(diff, &info, info.cover_buf_size, c_cover, "cover buffer")?;
    let ctrl = read_buffer(diff, &info, info.rle_ctrl_size, c_ctrl, "RLE control buffer")?;
    let code = read_buffer(diff, &info, info.rle_code_size, c_code, "RLE code buffer")?;
    let mut rle = RleAdder::new(&ctrl, &code);
    let mut unpacked_diff;
    let diff: &mut dyn Read = if c_diff != 0 {
        let packed = read_side_buffer(diff, c_diff, "new-data diff")?;
        unpacked_diff = std::io::Cursor::new(decompress_buffer(&info.compress_type, &packed, info.new_diff_size)?);
        &mut unpacked_diff
    } else {
        diff
    };

    let mut diff_left = info.new_diff_size;
    let mut cover_pos = 0usize;
    let mut old_back = 0u64;
    let mut new_back = 0u64;
    let mut cover_buf = vec![0u8; 1 << 16];
    let mut diff_buf = vec![0u8; 1 << 16];
    for _ in 0..info.cover_count {
        let negative = covers.get(cover_pos).is_some_and(|b| b >> 7 != 0);
        let inc_old = unpack_tag(&covers, &mut cover_pos, SIGN_TAG_BITS)?;
        let old_pos = if negative { old_back.checked_sub(inc_old) } else { old_back.checked_add(inc_old) }
            .ok_or_else(|| corrupt("cover old position out of range"))?;
        let copy_len = unpack_tag(&covers, &mut cover_pos, 0)?;
        let cover_len = unpack_tag(&covers, &mut cover_pos, 0)?;
        let new_pos = new_back.checked_add(copy_len).ok_or_else(|| corrupt("cover overflow"))?;
        let old_end = old_pos.checked_add(cover_len).filter(|&e| e <= info.old_size);
        let new_end = new_pos.checked_add(cover_len).filter(|&e| e <= info.new_size);
        let (Some(old_end), Some(new_end)) = (old_end, new_end) else {
            return Err(corrupt("cover outside old/new data"));
        };
        if copy_len > diff_left {
            return Err(corrupt("new-data diff exhausted"));
        }
        copy_diff(diff, out, &mut rle, &mut diff_buf, copy_len)?;
        diff_left -= copy_len;

        let mut at = old_pos as usize;
        while at < old_end as usize {
            let step = (old_end as usize - at).min(cover_buf.len());
            let chunk = &mut cover_buf[..step];
            chunk.copy_from_slice(&old[at..at + step]);
            rle.apply(Some(chunk), step)?;
            out.write_all(chunk)?;
            at += step;
        }
        old_back = old_end;
        new_back = new_end;
    }
    if cover_pos != covers.len() {
        return Err(corrupt("trailing bytes in cover buffer"));
    }
    let tail = info.new_size - new_back;
    if tail != diff_left {
        return Err(corrupt(format!("{diff_left} diff bytes left for a {tail}-byte tail")));
    }
    copy_diff(diff, out, &mut rle, &mut diff_buf, tail)?;
    if !rle.is_finished() {
        return Err(corrupt("RLE stream not fully consumed"));
    }
    Ok(info.new_size)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// `hpatch_packUIntWithTag`.
    pub(crate) fn pack_tag(mut v: u64, tag_bits: u32, tag: u8, out: &mut Vec<u8>) {
        let max_first = (1u64 << (7 - tag_bits)) - 1;
        let mut groups = Vec::new();
        while v > max_first {
            groups.push((v & 0x7f) as u8);
            v >>= 7;
        }
        let more = u8::from(!groups.is_empty());
        out.push(v as u8 | tag.checked_shl(8 - tag_bits).unwrap_or(0) | (more << (7 - tag_bits)));
        while let Some(g) = groups.pop() {
            out.push(g | (u8::from(!groups.is_empty()) << 7));
        }
    }

    fn pack(v: u64, out: &mut Vec<u8>) {
        pack_tag(v, 0, 0, out);
    }

    pub(crate) fn build(old_len: u64, new_len: usize, covers: &[(u64, u64, u64)], diff_data: &[u8], ctrl: &[u8], code: &[u8]) -> Vec<u8> {
        let mut cov = Vec::new();
        let mut old_back = 0u64;
        let mut new_back = 0u64;
        for &(o, n, l) in covers {
            if o >= old_back {
                pack_tag(o - old_back, 1, 0, &mut cov);
            } else {
                pack_tag(old_back - o, 1, 1, &mut cov);
            }
            pack(n - new_back, &mut cov);
            pack(l, &mut cov);
            old_back = o + l;
            new_back = n + l;
        }
        let mut out = HDIFF13_MAGIC.to_vec();
        out.push(0);
        let sizes = [
            new_len as u64, old_len, covers.len() as u64, cov.len() as u64, 0,
            ctrl.len() as u64, 0, code.len() as u64, 0, diff_data.len() as u64, 0,
        ];
        for v in sizes {
            pack(v, &mut out);
        }
        out.extend(cov);
        out.extend(ctrl);
        out.extend(code);
        out.extend(diff_data);
        out
    }

    #[test]
    fn packed_integers_roundtrip() {
        for v in [0u64, 1, 63, 64, 127, 128, 300, 1 << 20, 1_163_656_443, u32::MAX as u64] {
            for (bits, tag) in [(0u32, 0u8), (1, 0), (1, 1), (2, 3)] {
                let mut buf = Vec::new();
                pack_tag(v, bits, tag, &mut buf);
                let mut pos = 0;
                assert_eq!(unpack_tag(&buf, &mut pos, bits).unwrap(), v);
                assert_eq!(pos, buf.len());
                if bits > 0 {
                    assert_eq!(buf[0] >> (8 - bits), tag);
                }
            }
        }
    }

    #[test]
    fn applies_covers_gaps_and_rle_add() {
        let old = b"0123456789abcdef".to_vec();
        // new = "XY" + old[4..8] + "Z" + old[2..5], with +1 added by the RLE stream on the
        // last three bytes and a backwards cover (negative old increment).
        let mut ctrl = Vec::new();
        pack_tag(7 - 1, 2, 0, &mut ctrl); // rle0 x7
        pack_tag(3 - 1, 2, 2, &mut ctrl); // rle value x3
        let code = [1u8];
        let diff = build(old.len() as u64, 10, &[(4, 2, 4), (2, 7, 3)], b"XYZ", &ctrl, &code);
        let mut out = Vec::new();
        assert_eq!(apply_hdiff(&old, &mut std::io::Cursor::new(&diff), &mut out).unwrap(), 10);
        assert_eq!(out, b"XY4567Z345");
    }

    /// Rebuild a raw diff from `build` with every buffer compressed by `compress`.
    fn compress_diff(raw: &[u8], ctype: &str, compress: impl Fn(&[u8]) -> Vec<u8>) -> Vec<u8> {
        let info = read_hdiff_info(&mut std::io::Cursor::new(raw)).unwrap();
        let mut header_len = 8 + 1;
        let mut pos = header_len;
        for _ in 0..11 {
            while raw[pos] & 0x80 != 0 {
                pos += 1;
            }
            pos += 1;
        }
        header_len = pos;
        let sizes = [info.cover_buf_size, info.rle_ctrl_size, info.rle_code_size, info.new_diff_size];
        let mut bufs = Vec::new();
        let mut at = header_len;
        for sz in sizes {
            bufs.push(&raw[at..at + sz as usize]);
            at += sz as usize;
        }
        let packed: Vec<Vec<u8>> = bufs.iter().map(|b| if b.is_empty() { Vec::new() } else { compress(b) }).collect();
        let mut out = HDIFF13_MAGIC.to_vec();
        out.extend_from_slice(ctype.as_bytes());
        out.push(0);
        let fields = [
            info.new_size, info.old_size, info.cover_count,
            sizes[0], packed[0].len() as u64, sizes[1], packed[1].len() as u64,
            sizes[2], packed[2].len() as u64, sizes[3], packed[3].len() as u64,
        ];
        for v in fields {
            pack(v, &mut out);
        }
        for (b, p) in bufs.iter().zip(&packed) {
            out.extend_from_slice(if p.is_empty() { b } else { p });
        }
        out
    }

    #[test]
    fn applies_compressed_diffs() {
        let old: Vec<u8> = (0..4000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut new_data = b"header".to_vec();
        new_data.extend_from_slice(&old[100..1100]);
        new_data.extend_from_slice(b"middle");
        new_data.extend_from_slice(&old[50..2050]);
        let mut ctrl = Vec::new();
        pack_tag(new_data.len() as u64 - 1, 2, 0, &mut ctrl);
        let raw = build(old.len() as u64, new_data.len(), &[(100, 6, 1000), (50, 1012, 2000)], b"headermiddle", &ctrl, &[]);
        let mut out = Vec::new();
        apply_hdiff(&old, &mut std::io::Cursor::new(&raw), &mut out).unwrap();
        assert_eq!(out, new_data);

        let zlib = compress_diff(&raw, "zlib", |b| {
            let mut v = vec![(-15i8) as u8];
            v.extend(crate::codecs::xtool::tests::deflate_raw(b, 9, 8));
            v
        });
        let mut out = Vec::new();
        apply_hdiff(&old, &mut std::io::Cursor::new(&zlib), &mut out).unwrap();
        assert_eq!(out, new_data);

        let lzma = compress_diff(&raw, "lzma", |b| {
            let mut alone = Vec::new();
            lzma_rs::lzma_compress(&mut std::io::Cursor::new(b), &mut alone).unwrap();
            let mut v = vec![5u8];
            v.extend_from_slice(&alone[..5]);
            v.extend_from_slice(&alone[13..]);
            v
        });
        let mut out = Vec::new();
        apply_hdiff(&old, &mut std::io::Cursor::new(&lzma), &mut out).unwrap();
        assert_eq!(out, new_data);

        let zstd = compress_diff(&raw, "zstd", |b| zstd::bulk::compress(b, 3).unwrap());
        let mut out = Vec::new();
        apply_hdiff(&old, &mut std::io::Cursor::new(&zstd), &mut out).unwrap();
        assert_eq!(out, new_data);

        let unknown = compress_diff(&raw, "brotli", |b| b.to_vec());
        assert!(matches!(
            apply_hdiff(&old, &mut std::io::Cursor::new(&unknown), &mut Vec::new()),
            Err(FarcError::UnsupportedCodec(_))
        ));
    }

    #[test]
    fn rejects_corrupt_diffs_without_panicking() {
        let old = vec![7u8; 16];
        let mut ctrl = Vec::new();
        pack_tag(5, 2, 0, &mut ctrl);
        let good = build(16, 6, &[(3, 2, 4)], b"ab", &ctrl, &[]);
        let mut out = Vec::new();
        apply_hdiff(&old, &mut std::io::Cursor::new(&good), &mut out).unwrap();
        assert_eq!(out, b"ab\x07\x07\x07\x07");
        for cut in 0..good.len() {
            let r = apply_hdiff(&old, &mut std::io::Cursor::new(&good[..cut]), &mut Vec::new());
            assert!(r.is_err(), "truncated at {cut} accepted");
        }
        assert!(apply_hdiff(&old[..8], &mut std::io::Cursor::new(&good), &mut Vec::new()).is_err());
        for i in 9..good.len() {
            for flip in [0x01u8, 0x5a, 0xff] {
                let mut bad = good.clone();
                bad[i] ^= flip;
                let _ = apply_hdiff(&old, &mut std::io::Cursor::new(&bad), &mut Vec::new());
            }
        }
    }
}
