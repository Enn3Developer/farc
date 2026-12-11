//! Pure-Rust bspatch for Colin Percival's `BSDIFF40` and the `ENDSLEY/BSDIFF43` variant.
//!
//! - `BSDIFF40`: 32-byte header (magic, control length, diff length, new size), then three
//!   bzip2 streams: control triples, diff bytes, extra bytes.
//! - `ENDSLEY/BSDIFF43`: 24-byte header (magic, new size), then one bzip2 stream with the
//!   control triple, diff bytes and extra bytes interleaved per step.
//!
//! Each step adds `x` diff bytes to the old file at the current old position, appends `y`
//! extra bytes, then moves the old position by the signed `z`.

use std::io::Write;

use crate::error::{FarcError, Result};

pub const BSDIFF40_MAGIC: &[u8; 8] = b"BSDIFF40";
pub const BSDIFF43_MAGIC: &[u8; 16] = b"ENDSLEY/BSDIFF43";

fn corrupt(reason: impl Into<String>) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("bsdiff: {}", reason.into()),
    }
}

/// bsdiff's sign-magnitude little-endian 64-bit integer.
fn offtin(b: &[u8]) -> Result<i64> {
    let b: [u8; 8] = b.get(..8).ok_or_else(|| corrupt("truncated integer"))?.try_into().unwrap();
    let magnitude = (u64::from_le_bytes(b) & 0x7fff_ffff_ffff_ffff) as i64;
    Ok(if b[7] & 0x80 != 0 { -magnitude } else { magnitude })
}

/// `true` if `prefix` starts with a supported bsdiff signature.
pub fn is_bsdiff(prefix: &[u8]) -> bool {
    prefix.starts_with(BSDIFF40_MAGIC) || prefix.starts_with(BSDIFF43_MAGIC)
}

struct Patcher<'a> {
    old: &'a [u8],
    new: Vec<u8>,
    new_size: usize,
    old_pos: i64,
}

impl Patcher<'_> {
    fn step(&mut self, x: i64, diff: &[u8], y: i64, extra: &[u8], z: i64) -> Result<()> {
        if x < 0 || y < 0 || self.new.len() as i64 + x + y > self.new_size as i64 {
            return Err(corrupt("control step out of range"));
        }
        for (i, &d) in diff.iter().enumerate() {
            let o = self.old_pos + i as i64;
            let base = if (0..self.old.len() as i64).contains(&o) { self.old[o as usize] } else { 0 };
            self.new.push(d.wrapping_add(base));
        }
        self.new.extend_from_slice(extra);
        self.old_pos = self
            .old_pos
            .checked_add(x)
            .and_then(|p| p.checked_add(z))
            .ok_or_else(|| corrupt("old position overflow"))?;
        Ok(())
    }
}

fn take<'a>(data: &'a [u8], pos: &mut usize, n: i64) -> Result<&'a [u8]> {
    let n = usize::try_from(n).map_err(|_| corrupt("negative length"))?;
    let s = data.get(*pos..pos.checked_add(n).ok_or_else(|| corrupt("length overflow"))?)
        .ok_or_else(|| corrupt("truncated stream"))?;
    *pos += n;
    Ok(s)
}

/// Apply a bsdiff patch to `old`, writing the new file to `out`.
pub fn apply_bsdiff(old: &[u8], patch: &[u8], out: &mut dyn Write) -> Result<u64> {
    let bz = super::bzip2::decompress;
    if patch.starts_with(BSDIFF43_MAGIC) {
        let new_size = usize::try_from(offtin(&patch[16..])?).map_err(|_| corrupt("negative new size"))?;
        let limit = new_size.saturating_mul(2).saturating_add(1 << 20);
        let body = bz(patch.get(24..).ok_or_else(|| corrupt("truncated header"))?, limit)?;
        let mut p = Patcher { old, new: Vec::with_capacity(new_size), new_size, old_pos: 0 };
        let mut at = 0usize;
        while p.new.len() < new_size {
            let ctrl = take(&body, &mut at, 24)?;
            let (x, y, z) = (offtin(ctrl)?, offtin(&ctrl[8..])?, offtin(&ctrl[16..])?);
            let diff = take(&body, &mut at, x)?;
            let extra = take(&body, &mut at, y)?;
            p.step(x, diff, y, extra, z)?;
        }
        out.write_all(&p.new)?;
        return Ok(new_size as u64);
    }
    if !patch.starts_with(BSDIFF40_MAGIC) || patch.len() < 32 {
        return Err(corrupt("missing BSDIFF40 signature"));
    }
    let ctrl_len = usize::try_from(offtin(&patch[8..])?).map_err(|_| corrupt("negative control length"))?;
    let diff_len = usize::try_from(offtin(&patch[16..])?).map_err(|_| corrupt("negative diff length"))?;
    let new_size = usize::try_from(offtin(&patch[24..])?).map_err(|_| corrupt("negative new size"))?;
    let ctrl_end = 32usize.checked_add(ctrl_len).ok_or_else(|| corrupt("length overflow"))?;
    let diff_end = ctrl_end.checked_add(diff_len).ok_or_else(|| corrupt("length overflow"))?;
    if diff_end > patch.len() {
        return Err(corrupt("truncated patch"));
    }
    let limit = new_size.saturating_add(1 << 20);
    let ctrl = bz(&patch[32..ctrl_end], limit.saturating_mul(8))?;
    let diff = bz(&patch[ctrl_end..diff_end], limit)?;
    let extra = bz(&patch[diff_end..], limit)?;
    let mut p = Patcher { old, new: Vec::with_capacity(new_size), new_size, old_pos: 0 };
    let (mut cp, mut dp, mut ep) = (0usize, 0usize, 0usize);
    while p.new.len() < new_size {
        let c = take(&ctrl, &mut cp, 24)?;
        let (x, y, z) = (offtin(c)?, offtin(&c[8..])?, offtin(&c[16..])?);
        let d = take(&diff, &mut dp, x)?;
        let e = take(&extra, &mut ep, y)?;
        p.step(x, d, y, e, z)?;
    }
    out.write_all(&p.new)?;
    Ok(new_size as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offtin_is_sign_magnitude() {
        assert_eq!(offtin(&[5, 0, 0, 0, 0, 0, 0, 0]).unwrap(), 5);
        assert_eq!(offtin(&[5, 0, 0, 0, 0, 0, 0, 0x80]).unwrap(), -5);
        assert_eq!(offtin(&[0, 1, 0, 0, 0, 0, 0, 0]).unwrap(), 256);
    }

    #[test]
    fn garbage_never_panics() {
        let mut p = BSDIFF40_MAGIC.to_vec();
        p.extend_from_slice(&[0xff; 40]);
        for cut in 0..p.len() {
            let _ = apply_bsdiff(b"old", &p[..cut], &mut Vec::new());
        }
        let mut q = BSDIFF43_MAGIC.to_vec();
        q.extend_from_slice(&[0x7f; 30]);
        let _ = apply_bsdiff(b"old", &q, &mut Vec::new());
    }
}
