//! Bit-exact pure-Rust LZ4 compressors (`LZ4_compress_fast`, `LZ4_compress_HC`,
//! `LZ4F_compressFrame`) reproducing specific liblz4 releases, as needed to rebuild
//! XTool (`PrecompLZ4`) streams byte for byte.
//!
//! # Public API
//!
//! * [`compress_fast`], [`compress_hc`], [`compress_frame`]: exactly what XTool's
//!   `LZ4Restore` does for the `lz4` / `lz4hc` / `lz4f` codecs (including its destination
//!   capacities, the `_continue` chunking for `block_kb > 0`, and truncated output where
//!   liblz4 fails), for a chosen [`Version`].
//! * [`Compressor`]: the same, plus the raw `LZ4_compress_fast` / `LZ4_compress_HC` calls with
//!   an explicit destination capacity, reusing its tables across calls.
//!
//! # Versions
//!
//! Every lz4 release from v1.7.3 to v1.11.1 was diffed (XTool call patterns, levels 0..15,
//! block chunking, all LZ4F block sizes/modes, synthetic edge cases and game data). Releases
//! fall into these output classes:
//!
//! | API                                   | identical output classes                                   |
//! |---------------------------------------|------------------------------------------------------------|
//! | fast (+ `_continue`, LZ4F levels < 3) | 1.7.3–1.8.1 · **1.8.2–1.10.0** · 1.11.x                     |
//! | HC hash chain (levels 3–9)            | 1.7.3–1.8.0 · 1.8.1 · **1.8.2–1.11.1**                      |
//! | HC levels 1–2                         | ≤1.8.0 · 1.8.1 · **1.8.2–1.9.4** · **1.10.0** (`lz4mid`) · 1.11.x |
//! | HC optimal (levels 10–12)             | 1.7.3–1.7.4 · 1.7.5 · 1.8.0 · 1.8.1 · **1.8.2–1.9.1** · **1.9.2–1.10.0** · 1.11.x |
//!
//! Bold classes are implemented ([`Version`] lists 1.8.2, 1.8.3, 1.9.0–1.9.4, 1.10.0). The
//! differences that matter inside the supported range:
//!
//! * **1.9.2**: the optimal parser's chain-swap scan skips ahead (`step = accel++ >> 4`,
//!   reset when a better chain is found) and pattern-analysis candidates must lie above
//!   `lowestMatchIndex` instead of `dictLimit` → different level 10–12 output.
//! * **1.10.0**: levels 1–2 use the new `lz4mid` parser (two direct-mapped 4/8-byte hash
//!   tables sharing the HC hash table), and `LZ4HC_CLEVEL_MIN` drops from 3 to 2, so LZ4F
//!   level 2 switches from the fast compressor to `lz4mid`.
//! * Output-neutral changes that are emulated anyway: the `limitedOutput` pre-checks
//!   (HC `len >> 8` → `len / 255` in 1.9.0, fast `matchCode >> 8` → `(matchCode + 240) / 255`
//!   in 1.9.2) are never stricter than the real encoded size, and the acceleration clamp to
//!   65537 (1.9.3) only matters above XTool's 7-bit range.
//!
//! Not implemented: ≤1.8.1 (different fast parser, HC match finder and optimal parser) and
//! 1.11.x (rewritten next-position test in the fast parser, new `lz4mid` and optimal parser).
//! The Dredge FitGirl repack ships `liblz4.so.1.8.3.dll` (MSYS2 GCC 8.2.0, x64).
//!
//! # Scope / limits
//!
//! * Models the 64-bit library build (`byU32` tables with the 5-byte hash above 64 KiB);
//!   32-bit builds (`byPtr`, 4-byte hash) are not modelled.
//! * Inputs larger than `LZ4_MAX_INPUT_SIZE` (0x7E000000) fail like liblz4 does (frames:
//!   `None`), so the >2 GiB index-rescaling paths are never needed.
//! * Single-segment use only (one-shot, `_continue` over consecutive blocks of one buffer,
//!   LZ4F with `stableSrc`), which is all XTool and `LZ4F_compressFrame` do.

#![allow(clippy::too_many_arguments, clippy::needless_range_loop)]

mod common;
mod fast;
mod frame;
mod hc;

pub use common::compress_bound;
use common::SLACK;

use fast::{Limit, MatchCheck, TableU16, TableU32};
use hc::{HcCtx, HcFlavor};

/// liblz4 release whose exact compressor output is reproduced (see the module docs for the
/// equivalence classes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Version {
    V1_8_2,
    V1_8_3,
    V1_9_0,
    V1_9_1,
    V1_9_2,
    V1_9_3,
    V1_9_4,
    V1_10_0,
}

impl Version {
    pub const ALL: &'static [Version] = &[
        Version::V1_8_2,
        Version::V1_8_3,
        Version::V1_9_0,
        Version::V1_9_1,
        Version::V1_9_2,
        Version::V1_9_3,
        Version::V1_9_4,
        Version::V1_10_0,
    ];

    /// Parse `"1.8.3"` / `"v1.8.3"`.
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim_start_matches('v');
        Version::ALL.iter().copied().find(|v| v.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        use Version::*;
        match self {
            V1_8_2 => "1.8.2",
            V1_8_3 => "1.8.3",
            V1_9_0 => "1.9.0",
            V1_9_1 => "1.9.1",
            V1_9_2 => "1.9.2",
            V1_9_3 => "1.9.3",
            V1_9_4 => "1.9.4",
            V1_10_0 => "1.10.0",
        }
    }

    fn profile(self) -> Profile {
        use Version::*;
        Profile {
            fast_check: if self >= V1_9_2 { MatchCheck::Div255 } else { MatchCheck::Shift8 },
            accel_clamp: self >= V1_9_3,
            hc: HcFlavor { limit_shift8: self <= V1_8_3, v192: self >= V1_9_2 },
            frame_max_header: 19,
            hc_mid: self >= V1_10_0,
            hc_min_level: if self >= V1_10_0 { 2 } else { 3 },
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Profile {
    fast_check: MatchCheck,
    /// `acceleration > LZ4_ACCELERATION_MAX (65537)` is clamped (>= 1.9.3).
    accel_clamp: bool,
    hc: HcFlavor,
    frame_max_header: usize,
    /// Levels 1-2 use `lz4mid` (>= 1.10).
    hc_mid: bool,
    /// `LZ4HC_CLEVEL_MIN`: first LZ4F level that uses HC.
    hc_min_level: i32,
}

impl Profile {
    fn accel(&self, a: i32) -> u32 {
        let a = if a < 1 { 1 } else { a as u32 };
        if self.accel_clamp { a.min(65_537) } else { a }
    }
}

/// Reusable compression state (tables are allocated once and reset per call).
pub struct Compressor {
    version: Version,
    p: Profile,
    t32: TableU32,
    t16: TableU16,
    hc: HcCtx,
}

impl Compressor {
    pub fn new(version: Version) -> Self {
        Compressor { version, p: version.profile(), t32: TableU32::new(), t16: TableU16::new(), hc: HcCtx::new() }
    }

    pub fn version(&self) -> Version {
        self.version
    }

    /// `LZ4_compress_fast(src, dst, n, dst_capacity, acceleration)`; `None` where liblz4 returns 0.
    pub fn lz4_compress_fast(&mut self, src: &[u8], dst_capacity: usize, acceleration: i32) -> Option<Vec<u8>> {
        let mut out = vec![0u8; dst_capacity.min(compress_bound(src.len())) + SLACK];
        let n = self.fast_oneshot(src, dst_capacity, acceleration, &mut out, 0)?;
        out.truncate(n);
        Some(out)
    }

    /// `LZ4_compress_HC(src, dst, n, dst_capacity, level)`; `None` where liblz4 returns 0.
    pub fn lz4_compress_hc(&mut self, src: &[u8], dst_capacity: usize, level: i32) -> Option<Vec<u8>> {
        let mut out = vec![0u8; dst_capacity.min(compress_bound(src.len())) + SLACK];
        let n = self.hc_oneshot(src, dst_capacity, level, &mut out, 0)?;
        out.truncate(n);
        Some(out)
    }

    fn fast_oneshot(&mut self, src: &[u8], cap: usize, accel: i32, dst: &mut [u8], op: usize) -> Option<usize> {
        let n = src.len();
        if n > common::MAX_INPUT_SIZE {
            return None;
        }
        let accel = self.p.accel(accel);
        let limit = Limit { cap: if cap >= compress_bound(n) { None } else { Some(cap) }, check: self.p.fast_check };
        if n < fast::LIMIT_64K {
            self.t16.reset_table();
            fast::compress_block(&mut self.t16, src, 0, n, accel, limit, dst, op)
        } else {
            self.t32.reset_table();
            fast::compress_block(&mut self.t32, src, 0, n, accel, limit, dst, op)
        }
    }

    fn hc_oneshot(&mut self, src: &[u8], cap: usize, level: i32, dst: &mut [u8], op: usize) -> Option<usize> {
        let n = src.len();
        if n > common::MAX_INPUT_SIZE {
            return None;
        }
        self.hc.reset();
        let cap = if cap < compress_bound(n) { Some(cap) } else { None };
        hc::compress_block(&mut self.hc, src, 0, n, hc::level_params(level, self.p.hc_mid), cap, self.p.hc, dst, op)
    }

    /// XTool `LZ4_CODEC` restore: `LZ4_compress_fast` (block_kb == 0) or a
    /// `LZ4_resetStream` + `LZ4_compress_fast_continue` loop over `block_kb` KiB chunks,
    /// with XTool's destination capacities. Returns the bytes XTool would produce
    /// (empty / truncated where liblz4 fails).
    pub fn xtool_fast(&mut self, src: &[u8], acceleration: i32, block_kb: usize) -> Vec<u8> {
        let n = src.len();
        if block_kb == 0 {
            let cap = frame::frame_bound_null(n, self.p.frame_max_header);
            return self.lz4_compress_fast(src, cap, acceleration).unwrap_or_default();
        }
        let mut out = vec![0u8; compress_bound(n) + SLACK];
        let bs = block_kb.saturating_mul(1024);
        let accel = self.p.accel(acceleration);
        self.t32.reset_table();
        let mut b = 0usize;
        let mut op = 0usize;
        while b < n && n <= common::MAX_INPUT_SIZE {
            let len = bs.min(n - b);
            // `maxDstSize = NewSize - Res1` (always `limitedOutput` in fast_continue).
            let cap = n.saturating_sub(op);
            let limit = Limit { cap: Some(cap), check: self.p.fast_check };
            match fast::compress_block(&mut self.t32, src, b, b + len, accel, limit, &mut out, op) {
                Some(o) => op = o,
                None => break,
            }
            b = b.saturating_add(bs);
        }
        out.truncate(op);
        out
    }

    /// XTool `LZ4HC_CODEC` restore: `LZ4_compress_HC` (block_kb == 0) or
    /// `LZ4_resetStreamHC` + `LZ4_compress_HC_continue` over `block_kb` KiB chunks.
    pub fn xtool_hc(&mut self, src: &[u8], level: i32, block_kb: usize) -> Vec<u8> {
        let n = src.len();
        if block_kb == 0 {
            let cap = frame::frame_bound_null(n, self.p.frame_max_header);
            return self.lz4_compress_hc(src, cap, level).unwrap_or_default();
        }
        let mut out = vec![0u8; compress_bound(n) + SLACK];
        let bs = block_kb.saturating_mul(1024);
        let strat = hc::level_params(level, self.p.hc_mid);
        self.hc.reset();
        let mut b = 0usize;
        let mut op = 0usize;
        while b < n && n <= common::MAX_INPUT_SIZE {
            let len = bs.min(n - b);
            let cap = n.saturating_sub(op);
            let cap = if cap < compress_bound(len) { Some(cap) } else { None };
            match hc::compress_block(&mut self.hc, src, b, b + len, strat, cap, self.p.hc, &mut out, op) {
                Some(o) => op = o,
                None => break,
            }
            b = b.saturating_add(bs);
        }
        out.truncate(op);
        out
    }

    /// `LZ4F_compressFrame` with zeroed preferences except `compressionLevel`,
    /// `frameInfo.blockSizeID` and `frameInfo.blockMode` (0 = linked, 1 = independent).
    /// `None` where liblz4 returns an error code.
    pub fn compress_frame(&mut self, src: &[u8], level: i32, block_size_id: u32, block_mode: u32) -> Option<Vec<u8>> {
        let n = src.len();
        if n > common::MAX_INPUT_SIZE {
            // Not modelled (liblz4 rescales its indexes beyond 2 GiB); XTool streams are < 2 GiB.
            return None;
        }
        let bsid = frame::optimal_bsid(block_size_id, n);
        let bsize = frame::block_size(bsid)?;
        let bsid = if bsid == 0 { 4 } else { bsid };
        // XTool only ever passes 0 (linked) or 1 (independent).
        let independent = block_mode != 0 || n <= bsize;
        let mut out = vec![0u8; frame::frame_bound_null(n, 19) + SLACK];
        let mut op = frame::header(&mut out, bsid, independent);
        let use_hc = level >= self.p.hc_min_level;
        let strat = hc::level_params(level, self.p.hc_mid);
        if use_hc {
            self.hc.reset();
        } else {
            self.t32.reset_table();
        }
        let mut pos = 0usize;
        while pos < n {
            let len = bsize.min(n - pos);
            let hdr = op;
            let start = op + 4;
            // LZ4F_makeBlock: dstCapacity = srcSize - 1 (always limitedOutput).
            let cap = Some(len - 1);
            let r = if use_hc {
                if independent {
                    self.hc.reset();
                    hc::compress_block(&mut self.hc, &src[pos..pos + len], 0, len, strat, cap, self.p.hc, &mut out, start)
                } else {
                    hc::compress_block(&mut self.hc, src, pos, pos + len, strat, cap, self.p.hc, &mut out, start)
                }
            } else {
                let limit = Limit { cap, check: self.p.fast_check };
                if independent {
                    let blk = &src[pos..pos + len];
                    if len < fast::LIMIT_64K {
                        self.t16.reset_table();
                        fast::compress_block(&mut self.t16, blk, 0, len, 1, limit, &mut out, start)
                    } else {
                        self.t32.reset_table();
                        fast::compress_block(&mut self.t32, blk, 0, len, 1, limit, &mut out, start)
                    }
                } else {
                    fast::compress_block(&mut self.t32, src, pos, pos + len, 1, limit, &mut out, start)
                }
            };
            match r {
                Some(end) => {
                    out[hdr..start].copy_from_slice(&((end - start) as u32).to_le_bytes());
                    op = end;
                }
                None => {
                    out[hdr..start].copy_from_slice(&(len as u32 | 0x8000_0000).to_le_bytes());
                    out[start..start + len].copy_from_slice(&src[pos..pos + len]);
                    op = start + len;
                }
            }
            pos += len;
        }
        out[op..op + 4].fill(0);
        out.truncate(op + 4);
        Some(out)
    }
}

impl TableU32 {
    fn reset_table(&mut self) {
        self.0.fill(0);
    }
}
impl TableU16 {
    fn reset_table(&mut self) {
        self.0.fill(0);
    }
}

/// XTool `LZ4_CODEC` restore (see [`Compressor::xtool_fast`]).
pub fn compress_fast(src: &[u8], acceleration: i32, block_kb: usize, version: Version) -> Vec<u8> {
    Compressor::new(version).xtool_fast(src, acceleration, block_kb)
}

/// XTool `LZ4HC_CODEC` restore (see [`Compressor::xtool_hc`]).
pub fn compress_hc(src: &[u8], level: i32, block_kb: usize, version: Version) -> Vec<u8> {
    Compressor::new(version).xtool_hc(src, level, block_kb)
}

/// XTool `LZ4F_CODEC` restore (see [`Compressor::compress_frame`]).
pub fn compress_frame(src: &[u8], level: i32, block_size_id: u32, block_mode: u32, version: Version) -> Option<Vec<u8>> {
    Compressor::new(version).compress_frame(src, level, block_size_id, block_mode)
}

/// `LZ4F_compressFrameBound(n, NULL)` of `version` (the destination capacity XTool uses).
pub fn frame_bound(n: usize, version: Version) -> usize {
    frame::frame_bound_null(n, version.profile().frame_max_header)
}

#[cfg(test)]
mod tests;
