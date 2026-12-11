//! The stored JPEG header: undoing the PJG header transforms and extracting the frame
//! geometry and quantisation tables.
//!
//! The header is the original sequence of JPEG marker segments between SOI and the end of
//! the last scan, with entropy-coded data removed. Two transforms make it compress better and
//! are undone here: standard Huffman tables are replaced by a two-byte reference, and 8-bit
//! quantisation tables are delta coded along the zig-zag order.

use super::arith::{corrupt, Res};
use super::tables::{AUTO_BLOCK_THRESHOLDS, AUTO_NOISE, AUTO_SEGMENTS, FREQ_MAX, STD_DHT, STD_DHT_LEN};

/// Upper bound for the number of 8x8 blocks of all components together.
pub(super) const MAX_TOTAL_BLOCKS: u64 = 1 << 25;

/// One marker segment of the stored header: `(marker, start, end)` of the whole segment
/// (`FF xx len len ...`).
pub(super) struct Segments<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Segments<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Segments { data, pos: 0 }
    }
}

impl Iterator for Segments<'_> {
    type Item = Res<(u8, usize, usize)>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.data.len() {
            return None;
        }
        let start = self.pos;
        let Some(h) = self.data.get(start..start + 4) else {
            self.pos = self.data.len();
            return Some(corrupt("corrupt header data"));
        };
        let end = start + 2 + ((usize::from(h[2]) << 8) | usize::from(h[3]));
        self.pos = end;
        Some(Ok((h[1], start, end)))
    }
}

/// Undoes the standard-DHT substitution and the DQT delta coding in place.
pub(super) fn restore(hdr: &mut [u8]) -> Res<()> {
    let bad = || "packJPG: corrupt header data".to_string();
    let mut pos = 0usize;
    while pos < hdr.len() {
        let h = hdr.get(pos..pos + 4).ok_or_else(bad)?;
        let (marker, end) = (h[1], pos + 2 + ((usize::from(h[2]) << 8) | usize::from(h[3])));
        let mut p = pos + 4;
        match marker {
            0xC4 => {
                while p < end {
                    p += 1; // table class / id
                    // A first count > 2 is impossible in a real table: it flags a reference
                    // to standard table number `hdr[p + 1]`.
                    if *hdr.get(p).ok_or_else(bad)? > 2 {
                        let which = usize::from(*hdr.get(p + 1).ok_or_else(bad)?);
                        if which >= 4 {
                            return Err(bad());
                        }
                        let n = usize::from(STD_DHT_LEN[which]);
                        hdr.get_mut(p..p + n).ok_or_else(bad)?.copy_from_slice(&STD_DHT[which][..n]);
                    }
                    let counts = hdr.get(p..p + 16).ok_or_else(bad)?;
                    p += 16 + counts.iter().map(|&c| usize::from(c)).sum::<usize>();
                }
            }
            0xDB => {
                while p < end {
                    let sixteen_bit = (*hdr.get(p).ok_or_else(bad)? >> 4) == 1;
                    p += 1;
                    if sixteen_bit {
                        p += 128;
                        continue;
                    }
                    let t = hdr.get_mut(p..p + 64).ok_or_else(bad)?;
                    for i in 1..64 {
                        t[i] = t[i].wrapping_add(t[i - 1]);
                    }
                    p += 64;
                }
            }
            _ => {}
        }
        pos = end;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct Component {
    pub id: u8,
    /// Horizontal / vertical sampling factors.
    pub hs: i32,
    pub vs: i32,
    pub qtable: Option<usize>,
    /// Quantiser per zig-zag position.
    pub quant: [u16; 64],
    /// Block grid (whole MCUs) and the part of it covering the image.
    pub bw: usize,
    pub bh: usize,
    pub vis_w: i32,
    pub vis_h: i32,
    /// Huffman table numbers from the latest SOS naming this component (-1: none yet).
    pub dc_table: i32,
    pub ac_table: i32,
    /// Coding parameters: number of zero-distribution segments and noise threshold.
    pub segments: u8,
    pub noise: u8,
}

impl Component {
    pub(super) fn blocks(&self) -> usize {
        self.bw * self.bh
    }
}

pub(super) struct Frame {
    pub progressive: bool,
    pub comps: Vec<Component>,
    pub mcu_w: i32,
    pub mcu_h: i32,
}

#[inline]
pub(super) fn be16(d: &[u8], i: usize) -> Res<i32> {
    match d.get(i..i + 2) {
        Some(b) => Ok((i32::from(b[0]) << 8) | i32::from(b[1])),
        None => corrupt("corrupt header data"),
    }
}

#[inline]
pub(super) fn byte(d: &[u8], i: usize) -> Res<u8> {
    match d.get(i) {
        Some(&b) => Ok(b),
        None => corrupt("corrupt header data"),
    }
}

/// Largest magnitude a quantised coefficient at zig-zag position `zz` can have.
#[inline]
pub(super) fn max_value(q: u16, zz: usize) -> i32 {
    if q == 0 { 0 } else { (i32::from(FREQ_MAX[zz]) + i32::from(q) - 1) / i32::from(q) }
}

/// Parses frame header and quantisation tables (all segments except DHT, SOS and DRI, which
/// are interpreted while the scans are written) and derives the block geometry.
/// `settings` are explicit (segments, noise) per component, if the PJG header had them.
pub(super) fn parse_frame(hdr: &[u8], settings: Option<([u8; 4], [u8; 4])>) -> Res<Frame> {
    let mut qtables = [[0u16; 64]; 4];
    let mut frame: Option<(bool, i32, i32)> = None;
    let mut comps: Vec<Component> = Vec::new();
    for seg in Segments::new(hdr) {
        let (marker, start, end) = seg?;
        let p = start + 4;
        match marker {
            0xC4 | 0xDA | 0xDD | 0xE0..=0xEF | 0xFE => {}
            0xDB => {
                let mut p = p;
                while p < end {
                    let b = byte(hdr, p)?;
                    let (precision, id) = (b >> 4, usize::from(b & 15));
                    if precision >= 2 || id >= 4 {
                        break;
                    }
                    p += 1;
                    // Copying stops at a zero entry (the rest of the table keeps old values).
                    for i in 0..64 {
                        let v = if precision == 0 { u16::from(byte(hdr, p + i)?) } else { be16(hdr, p + 2 * i)? as u16 };
                        qtables[id][i] = v;
                        if v == 0 {
                            break;
                        }
                    }
                    p += if precision == 0 { 64 } else { 128 };
                }
                if p != end {
                    return corrupt("size mismatch in dqt marker");
                }
            }
            0xC0..=0xC2 => {
                if byte(hdr, p)? != 8 {
                    return corrupt("only 8 bit data precision is supported");
                }
                let height = be16(hdr, p + 1)?;
                let width = be16(hdr, p + 3)?;
                let n = usize::from(byte(hdr, p + 5)?);
                if width == 0 || height == 0 {
                    return corrupt("malformed JPEG (zero image size)");
                }
                if n > 4 {
                    return corrupt("more than 4 components");
                }
                comps.clear();
                for i in 0..n {
                    let q = p + 6 + 3 * i;
                    let sf = byte(hdr, q + 1)?;
                    let qt = byte(hdr, q + 2)?;
                    comps.push(Component {
                        id: byte(hdr, q)?,
                        hs: i32::from(sf >> 4),
                        vs: i32::from(sf & 15),
                        qtable: if qt < 4 { Some(usize::from(qt)) } else { None },
                        quant: [0; 64],
                        bw: 0,
                        bh: 0,
                        vis_w: 0,
                        vis_h: 0,
                        dc_table: -1,
                        ac_table: -1,
                        segments: 10,
                        noise: 6,
                    });
                }
                frame = Some((marker == 0xC2, width, height));
            }
            0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => return corrupt("unsupported JPEG coding process"),
            0xD0..=0xD7 => return corrupt("rst marker found out of place"),
            0xD8 => return corrupt("soi marker found out of place"),
            0xD9 => return corrupt("eoi marker found out of place"),
            _ => return corrupt("unknown marker in header"),
        }
    }
    let Some((progressive, width, height)) = frame else {
        return corrupt("header contains incomplete information");
    };
    if comps.is_empty() {
        return corrupt("header contains incomplete information");
    }
    for c in comps.iter_mut() {
        let Some(t) = c.qtable else { return corrupt("header information is incomplete") };
        c.quant = qtables[t];
        if c.hs == 0 || c.vs == 0 || c.quant[0] == 0 {
            return corrupt("header information is incomplete");
        }
    }
    let hmax = comps.iter().map(|c| c.hs).max().unwrap_or(1);
    let vmax = comps.iter().map(|c| c.vs).max().unwrap_or(1);
    // Same float arithmetic as packJPG (it determines grid sizes for odd factor combinations).
    let mcu_h = (height as f32 / (8 * vmax) as f32).ceil() as i32;
    let mcu_w = (width as f32 / (8 * hmax) as f32).ceil() as i32;
    let mut total: u64 = 0;
    let ncomp = comps.len();
    for (i, c) in comps.iter_mut().enumerate() {
        c.bh = (mcu_h * c.vs) as usize;
        c.bw = (mcu_w * c.hs) as usize;
        c.vis_h = (f64::from(height as f32) * (f64::from(c.vs as f32) / (8.0 * f64::from(vmax)))).ceil() as i32;
        c.vis_w = (f64::from(width as f32) * (f64::from(c.hs as f32) / (8.0 * f64::from(hmax)))).ceil() as i32;
        total += c.blocks() as u64;
        let (segments, noise) = match settings {
            Some((s, n)) => (s[i], n[i]),
            None => {
                let col = if ncomp <= 3 { i } else { 0 };
                let mut row = 0;
                while AUTO_BLOCK_THRESHOLDS[row][col] as usize > c.blocks() {
                    row += 1;
                }
                (AUTO_SEGMENTS[row][col], AUTO_NOISE[row][col])
            }
        };
        if !(1..=49).contains(&segments) || noise > 16 {
            return corrupt("unsupported compression settings");
        }
        c.segments = segments;
        c.noise = noise;
    }
    if total > MAX_TOTAL_BLOCKS {
        return corrupt("image too large");
    }
    Ok(Frame { progressive, comps, mcu_w, mcu_h })
}
