//! Coded byte arrays: every array gets the cheapest of the available entropy coders.

use super::histogram::{Histogram, histogram};
use super::{cost, huffman, multi, rle, tans};

/// Set of coders and coder variants the encoder may use.
#[derive(Clone, Copy)]
pub(super) struct Flags(pub u32);

impl Flags {
    pub fn huffman_split(self) -> bool {
        self.0 & 1 != 0
    }
    fn tans(self) -> bool {
        self.0 & 2 != 0
    }
    fn rle(self) -> bool {
        self.0 & 4 != 0
    }
    pub fn rle_huffman(self) -> bool {
        self.0 & 8 != 0
    }
    fn multi(self) -> bool {
        self.0 & 0x10 != 0
    }
    pub fn huffman_runs(self) -> bool {
        self.0 & 0x40 != 0
    }
    pub fn without_multi(self) -> Self {
        Self(self.0 & !0x10)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Params {
    pub level: i32,
    pub flags: Flags,
    /// Bytes that one unit of decode time is worth.
    pub speed: f32,
}

/// Block type in an array header.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Tans = 1,
    Huffman = 2,
    Rle = 3,
    Huffman2 = 4,
    Multi = 5,
}

/// Longest array that may be stored raw.
const MAX_RAW: usize = 0x3_ffff;

/// 5-byte header of a coded array.
pub(super) fn header(kind: Kind, raw_len: usize, size: usize) -> [u8; 5] {
    let value = ((kind as u64) << 18 | (raw_len as u64 - 1)) << 18 | size as u64;
    let bytes = value.to_be_bytes();
    [bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

/// Uncompressed array with its 3-byte header.
pub(super) fn raw(data: &[u8], space: usize) -> Option<Vec<u8>> {
    if data.len() > MAX_RAW || space < data.len() + 3 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len() + 3);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(data);
    Some(out)
}

/// Switch to the shorter header form if the sizes allow it.
pub(super) fn compact_header(mut array: Vec<u8>, cost: f32) -> (Vec<u8>, f32) {
    if array.len() > 0x1004 {
        return (array, cost);
    }
    let kind = array[0] >> 4;
    if kind == 0 {
        let n = array.len() - 3;
        if n < 0x1000 {
            array.splice(..3, (n as u16 | 0x8000).to_be_bytes());
            return (array, cost - 1.0);
        }
        return (array, cost);
    }
    let value = array[..5].iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
    let size = array.len() - 5;
    let raw_len = (value >> 18 & 0x3_ffff) as usize + 1;
    let saved = raw_len - size - 1;
    if size < 0x400 && saved < 0x400 {
        let short = (u32::from(kind) | 8) << 20 | (saved as u32) << 10 | size as u32;
        array.splice(..5, short.to_be_bytes()[1..].iter().copied());
        return (array, cost - 2.0);
    }
    (array, cost)
}

/// Code `data` for less than `limit`. `space` is the room in the output buffer.
pub(super) fn encode_with_counts(
    data: &[u8],
    counts: &Histogram,
    p: &Params,
    limit: f32,
    space: usize,
) -> Option<(Vec<u8>, f32)> {
    let n = data.len();
    if space < 6 {
        return None;
    }
    let raw_cost = n as f32 + 3.0;
    let max_count = counts.iter().copied().max().unwrap_or(0) as usize;
    if n > 0 && max_count == n {
        if n < 6 {
            return raw(data, space).map(|out| (out, raw_cost));
        }
        let cost = cost::memset(n as i64) * p.speed + 6.0;
        if limit <= cost {
            return None;
        }
        let mut out = header(Kind::Rle, n, 1).to_vec();
        out.push(data[0]);
        return Some((out, cost));
    }

    let mut best_cost = if raw_cost <= limit { raw_cost } else { limit };
    let mut best: Option<(Kind, Vec<u8>)> = None;
    if p.level >= 3 || max_count >= n >> 7 {
        if p.flags.rle() {
            let budget = (best_cost - (cost::rle(n as i64) * p.speed + 5.0)) as i64;
            let budget = budget.min(space as i64 - 5);
            if budget > 0 {
                let coded = rle::encode(data, budget as usize, p);
                if let Some((block, cost)) = coded
                    && block.len() as i64 <= budget
                    && cost < best_cost
                {
                    best_cost = cost;
                    best = Some((Kind::Rle, block));
                }
            }
        }
        if n > 31 {
            let settings = huffman::Settings {
                speed: p.speed,
                limit: best_cost,
                max_time: f32::MAX,
                allow_split: p.flags.huffman_split(),
                separate_runs: p.flags.huffman_runs(),
                optimal: p.level > 5,
                space: space - 5,
            };
            if let Some(block) = huffman::encode(data, counts, &settings)
                && block.data.len() <= n
            {
                best_cost = block.cost;
                let kind = if block.kind == 4 { Kind::Huffman2 } else { Kind::Huffman };
                best = Some((kind, block.data));
            }
            if p.flags.tans()
                && let Some((block, cost)) =
                    tans::encode(data, counts, p.speed, best_cost, space - 5)
            {
                best_cost = cost;
                best = Some((Kind::Tans, block));
            }
            if p.flags.multi()
                && ((best.is_some() && best_cost < limit) || n < 0x2_0000 || p.level > 8)
                && let Some((block, cost)) = multi::encode(data, counts, p, best_cost, space - 5)
            {
                best_cost = cost;
                best = Some((Kind::Multi, block));
            }
        }
    }
    if let Some((kind, block)) = best
        && best_cost < raw_cost
    {
        let mut out = Vec::with_capacity(block.len() + 5);
        out.extend_from_slice(&header(kind, n, block.len()));
        out.extend_from_slice(&block);
        return Some((out, best_cost));
    }
    if raw_cost < limit { raw(data, space).map(|out| (out, raw_cost)) } else { None }
}

/// Result of coding one array.
pub(super) struct Coded {
    pub data: Vec<u8>,
    pub cost: f32,
    /// Statistics of the raw array, unless it was too short to be coded.
    pub counts: Option<Box<Histogram>>,
}

/// Arrays up to this size are always stored raw.
const MIN_CODED: usize = 0x21;

pub(super) fn encode(data: &[u8], p: &Params, limit: f32, space: usize) -> Option<Coded> {
    if data.len() < MIN_CODED {
        let cost = data.len() as f32 + 3.0;
        return Some(Coded { data: raw(data, space)?, cost, counts: None });
    }
    let counts = Box::new(histogram(data));
    let (data, cost) = encode_with_counts(data, &counts, p, limit, space)?;
    Some(Coded { data, cost, counts: Some(counts) })
}

/// Like [`encode`], with the shortest possible header.
pub(super) fn encode_compact(
    data: &[u8],
    p: &Params,
    limit: f32,
    space: usize,
) -> Option<(Vec<u8>, f32)> {
    let coded = encode(data, p, limit, space)?;
    Some(compact_header(coded.data, coded.cost))
}
