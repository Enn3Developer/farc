//! Long-distance matches (`ldmf`), which reach further back than the dictionary.
//!
//! They are not part of the main bitstream. A separate rANS stream lists them ordered by source, so
//! the decoder can put the data aside when it passes the source, and insert it at the destination.

use std::collections::BTreeMap;

use super::{INIT_CDF16, INIT_CDF32, Rans, bsr_p1, build_slot_table};
use crate::error::{FarcError, Result};

/// `lz_state` after a long-distance match.
pub(super) const LZ_STATE: usize = 13;

const COUNT_BITS: [u8; 16] = [2, 2, 2, 3, 3, 4, 5, 6, 4, 4, 4, 4, 5, 5, 6, 7];
const BACK_BITS: [u8; 16] = [4, 4, 4, 4, 5, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

/// Contexts for whether the next match is new, repeated, or repeats only its distance.
const AFTER_NEW: [u8; 8] = [0, 0, 0, 1, 2, 3, 4, 5];
const AFTER_REPEAT: [u8; 8] = [4, 4, 4, 4, 6, 6, 6, 6];
const AFTER_SAME_DISTANCE: [u8; 8] = [5, 5, 5, 5, 7, 7, 7, 7];

/// Matches that can be repeated.
const HISTORY: usize = 0x1_0000;

/// Contexts of [`IntModel`], and the largest number of bits after the leading one plus one.
const INT_SLOTS: usize = 48;

fn corrupted(reason: &str) -> FarcError {
    FarcError::CorruptedBlock { offset: 0, reason: format!("LOLZ ldmf: {reason}") }
}

/// Integers as a bit count and that many modelled bits.
struct IntModel {
    is_nonzero: [u16; 2],
    bits_lo: [[u16; 33]; INT_SLOTS],
    bits_hi: [[u16; 17]; INT_SLOTS],
    /// `[INT_SLOTS][4096]`
    tree: Vec<u16>,
}

impl IntModel {
    fn new() -> Self {
        Self {
            is_nonzero: [0x4000; 2],
            bits_lo: [INIT_CDF32; INT_SLOTS],
            bits_hi: [INIT_CDF16; INT_SLOTS],
            tree: vec![0x2000; INT_SLOTS << 12],
        }
    }

    /// `previous` is the last value of this kind. `mask` limits the context of the bits.
    fn decode(&mut self, rc: &mut Rans<'_>, previous: u64, mask: usize) -> Result<u64> {
        let ctx = (64 - previous.leading_zeros()) as usize;
        if ctx >= INT_SLOTS {
            return Err(corrupted("value out of range"));
        }
        if rc.dec_bit15(&mut self.is_nonzero[usize::from(ctx != 0)], 5)? == 0 {
            return Ok(0);
        }
        let mut bits = rc.dec_cdf32_cost(&mut self.bits_lo[ctx], 6, false)?.0;
        if bits == 31 {
            bits += rc.dec_cdf16(&mut self.bits_hi[ctx], 5)?;
        }
        let tree = &mut self.tree[bits << 12..][..1 << 12];
        let (mut value, mut node) = (1u64, 1usize);
        for _ in 0..bits {
            let bit = rc.dec_bit14(&mut tree[node], 4)?;
            value = value << 1 | u64::from(bit);
            node = (node << 1 | bit as usize) & mask;
        }
        Ok(value)
    }
}

/// How far back in the history something is.
struct BackModel {
    is_nonzero: [u16; 32],
    slot: [[u16; 17]; 32],
    high: [[u16; 17]; 16],
    /// `[high][slot]`
    low: Vec<[[u16; 17]; 16]>,
}

impl BackModel {
    fn new() -> Self {
        Self {
            is_nonzero: [0x8000; 32],
            slot: [INIT_CDF16; 32],
            high: [INIT_CDF16; 16],
            low: vec![[INIT_CDF16; 16]; 16],
        }
    }

    fn decode(&mut self, rc: &mut Rans<'_>, ctx: usize, slots: &[(u32, u8)]) -> Result<usize> {
        if rc.dec_bit16_cost(&mut self.is_nonzero[ctx], 7, false)?.0 == 0 {
            return Ok(1);
        }
        let slot = rc.dec_cdf16(&mut self.slot[ctx], 5)?;
        let (mut value, bits) = slots[slot];
        let mut high = 0;
        if bits > 4 {
            high = rc.dec_cdf16(&mut self.high[slot], 6)?;
            value += (high as u32) << (bits.max(8) - 4);
            if bits > 8 {
                value += rc.dec_raw(u32::from(bits) - 8)? << 4;
            }
        }
        let low = rc.dec_cdf16(&mut self.low[high][slot], 7)?;
        let back = value as usize + low + 2;
        if back > HISTORY {
            return Err(corrupted("repeats a match out of range"));
        }
        Ok(back)
    }
}

#[derive(Clone, Copy, Default)]
struct Match {
    /// Source relative to that of the previous match.
    step: u64,
    /// From source to destination, without the minimum.
    distance: u64,
    len: u32,
}

/// Matches as they are stored.
struct Reader<'a> {
    rc: Rans<'a>,
    is_repeat: [u16; 8],
    is_same_distance: u16,
    is_end: u16,
    /// For sources and distances, and for lengths.
    offsets: IntModel,
    lengths: IntModel,
    count_lo: [u16; 17],
    count_hi: [u16; 17],
    repeat_back: BackModel,
    distance_back: BackModel,
    count_slots: Vec<(u32, u8)>,
    back_slots: Vec<(u32, u8)>,
    state: usize,
    history: Vec<Match>,
    /// Index of the next match in the history.
    next: usize,
    /// Matches that still have to be repeated, and from how far back.
    repeats: usize,
    back: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Result<Self> {
        let mut reader = Self {
            rc: Rans::new(data)?,
            is_repeat: [0x2000; 8],
            is_same_distance: 0x2000,
            is_end: 0x2000,
            offsets: IntModel::new(),
            lengths: IntModel::new(),
            count_lo: INIT_CDF16,
            count_hi: INIT_CDF16,
            repeat_back: BackModel::new(),
            distance_back: BackModel::new(),
            count_slots: build_slot_table(&COUNT_BITS, 0x118),
            back_slots: build_slot_table(&BACK_BITS, 0x1_0000),
            state: 0,
            history: vec![Match::default(); HISTORY],
            next: 0,
            repeats: 0,
            back: 0,
        };
        // Hints for allocations and the lookup of matches.
        for _ in 0..3 {
            reader.lengths.decode(&mut reader.rc, 0, 0xfff)?;
        }
        reader.count()?;
        Ok(reader)
    }

    fn count(&mut self) -> Result<usize> {
        let low = self.rc.dec_cdf16(&mut self.count_lo, 6)?;
        if low < 12 {
            return Ok(low);
        }
        let slot = self.rc.dec_cdf16(&mut self.count_hi, 6)?;
        let &(base, bits) =
            self.count_slots.get(slot).ok_or_else(|| corrupted("invalid number of repeats"))?;
        let middle = if bits > 2 { self.rc.dec_raw(u32::from(bits) - 2)? << 2 } else { 0 };
        Ok(low + (base + middle) as usize)
    }

    fn before(&self, back: usize) -> Match {
        self.history[(self.next + HISTORY - back) % HISTORY]
    }

    /// `None` at the end.
    fn read(&mut self) -> Result<Option<Match>> {
        let rc = &mut self.rc;
        let found = if self.repeats > 0 {
            self.repeats -= 1;
            self.before(self.back)
        } else if rc.dec_bit14(&mut self.is_repeat[self.state], 5)? == 0 {
            self.state = AFTER_NEW[self.state].into();
            let last = self.before(1);
            let rc = &mut self.rc;
            let step = self.offsets.decode(rc, last.step, 0x3ff)?;
            let distance = self.offsets.decode(rc, last.distance, 0xfff)?;
            Match { step, distance, len: self.length(last)? }
        } else if rc.dec_bit14(&mut self.is_same_distance, 5)? != 0 {
            self.state = AFTER_SAME_DISTANCE[self.state].into();
            let last = self.before(1);
            let step = self.offsets.decode(&mut self.rc, last.step, 0x3ff)?;
            let len = self.length(last)?;
            let back = self.distance_back.decode(&mut self.rc, 0, &self.back_slots)?;
            Match { step, distance: self.before(back).distance, len }
        } else if rc.dec_bit14(&mut self.is_end, 2)? == 0 {
            self.state = AFTER_REPEAT[self.state].into();
            self.repeats = self.count()?;
            let ctx = bsr_p1(self.repeats as u32);
            self.back = self.repeat_back.decode(&mut self.rc, ctx, &self.back_slots)?;
            self.before(self.back)
        } else {
            return Ok(None);
        };
        self.history[self.next] = found;
        self.next = (self.next + 1) % HISTORY;
        Ok(Some(found))
    }

    fn length(&mut self, last: Match) -> Result<u32> {
        let len = self.lengths.decode(&mut self.rc, last.len.into(), 0xfff)?;
        u32::try_from(len).map_err(|_| corrupted("match too long"))
    }
}

/// A match with absolute positions.
struct Source {
    from: u64,
    to: u64,
    len: usize,
}

/// Collects and inserts the matches of a stream.
pub(super) struct Ldmf<'a> {
    reader: Reader<'a>,
    /// Added to all distances.
    min_distance: u64,
    /// The next match, and the one after it. The last match of the stream is only a placeholder.
    current: Option<Source>,
    following: Option<Source>,
    /// Data of matches by destination.
    pending: BTreeMap<u64, Vec<u8>>,
}

impl<'a> Ldmf<'a> {
    /// `dictionary` is the largest distance of normal matches.
    pub fn new(data: &'a [u8], dictionary: u64) -> Result<Self> {
        let mut ldmf = Self {
            reader: Reader::new(data)?,
            min_distance: dictionary,
            current: None,
            following: None,
            pending: BTreeMap::new(),
        };
        ldmf.following = ldmf.read(0)?;
        ldmf.advance()?;
        Ok(ldmf)
    }

    fn read(&mut self, last_source: u64) -> Result<Option<Source>> {
        let Some(found) = self.reader.read()? else { return Ok(None) };
        let from = last_source.checked_add(found.step);
        let to = from
            .and_then(|from| from.checked_add(found.distance))
            .and_then(|to| to.checked_add(self.min_distance));
        let (Some(from), Some(to)) = (from, to) else {
            return Err(corrupted("position out of range"));
        };
        Ok(Some(Source { from, to, len: found.len as usize }))
    }

    fn advance(&mut self) -> Result<()> {
        self.current = self.following.take();
        if let Some(current) = &self.current {
            self.following = self.read(current.from)?;
            if self.following.is_none() {
                self.current = None;
            }
        }
        Ok(())
    }

    /// Put aside what later matches need. The history `out` starts at the position `base`.
    pub fn collect(&mut self, out: &[u8], base: u64) -> Result<()> {
        let position = base + out.len() as u64;
        while let Some(Source { from, to, len }) = self.current
            && from.saturating_add(len as u64) <= position
        {
            let data = from
                .checked_sub(base)
                .map(|from| out[from as usize..][..len].to_vec())
                .ok_or_else(|| corrupted("source is no longer available"))?;
            let is_valid = to >= position && len <= 0xffff;
            if !is_valid || len > 0 && self.pending.insert(to, data).is_some() {
                return Err(corrupted("invalid match"));
            }
            self.advance()?;
        }
        Ok(())
    }

    /// Position where the state changes next.
    pub fn next_event(&self) -> u64 {
        let collect = self.current.as_ref().map(|s| s.from.saturating_add(s.len as u64));
        let insert = self.pending.first_key_value().map(|(&to, _)| to);
        collect.unwrap_or(u64::MAX).min(insert.unwrap_or(u64::MAX))
    }

    /// Data to insert at `position`.
    pub fn take(&mut self, position: u64) -> Result<Option<Vec<u8>>> {
        match self.pending.first_key_value() {
            Some((&to, _)) if to < position => Err(corrupted("match overlaps other data")),
            Some((&to, _)) if to == position => Ok(self.pending.remove(&to)),
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_without_matches_has_a_placeholder_at_the_end() {
        // From an archive of a single file with 9962 bytes.
        let data = [0x77, 0x15, 0x2f, 0x72, 0x79, 0x46, 0x20];
        let mut reader = Reader::new(&data).unwrap();
        let placeholder = reader.read().unwrap().unwrap();
        assert_eq!(placeholder.step, 9962);
        assert!(reader.read().unwrap().is_none());
        assert_eq!(reader.rc.pos, data.len());

        assert_eq!(Ldmf::new(&data, 1 << 24).unwrap().next_event(), u64::MAX);
    }
    #[test]
    fn corrupt_streams_never_panic() {
        let mut x = 1u32;
        for len in 0..400 {
            let data: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (x >> 24) as u8
                })
                .collect();
            let Ok(mut ldmf) = Ldmf::new(&data, 0) else { continue };
            for size in (0..0x4_0000).step_by(0x1_0000) {
                if ldmf.collect(&vec![0; size], 0).and_then(|()| ldmf.take(size as u64)).is_err() {
                    break;
                }
            }
        }
    }
}
