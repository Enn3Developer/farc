//! Match finders with fixed-size hash buckets, and the fast parsers built on them.

use super::kraken::{Arrays, Best, Found, LONG_LITERALS, Packet};
use super::match_len;
use super::trie::{Match, Matches};

const MULTIPLIER: u64 = 0xcf1b_bcdc_b7a5_6463;
const POSITION: u32 = 0x3ff_ffff;

fn read_u64(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(*data[at..].first_chunk().unwrap())
}

fn read_u32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(*data[at..].first_chunk().unwrap())
}

/// Rounds at the square root of two.
fn log2_round(value: usize) -> u32 {
    ((value.max(1) as f32).to_bits() + 0x25_7d86 >> 23) - 127
}

/// Whether most of `data` looks like UTF-8 text, judged by 32 short samples.
fn is_text(data: &[u8]) -> bool {
    let is_continuation = |&b: &u8| b & 0xc0 == 0x80;
    let looks_valid = |sample: &[u8]| {
        let mut at = sample.iter().take_while(|b| is_continuation(b)).count();
        if at >= 4 {
            return false;
        }
        while let Some(&byte) = sample.get(at) {
            let more = match byte {
                9..=0x7e => 0,
                0xc2..=0xdf => 1,
                0xe0..=0xef => 2,
                0xf0..=0xf4 => 3,
                _ => return false,
            };
            at += 1;
            if !sample[at..].iter().take(more).all(is_continuation) {
                return false;
            }
            at += more;
        }
        true
    };
    let distance = data.len() / 32;
    distance >= 32 && (0..32).filter(|i| looks_valid(&data[i * distance..][..32])).count() > 13
}

/// Number of bytes that the hashes of the fast levels cover.
fn hashed_bytes(data: &[u8]) -> u32 {
    if data.len() > 0x1_0000 && is_text(data) { 6 } else { 4 }
}

/// Hash table with buckets of the last `WAYS` positions. An entry is the low part of the position
/// with some bits of the hash above.
struct Buckets<const WAYS: usize> {
    entries: Vec<u32>,
    bits: u32,
    /// Factor of the short hash.
    multiplier: u64,
}

/// Where a position belongs: the bucket for its first (usually 4) bytes, the one for its
/// first 8 bytes, and the hash bits that are stored with it.
#[derive(Clone, Copy)]
struct Slots {
    short: usize,
    long: usize,
    tag: u32,
}

impl<const WAYS: usize> Buckets<WAYS> {
    fn new(bits: u32, hashed_bytes: u32) -> Self {
        let multiplier = MULTIPLIER << (64 - hashed_bytes * 8);
        Self { entries: vec![0; 1 << bits], bits, multiplier }
    }

    fn slots(&self, data: &[u8], at: usize) -> Slots {
        let bytes = read_u64(data, at);
        let hash = ((bytes.wrapping_mul(self.multiplier) >> 32) as u32).rotate_left(self.bits);
        let first = |hash: usize| hash & (self.entries.len() - WAYS);
        Slots {
            short: first(hash as usize),
            long: first((bytes.wrapping_mul(MULTIPLIER) >> (64 - self.bits)) as usize),
            tag: hash & !POSITION,
        }
    }

    fn bucket(&self, first: usize) -> &[u32; WAYS] {
        self.entries[first..].first_chunk().unwrap()
    }

    fn insert(&mut self, first: usize, at: usize, tag: u32) {
        let bucket: &mut [u32; WAYS] = self.entries[first..].first_chunk_mut().unwrap();
        bucket.copy_within(..WAYS - 1, 1);
        bucket[0] = at as u32 & POSITION | tag;
    }

    /// Insert some of the positions after `from`, which were skipped by a match of `len` bytes.
    fn insert_skipped(&mut self, data: &[u8], from: usize, mut step: usize, len: usize) {
        while step < len {
            let slots = self.slots(data, from + step);
            self.insert(slots.short, from + step, slots.tag);
            step *= 2;
        }
    }
}

/// Finds the matches the parser of level 5 chooses from.
pub(super) struct Matcher<'a> {
    data: &'a [u8],
    buckets: Buckets<16>,
    at: usize,
    /// Start and end of a long match that the search does not look into, and its offset.
    long: Option<(usize, usize, u32)>,
}

/// Matches longer than this are not looked into.
const LONG_MATCH: usize = 0x4c;

impl<'a> Matcher<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let bits = (data.len().max(2) - 1).ilog2() + 1;
        Self { data, buckets: Buckets::new(bits.clamp(18, 24), 4), at: 0, long: None }
    }

    /// Matches of the next `len` positions.
    pub fn process(&mut self, len: usize) -> Vec<Matches> {
        let end = self.at + len;
        let searchable = end.min(self.data.len().saturating_sub(8));
        let mut out = vec![Matches::default(); len];
        for (at, matches) in (self.at..searchable).zip(&mut out) {
            if let Some((from, to, offset)) = self.long {
                if at < to {
                    if at == from + 1 || (at - from) % 4 == 0 {
                        matches[0] = Match { len: (to - at) as i32, offset };
                    }
                    continue;
                }
                self.long = None;
                let slots = self.buckets.slots(self.data, from + 1);
                self.buckets.insert(slots.short, from + 1, slots.tag);
                self.buckets.insert(slots.long, from + 1, slots.tag);
                self.buckets.insert_skipped(self.data, from, 2, to - from);
            }
            *matches = self.search(at);
            if matches[0].len as usize > LONG_MATCH {
                self.long = Some((at, at + matches[0].len as usize, matches[0].offset));
            }
        }
        self.at = end;
        out
    }

    fn search(&mut self, at: usize) -> Matches {
        let data = self.data;
        let slots = self.buckets.slots(data, at);
        let window = at.min(POSITION as usize + 1) as u32;
        let end = data.len() - 4;
        let start = read_u32(data, at);
        let mut found = [(0i32, 0u32); 32];
        let mut count = 0;
        let both = [slots.short, slots.long];
        for &first in &both[..1 + usize::from(slots.short != slots.long)] {
            let bucket = self.buckets.bucket(first);
            let offsets = bucket.map(|entry| {
                let offset = ((at as u32).wrapping_sub(1).wrapping_sub(entry) & POSITION) + 1;
                let usable = (entry ^ slots.tag) & !POSITION == 0 && offset <= window;
                if usable { offset } else { 0 }
            });
            let mut longest = 0;
            for offset in offsets.into_iter().filter(|&o| o != 0) {
                let other = at - offset as usize;
                if read_u32(data, other) != start
                    || longest >= 4
                        && (at + longest >= end || data[at + longest] != data[other + longest])
                {
                    continue;
                }
                let len = 4 + match_len(data, at + 4, other + 4, end);
                if len > longest {
                    longest = len;
                    // Sorts by descending length, then by offset.
                    found[count] = (-(len as i32), offset);
                    count += 1;
                }
            }
        }
        self.buckets.insert(slots.short, at, slots.tag);
        self.buckets.insert(slots.long, at, slots.tag);

        let found = &mut found[..count];
        found.sort_unstable();
        let mut out = Matches::default();
        let mut previous = 0;
        let mut slots = out.iter_mut();
        for &(len, offset) in found.iter() {
            if len != previous {
                previous = len;
                let Some(slot) = slots.next() else { break };
                *slot = Match { len: -len, offset };
            }
        }
        out
    }
}

/// Offsets have to be below this.
const MAX_OFFSET: u32 = 0x4000_0000;

/// Parser of levels 3 and 4.
pub(super) struct Lazy {
    buckets: Buckets<4>,
    /// Level 4: use both buckets, and look two positions ahead.
    thorough: bool,
}

impl Lazy {
    pub fn new(data: &[u8], thorough: bool) -> Self {
        let hashed_bytes = if thorough { 4 } else { hashed_bytes(data) };
        Self { buckets: Buckets::new(log2_round(data.len()).clamp(17, 24), hashed_bytes), thorough }
    }

    /// Search for a match at `at`, which must not have been inserted yet, and insert it.
    fn find(
        &mut self,
        data: &[u8],
        at: usize,
        literals: usize,
        recent: [i32; 3],
        end: usize,
    ) -> Option<Found> {
        let slots = self.buckets.slots(data, at);
        let mut found = Found::recent(data, at, recent, end);
        let mut best = Best::default();
        let is_final = found.matched >= 4;
        if !is_final {
            let mut min = 4;
            if literals >= LONG_LITERALS {
                min = 5;
                if found.matched < 3 {
                    found.matched = 0;
                }
            }
            self.search(data, at, slots, min, end, &mut best);
        }
        self.insert(slots, at);
        if is_final { Some(found) } else { best.or_recent(found) }
    }

    fn search(
        &self,
        data: &[u8],
        at: usize,
        slots: Slots,
        min: usize,
        end: usize,
        best: &mut Best,
    ) {
        let start = read_u32(data, at);
        let both = [slots.short, slots.long];
        for &first in &both[..1 + usize::from(self.thorough && slots.short != slots.long)] {
            let mut longest = 0;
            for &entry in self.buckets.bucket(first) {
                let offset = (at as u32).wrapping_sub(entry) & POSITION;
                if (entry ^ slots.tag) & !POSITION != 0 || offset >= MAX_OFFSET {
                    continue;
                }
                let offset = offset.max(8);
                let Some(other) = at.checked_sub(offset as usize) else { continue };
                if read_u32(data, other) != start
                    || longest >= 4
                        && (at + longest >= end || data[at + longest] != data[other + longest])
                {
                    continue;
                }
                let len = 4 + match_len(data, at + 4, other + 4, end);
                if len > longest && len >= min {
                    longest = len;
                    best.consider(len, offset);
                }
            }
        }
    }

    fn insert(&mut self, slots: Slots, at: usize) {
        self.buckets.insert(slots.short, at, slots.tag);
        if self.thorough {
            self.buckets.insert(slots.long, at, slots.tag);
        }
    }

    pub fn parse<'a>(&mut self, data: &[u8], mut arrays: Arrays<'a>) -> Arrays<'a> {
        let (limit, end) = arrays.limits();
        let mut at = arrays.at;
        while at + 1 < limit {
            let (anchor, recent) = (arrays.at, arrays.recent);
            // First position that is not in the table.
            let mut next = at + 1;
            let Some(mut found) = self.find(data, at, at - anchor, recent, end) else {
                at += 1;
                continue;
            };
            while at + 1 < limit {
                next = at + 2;
                if let Some(later) = self.find(data, at + 1, at + 1 - anchor, recent, end)
                    && later.gain_over(found) >= 1
                {
                    found = later;
                    at += 1;
                    continue;
                }
                if !self.thorough || at + 2 >= limit || found.matched == 2 {
                    break;
                }
                next = at + 3;
                match self.find(data, at + 2, at + 2 - anchor, recent, end) {
                    Some(later) if later.gain_over(found) >= 4 => {
                        found = later;
                        at += 2;
                    }
                    _ => break,
                }
            }

            let offset = match found.offset {
                offset @ 1.. => offset,
                index => recent[-index as usize],
            } as usize;
            while at > anchor && at > offset && data[at - 1] == data[at - 1 - offset] {
                at -= 1;
                found.matched += 1;
            }
            let found = found.for_literals(at - anchor);
            arrays.push(Packet {
                literals: at - anchor,
                matched: found.matched,
                offset: found.offset,
            });
            let to = arrays.at;
            if to < limit && next < to {
                let slots = self.buckets.slots(data, next);
                self.insert(slots, next);
                self.buckets.insert_skipped(data, at, next - at + 1, found.matched);
            }
            at = to;
        }
        arrays
    }
}

/// Parser of level 1.
pub(super) struct Greedy {
    /// Last position for each hash.
    table: Vec<u32>,
    shift: u32,
    multiplier: u64,
}

impl Greedy {
    pub fn new(data: &[u8]) -> Self {
        let bits = (log2_round(data.len()).saturating_sub(1)).clamp(16, 19);
        let multiplier = match hashed_bytes(data) {
            4 => 0x9e37_79b1 << 32,
            bytes => MULTIPLIER << (64 - bytes * 8),
        };
        Self { table: vec![0; 1 << bits], shift: 64 - bits, multiplier }
    }

    fn slot(&mut self, data: &[u8], at: usize) -> &mut u32 {
        let hash = read_u64(data, at).wrapping_mul(self.multiplier) >> self.shift;
        &mut self.table[hash as usize]
    }

    /// Next match after `anchor`: its position, how many bytes of it are known to match, and its
    /// offset like in [`Packet`].
    fn find(
        &mut self,
        data: &[u8],
        anchor: usize,
        recent: [i32; 3],
        limit: usize,
    ) -> Option<(usize, usize, i32)> {
        let mut at = anchor;
        let mut effort = 0x20;
        loop {
            let step = effort >> 5;
            if at + step >= limit {
                return None;
            }
            let start = read_u32(data, at);
            let slot = self.slot(data, at);
            let offset = at as u32 - *slot;
            *slot = at as u32;
            let difference = |offset: i32| start ^ read_u32(data, at - offset as usize);
            if difference(recent[1]) as u16 == 0 {
                return Some((at, 2, -1));
            }
            if difference(recent[2]) as u16 == 0 {
                return Some((at, 2, -2));
            }
            if difference(recent[0]) < 0x100 {
                *self.slot(data, at + 1) = at as u32 + 1;
                return Some((at + 1, 3, 0));
            }
            let offset = offset as i32;
            if difference(offset) == 0 {
                if (8..MAX_OFFSET as i32).contains(&offset) {
                    return Some((at, 4, offset));
                }
                if at >= 8 && difference(8) == 0 {
                    return Some((at, 4, 8));
                }
            }
            effort += 1;
            at += step;
        }
    }

    pub fn parse<'a>(&mut self, data: &[u8], mut arrays: Arrays<'a>) -> Arrays<'a> {
        let (limit, end) = arrays.limits();
        while arrays.at < limit {
            let anchor = arrays.at;
            let recent = arrays.recent;
            let Some((mut at, known, offset)) = self.find(data, anchor, recent, limit) else {
                break;
            };
            let distance = if offset > 0 { offset } else { recent[-offset as usize] } as usize;
            let mut to = at + known;
            if offset > 0 {
                while at > anchor && at > distance && data[at - 1] == data[at - 1 - distance] {
                    at -= 1;
                }
            }
            to = (to + match_len(data, to, to - distance, end)).min(end);
            arrays.push(Packet { literals: at - anchor, matched: to - at, offset });
            if to >= limit {
                break;
            }
            let mut step = 1;
            while step < to - at {
                *self.slot(data, at + step) = (at + step) as u32;
                step *= 2;
            }
        }
        arrays
    }
}
