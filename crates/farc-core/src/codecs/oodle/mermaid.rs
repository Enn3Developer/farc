//! Mermaid blocks as written at the optimal compression levels.

use super::arrays::{self, Params};
use super::histogram::{Histogram, entropy_bits, histogram, symbol_costs};
use super::trie::Matches;
use super::{cost, match_len};

/// Offsets from here on need a long command.
const FAR: i32 = 0x1_0000;
/// Longest match of short commands.
const MAX_SHORT_MATCH: i32 = 0x5a;
/// Offset before the first match.
const INITIAL_OFFSET: i32 = 8;
/// Every chunk is parsed in halves of this size.
const HALF: usize = 0x1_0000;
/// Bytes at the end of a chunk that matches do not reach.
const END_MARGIN: usize = 16;
/// Matches start at least this far before the end of the matchable range.
const MATCH_MARGIN: usize = 5;

const MIN_MATCH: i32 = 4;
const FAR_MIN_MATCH: i32 = 10;

const NO_LIMIT: f32 = 1_073_741_824.0;
const MAX_OFFSET: u32 = 0x4000_0000;

/// Shortest useful match by the number of leading zeros of its offset.
fn min_match_by_offset() -> [i32; 32] {
    std::array::from_fn(|zeros| match zeros {
        0..10 => 0x20,
        10..12 => FAR_MIN_MATCH * 2 - 6,
        12..16 => FAR_MIN_MATCH,
        _ => MIN_MATCH,
    })
}

/// Statistics of the coded arrays.
#[derive(Clone)]
pub(super) struct Stats {
    literals: Histogram,
    commands: Histogram,
    offsets_low: Histogram,
    offsets_high: Histogram,
}

impl Stats {
    fn new() -> Self {
        Self {
            literals: [0; 256],
            commands: [0; 256],
            offsets_low: [0; 256],
            offsets_high: [0; 256],
        }
    }

    fn parts(&mut self) -> [(&mut Histogram, u32); 4] {
        [
            (&mut self.literals, 1),
            (&mut self.commands, 1),
            (&mut self.offsets_low, 2),
            (&mut self.offsets_high, 2),
        ]
    }

    /// Start with a small weight of these statistics.
    fn decay(&mut self) {
        for (counts, floor) in self.parts() {
            counts.iter_mut().for_each(|c| *c = (*c >> 4) + floor);
        }
    }

    fn blend(&mut self, previous: &mut Stats) {
        for ((counts, floor), (old, _)) in self.parts().into_iter().zip(previous.parts()) {
            for (c, o) in counts.iter_mut().zip(old.iter()) {
                *c = ((*o + *c) >> 5) + floor;
            }
        }
    }
}

struct SymbolCosts {
    literals: [i32; 256],
    commands: [i32; 256],
    offsets_low: [i32; 256],
    offsets_high: [i32; 256],
}

impl SymbolCosts {
    fn new(stats: &Stats) -> Self {
        let costs = |counts: &Histogram, extra| {
            let mut out = [0; 256];
            symbol_costs(counts, &mut out, extra, 0xf0);
            out
        };
        Self {
            literals: costs(&stats.literals, 0),
            commands: costs(&stats.commands, 0x10),
            offsets_low: costs(&stats.offsets_low, 0),
            offsets_high: costs(&stats.offsets_high, 0),
        }
    }

    fn command(&self, index: i32) -> i32 {
        self.commands[index as usize]
    }

    fn offset(&self, offset: i32) -> i32 {
        self.offsets_low[(offset & 0xff) as usize] + self.offsets_high[(offset >> 8) as usize]
    }
}

/// Literals, then a match. An offset of 0 repeats the last one.
#[derive(Clone, Copy)]
struct Packet {
    literals: i32,
    matched: i32,
    offset: i32,
}

/// Raw arrays of a chunk.
struct Arrays<'a> {
    data: &'a [u8],
    /// Start of the chunk in `data`, and its length.
    start: usize,
    len: usize,
    literals: Vec<u8>,
    /// Literals minus the bytes at the last offset.
    sub_literals: Vec<u8>,
    commands: Vec<u8>,
    offsets: Vec<u16>,
    far_offsets: Vec<u8>,
    lengths: Vec<u8>,
    /// Commands that need more than the fast path of the decoder.
    long_commands: usize,
    /// Position in the chunk that far offsets are relative to.
    half: usize,
    far_counts: [usize; 2],
    /// Commands in the first half.
    split: usize,
}

impl<'a> Arrays<'a> {
    fn new(data: &'a [u8], start: usize, len: usize) -> Self {
        Self {
            data,
            start,
            len,
            literals: Vec::with_capacity(len),
            sub_literals: Vec::with_capacity(len),
            commands: Vec::with_capacity(len / 2),
            offsets: Vec::with_capacity(len / 3),
            far_offsets: Vec::new(),
            lengths: Vec::new(),
            long_commands: 0,
            half: 0,
            far_counts: [0; 2],
            split: 0,
        }
    }

    fn begin_half(&mut self, half: usize) {
        self.half = half;
        if half != 0 {
            self.split = self.commands.len();
        }
    }

    /// `from` and `last_offset` as in the output.
    fn push_literals(&mut self, from: usize, count: usize, last_offset: usize) {
        let at = self.start + from;
        self.literals.extend_from_slice(&self.data[at..at + count]);
        self.push_sub_literals(from, count, last_offset);
    }

    fn push_sub_literals(&mut self, from: usize, count: usize, last_offset: usize) {
        let at = self.start + from;
        let reference = &self.data[at - last_offset..at - last_offset + count];
        let literals = &self.data[at..at + count];
        self.sub_literals.extend(literals.iter().zip(reference).map(|(a, b)| a.wrapping_sub(*b)));
    }

    fn push_length(&mut self, value: usize) {
        if value < 0xfc {
            self.lengths.push(value as u8);
        } else {
            let low = (value & 3) + 0xfc;
            self.lengths.push(low as u8);
            self.lengths.extend_from_slice(&(((value - low) >> 2) as u16).to_le_bytes());
        }
    }

    fn push(&mut self, from: usize, packet: Packet, last_offset: i32) {
        let Packet { mut literals, matched, mut offset } = packet;
        self.push_literals(from, literals as usize, last_offset as usize);
        let match_at = from + literals as usize;
        if literals >= 0x40 {
            self.push_length(literals as usize - 0x40);
            self.long_commands += 1;
            self.commands.push(0);
            if matched == 0 {
                return;
            }
            literals = 0;
        } else {
            while literals > 7 {
                self.commands.push(0x87);
                literals -= 7;
            }
        }
        if offset < FAR && matched <= MAX_SHORT_MATCH {
            let first = matched.min(15);
            let repeat = if offset == 0 { 0x80 } else { 0 };
            self.commands.push((literals + first * 8 + repeat) as u8);
            if offset != 0 {
                self.offsets.push(offset as u16);
            }
            let mut rest = matched - first;
            while rest > 0 {
                let n = rest.min(15);
                self.commands.push((n * 8 + 0x80) as u8);
                rest -= n;
            }
            return;
        }
        self.long_commands += 1;
        if literals > 0 {
            self.commands.push(literals as u8 | 0x80);
        }
        if offset == 0 {
            offset = last_offset;
        }
        if offset < FAR {
            self.commands.push(1);
            if matched > MAX_SHORT_MATCH {
                self.push_length((matched - 0x5b) as usize);
            }
            self.offsets.push(offset as u16);
            return;
        }
        if matched - 5 < 0x18 {
            self.commands.push((matched - 5) as u8);
        } else {
            self.commands.push(2);
            if matched >= 0x1d {
                self.push_length((matched - 0x1d) as usize);
            }
        }
        let distance = (offset as usize + self.half - match_at) as u32;
        if distance > 0xbf_ffff {
            let low = distance & 0x3f_ffff | 0xc0_0000;
            self.far_offsets.extend_from_slice(&low.to_le_bytes()[..3]);
            self.far_offsets.push(((distance - low) >> 22) as u8);
        } else {
            self.far_offsets.extend_from_slice(&distance.to_le_bytes()[..3]);
        }
        self.far_counts[usize::from(self.half != 0)] += 1;
    }

    /// Like `push`, using single-byte matches at the last offset to break up long literal runs.
    fn push_split(&mut self, mut from: usize, packet: Packet, last_offset: i32) {
        let count = packet.literals as usize;
        let end = from + count;
        let literals = &self.data[self.start + from..][..count];
        let reference = &self.data[self.start + from - last_offset as usize..][..count];
        // Literal runs between matching bytes.
        let mut runs = Vec::new();
        let mut run_start = 0;
        for i in (1..count).filter(|&i| literals[i] == reference[i]) {
            if i != run_start {
                runs.push(i - run_start);
                run_start = i + 1;
            }
        }
        let tail = |run: usize| if run > 7 { (run - 1) % 7 + 1 } else { run };
        if !runs.is_empty() {
            runs.push(count - run_start);
            for i in 0..runs.len() - 1 {
                let (run, next) = (runs[i], runs[i + 1]);
                if tail(run) + tail(next) < 7 {
                    runs[i + 1] = run + 1 + next;
                } else {
                    let repeat = Packet { literals: run as i32, matched: 1, offset: 0 };
                    self.push(from, repeat, last_offset);
                    from += run + 1;
                }
            }
        }
        self.push(from, Packet { literals: (end - from) as i32, ..packet }, last_offset);
    }

    /// Entropy-code everything. `None` if the result is not smaller than the input.
    fn encode(&self, p: &Params, stats: &mut Stats) -> Option<Chunk> {
        let n = self.len;
        let space = n * 2 + 0x1000;
        let mut out = Vec::with_capacity(n);
        let mut head_cost = 0.0;
        if self.start == 0 {
            out.extend_from_slice(&self.data[..8]);
            head_cost = 8.0;
        }

        let mut sub = false;
        let mut literal_cost = NO_LIMIT;
        if self.literals.is_empty() && !self.sub_literals.is_empty() {
            let counts = histogram(&self.sub_literals);
            let coded =
                arrays::encode_with_counts(&self.sub_literals, &counts, p, literal_cost, space)
                    .filter(|c| c.0.len() <= self.sub_literals.len())?;
            stats.literals = counts;
            literal_cost = coded.1;
            out.extend_from_slice(&coded.0);
            sub = true;
        } else if self.literals.len() < 0x20 {
            literal_cost = (self.literals.len() + 3) as f32;
            out.extend_from_slice(&arrays::raw(&self.literals, space)?);
        } else {
            let count = self.literals.len();
            let counts = histogram(&self.literals);
            let sub_counts = histogram(&self.sub_literals);
            let sub_time = cost::sub_literals(count as i64) * p.speed;
            let mut coded = None;
            let try_sub = p.level > 5
                || entropy_bits(&sub_counts, count as u32) as f32 * 0.125 + sub_time
                    < entropy_bits(&counts, count as u32) as f32 * 0.125;
            if try_sub
                && let Some((data, cost)) = arrays::encode_with_counts(
                    &self.sub_literals,
                    &sub_counts,
                    p,
                    literal_cost,
                    space,
                )
                && data.len() < count
                && sub_time + cost <= (count + 3) as f32
            {
                literal_cost = sub_time + cost;
                coded = Some(data);
                sub = true;
            }
            if (!sub || p.level > 5)
                && let Some((data, cost)) =
                    arrays::encode_with_counts(&self.literals, &counts, p, literal_cost, space)
            {
                literal_cost = cost;
                coded = Some(data);
                sub = false;
            }
            stats.literals = if sub { sub_counts } else { counts };
            out.extend_from_slice(&coded?);
        }

        let commands = arrays::encode(&self.commands, p, NO_LIMIT, space)?;
        if let Some(counts) = commands.counts {
            stats.commands = *counts;
        }
        out.extend_from_slice(&commands.data);
        // Everything from here on except the 16-bit offsets counts by its plain size.
        let mut plain = 0usize;
        if n > HALF {
            out.extend_from_slice(&(self.split as u16).to_le_bytes());
            plain += 2;
        }

        let raw_offset_size = self.offsets.len() * 2;
        let mut offset_cost = raw_offset_size as f32;
        let mut coded_offsets = None;
        if self.offsets.len() >= 0x20 {
            let high: Vec<u8> = self.offsets.iter().map(|o| (o >> 8) as u8).collect();
            let low: Vec<u8> = self.offsets.iter().map(|&o| o as u8).collect();
            let high = arrays::encode(&high, p, NO_LIMIT, space)?;
            let low = arrays::encode(&low, p, NO_LIMIT, space)?;
            if let Some(counts) = high.counts {
                stats.offsets_high = *counts;
            }
            if let Some(counts) = low.counts {
                stats.offsets_low = *counts;
            }
            let time = cost::offs16_split(self.offsets.len() as i64) * p.speed;
            let cost = low.cost + high.cost + time;
            if cost < offset_cost {
                offset_cost = cost;
                coded_offsets = Some([high.data, low.data]);
            }
        }
        plain += 2;
        if let Some([high, low]) = coded_offsets {
            out.extend_from_slice(&[0xff; 2]);
            out.extend_from_slice(&high);
            out.extend_from_slice(&low);
        } else {
            out.extend_from_slice(&(self.offsets.len() as u16).to_le_bytes());
            out.extend(self.offsets.iter().flat_map(|o| o.to_le_bytes()));
        }

        let literal_count = self.literals.len().max(self.sub_literals.len());
        let far_count = self.far_counts[0] + self.far_counts[1];
        // The original refuses what might not fit into the decoder's scratch memory.
        let scratch = n.min(0x2_0000) * 2 + 0xd020;
        if scratch
            < literal_count
                + self.commands.len()
                + 0xd044
                + (far_count + self.offsets.len()) * 4
        {
            return None;
        }
        let before = out.len();
        let [first, second] = self.far_counts;
        let packed = (first.min(0xfff) << 12 | second.min(0xfff)) as u32;
        out.extend_from_slice(&packed.to_le_bytes()[..3]);
        for count in self.far_counts.into_iter().filter(|&c| c > 0xffe) {
            out.extend_from_slice(&(count as u16).to_le_bytes());
        }
        out.extend_from_slice(&self.far_offsets);
        out.extend_from_slice(&self.lengths);
        if out.len() >= n {
            return None;
        }
        plain += out.len() - before;
        let parse_time = cost::mermaid_parse(
            n as i64,
            self.commands.len() as i64,
            self.long_commands as i64,
        );
        let cost = cost::far_offsets(far_count as i64) * p.speed
            + (commands.cost + literal_cost)
            + parse_time * p.speed
            + plain as f32
            + offset_cost
            + head_cost;
        Some(Chunk { data: out, sub, cost })
    }
}

/// A coded chunk without its header.
pub(super) struct Chunk {
    pub data: Vec<u8>,
    /// Whether the literals are deltas to the bytes at the last offset.
    pub sub: bool,
    pub cost: f32,
}

/// First of the eight positions from `at` where the byte equals the one at `offset`.
fn next_equal(data: &[u8], at: usize, offset: usize) -> Option<usize> {
    (0..8).find(|&i| data[at + i] == data[at + i - offset])
}

fn match_len_4(data: &[u8], at: usize, offset: usize, end: usize) -> i32 {
    if data[at..at + 4] != data[at - offset..at - offset + 4] {
        return 0;
    }
    match_len(data, at + 4, at + 4 - offset, end) as i32 + 4
}

/// The parsers' view of a chunk; positions are relative to its start.
struct Source<'a> {
    data: &'a [u8],
    start: usize,
    matches: &'a [Matches],
    min_match: [i32; 32],
}

impl Source<'_> {
    /// Usable matches at `at` with at least `min` bytes.
    fn candidates(&self, at: usize, min: i32, end: usize) -> impl Iterator<Item = (i32, i32)> {
        let absolute = self.start + at;
        self.matches[at]
            .iter()
            .take_while(move |m| m.len >= min)
            .map(move |m| (m.len.min((end - at) as i32), m.offset))
            .filter(|&(_, offset)| offset < MAX_OFFSET)
            .filter_map(move |(len, offset)| {
                if offset >= 8 {
                    return Some((len, offset));
                }
                // The decoder copies 8 bytes at once: use a multiple of the period.
                let offset = offset * 8u32.div_ceil(offset);
                if offset as usize > absolute {
                    return None;
                }
                let len = match_len_4(self.data, absolute, offset as usize, self.start + end);
                (len >= min).then_some((len, offset))
            })
            .filter(|&(len, offset)| self.min_match[offset.leading_zeros() as usize] <= len)
            .map(|(len, offset)| (len, offset as i32))
    }

    /// Greedy choice at `at` after `literals` literals: length and offset, 0 for the last one.
    fn best_match(&self, at: usize, literals: usize, last_offset: i32, end: usize) -> (i32, i32) {
        let absolute = self.start + at;
        let (repeat_min, min) =
            if literals > 0x3f { (3, MIN_MATCH + MIN_MATCH / 2) } else { (2, MIN_MATCH) };
        let previous = absolute - last_offset as usize;
        let same = (0..4)
            .take_while(|&i| self.data[absolute + i] == self.data[previous + i])
            .count() as i32;
        let mut repeat = match same {
            4 => match_len_4(self.data, absolute, last_offset as usize, self.start + end),
            _ => same,
        };
        if repeat < repeat_min {
            repeat = 0;
        }
        if repeat >= 4 {
            return (repeat, 0);
        }
        let (mut best, mut best_offset) = (0, 0);
        for (len, offset) in self.candidates(at, min, end) {
            if len < min {
                break;
            }
            let better = if len == best {
                offset < best_offset
            } else if (offset < FAR) == (best_offset < FAR) {
                best < len
            } else if best_offset >= FAR {
                best - 5 <= len
            } else {
                best + 5 < len
            };
            if better {
                (best, best_offset) = (len, offset);
            }
        }
        if repeat < 2 || (repeat + 1 < best && (repeat + 4 < best || best_offset < FAR)) {
            (best, best_offset)
        } else {
            (repeat, 0)
        }
    }
}

fn offset_bits(offset: i32) -> i32 {
    match offset {
        0 => 0,
        1..FAR => 0x10,
        _ => 0x20,
    }
}

/// Lazy parse of the whole chunk.
fn parse_lazy<'a>(source: &Source<'a>, len: usize) -> Arrays<'a> {
    let first = if source.start == 0 { 8 } else { 0 };
    let mut arrays = Arrays::new(source.data, source.start, len);
    let mut last_offset = INITIAL_OFFSET;
    for half in (0..len).step_by(HALF) {
        arrays.begin_half(half);
        let half_end = (half + HALF).min(len);
        let end = half_end.min(len - END_MARGIN);
        let limit = end as i64 - MATCH_MARGIN as i64;
        let mut anchor = if half == 0 { first } else { half };
        let mut at = anchor;
        while (at as i64) < limit {
            let mut found = source.best_match(at, at - anchor, last_offset, end);
            if found.0 == 0 {
                at += 1;
                continue;
            }
            // Look ahead for something better.
            while ((at + 1) as i64) < limit {
                let gain = |next: (i32, i32)| {
                    (next.0 - found.0 - 1) * 5 - offset_bits(next.1) + offset_bits(found.1)
                };
                let next = source.best_match(at + 1, at + 1 - anchor, last_offset, end);
                if gain(next) >= 1 {
                    at += 1;
                    found = next;
                    continue;
                }
                if (at + 2) as i64 >= limit {
                    break;
                }
                let next = source.best_match(at + 2, at + 2 - anchor, last_offset, end);
                if gain(next) < 5 {
                    break;
                }
                at += 2;
                found = next;
            }
            let (mut matched, offset) = found;
            let mut literals = at - anchor;
            if matched == 0x10 || matched == 0x1f {
                // One less saves a command.
                matched -= 1;
                if offset < FAR {
                    let tail = if literals > 7 { (literals - 1) % 7 + 1 } else { literals };
                    if tail < 7 {
                        at += 1;
                        literals += 1;
                    }
                }
            }
            let packet = Packet { literals: literals as i32, matched, offset };
            if (8..0x40).contains(&literals) {
                arrays.push_split(anchor, packet, last_offset);
            } else {
                arrays.push(anchor, packet, last_offset);
            }
            if offset != 0 {
                last_offset = offset;
            }
            at += matched as usize;
            anchor = at;
        }
        arrays.push_literals(anchor, half_end - anchor, last_offset as usize);
    }
    arrays
}

const UNREACHED: i32 = i32::MAX;

/// Cheapest way found to reach a position.
#[derive(Clone, Copy)]
struct State {
    cost: i32,
    matched: i32,
    literals: i32,
    offset: i32,
    /// Literals and match length of a second packet at the same offset.
    tail: (u8, u8),
}

struct Optimal<'a> {
    source: Source<'a>,
    states: Vec<State>,
    costs: SymbolCosts,
    /// Whether literals are coded as deltas.
    sub: bool,
}

impl Optimal<'_> {
    fn literal(&self, at: usize, offset: i32) -> i32 {
        let absolute = self.source.start + at;
        let byte = self.source.data[absolute];
        let reference =
            if self.sub { self.source.data[absolute - offset as usize] } else { 0 };
        self.costs.literals[usize::from(byte.wrapping_sub(reference))]
    }

    fn literals(&self, from: usize, to: usize, offset: i32) -> i32 {
        let base = self.source.start;
        let costs = &self.costs.literals;
        let literals = &self.source.data[base + from..base + to];
        if self.sub {
            let shift = base - offset as usize;
            let reference = &self.source.data[shift + from..shift + to];
            let cost = |(a, b): (&u8, &u8)| costs[usize::from(a.wrapping_sub(*b))];
            literals.iter().zip(reference).map(cost).sum()
        } else {
            literals.iter().map(|&b| costs[usize::from(b)]).sum()
        }
    }

    fn update(&mut self, to: usize, state: State, reached: &mut usize) {
        if state.cost < self.states[to].cost {
            self.states[to] = state;
            *reached = to.max(*reached);
        }
    }

    /// After `state`, which ends at `at`, try a few literals and another match at its offset.
    fn try_tail(&mut self, at: usize, state: State, limit: usize, end: usize, reached: &mut usize) {
        let absolute = self.source.start + at;
        let offset = state.offset as usize;
        let Some(literals) = next_equal(self.source.data, absolute, offset) else { return };
        if at + literals >= limit {
            return;
        }
        let from = absolute + literals;
        let matched =
            match_len(self.source.data, from, from - offset, self.source.start + end).min(15);
        if matched == 0 {
            return;
        }
        let cost = self.literals(at, at + literals, state.offset)
            + self.costs.commands[literals + (matched + 0x10) * 8]
            + state.cost;
        let tail = (literals as u8, matched as u8);
        self.update(at + literals + matched, State { cost, tail, ..state }, reached);
    }

    /// Turn the path between two positions into packets.
    fn trace(&self, from: usize, to: usize, packets: &mut Vec<Packet>) {
        let first = packets.len();
        let mut at = to;
        while at > from {
            let state = self.states[at];
            if state.tail != (0, 0) {
                let (literals, matched) = (i32::from(state.tail.0), i32::from(state.tail.1));
                packets.push(Packet { literals, matched, offset: 0 });
                at -= (literals + matched) as usize;
            }
            at -= (state.literals + state.matched) as usize;
            let repeat = state.offset == self.states[at].offset;
            packets.push(Packet {
                literals: state.literals,
                matched: state.matched,
                offset: if repeat { 0 } else { state.offset },
            });
        }
        packets[first..].reverse();
    }

    fn count(&self, packets: &[Packet], mut at: usize, mut last_offset: i32, stats: &mut Stats) {
        let Stats { literals: literal_counts, commands, offsets_low, offsets_high } = stats;
        for packet in packets {
            let base = self.source.start + at;
            let Packet { mut literals, matched, offset } = *packet;
            at += (literals + matched) as usize;
            for i in base..base + literals as usize {
                let reference =
                    if self.sub { self.source.data[i - last_offset as usize] } else { 0 };
                literal_counts[usize::from(self.source.data[i].wrapping_sub(reference))] += 2;
            }
            if literals >= 0x40 {
                commands[0] += 2;
                literals = 0;
                if matched == 0 {
                    continue;
                }
            }
            if offset != 0 {
                last_offset = offset;
            }
            if literals > 7 {
                let extra = (literals - 8) / 7 + 1;
                literals -= extra * 7;
                commands[0x87] += extra as u32 * 2;
            }
            if offset != 0 && offset < FAR {
                offsets_low[(offset & 0xff) as usize] += 2;
                offsets_high[(offset >> 8) as usize] += 2;
            }
            if offset >= FAR || matched > MAX_SHORT_MATCH {
                if literals > 0 {
                    commands[0x80 + literals as usize] += 2;
                }
                let command = if last_offset < FAR {
                    1
                } else if matched - 5 > 0x17 {
                    2
                } else {
                    matched - 5
                };
                commands[command as usize] += 2;
            } else if matched != 0 || literals != 0 {
                let first = matched.min(15);
                let repeat = if offset == 0 { 0x80 } else { 0 };
                commands[(literals + first * 8 + repeat) as usize] += 2;
                let mut rest = matched - first;
                while rest > 0 {
                    let n = rest.min(15);
                    commands[(n * 8 + 0x80) as usize] += 2;
                    rest -= n;
                }
            }
        }
    }

    /// Parse one half of the chunk, `begin..half_end`, and return the last offset.
    fn parse_half(
        &mut self,
        stats: &mut Stats,
        begin: usize,
        half: usize,
        half_end: usize,
        packets: &mut Vec<Packet>,
    ) -> i32 {
        let end = half_end.min(self.states.len() - 1 - END_MARGIN);
        let limit = end.saturating_sub(MATCH_MARGIN);
        let mut start = begin;
        while start < limit {
            let max_reach = (start + 0x1000).min(limit);
            let mut reached = (start + 0x400).min(limit);
            // Start of the current literal run and the cost of its literals.
            let (mut run, mut run_cost) = (start, 0);
            let mut at = start;
            let stop = 'parse: loop {
                if reached > max_reach {
                    break reached;
                }
                loop {
                    match self.visit(
                        &mut at,
                        start,
                        [limit, max_reach, half, end],
                        &mut run,
                        &mut run_cost,
                        &mut reached,
                    ) {
                        Visit::Next => break,
                        Visit::Jump => {}
                        Visit::Stop(stop) => break 'parse stop,
                    }
                }
                at += 1;
            };

            let (stop, done) =
                if stop >= limit { (self.finish(start, half_end, run), true) } else { (stop, false) };
            let first = packets.len();
            self.trace(start, stop, packets);
            self.count(&packets[first..], start, self.states[start].offset, stats);
            self.costs = SymbolCosts::new(stats);
            start = stop;
            if done {
                break;
            }
        }
        self.states[start].offset
    }

    /// Where the last match should end.
    fn finish(&self, start: usize, half_end: usize, run: usize) -> usize {
        let mut last = half_end;
        while self.states[last].cost == UNREACHED {
            last -= 1;
        }
        let first = last.saturating_sub(16);
        let total = |at: usize| {
            let state = &self.states[at];
            state.cost + self.literals(at, half_end, state.offset)
        };
        let (mut best, mut best_at) = (UNREACHED, first.max(start));
        for at in best_at..=last {
            if self.states[at].cost != UNREACHED {
                let cost = total(at);
                if cost < best {
                    (best, best_at) = (cost, at);
                }
            }
        }
        if run < first && total(run) < best {
            best_at = run;
        }
        best_at
    }

    /// Extend all ways to reach `at`. `bounds` are the last position for matches, the longest
    /// reach of a segment, the start of the half, and the end of the matchable range.
    #[allow(clippy::too_many_arguments)]
    fn visit(
        &mut self,
        position: &mut usize,
        start: usize,
        [limit, max_reach, half, end]: [usize; 4],
        run: &mut usize,
        run_cost: &mut i32,
        reached: &mut usize,
    ) -> Visit {
        let at = *position;
        if at == limit {
            return Visit::Stop(limit);
        }
        if at > *run {
            let literals = (at - *run) as i32;
            let State { cost: base, offset, .. } = self.states[*run];
            *run_cost += self.literal(at - 1, offset);
            if self.states[at].cost != UNREACHED {
                if literals >= 0x40 {
                    let length = if literals - 0x40 > 0xfb { 0x300 } else { 0x100 };
                    let cost = length + self.costs.commands[0] + base + *run_cost;
                    if cost < self.states[at].cost {
                        self.states[at] =
                            State { cost, matched: 0, literals, offset, tail: (0, 0) };
                    }
                }
                if self.states[at].matched > 1 {
                    let commands = match literals {
                        0..8 => 0,
                        8..0x40 => ((literals - 8) / 7 + 1) * self.costs.commands[0x87],
                        _ => {
                            let length = if literals - 0x40 > 0xfb { 0x358 } else { 0x158 };
                            length + self.costs.commands[0]
                        }
                    };
                    if self.states[at].cost <= commands + base + *run_cost {
                        *run_cost = 0;
                        *run = at;
                    }
                }
            }
        }

        let state = self.states[at];
        if at + 8 >= *reached
            && state.cost != UNREACHED
            && state.matched > 1
            && at - start >= 0x400
        {
            // Nothing else is pending: this is a good place to end the segment.
            if at + 1 > *reached {
                return Visit::Stop(at);
            }
            let ahead = &mut self.states[at + 1..=*reached];
            if !ahead.iter().any(|s| s.cost != UNREACHED && s.matched > 1) {
                for s in ahead {
                    s.cost = UNREACHED;
                    s.matched = 0;
                }
                return Visit::Stop(at);
            }
        }
        if state.cost != UNREACHED && at + 7 < limit {
            self.try_literal_commands(at, state, reached);
        }

        let data = self.source.data;
        let absolute = self.source.start + at;
        let mut found = [(0, 0); 5];
        let mut count = 0;
        let mut best = (0, 0);
        let mut long = false;
        for (len, offset) in self.source.candidates(at, MIN_MATCH, end) {
            found[count] = (len, offset);
            count += 1;
            long |= offset >= FAR;
            if best.0 < len {
                best = (len, offset);
            }
        }
        let len = match_len_4(data, absolute, 8, self.source.start + end);
        if len >= MIN_MATCH {
            found[count] = (len, 8);
            count += 1;
            if best.0 < len {
                best = (len, 8);
            }
        }
        long |= best.0 > MAX_SHORT_MATCH;
        let found = &found[..count];
        let max_literals = (at - start).min(7);

        let jump = if long { self.try_long(at, max_literals, found, best, half, [limit, end], reached) } else { None };
        let jump = jump.or_else(|| self.try_short(at, max_literals, found, [limit, end], reached));
        match jump {
            None => Visit::Next,
            Some(to) => {
                *run = to;
                if max_reach <= to {
                    return Visit::Stop(to);
                }
                *run_cost = 0;
                *position = to;
                Visit::Jump
            }
        }
    }

    /// Commands with six or seven literals and at most one repeated byte.
    fn try_literal_commands(&mut self, at: usize, state: State, reached: &mut usize) {
        let data = self.source.data;
        let absolute = self.source.start + at;
        let offset = state.offset;
        let same = |i: usize| data[absolute + i] == data[absolute + i - offset as usize];
        let six = state.cost + self.literals(at, at + 6, offset);
        let mut seven = six + self.literal(at + 6, offset);
        let next = State { cost: 0, matched: 1, literals: 6, offset, tail: (0, 0) };
        if same(6) {
            // The original charges for the first six literals twice in the cases below.
            seven += six - state.cost;
            let cost = self.costs.commands[0x8e] + six;
            self.update(at + 7, State { cost, ..next }, reached);
        }
        let cost = self.costs.commands[0x87] + seven;
        self.update(at + 7, State { cost, matched: 0, literals: 7, ..next }, reached);
        if same(7) {
            let cost = self.costs.commands[0x8f] + seven;
            self.update(at + 8, State { cost, literals: 7, ..next }, reached);
        }
    }

    /// Matches that need a long command. Returns the position to go on from if only the longest
    /// one is worth considering.
    #[allow(clippy::too_many_arguments)]
    fn try_long(
        &mut self,
        at: usize,
        max_literals: usize,
        found: &[(i32, i32)],
        longest: (i32, i32),
        half: usize,
        [limit, end]: [usize; 2],
        reached: &mut usize,
    ) -> Option<usize> {
        // The literals get a command of their own.
        let mut base = self.states[at].cost;
        let mut literals = 0;
        for k in 1..=max_literals {
            let state = self.states[at - k];
            if state.cost != UNREACHED {
                let cost = self.costs.commands[0x80 + k]
                    + self.literals(at - k, at, state.offset)
                    + state.cost;
                if cost < base {
                    (base, literals) = (cost, k);
                }
            }
        }
        let state = |cost: i32, matched: i32, offset: i32| State {
            cost,
            matched,
            literals: literals as i32,
            offset,
            tail: (0, 0),
        };
        if longest.0 > MAX_SHORT_MATCH {
            let to = at + longest.0 as usize;
            // The original lets this overflow when nothing leads here.
            let cost = base.wrapping_add(0x140);
            self.update(to, state(cost, longest.0, longest.1), reached);
            return Some(to);
        }
        let last_offset = self.states[at - literals].offset;
        for &(len, offset) in found.iter().filter(|m| m.1 >= FAR && m.1 != last_offset) {
            if len < FAR_MIN_MATCH {
                break;
            }
            let (command, extra) = if len - 5 < 0x18 { (len - 5, None) } else { (2, Some(len - 0x1d)) };
            let distance = i64::from(offset) - at as i64 + half as i64;
            let mut cost = if distance < 0xc0_0000 { 0x380 } else { 0x480 };
            cost += self.costs.command(command) + 0x40;
            cost = base.wrapping_add(cost);
            cost = cost.wrapping_add(match offset {
                ..=0x10_0000 => 0,
                ..=0x40_0000 => 0x80,
                _ => 0x280,
            });
            if let Some(extra) = extra {
                cost = cost.wrapping_add(if extra > 0xfb { 0x318 } else { 0x118 });
            }
            let to = at + len as usize;
            self.update(to, state(cost, len, offset), reached);
            self.try_tail(to, state(cost, len, offset), limit, end, reached);
            self.update(to - 1, state(cost, len - 1, offset), reached);
        }
        None
    }

    fn try_short(
        &mut self,
        at: usize,
        max_literals: usize,
        found: &[(i32, i32)],
        [limit, end]: [usize; 2],
        reached: &mut usize,
    ) -> Option<usize> {
        let data = self.source.data;
        let absolute = self.source.start + at;
        let mut best_base = UNREACHED;
        for literals in 0..=max_literals {
            let from = self.states[at - literals];
            if from.cost == UNREACHED {
                continue;
            }
            let last_offset = from.offset;
            let base = self.literals(at - literals, at, last_offset) + from.cost;
            let state = |cost: i32, matched: i32, offset: i32| State {
                cost,
                matched,
                literals: literals as i32,
                offset,
                tail: (0, 0),
            };

            let repeat = match_len(
                data,
                absolute,
                absolute - last_offset as usize,
                self.source.start + end,
            ) as i32;
            if repeat > MAX_SHORT_MATCH {
                let to = at + repeat as usize;
                self.update(to, state(base + 0x100, repeat, last_offset), reached);
                return Some(to);
            }
            if (1..16).contains(&repeat) {
                let to = at + repeat as usize;
                let cost = self.costs.commands[repeat as usize * 8 + 0x80 + literals] + base;
                self.update(to, state(cost, repeat, last_offset), reached);
                self.try_tail(to, state(cost, repeat, last_offset), limit, end, reached);
                for len in 2..repeat {
                    let cost = self.costs.commands[len as usize * 8 + 0x80 + literals] + base;
                    self.update(at + len as usize, state(cost, len, last_offset), reached);
                }
            } else if repeat > 0 {
                let mut cost = self.costs.commands[0xf8 + literals] + base;
                self.update(at + 15, state(cost, 15, last_offset), reached);
                let mut rest = repeat - 15;
                while rest > 1 {
                    let n = rest.min(15);
                    cost += self.costs.command(n * 8 + 0x80);
                    rest -= n;
                }
                let len = repeat - rest;
                self.update(at + len as usize, state(cost, len, last_offset), reached);
            }

            if base >= best_base {
                continue;
            }
            best_base = base;
            for &(len, offset) in found.iter().filter(|m| m.1 < FAR && m.1 != last_offset) {
                let base = self.costs.offset(offset) + base + i32::from(offset > 0x100);
                if len >= 15 {
                    let mut cost = self.costs.commands[0x78 + literals] + base;
                    self.update(at + 15, state(cost, 15, offset), reached);
                    let mut done = 15;
                    while len - done >= 2 {
                        let n = (len - done).min(15);
                        done += n;
                        // The original charges for the literals again.
                        cost += self.costs.commands[n as usize * 8 + 0x80 + literals];
                        self.update(at + done as usize, state(cost, done, offset), reached);
                    }
                } else {
                    let cost = self.costs.commands[len as usize * 8 + literals] + base;
                    let to = at + len as usize;
                    self.update(to, state(cost, len, offset), reached);
                    self.try_tail(to, state(cost, len, offset), limit, end, reached);
                    for len in MIN_MATCH..len {
                        let cost = self.costs.commands[len as usize * 8 + literals] + base;
                        self.update(at + len as usize, state(cost, len, offset), reached);
                    }
                }
            }
        }
        None
    }
}

enum Visit {
    Next,
    /// Go on at the updated position.
    Jump,
    /// The segment ends here.
    Stop(usize),
}

/// State that is kept from one chunk to the next.
#[derive(Default)]
pub(super) struct History(Option<(Box<Stats>, bool)>);

/// Encode the chunk of `len` bytes at `start`. `matches` are those of the chunk's positions.
pub(super) fn encode_chunk(
    data: &[u8],
    start: usize,
    len: usize,
    matches: &[Matches],
    p: &Params,
    history: &mut History,
) -> Option<Chunk> {
    if len <= 0x80 {
        return None;
    }
    let first = if start == 0 { 8 } else { 0 };
    let source = Source { data, start, matches, min_match: min_match_by_offset() };

    let fast = Params { level: 4, flags: p.flags.without_multi(), ..*p };
    let mut stats = Box::new(Stats::new());
    let mut best = parse_lazy(&source, len).encode(&fast, &mut stats)?;
    // The optimal parser continues with this mode even if the next attempt wins.
    let sub = best.sub;

    if p.level > 5 {
        // No matches at all, only deltas to the byte 8 positions back.
        let mut plain = Arrays::new(data, start, len);
        plain.push_sub_literals(first, len - first, INITIAL_OFFSET as usize);
        if let Some(chunk) = plain.encode(p, &mut Stats::new())
            && chunk.cost < best.cost
        {
            best = chunk;
        }
    }

    match &mut history.0 {
        Some((previous, previous_sub)) if *previous_sub == sub => stats.blend(previous),
        _ => stats.decay(),
    }
    let unreached =
        State { cost: UNREACHED, matched: 0, literals: 0, offset: 0, tail: (0, 0) };
    let mut parser = Optimal {
        source,
        states: vec![unreached; len + 1],
        costs: SymbolCosts::new(&stats),
        sub,
    };
    let mut packets = Vec::with_capacity(len / 8);
    let mut last_offset = INITIAL_OFFSET;
    let mut split = 0;
    for half in (0..len).step_by(HALF) {
        split = packets.len();
        let begin = if half == 0 { first } else { half };
        parser.states[begin] =
            State { cost: 0, matched: 0, literals: 0, offset: last_offset, tail: (0, 0) };
        let half_end = (half + HALF).min(len);
        last_offset = parser.parse_half(&mut stats, begin, half, half_end, &mut packets);
    }

    let mut arrays = Arrays::new(data, start, len);
    let mut last_offset = INITIAL_OFFSET;
    for half in (0..len).step_by(HALF) {
        arrays.begin_half(half);
        let is_last = half + HALF >= len;
        let range = match (half, is_last) {
            (0, true) => 0..packets.len(),
            (0, false) => 0..split,
            _ => split..packets.len(),
        };
        let mut at = if half == 0 { first } else { half };
        for &packet in &packets[range] {
            arrays.push(at, packet, last_offset);
            if packet.offset != 0 {
                last_offset = packet.offset;
            }
            at += (packet.literals + packet.matched) as usize;
        }
        let half_end = (half + HALF).min(len);
        arrays.push_literals(at, half_end - at, last_offset as usize);
    }
    let mut stats = Box::new(Stats::new());
    if let Some(chunk) = arrays.encode(p, &mut stats)
        && chunk.cost < best.cost
    {
        history.0 = Some((stats, chunk.sub));
        best = chunk;
    }
    Some(best)
}
