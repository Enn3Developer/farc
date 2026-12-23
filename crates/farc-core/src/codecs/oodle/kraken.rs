//! Kraken chunks: token arrays, their entropy coding, and the optimal parser of level 5.

use super::arrays::{self, Params};
use super::bits::BitWriter;
use super::histogram::{Histogram, entropy_bits, histogram, symbol_costs};
use super::trie::Matches;
use super::{cost, match_len};

/// Match offsets before the first match.
const INITIAL_OFFSETS: [i32; 3] = [8; 3];
/// Bytes at the start of the stream that are stored without any coding.
pub(super) const HEAD: usize = 8;
/// Matches start before this many bytes from the end of a chunk ...
pub(super) const START_MARGIN: usize = 16;
/// ... and end before this many.
pub(super) const END_MARGIN: usize = 8;
/// Shorter chunks are not parsed.
const MIN_CHUNK: usize = 0x81;

const NO_LIMIT: f32 = 1_073_741_824.0;

/// From here on offsets use the large form of the offset code.
const LARGE_OFFSET: u32 = 0x7f_ff08;
const LARGE_OFFSET_BIAS: u32 = 0x7e_ff00;

/// Literals, then a match. `offset` is a new offset if positive, else the negated index of a
/// recent one.
#[derive(Clone, Copy, Debug)]
pub(super) struct Packet {
    pub literals: usize,
    pub matched: usize,
    pub offset: i32,
}

/// Move offset number `index` to the front.
fn reuse(recent: [i32; 3], index: usize) -> [i32; 3] {
    match index {
        0 => recent,
        1 => [recent[1], recent[0], recent[2]],
        _ => [recent[2], recent[0], recent[1]],
    }
}

/// Recent offsets after a match with [`Packet::offset`] `offset`.
fn next_offsets(recent: [i32; 3], offset: i32) -> [i32; 3] {
    if offset > 0 {
        [offset, recent[0], recent[1]]
    } else {
        reuse(recent, -offset as usize)
    }
}

/// Bits of an offset that are not part of its entropy-coded byte.
fn extra_bits(code: u8, divisor: u32) -> u32 {
    match (divisor, code) {
        (0, 0..0xf0) => u32::from(code >> 4) + 4,
        (0, _) => u32::from(code) - 0xe0,
        _ => u32::from(code >> 3),
    }
}

/// Entropy-coded byte of an offset. With a `divisor` the code covers the quotient only.
fn offset_code(offset: u32, divisor: u32) -> u8 {
    if divisor > 0 {
        let value = offset / divisor + 8;
        let shift = value.ilog2() - 3;
        return (shift << 3 | (value >> shift ^ 8)) as u8;
    }
    if offset < LARGE_OFFSET {
        let value = offset + 0xf8;
        ((value.ilog2() - 8) << 4 | value & 0xf) as u8
    } else {
        (offset - LARGE_OFFSET_BIAS).ilog2() as u8 | 0xf0
    }
}

/// Statistics of the coded arrays.
#[derive(Clone)]
struct Stats {
    literals: Histogram,
    sub_literals: Histogram,
    commands: Histogram,
    lengths: Histogram,
    /// See [`offset_code`].
    divisor: u32,
    offsets: Histogram,
    remainders: Histogram,
}

fn decay(counts: &mut Histogram) {
    counts.iter_mut().for_each(|c| *c = (*c >> 4) + 1);
}

fn blend(counts: &mut Histogram, previous: &Histogram) {
    counts.iter_mut().zip(previous).for_each(|(c, p)| *c = ((*c + p) >> 5) + 1);
}

impl Stats {
    fn new() -> Box<Self> {
        Box::new(Self {
            literals: [0; 256],
            sub_literals: [0; 256],
            commands: [0; 256],
            lengths: [0; 256],
            divisor: 0,
            offsets: [0; 256],
            remainders: [0; 256],
        })
    }

    /// Prepare to be updated while parsing.
    fn soften(&mut self) {
        decay(&mut self.literals);
        decay(&mut self.sub_literals);
        decay(&mut self.commands);
        decay(&mut self.lengths);
        decay(&mut self.offsets);
        if self.divisor > 1 {
            decay(&mut self.remainders);
        }
    }

    /// Like [`Self::soften`], taking the previous chunk into account.
    fn soften_with(&mut self, previous: &Stats, same_literals: bool) {
        if same_literals {
            blend(&mut self.literals, &previous.literals);
            blend(&mut self.sub_literals, &previous.sub_literals);
        } else {
            decay(&mut self.literals);
            decay(&mut self.sub_literals);
        }
        blend(&mut self.commands, &previous.commands);
        blend(&mut self.lengths, &previous.lengths);
        if self.divisor == previous.divisor {
            blend(&mut self.offsets, &previous.offsets);
            if self.divisor > 1 {
                blend(&mut self.remainders, &previous.remainders);
            }
        } else {
            self.divisor = previous.divisor;
            self.offsets = previous.offsets;
            self.remainders = previous.remainders;
            decay(&mut self.offsets);
            if self.divisor > 1 {
                decay(&mut self.remainders);
            }
        }
    }

    /// Count the packets of `data` from `at` on.
    fn count(&mut self, data: &[u8], mut at: usize, packets: &[(Packet, i32)]) {
        for &(packet, last_offset) in packets {
            for i in at..at + packet.literals {
                let byte = data[i];
                self.literals[usize::from(byte)] += 2;
                let delta = byte.wrapping_sub(data[i - last_offset as usize]);
                self.sub_literals[usize::from(delta)] += 2;
            }
            at += packet.literals + packet.matched;
            let (literals, matched) = (packet.literals.min(3), (packet.matched - 2).min(15));
            let mut command = literals + matched * 4;
            if packet.offset > 0 {
                command += 0xc0;
                let offset = packet.offset as u32;
                self.offsets[usize::from(offset_code(offset, self.divisor))] += 2;
                if self.divisor > 1 {
                    self.remainders[(offset % self.divisor) as usize & 0xff] += 2;
                }
            } else {
                command += -packet.offset as usize * 0x40;
            }
            self.commands[command] += 2;
            if literals == 3 {
                self.lengths[(packet.literals - 3).min(0xff)] += 2;
            }
            if matched == 15 {
                self.lengths[(packet.matched - 17).min(0xff)] += 2;
            }
        }
    }
}

/// Raw arrays of a chunk.
pub(super) struct Arrays<'a> {
    data: &'a [u8],
    /// Start of the chunk in `data`, and its length.
    start: usize,
    len: usize,
    /// Up to where the arrays describe the chunk.
    pub at: usize,
    pub recent: [i32; 3],
    literals: Vec<u8>,
    /// Literals minus the bytes at the last offset.
    sub_literals: Vec<u8>,
    commands: Vec<u8>,
    offset_codes: Vec<u8>,
    offsets: Vec<u32>,
    lengths: Vec<u8>,
    /// Remainders of lengths that do not fit into `lengths`.
    long_lengths: Vec<u32>,
}

/// A coded chunk without its header.
pub(super) struct Chunk {
    pub data: Vec<u8>,
    /// Whether the literals are deltas to the bytes at the last offset.
    pub sub: bool,
    pub cost: f32,
}

impl<'a> Arrays<'a> {
    /// `None` if the chunk is too short to be parsed.
    pub fn new(data: &'a [u8], start: usize, len: usize) -> Option<Self> {
        (len >= MIN_CHUNK).then(|| Self {
            data,
            start,
            len,
            at: if start == 0 { HEAD } else { start },
            recent: INITIAL_OFFSETS,
            literals: Vec::with_capacity(len),
            sub_literals: Vec::with_capacity(len),
            commands: Vec::with_capacity(len / 4),
            offset_codes: Vec::with_capacity(len / 4),
            offsets: Vec::with_capacity(len / 4),
            lengths: Vec::with_capacity(len / 8),
            long_lengths: Vec::new(),
        })
    }

    /// Matches have to start before the first position and end at the second.
    pub fn limits(&self) -> (usize, usize) {
        let end = self.start + self.len;
        (end - START_MARGIN, end - END_MARGIN)
    }

    fn push_literals(&mut self, count: usize) {
        let from = self.at - self.recent[0] as usize;
        let literals = &self.data[self.at..self.at + count];
        self.literals.extend_from_slice(literals);
        self.sub_literals
            .extend(literals.iter().zip(&self.data[from..]).map(|(a, b)| a.wrapping_sub(*b)));
        self.at += count;
    }

    fn push_length(&mut self, value: usize) {
        self.lengths.push(value.min(0xff) as u8);
        if value >= 0xff {
            self.long_lengths.push((value - 0xff) as u32);
        }
    }

    pub fn push(&mut self, packet: Packet) {
        self.push_literals(packet.literals);
        if packet.literals >= 3 {
            self.push_length(packet.literals - 3);
        }
        let matched = (packet.matched - 2).min(15);
        if matched == 15 {
            self.push_length(packet.matched - 17);
        }
        let mut kind = -packet.offset;
        if packet.offset > 0 {
            kind = 3;
            self.offset_codes.push(offset_code(packet.offset as u32, 0));
            self.offsets.push(packet.offset as u32);
        }
        self.commands.push((packet.literals.min(3) | matched << 2) as u8 | (kind as u8) << 6);
        self.recent = next_offsets(self.recent, packet.offset);
        self.at += packet.matched;
    }

    /// Everything that is left becomes literals; then entropy-code the arrays. `None` if the
    /// result is not smaller than the input.
    pub fn finish(self, p: &Params, split_offsets: bool) -> Option<Chunk> {
        self.encode(p, split_offsets, &mut Stats::new())
    }

    fn encode(mut self, p: &Params, split_offsets: bool, stats: &mut Stats) -> Option<Chunk> {
        let n = self.len;
        let space = n * 2 + 0x1000;
        self.push_literals(self.start + n - self.at);
        let mut out = Vec::with_capacity(n);
        if self.start == 0 {
            out.extend_from_slice(&self.data[..HEAD]);
        }
        let head = out.len();

        let (sub, literal_cost) = self.encode_literals(p, space, stats, &mut out)?;
        let commands = arrays::encode(&self.commands, p, NO_LIMIT, space)?;
        if let Some(counts) = commands.counts {
            stats.commands = *counts;
        }
        out.extend_from_slice(&commands.data);
        let (divisor, offset_cost) =
            self.encode_offsets(p, split_offsets, space, stats, &mut out)?;
        let lengths = arrays::encode(&self.lengths, p, NO_LIMIT, space)?;
        if let Some(counts) = lengths.counts {
            stats.lengths = *counts;
        }
        out.extend_from_slice(&lengths.data);

        // The original refuses what might not fit into the decoder's scratch memory.
        let (literals, commands_len) = (self.literals.len(), self.commands.len());
        let (offsets, lengths_len) = (self.offsets.len(), self.lengths.len());
        let scratch = (literals + commands_len * 2).max(literals * 2).max(
            offsets * 6 + lengths_len * 5 + literals + offsets.max(lengths_len) + commands_len,
        );
        if n.min(0x2_0000) * 3 < scratch {
            return None;
        }

        let before = out.len();
        self.write_extra_bits(divisor, &mut out);
        if out.len() >= n {
            return None;
        }
        let plain = head + out.len() - before;
        let parse_time =
            cost::kraken_parse(n as i64, commands_len as i64, lengths_len as i64);
        let length_time = cost::lengths(lengths_len as i64, self.long_lengths.len() as i64);
        let cost = commands.cost + literal_cost + offset_cost + lengths.cost
            + (parse_time * p.speed + plain as f32)
            + length_time * p.speed;
        Some(Chunk { data: out, sub, cost })
    }

    fn encode_literals(
        &self,
        p: &Params,
        space: usize,
        stats: &mut Stats,
        out: &mut Vec<u8>,
    ) -> Option<(bool, f32)> {
        let count = self.literals.len();
        let raw_cost = (count + 3) as f32;
        if count < 0x20 {
            out.extend_from_slice(&arrays::raw(&self.literals, space)?);
            return Some((false, raw_cost));
        }
        stats.literals = histogram(&self.literals);
        stats.sub_literals = histogram(&self.sub_literals);
        let sub_time = cost::kraken_sub_literals(count as i64) * p.speed;
        let size = |counts: &Histogram| entropy_bits(counts, count as u32) as f32 * 0.125;
        if size(&stats.sub_literals) + sub_time < size(&stats.literals)
            && let Some((data, cost)) = arrays::encode_with_counts(
                &self.sub_literals,
                &stats.sub_literals,
                p,
                NO_LIMIT,
                space,
            )
            && data.len() < count
            && sub_time + cost <= raw_cost
        {
            out.extend_from_slice(&data);
            return Some((true, sub_time + cost));
        }
        let (data, cost) =
            arrays::encode_with_counts(&self.literals, &stats.literals, p, NO_LIMIT, space)?;
        out.extend_from_slice(&data);
        Some((false, cost))
    }

    /// Returns the divisor and the cost.
    fn encode_offsets(
        &self,
        p: &Params,
        split_offsets: bool,
        space: usize,
        stats: &mut Stats,
        out: &mut Vec<u8>,
    ) -> Option<(u32, f32)> {
        let count = self.offsets.len() as i64;
        let plain = arrays::encode(&self.offset_codes, p, NO_LIMIT, space)?;
        let plain_cost = cost::offsets(count) * p.speed + plain.cost;
        if let Some(counts) = plain.counts {
            stats.offsets = *counts;
        }
        if !split_offsets {
            out.extend_from_slice(&plain.data);
            return Some((0, plain_cost));
        }

        let divisor = best_divisor(&self.offsets, p.speed);
        let codes: Vec<u8> = self.offsets.iter().map(|&o| offset_code(o, divisor)).collect();
        let mut data = vec![divisor as u8 + 0x7f];
        let quotients = arrays::encode(&codes, p, NO_LIMIT, space)?;
        let (coded, mut cost) = arrays::compact_header(quotients.data, quotients.cost);
        data.extend_from_slice(&coded);
        cost += 1.0;
        let mut time = cost::split_offsets(count);
        if divisor > 1 {
            let remainders: Vec<u8> =
                self.offsets.iter().map(|&o| (o % divisor) as u8).collect();
            let coded = arrays::encode(&remainders, p, NO_LIMIT, space)?;
            if let Some(counts) = coded.counts {
                stats.remainders = *counts;
            }
            let (coded, coded_cost) = arrays::compact_header(coded.data, coded.cost);
            data.extend_from_slice(&coded);
            cost += coded_cost;
            time += cost::scale_offsets(count);
        }
        cost += time * p.speed;

        let extra = |codes: &[u8], divisor| {
            codes.iter().map(|&c| extra_bits(c, divisor)).sum::<u32>().div_ceil(8) as f32
        };
        if extra(&self.offset_codes, 0) + plain_cost <= extra(&codes, divisor) + cost {
            out.extend_from_slice(&plain.data);
            return Some((0, plain_cost));
        }
        stats.divisor = divisor;
        stats.offsets = quotients.counts.map_or([0; 256], |c| *c);
        out.extend_from_slice(&data);
        Some((divisor, cost))
    }

    /// Two interleaved bit streams, the second one written backwards.
    fn write_extra_bits(&self, divisor: u32, out: &mut Vec<u8>) {
        fn put_gamma(to: &mut BitWriter, value: u32) {
            let bits = value.ilog2();
            to.put_unary(bits);
            to.put(value - (1 << bits), bits);
        }
        let mut streams = [BitWriter::default(), BitWriter::default()];
        put_gamma(&mut streams[1], self.long_lengths.len() as u32 + 1);
        for (i, &offset) in self.offsets.iter().enumerate() {
            let code = offset_code(offset, divisor);
            let bits = extra_bits(code, divisor);
            let value = match (divisor, code) {
                (0, 0..0xf0) => (offset + 0xf8) >> 4,
                (0, _) => offset - LARGE_OFFSET_BIAS,
                _ => offset / divisor + 8,
            };
            streams[i % 2].put(value & ((1 << bits) - 1), bits);
        }
        for (i, &length) in self.long_lengths.iter().enumerate() {
            put_gamma(&mut streams[i % 2], (length >> 6) + 1);
            streams[i % 2].put(length & 0x3f, 6);
        }
        let [forward, backward] = streams;
        out.extend_from_slice(&forward.finish());
        out.extend(backward.finish().iter().rev());
    }
}

/// The best of the four most frequent small offsets as a common divisor of all offsets.
fn best_divisor(offsets: &[u32], speed: f32) -> u32 {
    let mut candidates: [u32; 129] = std::array::from_fn(|i| i as u32);
    for &offset in offsets {
        if let Some(count) = candidates.get_mut(offset as usize) {
            *count += 0x100;
        }
    }
    candidates.sort_unstable_by(|a, b| b.cmp(a));
    let mut best = (1, divisor_cost(offsets, 1, speed));
    for candidate in candidates[..4].iter().map(|c| c & 0xff).filter(|&c| c > 1) {
        let cost = divisor_cost(offsets, candidate, speed);
        if cost < best.1 {
            best = (candidate, cost);
        }
    }
    best.0
}

fn divisor_cost(offsets: &[u32], divisor: u32, speed: f32) -> f32 {
    let mut quotients = [0u32; 256];
    let mut remainders = [0u32; 128];
    let mut extra = 0;
    for &offset in offsets {
        let code = offset_code(offset, divisor);
        extra += extra_bits(code, divisor);
        quotients[usize::from(code)] += 1;
        remainders[(offset % divisor) as usize] += 1;
    }
    let total = offsets.len() as u32;
    let size = ((entropy_bits(&quotients, total) + 7 >> 3) + extra.div_ceil(8)) as f32;
    if divisor == 1 {
        return size;
    }
    let count = i64::from(total);
    // The order matters: candidates often differ by rounding errors only.
    let cost = size + cost::scale_offsets(count) * speed;
    let cost = (entropy_bits(&remainders, total) + 7 >> 3) as f32 + cost;
    cost::huffman1(count, 0x80) * speed + cost
}

/// Length of the match at `at` with `offset`, where only 0 and at least 2 are possible.
pub(super) fn recent_match(data: &[u8], at: usize, offset: i32, end: usize) -> usize {
    let other = at - offset as usize;
    match data[at..at + 4].iter().zip(&data[other..other + 4]).take_while(|(a, b)| a == b).count()
    {
        4 => 4 + match_len(data, at + 4, other + 4, end),
        1 => 0,
        len => len,
    }
}

/// Whether a match of `matched` bytes is not too short for a far offset.
fn is_long_enough(matched: usize, offset: u32) -> bool {
    match offset {
        0..0x10_0000 => true,
        0x10_0000..0x20_0000 => matched >= 5,
        0x20_0000..0x40_0000 => matched >= 6,
        _ => matched >= 8,
    }
}

/// Stricter condition of the fast parsers.
fn is_useful(matched: usize, offset: u32) -> bool {
    is_long_enough(matched, offset)
        && match matched {
            0..=2 => false,
            3 => offset < 0x4000,
            4 => offset < 0x2_0000,
            5 => offset < 0x10_0000,
            _ => true,
        }
}

/// Keeps the best of several matches with new offsets.
#[derive(Clone, Copy, Default)]
pub(super) struct Best {
    matched: usize,
    offset: u32,
}

impl Best {
    pub fn consider(&mut self, matched: usize, offset: u32) {
        let better = is_useful(matched, offset)
            && if matched == self.matched {
                offset < self.offset
            } else if matched <= self.matched + 1 {
                matched > self.matched && offset >> 7 <= self.offset
            } else {
                true
            };
        if better {
            *self = Self { matched, offset };
        }
    }

    /// Choose between this and the best match with a recent offset.
    pub fn or_recent(self, recent: Found) -> Option<Found> {
        let (matched, limit) = (self.matched, recent.matched);
        let is_better = self.offset != 0
            && (limit < 2
                || limit + 1 < matched
                    && (limit + 2 < matched || self.offset < 0x400)
                    && (limit + 3 < matched || self.offset < 0x1_0000));
        if is_better {
            Some(Found { matched, offset: self.offset as i32 })
        } else {
            (limit > 1).then_some(recent)
        }
    }
}

/// A match with an offset like in [`Packet`].
#[derive(Clone, Copy, Debug)]
pub(super) struct Found {
    pub matched: usize,
    pub offset: i32,
}

impl Found {
    /// The longest match with a recent offset; the most recent one wins ties.
    pub fn recent(data: &[u8], at: usize, recent: [i32; 3], end: usize) -> Self {
        let mut best = Found { matched: 0, offset: 0 };
        for (i, offset) in recent.into_iter().enumerate() {
            let matched = recent_match(data, at, offset, end);
            if matched > best.matched {
                best = Found { matched, offset: -(i as i32) };
            }
        }
        best
    }

    /// How much better this match is if it starts later than `earlier`.
    pub fn gain_over(self, earlier: Found) -> i32 {
        let log = |offset: i32| (offset as u32).ilog2() as i32;
        let cost = if self.offset > 0 { log(self.offset) + 3 } else { 0 };
        let saved = if earlier.offset > 0 { log(earlier.offset) - 1 } else { -4 };
        (self.matched as i32 - earlier.matched as i32) * 4 - cost + saved
    }

    /// Repeating the last offset right after a match is not possible, so use another one.
    pub fn for_literals(mut self, literals: usize) -> Self {
        if literals == 0 && self.offset == 0 {
            self.offset = -1;
        }
        self
    }
}

/// Runs of literals from this length on make short matches less attractive.
pub(super) const LONG_LITERALS: usize = 0x38;

/// Multiples of small offsets that matches may use instead.
const SMALL_OFFSETS: [u32; 8] = [0, 8, 8, 9, 8, 10, 12, 14];

/// Matches at a position with valid offsets.
fn candidates<'a>(
    data: &'a [u8],
    matches: &'a Matches,
    at: usize,
    min: usize,
    end: usize,
) -> impl Iterator<Item = (usize, u32)> + 'a {
    matches.iter().take_while(move |m| m.len as usize >= min).filter_map(move |m| {
        let offset = m.offset;
        if offset >= 8 {
            return Some(((m.len as usize).min(end - at), offset));
        }
        let offset = SMALL_OFFSETS[offset as usize];
        if offset as usize > at {
            return None;
        }
        let matched = recent_match(data, at, offset as i32, end);
        (matched >= min).then_some((matched, offset))
    })
}

struct Lazy<'a> {
    data: &'a [u8],
    matches: &'a [Matches],
    start: usize,
    min_match: usize,
}

impl Lazy<'_> {
    fn find(&self, at: usize, literals: usize, recent: [i32; 3], end: usize) -> Option<Found> {
        let mut found = Found::recent(self.data, at, recent, end);
        if found.matched >= 4 {
            return Some(found);
        }
        let mut min = self.min_match;
        if literals >= LONG_LITERALS {
            min += 1;
            if found.matched < 3 {
                found.matched = 0;
            }
        }
        let mut best = Best::default();
        for (matched, offset) in
            candidates(self.data, &self.matches[at - self.start], at, min, end)
        {
            best.consider(matched, offset);
        }
        best.or_recent(found)
    }

    fn parse<'b>(&self, mut arrays: Arrays<'b>) -> Arrays<'b> {
        let (limit, end) = arrays.limits();
        let mut at = arrays.at;
        while at < limit {
            let recent = arrays.recent;
            let find = |at: usize| {
                if at < limit { self.find(at, at - arrays.at, recent, end) } else { None }
            };
            let Some(mut found) = find(at) else {
                at += 1;
                continue;
            };
            while at + 1 < limit {
                if let Some(next) = find(at + 1)
                    && next.gain_over(found) >= 1
                {
                    found = next;
                    at += 1;
                } else if let Some(next) = find(at + 2)
                    && next.gain_over(found) >= 4
                {
                    found = next;
                    at += 2;
                } else {
                    break;
                }
            }
            let literals = at - arrays.at;
            let Found { matched, mut offset } = found;
            if literals == 0 && offset == 0 {
                offset = if recent[0] == recent[1] { -1 } else { recent[0] };
            }
            arrays.push(Packet { literals, matched, offset });
            at = arrays.at;
        }
        arrays
    }
}

const UNREACHED: i32 = i32::MAX;

/// Cheapest known way to reach a position.
#[derive(Clone, Copy)]
struct State {
    cost: i32,
    /// Recent offsets after the last match.
    recent: [i32; 3],
    literals: i32,
    matched: i32,
    /// Literals and another match with the same offset.
    tail: (u8, i32),
    /// Position before the last literals.
    previous: u32,
}

struct Costs {
    literals: [i32; 256],
    /// Applied to the byte at the last offset before subtracting it from a literal.
    mask: u8,
    commands: [i32; 256],
    lengths: [i32; 256],
    divisor: u32,
    offsets: [i32; 256],
    remainders: [i32; 256],
}

impl Costs {
    fn new(stats: &Stats, sub: bool) -> Self {
        let costs = |counts: &Histogram, extra| {
            let mut out = [0; 256];
            symbol_costs(counts, &mut out, extra, 0xff);
            out
        };
        Self {
            literals: costs(if sub { &stats.sub_literals } else { &stats.literals }, 0),
            mask: if sub { 0xff } else { 0 },
            commands: costs(&stats.commands, 0x12),
            lengths: costs(&stats.lengths, 0xc),
            divisor: stats.divisor,
            offsets: costs(&stats.offsets, 0x24),
            remainders: costs(&stats.remainders, 0),
        }
    }

    fn offset(&self, offset: u32) -> i32 {
        let code = offset_code(offset, self.divisor);
        let mut cost =
            extra_bits(code, self.divisor) as i32 * 32 + self.offsets[usize::from(code)];
        if self.divisor == 0 && offset >= LARGE_OFFSET {
            cost += 0xc;
        }
        if self.divisor > 1 {
            cost += self.remainders[(offset % self.divisor) as usize & 0xff];
        }
        cost
    }

    fn length(&self, value: usize) -> i32 {
        if value < 0xff {
            return self.lengths[value];
        }
        self.lengths[0xff] + 0xe0 + (((value - 0xff) >> 6) + 1).ilog2() as i32 * 0x40
    }

    fn literal_run(&self, literals: usize) -> i32 {
        if literals < 3 { 0 } else { self.length(literals - 3) }
    }

    /// Command and length of a match. `kind` is the index of a recent offset, or 3.
    fn command(&self, literals: usize, matched: usize, kind: usize) -> i32 {
        let base = kind * 0x40 + literals.min(3);
        if matched < 17 {
            self.commands[base + (matched - 2) * 4]
        } else {
            self.commands[base + 60] + self.length(matched - 17)
        }
    }
}

/// Matches from this length on are taken without looking for alternatives.
const LONG_MATCH: usize = 32;
/// The parser decides at the latest after this many positions.
const MAX_LOOKAHEAD: usize = 0x1000;
/// The costs are updated after this many positions.
const UPDATE_INTERVAL: usize = 0x400;
const MIN_MATCH: usize = 4;

struct Optimal<'a> {
    /// The input up to the end of the chunk.
    data: &'a [u8],
    matches: &'a [Matches],
    start: usize,
    /// See [`Arrays::limits`].
    limit: usize,
    end: usize,
    states: Vec<State>,
    costs: Costs,
    /// Furthest position with a state.
    reached: usize,
}

impl Optimal<'_> {
    fn literals(&self, from: usize, to: usize, offset: i32) -> i32 {
        let other = &self.data[from - offset as usize..];
        self.data[from..to]
            .iter()
            .zip(other)
            .map(|(a, b)| self.costs.literals[usize::from(a.wrapping_sub(b & self.costs.mask))])
            .sum()
    }

    fn update(&mut self, to: usize, state: State) {
        let old = &mut self.states[to - self.start];
        if state.cost < old.cost {
            *old = state;
        }
    }

    /// Continue `state`, which ends at `at`, with up to 3 literals and a match with the same offset.
    fn try_tail(&mut self, at: usize, state: State) {
        if at + 5 >= self.limit {
            return;
        }
        let offset = state.recent[0] as usize;
        let data = self.data;
        let mut matched = match_len(data, at + 3, at + 3 - offset, self.end);
        let equal = |i: usize| data[at + i] == data[at + i - offset];
        let literals = match (equal(2), equal(1)) {
            (true, true) => 1,
            (true, false) => 2,
            _ => 3,
        };
        matched += 3 - literals;
        if matched < 2 {
            return;
        }
        let cost = state.cost
            + self.literals(at, at + literals, state.recent[0])
            + self.costs.literal_run(literals)
            + self.costs.command(literals, matched, 0);
        let to = at + literals + matched;
        self.reached = self.reached.max(to);
        self.update(to, State { cost, tail: (literals as u8, matched as i32), ..state });
    }

    /// Try all matches at `at` after `literals`. `best` is the longest match so far.
    /// Returns whether the match is good enough to stop searching.
    fn visit(
        &mut self,
        at: usize,
        literals: usize,
        base: i32,
        found: &[(usize, u32, i32)],
        best: &mut usize,
        cheapest: &mut i32,
    ) -> bool {
        let previous = (at - literals - self.start) as u32;
        let recent = self.states[previous as usize].recent;
        let base = base + self.costs.literal_run(literals);
        let state = |cost, recent, matched: usize| State {
            cost,
            recent,
            literals: literals as i32,
            matched: matched as i32,
            tail: (0, 0),
            previous,
        };

        let mut longest = 0;
        for index in 0..3 {
            let matched = recent_match(self.data, at, recent[index], self.end);
            if matched <= longest {
                continue;
            }
            longest = matched;
            let recent = reuse(recent, index);
            let cost = |s: &Self, matched| base + s.costs.command(literals, matched, index);
            let full = state(cost(self, matched), recent, matched);
            self.reached = self.reached.max(at + matched);
            self.update(at + matched, full);
            if (3..LONG_MATCH).contains(&matched) {
                for shorter in 2..matched {
                    self.update(at + shorter, state(cost(self, shorter), recent, shorter));
                }
            }
            self.try_tail(at + matched, full);
        }
        *best = longest.max(*best);
        if *best >= LONG_MATCH {
            return true;
        }
        if base >= *cheapest {
            return false;
        }

        *cheapest = base;
        for &(matched, offset, offset_cost) in found {
            if matched <= longest {
                break;
            }
            *best = matched.max(*best);
            let base = base + offset_cost;
            let recent = [offset as i32, recent[0], recent[1]];
            let full = state(base + self.costs.command(literals, matched, 3), recent, matched);
            self.reached = self.reached.max(at + matched);
            self.update(at + matched, full);
            if (MIN_MATCH + 1..LONG_MATCH).contains(&matched) {
                for shorter in MIN_MATCH..matched {
                    let cost = base + self.costs.command(literals, shorter, 3);
                    self.update(at + shorter, state(cost, recent, shorter));
                }
            }
            self.try_tail(at + matched, full);
        }
        false
    }

    /// Extend the states from `from` until a position every good parse goes through.
    /// Returns it and the start of the last run of literals.
    fn advance(&mut self, from: usize) -> (usize, usize) {
        let limit = self.limit;
        let bound = |distance| {
            if from + distance < limit - START_MARGIN { from + distance } else { limit }
        };
        self.reached = bound(0x100);
        let last = bound(MAX_LOOKAHEAD);
        let (mut at, mut run_start, mut run_cost) = (from, from, 0);
        let mut found = Vec::with_capacity(5);
        while self.reached <= last {
            if at == limit {
                return (at, run_start);
            }
            if at != run_start {
                let state = self.states[run_start - self.start];
                run_cost += self.literals(at - 1, at, state.recent[0]);
                let here = self.states[at - self.start].cost;
                if here != UNREACHED
                    && here < self.costs.literal_run(at - run_start) + state.cost + run_cost
                {
                    run_cost = 0;
                    run_start = at;
                    if self.reached <= at {
                        return (at, run_start);
                    }
                }
            }

            found.clear();
            for (matched, offset) in
                candidates(self.data, &self.matches[at - self.start], at, MIN_MATCH, self.end)
            {
                if is_long_enough(matched, offset) {
                    found.push((matched, offset, self.costs.offset(offset)));
                }
            }
            let matched = recent_match(self.data, at, 8, self.end);
            if matched >= MIN_MATCH {
                found.push((matched, 8, self.costs.offset(8)));
            }

            let run = at - run_start;
            let (mut best, mut cheapest) = (0, i32::MAX);
            for i in 0..2 {
                let literals = if i == 1 { run.max(1) } else { 0 };
                if at < from + literals {
                    break;
                }
                let state = self.states[at - literals - self.start];
                if state.cost == UNREACHED {
                    continue;
                }
                let base = state.cost
                    + if literals == run {
                        run_cost
                    } else {
                        self.literals(at - literals, at, state.recent[0])
                    };
                if self.visit(at, literals, base, &found, &mut best, &mut cheapest) {
                    break;
                }
            }
            if best >= LONG_MATCH {
                at += best;
                run_start = at;
                run_cost = 0;
                if at == self.reached {
                    return (at, run_start);
                }
            } else {
                at += 1;
            }
        }
        (self.reached, run_start)
    }

    /// Where the last literals start.
    fn finish(&self, from: usize, run_start: usize) -> usize {
        let end = self.data.len();
        let mut best = (UNREACHED, from);
        for at in from.max(run_start.saturating_sub(8))..end {
            let state = self.states[at - self.start];
            if state.cost != UNREACHED {
                let cost = state.cost + self.literals(at, end, state.recent[0]);
                if cost < best.0 {
                    best = (cost, at);
                }
            }
        }
        best.1
    }

    /// Append the packets between two positions, with the last offset before each.
    fn trace(&self, from: usize, to: usize, packets: &mut Vec<(Packet, i32)>) {
        let first = packets.len();
        let mut at = to;
        while at != from {
            let state = &self.states[at - self.start];
            let offset = state.recent[0];
            if state.tail.1 != 0 {
                let (literals, matched) = (usize::from(state.tail.0), state.tail.1 as usize);
                packets.push((Packet { literals, matched, offset: 0 }, offset));
            }
            let previous = &self.states[state.previous as usize];
            let index = previous.recent.iter().position(|&o| o == offset);
            let packet = Packet {
                literals: state.literals as usize,
                matched: state.matched as usize,
                offset: index.map_or(offset, |i| -(i as i32)),
            };
            packets.push((packet, previous.recent[0]));
            at = self.start + state.previous as usize;
        }
        packets[first..].reverse();
    }

    fn parse(&mut self, from: usize, sub: bool, stats: &mut Stats) -> Vec<(Packet, i32)> {
        let first = &mut self.states[from - self.start];
        first.cost = 0;
        first.recent = INITIAL_OFFSETS;
        let mut packets = Vec::with_capacity(self.matches.len() / 8);
        let (mut at, mut updated) = (from, from);
        while at < self.limit {
            let (mut to, run_start) = self.advance(at);
            let is_last = to + 2 >= self.limit;
            if is_last {
                to = self.finish(at, run_start);
            }
            let first = packets.len();
            self.trace(at, to, &mut packets);
            if is_last {
                break;
            }
            stats.count(self.data, at, &packets[first..]);
            if to - updated >= UPDATE_INTERVAL {
                updated = to;
                self.costs = Costs::new(stats, sub);
            }
            at = to;
        }
        packets
    }
}

/// Statistics that are kept from one chunk to the next, and whether it used sub literals.
#[derive(Default)]
pub(super) struct History(Option<(Box<Stats>, bool)>);

/// Encode the chunk of `len` bytes at `start` like level 5. `matches` are those of the chunk.
pub(super) fn encode_chunk(
    data: &[u8],
    start: usize,
    len: usize,
    matches: &[Matches],
    p: &Params,
    history: &mut History,
) -> Option<Chunk> {
    let fast = Params { level: 4, flags: p.flags.without_multi(), ..*p };
    let lazy = |min_match, stats: &mut Stats| {
        Lazy { data, matches, start, min_match }
            .parse(Arrays::new(data, start, len)?)
            .encode(&fast, true, stats)
    };
    let mut stats = Stats::new();
    let mut best = lazy(MIN_MATCH, &mut stats)?;
    let mut other = Stats::new();
    if let Some(chunk) = lazy(8, &mut other)
        && chunk.cost < best.cost
    {
        (best, stats) = (chunk, other);
    }

    match &history.0 {
        Some((previous, sub)) => stats.soften_with(previous, *sub == best.sub),
        None => stats.soften(),
    }
    let mut arrays = Arrays::new(data, start, len)?;
    let (limit, end) = arrays.limits();
    let unreached = State {
        cost: UNREACHED,
        recent: [0; 3],
        literals: 0,
        matched: 0,
        tail: (0, 0),
        previous: 0,
    };
    let mut parser = Optimal {
        data: &data[..start + len],
        matches,
        start,
        limit,
        end,
        states: vec![unreached; len + 1],
        costs: Costs::new(&stats, best.sub),
        reached: 0,
    };
    let packets = parser.parse(arrays.at, best.sub, &mut stats);
    if packets.is_empty() {
        return Some(best);
    }
    for (packet, _) in packets {
        arrays.push(packet);
    }
    let mut stats = Stats::new();
    if let Some(chunk) = arrays.encode(p, true, &mut stats)
        && chunk.cost < best.cost
    {
        history.0 = Some((stats, chunk.sub));
        best = chunk;
    }
    Some(best)
}
