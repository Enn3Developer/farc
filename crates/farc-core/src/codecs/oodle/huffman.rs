//! Length-limited (11 bit) canonical Huffman blocks, split over three or six bit streams.

use super::bits::{BitWriter, code_runs, symbol_runs};
use super::cost;
use super::histogram::Histogram;
use super::sort::sort_by_count;

const MAX_CODE_LEN: usize = 11;

/// Kraft sum of a complete code.
const COMPLETE: u64 = 1 << 32;

#[derive(Clone, Copy)]
pub(super) struct Entry {
    pub symbol: u16,
    pub key: u16,
}

struct Code {
    lengths: [u8; 256],
    used: usize,
}

fn length_counts(lengths: &[u8; 256]) -> [u32; 32] {
    let mut counts = [0; 32];
    for &len in lengths.iter().filter(|&&len| len != 0) {
        counts[usize::from(len)] += 1;
    }
    counts
}

/// Counts scaled to fit 16 bits, or `None` if they already do.
fn scale_counts(counts: &Histogram, total: usize) -> Option<Histogram> {
    if total < 0x1_0000 {
        return None;
    }
    let sum: u32 = counts.iter().sum();
    let (mut max, mut argmax) = (0, 0);
    for (i, &c) in counts.iter().enumerate() {
        if c > max {
            (max, argmax) = (c, i);
        }
    }
    if max <= 0xffff && sum <= 0xffff {
        return None;
    }
    let factor = (65535.0 / sum as f32).min(65535.0 / max as f32);
    let mut scaled = counts.map(|c| match c {
        0 => 0,
        _ => ((c as f32 * factor + 0.5) as u32).clamp(1, 0xffff),
    });
    let sum: u32 = scaled.iter().sum();
    if sum > 0xffff {
        scaled[argmax] = (scaled[argmax] + 0xffff).wrapping_sub(sum);
    }
    Some(scaled)
}

/// Optimal code lengths by the in-place Moffat-Katajainen method, clamped to `MAX_CODE_LEN`.
/// Leaves the length of every entry in its key, and returns whether nothing had to be clamped.
fn unlimited_lengths(entries: &mut Vec<Entry>) -> bool {
    let n = entries.len();
    entries.push(Entry { symbol: 0, key: 0xffff });
    let e = entries.as_mut_slice();
    e[0].key = e[0].key.wrapping_add(e[1].key);
    let (mut root, mut next, mut leaf) = (0, 1, 2);
    while leaf < n {
        let mut take = |may_use_root: bool| {
            if may_use_root && e[root].key < e[leaf].key {
                root += 1;
                (std::mem::replace(&mut e[root - 1].key, next as u16), root)
            } else {
                leaf += 1;
                (e[leaf - 1].key, root)
            }
        };
        let (a, root_now) = take(true);
        let (b, _) = take(root_now < next);
        e[next].key = a.wrapping_add(b);
        next += 1;
    }
    while next + 1 < n {
        e[root].key = next as u16;
        e[root + 1].key = next as u16;
        root += 2;
        next += 1;
    }

    // Parent indices to depths of the internal nodes.
    e[n - 2].key = 0;
    for i in (0..n - 2).rev() {
        e[i].key = e[usize::from(e[i].key)].key + 1;
    }
    let max_len = usize::from(e[0].key) + 1;

    // Depths of the internal nodes to code lengths.
    let (mut internal, mut leaves, mut available) = (n - 1, n, 1);
    for depth in 0..MAX_CODE_LEN {
        let mut nodes = 0;
        while internal > 0 && usize::from(e[internal - 1].key) == depth {
            nodes += 1;
            internal -= 1;
        }
        for _ in nodes..available {
            leaves -= 1;
            e[leaves].key = depth as u16;
        }
        if leaves == 0 {
            break;
        }
        available = nodes * 2;
    }
    for entry in &mut e[..leaves] {
        entry.key = MAX_CODE_LEN as u16;
    }
    entries.pop();
    max_len <= MAX_CODE_LEN
}

/// Turn clamped lengths (sorted by falling length) into a complete code by moving symbols between
/// neighbouring lengths. `None` if that is impossible.
fn repair_lengths(entries: &mut [Entry], counts: &Histogram) -> Option<()> {
    let weight = |len: usize| 1u64 << (32 - len);
    let gain = |e: &Entry, len: usize| (counts[usize::from(e.symbol)] as i32).wrapping_shl(len as u32);

    // `end[len]` is the end of the entries that are longer than `len`, which is also where the
    // ones with length `len` begin.
    let mut end = [0usize; MAX_CODE_LEN + 1];
    let mut kraft = 0u64;
    for entry in entries.iter() {
        let len = usize::from(entry.key);
        kraft += weight(len);
        for e in &mut end[..len] {
            *e += 1;
        }
    }

    let lengthen = |from: usize, kraft: &mut u64, end: &mut [usize], entries: &mut [Entry]| {
        let mut best: Option<(i32, usize)> = None;
        for len in from..MAX_CODE_LEN {
            let first = end[len];
            if end[len - 1] != first {
                let cost = gain(&entries[first], len).wrapping_neg();
                if best.is_none_or(|(b, _)| b < cost) && cost != i32::MIN {
                    best = Some((cost, first));
                }
            }
        }
        let Some((_, i)) = best else { return false };
        let len = usize::from(entries[i].key);
        end[len] += 1;
        *kraft -= weight(len + 1);
        entries[i].key += 1;
        true
    };
    let shorten = |range: std::ops::RangeInclusive<usize>,
                       fits_only: bool,
                       kraft: &mut u64,
                       end: &mut [usize],
                       entries: &mut [Entry]| {
        let mut best: Option<(i32, usize)> = None;
        for len in range {
            let last = end[len - 1];
            if last != end[len] && !(fits_only && *kraft + weight(len) > COMPLETE) {
                let cost = gain(&entries[last - 1], len);
                if best.is_none_or(|(b, _)| b < cost) && cost != i32::MIN {
                    best = Some((cost, last - 1));
                }
            }
        }
        let Some((_, i)) = best else { return false };
        let len = usize::from(entries[i].key);
        *kraft += weight(len);
        end[len - 1] -= 1;
        entries[i].key -= 1;
        true
    };

    while kraft != COMPLETE {
        if kraft > COMPLETE {
            let excess = kraft as u32;
            let mut from = 31 - excess.checked_ilog2()? as usize;
            if from > 1 && weight(from) < u64::from(excess.wrapping_mul(2)) {
                from -= 1;
            }
            if from == 0 {
                return None;
            }
            if from >= MAX_CODE_LEN || !lengthen(from, &mut kraft, &mut end, entries) {
                while kraft > COMPLETE {
                    if !lengthen(1, &mut kraft, &mut end, entries) {
                        return None;
                    }
                }
                while kraft < COMPLETE {
                    if !shorten(2..=MAX_CODE_LEN, true, &mut kraft, &mut end, entries) {
                        return None;
                    }
                }
                return Some(());
            }
        }
        if kraft < COMPLETE {
            let missing = (kraft as u32).wrapping_neg();
            let mut from = 32 - missing.checked_ilog2()? as usize;
            if from > 2 && weight(from - 1) < u64::from((kraft as u32).wrapping_mul(2).wrapping_neg()) {
                from -= 1;
            }
            if from > MAX_CODE_LEN
                || !shorten(from..=MAX_CODE_LEN, false, &mut kraft, &mut end, entries)
            {
                return None;
            }
        }
    }
    Some(())
}

/// Optimal length-limited code by package merge.
fn package_merge(entries: &[Entry]) -> [u8; 256] {
    const PACKAGE: u16 = 0x8000;
    let limit = entries.len() * 2 - 2;
    let mut lists: Vec<Vec<Entry>> = vec![entries.to_vec()];
    for _ in 1..MAX_CODE_LEN {
        let previous = &lists[lists.len() - 1];
        let mut list = Vec::with_capacity(limit);
        let (mut pair, mut single) = (0, 0);
        while list.len() < limit {
            let package = previous
                .get(pair..pair + 2)
                .map(|p| u32::from(p[0].key) + u32::from(p[1].key))
                .filter(|&w| entries.get(single).is_none_or(|e| w <= u32::from(e.key)) && w <= 0xffff);
            if let Some(weight) = package {
                list.push(Entry { symbol: pair as u16 | PACKAGE, key: weight as u16 });
                pair += 2;
            } else if let Some(&entry) = entries.get(single) {
                list.push(entry);
                single += 1;
            } else {
                break;
            }
        }
        lists.push(list);
    }
    let mut lengths = [0u8; 256];
    let mut take = lists[MAX_CODE_LEN - 1].len();
    for list in lists.iter().rev() {
        let mut next = 0;
        for entry in &list[..take] {
            if entry.symbol < PACKAGE {
                lengths[usize::from(entry.symbol)] += 1;
            } else {
                next = usize::from(entry.symbol - PACKAGE) + 2;
            }
        }
        take = next;
    }
    lengths
}

fn build_code(counts: &Histogram, total: usize, optimal: bool) -> Option<Code> {
    let scaled = scale_counts(counts, total);
    let counts = scaled.as_ref().unwrap_or(counts);
    let mut entries: Vec<Entry> = Vec::with_capacity(257);
    entries.extend(
        counts
            .iter()
            .enumerate()
            .filter(|&(_, &c)| c != 0)
            .map(|(i, &c)| Entry { symbol: i as u16, key: c as u16 }),
    );
    let used = entries.len();
    let mut lengths = [0u8; 256];
    if used < 2 {
        return Some(Code { lengths, used });
    }
    sort_by_count(&mut entries);
    let sorted = entries.clone();
    if !unlimited_lengths(&mut entries) {
        if optimal {
            return Some(Code { lengths: package_merge(&sorted), used });
        }
        repair_lengths(&mut entries, counts)?;
    }
    for entry in &entries {
        lengths[usize::from(entry.symbol)] = entry.key as u8;
    }
    Some(Code { lengths, used })
}

/// Bit-reversed canonical codes.
fn reversed_codes(lengths: &[u8; 256]) -> [u16; 256] {
    let counts = length_counts(lengths);
    let mut next = [0u32; 33];
    for len in 1..32 {
        next[len + 1] = (next[len] + counts[len]) << 1;
    }
    std::array::from_fn(|i| {
        let len = usize::from(lengths[i]);
        if len == 0 {
            return 0;
        }
        let code = next[len];
        next[len] += 1;
        ((code as u16) << (16 - len)).reverse_bits()
    })
}

/// Size of all values coded as `value >> k` in unary and `k` low bits.
fn rice_bits(counts: &[u32], k: u32) -> u32 {
    counts.iter().enumerate().map(|(i, &c)| ((i as u32 >> k) + k + 1) * c).sum()
}

fn best_rice_parameter(counts: &[u32]) -> u32 {
    (0..4).min_by_key(|&k| rice_bits(counts, k)).unwrap_or(1)
}

fn zigzag(delta: i32) -> u32 {
    (delta * 2 ^ delta >> 31) as u32
}

/// Code length table, interleaved with the runs of used symbols.
fn write_lengths_v1(out: &mut BitWriter, code: &Code) {
    out.put(0, 1);
    if code.used < 5 {
        let max = code.lengths.iter().copied().max().unwrap_or(0);
        let bits = if max > 1 { u32::from(max - 1).ilog2() + 1 } else { 0 };
        out.put(0, 1);
        out.put(code.used as u32, 8);
        out.put(bits, 3);
        for (i, &len) in code.lengths.iter().enumerate().filter(|&(_, &len)| len != 0) {
            out.put(i as u32, 8);
            out.put(u32::from(len) - 1, bits);
        }
        return;
    }
    let mut counts = [0u32; 32];
    let mut average = 32;
    for &len in code.lengths.iter().filter(|&&len| len != 0) {
        let len = i32::from(len);
        counts[zigzag(len - ((average + 2) >> 2)) as usize] += 1;
        average = ((average * 3 + 2) >> 2) + len;
    }
    let k = best_rice_parameter(&counts);
    out.put(1, 1);
    out.put(k, 2);
    out.put(u32::from(code.lengths[0] != 0), 1);

    let put_run = |out: &mut BitWriter, run: usize| {
        let value = (run as u32 - 1) + 2;
        let bits = (value >> 1).ilog2();
        out.put_unary(bits);
        out.put((value >> 1) - (1 << bits), bits);
        out.put(value & 1, 1);
    };
    let mut average = 32;
    let mut at = 0;
    while at < 256 {
        let zeros = code.lengths[at..].iter().take_while(|&&len| len == 0).count();
        if zeros > 0 {
            put_run(out, zeros);
            at += zeros;
            if at == 256 {
                break;
            }
        }
        let run = code.lengths[at..].iter().take_while(|&&len| len != 0).count();
        put_run(out, run);
        for &len in &code.lengths[at..at + run] {
            let len = i32::from(len);
            let value = zigzag(len - ((average + 2) >> 2));
            out.put_unary(value >> k);
            out.put(value & ((1 << k) - 1), k);
            average = ((average * 3 + 2) >> 2) + len;
        }
        at += run;
    }
}

/// Code length table with the prefixes and suffixes of all values kept apart.
fn write_lengths_v2(out: &mut BitWriter, code: &Code, runs: &[u32]) {
    out.put(0b10, 2);
    let mut counts = [0u32; 21];
    let mut average = 32;
    let values: Vec<u32> = code
        .lengths
        .iter()
        .filter(|&&len| len != 0)
        .map(|&len| {
            let delta = i32::from(len) - ((average + 2) >> 2);
            average += delta;
            let value = zigzag(delta);
            counts[value as usize] += 1;
            value
        })
        .collect();
    let used = values.len() as u32;
    let k = best_rice_parameter(&counts);
    let run_codes = code_runs(runs, used);
    out.put(k, 2);
    out.put(used - 1, 8);
    out.put_run_count(run_codes.prefixes.len() as u32, used);
    values.iter().for_each(|v| out.put_unary(v >> k));
    run_codes.prefixes.iter().for_each(|&p| out.put_unary(p.into()));
    values.iter().for_each(|v| out.put(v & ((1 << k) - 1), k));
    run_codes.suffixes.iter().for_each(|&(value, bits)| out.put(value, bits));
}

/// Three interleaved streams: the first and third grow upwards, the second one downwards from the
/// end of the block.
fn write_streams(out: &mut Vec<u8>, data: &[u8], lengths: &[u8; 256], codes: &[u16; 256]) {
    let table: [(u16, u8); 256] = std::array::from_fn(|i| (codes[i], lengths[i]));
    let mut streams: [Vec<u8>; 3] = std::array::from_fn(|_| Vec::with_capacity(data.len() / 2));
    for (i, stream) in streams.iter_mut().enumerate() {
        let (mut acc, mut count) = (0u64, 0u32);
        for &b in data.iter().skip(i).step_by(3) {
            let (code, len) = table[usize::from(b)];
            acc |= u64::from(code) << count;
            count += u32::from(len);
            if count >= 32 {
                stream.extend_from_slice(&(acc as u32).to_le_bytes());
                acc >>= 32;
                count -= 32;
            }
        }
        stream.extend_from_slice(&acc.to_le_bytes()[..count.div_ceil(8) as usize]);
    }
    let [first, second, third] = &streams;
    out.extend_from_slice(&(first.len() as u16).to_le_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(third);
    out.extend(second.iter().rev());
}

pub(super) struct Settings {
    pub speed: f32,
    /// Size plus time the result has to beat.
    pub limit: f32,
    /// Decode time the result must not exceed.
    pub max_time: f32,
    pub allow_split: bool,
    pub separate_runs: bool,
    pub optimal: bool,
    /// Room in the output buffer.
    pub space: usize,
}

pub(super) struct Block {
    pub data: Vec<u8>,
    pub cost: f32,
    /// Block type for the array header: 2, or 4 for two groups of streams.
    pub kind: u8,
}

pub(super) fn encode(data: &[u8], counts: &Histogram, s: &Settings) -> Option<Block> {
    let code = build_code(counts, data.len(), s.optimal)?;
    let n = data.len() as i64;
    if code.used < 2 {
        let cost = cost::memset(n) * s.speed + 8.0;
        if s.space < 3 || s.limit <= cost {
            return None;
        }
        return Some(Block { data: vec![0, data[0] >> 2 | 0x40, data[0] << 6], cost, kind: 2 });
    }
    let used = code.used as i64;
    let bits: u32 = counts.iter().zip(&code.lengths).map(|(&c, &len)| c * u32::from(len)).sum();
    let mut kind = 2;
    let mut time = cost::huffman1(n, used);
    if s.allow_split {
        let split_time = cost::huffman2(n, used);
        if (split_time - time) * s.speed + 6.3125 < 0.0 {
            kind = 4;
            time = split_time;
        }
    }
    let overhead = time * s.speed + 5.0;
    let payload = (i64::from(bits) + 7) / 8 + 13;
    if !(time <= s.max_time)
        || !(((used * 2 + 15) / 8) as f32 + payload as f32 + overhead < s.limit)
    {
        return None;
    }

    let mut header = BitWriter::default();
    if code.used < 5 || !s.separate_runs {
        write_lengths_v1(&mut header, &code);
    } else {
        write_lengths_v2(&mut header, &code, &symbol_runs(|i| code.lengths[i] != 0));
    }
    let mut out = header.finish();
    let expected = out.len() as i64 + payload;
    if !(expected as f32 + overhead < s.limit) || expected + 8 >= s.space as i64 {
        return None;
    }

    let codes = reversed_codes(&code.lengths);
    if kind == 4 {
        let (first, second) = data.split_at(data.len().div_ceil(2));
        let at = out.len();
        out.extend_from_slice(&[0; 3]);
        write_streams(&mut out, first, &code.lengths, &codes);
        let size = (out.len() - at - 3) as u32;
        out[at..at + 3].copy_from_slice(&size.to_le_bytes()[..3]);
        write_streams(&mut out, second, &code.lengths, &codes);
    } else {
        write_streams(&mut out, data, &code.lengths, &codes);
    }
    let cost = out.len() as f32 + overhead;
    Some(Block { data: out, cost, kind })
}
