//! tANS blocks: five interleaved states over two bit streams.

use super::bits::{BitWriter, code_runs};
use super::cost;
use super::histogram::{Histogram, histogram, log_cost};

const STATES: usize = 5;

/// `floor(log2(n))`, rounding up from about 0.93 of the next power of two.
pub(super) fn ilog2_round(n: u32) -> i32 {
    ((n as f32).to_bits().wrapping_add(0x25_7d86) >> 23) as i32 - 127
}

/// `ln((n + 1) / n)`, the gain of raising a count of `n`, with the original's table precision.
fn raise_gain(count: u32) -> f32 {
    const EXACT: [f32; 32] = [
        0.0, 0.693147, 0.405465, 0.287682, 0.223144, 0.182322, 0.154151, 0.133531, 0.117783,
        0.105361, 0.09531, 0.087011, 0.080043, 0.074108, 0.068993, 0.064539, 0.060625, 0.057158,
        0.054067, 0.051293, 0.04879, 0.04652, 0.044452, 0.04256, 0.040822, 0.039221, 0.03774,
        0.036368, 0.035091, 0.033902, 0.03279, 0.031749,
    ];
    EXACT.get(count as usize).copied().unwrap_or_else(|| {
        let x = 1.0 / count as f32;
        x - x * x * 0.5
    })
}

/// `ln((n - 1) / n)`, the loss of lowering a count of `n >= 2`.
fn lower_gain(count: u32) -> f32 {
    if count < 32 {
        -raise_gain(count - 1)
    } else {
        let x = 1.0 / count as f32;
        -x - x * x * 0.5
    }
}

/// Max-heap of symbols by weight with the original's order among equal weights.
struct Heap(Vec<(usize, f32)>);

impl Heap {
    fn new(items: Vec<(usize, f32)>) -> Self {
        let mut heap = Self(items);
        for node in (0..heap.0.len() / 2).rev() {
            heap.sift_down(node);
        }
        heap
    }

    fn sift_down(&mut self, mut node: usize) {
        let h = &mut self.0;
        loop {
            let mut child = node * 2 + 1;
            if child >= h.len() {
                return;
            }
            if child + 1 < h.len() && h[child].1 < h[child + 1].1 {
                child += 1;
            }
            if h[child].1 < h[node].1 {
                return;
            }
            h.swap(node, child);
            node = child;
        }
    }

    fn sift_up(&mut self, mut node: usize) {
        while node > 0 && self.0[(node - 1) / 2].1 < self.0[node].1 {
            self.0.swap(node, (node - 1) / 2);
            node = (node - 1) / 2;
        }
    }

    fn pop(&mut self) -> Option<usize> {
        let h = &mut self.0;
        let top = h.first()?.0;
        let mut hole = 0;
        while hole * 2 + 1 < h.len() {
            let mut child = hole * 2 + 1;
            if child + 1 < h.len() && h[child].1 < h[child + 1].1 {
                child += 1;
            }
            h[hole] = h[child];
            hole = child;
        }
        let last = h.pop()?;
        if hole < h.len() {
            h[hole] = last;
            self.sift_up(hole);
        }
        Some(top)
    }

    fn push(&mut self, symbol: usize, weight: f32) {
        self.0.push((symbol, weight));
        self.sift_up(self.0.len() - 1);
    }
}

/// Scale counts to a sum of `size`. Returns the number of used symbols, too.
fn normalize(counts: &Histogram, total: u32, size: u32) -> Option<(Histogram, u32)> {
    let mut out = [0u32; 256];
    let factor = f64::from(size) / f64::from(total);
    let (mut used, mut sum) = (0, 0);
    for (o, &count) in out.iter_mut().zip(counts).filter(|(_, c)| **c != 0) {
        let exact = f64::from(count) * factor;
        let floor = exact as u32;
        // Round at the geometric mean of the neighbours.
        *o = floor + u32::from(f64::from((floor + 1) * floor) < exact * exact);
        sum += *o;
        used += 1;
    }
    if sum < size {
        let weight = |s: usize, n: u32| counts[s] as f32 * raise_gain(n);
        let items = (0..256).filter(|&s| counts[s] != 0).map(|s| (s, weight(s, out[s]))).collect();
        let mut heap = Heap::new(items);
        for _ in sum..size {
            let s = heap.pop()?;
            out[s] += 1;
            heap.push(s, weight(s, out[s]));
        }
    } else if sum > size {
        let weight = |s: usize, n: u32| counts[s] as f32 * lower_gain(n);
        let items = (0..256)
            .filter(|&s| counts[s] != 0 && out[s] > 1)
            .map(|s| (s, weight(s, out[s])))
            .collect();
        let mut heap = Heap::new(items);
        for _ in size..sum {
            let s = heap.pop()?;
            out[s] -= 1;
            if out[s] > 1 {
                heap.push(s, weight(s, out[s]));
            }
        }
    }
    Some((out, used))
}

fn write_counts(counts: &Histogram, used: u32, table_bits: u32) -> Vec<u8> {
    let mut out = BitWriter::default();
    out.put(table_bits - 8, 3);
    if used > 7 {
        write_many_counts(&mut out, counts);
    } else {
        write_few_counts(&mut out, counts, table_bits);
    }
    out.finish()
}

fn write_few_counts(out: &mut BitWriter, counts: &Histogram, table_bits: u32) {
    let mut entries: Vec<(u32, u32)> =
        (0..).zip(counts).filter(|(_, c)| **c != 0).map(|(s, &c)| (c, s)).collect();
    entries.sort_unstable();
    let last = entries.len() - 1;
    let deltas: Vec<u32> = std::iter::once(0)
        .chain(entries.iter().map(|e| e.0))
        .zip(&entries[..last])
        .map(|(previous, e)| e.0 - previous)
        .collect();
    let bits = deltas.iter().map(|d| 32 - d.leading_zeros()).max().unwrap_or(0).max(1);
    out.put(0, 1);
    out.put(entries.len() as u32 - 2, 3);
    out.put(bits, table_bits.ilog2() + 1);
    for (entry, delta) in entries.iter().zip(deltas) {
        out.put(entry.1, 8);
        out.put(delta, bits);
    }
    out.put(entries[last].1, 8);
}

fn write_many_counts(out: &mut BitWriter, counts: &Histogram) {
    let runs = super::bits::symbol_runs(|s| counts[s] != 0);
    let mut average = 6i32;
    let mut values: Vec<u32> = counts
        .iter()
        .filter(|&&c| c != 0)
        .map(|&c| {
            let value = c as i32 - 1;
            let half = average >> 2;
            average += value.min(half * 2) - half;
            if value > half * 2 {
                value as u32
            } else {
                let delta = value - half;
                ((delta >> 31) ^ (delta * 2)) as u32
            }
        })
        .collect();
    let bits = |k: u32| -> u32 { values.iter().map(|&v| 1 + k + 2 * ((v >> k) + 1).ilog2()).sum() };
    let k = (0..8).min_by_key(|&k| bits(k)).unwrap_or(1);
    let used = values.len() as u32;
    let run_codes = code_runs(&runs, used);
    out.put(1, 1);
    out.put(k, 3);
    out.put(used - 1, 8);
    out.put_run_count(run_codes.prefixes.len() as u32, used);
    let prefixes: Vec<u32> = values
        .iter_mut()
        .map(|v| {
            *v += 1 << k;
            let prefix = (*v >> k).ilog2();
            *v &= (1 << (prefix + k)) - 1;
            prefix
        })
        .collect();
    prefixes.iter().for_each(|&p| out.put_unary(p));
    run_codes.prefixes.iter().for_each(|&p| out.put_unary(p.into()));
    run_codes.suffixes.iter().for_each(|&(value, bits)| out.put(value, bits));
    values.iter().zip(prefixes).for_each(|(&v, p)| out.put(v, p + k));
}

#[derive(Clone, Copy, Default)]
struct Symbol {
    /// Index into the state table for a shifted state of 0; may be virtually negative.
    base: i32,
    /// States from here on emit one more bit.
    threshold: u32,
    bits: u32,
}

struct Table {
    symbols: [Symbol; 256],
    states: Vec<u16>,
}

impl Table {
    fn new(counts: &Histogram, table_bits: u32) -> Self {
        let size = 1u32 << table_bits;
        let ones = counts.iter().filter(|&&c| c == 1).count() as u32;
        let mut one_state = size - ones;
        let (quarter, rest) = (one_state / 4, one_state % 4);
        let mut slots = [0u32; 4];
        for i in 1..4 {
            slots[i] = slots[i - 1] + quarter + u32::from(rest >= i as u32);
        }
        let mut states = vec![0u16; size as usize];
        let mut symbols = [Symbol::default(); 256];
        let mut at = 0u32;
        for (symbol, &count) in symbols.iter_mut().zip(counts) {
            match count {
                0 => {}
                1 => {
                    *symbol = Symbol {
                        base: one_state as i32 - 1,
                        threshold: size * 2,
                        bits: table_bits,
                    };
                    states[one_state as usize] = (size + one_state) as u16;
                    one_state += 1;
                }
                _ => {
                    let bits = table_bits - ((count - 1).ilog2() + 1);
                    *symbol =
                        Symbol { base: at as i32 - count as i32, threshold: count * 2 << bits, bits };
                    let mut out = at as usize;
                    for (j, slot) in slots.iter_mut().enumerate() {
                        let take = ((at.wrapping_sub(j as u32 + 1) & 3) + count) >> 2;
                        for _ in 0..take {
                            states[out] = (size + *slot) as u16;
                            *slot += 1;
                            out += 1;
                        }
                    }
                    at += count;
                }
            }
        }
        Self { symbols, states }
    }

    /// Bits to emit and the next state.
    fn step(&self, state: u32, byte: u8) -> (u32, u32) {
        let symbol = &self.symbols[usize::from(byte)];
        let bits = symbol.bits + u32::from(state >= symbol.threshold);
        let next = self.states[(symbol.base + (state >> bits) as i32) as usize];
        (bits, next.into())
    }
}

/// A finished block and its cost; `limit` is the cost it has to beat.
pub(super) fn encode(
    data: &[u8],
    counts: &Histogram,
    speed: f32,
    limit: f32,
    space: usize,
) -> Option<(Vec<u8>, f32)> {
    if data.len() < 32 {
        return None;
    }
    let (body, tail) = data.split_at(data.len() - STATES);
    let table_bits = (ilog2_round(body.len() as u32) - 2).clamp(8, 11) as u32;
    let size = 1u32 << table_bits;
    let mut body_counts = *counts;
    for (c, t) in body_counts.iter_mut().zip(&histogram(tail)) {
        *c -= t;
    }
    let (table_counts, used) = normalize(&body_counts, body.len() as u32, size)?;
    if used < 2 {
        return None;
    }
    let overhead = cost::tans(body.len() as i64, used.into(), size.into()) * speed + 5.0;
    let budget = (limit - overhead) as i64;
    if budget < 4 {
        return None;
    }
    let mut out = write_counts(&table_counts, used, table_bits);
    let estimate: i64 = table_counts
        .iter()
        .zip(counts)
        .filter(|(t, _)| **t != 0)
        .map(|(&t, &c)| i64::from(log_cost(t << (13 - table_bits))) * i64::from(c))
        .sum();
    if budget <= out.len() as i64 + (estimate >> 16) {
        return None;
    }

    let table = Table::new(&table_counts, table_bits);
    let initial: [u32; STATES] = std::array::from_fn(|i| u32::from(tail[i]) | size);
    // The last symbol is encoded first; five symbols each go to the backward and forward stream.
    let mut stream_bits = [table_bits * 3, table_bits * 2];
    let mut states = initial;
    let mut position = body.len() % 10;
    for &byte in body.iter().rev() {
        position = if position == 0 { 9 } else { position - 1 };
        let state = &mut states[position % STATES];
        let (bits, next) = table.step(*state, byte);
        stream_bits[position / STATES] += bits;
        *state = next;
    }
    let total = out.len() + stream_bits.iter().map(|b| b.div_ceil(8) as usize).sum::<usize>();
    let cost = total as f32 + overhead;
    if total as i64 >= budget || cost >= limit || total + 8 > space {
        return None;
    }

    let mut streams: [BitWriter; 2] = Default::default();
    for (stream, bits) in streams.iter_mut().zip(stream_bits) {
        stream.put(0, bits.wrapping_neg() & 7);
    }
    states = initial;
    position = body.len() % 10;
    for &byte in body.iter().rev() {
        position = if position == 0 { 9 } else { position - 1 };
        let state = &mut states[position % STATES];
        let (bits, next) = table.step(*state, byte);
        streams[position / STATES].put(*state & ((1 << bits) - 1), bits);
        *state = next;
    }
    let [mut forward, mut backward] = streams;
    for i in [4, 2, 0] {
        forward.put(states[i] - size, table_bits);
    }
    for i in [3, 1] {
        backward.put(states[i] - size, table_bits);
    }
    out.extend(forward.finish().iter().rev());
    out.extend(backward.finish());
    Some((out, cost))
}
