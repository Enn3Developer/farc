//! Byte histograms and the cost estimates derived from them.

use std::sync::LazyLock;

use super::cost;

pub(super) type Histogram = [u32; 256];

/// `-log2(i / 8192)` in 1/8192 bit; probability 0 costs a little more than the smallest one.
static LOG_COST: LazyLock<Vec<i32>> = LazyLock::new(|| {
    let mut table: Vec<i32> =
        (0..=8192u32).map(|i| ((13.0 - f64::from(i.max(1)).log2()) * 8192.0).round() as i32).collect();
    table[0] = 116_496;
    table
});

/// `log2(1 + i / 64)` in 1/8192 bit.
static LOG_MANTISSA: LazyLock<[u32; 65]> = LazyLock::new(|| {
    std::array::from_fn(|i| ((1.0 + i as f64 / 64.0).log2() * 8192.0).round() as u32)
});

/// `32 - log2(i)` in 1/8192 bit.
static LOG_SMALL: LazyLock<[i32; 32]> = LazyLock::new(|| {
    std::array::from_fn(|i| match i {
        0 => 9_999_999,
        _ => ((32.0 - (i as f64).log2()) * 8192.0).round() as i32,
    })
});

pub(super) fn log_cost(probability: u32) -> i32 {
    LOG_COST[probability as usize]
}

pub(super) fn histogram(data: &[u8]) -> Histogram {
    let mut parts = [[0u32; 256]; 4];
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        for (part, &b) in parts.iter_mut().zip(c) {
            part[usize::from(b)] += 1;
        }
    }
    for &b in chunks.remainder() {
        parts[0][usize::from(b)] += 1;
    }
    let [mut sum, rest @ ..] = parts;
    for part in &rest {
        add(&mut sum, part);
    }
    sum
}

pub(super) fn add(to: &mut Histogram, other: &Histogram) {
    for (a, b) in to.iter_mut().zip(other) {
        *a += b;
    }
}

/// `32 - log2(value)` in 1/8192 bit, interpolated.
fn log2_inverse(value: u32) -> i32 {
    if value < 32 {
        return LOG_SMALL[value as usize];
    }
    let shift = 32 - value.ilog2();
    let normalized = value << (shift & 31);
    let index = (normalized >> 26) as usize;
    let (low, high) = (LOG_MANTISSA[index], LOG_MANTISSA[index + 1]);
    let fraction = (u64::from(high - low) * u64::from(normalized << 6) + 0x9fff_ffff) >> 32;
    shift as i32 * 8192 - fraction as i32 - low as i32
}

/// Cost of every symbol in 1/32 bit under adaptive statistics, plus `extra`. Falls back to a flat
/// 8 bits if the average exceeds `limit`.
pub(super) fn symbol_costs(counts: &[u32], costs: &mut [i32], extra: i32, limit: u32) {
    let symbols = counts.len() as u32;
    let total = counts.iter().sum::<u32>() * 4 + symbols;
    let base = log2_inverse(total);
    let mut sum = 0i32;
    for (cost, &count) in costs.iter_mut().zip(counts) {
        let weight = count * 4 + 1;
        let bits = ((log2_inverse(weight) - base) * 32) >> 13;
        sum = sum.wrapping_add(bits.wrapping_mul(weight as i32));
        *cost = bits + extra;
    }
    if (total.wrapping_mul(limit) as i32) < sum {
        costs.fill(extra + 0x100);
    }
}

/// Estimated size in bits of `total` symbols coded with their own histogram.
pub(super) fn entropy_bits(counts: &[u32], total: u32) -> u32 {
    if total < 2 {
        return 0x28;
    }
    let scale = 0x4000_0000 / total;
    let (mut gap, mut used) = (0u32, 0u32);
    let (mut run_bits, mut length_bits, mut data_bits) = (0u32, 0u32, 0u64);
    for &count in counts {
        if count == 0 {
            gap += 1;
            continue;
        }
        used += 1;
        if gap != 0 {
            run_bits += (gap + 1).ilog2() * 2;
            gap = 0;
        }
        length_bits += count.ilog2() * 2 + 1;
        run_bits += 1;
        data_bits +=
            log_cost(count.wrapping_mul(scale) >> 17) as u64 * u64::from(count);
    }
    if used == 1 {
        return 0x30;
    }
    let runs = ((gap + 1).ilog2() * 2 + 1 + run_bits).min(used * 8);
    runs + 0x28 + length_bits + (data_bits >> 13) as u32
}

/// Size plus decode time of `total` symbols with this histogram.
pub(super) fn block_cost(counts: &Histogram, total: usize, speed: f32) -> f32 {
    cost::huffman1(total as i64, 0x80) * speed + entropy_bits(counts, total as u32) as f32 * 0.125
}

/// Change in size (1/256 bit) if `data` was coded with the statistics `to` instead of `from`.
pub(super) fn move_gain(
    data: &[u8],
    to: &Histogram,
    to_total: usize,
    from: &Histogram,
    from_total: usize,
) -> i32 {
    let (to_scale, from_scale) = (0x4000_0000 / to_total as u32, 0x4000_0000 / from_total as u32);
    let bits = |count: u32, scale: u32| (log_cost(count.wrapping_mul(scale) >> 17) >> 5).min(0xb00);
    let delta =
        |s: usize| bits(to[s], to_scale) - bits(from[s], from_scale);
    if data.len() <= 256 {
        return data.iter().map(|&b| delta(usize::from(b))).sum();
    }
    // The original weighs every symbol once here, however often it occurs.
    let present = histogram(data);
    (0..256).filter(|&s| present[s] != 0).map(delta).sum()
}

/// Move the statistics of `data` from one histogram to another.
pub(super) fn move_symbols(data: &[u8], from: &mut Histogram, to: &mut Histogram) {
    for &b in data {
        from[usize::from(b)] = from[usize::from(b)].wrapping_sub(1);
        to[usize::from(b)] += 1;
    }
}
