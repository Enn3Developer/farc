//! Decode-time model the encoder trades compressed size against.
//!
//! Every estimate is a linear function of a few counts, evaluated for four reference CPUs and
//! averaged. Results are compared as `f32`, so the order of operations matters.

/// Rows per CPU: constant term, then one factor per argument.
type Model<const N: usize> = [[f32; N]; 4];

const MEMSET: Model<2> = [
    [53.0, 0.171],
    [28.0, 0.125],
    [58.0, 0.256],
    [29.0, 0.083],
];
const OFFS16: Model<2> = [
    [53.0, 0.428],
    [24.0, 0.27],
    [62.0, 0.55],
    [33.0, 0.213],
];
const OFFS24: Model<2> = [
    [33.347, 3.369],
    [56.01, 1.285],
    [133.394, 2.446],
    [67.64, 1.032],
];
const HUFF1: Model<3> = [
    [2219.653, 2.993, 24.622],
    [1880.931, 3.243, 10.96],
    [2889.858, 2.468, 21.296],
    [2029.866, 2.699, 8.459],
];
const HUFF2: Model<3> = [
    [2540.026, 2.087, 20.994],
    [2029.917, 2.436, 10.792],
    [3227.433, 2.501, 18.925],
    [2084.978, 1.875, 8.951],
];
const TANS: Model<4> = [
    [1073.963, 2.963, 77.065, 1.695],
    [642.078, 3.175, 52.016, 1.895],
    [1313.768, 3.951, 78.93, 4.139],
    [705.924, 2.324, 49.328, 1.423],
];
const RLE: Model<2> = [
    [326.121, 0.282],
    [284.97, 0.172],
    [388.669, 0.377],
    [274.27, 0.161],
];
const MERMAID: Model<4> = [
    [200.0, 0.429, 6.977, 49.739],
    [200.0, 0.363, 5.393, 29.655],
    [200.0, 0.538, 8.676, 69.864],
    [200.0, 0.255, 5.364, 30.818],
];
const SUBLIT: Model<2> = [
    [0.0, 0.433],
    [0.0, 0.324],
    [0.0, 0.55],
    [0.0, 0.289],
];
const SCALE: Model<2> = [
    [53.0, 1.05],
    [28.0, 0.595],
    [62.0, 1.179],
    [33.0, 0.567],
];
const OFFSETS: Model<2> = [
    [43.106, 8.891],
    [62.07, 7.186],
    [135.58, 12.846],
    [62.485, 7.566],
];
const SPLIT_OFFSETS: Model<2> = [
    [75.901, 8.183],
    [80.014, 6.598],
    [152.175, 14.464],
    [74.069, 8.403],
];
const LENGTHS: Model<3> = [
    [42.933, 0.478, 21.527],
    [36.646, 0.746, 32.345],
    [115.731, 0.815, 36.682],
    [48.796, 0.453, 20.77],
];
const KRAKEN: Model<4> = [
    [200.0, 0.405, 15.213, 4.017],
    [200.0, 0.419, 19.861, 10.898],
    [200.0, 0.647, 24.886, 9.685],
    [200.0, 0.305, 13.591, 4.394],
];
const KRAKEN_SUBLIT: Model<2> = [
    [0.0, 0.292],
    [0.0, 0.144],
    [0.0, 0.322],
    [0.0, 0.129],
];

fn eval<const N: usize>(model: &Model<N>, args: &[i64]) -> f32 {
    let platform = |row: &[f32; N]| {
        let mut t = args[0] as f32 * row[1] + row[0];
        for (factor, &arg) in row[2..].iter().zip(&args[1..]) {
            t += arg as f32 * factor;
        }
        t
    };
    (platform(&model[0]) + platform(&model[1]) + platform(&model[2]) + platform(&model[3])) * 0.25
}

/// Fill `n` bytes with one value.
pub(super) fn memset(n: i64) -> f32 {
    eval(&MEMSET, &[n])
}

/// Interleave `n` 16-bit offsets from two coded byte arrays.
pub(super) fn offs16_split(n: i64) -> f32 {
    eval(&OFFS16, &[n])
}

/// Decode `n` far offsets.
pub(super) fn far_offsets(n: i64) -> f32 {
    eval(&OFFS24, &[n])
}

/// Huffman block with one group of streams: symbols, used alphabet size.
pub(super) fn huffman1(n: i64, a: i64) -> f32 {
    eval(&HUFF1, &[n, a])
}

/// Huffman block with two groups of streams.
pub(super) fn huffman2(n: i64, a: i64) -> f32 {
    eval(&HUFF2, &[n, a])
}

/// tANS block: symbols, used alphabet size, table size.
pub(super) fn tans(n: i64, a: i64, b: i64) -> f32 {
    eval(&TANS, &[n, a, b])
}

/// Run-length block of `n` output bytes.
pub(super) fn rle(n: i64) -> f32 {
    eval(&RLE, &[n])
}

/// Mermaid token loop: raw length, commands, long commands.
pub(super) fn mermaid_parse(n: i64, a: i64, b: i64) -> f32 {
    eval(&MERMAID, &[n, a, b])
}

/// Add `n` literals to the bytes at the last offset.
pub(super) fn sub_literals(n: i64) -> f32 {
    eval(&SUBLIT, &[n])
}

/// Kraken token loop: raw length, commands, coded lengths.
pub(super) fn kraken_parse(n: i64, a: i64, b: i64) -> f32 {
    eval(&KRAKEN, &[n, a, b])
}

/// Add `n` literals to the bytes at the last offset in Kraken.
pub(super) fn kraken_sub_literals(n: i64) -> f32 {
    eval(&KRAKEN_SUBLIT, &[n])
}

/// Combine `n` offsets from a coded byte and extra bits.
pub(super) fn offsets(n: i64) -> f32 {
    eval(&OFFSETS, &[n])
}

/// Same for the form that allows a common divisor ...
pub(super) fn split_offsets(n: i64) -> f32 {
    eval(&SPLIT_OFFSETS, &[n])
}

/// ... and the time to multiply with it.
pub(super) fn scale_offsets(n: i64) -> f32 {
    eval(&SCALE, &[n])
}

/// Read lengths: coded bytes, and values that do not fit.
pub(super) fn lengths(n: i64, a: i64) -> f32 {
    eval(&LENGTHS, &[n, a])
}
