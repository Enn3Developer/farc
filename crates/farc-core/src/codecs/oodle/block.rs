//! Stream framing: blocks of 256 KiB with a header each, made of chunks of up to 128 KiB.

use super::arrays::{self, Flags, Params};
use super::buckets::{Greedy, Lazy, Matcher};
use super::kraken::Arrays;
use super::trie::{MAX_INPUT, Matches, Trie};
use super::{OodleCompressor, cost, kraken, mermaid};

const BLOCK: usize = 0x4_0000;
const CHUNK: usize = 0x2_0000;

const NO_LIMIT: f32 = 1_073_741_824.0;

/// Shorter blocks are stored.
const MIN_BLOCK: usize = 0x80;

/// Shorter chunks are stored.
const MIN_CHUNK: usize = 0x20;

/// A coded chunk without its header.
struct Chunk {
    data: Vec<u8>,
    sub: bool,
    cost: f32,
}

/// Encoders with what they keep between chunks.
enum Encoder<'a> {
    Mermaid { trie: Trie<'a>, history: mermaid::History },
    Kraken1(Greedy),
    Kraken34(Lazy),
    Kraken5 { matcher: Matcher<'a>, history: kraken::History },
}

impl<'a> Encoder<'a> {
    /// The encoder, its parameters, and the id of the decoder.
    fn new(
        compressor: OodleCompressor,
        level: i32,
        data: &'a [u8],
        speed: f32,
    ) -> Option<(Self, Params, u8)> {
        if data.len() > MAX_INPUT {
            return None;
        }
        let (encoder, flags) = match (compressor, level) {
            (OodleCompressor::Mermaid, 6) => {
                (Self::Mermaid { trie: Trie::new(data), history: Default::default() }, 0xdf)
            }
            (OodleCompressor::Kraken, 1) => {
                (Self::Kraken1(Greedy::new(data)), 0xc9)
            }
            (OodleCompressor::Kraken, 3) => {
                (Self::Kraken34(Lazy::new(data, false)), 0xcd)
            }
            (OodleCompressor::Kraken, 4) => {
                (Self::Kraken34(Lazy::new(data, true)), 0xdd)
            }
            (OodleCompressor::Kraken, 5) => {
                (Self::Kraken5 { matcher: Matcher::new(data), history: Default::default() }, 0xdf)
            }
            _ => return None,
        };
        let (scale, decoder) = match compressor {
            OodleCompressor::Mermaid => (0.05, 10),
            _ => (0.01, 6),
        };
        Some((encoder, Params { level, flags: Flags(flags), speed: speed * scale }, decoder))
    }

    /// Matches of the next `len` positions, if the encoder needs them in advance.
    fn matches(&mut self, len: usize) -> Vec<Matches> {
        match self {
            Self::Mermaid { trie, .. } => trie.process(len),
            Self::Kraken5 { matcher, .. } => matcher.process(len),
            _ => Vec::new(),
        }
    }

    /// Encode a chunk. `matches` start at the chunk.
    fn encode(
        &mut self,
        data: &[u8],
        start: usize,
        len: usize,
        matches: &[Matches],
        p: &Params,
    ) -> Option<Chunk> {
        let chunk = match self {
            Self::Mermaid { history, .. } => {
                let mermaid::Chunk { data, sub, cost } =
                    mermaid::encode_chunk(data, start, len, &matches[..len], p, history)?;
                return Some(Chunk { data, sub, cost });
            }
            Self::Kraken1(parser) => {
                parser.parse(data, Arrays::new(data, start, len)?).finish(p, false)
            }
            Self::Kraken34(parser) => {
                parser.parse(data, Arrays::new(data, start, len)?).finish(p, false)
            }
            Self::Kraken5 { history, .. } => {
                kraken::encode_chunk(data, start, len, &matches[..len], p, history)
            }
        };
        chunk.map(|kraken::Chunk { data, sub, cost }| Chunk { data, sub, cost })
    }
}

/// Compress like the original encoder; `None` if the parameters are not supported.
pub(super) fn compress(
    compressor: OodleCompressor,
    level: i32,
    tradeoff: i32,
    data: &[u8],
) -> Option<Vec<u8>> {
    if tradeoff <= 0 {
        return None;
    }
    let (mut encoder, params, decoder) =
        Encoder::new(compressor, level, data, tradeoff as f32 * (1.0 / 256.0))?;
    if data.len() <= tradeoff as usize {
        return Some(match data {
            [] => Vec::new(),
            _ => [&[0xcc, decoder], data].concat(),
        });
    }
    let mut out = Vec::with_capacity(data.len() + data.len() / 0x1000 + 16);
    for start in (0..data.len()).step_by(BLOCK) {
        let end = data.len().min(start + BLOCK);
        let matches = encoder.matches(end - start);
        let block = &data[start..end];
        let header = if start == 0 { 0x8c } else { 0x0c };
        if block.iter().all(|&b| b == block[0]) {
            out.extend_from_slice(&[header, decoder, 7, 0xff, 0xff, block[0]]);
            continue;
        }

        let mut coded = Vec::with_capacity(block.len() + 64);
        let mut cost = NO_LIMIT;
        if block.len() >= MIN_BLOCK {
            cost = 0.0;
            for chunk_start in (start..end).step_by(CHUNK) {
                let len = CHUNK.min(end - chunk_start);
                let encode = || {
                    let matches = matches.get(chunk_start - start..).unwrap_or_default();
                    encoder.encode(data, chunk_start, len, matches, &params)
                };
                cost += write_chunk(&data[chunk_start..][..len], &params, encode, &mut coded);
            }
        }
        if coded.len() < block.len() && cost < raw_cost(block.len(), params.speed) && !coded.is_empty() {
            out.extend_from_slice(&[header, decoder]);
            out.extend_from_slice(&(coded.len() as u32 - 1).to_be_bytes()[1..]);
            out.extend_from_slice(&coded);
        } else {
            out.extend_from_slice(&[header | 0x40, decoder]);
            out.extend_from_slice(block);
        }
    }
    Some(out)
}

fn raw_cost(len: usize, speed: f32) -> f32 {
    cost::memset(len as i64) * speed + len as f32 + 3.0
}

fn push_chunk_header(out: &mut Vec<u8>, sub_type: u32, size: usize) {
    out.extend_from_slice(&((sub_type | 0x10) << 19 | size as u32).to_be_bytes()[1..]);
}

/// Append the cheapest form of a chunk and return its cost.
fn write_chunk(
    chunk: &[u8],
    p: &Params,
    encode: impl FnOnce() -> Option<Chunk>,
    out: &mut Vec<u8>,
) -> f32 {
    let n = chunk.len();
    let raw_cost = raw_cost(n, p.speed);
    let push_raw = |out: &mut Vec<u8>| {
        push_chunk_header(out, 0, n);
        out.extend_from_slice(chunk);
        raw_cost
    };
    if n < MIN_CHUNK {
        return push_raw(out);
    }
    if chunk.iter().all(|&b| b == chunk[0]) {
        out.extend_from_slice(&arrays::header(arrays::Kind::Rle, n, 1));
        out.push(chunk[0]);
        return cost::memset(n as i64) * p.speed + 6.0;
    }
    let coded = encode();
    let coded_cost = coded.as_ref().map_or(NO_LIMIT, |c| c.cost) + 3.0;
    let limit = if raw_cost <= coded_cost { raw_cost } else { coded_cost };
    // Without any matches, as a plain array.
    let array = if p.level > 2 {
        arrays::encode(chunk, p, limit, n * 2).filter(|a| a.data.len() < n)
    } else {
        None
    };
    let array_cost = array.as_ref().map_or(NO_LIMIT, |a| a.cost);
    match (coded, array) {
        (Some(coded), _) if raw_cost > coded_cost && array_cost >= coded_cost => {
            push_chunk_header(out, u32::from(!coded.sub), coded.data.len());
            out.extend_from_slice(&coded.data);
            coded_cost
        }
        (_, Some(array)) if raw_cost > array_cost => {
            out.extend_from_slice(&array.data);
            array_cost
        }
        _ => push_raw(out),
    }
}
