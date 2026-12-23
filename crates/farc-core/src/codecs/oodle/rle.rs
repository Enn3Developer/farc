//! Run-length blocks: literals from the front, commands from the back.

use super::cost;
use super::histogram::histogram;
use super::huffman;
use super::arrays::{Kind, Params, compact_header, header};

/// Bytes at the end of the input that are never searched for runs.
const TAIL: usize = 0x12;

struct Output {
    literals: Vec<u8>,
    /// In reverse order.
    commands: Vec<u8>,
    capacity: usize,
}

impl Output {
    fn room(&self) -> usize {
        self.capacity.saturating_sub(1 + self.literals.len() + self.commands.len())
    }

    fn put_u16(&mut self, value: u32) {
        self.commands.extend([(value >> 8) as u8, value as u8]);
    }

    /// `count` units of a long literal or fill command starting at `opcode`.
    fn put_long(&mut self, mut count: usize, opcode: u32, min_room: usize) -> Option<()> {
        while count > 0 {
            let n = count.min(0x700);
            if self.room() < min_room {
                return None;
            }
            self.put_u16((n as u32 - 1) + (opcode << 8));
            count -= n;
        }
        Some(())
    }

    /// Up to 30 literals and a fill of up to 30, not both above 15.
    fn put_short(&mut self, literals: usize, fill: usize) {
        let (literals, fill) = (literals as u8, fill as u8);
        if literals >= 16 {
            self.commands.extend([0, (30 - literals) | fill << 4]);
        } else if fill >= 16 {
            let part = fill & 0x1e;
            self.commands.extend([
                part << 3 | (15 - literals),
                fill.wrapping_mul(16).wrapping_sub(part << 3) | 15,
            ]);
        } else {
            self.commands.push(fill << 4 | (15 - literals));
        }
    }

    /// Commands for `count` literals above 63 at a time; returns the rest.
    fn put_long_literals(&mut self, mut count: usize) -> Option<usize> {
        if (0x40..0x4f).contains(&count) {
            self.commands.push(0);
            count -= 15;
        }
        self.put_long(count >> 6, 2, 4)?;
        Some(count & 0x3f)
    }

    fn put_run(&mut self, literals: usize, fill: usize) -> Option<()> {
        let is_short = |fill: usize, literals: usize| {
            literals < 31 && fill < 31 && (fill < 16 || literals < 16)
        };
        if is_short(fill, literals) {
            self.put_short(literals, fill);
            return Some(());
        }
        let literals = self.put_long_literals(literals)?;
        let short_fill = fill & 0x7f;
        if short_fill >= 3 && is_short(short_fill, literals) {
            self.put_short(literals, short_fill);
        } else if short_fill != 0 || literals != 0 {
            self.put_u16((short_fill << 6 | literals) as u32 + 0x1000);
        }
        self.put_long(fill >> 7, 9, 2)
    }
}

/// Next position in `from..end` where a byte occurs three times in a row.
fn find_run(data: &[u8], from: usize, end: usize) -> Option<usize> {
    (from..end).find(|&i| data[i] == data[i + 1] && data[i] == data[i + 2])
}

/// A block of at most `capacity` bytes and its cost.
pub(super) fn encode(data: &[u8], capacity: usize, p: &Params) -> Option<(Vec<u8>, f32)> {
    let n = data.len();
    if n == 0 || capacity <= 4 {
        return None;
    }
    let mut out = Output { literals: Vec::with_capacity(n), commands: Vec::new(), capacity };
    let end = n.saturating_sub(TAIL);
    let (mut start, mut at, mut fill_byte) = (0, 0, 0);
    while let Some(run) = find_run(data, at, end) {
        at = run + data[run..].iter().take_while(|&&b| b == data[run]).count();
        if out.room() < run - start + TAIL {
            return None;
        }
        if data[run] != fill_byte {
            if at - run < 8 {
                continue;
            }
            fill_byte = data[run];
            out.commands.push(1);
            out.literals.push(fill_byte);
        }
        out.literals.extend_from_slice(&data[start..run]);
        out.put_run(run - start, at - run)?;
        start = at;
    }
    let rest = n - start;
    if rest != 0 {
        if rest + 16 > out.room() {
            return None;
        }
        out.literals.extend_from_slice(&data[start..]);
        let rest = out.put_long_literals(rest)?;
        if rest != 0 {
            out.put_u16(rest as u32 + 0x1000);
        }
    }

    let Output { literals, mut commands, .. } = out;
    commands.reverse();
    let raw_cost = (literals.len() + 1) as f32;
    let coded = if p.flags.rle_huffman()
        && literals.len() > 31
        && literals.len() + commands.len() < 0xc001
    {
        encode_literals(&literals, raw_cost, p)
    } else {
        None
    };
    let (mut block, literal_cost) = coded.filter(|c| c.1 < raw_cost).unwrap_or_else(|| {
        let mut block = Vec::with_capacity(1 + literals.len() + commands.len());
        block.push(0);
        block.extend_from_slice(&literals);
        (block, raw_cost)
    });
    let cost = commands.len() as f32 + literal_cost;
    block.extend_from_slice(&commands);
    Some((block, cost::rle(n as i64) * p.speed + 5.0 + cost))
}

fn encode_literals(literals: &[u8], raw_cost: f32, p: &Params) -> Option<(Vec<u8>, f32)> {
    let n = literals.len();
    let counts = histogram(literals);
    if counts.contains(&(n as u32)) {
        let cost = cost::memset(n as i64) * p.speed + 6.0;
        if cost >= raw_cost {
            return None;
        }
        let mut block = header(Kind::Rle, n, 1).to_vec();
        block.push(literals[0]);
        return Some(compact_header(block, cost));
    }
    let settings = huffman::Settings {
        speed: p.speed,
        limit: raw_cost,
        max_time: f32::MAX,
        allow_split: p.flags.huffman_split(),
        separate_runs: p.flags.huffman_runs(),
        optimal: p.level > 5,
        space: n,
    };
    let coded = huffman::encode(literals, &counts, &settings).filter(|b| b.data.len() < n)?;
    let kind = if coded.kind == 4 { Kind::Huffman2 } else { Kind::Huffman };
    let mut block = header(kind, n, coded.data.len()).to_vec();
    block.extend_from_slice(&coded.data);
    Some(compact_header(block, coded.cost))
}
