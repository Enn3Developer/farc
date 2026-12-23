//! Arrays split into parts with statistics of their own.

use super::arrays::{self, Params};
use super::histogram::{Histogram, add, block_cost, histogram, move_gain, move_symbols};

const NO_LIMIT: f32 = 1_073_741_824.0;

/// Shortest part that can pay off.
const MIN_PART: usize = 32;

#[derive(Clone)]
struct Part {
    start: usize,
    len: usize,
    counts: Histogram,
}

impl Part {
    fn range(&self) -> (usize, usize) {
        (self.start, self.len)
    }
}

pub(super) fn encode(
    data: &[u8],
    counts: &Histogram,
    p: &Params,
    limit: f32,
    space: usize,
) -> Option<(Vec<u8>, f32)> {
    let parts = match data.len() {
        0..0x60 => return None,
        0x60..0x600 => split_in_two(data, counts, p)?,
        _ => split_in_many(data, p)?,
    };
    // The result has to fit into the size of the input, too.
    let p = Params { flags: p.flags.without_multi(), ..*p };
    let mut out = vec![parts.len() as u8];
    let mut cost = 6.0;
    for (start, len) in parts {
        let room = data.len() - out.len().min(data.len());
        let (part, part_cost) =
            arrays::encode_compact(&data[start..start + len], &p, NO_LIMIT, room)?;
        out.extend_from_slice(&part);
        cost += part_cost;
    }
    (cost < limit && out.len() <= space).then_some((out, cost))
}

/// Move single symbols over the borders between parts while that makes the result smaller.
fn refine_borders(data: &[u8], parts: &mut [Part]) {
    for k in 1..parts.len() {
        let (head, tail) = parts.split_at_mut(k);
        let (left, right) = (&mut head[k - 1], &mut tail[0]);
        // How much more likely a symbol is in the first part than in the second one.
        let preference = |a: &Part, b: &Part, symbol: usize| {
            i64::from(a.counts[symbol]) * b.len as i64 - i64::from(b.counts[symbol]) * a.len as i64
        };
        let symbol = |at: usize| usize::from(data[at]);
        let grow_right =
            if left.len < 1 { 0 } else { preference(right, left, symbol(right.start - 1)) };
        let grow_left =
            if right.len < 1 { 0 } else { preference(left, right, symbol(right.start)) };
        if grow_right > 0 && grow_right > grow_left {
            loop {
                let s = symbol(right.start - 1);
                right.counts[s] += 1;
                left.counts[s] = left.counts[s].wrapping_sub(1);
                left.len -= 1;
                right.len += 1;
                right.start -= 1;
                if left.len == 0 || preference(right, left, symbol(right.start - 1)) <= 0 {
                    break;
                }
            }
        } else if grow_left > 0 {
            loop {
                let s = symbol(right.start);
                left.counts[s] += 1;
                right.counts[s] = right.counts[s].wrapping_sub(1);
                right.len -= 1;
                left.len += 1;
                right.start += 1;
                if right.len == 0 || preference(left, right, symbol(right.start)) <= 0 {
                    break;
                }
            }
        }
    }
}

fn split_in_two(data: &[u8], counts: &Histogram, p: &Params) -> Option<Vec<(usize, usize)>> {
    let n = data.len();
    let mut best_cost = block_cost(counts, n, p.speed);
    let mut best: Option<[Part; 2]> = None;
    let candidates = ((n + 0x80) >> 8).clamp(1, 8);
    for i in 1..=candidates {
        let split = n * i / (candidates + 1);
        let left = histogram(&data[..split]);
        let right: Histogram = std::array::from_fn(|s| counts[s] - left[s]);
        let left_cost = block_cost(&left, split, p.speed);
        let cost = block_cost(&right, n - split, p.speed) + left_cost + 6.0;
        if cost < best_cost {
            best_cost = cost;
            best = Some([
                Part { start: 0, len: split, counts: left },
                Part { start: split, len: n - split, counts: right },
            ]);
        }
    }
    let mut parts = best?;
    for step in [0x40, 0x10] {
        let [left, right] = &mut parts;
        while right.len >= step * 2 {
            let moved = &data[left.len..left.len + step];
            if move_gain(moved, &left.counts, left.len, &right.counts, right.len) > 0 {
                break;
            }
            left.len += step;
            right.len -= step;
            move_symbols(moved, &mut right.counts, &mut left.counts);
        }
        while left.len >= step * 2 {
            let moved = &data[left.len - step..left.len];
            if move_gain(moved, &right.counts, right.len, &left.counts, left.len) > 0 {
                break;
            }
            left.len -= step;
            right.len += step;
            move_symbols(moved, &mut left.counts, &mut right.counts);
        }
        right.start = left.len;
    }
    refine_borders(data, &mut parts);
    if parts.iter().any(|p| p.len < MIN_PART) {
        return None;
    }
    Some(parts.iter().map(Part::range).collect())
}

/// Which neighbour a part takes symbols from.
#[derive(Clone, Copy, PartialEq)]
enum Side {
    Left,
    Right,
}

impl Side {
    fn neighbour(self, i: usize) -> usize {
        match self {
            Self::Left => i - 1,
            Self::Right => i + 1,
        }
    }
}

#[derive(Clone, Copy)]
struct Move {
    gain: i32,
    part: usize,
    side: Side,
    /// Ranges of the part and its neighbour when the gain was computed.
    expected: [(usize, usize); 2],
}

impl Move {
    fn is_current(&self, parts: &[Part]) -> bool {
        self.expected
            == [parts[self.part].range(), parts[self.side.neighbour(self.part)].range()]
    }
}

/// Max-heap with the original's order among equal gains.
fn sift_down(heap: &mut [Move], mut node: usize) {
    loop {
        let mut child = node * 2 + 1;
        if child >= heap.len() {
            return;
        }
        if child + 1 < heap.len() && heap[child].gain < heap[child + 1].gain {
            child += 1;
        }
        if heap[child].gain < heap[node].gain {
            return;
        }
        heap.swap(node, child);
        node = child;
    }
}

fn sift_up(heap: &mut [Move], mut node: usize) {
    while node > 0 && heap[(node - 1) / 2].gain < heap[node].gain {
        heap.swap(node, (node - 1) / 2);
        node = (node - 1) / 2;
    }
}

fn make_heap(heap: &mut [Move]) {
    for node in (0..heap.len() / 2).rev() {
        sift_down(heap, node);
    }
}

fn pop(heap: &mut Vec<Move>) -> Option<Move> {
    let top = *heap.first()?;
    let mut hole = 0;
    while hole * 2 + 1 < heap.len() {
        let mut child = hole * 2 + 1;
        if child + 1 < heap.len() && heap[child].gain < heap[child + 1].gain {
            child += 1;
        }
        heap[hole] = heap[child];
        hole = child;
    }
    let last = heap.pop()?;
    if hole < heap.len() {
        heap[hole] = last;
        sift_up(heap, hole);
    }
    Some(top)
}

/// Append the move of `step` symbols to part `i` from one side if it helps.
fn push_move(heap: &mut Vec<Move>, data: &[u8], parts: &[Part], i: usize, side: Side, step: usize) {
    if (side == Side::Left && i == 0) || (side == Side::Right && i + 1 == parts.len()) {
        return;
    }
    let (part, other) = (&parts[i], &parts[side.neighbour(i)]);
    if other.len < step * 2 {
        return;
    }
    let at = match side {
        Side::Left => part.start - step,
        Side::Right => part.start + part.len,
    };
    let gain = -move_gain(&data[at..at + step], &part.counts, part.len, &other.counts, other.len);
    if gain > 0 {
        heap.push(Move { gain, part: i, side, expected: [part.range(), other.range()] });
    }
}

fn split_in_many(data: &[u8], p: &Params) -> Option<Vec<(usize, usize)>> {
    let n = data.len();
    let max_parts = if p.level == 9 { 0x3e } else { 1usize << p.level.clamp(3, 5) };
    let count = ((n + 0x100) >> 9).min(max_parts).max(3);
    let mut parts: Vec<Part> = (0..count)
        .map(|i| {
            let start = n / count * i;
            let end = if i + 1 == count { n } else { start + n / count };
            Part { start, len: end - start, counts: histogram(&data[start..end]) }
        })
        .collect();

    for step in [0x40, 0x10] {
        move_borders(data, &mut parts, step);
    }
    refine_borders(data, &mut parts);
    merge_parts(&mut parts, p.speed);

    parts.retain(|part| part.len != 0);
    (parts.len() != 1).then(|| parts.iter().map(Part::range).collect())
}

fn move_borders(data: &[u8], parts: &mut [Part], step: usize) {
    let count = parts.len();
    let mut heap = Vec::with_capacity(count * 3);
    for i in 0..count {
        push_move(&mut heap, data, parts, i, Side::Left, step);
        push_move(&mut heap, data, parts, i, Side::Right, step);
    }
    make_heap(&mut heap);
    let mut moves_left = count * 2;
    while let Some(top) = pop(&mut heap) {
        if !top.is_current(parts) {
            continue;
        }
        let i = top.part;
        let j = top.side.neighbour(i);
        let mut part = parts[i].clone();
        let other = &mut parts[j];
        let at = match top.side {
            Side::Left => {
                part.start -= step;
                part.start
            }
            Side::Right => {
                other.start += step;
                part.start + part.len
            }
        };
        move_symbols(&data[at..at + step], &mut other.counts, &mut part.counts);
        part.len += step;
        other.len -= step;
        parts[i] = part;
        if moves_left == 0 {
            break;
        }
        moves_left -= 1;

        if count * 3 <= heap.len() + 4 {
            for k in (0..heap.len()).rev() {
                if !heap[k].is_current(parts) {
                    heap.swap_remove(k);
                }
            }
            make_heap(&mut heap);
        }
        let old_len = heap.len();
        push_move(&mut heap, data, parts, i, Side::Left, step);
        push_move(&mut heap, data, parts, i, Side::Right, step);
        push_move(&mut heap, data, parts, j, top.side, step);
        for k in old_len..heap.len() {
            sift_up(&mut heap, k);
        }
    }
}

struct Merge {
    gain: f32,
    cost: f32,
    left: usize,
    right: usize,
}

/// Join neighbours as long as that is cheaper; merged parts are left empty.
fn merge_parts(parts: &mut [Part], speed: f32) {
    let mut costs: Vec<f32> = parts
        .iter()
        .map(|p| if p.len == 0 { 0.0 } else { block_cost(&p.counts, p.len, speed) })
        .collect();
    let evaluate = |parts: &[Part], costs: &[f32], left: usize, right: usize| {
        let mut sum = parts[left].counts;
        add(&mut sum, &parts[right].counts);
        let cost = block_cost(&sum, parts[left].len + parts[right].len, speed);
        let gain = (costs[left] + costs[right]) - cost;
        (gain > 0.0).then_some(Merge { gain, cost, left, right })
    };
    let mut merges: Vec<Merge> = Vec::with_capacity(parts.len());
    // Index and gain of the best merge.
    let mut best = (usize::MAX, 0.0f32);
    let push = |merges: &mut Vec<Merge>, best: &mut (usize, f32), merge: Option<Merge>| {
        if let Some(merge) = merge {
            if merge.gain > best.1 {
                *best = (merges.len(), merge.gain);
            }
            merges.push(merge);
        }
    };
    let mut previous = None;
    for i in (0..parts.len()).filter(|&i| parts[i].len != 0) {
        if let Some(previous) = previous {
            push(&mut merges, &mut best, evaluate(parts, &costs, previous, i));
        }
        previous = Some(i);
    }
    while best.0 < merges.len() {
        let Merge { cost, left, right, .. } = merges.swap_remove(best.0);
        let removed = parts[right].clone();
        add(&mut parts[left].counts, &removed.counts);
        parts[left].len += removed.len;
        parts[right].len = 0;
        costs[left] = cost;
        costs[right] = 0.0;
        best = (usize::MAX, 0.0);
        for k in (0..merges.len()).rev() {
            if merges[k].right == left || merges[k].left == right {
                merges.swap_remove(k);
                if best.0 == merges.len() {
                    best.0 = k;
                }
            } else if merges[k].gain > best.1 {
                best = (k, merges[k].gain);
            }
        }
        if let Some(i) = (0..left).rev().find(|&i| parts[i].len != 0) {
            push(&mut merges, &mut best, evaluate(parts, &costs, i, left));
        }
        if let Some(i) = (right + 1..parts.len()).find(|&i| parts[i].len != 0) {
            push(&mut merges, &mut best, evaluate(parts, &costs, left, i));
        }
    }
}
