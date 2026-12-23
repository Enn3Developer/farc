//! The original encoder's sort. Its order of equal counts decides which of two symbols gets the
//! shorter Huffman code, so it has to be reproduced including its instability.

use super::huffman::Entry;

pub(super) fn sort_by_count(entries: &mut [Entry]) {
    if entries.len() > 32 {
        // The original uses a radix sort here.
        entries.sort_by_key(|e| e.key);
        return;
    }
    // A quick sort that turns to heap sort when its stack runs full.
    let mut stack_limit = 0;
    let mut n = entries.len();
    while n != 0 {
        n = (n >> 2) + (n >> 1);
        stack_limit += 1;
    }
    let mut stack: Vec<(usize, usize)> = Vec::with_capacity(stack_limit);
    let (mut lo, mut len) = (0, entries.len());
    loop {
        let e = &mut entries[lo..lo + len];
        if let Some((left, right)) = sort_step(e, stack.len() == stack_limit) {
            let left_part = (lo, left);
            let right_part = (lo + len - right, right);
            let (small, large) =
                if left > right { (right_part, left_part) } else { (left_part, right_part) };
            stack.push(small);
            (lo, len) = large;
        } else if let Some(next) = stack.pop() {
            (lo, len) = next;
        } else {
            return;
        }
    }
}

/// Sort `e`, or partition it and return the sizes of the parts at its start and end.
fn sort_step(e: &mut [Entry], heap: bool) -> Option<(usize, usize)> {
    let n = e.len();
    if n < 2 {
        return None;
    }
    let last = n - 1;
    if n == 2 {
        if e[1].key < e[0].key {
            e.swap(0, 1);
        }
        return None;
    }
    let mid = n / 2;
    let (first_key, mid_key, last_key) = (e[0].key, e[mid].key, e[last].key);
    if mid_key < first_key {
        if mid_key < last_key {
            e.swap(0, mid);
            if first_key >= last_key {
                e.swap(mid, last);
            }
        } else {
            e.swap(0, last);
        }
    } else if last_key < mid_key {
        if first_key < last_key {
            e.swap(mid, last);
        } else {
            e.swap(0, mid);
            e.swap(0, last);
        }
    }
    if n == 3 {
        return None;
    }
    if n == 4 {
        let key = e[1].key;
        if e[2].key < key {
            e.swap(1, 2);
            if e[3].key <= key {
                e.swap(2, 3);
            }
        } else if key < e[0].key {
            e.swap(0, 1);
        }
        return None;
    }
    if heap {
        heap_sort(e);
        return None;
    }

    e.swap(0, mid);
    let pivot = e[0].key;
    let (mut left, mut right) = (0, last);
    loop {
        right -= 1;
        while pivot < e[right].key {
            right -= 1;
        }
        if right <= left {
            break;
        }
        let mut next = left + 1;
        while e[next].key < pivot {
            left = next;
            next += 1;
        }
        if right <= next {
            break;
        }
        e.swap(next, right);
        left = next;
    }
    e.swap(0, left);
    // Entries equal to the pivot around it need no further sorting.
    let mut right_start = left + 1;
    while right_start < last && e[right_start].key <= pivot {
        right_start += 1;
    }
    let mut left_len = left;
    while left_len > 1 && pivot <= e[left_len - 1].key {
        left_len -= 1;
    }
    Some((left_len, n - right_start))
}

fn heap_sort(e: &mut [Entry]) {
    let sift = |e: &mut [Entry], mut node: usize| {
        loop {
            let mut child = node * 2 + 1;
            if child >= e.len() {
                return;
            }
            if child + 1 < e.len() && e[child].key < e[child + 1].key {
                child += 1;
            }
            if e[node].key >= e[child].key {
                return;
            }
            e.swap(node, child);
            node = child;
        }
    };
    for node in (0..e.len() / 2).rev() {
        sift(e, node);
    }
    for end in (1..e.len()).rev() {
        e.swap(0, end);
        sift(&mut e[..end], 0);
    }
}
