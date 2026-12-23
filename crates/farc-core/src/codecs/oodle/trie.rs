//! Match finder of the optimal parsers: a suffix trie that yields up to four matches per
//! position, longest first with falling offsets.

#[derive(Clone, Copy, Default, Debug, PartialEq)]
pub(super) struct Match {
    pub len: i32,
    pub offset: u32,
}

/// Matches at one position; a length of 0 ends the list.
pub(super) type Matches = [Match; 4];

/// Largest input the trie is used for without a preceding dictionary search.
pub(super) const MAX_INPUT: usize = 0x100_0000;

/// Ancestors that are visited for each position.
const MAX_WALK: usize = 17;

/// Positions count from 1. A child is a node index, or the negated position of a leaf; 0 is none.
#[derive(Clone, Default)]
struct Node {
    /// Most recent position that passed through here.
    pos: i32,
    parent: u32,
    suffix_link: u32,
    depth: i32,
    /// The children, or an index into `medium` / `large` in the first one.
    children: [i32; 3],
    count: u16,
    keys: [u8; 3],
}

const MEDIUM: usize = 16;

#[derive(Clone)]
struct Medium {
    keys: [u8; MEDIUM],
    children: [i32; MEDIUM],
}

#[derive(Clone, Copy)]
enum Slot {
    Root(usize),
    Small(u32, usize),
    Medium(usize, usize),
    Large(usize, u8),
}

enum Step {
    /// First occurrence of this prefix.
    Nothing,
    /// The rest of the input matches the one at this position.
    End(i32),
    /// Matches down to an existing node.
    Node(u32),
    /// Matches part of the way to `child`, which needs a new node in between.
    Split { depth: i32, other: i32, child: i32, parent: u32 },
}

pub(super) struct Trie<'a> {
    data: &'a [u8],
    roots: Vec<i32>,
    nodes: Vec<Node>,
    medium: Vec<Medium>,
    large: Vec<[i32; 256]>,
    /// Bytes that select a root.
    root_len: i32,
    pos: i32,
    /// Depth reached at the previous position.
    previous_depth: i32,
    /// Node to continue from, if known.
    next: u32,
    /// Node whose suffix link is still to be found.
    pending: u32,
    /// Offset of the match that extends to the end of the input.
    end_offset: i32,
}

impl<'a> Trie<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let root_len = if data.len() > 0x80_0000 { 3 } else { 2 };
        Self {
            data,
            roots: vec![0; 1 << (root_len * 8)],
            nodes: Vec::with_capacity(data.len() / 2 + 1),
            medium: Vec::new(),
            large: Vec::new(),
            root_len,
            pos: 1,
            previous_depth: 0,
            next: 0,
            pending: 0,
            end_offset: 0,
        }
    }

    fn byte(&self, pos: i32, depth: i32) -> u8 {
        self.data[(pos + depth - 1) as usize]
    }

    /// Matches of the next `len` positions.
    pub fn process(&mut self, len: usize) -> Vec<Matches> {
        let mut out = vec![Matches::default(); len];
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }
        let end = self.data.len() as i32 + 1;
        let start = self.pos;
        let stop = (start + len as i32).min(end - 4);
        while self.pos < stop {
            let entry = &mut out[(self.pos - start) as usize];
            if self.end_offset == 0 {
                self.advance(entry);
            }
            if self.end_offset != 0 {
                entry[0] = Match { len: end - self.pos, offset: self.end_offset as u32 };
            }
            self.pos += 1;
        }
        self.pos = (start + len as i32).min(end);
        out
    }

    fn child(&self, slot: Slot) -> i32 {
        match slot {
            Slot::Root(key) => self.roots[key],
            Slot::Small(node, i) => self.nodes[node as usize].children[i],
            Slot::Medium(table, i) => self.medium[table].children[i],
            Slot::Large(table, key) => self.large[table][usize::from(key)],
        }
    }

    fn set_child(&mut self, slot: Slot, child: i32) {
        match slot {
            Slot::Root(key) => self.roots[key] = child,
            Slot::Small(node, i) => self.nodes[node as usize].children[i] = child,
            Slot::Medium(table, i) => self.medium[table].children[i] = child,
            Slot::Large(table, key) => self.large[table][usize::from(key)] = child,
        }
    }

    fn find_child(&self, node: u32, key: u8) -> Option<Slot> {
        let n = &self.nodes[node as usize];
        let count = usize::from(n.count);
        let table = n.children[0] as usize;
        if count <= 3 {
            n.keys[..count].iter().position(|&k| k == key).map(|i| Slot::Small(node, i))
        } else if count <= MEDIUM {
            let keys = &self.medium[table].keys;
            keys[..count].iter().position(|&k| k == key).map(|i| Slot::Medium(table, i))
        } else {
            (self.large[table][usize::from(key)] != 0).then_some(Slot::Large(table, key))
        }
    }

    fn add_child(&mut self, node: u32, key: u8, child: i32) {
        let n = &mut self.nodes[node as usize];
        let count = usize::from(n.count);
        n.count += 1;
        if count < 3 {
            n.keys[count] = key;
            n.children[count] = child;
            return;
        }
        if count == 3 {
            let mut table = Medium { keys: [0; MEDIUM], children: [0; MEDIUM] };
            table.keys[..3].copy_from_slice(&n.keys);
            table.children[..3].copy_from_slice(&n.children);
            n.children[0] = self.medium.len() as i32;
            self.medium.push(table);
        }
        let table = n.children[0] as usize;
        if count < MEDIUM {
            self.medium[table].keys[count] = key;
            self.medium[table].children[count] = child;
            return;
        }
        if count == MEDIUM {
            let mut large = [0; 256];
            let medium = &self.medium[table];
            for (&k, &c) in medium.keys.iter().zip(&medium.children) {
                large[usize::from(k)] = c;
            }
            n.children[0] = self.large.len() as i32;
            self.large.push(large);
        }
        let table = n.children[0] as usize;
        self.large[table][usize::from(key)] = child;
    }

    /// Length of the common prefix of two suffixes that is known to be at least `from`.
    fn extend(&self, other: i32, from: i32, limit: i32) -> i32 {
        let (a, b) = ((self.pos - 1) as usize, (other - 1) as usize);
        super::match_len(self.data, a + from as usize, b + from as usize, a + limit as usize)
            as i32
            + from
    }

    fn advance(&mut self, out: &mut Matches) {
        // Depth of the node that the pending suffix link comes from, one symbol less.
        let mut link_depth = match self.pending {
            0 => i32::MAX,
            node => match self.nodes[node as usize].suffix_link {
                0 => 0,
                link => self.nodes[link as usize].depth,
            },
        };
        let (mut linked, mut unlinked) = (0, 0);
        let (depth, other, mut ancestor) =
            match self.descend(&mut link_depth, &mut linked, &mut unlinked) {
                Step::Nothing => {
                    self.previous_depth = 0;
                    self.next = 0;
                    return;
                }
                Step::End(other) => {
                    self.end_offset = self.pos - other;
                    return;
                }
                Step::Node(node) => {
                    self.pending = if unlinked != 0 { unlinked } else { linked };
                    let n = &self.nodes[node as usize];
                    (n.depth, n.pos, node)
                }
                Step::Split { depth, other, child, parent } => {
                    let node = self.nodes.len() as u32;
                    self.nodes.push(Node {
                        pos: self.pos,
                        parent,
                        suffix_link: 0,
                        depth,
                        children: [-self.pos, child, 0],
                        count: 2,
                        keys: [self.byte(self.pos, depth), self.byte(other, depth), 0],
                    });
                    if link_depth < depth {
                        let pending = &mut self.nodes[self.pending as usize];
                        if depth < pending.depth {
                            pending.suffix_link = node;
                        }
                    }
                    self.pending = node;
                    (depth, other, parent)
                }
            };
        self.next = self.nodes[linked as usize].suffix_link;
        self.previous_depth = depth;

        out[0] = Match { len: depth, offset: (self.pos - other) as u32 };
        let mut count = 1;
        for step in 1..=MAX_WALK {
            if ancestor == 0 {
                break;
            }
            let node = &mut self.nodes[ancestor as usize];
            let offset = (self.pos - node.pos) as u32;
            if count < out.len() && offset < out[count - 1].offset {
                if node.depth < 3 {
                    break;
                }
                out[count] = Match { len: node.depth, offset };
                count += 1;
            }
            if step == MAX_WALK {
                break;
            }
            node.pos = self.pos;
            ancestor = node.parent;
        }
    }

    fn descend(&mut self, link_depth: &mut i32, linked: &mut u32, unlinked: &mut u32) -> Step {
        let remaining = self.data.len() as i32 + 1 - self.pos;
        // This much is known to match from the previous position.
        let known = (self.previous_depth - 1).max(0);
        let mut node = self.next;
        let mut parent = 0;
        let mut slot = None;
        if node == 0 {
            let at = (self.pos - 1) as usize;
            let mut key = usize::from(self.data[at]) | usize::from(self.data[at + 1]) << 8;
            if self.root_len == 3 {
                key |= usize::from(self.data[at + 2]) << 16;
            }
            if self.roots[key] == 0 {
                self.roots[key] = -self.pos;
                return Step::Nothing;
            }
            slot = Some((Slot::Root(key), self.root_len));
        }
        loop {
            if let Some((slot, min_depth)) = slot {
                let child = self.child(slot);
                let from = known.max(min_depth);
                let (other, limit) = if child < 0 {
                    (-child, i32::MAX)
                } else {
                    let n = &self.nodes[child as usize];
                    (n.pos, n.depth)
                };
                if from < limit {
                    let depth = self.extend(other, from, limit.min(remaining));
                    if depth < limit {
                        if depth == remaining {
                            return Step::End(other);
                        }
                        let new = self.nodes.len() as i32;
                        self.set_child(slot, new);
                        if child > 0 {
                            self.nodes[child as usize].parent = new as u32;
                        }
                        return Step::Split { depth, other, child, parent };
                    }
                }
                node = child as u32;
            }

            let depth = self.nodes[node as usize].depth;
            if *link_depth < depth {
                let pending = &mut self.nodes[self.pending as usize];
                if depth < pending.depth {
                    pending.suffix_link = node;
                    *link_depth = depth;
                } else {
                    *link_depth = i32::MAX;
                }
            }
            if remaining <= depth {
                return Step::End(self.nodes[node as usize].pos);
            }
            if self.nodes[node as usize].suffix_link == 0 {
                *unlinked = node;
            } else {
                *linked = node;
            }
            let key = self.byte(self.pos, depth);
            match self.find_child(node, key) {
                None => {
                    self.add_child(node, key, -self.pos);
                    return Step::Node(node);
                }
                Some(found) => slot = Some((found, depth + 1)),
            }
            parent = node;
        }
    }
}
