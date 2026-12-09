//! Dynamic Huffman tree prediction (`PreflateTreePredictor`, decoder side): zlib's bit length
//! construction is replayed on the block's token statistics, then corrected.

use super::consts::{
    d_code, l_code, CODETREE_CODE_COUNT, DIST_CODE_COUNT, LITLENDIST_CODE_COUNT, LITLEN_CODE_COUNT,
    NONLEN_CODE_COUNT, TREE_CODE_ORDER_TABLE,
};
use super::model::PredictionDecoder;
use super::{BlockType, PreflateError, TokenBlock};

const TCT_BITS: u32 = 0;
const TCT_REP: u32 = 1;
const TCT_REPZS: u32 = 2;
const TCT_REPZL: u32 = 3;

/// `nlen (<= 288) + ndist (<= 31)` bit lengths, plus slack for look-ahead reads past the end.
const SYM_LIMIT: usize = 320;
const SYM_BUF: usize = SYM_LIMIT + 160;
const NODES: usize = LITLEN_CODE_COUNT * 2 + 1;

#[derive(Clone, Copy, Default)]
struct FreqIdx {
    freq: u32,
    idx: u32,
}

#[inline]
fn pq_smaller(a: FreqIdx, b: FreqIdx, depth: &[u8; NODES]) -> bool {
    a.freq < b.freq || (a.freq == b.freq && depth[a.idx as usize] <= depth[b.idx as usize])
}

fn pq_downheap(heap: &mut [FreqIdx], index: usize, len: usize, depth: &[u8; NODES]) {
    let mut k = index;
    let v = heap[k];
    let mut j = k * 2 + 1;
    while j < len {
        if j + 1 < len && pq_smaller(heap[j + 1], heap[j], depth) {
            j += 1;
        }
        if pq_smaller(v, heap[j], depth) {
            break;
        }
        heap[k] = heap[j];
        k = j;
        j = k * 2 + 1;
    }
    heap[k] = v;
}

/// zlib-style length-limited Huffman bit lengths; returns `max(min_max_code, last used + 1)`.
fn calc_bit_lengths(
    sym_bit_len: &mut [u8],
    sym_freq: &[u32],
    sym_count: usize,
    max_bits: u32,
    min_max_code: u32,
) -> u32 {
    let mut heap = [FreqIdx::default(); LITLEN_CODE_COUNT];
    let mut nodes = [(0u32, 0u32); NODES]; // (parent, idx)
    let mut node_bit_len = [0u8; NODES];
    let mut node_depth = [0u8; NODES];
    let mut max_code = 0u32;
    let mut len = 0usize;
    let mut node_count = 0usize;
    let mut node_id = sym_count as u32;
    for (i, &f) in sym_freq.iter().enumerate().take(sym_count) {
        if f != 0 {
            max_code = i as u32;
            heap[len] = FreqIdx { freq: f, idx: max_code };
            len += 1;
        }
    }
    if len < 2 {
        sym_bit_len[..sym_count].fill(0);
        sym_bit_len[max_code as usize] = 1;
        let other = if max_code < 2 {
            max_code += 1;
            max_code
        } else {
            0
        };
        sym_bit_len[other as usize] = 1;
        return min_max_code.max(max_code + 1);
    }

    for n in (1..=(len - 1) / 2 + 1).rev() {
        pq_downheap(&mut heap, n - 1, len, &node_depth);
    }
    while len > 1 {
        let least1 = heap[0];
        len -= 1;
        heap[0] = heap[len];
        pq_downheap(&mut heap, 0, len, &node_depth);
        let least2 = heap[0];
        heap[0] = FreqIdx { freq: least1.freq.wrapping_add(least2.freq), idx: node_id };
        nodes[node_count] = (node_id, least1.idx);
        nodes[node_count + 1] = (node_id, least2.idx);
        node_count += 2;
        node_depth[node_id as usize] =
            node_depth[least1.idx as usize].max(node_depth[least2.idx as usize]).wrapping_add(1);
        pq_downheap(&mut heap, 0, len, &node_depth);
        node_id += 1;
    }

    let mut overflow = 0u32;
    let mut bl_count = [0u32; 16];
    let org_node_count = node_count;
    while node_count > 0 {
        node_count -= 1;
        let (parent, idx) = nodes[node_count];
        let mut new_len = node_bit_len[parent as usize] as u32 + 1;
        if new_len > max_bits {
            new_len = max_bits;
            overflow += 1;
        }
        node_bit_len[idx as usize] = new_len as u8;
        if (idx as usize) < sym_count {
            bl_count[new_len as usize] += 1;
        }
    }

    if overflow > 0 {
        // Overflowing nodes come in sibling pairs, so `overflow` is even.
        loop {
            let mut bits = max_bits as usize - 1;
            while bl_count[bits] == 0 {
                if bits == 0 {
                    break;
                }
                bits -= 1;
            }
            bl_count[bits] = bl_count[bits].wrapping_sub(1);
            bl_count[bits + 1] = bl_count[bits + 1].wrapping_add(2);
            bl_count[max_bits as usize] = bl_count[max_bits as usize].wrapping_sub(1);
            overflow = overflow.saturating_sub(2);
            if overflow == 0 {
                break;
            }
        }
        let mut bits = max_bits as usize;
        node_count = org_node_count;
        while node_count > 0 {
            node_count -= 1;
            let idx = nodes[node_count].1 as usize;
            if idx >= sym_count {
                continue;
            }
            while bl_count[bits] == 0 && bits > 0 {
                bits -= 1;
            }
            node_bit_len[idx] = bits as u8;
            bl_count[bits] = bl_count[bits].wrapping_sub(1);
        }
    }
    sym_bit_len[..sym_count].copy_from_slice(&node_bit_len[..sym_count]);
    min_max_code.max(max_code + 1)
}

/// `predictCodeType`: `sym[at..]` are the remaining `sym_count` lengths of the current tree.
fn predict_code_type(sym: &[u8; SYM_BUF], at: usize, sym_count: u32, first: bool) -> u32 {
    let code = sym[at];
    if code == 0 {
        let mut curlen = 1u32;
        let max_cur_len = sym_count.min(11);
        while curlen < max_cur_len && sym[at + curlen as usize] == 0 {
            curlen += 1;
        }
        if curlen >= 11 {
            return TCT_REPZL;
        }
        if curlen >= 3 {
            return TCT_REPZS;
        }
        return TCT_BITS;
    }
    if !first && code == sym[at - 1] {
        let mut curlen = 1u32;
        let max_cur_len = sym_count.min(3);
        while curlen < max_cur_len && sym[at + curlen as usize] == code {
            curlen += 1;
        }
        if curlen >= 3 {
            return TCT_REP;
        }
    }
    TCT_BITS
}

/// `predictCodeData`.
fn predict_code_data(sym: &[u8; SYM_BUF], at: usize, kind: u32, sym_count: u32) -> u32 {
    let code = sym[at];
    match kind {
        TCT_REP => {
            let mut curlen = 3u32;
            let max_cur_len = sym_count.min(6);
            while curlen < max_cur_len && sym[at + curlen as usize] == code {
                curlen += 1;
            }
            curlen
        }
        TCT_REPZS | TCT_REPZL => {
            let (mut curlen, cap) = if kind == TCT_REPZS { (3u32, 10u32) } else { (11, 138) };
            let max_cur_len = sym_count.min(cap);
            while curlen < max_cur_len && sym[at + curlen as usize] == 0 {
                curlen += 1;
            }
            curlen
        }
        _ => code as u32,
    }
}

pub(super) struct TreePredictor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> TreePredictor<'a> {
    pub fn new(data: &'a [u8], offset: usize) -> Self {
        Self { data, pos: offset }
    }

    /// `reconstructLDTrees`: returns the number of tree codes written, or an error.
    fn reconstruct_ld_trees(
        c: &mut PredictionDecoder,
        frequencies: &mut [u32; CODETREE_CODE_COUNT],
        target: &mut [u8; LITLENDIST_CODE_COUNT],
        sym: &[u8; SYM_BUF],
        sym_l_count: u32,
        sym_d_count: u32,
    ) -> Result<usize, PreflateError> {
        let fail = Err(PreflateError("tree prediction failed"));
        *frequencies = [0; CODETREE_CODE_COUNT];
        let mut at = 0usize;
        let mut osize = 0usize;
        let mut count1 = sym_l_count;
        let mut count2 = sym_d_count;
        let mut first = true;
        while count1 + count2 > 0 {
            let mut kind = predict_code_type(sym, at, count1, first);
            let new_kind = c.m.derived_ld_type_replacement[kind as usize].decode(&mut c.d);
            if new_kind <= TCT_REPZL {
                kind = new_kind;
            }
            let predicted = predict_code_data(sym, at, kind, count1) as u8;
            first = false;
            let data = if kind != TCT_BITS {
                const MIN_VAL: [u32; 4] = [0, 3, 3, 11];
                const LEN_VAL: [u32; 4] = [0, 3, 7, 127];
                let k = kind as usize;
                c.m.ld_repeat_count_correction.decode(&mut c.d, predicted as u32, MIN_VAL[k], MIN_VAL[k] + LEN_VAL[k])
                    as u8
            } else {
                c.m.ld_bitlength_correction.decode(&mut c.d, predicted as u32, 0, 15) as u8
            };
            let l;
            if kind != TCT_BITS {
                frequencies[(kind + 15) as usize] += 1;
                l = data as u32;
                if osize + 2 > target.len() {
                    return fail;
                }
                target[osize] = (kind + 15) as u8;
                target[osize + 1] = data;
                osize += 2;
            } else {
                if data as usize >= CODETREE_CODE_COUNT || osize >= target.len() {
                    return fail;
                }
                frequencies[data as usize] += 1;
                l = 1;
                target[osize] = data;
                osize += 1;
            }
            at += l as usize;
            if count1 > l {
                count1 -= l;
            } else {
                count1 += count2;
                count2 = 0;
                first = true;
                if count1 >= l {
                    count1 -= l;
                } else {
                    return fail;
                }
            }
            if at >= SYM_LIMIT {
                return fail;
            }
        }
        Ok(osize)
    }

    /// `decodeBlock`: fills `nlen`, `ndist`, `ncode` and `treecodes` of a dynamic block.
    pub fn decode_block(&mut self, block: &mut TokenBlock, c: &mut PredictionDecoder) -> Result<(), PreflateError> {
        if block.kind != BlockType::DynamicHuff {
            // preflate does not advance its tree-predictor input for stored/static blocks;
            // the encoder had the same behaviour, so the statistics must match it.
            return Ok(());
        }
        let mut lcodes = [0u32; LITLEN_CODE_COUNT];
        let mut dcodes = [0u32; DIST_CODE_COUNT];
        for &t in &block.tokens {
            if t.len() == 1 {
                let b = self.data.get(self.pos).copied().unwrap_or(0);
                lcodes[b as usize] += 1;
                self.pos += 1;
            } else {
                lcodes[(NONLEN_CODE_COUNT + l_code(t.len())) as usize] += 1;
                dcodes[d_code(t.dist()) as usize] += 1;
                self.pos += t.len() as usize;
            }
        }
        lcodes[256] = 1;

        let mut bit_lengths = [0u8; SYM_BUF];
        let mut nlen = calc_bit_lengths(&mut bit_lengths, &lcodes, LITLEN_CODE_COUNT, 15, NONLEN_CODE_COUNT);
        if c.m.l_count_misprediction.decode(&mut c.d) != 0 {
            nlen = c.value(5).wrapping_add(NONLEN_CODE_COUNT);
            if nlen > 288 {
                return Err(PreflateError("tree prediction failed"));
            }
        }
        block.nlen = nlen as u16;
        let mut ndist =
            calc_bit_lengths(&mut bit_lengths[nlen as usize..], &dcodes, DIST_CODE_COUNT, 15, 0);
        if c.m.d_count_misprediction.decode(&mut c.d) != 0 {
            ndist = c.value(5);
            if ndist > 31 {
                return Err(PreflateError("tree prediction failed"));
            }
        }
        block.ndist = ndist as u16;

        let mut bl_freqs = [0u32; CODETREE_CODE_COUNT];
        let mut compressed = [0u8; LITLENDIST_CODE_COUNT];
        let target_size =
            Self::reconstruct_ld_trees(c, &mut bl_freqs, &mut compressed, &bit_lengths, nlen, ndist)?;

        let mut simple = [0u8; CODETREE_CODE_COUNT];
        calc_bit_lengths(&mut simple, &bl_freqs, CODETREE_CODE_COUNT, 7, 0);
        let mut ncode = CODETREE_CODE_COUNT;
        while ncode > 4 && simple[TREE_CODE_ORDER_TABLE[ncode - 1] as usize] == 0 {
            ncode -= 1;
        }
        if c.m.tc_count_misprediction.decode(&mut c.d) != 0 {
            ncode = c.value(4) as usize + 4;
            if ncode > CODETREE_CODE_COUNT {
                return Err(PreflateError("tree prediction failed"));
            }
        }
        block.ncode = ncode as u16;
        block.treecodes.clear();
        block.treecodes.reserve(ncode + target_size);
        for &order in &TREE_CODE_ORDER_TABLE[..ncode] {
            let predicted = simple[order as usize] as u32;
            block.treecodes.push(c.m.tc_bitlength_correction.decode(&mut c.d, predicted, 0, 7) as u8);
        }
        block.treecodes.extend_from_slice(&compressed[..target_size]);
        Ok(())
    }
}
