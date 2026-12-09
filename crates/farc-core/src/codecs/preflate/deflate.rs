//! Deflate block writer (`PreflateBlockReencoder` + `HuffmanEncoder`).

use super::bits::{bit_reverse, BitWriter};
use super::consts::{
    d_code, l_code, CODETREE_CODE_COUNT, DIST_BASE_TABLE, DIST_CODE_COUNT, DIST_EXTRA_TABLE,
    LENGTH_BASE_TABLE, LENGTH_EXTRA_TABLE, LITERAL_COUNT, LITLENDIST_CODE_COUNT, LITLEN_CODE_COUNT,
    MIN_MATCH, NONLEN_CODE_COUNT, TREE_CODE_ORDER_TABLE,
};
use super::{BlockType, PackedToken, PreflateError, TokenBlock};

const MAX_BL: usize = 25;

/// Canonical Huffman code table: `(code << 5) | length` per symbol.
pub(super) struct HuffmanEncoder {
    lookup: Vec<u32>,
}

impl HuffmanEncoder {
    /// `disableZeroBitSymbols` is always true in preflate's reencoder.
    pub fn new(lengths: &[u8]) -> Option<Self> {
        let count = lengths.len();
        if !(1..1024).contains(&count) {
            return None;
        }
        let mut bl_count = [0u32; MAX_BL + 2];
        for &l in lengths {
            let l = l.wrapping_add(1) as usize;
            if l > MAX_BL + 1 {
                return None;
            }
            bl_count[l] += 1;
        }
        let min_length = (1..=MAX_BL + 1).find(|&i| bl_count[i] != 0).unwrap_or(MAX_BL + 2);
        let max_length = (min_length..=MAX_BL + 1).rev().find(|&i| bl_count[i] != 0).unwrap_or(0);
        if min_length > max_length {
            return None;
        }
        bl_count[0] = 0;
        bl_count[1] = 0;
        let mut next_code = [0u32; MAX_BL + 2];
        let mut code = 0u32;
        for i in min_length..=max_length {
            code = (code + bl_count[i - 1]) << 1;
            next_code[i] = code;
        }
        let single = min_length == max_length && bl_count[max_length] == 1;
        if !single && next_code[max_length] + bl_count[max_length] != 1u32 << (max_length - 1) {
            return None;
        }
        let mut lookup = vec![0u32; count];
        for (i, &l) in lengths.iter().enumerate() {
            let l = l.wrapping_add(1) as usize;
            if l < 2 {
                continue;
            }
            let k = (l - 1) as u32;
            let c = bit_reverse(next_code[l], k);
            next_code[l] += 1;
            lookup[i] = (c << 5) | k;
        }
        Some(Self { lookup })
    }

    #[inline]
    fn encode(&self, w: &mut BitWriter, symbol: u32) -> Result<(), PreflateError> {
        match self.lookup.get(symbol as usize) {
            Some(&v) => {
                w.put(v >> 5, v & 0x1f);
                Ok(())
            }
            None => Err(PreflateError("symbol outside Huffman table")),
        }
    }
}

/// The fixed deflate trees.
fn static_encoders() -> &'static (HuffmanEncoder, HuffmanEncoder) {
    static TREES: std::sync::OnceLock<(HuffmanEncoder, HuffmanEncoder)> = std::sync::OnceLock::new();
    TREES.get_or_init(|| {
        let mut l = [0u8; 288];
        l[..144].fill(8);
        l[144..256].fill(9);
        l[256..280].fill(7);
        l[280..].fill(8);
        let d = [5u8; 32];
        (HuffmanEncoder::new(&l).unwrap(), HuffmanEncoder::new(&d).unwrap())
    })
}

pub(super) struct BlockWriter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BlockWriter<'a> {
    pub fn new(data: &'a [u8], offset: usize) -> Self {
        Self { data, pos: offset }
    }

    pub fn write_block(&mut self, w: &mut BitWriter, block: &TokenBlock, last: bool) -> Result<(), PreflateError> {
        w.put(last as u32, 1);
        match block.kind {
            BlockType::DynamicHuff => {
                w.put(2, 2);
                w.put((block.nlen as u32).wrapping_sub(NONLEN_CODE_COUNT), 5);
                w.put((block.ndist as u32).wrapping_sub(1), 5);
                w.put((block.ncode as u32).wrapping_sub(4), 4);
                let (lit, dist) = Self::dynamic_tables(w, block)?;
                self.write_tokens(w, &block.tokens, &lit, &dist)
            }
            BlockType::StaticHuff => {
                w.put(1, 2);
                let (lit, dist) = static_encoders();
                self.write_tokens(w, &block.tokens, lit, dist)
            }
            BlockType::Stored => {
                w.put(0, 2);
                w.put(block.padding_bits as u32, block.padding_bit_count as u32);
                w.fill_byte();
                let len = block.uncompressed_len;
                w.put(len, 16);
                w.put(!len, 16);
                let end = self.pos + len as usize;
                let Some(bytes) = self.data.get(self.pos..end) else {
                    return Err(PreflateError("stored block exceeds data"));
                };
                w.put_bytes(bytes);
                self.pos = end;
                Ok(())
            }
        }
    }

    fn dynamic_tables(
        w: &mut BitWriter,
        block: &TokenBlock,
    ) -> Result<(HuffmanEncoder, HuffmanEncoder), PreflateError> {
        let ncode = block.ncode as usize;
        let nlen = block.nlen as usize;
        let ndist = block.ndist as usize;
        if !(4..=CODETREE_CODE_COUNT).contains(&ncode)
            || block.treecodes.len() < ncode
            || !(NONLEN_CODE_COUNT as usize..=LITLEN_CODE_COUNT).contains(&nlen)
            || !(1..=DIST_CODE_COUNT).contains(&ndist)
        {
            return Err(PreflateError("tree size out of range"));
        }
        let bad = || PreflateError("bad literal/distance tree");
        let mut tc_lengths = [0u8; CODETREE_CODE_COUNT];
        let mut ld_lengths = [0u8; LITLENDIST_CODE_COUNT];
        for (i, &tc) in block.treecodes[..ncode].iter().enumerate() {
            w.put(tc as u32, 3);
            tc_lengths[TREE_CODE_ORDER_TABLE[i] as usize] = tc;
        }
        let tc_tree = HuffmanEncoder::new(&tc_lengths).ok_or(PreflateError("bad code tree"))?;
        let maxo = nlen + ndist;
        let mut o = 0usize;
        let codes = &block.treecodes[ncode..];
        let mut i = 0usize;
        while i < codes.len() {
            let code = codes[i];
            if code > 18 {
                return Err(bad());
            }
            tc_tree.encode(w, code as u32)?;
            if code < 16 {
                if o >= maxo {
                    return Err(bad());
                }
                ld_lengths[o] = code;
                o += 1;
                i += 1;
                continue;
            }
            if i + 1 == codes.len() || (code == 16 && o == 0) {
                return Err(bad());
            }
            i += 1;
            let len = codes[i] as usize;
            let tocopy = if code == 16 { ld_lengths[o - 1] } else { 0 };
            const REP_EXTRA_BITS: [u32; 3] = [2, 3, 7];
            const REP_OFFSET: [u32; 3] = [3, 3, 11];
            let k = (code - 16) as usize;
            w.put((len as u32).wrapping_sub(REP_OFFSET[k]), REP_EXTRA_BITS[k]);
            if o + len > maxo {
                return Err(bad());
            }
            ld_lengths[o..o + len].fill(tocopy);
            o += len;
            i += 1;
        }
        if o != maxo || ld_lengths[256] == 0 {
            return Err(bad());
        }
        let lit = HuffmanEncoder::new(&ld_lengths[..nlen]).ok_or_else(bad)?;
        let dist = HuffmanEncoder::new(&ld_lengths[nlen..nlen + ndist]).ok_or_else(bad)?;
        Ok((lit, dist))
    }

    fn write_tokens(
        &mut self,
        w: &mut BitWriter,
        tokens: &[PackedToken],
        lit: &HuffmanEncoder,
        dist: &HuffmanEncoder,
    ) -> Result<(), PreflateError> {
        for &t in tokens {
            if t.len() == 1 {
                let Some(&b) = self.data.get(self.pos) else {
                    return Err(PreflateError("literal outside data"));
                };
                self.pos += 1;
                lit.encode(w, b as u32)?;
                continue;
            }
            if t.irregular258() {
                lit.encode(w, LITLEN_CODE_COUNT as u32 - 2)?;
                w.put(31, 5);
            } else {
                let lc = l_code(t.len());
                lit.encode(w, NONLEN_CODE_COUNT + lc)?;
                let extra = LENGTH_EXTRA_TABLE[lc as usize] as u32;
                if extra != 0 {
                    w.put(t.len() - MIN_MATCH - LENGTH_BASE_TABLE[lc as usize] as u32, extra);
                }
            }
            let dc = d_code(t.dist());
            dist.encode(w, dc)?;
            let extra = DIST_EXTRA_TABLE[dc as usize] as u32;
            if extra != 0 {
                w.put(t.dist().wrapping_sub(1).wrapping_sub(DIST_BASE_TABLE[dc as usize] as u32), extra);
            }
            self.pos += t.len() as usize;
        }
        lit.encode(w, LITERAL_COUNT)
    }
}
