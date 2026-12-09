//! Pure-Rust preflate **reencoder**: rebuilds a bit-exact deflate stream from its uncompressed
//! data plus preflate's reconstruction ("diff") data, as produced by XTool's `preflate`
//! sub-codec (Dirk Steinke's preflate, Apache-2.0, which XTool ships as `preflate_dll.dll`).
//!
//! preflate replays zlib's parser (hash chains, lazy matching, block splitting, Huffman tree
//! construction) and only stores where the real stream deviated from that prediction. Decoding
//! therefore re-runs the prediction exactly, quirks included: every structure here mirrors the
//! C++ original, and all integer arithmetic keeps its 16/32-bit wrapping behaviour.
//!
//! Only the decode direction (`preflate_reencode`) is implemented; farc never creates diffs.

mod bits;
mod consts;
mod deflate;
mod model;
mod predictor;
mod tree;

use bits::BitWriter;
use deflate::BlockWriter;
use model::MetaDecoder;
use predictor::TokenPredictor;
use tree::TreePredictor;

/// Why a reconstruction failed (corrupt or unsupported diff data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflateError(pub &'static str);

impl std::fmt::Display for PreflateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for PreflateError {}

/// A deflate token: literal (`len == 1`) or back reference (`len >= 3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Token {
    pub len: u32,
    pub dist: u32,
    pub irregular258: bool,
}

impl Token {
    const NONE: Token = Token { len: 0, dist: 0, irregular258: false };
    const LITERAL: Token = Token { len: 1, dist: 0, irregular258: false };

    /// Same truncation as preflate's 9-bit length / 16-bit distance fields.
    #[inline]
    fn reference(len: u32, dist: u32) -> Token {
        Token { len: len & 0x1ff, dist: dist & 0xffff, irregular258: false }
    }
}

/// A [`Token`] as stored in a block: 9-bit length, irregular-258 flag, 16-bit distance
/// (preflate's own 4-byte bitfield layout; blocks hold up to millions of them).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PackedToken(u32);

impl PackedToken {
    #[inline]
    fn pack(t: Token) -> Self {
        Self((t.len & 0x1ff) | (u32::from(t.irregular258) << 9) | ((t.dist & 0xffff) << 16))
    }
    #[inline]
    pub fn len(self) -> u32 {
        self.0 & 0x1ff
    }
    #[inline]
    pub fn dist(self) -> u32 {
        self.0 >> 16
    }
    #[inline]
    pub fn irregular258(self) -> bool {
        self.0 & 0x200 != 0
    }
}

impl From<Token> for PackedToken {
    fn from(t: Token) -> Self {
        Self::pack(t)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum BlockType {
    #[default]
    Stored,
    DynamicHuff,
    StaticHuff,
}

#[derive(Default)]
pub(crate) struct TokenBlock {
    pub kind: BlockType,
    pub uncompressed_len: u32,
    pub padding_bit_count: u8,
    pub padding_bits: u8,
    pub nlen: u16,
    pub ndist: u16,
    pub ncode: u16,
    pub treecodes: Vec<u8>,
    pub tokens: Vec<PackedToken>,
}

/// Window kept from previous meta blocks (preflate keeps the last 32 KiB).
const HISTORY: usize = 1 << 15;

/// Rebuild the original deflate stream from `unpacked` (the inflated data) and `diff`
/// (preflate reconstruction data).
pub fn preflate_reencode(diff: &[u8], unpacked: &[u8]) -> Result<Vec<u8>, PreflateError> {
    if unpacked.len() > u32::MAX as usize - (1 << 16) {
        return Err(PreflateError("stream too large"));
    }
    thread_local! {
        static TABLES: std::cell::Cell<Option<predictor::Tables>> = const { std::cell::Cell::new(None) };
    }
    let meta = MetaDecoder::new(diff, unpacked.len() as u64)?;
    let mut tables = TABLES.with(|t| t.take());
    let mut out = BitWriter::with_capacity(unpacked.len() / 2 + 64);
    let count = meta.blocks.len();
    for j in 0..count {
        let start = meta.blocks[j].unc_start as usize;
        let end = start + meta.blocks[j].unc_size as usize;
        let hist = start.saturating_sub(HISTORY);
        let data = &unpacked[hist..end];
        let offset = start - hist;
        let last_meta = j + 1 == count;

        let (params, mut codec) = meta.begin(j);
        let mut tokens = TokenPredictor::new(params, data, offset, tables.take());
        let mut trees = TreePredictor::new(data, offset);
        let mut blocks = Vec::new();
        loop {
            let mut block = tokens.decode_block(&mut codec)?;
            trees.decode_block(&mut block, &mut codec)?;
            blocks.push(block);
            if blocks.len() > data.len() + 1024 {
                return Err(PreflateError("too many deflate blocks"));
            }
            let eof = if last_meta { tokens.decode_eof(&mut codec) } else { tokens.input_eof() };
            if eof {
                break;
            }
            if codec.d.broken {
                return Err(PreflateError("corrupt reconstruction data"));
            }
        }
        let (mut padding_count, mut padding_bits) = (0u32, 0u32);
        if last_meta && codec.m.non_zero_padding.decode(&mut codec.d) != 0 {
            padding_count = codec.value(3);
            if padding_count > 7 {
                return Err(PreflateError("corrupt reconstruction data"));
            }
            if padding_count > 0 {
                padding_bits = (1 << (padding_count - 1)) + codec.value(padding_count - 1);
            }
        }
        if codec.d.broken {
            return Err(PreflateError("corrupt reconstruction data"));
        }

        tables = Some(tokens.into_tables());

        let mut writer = BlockWriter::new(data, offset);
        let n = blocks.len();
        for (i, b) in blocks.iter().enumerate() {
            writer.write_block(&mut out, b, last_meta && i + 1 == n)?;
        }
        out.put(padding_bits, padding_count);
    }
    TABLES.with(|t| t.set(tables));
    Ok(out.finish())
}
