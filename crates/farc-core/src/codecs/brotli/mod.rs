//! Pure-Rust brotli decoder (RFC 7932), modelled on the brotli 1.0.7 sources bundled with
//! precomp-cpp (`contrib/brotli`, Google, MIT license). Used for brunsli metadata sections
//! compressed with brotli (precomp's `-brotli+` switch).
//!
//! Only the one-shot API brunsli needs is provided:
//! * [`decompress_bounded`] = `BrotliDecoderDecompress(input, &size = max_out, buf)`;
//! * [`validate`] = brunsli's `ValidateBrotliStream`.
//!
//! The decoder works on the whole input at once; reading past the end of the input is an
//! error (the C decoder reports `NEEDS_MORE_INPUT`, which `BrotliDecoderDecompress` turns into
//! an error). All format checks of the C decoder are reproduced (window bits, exuberant
//! nibbles, reserved bit, non-zero padding bits, Huffman space, context-map repeat, block
//! length overrun, invalid distance / dictionary reference / transform). Large-window brotli
//! is rejected, as in the C decoder with default parameters.

mod tables;

use tables::*;

/// Built-in dictionary of RFC 7932 (appendix A), CRC-32 `5136cb04`. From Google's brotli; the
/// `LICENSE` file next to it has to be distributed along.
static DICTIONARY: &[u8; DICT_SIZE] = include_bytes!("dictionary.bin");

type Res<T> = Result<T, &'static str>;

const HUFFMAN_TABLE_BITS: u32 = 8;
const NUM_LITERAL_SYMBOLS: usize = 256;
const NUM_COMMAND_SYMBOLS: usize = 704;
const NUM_BLOCK_LEN_SYMBOLS: usize = 26;
const NUM_DISTANCE_SHORT_CODES: u32 = 16;
const MAX_DISTANCE_BITS: u32 = 24;
const WINDOW_GAP: i64 = 16;
const MAX_ALLOWED_DISTANCE: i64 = 0x7FFF_FFFC;
const LITERAL_CONTEXT_BITS: u32 = 6;
const DISTANCE_CONTEXT_BITS: u32 = 2;
const CODE_LENGTH_CODES: usize = 18;
const MAX_CODE_LENGTH: usize = 15;
const INITIAL_REPEATED_CODE_LENGTH: u32 = 8;
const REPEAT_PREVIOUS_CODE_LENGTH: u32 = 16;
const MIN_DICTIONARY_WORD_LENGTH: i64 = 4;
const MAX_DICTIONARY_WORD_LENGTH: i64 = 24;

const CODE_LENGTH_CODE_ORDER: [usize; CODE_LENGTH_CODES] =
    [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const CODE_LENGTH_PREFIX_LENGTH: [u32; 16] = [2, 2, 2, 3, 2, 2, 2, 4, 2, 2, 2, 3, 2, 2, 2, 4];
const CODE_LENGTH_PREFIX_VALUE: [u8; 16] = [0, 4, 3, 2, 0, 4, 3, 1, 0, 4, 3, 2, 0, 4, 3, 5];

/// One-shot decode, equivalent to `BrotliDecoderDecompress` called with an output buffer of
/// `max_out` bytes: returns the decoded bytes (at most `max_out`) when the stream is complete
/// and valid, otherwise an error (corrupt, truncated, or more than `max_out` bytes of output).
///
/// Bytes following the end of the brotli stream (after the last meta-block and its zero
/// padding) are ignored, exactly like the C function, which reports success without
/// consuming them. Note that brunsli does not check the returned length: it decodes into a
/// zero-filled buffer of the expected size.
pub fn decompress_bounded(input: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    let mut d = Decoder::new(input, max_out);
    match d.run() {
        Ok(()) => Ok(d.out),
        Err(e) => Err(format!("brotli: {e}")),
    }
}

/// brunsli's `ValidateBrotliStream`: true iff the stream is complete and valid, decodes to
/// exactly `expected` bytes and the whole input is consumed (no trailing bytes).
pub fn validate(input: &[u8], expected: usize) -> bool {
    let mut d = Decoder::new(input, expected);
    if d.run().is_err() {
        return false;
    }
    // The decoder hands back unused whole bytes of input at the end of the stream.
    d.out.len() == expected && d.br.pos.div_ceil(8) == input.len()
}

/// LSB-first bit reader over the whole input. Peeks are zero-padded; consuming past the end
/// is an error (the C decoder would ask for more input).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl BitReader<'_> {
    #[inline]
    fn peek(&self) -> u32 {
        let byte = self.pos >> 3;
        let mut v: u64 = 0;
        if let Some(s) = self.data.get(byte..byte + 5) {
            for (i, &b) in s.iter().enumerate() {
                v |= u64::from(b) << (8 * i);
            }
        } else {
            for i in 0..5 {
                if let Some(&b) = self.data.get(byte + i) {
                    v |= u64::from(b) << (8 * i);
                }
            }
        }
        (v >> (self.pos & 7)) as u32
    }

    #[inline]
    fn available(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.pos)
    }

    #[inline]
    fn skip(&mut self, n: u32) -> Res<()> {
        if n as usize > self.available() {
            return Err("truncated input");
        }
        self.pos += n as usize;
        Ok(())
    }

    #[inline]
    fn bits(&mut self, n: u32) -> Res<u32> {
        if n == 0 {
            return Ok(0);
        }
        let v = self.peek() & (u32::MAX >> (32 - n));
        self.skip(n)?;
        Ok(v)
    }

    /// `BrotliJumpToByteBoundary`: the skipped padding bits must be zero.
    fn jump_to_byte_boundary(&mut self) -> Res<bool> {
        let pad = ((8 - (self.pos & 7)) & 7) as u32;
        Ok(self.bits(pad)? == 0)
    }
}

#[derive(Clone, Copy, Default)]
struct HuffmanCode {
    bits: u8,
    value: u16,
}

/// A decoding table (root 8 bits + second-level tables), as built by `BrotliBuildHuffmanTable`.
struct Huffman {
    table: Vec<HuffmanCode>,
}

impl Huffman {
    #[inline]
    fn read(&self, br: &mut BitReader) -> Res<u32> {
        let val = br.peek();
        let mut idx = (val & 0xff) as usize;
        let e = *self.table.get(idx).ok_or("huffman table")?;
        if u32::from(e.bits) > HUFFMAN_TABLE_BITS {
            let nbits = u32::from(e.bits) - HUFFMAN_TABLE_BITS;
            br.skip(HUFFMAN_TABLE_BITS)?;
            idx += e.value as usize + ((val >> HUFFMAN_TABLE_BITS) & ((1 << nbits) - 1)) as usize;
        }
        let e = *self.table.get(idx).ok_or("huffman table")?;
        br.skip(u32::from(e.bits))?;
        Ok(u32::from(e.value))
    }
}

#[inline]
fn get_next_key(key: u32, len: u32) -> u32 {
    let mut step = 1u32 << (len - 1);
    while key & step != 0 {
        step >>= 1;
    }
    // After the last code `step` reaches 0; the C code relies on `key & -1`.
    (key & step.wrapping_sub(1)) + step
}

fn replicate(table: &mut [HuffmanCode], base: usize, step: usize, mut end: usize, code: HuffmanCode) -> Res<()> {
    loop {
        end -= step;
        *table.get_mut(base + end).ok_or("huffman table overflow")? = code;
        if end == 0 {
            return Ok(());
        }
    }
}

fn next_table_bit_size(count: &[u16; 16], mut len: usize, root_bits: usize) -> usize {
    let mut left: i32 = 1 << (len - root_bits);
    while len < MAX_CODE_LENGTH {
        left -= i32::from(count[len]);
        if left <= 0 {
            break;
        }
        len += 1;
        left <<= 1;
    }
    len - root_bits
}

/// Canonical prefix-code table from code lengths (0 = unused), with a `root_bits` root table.
/// A code with a single used symbol decodes it with 0 bits (brotli's special case).
fn build_table(code_lengths: &[u8], root_bits: usize) -> Res<Huffman> {
    let mut count = [0u16; 16];
    for &l in code_lengths {
        if l as usize > MAX_CODE_LENGTH {
            return Err("invalid code length");
        }
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut offset = [0usize; 16];
    let mut max_length = 1usize;
    let mut sum = 0usize;
    for len in 1..=MAX_CODE_LENGTH {
        offset[len] = sum;
        if count[len] != 0 {
            sum += count[len] as usize;
            max_length = len;
        }
    }
    let mut sorted = vec![0u16; sum.max(1)];
    for (sym, &l) in code_lengths.iter().enumerate() {
        if l != 0 {
            sorted[offset[l as usize]] = sym as u16;
            offset[l as usize] += 1;
        }
    }
    let root_size = 1usize << root_bits;
    if sum == 1 {
        return Ok(Huffman { table: vec![HuffmanCode { bits: 0, value: sorted[0] }; root_size] });
    }
    // Root plus second-level tables. Only complete codes get here, for which brotli's bound
    // is at most 1080 entries (704-symbol alphabet); overflow is reported as an error.
    let mut table = vec![HuffmanCode::default(); root_size + 2048];
    let mut table_bits = root_bits.min(max_length);
    let mut table_size = 1usize << table_bits;
    let mut total_size = root_size;
    let mut key = 0u32;
    let mut symbol = 0usize;
    let mut step = 2usize;
    let mut bits = 1usize;
    loop {
        while count[bits] != 0 {
            let code = HuffmanCode { bits: bits as u8, value: *sorted.get(symbol).ok_or("huffman")? };
            symbol += 1;
            replicate(&mut table, key as usize, step, table_size, code)?;
            key = get_next_key(key, bits as u32);
            count[bits] -= 1;
        }
        step <<= 1;
        bits += 1;
        if bits > table_bits {
            break;
        }
    }
    while total_size != table_size {
        let (a, b) = table.split_at_mut(table_size);
        b[..table_size].copy_from_slice(&a[..table_size]);
        table_size <<= 1;
    }
    let mask = (total_size - 1) as u32;
    let mut low = u32::MAX;
    let mut table_off = 0usize;
    let mut step = 2usize;
    let mut len = root_bits + 1;
    while len <= max_length {
        while count[len] != 0 {
            if (key & mask) != low {
                table_off += table_size;
                table_bits = next_table_bit_size(&count, len, root_bits);
                table_size = 1 << table_bits;
                total_size += table_size;
                low = key & mask;
                let e = table.get_mut(low as usize).ok_or("huffman")?;
                e.bits = (table_bits + root_bits) as u8;
                e.value = (table_off - low as usize) as u16;
            }
            let code = HuffmanCode { bits: (len - root_bits) as u8, value: *sorted.get(symbol).ok_or("huffman")? };
            symbol += 1;
            replicate(&mut table, table_off + (key >> root_bits) as usize, step, table_size, code)?;
            key = get_next_key(key, len as u32);
            count[len] -= 1;
        }
        len += 1;
        step <<= 1;
    }
    table.truncate(total_size);
    Ok(Huffman { table })
}

/// `Log2Floor` of decode.c (really: number of significant bits).
fn log2_floor(mut x: u32) -> u32 {
    let mut r = 0;
    while x != 0 {
        x >>= 1;
        r += 1;
    }
    r
}

/// `ReadHuffmanCode` (alphabet_size_max == alphabet_size_limit without large windows).
fn read_huffman_code(alphabet_size: usize, br: &mut BitReader) -> Res<Huffman> {
    let hskip = br.bits(2)?;
    let mut code_lengths = vec![0u8; alphabet_size];
    if hskip == 1 {
        let num_symbols = br.bits(2)? as usize + 1;
        let max_bits = log2_floor(alphabet_size as u32 - 1);
        let mut syms = [0usize; 4];
        for s in syms.iter_mut().take(num_symbols) {
            let v = br.bits(max_bits)? as usize;
            if v >= alphabet_size {
                return Err("simple huffman alphabet");
            }
            *s = v;
        }
        for i in 0..num_symbols {
            for k in i + 1..num_symbols {
                if syms[i] == syms[k] {
                    return Err("simple huffman same symbol");
                }
            }
        }
        match num_symbols {
            1 => code_lengths[syms[0]] = 1,
            2 => {
                code_lengths[syms[0]] = 1;
                code_lengths[syms[1]] = 1;
            }
            3 => {
                code_lengths[syms[0]] = 1;
                code_lengths[syms[1]] = 2;
                code_lengths[syms[2]] = 2;
            }
            _ => {
                if br.bits(1)? == 0 {
                    for &s in &syms {
                        code_lengths[s] = 2;
                    }
                } else {
                    code_lengths[syms[0]] = 1;
                    code_lengths[syms[1]] = 2;
                    code_lengths[syms[2]] = 3;
                    code_lengths[syms[3]] = 3;
                }
            }
        }
        return build_table(&code_lengths, HUFFMAN_TABLE_BITS as usize);
    }
    // Complex prefix code: code length code lengths.
    let mut cl_cl = [0u8; CODE_LENGTH_CODES];
    let mut space: u32 = 32;
    let mut num_codes = 0;
    for &idx in CODE_LENGTH_CODE_ORDER.iter().skip(hskip as usize) {
        let ix = (br.peek() & 0xF) as usize;
        br.skip(CODE_LENGTH_PREFIX_LENGTH[ix])?;
        let v = CODE_LENGTH_PREFIX_VALUE[ix];
        cl_cl[idx] = v;
        if v != 0 {
            space = space.wrapping_sub(32 >> v);
            num_codes += 1;
            if space.wrapping_sub(1) >= 32 {
                break;
            }
        }
    }
    if !(num_codes == 1 || space == 0) {
        return Err("code length code space");
    }
    let cl_table = build_table(&cl_cl, 5)?;
    // Symbol code lengths.
    let mut symbol = 0usize;
    let mut repeat: u32 = 0;
    let mut space: i64 = 32768;
    let mut prev_code_len = INITIAL_REPEATED_CODE_LENGTH;
    let mut repeat_code_len: u32 = 0;
    while symbol < alphabet_size && space > 0 {
        let p = cl_table.table[(br.peek() & 31) as usize];
        br.skip(u32::from(p.bits))?;
        let code_len = u32::from(p.value);
        if code_len < REPEAT_PREVIOUS_CODE_LENGTH {
            repeat = 0;
            if code_len != 0 {
                code_lengths[symbol] = code_len as u8;
                prev_code_len = code_len;
                space -= 32768 >> code_len;
            }
            symbol += 1;
        } else {
            let extra_bits = if code_len == REPEAT_PREVIOUS_CODE_LENGTH { 2 } else { 3 };
            let repeat_delta_bits = br.bits(extra_bits)?;
            let new_len = if code_len == REPEAT_PREVIOUS_CODE_LENGTH { prev_code_len } else { 0 };
            if repeat_code_len != new_len {
                repeat = 0;
                repeat_code_len = new_len;
            }
            let old_repeat = repeat;
            if repeat > 0 {
                repeat -= 2;
                repeat <<= extra_bits;
            }
            repeat += repeat_delta_bits + 3;
            let repeat_delta = repeat.wrapping_sub(old_repeat) as usize;
            if symbol + repeat_delta > alphabet_size {
                return Err("huffman space");
            }
            if repeat_code_len != 0 {
                for cl in code_lengths[symbol..symbol + repeat_delta].iter_mut() {
                    *cl = repeat_code_len as u8;
                }
                space -= (repeat_delta as i64) << (15 - repeat_code_len);
            }
            symbol += repeat_delta;
        }
    }
    if space != 0 {
        return Err("huffman space");
    }
    build_table(&code_lengths, HUFFMAN_TABLE_BITS as usize)
}

/// `DecodeVarLenUint8`.
fn decode_var_len_uint8(br: &mut BitReader) -> Res<u32> {
    if br.bits(1)? == 0 {
        return Ok(0);
    }
    let n = br.bits(3)?;
    if n == 0 {
        return Ok(1);
    }
    Ok((1 << n) + br.bits(n)?)
}

fn read_block_length(table: &Huffman, br: &mut BitReader) -> Res<u32> {
    let code = table.read(br)? as usize;
    let (offset, nbits) = *BLOCK_LENGTH_PREFIX.get(code).ok_or("block length code")?;
    Ok(offset + br.bits(nbits)?)
}

/// `DecodeContextMap`: returns (number of trees, map).
fn decode_context_map(size: usize, br: &mut BitReader) -> Res<(usize, Vec<u8>)> {
    let num_htrees = decode_var_len_uint8(br)? as usize + 1;
    let mut map = vec![0u8; size];
    if num_htrees <= 1 {
        return Ok((num_htrees, map));
    }
    // The C decoder peeks 5 bits here (it needs them available).
    if br.available() < 5 {
        return Err("truncated input");
    }
    let bits = br.peek() & 31;
    let max_rlp = if bits & 1 != 0 {
        br.skip(5)?;
        (bits >> 1) + 1
    } else {
        br.skip(1)?;
        0
    };
    let table = read_huffman_code(num_htrees + max_rlp as usize, br)?;
    let mut i = 0usize;
    while i < size {
        let code = table.read(br)?;
        if code == 0 {
            map[i] = 0;
            i += 1;
        } else if code > max_rlp {
            map[i] = (code - max_rlp) as u8;
            i += 1;
        } else {
            let reps = (1usize << code) + br.bits(code)? as usize;
            if i + reps > size {
                return Err("context map repeat");
            }
            for m in map[i..i + reps].iter_mut() {
                *m = 0;
            }
            i += reps;
        }
    }
    if br.bits(1)? != 0 {
        let mut mtf: [u8; 256] = std::array::from_fn(|k| k as u8);
        for v in map.iter_mut() {
            let index = *v as usize;
            let value = mtf[index];
            *v = value;
            mtf.copy_within(0..index, 1);
            mtf[0] = value;
        }
    }
    Ok((num_htrees, map))
}

struct BlockTypes {
    num: [u32; 3],
    type_trees: [Option<Huffman>; 3],
    len_trees: [Option<Huffman>; 3],
    length: [u32; 3],
    rb: [u32; 6],
}

impl BlockTypes {
    /// `DecodeBlockTypeAndLength`; a no-op when there is a single block type.
    fn switch(&mut self, t: usize, br: &mut BitReader) -> Res<()> {
        let max_block_type = self.num[t];
        if max_block_type <= 1 {
            return Ok(());
        }
        let (Some(tt), Some(lt)) = (&self.type_trees[t], &self.len_trees[t]) else {
            return Err("missing block type tree");
        };
        let mut block_type = tt.read(br)?;
        self.length[t] = read_block_length(lt, br)?;
        let rb = &mut self.rb[t * 2..t * 2 + 2];
        block_type = match block_type {
            1 => rb[1] + 1,
            0 => rb[0],
            b => b - 2,
        };
        if block_type >= max_block_type {
            block_type -= max_block_type;
        }
        rb[0] = rb[1];
        rb[1] = block_type;
        Ok(())
    }
}

struct Decoder<'a> {
    br: BitReader<'a>,
    out: Vec<u8>,
    max_out: usize,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8], max_out: usize) -> Self {
        Self { br: BitReader { data: input, pos: 0 }, out: Vec::new(), max_out }
    }

    #[inline]
    fn push(&mut self, b: u8) -> Res<()> {
        if self.out.len() >= self.max_out {
            return Err("output larger than the destination buffer");
        }
        self.out.push(b);
        Ok(())
    }

    fn window_bits(&mut self) -> Res<u32> {
        let br = &mut self.br;
        if br.bits(1)? == 0 {
            return Ok(16);
        }
        let n = br.bits(3)?;
        if n != 0 {
            return Ok(17 + n);
        }
        let n = br.bits(3)?;
        if n == 1 {
            return Err("large window brotli not enabled");
        }
        if n != 0 {
            return Ok(8 + n);
        }
        Ok(17)
    }

    fn run(&mut self) -> Res<()> {
        if self.br.data.is_empty() {
            return Err("truncated input");
        }
        let window_bits = self.window_bits()?;
        let max_backward_distance = (1i64 << window_bits) - WINDOW_GAP;
        let mut dist_rb: [i64; 4] = [16, 15, 11, 4];
        let mut dist_rb_idx: usize = 0;
        loop {
            // DecodeMetaBlockLength
            let br = &mut self.br;
            let is_last = br.bits(1)? != 0;
            let mut remaining: i64 = 0;
            let mut is_uncompressed = false;
            let mut is_metadata = false;
            let mut empty_last = false;
            if is_last && br.bits(1)? != 0 {
                empty_last = true;
            }
            if !empty_last {
                let nib = br.bits(2)?;
                if nib == 3 {
                    is_metadata = true;
                    if br.bits(1)? != 0 {
                        return Err("reserved bit set");
                    }
                    let size_bytes = br.bits(2)?;
                    if size_bytes != 0 {
                        for i in 0..size_bytes {
                            let b = br.bits(8)?;
                            if i + 1 == size_bytes && size_bytes > 1 && b == 0 {
                                return Err("exuberant metadata nibble");
                            }
                            remaining |= i64::from(b) << (i * 8);
                        }
                        remaining += 1;
                    }
                } else {
                    let size_nibbles = nib + 4;
                    for i in 0..size_nibbles {
                        let b = br.bits(4)?;
                        if i + 1 == size_nibbles && size_nibbles > 4 && b == 0 {
                            return Err("exuberant nibble");
                        }
                        remaining |= i64::from(b) << (i * 4);
                    }
                    if !is_last {
                        is_uncompressed = br.bits(1)? != 0;
                    }
                    remaining += 1;
                }
            }
            if (is_metadata || is_uncompressed) && !br.jump_to_byte_boundary()? {
                return Err("non-zero padding (1)");
            }
            if is_metadata {
                for _ in 0..remaining {
                    br.bits(8)?;
                }
            } else if remaining == 0 {
                // empty last meta-block
            } else if is_uncompressed {
                let start = br.pos / 8;
                let n = remaining as usize;
                let src = br.data.get(start..start + n).ok_or("truncated input")?;
                if self.out.len() + n > self.max_out {
                    return Err("output larger than the destination buffer");
                }
                self.out.extend_from_slice(src);
                self.br.pos += n * 8;
            } else {
                remaining = self.compressed_metablock(
                    remaining,
                    max_backward_distance,
                    &mut dist_rb,
                    &mut dist_rb_idx,
                )?;
            }
            // BROTLI_STATE_METABLOCK_DONE
            if remaining < 0 {
                return Err("block length overrun");
            }
            if is_last {
                if !self.br.jump_to_byte_boundary()? {
                    return Err("non-zero padding (2)");
                }
                return Ok(());
            }
        }
    }

    fn compressed_metablock(
        &mut self,
        mut remaining: i64,
        max_backward_distance: i64,
        dist_rb: &mut [i64; 4],
        dist_rb_idx: &mut usize,
    ) -> Res<i64> {
        let br = &mut self.br;
        let mut bt = BlockTypes {
            num: [1; 3],
            type_trees: [None, None, None],
            len_trees: [None, None, None],
            length: [1 << 24; 3],
            rb: [1, 0, 1, 0, 1, 0],
        };
        for t in 0..3 {
            bt.num[t] = decode_var_len_uint8(br)? + 1;
            if bt.num[t] < 2 {
                continue;
            }
            bt.type_trees[t] = Some(read_huffman_code(bt.num[t] as usize + 2, br)?);
            let lt = read_huffman_code(NUM_BLOCK_LEN_SYMBOLS, br)?;
            bt.length[t] = read_block_length(&lt, br)?;
            bt.len_trees[t] = Some(lt);
        }
        let bits = br.bits(6)?;
        let npostfix = bits & 3;
        let ndirect = (bits >> 2) << npostfix;
        let mut context_modes = vec![0u8; bt.num[0] as usize];
        for m in context_modes.iter_mut() {
            *m = br.bits(2)? as u8;
        }
        let (num_literal_htrees, context_map) =
            decode_context_map((bt.num[0] as usize) << LITERAL_CONTEXT_BITS, br)?;
        let (num_dist_htrees, dist_context_map) =
            decode_context_map((bt.num[2] as usize) << DISTANCE_CONTEXT_BITS, br)?;
        let dist_alphabet = (NUM_DISTANCE_SHORT_CODES + ndirect + (MAX_DISTANCE_BITS << (npostfix + 1))) as usize;
        let mut literal_trees = Vec::with_capacity(num_literal_htrees);
        for _ in 0..num_literal_htrees {
            literal_trees.push(read_huffman_code(NUM_LITERAL_SYMBOLS, br)?);
        }
        let mut command_trees = Vec::with_capacity(bt.num[1] as usize);
        for _ in 0..bt.num[1] {
            command_trees.push(read_huffman_code(NUM_COMMAND_SYMBOLS, br)?);
        }
        let mut distance_trees = Vec::with_capacity(num_dist_htrees);
        for _ in 0..num_dist_htrees {
            distance_trees.push(read_huffman_code(dist_alphabet, br)?);
        }
        // CalculateDistanceLut
        let mut dist_extra_bits = vec![0u32; dist_alphabet];
        let mut dist_offset = vec![0i64; dist_alphabet];
        {
            let postfix = 1u32 << npostfix;
            let mut i = NUM_DISTANCE_SHORT_CODES as usize;
            for j in 0..ndirect {
                dist_extra_bits[i] = 0;
                dist_offset[i] = i64::from(j) + 1;
                i += 1;
            }
            let (mut bits, mut half) = (1u32, 0u32);
            while i < dist_alphabet {
                let base = i64::from(ndirect) + ((((2 + i64::from(half)) << bits) - 4) << npostfix) + 1;
                for j in 0..postfix {
                    if i < dist_alphabet {
                        dist_extra_bits[i] = bits;
                        dist_offset[i] = base + i64::from(j);
                    }
                    i += 1;
                }
                bits += half;
                half ^= 1;
            }
        }

        let ctx_slice = |bt: &BlockTypes| (bt.rb[1] as usize) << LITERAL_CONTEXT_BITS;
        loop {
            // CommandBegin
            if bt.length[1] == 0 {
                bt.switch(1, &mut self.br)?;
            }
            let cmd_tree = command_trees.get(bt.rb[3] as usize).ok_or("command tree")?;
            let cmd = cmd_tree.read(&mut self.br)? as usize;
            let (ins_extra, copy_extra, dcode, dctx, ins_off, copy_off) =
                *CMD_LUT.get(cmd).ok_or("command code")?;
            let insert_len = i64::from(ins_off) + i64::from(self.br.bits(u32::from(ins_extra))?);
            let copy_len = i64::from(copy_off) + i64::from(self.br.bits(u32::from(copy_extra))?);
            bt.length[1] = bt.length[1].wrapping_sub(1);
            if insert_len > 0 {
                remaining -= insert_len;
                for _ in 0..insert_len {
                    if bt.length[0] == 0 {
                        bt.switch(0, &mut self.br)?;
                    }
                    let n = self.out.len();
                    let p1 = if n >= 1 { self.out[n - 1] } else { 0 } as usize;
                    let p2 = if n >= 2 { self.out[n - 2] } else { 0 } as usize;
                    let bt0 = bt.rb[1] as usize;
                    let mode = (*context_modes.get(bt0).ok_or("block type")? & 3) as usize;
                    let lut = &CONTEXT_LOOKUP[mode << 9..];
                    let context = (lut[p1] | lut[256 + p2]) as usize;
                    let tree_idx = *context_map.get(ctx_slice(&bt) + context).ok_or("context map")? as usize;
                    let tree = literal_trees.get(tree_idx).ok_or("literal tree")?;
                    let lit = tree.read(&mut self.br)?;
                    bt.length[0] = bt.length[0].wrapping_sub(1);
                    self.push(lit as u8)?;
                }
                if remaining <= 0 {
                    return Ok(remaining);
                }
            }
            // CommandPostDecodeLiterals
            let distance: i64;
            let mut push_distance = true;
            if dcode >= 0 {
                // Implicit distance code 0: last distance, not pushed.
                distance = dist_rb[(dist_rb_idx.wrapping_sub(1)) & 3];
                push_distance = false;
            } else {
                if bt.length[2] == 0 {
                    bt.switch(2, &mut self.br)?;
                }
                let slice = (bt.rb[5] as usize) << DISTANCE_CONTEXT_BITS;
                let tree_idx = *dist_context_map.get(slice + dctx as usize).ok_or("distance context map")? as usize;
                let tree = distance_trees.get(tree_idx).ok_or("distance tree")?;
                let code = tree.read(&mut self.br)? as usize;
                bt.length[2] = bt.length[2].wrapping_sub(1);
                if code < 16 {
                    let last = |k: usize| dist_rb[(dist_rb_idx.wrapping_sub(k)) & 3];
                    let mut d = match code {
                        0 => {
                            push_distance = false;
                            last(1)
                        }
                        1 => last(2),
                        2 => last(3),
                        3 => last(4),
                        4..=9 => last(1) + ((0x605142i64 >> (4 * (code - 4))) & 0xF) - 3,
                        _ => last(2) + ((0x605142i64 >> (4 * (code - 10))) & 0xF) - 3,
                    };
                    if d <= 0 {
                        d = 0x7FFF_FFFF;
                    }
                    distance = d;
                } else {
                    let extra = i64::from(self.br.bits(dist_extra_bits[code])?);
                    distance = dist_offset[code] + (extra << npostfix);
                }
            }
            let max_distance = (self.out.len() as i64).min(max_backward_distance);
            if distance > max_distance {
                if distance > MAX_ALLOWED_DISTANCE {
                    return Err("invalid distance");
                }
                if !(MIN_DICTIONARY_WORD_LENGTH..=MAX_DICTIONARY_WORD_LENGTH).contains(&copy_len) {
                    return Err("invalid dictionary reference");
                }
                let len = copy_len as usize;
                let address = distance - max_distance - 1;
                let shift = u32::from(DICT_SIZE_BITS_BY_LENGTH[len]);
                let word_idx = (address & ((1i64 << shift) - 1)) as usize;
                let transform_idx = (address >> shift) as usize;
                if transform_idx >= NUM_TRANSFORMS {
                    return Err("invalid dictionary transform");
                }
                let offset = DICT_OFFSETS_BY_LENGTH[len] as usize + word_idx * len;
                let word = DICTIONARY.get(offset..offset + len).ok_or("dictionary")?;
                let n = if transform_idx == CUTOFF_TRANSFORM_0 {
                    for &b in word {
                        self.push(b)?;
                    }
                    len
                } else {
                    let w = transform_word(word, transform_idx);
                    for &b in &w {
                        self.push(b)?;
                    }
                    w.len()
                };
                remaining -= n as i64;
            } else {
                if push_distance {
                    dist_rb[*dist_rb_idx & 3] = distance;
                    *dist_rb_idx = dist_rb_idx.wrapping_add(1);
                }
                remaining -= copy_len;
                let start = self.out.len() - distance as usize;
                if self.out.len() + copy_len as usize > self.max_out {
                    return Err("output larger than the destination buffer");
                }
                for k in 0..copy_len as usize {
                    let b = self.out[start + k];
                    self.out.push(b);
                }
            }
            if remaining <= 0 {
                return Ok(remaining);
            }
        }
    }
}

/// `ToUpperCase` of transform.c, on a buffer padded so that look-ahead writes stay in bounds.
fn to_upper_case(p: &mut [u8], i: usize) -> usize {
    if p[i] < 0xC0 {
        if p[i].is_ascii_lowercase() {
            p[i] ^= 32;
        }
        return 1;
    }
    if p[i] < 0xE0 {
        p[i + 1] ^= 32;
        return 2;
    }
    p[i + 2] ^= 5;
    3
}

/// `BrotliTransformDictionaryWord` for the built-in RFC 7932 transforms.
fn transform_word(word: &[u8], transform_idx: usize) -> Vec<u8> {
    let prefix_id = TRANSFORMS[transform_idx * 3] as usize;
    let t = TRANSFORMS[transform_idx * 3 + 1] as i64;
    let suffix_id = TRANSFORMS[transform_idx * 3 + 2] as usize;
    let prefix = &PREFIX_SUFFIX[PREFIX_SUFFIX_MAP[prefix_id] as usize..];
    let suffix = &PREFIX_SUFFIX[PREFIX_SUFFIX_MAP[suffix_id] as usize..];
    let mut dst: Vec<u8> = Vec::with_capacity(64);
    dst.extend_from_slice(&prefix[1..1 + prefix[0] as usize]);
    let mut w = word;
    let mut len = word.len() as i64;
    if t <= 9 {
        len -= t;
    } else if (12..=20).contains(&t) {
        let skip = (t - 11) as usize;
        w = &word[skip.min(word.len())..];
        len -= skip as i64;
    }
    let start = dst.len();
    if len > 0 {
        dst.extend_from_slice(&w[..len as usize]);
    }
    let word_end = dst.len();
    // Slack for the look-ahead of ToUpperCase (overwritten by the suffix in the original).
    dst.extend_from_slice(&[0, 0, 0]);
    if t == 10 && len > 0 {
        to_upper_case(&mut dst, start);
    } else if t == 11 {
        let mut i = start;
        let mut l = len;
        while l > 0 {
            let step = to_upper_case(&mut dst, i);
            i += step;
            l -= step as i64;
        }
    }
    dst.truncate(word_end);
    dst.extend_from_slice(&suffix[1..1 + suffix[0] as usize]);
    dst
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_tiny_streams() {
        // Empty input: needs more input -> error.
        assert!(decompress_bounded(&[], 10).is_err());
        // WBITS=16 (bit 0), ISLAST=1, ISLASTEMPTY=1: 0b110 = 6.
        assert_eq!(decompress_bounded(&[6], 0).unwrap(), Vec::<u8>::new());
        assert!(validate(&[6], 0));
        // Trailing byte: accepted by BrotliDecoderDecompress, rejected by validate.
        assert!(decompress_bounded(&[6, 0x55], 0).is_ok());
        assert!(!validate(&[6, 0x55], 0));
        // Non-zero padding after the last meta-block.
        assert!(decompress_bounded(&[6 | 0x80], 0).is_err());
    }

    #[test]
    fn transforms_table_shape() {
        assert_eq!(NUM_TRANSFORMS, 121);
        assert_eq!(DICTIONARY.len(), 122_784);
        assert_eq!(crc32fast::hash(DICTIONARY), 0x5136_cb04);
        // Transform 0 is the identity with empty prefix/suffix.
        assert_eq!(transform_word(b"time", 0), b"time");
        // Transform 4: uppercase first + " "; transform 9: uppercase first.
        assert_eq!(transform_word(b"time", 4), b"Time ");
        assert_eq!(transform_word(b"time", 9), b"Time");
        // Transform 44 (uppercase all) on UTF-8 input.
        assert_eq!(transform_word("aé日b".as_bytes(), 44), b"A\xc3\x89\xe6\x97\xa0B".to_vec());
    }
}
