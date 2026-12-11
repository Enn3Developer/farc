//! Entropy-coding primitives of the brunsli decoder: the LSB-first section bit reader,
//! the 16-bit word input shared by the ANS / binary arithmetic coders, adaptive
//! probabilities, Huffman tables (context maps), ANS histograms and the context map.
//!
//! Every structure mirrors `contrib/brunsli/c/dec/*` from precomp-cpp (MIT). Reads past the
//! end of the input yield zero bits exactly like brunsli's zero-padded tail buffer.

/// Section bit reader (`BrunsliBitReader`): little-endian, least-significant bit first.
pub struct BitReader<'a> {
    data: &'a [u8],
    /// Number of bits consumed so far.
    pos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Returns the next 32 bits (zero-padded past the end) without consuming them.
    #[inline]
    pub fn peek32(&self) -> u32 {
        let byte = self.pos >> 3;
        let shift = (self.pos & 7) as u32;
        let mut v: u64 = 0;
        if let Some(src) = self.data.get(byte..byte + 5) {
            for (i, &b) in src.iter().enumerate() {
                v |= u64::from(b) << (8 * i);
            }
        } else {
            for i in 0..5 {
                if let Some(&b) = self.data.get(byte + i) {
                    v |= u64::from(b) << (8 * i);
                }
            }
        }
        (v >> shift) as u32
    }

    #[inline]
    pub fn skip(&mut self, n: u32) {
        self.pos += n as usize;
    }

    /// `BrunsliBitReaderReadBits` (n in 0..=24).
    #[inline]
    pub fn read_bits(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let v = self.peek32() & (u32::MAX >> (32 - n));
        self.pos += n as usize;
        v
    }

    /// `BrunsliBitReaderReadMoreInput`: false once the reader has run past the input.
    #[inline]
    pub fn read_more_input(&self) -> bool {
        self.pos <= self.data.len() * 8
    }

    /// `BrunsliBitReaderJumpToByteBoundary`: aligns to a byte and returns the number of
    /// unread bytes (negative if the reader overran the input).
    pub fn jump_to_byte_boundary(&mut self) -> isize {
        self.pos = (self.pos + 7) & !7;
        self.data.len() as isize - (self.pos >> 3) as isize
    }
}

const BIT_MASK: [u32; 16] = [
    0, 1, 3, 7, 15, 31, 63, 127, 255, 511, 1023, 2047, 4095, 8191, 16383, 32767,
];

/// `BrunsliInput`: 16-bit little-endian word stream feeding the ANS decoder, the binary
/// arithmetic decoder and raw bit reads in the DC/AC data sections.
pub struct WordInput<'a> {
    data: &'a [u8],
    pub len: usize,
    pub pos: usize,
    val: u32,
    bit_pos: i32,
    pub error: bool,
}

impl<'a> WordInput<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, len: data.len() >> 1, pos: 0, val: 0, bit_pos: 0, error: data.len() & 1 != 0 }
    }

    pub fn init_bit_reader(&mut self) {
        self.val = u32::from(self.next_word());
    }

    #[inline]
    pub fn next_word(&mut self) -> u16 {
        let mut v = 0u16;
        if self.pos < self.len {
            let i = self.pos * 2;
            v = u16::from(self.data[i]) | (u16::from(self.data[i + 1]) << 8);
        } else {
            self.error = true;
        }
        self.pos += 1;
        v
    }

    /// `ReadBits` (nbits in 0..=15).
    #[inline]
    pub fn read_bits(&mut self, nbits: u32) -> u32 {
        let nbits = nbits.min(15) as i32;
        if self.bit_pos + nbits > 16 {
            let new_bits = u32::from(self.next_word());
            self.val |= new_bits << 16;
        }
        let result = (self.val >> self.bit_pos) & BIT_MASK[nbits as usize];
        self.bit_pos += nbits;
        if self.bit_pos > 16 {
            self.bit_pos -= 16;
            self.val >>= 16;
        }
        result
    }
}

/// `BinaryArithmeticDecoder`.
pub struct ArithDecoder {
    low: u32,
    high: u32,
    value: u32,
}

impl ArithDecoder {
    pub fn new() -> Self {
        Self { low: 0, high: !0, value: 0 }
    }

    pub fn init(&mut self, input: &mut WordInput) {
        self.value = u32::from(input.next_word());
        self.value = (self.value << 16) | u32::from(input.next_word());
    }

    #[inline]
    pub fn read_bit(&mut self, prob: u8, input: &mut WordInput) -> u32 {
        let diff = self.high.wrapping_sub(self.low);
        let split = self.low.wrapping_add(((u64::from(diff) * u64::from(prob)) >> 8) as u32);
        let bit;
        if self.value > split {
            self.low = split.wrapping_add(1);
            bit = 1;
        } else {
            self.high = split;
            bit = 0;
        }
        if ((self.low ^ self.high) >> 16) == 0 {
            self.value = (self.value << 16) | u32::from(input.next_word());
            self.low <<= 16;
            self.high <<= 16;
            self.high |= 0xFFFF;
        }
        bit
    }
}

/// Adaptive binary probability (`Prob`).
#[derive(Clone, Copy)]
pub struct Prob {
    prob8: u8,
    total: u8,
    count: u16,
}

static DIVLUT: [u16; 281] = [
    0, 0, 0, 43690, 32768, 26214, 21845, 18724, 16384, 14563, 13107, 11915, 10922, 10082, 9362,
    8738, 8192, 7710, 7281, 6898, 6553, 6241, 5957, 5698, 5461, 5242, 5041, 4854, 4681, 4519,
    4369, 4228, 4096, 3971, 3855, 3744, 3640, 3542, 3449, 3360, 3276, 3196, 3120, 3048, 2978,
    2912, 2849, 2788, 2730, 2674, 2621, 2570, 2520, 2473, 2427, 2383, 2340, 2299, 2259, 2221,
    2184, 2148, 2114, 2080, 2048, 2016, 1985, 1956, 1927, 1899, 1872, 1846, 1820, 1795, 1771,
    1747, 1724, 1702, 1680, 1659, 1638, 1618, 1598, 1579, 1560, 1542, 1524, 1506, 1489, 1472,
    1456, 1440, 1424, 1409, 1394, 1379, 1365, 1351, 1337, 1323, 1310, 1297, 1285, 1272, 1260,
    1248, 1236, 1224, 1213, 1202, 1191, 1180, 1170, 1159, 1149, 1139, 1129, 1120, 1110, 1101,
    1092, 1083, 1074, 1065, 1057, 1048, 1040, 1032, 1024, 1016, 1008, 1000, 992, 985, 978, 970,
    963, 956, 949, 942, 936, 929, 923, 916, 910, 903, 897, 891, 885, 879, 873, 868, 862, 856,
    851, 845, 840, 834, 829, 824, 819, 814, 809, 804, 799, 794, 789, 784, 780, 775, 771, 766,
    762, 757, 753, 748, 744, 740, 736, 732, 728, 724, 720, 716, 712, 708, 704, 700, 697, 693,
    689, 686, 682, 679, 675, 672, 668, 665, 661, 658, 655, 652, 648, 645, 642, 639, 636, 633,
    630, 627, 624, 621, 618, 615, 612, 609, 606, 604, 601, 598, 595, 593, 590, 587, 585, 582,
    579, 577, 574, 572, 569, 567, 564, 562, 560, 557, 555, 553, 550, 548, 546, 543, 541, 539,
    537, 534, 532, 530, 528, 526, 524, 522, 520, 518, 516, 514, 512, 510, 508, 506, 504, 502,
    500, 498, 496, 494, 492, 490, 489, 487, 485, 483, 481, 480, 478, 476, 474, 473, 471, 469,
    468,
];

impl Prob {
    pub const fn new(probability: u8) -> Self {
        Self { prob8: probability, total: 3, count: 3 * probability as u16 }
    }

    #[inline]
    pub fn get(self) -> u8 {
        self.prob8
    }

    #[inline]
    pub fn add(&mut self, val: u32) {
        self.total = self.total.wrapping_add(1);
        if val == 0 {
            self.count = self.count.wrapping_add(256);
        } else {
            self.count = self.count.wrapping_add(1);
        }
        let d = DIVLUT.get(self.total as usize).copied().unwrap_or(0);
        self.prob8 = ((u32::from(d) * u32::from(self.count)) >> 17) as u8;
        if self.total == 254 {
            self.count >>= 1;
            self.total = 127;
        }
    }
}

/// `HuffmanCode` table entry.
#[derive(Clone, Copy, Default)]
pub struct HuffmanCode {
    pub bits: u8,
    pub value: u16,
}

const MAX_LENGTH: usize = 15;
const MAX_CODE_LENGTHS_SIZE: usize = 704;

#[inline]
fn get_next_key(key: i32, len: i32) -> i32 {
    let mut step = 1i32 << (len - 1);
    while key & step != 0 {
        step >>= 1;
    }
    (key & (step - 1)) + step
}

#[inline]
fn replicate_value(table: &mut [HuffmanCode], base: usize, step: i32, mut end: i32, code: HuffmanCode) -> bool {
    loop {
        end -= step;
        match table.get_mut(base + end as usize) {
            Some(e) => *e = code,
            None => return false,
        }
        if end <= 0 {
            return true;
        }
    }
}

fn next_table_bit_size(count: &[u16; 16], mut len: usize, root_bits: usize) -> usize {
    let mut left: i32 = 1 << (len - root_bits);
    while len < MAX_LENGTH {
        left -= i32::from(count[len]);
        if left <= 0 {
            break;
        }
        len += 1;
        left <<= 1;
    }
    len - root_bits
}

/// `BuildHuffmanTable`; returns the total table size or 0 on error.
pub fn build_huffman_table(
    root_table: &mut [HuffmanCode],
    root_bits: usize,
    code_lengths: &[u8],
    count_arg: &[u16; 16],
) -> usize {
    let mut count = *count_arg;
    if code_lengths.len() > MAX_CODE_LENGTHS_SIZE {
        return 0;
    }
    let mut offset = [0u16; MAX_LENGTH + 1];
    let mut max_length = 1usize;
    let mut sum = 0u16;
    for len in 1..=MAX_LENGTH {
        offset[len] = sum;
        if count[len] != 0 {
            sum = sum.wrapping_add(count[len]);
            max_length = len;
        }
    }
    let mut sorted = [0u16; MAX_CODE_LENGTHS_SIZE];
    for (symbol, &cl) in code_lengths.iter().enumerate() {
        if cl != 0 {
            let cl = cl as usize;
            if cl > MAX_LENGTH {
                return 0;
            }
            let o = offset[cl] as usize;
            if o >= MAX_CODE_LENGTHS_SIZE {
                return 0;
            }
            sorted[o] = symbol as u16;
            offset[cl] = offset[cl].wrapping_add(1);
        }
    }
    let mut table_bits = root_bits;
    let mut table_size = 1usize << table_bits;
    let mut total_size = table_size;
    if root_table.len() < total_size {
        return 0;
    }
    if offset[MAX_LENGTH] == 1 {
        let code = HuffmanCode { bits: 0, value: sorted[0] };
        for e in root_table[..total_size].iter_mut() {
            *e = code;
        }
        return total_size;
    }
    if table_bits > max_length {
        table_bits = max_length;
        table_size = 1 << table_bits;
    }
    let mut key: i32 = 0;
    let mut symbol = 0usize;
    let mut bits = 1usize;
    let mut step: i32 = 2;
    loop {
        while count[bits] != 0 {
            let Some(&v) = sorted.get(symbol) else { return 0 };
            symbol += 1;
            let code = HuffmanCode { bits: bits as u8, value: v };
            if !replicate_value(root_table, key as usize, step, table_size as i32, code) {
                return 0;
            }
            key = get_next_key(key, bits as i32);
            count[bits] -= 1;
        }
        step <<= 1;
        bits += 1;
        if bits > table_bits {
            break;
        }
    }
    while total_size != table_size {
        let (a, b) = root_table.split_at_mut(table_size);
        let Some(dst) = b.get_mut(..table_size) else { return 0 };
        dst.copy_from_slice(&a[..table_size]);
        table_size <<= 1;
    }
    let mask = (total_size - 1) as i32;
    let mut low: i32 = -1;
    let mut table_off = 0usize;
    let mut step: i32 = 2;
    let mut len = root_bits + 1;
    while len <= max_length {
        while count[len] != 0 {
            if (key & mask) != low {
                table_off += table_size;
                table_bits = next_table_bit_size(&count, len, root_bits);
                table_size = 1 << table_bits;
                total_size += table_size;
                low = key & mask;
                let Some(e) = root_table.get_mut(low as usize) else { return 0 };
                e.bits = (table_bits + root_bits) as u8;
                e.value = (table_off as i64 - i64::from(low)) as u16;
            }
            let Some(&v) = sorted.get(symbol) else { return 0 };
            symbol += 1;
            let code = HuffmanCode { bits: (len - root_bits) as u8, value: v };
            if !replicate_value(root_table, table_off + (key >> root_bits) as usize, step, table_size as i32, code) {
                return 0;
            }
            key = get_next_key(key, len as i32);
            count[len] -= 1;
        }
        len += 1;
        step <<= 1;
    }
    total_size
}

const CODE_LENGTH_CODES: usize = 18;
const CODE_LENGTH_CODE_ORDER: [u8; CODE_LENGTH_CODES] =
    [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const DEFAULT_CODE_LENGTH: u8 = 8;
const CODE_LENGTH_REPEAT_CODE: u8 = 16;
const MAX_HUFFMAN_TABLE_SIZE: usize = 2048;

fn read_huffman_code_lengths(
    code_length_code_lengths: &[u8; CODE_LENGTH_CODES],
    num_symbols: usize,
    code_lengths: &mut [u8],
    br: &mut BitReader,
) -> bool {
    let mut symbol = 0usize;
    let mut prev_code_len = DEFAULT_CODE_LENGTH;
    let mut repeat: i64 = 0;
    let mut repeat_code_len: u8 = 0;
    let mut space: i64 = 32768;
    let mut table = [HuffmanCode::default(); 32];
    let mut counts = [0u16; 16];
    for &l in code_length_code_lengths.iter() {
        counts[l as usize] += 1;
    }
    if build_huffman_table(&mut table, 5, code_length_code_lengths, &counts) == 0 {
        return false;
    }
    while symbol < num_symbols && space > 0 {
        if !br.read_more_input() {
            return false;
        }
        let p = table[(br.peek32() & 31) as usize];
        br.skip(u32::from(p.bits));
        let code_len = p.value as u8;
        if code_len < CODE_LENGTH_REPEAT_CODE {
            repeat = 0;
            code_lengths[symbol] = code_len;
            symbol += 1;
            if code_len != 0 {
                prev_code_len = code_len;
                space -= 32768 >> code_len;
            }
        } else {
            let extra_bits = u32::from(code_len) - 14;
            let mut new_len = 0u8;
            if code_len == CODE_LENGTH_REPEAT_CODE {
                new_len = prev_code_len;
            }
            if repeat_code_len != new_len {
                repeat = 0;
                repeat_code_len = new_len;
            }
            let old_repeat = repeat;
            if repeat > 0 {
                repeat -= 2;
                repeat <<= extra_bits;
            }
            repeat += i64::from(br.read_bits(extra_bits)) + 3;
            let repeat_delta = repeat - old_repeat;
            if repeat_delta < 0 || symbol as i64 + repeat_delta > num_symbols as i64 {
                return false;
            }
            let rd = repeat_delta as usize;
            for e in code_lengths[symbol..symbol + rd].iter_mut() {
                *e = repeat_code_len;
            }
            symbol += rd;
            if repeat_code_len != 0 {
                space -= repeat_delta << (15 - repeat_code_len);
            }
        }
    }
    if space != 0 {
        return false;
    }
    for e in code_lengths[symbol..num_symbols].iter_mut() {
        *e = 0;
    }
    true
}

/// `HuffmanDecodingData` (two-level table with 8 root bits).
pub struct HuffmanDecodingData {
    table: Vec<HuffmanCode>,
}

impl HuffmanDecodingData {
    pub fn read_from_bit_stream(alphabet_size: usize, br: &mut BitReader) -> Option<Self> {
        if alphabet_size == 0 || alphabet_size > MAX_CODE_LENGTHS_SIZE {
            return None;
        }
        let mut ok = true;
        let mut code_lengths = vec![0u8; alphabet_size];
        if !br.read_more_input() {
            return None;
        }
        let simple_code_or_skip = br.read_bits(2) as usize;
        if simple_code_or_skip == 1 {
            let mut max_bits_counter = alphabet_size - 1;
            let mut max_bits = 0u32;
            let mut symbols = [0usize; 4];
            let num_symbols = br.read_bits(2) as usize + 1;
            while max_bits_counter != 0 {
                max_bits_counter >>= 1;
                max_bits += 1;
            }
            for s in symbols.iter_mut().take(num_symbols) {
                *s = br.read_bits(max_bits) as usize % alphabet_size;
                code_lengths[*s] = 2;
            }
            code_lengths[symbols[0]] = 1;
            match num_symbols {
                1 => {}
                3 => {
                    ok = symbols[0] != symbols[1] && symbols[0] != symbols[2] && symbols[1] != symbols[2];
                }
                2 => {
                    ok = symbols[0] != symbols[1];
                    code_lengths[symbols[1]] = 1;
                }
                _ => {
                    ok = symbols[0] != symbols[1]
                        && symbols[0] != symbols[2]
                        && symbols[0] != symbols[3]
                        && symbols[1] != symbols[2]
                        && symbols[1] != symbols[3]
                        && symbols[2] != symbols[3];
                    if br.read_bits(1) != 0 {
                        code_lengths[symbols[2]] = 3;
                        code_lengths[symbols[3]] = 3;
                    } else {
                        code_lengths[symbols[0]] = 2;
                    }
                }
            }
        } else {
            const HUFF: [(u8, u8); 16] = [
                (2, 0), (2, 4), (2, 3), (3, 2), (2, 0), (2, 4), (2, 3), (4, 1),
                (2, 0), (2, 4), (2, 3), (3, 2), (2, 0), (2, 4), (2, 3), (4, 5),
            ];
            let mut cl_cl = [0u8; CODE_LENGTH_CODES];
            let mut space: i32 = 32;
            let mut num_codes = 0;
            let mut i = simple_code_or_skip;
            while i < CODE_LENGTH_CODES && space > 0 {
                let idx = CODE_LENGTH_CODE_ORDER[i] as usize;
                let (bits, v) = HUFF[(br.peek32() & 15) as usize];
                br.skip(u32::from(bits));
                cl_cl[idx] = v;
                if v != 0 {
                    space -= 32 >> v;
                    num_codes += 1;
                }
                i += 1;
            }
            ok = (num_codes == 1 || space == 0)
                && read_huffman_code_lengths(&cl_cl, alphabet_size, &mut code_lengths, br);
        }
        let mut counts = [0u16; 16];
        for &l in code_lengths.iter() {
            counts[l as usize] += 1;
        }
        if !ok {
            return None;
        }
        let mut table = vec![HuffmanCode::default(); MAX_HUFFMAN_TABLE_SIZE];
        if build_huffman_table(&mut table, 8, &code_lengths, &counts) == 0 {
            return None;
        }
        Some(Self { table })
    }

    /// `HuffmanDecoder::ReadSymbol`.
    #[inline]
    pub fn read_symbol(&self, br: &mut BitReader) -> Option<u16> {
        let val = br.peek32();
        let mut idx = (val & 0xff) as usize;
        let e = *self.table.get(idx)?;
        let mut nbits = u32::from(e.bits);
        if nbits > 8 {
            nbits -= 8;
            br.skip(8);
            idx += e.value as usize;
            idx += ((val >> 8) & ((1u32 << nbits) - 1)) as usize;
        }
        let e = *self.table.get(idx)?;
        br.skip(u32::from(e.bits));
        Some(e.value)
    }
}

pub const ANS_LOG_TAB_SIZE: u32 = 10;
pub const ANS_TAB_SIZE: usize = 1 << ANS_LOG_TAB_SIZE;
const ANS_MAX_SYMBOLS: usize = 18;
const ANS_SIGNATURE: u32 = 0x13;

fn read_histogram_length(br: &mut BitReader) -> Option<usize> {
    const LENS: [u8; 16] = [8, 8, 6, 6, 6, 5, 4, 3, 3, 3, 3, 3, 3, 4, 5, 7];
    let mut table = [HuffmanCode::default(); 256];
    let mut counts = [0u16; 16];
    for &l in LENS.iter() {
        counts[l as usize] += 1;
    }
    if build_huffman_table(&mut table, 8, &LENS, &counts) == 0 {
        return None;
    }
    let p = table[(br.peek32() & 255) as usize];
    br.skip(u32::from(p.bits));
    Some(p.value as usize + 3)
}

/// `ReadHistogram`.
fn read_histogram(precision_bits: u32, counts: &mut [i32], br: &mut BitReader) -> bool {
    let length = counts.len();
    if !br.read_more_input() {
        return false;
    }
    let simple_code = br.read_bits(1);
    if simple_code == 1 {
        let mut max_bits_counter = length - 1;
        let mut max_bits = 0u32;
        let mut symbols = [0usize; 2];
        let num_symbols = br.read_bits(1) as usize + 1;
        while max_bits_counter != 0 {
            max_bits_counter >>= 1;
            max_bits += 1;
        }
        counts.fill(0);
        for s in symbols.iter_mut().take(num_symbols) {
            *s = br.read_bits(max_bits) as usize % length;
        }
        if num_symbols == 1 {
            counts[symbols[0]] = 1 << precision_bits;
        } else {
            if symbols[0] == symbols[1] {
                return false;
            }
            counts[symbols[0]] = br.read_bits(precision_bits) as i32;
            counts[symbols[1]] = (1 << precision_bits) - counts[symbols[0]];
        }
    } else {
        let Some(real_length) = read_histogram_length(br) else { return false };
        counts.fill(0);
        let mut total_count: i64 = 0;
        const HUFF: [(u8, u8); 64] = [
            (2, 6), (3, 7), (3, 4), (4, 1), (2, 6), (3, 8), (3, 5), (4, 3),
            (2, 6), (3, 7), (3, 4), (4, 2), (2, 6), (3, 8), (3, 5), (5, 0),
            (2, 6), (3, 7), (3, 4), (4, 1), (2, 6), (3, 8), (3, 5), (4, 3),
            (2, 6), (3, 7), (3, 4), (4, 2), (2, 6), (3, 8), (3, 5), (6, 9),
            (2, 6), (3, 7), (3, 4), (4, 1), (2, 6), (3, 8), (3, 5), (4, 3),
            (2, 6), (3, 7), (3, 4), (4, 2), (2, 6), (3, 8), (3, 5), (5, 0),
            (2, 6), (3, 7), (3, 4), (4, 1), (2, 6), (3, 8), (3, 5), (4, 3),
            (2, 6), (3, 7), (3, 4), (4, 2), (2, 6), (3, 8), (3, 5), (6, 10),
        ];
        let mut log_counts = [0i32; ANS_MAX_SYMBOLS];
        let mut omit_log = -1i32;
        let mut omit_pos = 0usize;
        if real_length > ANS_MAX_SYMBOLS || real_length > length {
            return false;
        }
        for (i, lc) in log_counts.iter_mut().enumerate().take(real_length) {
            let (bits, v) = HUFF[(br.peek32() & 63) as usize];
            br.skip(u32::from(bits));
            *lc = i32::from(v);
            if *lc > omit_log {
                omit_log = *lc;
                omit_pos = i;
            }
        }
        for i in 0..real_length {
            let code = log_counts[i];
            if i == omit_pos || code == 0 {
                continue;
            } else if code == 1 {
                counts[i] = 1;
            } else {
                let bit_count = ((code - 1 + 1) >> 1) as u32;
                counts[i] = (1i32 << (code - 1))
                    + ((br.read_bits(bit_count) as i32) << ((code - 1) as u32 - bit_count));
            }
            total_count += i64::from(counts[i]);
        }
        if total_count >= (1i64 << precision_bits) {
            return false;
        }
        counts[omit_pos] = ((1i64 << precision_bits) - total_count) as i32;
    }
    true
}

#[derive(Clone, Copy, Default)]
struct AnsSymbolInfo {
    offset: u16,
    freq: u16,
    symbol: u8,
}

/// `ANSDecodingData`.
pub struct AnsDecodingData {
    map: Box<[AnsSymbolInfo; ANS_TAB_SIZE]>,
}

impl AnsDecodingData {
    pub fn read_from_bit_stream(alphabet_size: usize, br: &mut BitReader) -> Option<Self> {
        let mut counts = vec![0i32; alphabet_size];
        if !read_histogram(ANS_LOG_TAB_SIZE, &mut counts, br) {
            return None;
        }
        let mut map = Box::new([AnsSymbolInfo::default(); ANS_TAB_SIZE]);
        let mut pos = 0usize;
        for (i, &c) in counts.iter().enumerate() {
            for j in 0..c.max(0) {
                let e = map.get_mut(pos)?;
                *e = AnsSymbolInfo { symbol: i as u8, freq: c as u16, offset: j as u16 };
                pos += 1;
            }
        }
        if pos != ANS_TAB_SIZE {
            return None;
        }
        Some(Self { map })
    }
}

/// `ANSDecoder`.
pub struct AnsDecoder {
    state: u32,
}

impl AnsDecoder {
    pub fn new() -> Self {
        Self { state: 0 }
    }

    pub fn init(&mut self, input: &mut WordInput) {
        self.state = u32::from(input.next_word());
        self.state = (self.state << 16) | u32::from(input.next_word());
    }

    #[inline]
    pub fn read_symbol(&mut self, code: &AnsDecodingData, input: &mut WordInput) -> u32 {
        let res = (self.state as usize) & (ANS_TAB_SIZE - 1);
        let s = code.map[res];
        self.state = u32::from(s.freq)
            .wrapping_mul(self.state >> ANS_LOG_TAB_SIZE)
            .wrapping_add(u32::from(s.offset));
        if self.state < (1 << 16) {
            self.state = (self.state << 16) | u32::from(input.next_word());
        }
        u32::from(s.symbol)
    }

    pub fn check_crc(&self) -> bool {
        self.state == (ANS_SIGNATURE << 16)
    }
}

fn inverse_move_to_front(v: &mut [u8]) {
    let mut mtf = [0u8; 256];
    for (i, m) in mtf.iter_mut().enumerate() {
        *m = i as u8;
    }
    for e in v.iter_mut() {
        let index = *e as usize;
        let value = mtf[index];
        *e = value;
        if index != 0 {
            mtf.copy_within(0..index, 1);
            mtf[0] = value;
        }
    }
}

/// `DecodeContextMap`.
pub fn decode_context_map(num_h_trees: usize, context_map: &mut [u8], br: &mut BitReader) -> bool {
    if num_h_trees <= 1 {
        context_map.fill(0);
        return true;
    }
    let mut max_run_length_prefix = 0u32;
    let use_rle_for_zeros = br.read_bits(1);
    if use_rle_for_zeros != 0 {
        max_run_length_prefix = br.read_bits(4) + 1;
    }
    let Some(entropy) =
        HuffmanDecodingData::read_from_bit_stream(num_h_trees + max_run_length_prefix as usize, br)
    else {
        return false;
    };
    let size = context_map.len();
    let mut i = 0usize;
    while i < size {
        if !br.read_more_input() {
            return false;
        }
        let Some(code) = entropy.read_symbol(br) else { return false };
        let code = u32::from(code);
        if code == 0 {
            context_map[i] = 0;
            i += 1;
        } else if code <= max_run_length_prefix {
            let mut reps = 1 + (1u32 << code) + br.read_bits(code);
            loop {
                reps -= 1;
                if reps == 0 {
                    break;
                }
                if i >= size {
                    return false;
                }
                context_map[i] = 0;
                i += 1;
            }
        } else {
            context_map[i] = (code - max_run_length_prefix) as u8;
            i += 1;
        }
    }
    if br.read_bits(1) != 0 {
        inverse_move_to_front(context_map);
    }
    true
}
