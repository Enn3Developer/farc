//! Pure-Rust brunsli decoder (brunsli -> JPEG), bit-exact port of the brunsli version bundled
//! with precomp 0.4.8 (`contrib/brunsli`, Google LLC, MIT license), including precomp's
//! `use_brotli` switch for the metadata section (brotli-compressed metadata is decoded with
//! `crate::brotli`; without it precomp stores the metadata verbatim).
//!
//! Only the decode direction is implemented.

mod entropy;
mod tables;
mod writer;

use entropy::{
    decode_context_map, AnsDecoder, AnsDecodingData, ArithDecoder, BitReader, Prob, WordInput,
};
use tables::*;

const DCT_BLOCK_SIZE: usize = 64;
const NUM_DIRECT_CODES: u32 = 8;
const COEFF_ALPHABET_SIZE: usize = NUM_DIRECT_CODES as usize + 10;
const MAX_AVERAGE_CONTEXT: i32 = 8;
const NUM_AVRG_CONTEXTS: usize = MAX_AVERAGE_CONTEXT as usize + 1;
const NUM_SCHEMES: u32 = 7;
const JPEG_HUFFMAN_MAX_BIT_LENGTH: usize = 16;
const JPEG_HUFFMAN_ALPHABET_SIZE: usize = 256;
const JPEG_DC_ALPHABET_SIZE: i32 = 12;
const MAX_DHT_MARKERS: usize = 512;
const MAX_DIM_PIXELS: usize = 65535;
const BRUNSLI_MAX_NUM_BLOCKS: i64 = 1 << 21;
const BRUNSLI_SHORT_MARKER_LIMIT: usize = 0x40 + 3 * 0x100;
const BRUNSLI_MAX_SAMPLING: i32 = 15;

const TAG_SIGNATURE: u32 = 0x1;
const TAG_HEADER: u32 = 0x2;
const TAG_META_DATA: u32 = 0x3;
const TAG_JPEG_INTERNALS: u32 = 0x4;
const TAG_QUANT_DATA: u32 = 0x5;
const TAG_HISTOGRAM_DATA: u32 = 0x6;
const TAG_DC_DATA: u32 = 0x7;
const TAG_AC_DATA: u32 = 0x8;
const TAG_ORIGINAL_JPG: u32 = 0x9;

const HEADER_WIDTH_TAG: usize = 0x1;
const HEADER_HEIGHT_TAG: usize = 0x2;
const HEADER_VERSION_COMP_TAG: usize = 0x3;
const HEADER_SUBSAMPLING_TAG: usize = 0x4;

const WIRING_VARINT: u8 = 0;
const WIRING_LENGTH_DELIMITED: u8 = 2;

const KNOWN_SECTION_TAGS: u32 = (1 << TAG_SIGNATURE)
    | (1 << TAG_HEADER)
    | (1 << TAG_META_DATA)
    | (1 << TAG_JPEG_INTERNALS)
    | (1 << TAG_QUANT_DATA)
    | (1 << TAG_HISTOGRAM_DATA)
    | (1 << TAG_DC_DATA)
    | (1 << TAG_AC_DATA)
    | (1 << TAG_ORIGINAL_JPG);
const KNOWN_HEADER_VARINT_TAGS: u32 = (1 << HEADER_WIDTH_TAG)
    | (1 << HEADER_HEIGHT_TAG)
    | (1 << HEADER_VERSION_COMP_TAG)
    | (1 << HEADER_SUBSAMPLING_TAG);

const SIGNATURE: [u8; 6] = [section_marker(TAG_SIGNATURE), 0x04, b'B', 0xd2, 0xd5, b'N'];

const fn section_marker(tag: u32) -> u8 {
    ((tag << 3) as u8) | WIRING_LENGTH_DELIMITED
}

type Res<T> = Result<T, String>;

fn err<T>(msg: &str) -> Res<T> {
    Err(format!("brunsli: {msg}"))
}

#[derive(Clone)]
pub(crate) struct QuantTable {
    pub values: [i32; DCT_BLOCK_SIZE],
    pub precision: i32,
    pub index: i32,
    pub is_last: bool,
}

impl Default for QuantTable {
    fn default() -> Self {
        Self { values: [0; DCT_BLOCK_SIZE], precision: 0, index: 0, is_last: true }
    }
}

#[derive(Clone)]
pub(crate) struct HuffmanCodeDef {
    pub counts: [i32; JPEG_HUFFMAN_MAX_BIT_LENGTH + 1],
    pub values: [i32; JPEG_HUFFMAN_ALPHABET_SIZE + 1],
    pub slot_id: i32,
    pub is_last: bool,
}

impl Default for HuffmanCodeDef {
    fn default() -> Self {
        Self {
            counts: [0; JPEG_HUFFMAN_MAX_BIT_LENGTH + 1],
            values: [0; JPEG_HUFFMAN_ALPHABET_SIZE + 1],
            slot_id: 0,
            is_last: true,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ScanComponent {
    pub comp_idx: usize,
    pub dc_tbl_idx: usize,
    pub ac_tbl_idx: usize,
}

#[derive(Clone, Default)]
pub(crate) struct ScanInfo {
    pub ss: i32,
    pub se: i32,
    pub ah: i32,
    pub al: i32,
    pub components: Vec<ScanComponent>,
    /// Strictly increasing block indexes (a `std::set<int>` in brunsli).
    pub reset_points: Vec<i32>,
    /// (block_idx, num_extra_zero_runs)
    pub extra_zero_runs: Vec<(i32, i32)>,
}

#[derive(Clone)]
pub(crate) struct Component {
    pub id: i32,
    pub h_samp_factor: i32,
    pub v_samp_factor: i32,
    pub quant_idx: usize,
    pub width_in_blocks: i32,
    pub height_in_blocks: i32,
    pub coeffs: Vec<i16>,
}

impl Default for Component {
    fn default() -> Self {
        Self {
            id: 0,
            h_samp_factor: 1,
            v_samp_factor: 1,
            quant_idx: 0,
            width_in_blocks: 0,
            height_in_blocks: 0,
            coeffs: Vec::new(),
        }
    }
}

pub(crate) struct JpegData<'a> {
    pub width: i32,
    pub height: i32,
    pub version: i32,
    pub max_h_samp_factor: i32,
    pub max_v_samp_factor: i32,
    pub mcu_rows: i32,
    pub mcu_cols: i32,
    pub restart_interval: i32,
    pub app_data: Vec<Vec<u8>>,
    pub com_data: Vec<Vec<u8>>,
    pub quant: Vec<QuantTable>,
    pub huffman_code: Vec<HuffmanCodeDef>,
    pub components: Vec<Component>,
    pub scan_info: Vec<ScanInfo>,
    pub marker_order: Vec<u8>,
    pub inter_marker_data: Vec<&'a [u8]>,
    pub tail_data: Vec<u8>,
    pub original_jpg: Option<&'a [u8]>,
    pub has_zero_padding_bit: bool,
    pub padding_bits: Vec<u8>,
}

impl<'a> JpegData<'a> {
    fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            version: 0,
            max_h_samp_factor: 1,
            max_v_samp_factor: 1,
            mcu_rows: 0,
            mcu_cols: 0,
            restart_interval: 0,
            app_data: Vec::new(),
            com_data: Vec::new(),
            quant: Vec::new(),
            huffman_code: Vec::new(),
            components: Vec::new(),
            scan_info: Vec::new(),
            marker_order: Vec::new(),
            inter_marker_data: Vec::new(),
            tail_data: Vec::new(),
            original_jpg: None,
            has_zero_padding_bit: false,
            padding_bits: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct ComponentMeta {
    context_offset: usize,
    v_samp: i32,
    context_bits: usize,
    width_in_blocks: usize,
    height_in_blocks: usize,
    block_state: Vec<u8>,
    quant: [i32; DCT_BLOCK_SIZE],
}

impl Default for ComponentMeta {
    fn default() -> Self {
        Self {
            context_offset: 0,
            v_samp: 1,
            context_bits: 0,
            width_in_blocks: 0,
            height_in_blocks: 0,
            block_state: Vec::new(),
            quant: [0; DCT_BLOCK_SIZE],
        }
    }
}

struct State<'a> {
    data: &'a [u8],
    pos: usize,
    tags_met: u32,
    tag: u32,
    section_end: usize,
    use_brotli: bool,
    meta: Vec<ComponentMeta>,
    context_map: Vec<u8>,
    entropy_codes: Vec<AnsDecodingData>,
    is_storage_allocated: bool,
    is_meta_warm: bool,
}

impl<'a> State<'a> {
    fn check_can_read(&self, required: usize) -> bool {
        self.data.len() >= required && self.pos <= self.data.len() - required
    }

    fn check_can_read_byte(&self) -> bool {
        self.pos < self.data.len()
    }

    fn read_byte(&mut self) -> u8 {
        let b = self.data[self.pos];
        self.pos += 1;
        b
    }

    fn decode_base128(&mut self) -> Option<usize> {
        let mut val: u64 = 0;
        let mut b: u64 = 0x80;
        let mut i = 0;
        while i < 9 && (b & 0x80) != 0 {
            if !self.check_can_read_byte() {
                return None;
            }
            b = u64::from(self.read_byte());
            val |= (b & 0x7f) << (i * 7);
            i += 1;
        }
        if b & 0x80 != 0 {
            return None;
        }
        usize::try_from(val).ok()
    }

    fn decode_data_length(&mut self) -> Option<usize> {
        let len = self.decode_base128()?;
        if self.check_can_read(len) { Some(len) } else { None }
    }
}

// ---------------------------------------------------------------------------------------------
// Bit-level helpers
// ---------------------------------------------------------------------------------------------

#[inline]
fn log2_floor_nonzero(n: u32) -> u32 {
    31 ^ n.leading_zeros()
}

fn decode_var_len_uint8(br: &mut BitReader) -> u32 {
    if br.read_bits(1) != 0 {
        let nbits = br.read_bits(3);
        if nbits == 0 {
            1
        } else {
            br.read_bits(nbits) + (1 << nbits)
        }
    } else {
        0
    }
}

fn decode_varint(br: &mut BitReader, max_bits: usize) -> u32 {
    let mut result = 0u32;
    for b in 0..max_bits {
        if b + 1 != max_bits && br.read_bits(1) == 0 {
            break;
        }
        result |= br.read_bits(1) << b;
    }
    result
}

fn decode_limited_varint(br: &mut BitReader, nbits: u32, max_symbols: usize) -> u64 {
    let mut bits = 0u64;
    let mut shift = 0u32;
    let mut b = 0;
    while b < max_symbols && br.read_bits(1) != 0 {
        let next_bits = u64::from(br.read_bits(nbits));
        bits |= next_bits << shift;
        shift += nbits;
        b += 1;
    }
    bits
}

// ---------------------------------------------------------------------------------------------
// Metadata
// ---------------------------------------------------------------------------------------------

fn generate_app0_marker(mut app0_status: u8) -> Vec<u8> {
    let mut m = vec![
        0xe0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00,
    ];
    m[9] = if app0_status & 1 != 0 { 2 } else { 1 };
    app0_status >>= 1;
    m[10] = app0_status & 0x3;
    app0_status >>= 2;
    let x_dens = APP0_DENSITIES[(app0_status & 7) as usize];
    m[11] = (x_dens >> 8) as u8;
    m[13] = m[11];
    m[12] = (x_dens & 0xff) as u8;
    m[14] = m[12];
    m
}

fn generate_app_marker(marker: u8, code: u8) -> Vec<u8> {
    match marker {
        0x80 => {
            let mut s = APP_DATA_E2.to_vec();
            s[84] = code;
            s
        }
        0x81 => {
            let mut s = APP_DATA_EC.to_vec();
            s[15] = code;
            s
        }
        _ => {
            let mut s = APP_DATA_EE.to_vec();
            s[10] = code;
            s
        }
    }
}

/// `std::string::substr(pos, n)` semantics (count clamped to the end).
fn substr(s: &[u8], pos: usize, n: usize) -> Vec<u8> {
    let end = pos.saturating_add(n).min(s.len());
    s.get(pos..end).map(|x| x.to_vec()).unwrap_or_default()
}

fn add_meta_data(metadata: &[u8], jpg: &mut JpegData) -> bool {
    let mut pos = 0usize;
    let mut short_marker_count = 0usize;
    while pos < metadata.len() {
        let marker = metadata[pos];
        pos += 1;
        if marker == 0xD9 {
            jpg.tail_data = metadata[pos..].to_vec();
            break;
        } else if marker < 0x40 {
            short_marker_count += 1;
            if short_marker_count > BRUNSLI_SHORT_MARKER_LIMIT {
                return false;
            }
            jpg.app_data.push(generate_app0_marker(marker));
        } else if (0x80..=0x82).contains(&marker) {
            short_marker_count += 1;
            if short_marker_count > BRUNSLI_SHORT_MARKER_LIMIT {
                return false;
            }
            if pos >= metadata.len() {
                return false;
            }
            let code = metadata[pos];
            pos += 1;
            jpg.app_data.push(generate_app_marker(marker, code));
        } else {
            if pos + 1 >= metadata.len() {
                return false;
            }
            let marker_len = (usize::from(metadata[pos]) << 8) + usize::from(metadata[pos + 1]);
            if marker == 0xFE {
                jpg.com_data.push(substr(metadata, pos, marker_len));
            } else if (marker >> 4) == 0x0E {
                jpg.app_data.push(substr(metadata, pos - 1, marker_len + 1));
            } else {
                return false;
            }
            pos += marker_len;
        }
    }
    true
}

// ---------------------------------------------------------------------------------------------
// JPEG internals / quant tables
// ---------------------------------------------------------------------------------------------

fn fill_quant_matrix(is_chroma: bool, q: u32) -> [u8; DCT_BLOCK_SIZE] {
    let input = &DEFAULT_QUANT_MATRIX[usize::from(is_chroma)];
    let mut dst = [0u8; DCT_BLOCK_SIZE];
    for i in 0..DCT_BLOCK_SIZE {
        let v = (u32::from(input[i]) * q + 32) >> 6;
        dst[i] = v.clamp(1, 255) as u8;
    }
    dst
}

fn decode_quant_tables(br: &mut BitReader, jpg: &mut JpegData) -> bool {
    if !br.read_more_input() {
        return false;
    }
    let have_internals_data = !jpg.quant.is_empty();
    let num_quant_tables = br.read_bits(2) as usize + 1;
    if jpg.quant.len() != num_quant_tables {
        return false;
    }
    for i in 0..num_quant_tables {
        let q = &mut jpg.quant[i];
        let mut data_precision = 0;
        if br.read_bits(1) == 0 {
            let short_code = br.read_bits(3) as usize;
            for k in 0..DCT_BLOCK_SIZE {
                q.values[k] = i32::from(STOCK_QUANT_TABLES[usize::from(i > 0)][short_code][k]);
            }
        } else {
            let q_factor = br.read_bits(6);
            let predictor = fill_quant_matrix(i > 0, q_factor);
            let mut delta: i32 = 0;
            for k in 0..DCT_BLOCK_SIZE {
                if !br.read_more_input() {
                    return false;
                }
                if br.read_bits(1) != 0 {
                    let sign = br.read_bits(1);
                    let diff = decode_varint(br, 16) as i32 + 1;
                    if sign != 0 {
                        delta -= diff;
                    } else {
                        delta += diff;
                    }
                }
                let j = JPEG_NATURAL_ORDER[k];
                let quant_value = i32::from(predictor[j]) + delta;
                q.values[j] = quant_value;
                if quant_value <= 0 {
                    return false;
                }
                if quant_value >= 256 {
                    data_precision = 1;
                }
                if quant_value >= 65536 {
                    return false;
                }
            }
        }
        if !have_internals_data {
            q.precision = data_precision;
            q.is_last = true;
            q.index = i as i32;
        } else if q.precision != data_precision {
            return false;
        }
    }
    for c in jpg.components.iter_mut() {
        c.quant_idx = br.read_bits(2) as usize;
        if c.quant_idx >= jpg.quant.len() {
            return false;
        }
    }
    true
}

fn decode_huffman_code(br: &mut BitReader, huff: &mut HuffmanCodeDef, is_known_last: bool) -> bool {
    if !br.read_more_input() {
        return false;
    }
    huff.slot_id = br.read_bits(2) as i32;
    let is_dc_table = br.read_bits(1) == 0;
    huff.slot_id += if is_dc_table { 0 } else { 0x10 };
    huff.is_last = is_known_last || br.read_bits(1) != 0;
    huff.counts[0] = 0;
    let found_match = br.read_bits(1);
    if found_match != 0 {
        let idx = br.read_bits(1) as usize;
        if is_dc_table {
            huff.counts[1..17].copy_from_slice(&STOCK_DC_HUFF_COUNTS[idx]);
            huff.values[..13].copy_from_slice(&STOCK_DC_HUFF_VALUES[idx]);
        } else {
            huff.counts[1..17].copy_from_slice(&STOCK_AC_HUFF_COUNTS[idx]);
            huff.values[..163].copy_from_slice(&STOCK_AC_HUFF_VALUES[idx]);
        }
        return true;
    }
    let mut total_count: i32 = 0;
    let mut space: i32 = 1 << JPEG_HUFFMAN_MAX_BIT_LENGTH;
    let max_len = br.read_bits(4) as usize + 1;
    let max_count = if is_dc_table { JPEG_DC_ALPHABET_SIZE } else { JPEG_HUFFMAN_ALPHABET_SIZE as i32 };
    space -= 1 << (JPEG_HUFFMAN_MAX_BIT_LENGTH - max_len);
    for i in 1..=max_len {
        let shift = JPEG_HUFFMAN_MAX_BIT_LENGTH - i;
        let count_limit = (max_count - total_count).min(space >> shift);
        if count_limit > 0 {
            let nbits = log2_floor_nonzero(count_limit as u32) + 1;
            let count = br.read_bits(nbits) as i32;
            if count > count_limit {
                return false;
            }
            huff.counts[i] = count;
            total_count += count;
            space -= count * (1 << shift);
        }
    }
    huff.counts[max_len] += 1;
    let mut values: Vec<u8> =
        if is_dc_table { DEFAULT_DC_VALUES.to_vec() } else { DEFAULT_AC_VALUES.to_vec() };
    for i in 0..total_count as usize {
        if !br.read_more_input() {
            return false;
        }
        let num_values = values.len();
        let nbits = if num_values <= 1 { 0 } else { log2_floor_nonzero((num_values - 1) as u32) + 1 };
        let code = decode_limited_varint(br, 2, ((nbits + 1) >> 1) as usize);
        if code >= values.len() as u64 {
            return false;
        }
        let value = values.remove(code as usize);
        huff.values[i] = i32::from(value);
    }
    huff.values[total_count as usize] = JPEG_HUFFMAN_ALPHABET_SIZE as i32;
    true
}

fn decode_scan_info(br: &mut BitReader, si: &mut ScanInfo) -> bool {
    if !br.read_more_input() {
        return false;
    }
    si.ss = br.read_bits(6) as i32;
    si.se = br.read_bits(6) as i32;
    si.ah = br.read_bits(4) as i32;
    si.al = br.read_bits(4) as i32;
    let n = br.read_bits(2) as usize + 1;
    si.components = vec![ScanComponent::default(); n];
    for c in si.components.iter_mut() {
        c.comp_idx = br.read_bits(2) as usize;
        c.dc_tbl_idx = br.read_bits(2) as usize;
        c.ac_tbl_idx = br.read_bits(2) as usize;
    }
    let mut last_block_idx: i64 = -1;
    while br.read_bits(1) != 0 {
        if !br.read_more_input() {
            return false;
        }
        let block_idx = last_block_idx + i64::from(decode_varint(br, 28)) + 1;
        si.reset_points.push(block_idx as i32);
        last_block_idx = block_idx;
        if last_block_idx > (1 << 30) {
            return false;
        }
    }
    last_block_idx = 0;
    let mut last_num = 0;
    while br.read_bits(1) != 0 {
        if !br.read_more_input() {
            return false;
        }
        let block_idx = last_block_idx + i64::from(decode_varint(br, 28));
        if block_idx > last_block_idx && last_num > 0 {
            si.extra_zero_runs.push((last_block_idx as i32, last_num));
            last_num = 0;
        }
        last_num += 1;
        last_block_idx = block_idx;
        if last_block_idx > (1 << 30) {
            return false;
        }
    }
    if last_num > 0 {
        si.extra_zero_runs.push((last_block_idx as i32, last_num));
    }
    true
}

fn padding_bits_limit(jpg: &JpegData) -> u64 {
    let num_blocks = ((jpg.width as u64 + 15) >> 3) * ((jpg.height as u64 + 15) >> 3);
    7 * num_blocks * jpg.components.len() as u64 + 256
}

fn decode_aux_data(br: &mut BitReader, jpg: &mut JpegData) -> bool {
    let mut have_dri = false;
    let mut num_scans = 0usize;
    let mut dht_count = 0usize;
    loop {
        if !br.read_more_input() {
            return false;
        }
        let marker = 0xc0 + br.read_bits(6) as u8;
        jpg.marker_order.push(marker);
        if marker == 0xc4 {
            dht_count += 1;
        }
        if marker == 0xdd {
            have_dri = true;
        }
        if marker == 0xda {
            num_scans += 1;
        }
        if marker == 0xd9 {
            break;
        }
    }
    if have_dri {
        jpg.restart_interval = br.read_bits(16) as i32;
    }
    let mut terminal_huffman_code_count = 0usize;
    let mut i = 0usize;
    loop {
        let is_known_last = br.read_bits(1) != 0;
        let mut huff = HuffmanCodeDef::default();
        if !decode_huffman_code(br, &mut huff, is_known_last) {
            return false;
        }
        if huff.is_last {
            terminal_huffman_code_count += 1;
        }
        jpg.huffman_code.push(huff);
        if is_known_last {
            break;
        }
        if i == MAX_DHT_MARKERS {
            return false;
        }
        i += 1;
    }
    if dht_count != terminal_huffman_code_count {
        return false;
    }
    jpg.scan_info = vec![ScanInfo::default(); num_scans];
    for si in jpg.scan_info.iter_mut() {
        if !decode_scan_info(br, si) {
            return false;
        }
    }
    let num_quant_tables = br.read_bits(2) as usize + 1;
    jpg.quant = vec![QuantTable::default(); num_quant_tables];
    for (i, q) in jpg.quant.iter_mut().enumerate() {
        q.index = br.read_bits(2) as i32;
        q.is_last = i == num_quant_tables - 1 || br.read_bits(1) != 0;
        q.precision = br.read_bits(4) as i32;
        if q.precision > 1 {
            return false;
        }
    }
    let comp_ids = br.read_bits(2);
    const MIN_REQUIRED: [usize; 4] = [3, 1, 3, 0];
    if jpg.components.len() < MIN_REQUIRED[comp_ids as usize] {
        return false;
    }
    match comp_ids {
        0 => {
            jpg.components[0].id = 1;
            jpg.components[1].id = 2;
            jpg.components[2].id = 3;
        }
        1 => jpg.components[0].id = 1,
        2 => {
            jpg.components[0].id = i32::from(b'R');
            jpg.components[1].id = i32::from(b'G');
            jpg.components[2].id = i32::from(b'B');
        }
        _ => {
            for c in jpg.components.iter_mut() {
                c.id = br.read_bits(8) as i32;
            }
        }
    }
    let n_size = decode_limited_varint(br, 8, 4);
    jpg.has_zero_padding_bit = n_size > 0;
    if n_size > 0 {
        if n_size > padding_bits_limit(jpg) {
            return false;
        }
        let n = n_size as usize;
        jpg.padding_bits = Vec::with_capacity(n);
        for _ in 0..n {
            if !br.read_more_input() {
                return false;
            }
            jpg.padding_bits.push(br.read_bits(1) as u8);
        }
    }
    true
}

// ---------------------------------------------------------------------------------------------
// DC / AC coefficient decoding
// ---------------------------------------------------------------------------------------------

#[inline]
fn adaptive_median(w: i32, n: i32, nw: i32) -> i32 {
    let mx = if w > n { w } else { n };
    let mn = w + n - mx;
    if nw > mx {
        mn
    } else if nw < mn {
        mx
    } else {
        n + w - nw
    }
}

fn decode_num_nonzeros(p: &mut [Prob; 63], ac: &mut ArithDecoder, input: &mut WordInput) -> usize {
    let mut val = 1usize;
    for _ in 0..6 {
        let pr = &mut p[val - 1];
        let bit = ac.read_bit(pr.get(), input);
        pr.add(bit);
        val = 2 * val + bit as usize;
    }
    val - 64
}

fn decode_dc(state: &mut State, jpg: &mut JpegData, input: &mut WordInput) -> Res<()> {
    let num_components = state.meta.len();
    let v0 = state.meta[0].v_samp.max(1) as usize;
    let mcu_rows = state.meta[0].height_in_blocks / v0;

    struct Dc {
        is_zero: Prob,
        is_empty_block: [Prob; 3],
        sign: [Prob; 9],
        first_extra_bit: [Prob; 10],
        prev_is_nonempty: Vec<i32>,
        prev_abs: Vec<i32>,
        prev_sign: Vec<i32>,
    }
    let mut comps: Vec<Dc> = state
        .meta
        .iter()
        .map(|m| Dc {
            is_zero: Prob::new(135),
            is_empty_block: [Prob::new(74); 3],
            sign: [Prob::new(128); 9],
            first_extra_bit: [Prob::new(150); 10],
            prev_is_nonempty: vec![1; m.width_in_blocks + 1],
            prev_abs: vec![0; m.width_in_blocks + 3],
            prev_sign: vec![0; m.width_in_blocks + 1],
        })
        .collect();

    let mut ac = ArithDecoder::new();
    let mut ans = AnsDecoder::new();
    ans.init(input);
    input.init_bit_reader();
    ac.init(input);

    for mcu_y in 0..mcu_rows {
        for i in 0..num_components {
            let c = &mut comps[i];
            let m = &mut state.meta[i];
            let coeffs = &mut jpg.components[i].coeffs;
            let ctx_base = i * NUM_AVRG_CONTEXTS;
            let width = m.width_in_blocks;
            let ac_stride = width * DCT_BLOCK_SIZE;
            let v_samp = m.v_samp as usize;
            let mut y = mcu_y * v_samp;
            for _iy in 0..v_samp {
                let row = y * width;
                for x in 0..width {
                    let is_empty_ctx = (c.prev_is_nonempty[x] + c.prev_is_nonempty[x + 1]) as usize;
                    let p = &mut c.is_empty_block[is_empty_ctx.min(2)];
                    let is_empty_block = ac.read_bit(p.get(), input) == 0;
                    p.add(u32::from(!is_empty_block));
                    c.prev_is_nonempty[x + 1] = i32::from(!is_empty_block);
                    m.block_state[row + x] = u8::from(is_empty_block);
                    let mut abs_val: i32 = 0;
                    let mut sign: i32 = 0;
                    if !is_empty_block {
                        let p = &mut c.is_zero;
                        let is_zero = ac.read_bit(p.get(), input);
                        p.add(is_zero);
                        if is_zero == 0 {
                            // WeightedAverageContextDC(&prev_abs[2], x)
                            let sum = 1
                                + c.prev_abs[x]
                                + c.prev_abs[x + 1]
                                + c.prev_abs[x + 2]
                                + c.prev_abs[x + 3];
                            let avg_ctx = if (sum >> MAX_AVERAGE_CONTEXT) != 0 {
                                MAX_AVERAGE_CONTEXT as usize
                            } else {
                                log2_floor_nonzero(sum as u32) as usize
                            };
                            let sign_ctx = (c.prev_sign[x + 1] * 3 + c.prev_sign[x]) as usize;
                            let sp = &mut c.sign[sign_ctx.min(8)];
                            sign = ac.read_bit(sp.get(), input) as i32;
                            sp.add(sign as u32);
                            let entropy_ix = *state
                                .context_map
                                .get(ctx_base + avg_ctx)
                                .ok_or("brunsli: context map index")?
                                as usize;
                            let code = ans.read_symbol(
                                state.entropy_codes.get(entropy_ix).ok_or("brunsli: entropy index")?,
                                input,
                            );
                            if code < NUM_DIRECT_CODES {
                                abs_val = code as i32 + 1;
                            } else {
                                let nbits = code - NUM_DIRECT_CODES;
                                let p = &mut c.first_extra_bit[nbits as usize];
                                let first_extra_bit = ac.read_bit(p.get(), input);
                                p.add(first_extra_bit);
                                let mut extra_bits_val = (first_extra_bit << nbits) as i32;
                                if nbits > 0 {
                                    extra_bits_val |= input.read_bits(nbits) as i32;
                                }
                                abs_val = NUM_DIRECT_CODES as i32 - 1 + (2 << nbits) + extra_bits_val;
                            }
                        }
                    }
                    c.prev_abs[x + 2] = abs_val;
                    c.prev_sign[x + 1] = if abs_val != 0 { sign + 1 } else { 0 };
                    let off = (row + x) * DCT_BLOCK_SIZE;
                    let pred = if y != 0 {
                        if x != 0 {
                            adaptive_median(
                                i32::from(coeffs[off - DCT_BLOCK_SIZE]),
                                i32::from(coeffs[off - ac_stride]),
                                i32::from(coeffs[off - ac_stride - DCT_BLOCK_SIZE]),
                            )
                        } else {
                            i32::from(coeffs[off - ac_stride])
                        }
                    } else if x != 0 {
                        i32::from(coeffs[off - DCT_BLOCK_SIZE])
                    } else {
                        0
                    };
                    coeffs[off] = ((1 - 2 * sign) * abs_val).wrapping_add(pred) as i16;
                }
                y += 1;
            }
        }
    }
    if !ans.check_crc() {
        return err("DC data CRC mismatch");
    }
    if input.error {
        return err("DC data truncated");
    }
    Ok(())
}

fn decode_coeff_order(input: &mut WordInput) -> Option<[usize; DCT_BLOCK_SIZE]> {
    let mut lehmer = [0i32; DCT_BLOCK_SIZE];
    const SPAN: usize = 16;
    let mut i = 0;
    while i < DCT_BLOCK_SIZE {
        if input.read_bits(1) == 0 {
            i += SPAN;
            continue;
        }
        let start = if i > 0 { i } else { 1 };
        let end = i + SPAN;
        for j in start..end {
            let mut v: i32 = 0;
            while v <= DCT_BLOCK_SIZE as i32 {
                let bits = input.read_bits(3) as i32;
                v += bits;
                if bits < 7 {
                    break;
                }
            }
            if v > DCT_BLOCK_SIZE as i32 {
                return None;
            }
            lehmer[j] = v;
        }
        i += SPAN;
    }
    let mut end = DCT_BLOCK_SIZE - 1;
    while end >= 1 && lehmer[end] == 0 {
        end -= 1;
    }
    if lehmer[end] == 1 {
        return None;
    }
    for l in lehmer.iter_mut().take(end + 1).skip(1) {
        if *l == 0 {
            return None;
        }
        *l -= 1;
    }
    let mut items: Vec<usize> = (0..DCT_BLOCK_SIZE).collect();
    let mut order = [0usize; DCT_BLOCK_SIZE];
    for k in 0..DCT_BLOCK_SIZE {
        let index = lehmer[k];
        if index < 0 || index as usize >= items.len() {
            return None;
        }
        order[k] = JPEG_NATURAL_ORDER[items.remove(index as usize)];
    }
    Some(order)
}

const SQRT2_FIXED_POINT: i32 = 11585; // (int)(1.414213562 * 8192)
const AC_PREDICT_PRECISION: i64 = 1 << 13;

#[inline]
fn ac_predict_context(p_orig: i64) -> i32 {
    const MAX_PRED: u64 = (1 << (MAX_AVERAGE_CONTEXT + 1)) - 1;
    if p_orig >= 0 {
        let p = (p_orig as u64) << 1;
        if p > MAX_PRED {
            return MAX_AVERAGE_CONTEXT;
        }
        log2_floor_nonzero((p + 1) as u32) as i32
    } else {
        let p = (p_orig.wrapping_neg() as u64) << 1;
        if p > MAX_PRED {
            -MAX_AVERAGE_CONTEXT
        } else {
            -(log2_floor_nonzero((p + 1) as u32) as i32)
        }
    }
}

/// Shared by `ACPredictContextRow` (stride 8) and `ACPredictContextCol` (stride 1).
#[inline]
fn ac_predict(coeffs: &[i16], prev: usize, cur: usize, stride: usize, mult: &[i32]) -> i32 {
    let mut delta: i64 = 0;
    for t in 1..8 {
        let a = coeffs[cur + t * stride];
        let b = coeffs[prev + t * stride];
        let term = if t & 1 == 1 { a.wrapping_add(b) } else { a.wrapping_sub(b) };
        delta += i64::from(term) * i64::from(mult[t]);
    }
    ac_predict_context(i64::from(coeffs[prev]) - delta / AC_PREDICT_PRECISION)
}

fn decode_ac(state: &mut State, jpg: &mut JpegData, input: &mut WordInput) -> Res<()> {
    let num_components = state.meta.len();
    let v0 = state.meta[0].v_samp.max(1) as usize;
    let mcu_rows = state.meta[0].height_in_blocks / v0;

    struct Ac {
        order: [usize; DCT_BLOCK_SIZE],
        mult_row: [i32; DCT_BLOCK_SIZE],
        mult_col: [i32; DCT_BLOCK_SIZE],
        is_zero: Vec<Prob>,
        sign: Vec<Prob>,
        num_nonzero: Box<[[Prob; 63]; 32]>,
        first_extra_bit: Vec<Prob>,
        prev_num_nonzeros: Vec<i32>,
        prev_abs: Vec<i32>,
        prev_sign: Vec<i32>,
    }
    let mut comps: Vec<Ac> = Vec::with_capacity(num_components);
    for m in state.meta.iter() {
        let w = m.width_in_blocks;
        let q = &m.quant;
        let mut mult_row = [0i32; DCT_BLOCK_SIZE];
        let mut mult_col = [0i32; DCT_BLOCK_SIZE];
        for y in 0..8 {
            for x in 0..8 {
                let (d1, d2) = (q[y * 8], q[x]);
                if d1 == 0 || d2 == 0 {
                    return err("zero quantizer");
                }
                mult_row[x + 8 * y] = q[x + 8 * y].wrapping_mul(SQRT2_FIXED_POINT) / d1;
                mult_col[x * 8 + y] = q[x + 8 * y].wrapping_mul(SQRT2_FIXED_POINT) / d2;
            }
        }
        let mut is_zero = vec![Prob::new(0); 11 * DCT_BLOCK_SIZE];
        for i in 0..11 {
            for k in 0..DCT_BLOCK_SIZE {
                let v = i32::from(INIT_PROB[k]) + 9 * (i as i32 - 7);
                is_zero[i * DCT_BLOCK_SIZE + k] = Prob::new(v as u8);
            }
        }
        let n_sign = (2 * MAX_AVERAGE_CONTEXT as usize + 1) * DCT_BLOCK_SIZE;
        let mut sign = Vec::with_capacity(n_sign);
        for i in 0..n_sign {
            let v = if i < MAX_AVERAGE_CONTEXT as usize * DCT_BLOCK_SIZE {
                108
            } else if i < (MAX_AVERAGE_CONTEXT as usize + 1) * DCT_BLOCK_SIZE {
                128
            } else {
                148
            };
            sign.push(Prob::new(v));
        }
        let mut num_nonzero = Box::new([[Prob::new(0); 63]; 32]);
        for i in 0..32 {
            for j in 0..63 {
                num_nonzero[i][j] = Prob::new(INIT_PROB_NONZERO[i][j]);
            }
        }
        comps.push(Ac {
            order: [0; DCT_BLOCK_SIZE],
            mult_row,
            mult_col,
            is_zero,
            sign,
            num_nonzero,
            first_extra_bit: vec![Prob::new(158); 10 * DCT_BLOCK_SIZE],
            prev_num_nonzeros: vec![0; w + 1],
            prev_abs: vec![0; DCT_BLOCK_SIZE * 2 * (w + 3)],
            prev_sign: vec![0; DCT_BLOCK_SIZE * (w + 1)],
        });
    }

    let mut ac = ArithDecoder::new();
    let mut ans = AnsDecoder::new();
    ans.init(input);
    input.init_bit_reader();
    ac.init(input);

    for c in comps.iter_mut() {
        c.order = decode_coeff_order(input).ok_or("brunsli: invalid coefficient order")?;
    }

    for mcu_y in 0..mcu_rows {
        for i in 0..num_components {
            let c = &mut comps[i];
            let m = &state.meta[i];
            let coeffs = &mut jpg.components[i].coeffs;
            let ctx_base = m.context_offset * NUM_AVRG_CONTEXTS;
            let context_bits = m.context_bits;
            let width = m.width_in_blocks;
            let ac_stride = width * DCT_BLOCK_SIZE;
            let v_samp = m.v_samp as usize;
            let mut y = mcu_y * v_samp;
            let half = ((width + 3) * DCT_BLOCK_SIZE) as isize;
            let mut prev_row_delta: isize = if y & 1 == 1 { -half } else { half };
            for _iy in 0..v_samp {
                let row = y * width;
                let mut prev_sgn = DCT_BLOCK_SIZE;
                let mut prev_abs = ((y & 1) * (width + 3) + 2) * DCT_BLOCK_SIZE;
                for x in 0..width {
                    let cbase = (row + x) * DCT_BLOCK_SIZE;
                    let is_empty_block = m.block_state[row + x] != 0;
                    let mut last_nz = 0usize;
                    if !is_empty_block {
                        let pnn = &c.prev_num_nonzeros;
                        let nonzero_ctx = if y == 0 {
                            pnn[x] >> 1
                        } else if x == 0 {
                            pnn[1] >> 1
                        } else {
                            (pnn[x] + pnn[x + 1] + 1) >> 2
                        } as usize;
                        last_nz = decode_num_nonzeros(&mut c.num_nonzero[nonzero_ctx.min(31)], &mut ac, input);
                    }
                    for k in (last_nz + 1..DCT_BLOCK_SIZE).rev() {
                        c.prev_sign[prev_sgn + k] = 0;
                        c.prev_abs[prev_abs + k] = 0;
                    }
                    let mut num_nonzeros = 0usize;
                    for k in (1..=last_nz).rev() {
                        let mut is_zero = 0;
                        if k < last_nz {
                            let bucket = NONZERO_BUCKETS[num_nonzeros - 1] as usize;
                            let p = &mut c.is_zero[bucket * DCT_BLOCK_SIZE + k];
                            is_zero = ac.read_bit(p.get(), input);
                            p.add(is_zero);
                        }
                        let mut abs_val: i32 = 0;
                        let mut sign: i32 = 1;
                        let k_nat = c.order[k];
                        if is_zero == 0 {
                            let mut avg_ctx: i32 = 0;
                            let mut sign_ctx: i32 = MAX_AVERAGE_CONTEXT;
                            if k_nat < 8 {
                                if y > 0 {
                                    let ctx = ac_predict(
                                        coeffs,
                                        cbase - ac_stride + k_nat,
                                        cbase + k_nat,
                                        8,
                                        &c.mult_col[k_nat * 8..k_nat * 8 + 8],
                                    );
                                    avg_ctx = ctx.abs();
                                    sign_ctx += ctx;
                                }
                            } else if (k_nat & 7) == 0 {
                                if x > 0 {
                                    let ctx = ac_predict(
                                        coeffs,
                                        cbase - DCT_BLOCK_SIZE + k_nat,
                                        cbase + k_nat,
                                        1,
                                        &c.mult_row[k_nat..k_nat + 8],
                                    );
                                    avg_ctx = ctx.abs();
                                    sign_ctx += ctx;
                                }
                            } else {
                                let pa = &c.prev_abs;
                                let b = prev_abs + k;
                                let d = (b as isize + prev_row_delta) as usize;
                                let sum = 4
                                    + pa[b]
                                    + (pa[b - DCT_BLOCK_SIZE] + pa[d]) * 2
                                    + pa[b - 2 * DCT_BLOCK_SIZE]
                                    + pa[d - DCT_BLOCK_SIZE]
                                    + pa[d + DCT_BLOCK_SIZE];
                                avg_ctx = if (sum >> (MAX_AVERAGE_CONTEXT + 2)) != 0 {
                                    MAX_AVERAGE_CONTEXT
                                } else {
                                    log2_floor_nonzero(sum as u32) as i32 - 2
                                };
                                sign_ctx = c.prev_sign[prev_sgn + k] * 3
                                    + c.prev_sign[prev_sgn + k - DCT_BLOCK_SIZE];
                            }
                            let sign_ctx = sign_ctx as usize * DCT_BLOCK_SIZE + k;
                            let sp = c.sign.get_mut(sign_ctx).ok_or("brunsli: sign context")?;
                            let s = ac.read_bit(sp.get(), input);
                            sp.add(s);
                            c.prev_sign[prev_sgn + k] = s as i32 + 1;
                            sign = 1 - 2 * s as i32;
                            let z_dens_ctx = NUM_NONZERO_CONTEXT[context_bits][num_nonzeros] as usize
                                + FREQ_CONTEXT[context_bits][k] as usize;
                            let histo_ix = z_dens_ctx * NUM_AVRG_CONTEXTS + avg_ctx as usize;
                            let entropy_ix = *state
                                .context_map
                                .get(ctx_base + histo_ix)
                                .ok_or("brunsli: context map index")?
                                as usize;
                            let code = ans.read_symbol(
                                state.entropy_codes.get(entropy_ix).ok_or("brunsli: entropy index")?,
                                input,
                            );
                            if code < NUM_DIRECT_CODES {
                                abs_val = code as i32 + 1;
                            } else {
                                let nbits = code - NUM_DIRECT_CODES;
                                let p = &mut c.first_extra_bit[k * 10 + nbits as usize];
                                let first_extra_bit = ac.read_bit(p.get(), input);
                                p.add(first_extra_bit);
                                let mut extra_bits_val = (first_extra_bit << nbits) as i32;
                                if nbits > 0 {
                                    extra_bits_val |= input.read_bits(nbits) as i32;
                                }
                                abs_val = NUM_DIRECT_CODES as i32 - 1 + (2 << nbits) + extra_bits_val;
                            }
                            num_nonzeros += 1;
                        } else {
                            c.prev_sign[prev_sgn + k] = 0;
                        }
                        coeffs[cbase + k_nat] = (sign * abs_val) as i16;
                        c.prev_abs[prev_abs + k] = abs_val;
                    }
                    c.prev_num_nonzeros[x + 1] = num_nonzeros as i32;
                    prev_sgn += DCT_BLOCK_SIZE;
                    prev_abs += DCT_BLOCK_SIZE;
                }
                prev_row_delta = -prev_row_delta;
                y += 1;
            }
        }
    }
    if !ans.check_crc() {
        return err("AC data CRC mismatch");
    }
    if input.error {
        return err("AC data truncated");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------------------------

fn div_ceil(a: i32, b: i32) -> i32 {
    (a + b - 1) / b
}

fn update_subsampling_derivatives(jpg: &mut JpegData) -> bool {
    for c in jpg.components.iter() {
        jpg.max_h_samp_factor = jpg.max_h_samp_factor.max(c.h_samp_factor);
        jpg.max_v_samp_factor = jpg.max_v_samp_factor.max(c.v_samp_factor);
    }
    jpg.mcu_rows = div_ceil(jpg.height, jpg.max_v_samp_factor * 8);
    jpg.mcu_cols = div_ceil(jpg.width, jpg.max_h_samp_factor * 8);
    for c in jpg.components.iter_mut() {
        c.width_in_blocks = jpg.mcu_cols * c.h_samp_factor;
        c.height_in_blocks = jpg.mcu_rows * c.v_samp_factor;
        let num_blocks = i64::from(c.width_in_blocks) * i64::from(c.height_in_blocks);
        if num_blocks > BRUNSLI_MAX_NUM_BLOCKS {
            return false;
        }
    }
    true
}

fn decode_header<'a>(state: &mut State<'a>, jpg: &mut JpegData<'a>) -> Res<bool> {
    if !state.check_can_read_byte() || state.read_byte() != section_marker(TAG_HEADER) {
        return err("invalid header section");
    }
    state.tags_met |= 1 << TAG_HEADER;
    let marker_len = state.decode_data_length().ok_or("brunsli: invalid header length")?;
    let marker_end = state.pos + marker_len;
    let mut tags_met: u32 = 0;
    let mut varint_values = [0usize; 16];
    while state.pos < marker_end {
        let marker = state.read_byte();
        let tag = (marker >> 3) as usize;
        if tag == 0 || tag > 15 {
            return err("invalid header tag");
        }
        let tag_bit = 1u32 << tag;
        let wiring_type = marker & 7;
        if wiring_type != WIRING_VARINT && wiring_type != WIRING_LENGTH_DELIMITED {
            return err("invalid header wiring type");
        }
        if tags_met & tag_bit != 0 {
            return err("duplicate header tag");
        }
        tags_met |= tag_bit;
        let is_varint = wiring_type == WIRING_VARINT;
        if KNOWN_HEADER_VARINT_TAGS & tag_bit != 0 && !is_varint {
            return err("invalid header field");
        }
        let value = state.decode_base128().ok_or("brunsli: invalid header varint")?;
        if is_varint {
            varint_values[tag] = value;
        } else {
            if !state.check_can_read(value) {
                return err("truncated header");
            }
            state.pos += value;
        }
    }
    if state.pos != marker_end {
        return err("header length mismatch");
    }
    if tags_met & (1 << HEADER_VERSION_COMP_TAG) == 0 {
        return err("missing version");
    }
    let version_and_comp_count = varint_values[HEADER_VERSION_COMP_TAG];
    let version = version_and_comp_count >> 2;
    jpg.version = version.min(i32::MAX as usize) as i32;
    if version == 1 {
        jpg.width = 0;
        jpg.height = 0;
        return Ok(true); // fallback mode
    }
    if version != 0 {
        return err("unknown version");
    }
    state.tags_met |= 1 << TAG_ORIGINAL_JPG;
    if tags_met & (1 << HEADER_WIDTH_TAG) == 0 || tags_met & (1 << HEADER_HEIGHT_TAG) == 0 {
        return err("missing dimensions");
    }
    let width = varint_values[HEADER_WIDTH_TAG];
    let height = varint_values[HEADER_HEIGHT_TAG];
    if width == 0 || height == 0 || width > MAX_DIM_PIXELS || height > MAX_DIM_PIXELS {
        return err("invalid dimensions");
    }
    jpg.width = width as i32;
    jpg.height = height as i32;
    let num_components = (version_and_comp_count & 3) + 1;
    jpg.components = vec![Component::default(); num_components];
    if tags_met & (1 << HEADER_SUBSAMPLING_TAG) == 0 {
        return err("missing subsampling");
    }
    let mut subsampling_code = varint_values[HEADER_SUBSAMPLING_TAG];
    for c in jpg.components.iter_mut() {
        c.v_samp_factor = (subsampling_code & 0xF) as i32 + 1;
        subsampling_code >>= 4;
        c.h_samp_factor = (subsampling_code & 0xF) as i32 + 1;
        subsampling_code >>= 4;
        if c.v_samp_factor > BRUNSLI_MAX_SAMPLING || c.h_samp_factor > BRUNSLI_MAX_SAMPLING {
            return err("invalid sampling factor");
        }
    }
    if !update_subsampling_derivatives(jpg) {
        return err("image too large");
    }
    // PrepareMeta
    state.meta = jpg
        .components
        .iter()
        .map(|c| ComponentMeta {
            v_samp: c.v_samp_factor,
            width_in_blocks: (jpg.mcu_cols * c.h_samp_factor) as usize,
            height_in_blocks: (jpg.mcu_rows * c.v_samp_factor) as usize,
            ..Default::default()
        })
        .collect();
    Ok(false)
}

fn decode_meta_data_section(state: &mut State, jpg: &mut JpegData) -> bool {
    if state.pos == state.section_end {
        return true;
    }
    if state.pos + 1 == state.section_end {
        let b = state.read_byte();
        return add_meta_data(&[b], jpg);
    }
    let Some(metadata_size) = state.decode_base128() else { return false };
    if state.section_end <= state.pos {
        return false;
    }
    let compressed = &state.data[state.pos..state.section_end];
    let mut metadata = if state.use_brotli {
        // Same sanity check as brunsli before allocating the output.
        let is_suspicious = metadata_size >= (1 << 30) || (metadata_size >> 12) > compressed.len();
        if is_suspicious && !crate::codecs::brotli::validate(compressed, metadata_size) {
            return false;
        }
        // BrotliDecoderDecompress into a zero-filled buffer of `metadata_size` bytes; brunsli
        // keeps the buffer size even if fewer bytes were decoded.
        match crate::codecs::brotli::decompress_bounded(compressed, metadata_size) {
            Ok(m) => m,
            Err(_) => return false,
        }
    } else {
        // precomp's non-brotli variant memcpy()s the section verbatim into a buffer of
        // `metadata_size` bytes; its encoder always stores exactly that many bytes.
        if compressed.len() > metadata_size {
            return false;
        }
        compressed.to_vec()
    };
    metadata.resize(metadata_size, 0);
    if !add_meta_data(&metadata, jpg) {
        return false;
    }
    state.pos = state.section_end;
    true
}

fn decode_jpeg_internals_section<'a>(state: &mut State<'a>, jpg: &mut JpegData<'a>) -> bool {
    if state.pos == state.section_end {
        return false;
    }
    let section_len = state.section_end - state.pos;
    let mut br = BitReader::new(&state.data[state.pos..state.section_end]);
    if !decode_aux_data(&mut br, jpg) {
        return false;
    }
    let tail_length = br.jump_to_byte_boundary();
    if tail_length < 0 {
        return false;
    }
    let consumed = section_len - tail_length as usize;
    state.pos += consumed;
    for i in 0..jpg.marker_order.len() {
        if jpg.marker_order[i] != 0xff {
            continue;
        }
        let Some(data_size) = state.decode_data_length() else { return false };
        jpg.inter_marker_data.push(&state.data[state.pos..state.pos + data_size]);
        state.pos += data_size;
    }
    true
}

fn decode_quant_data_section(state: &mut State, jpg: &mut JpegData) -> bool {
    if state.pos == state.section_end {
        return false;
    }
    let section_len = state.section_end - state.pos;
    let mut br = BitReader::new(&state.data[state.pos..state.section_end]);
    if !decode_quant_tables(&mut br, jpg) {
        return false;
    }
    if br.jump_to_byte_boundary() != 0 {
        return false;
    }
    state.pos += section_len;
    true
}

fn decode_histogram_data_section(state: &mut State, jpg: &JpegData) -> bool {
    if state.pos == state.section_end {
        return false;
    }
    let num_components = jpg.components.len();
    let section_len = state.section_end - state.pos;
    let mut br = BitReader::new(&state.data[state.pos..state.section_end]);
    let mut num_contexts = num_components;
    for i in 0..num_components {
        let scheme = br.read_bits(3);
        if scheme >= NUM_SCHEMES {
            return false;
        }
        state.meta[i].context_bits = scheme as usize;
        state.meta[i].context_offset = num_contexts;
        num_contexts += NUM_NONZERO_CONTEXT_SKIP[scheme as usize] as usize;
    }
    let num_histograms = decode_var_len_uint8(&mut br) as usize + 1;
    state.context_map = vec![0u8; num_contexts * NUM_AVRG_CONTEXTS];
    if !decode_context_map(num_histograms, &mut state.context_map, &mut br) {
        return false;
    }
    state.entropy_codes = Vec::with_capacity(num_histograms);
    for _ in 0..num_histograms {
        match AnsDecodingData::read_from_bit_stream(COEFF_ALPHABET_SIZE, &mut br) {
            Some(d) => state.entropy_codes.push(d),
            None => return false,
        }
    }
    if br.jump_to_byte_boundary() != 0 {
        return false;
    }
    state.pos += section_len;
    true
}

fn warmup_meta(state: &mut State, jpg: &mut JpegData) -> Res<()> {
    if !state.is_storage_allocated {
        state.is_storage_allocated = true;
        for (i, m) in state.meta.iter_mut().enumerate() {
            let num_blocks = m.width_in_blocks * m.height_in_blocks;
            jpg.components[i].coeffs = vec![0i16; num_blocks * DCT_BLOCK_SIZE];
            m.block_state = vec![0u8; num_blocks];
        }
    }
    if !state.is_meta_warm {
        state.is_meta_warm = true;
        for (c, m) in state.meta.iter_mut().enumerate() {
            let qi = jpg.components[c].quant_idx;
            let q = jpg.quant.get(qi).ok_or("brunsli: quant index")?;
            m.quant = q.values;
        }
    }
    Ok(())
}

fn process_section<'a>(state: &mut State<'a>, jpg: &mut JpegData<'a>) -> Res<()> {
    let tag_bit = 1u32 << state.tag;
    if KNOWN_SECTION_TAGS & tag_bit == 0 {
        state.pos = state.section_end;
        return Ok(());
    }
    let has = |s: &State, t: u32| s.tags_met & (1 << t) != 0;
    match state.tag {
        TAG_META_DATA => {
            if !decode_meta_data_section(state, jpg) {
                return err("invalid metadata section");
            }
        }
        TAG_JPEG_INTERNALS => {
            if !decode_jpeg_internals_section(state, jpg) {
                return err("invalid JPEG internals section");
            }
        }
        TAG_QUANT_DATA => {
            if !has(state, TAG_JPEG_INTERNALS) || !decode_quant_data_section(state, jpg) {
                return err("invalid quant data section");
            }
        }
        TAG_HISTOGRAM_DATA => {
            if !has(state, TAG_JPEG_INTERNALS) || !decode_histogram_data_section(state, jpg) {
                return err("invalid histogram section");
            }
        }
        TAG_DC_DATA => {
            if !has(state, TAG_HISTOGRAM_DATA) || !has(state, TAG_QUANT_DATA) {
                return err("DC section out of order");
            }
            warmup_meta(state, jpg)?;
            let mut input = WordInput::new(&state.data[state.pos..state.section_end]);
            decode_dc(state, jpg, &mut input)?;
            if input.len != input.pos {
                return err("DC section length mismatch");
            }
            state.pos = state.section_end;
        }
        TAG_AC_DATA => {
            if !has(state, TAG_DC_DATA) {
                return err("AC section out of order");
            }
            warmup_meta(state, jpg)?;
            let mut input = WordInput::new(&state.data[state.pos..state.section_end]);
            decode_ac(state, jpg, &mut input)?;
            if input.len != input.pos {
                return err("AC section length mismatch");
            }
            state.pos = state.section_end;
        }
        _ => return err("unexpected section"),
    }
    if state.pos != state.section_end {
        return err("section length mismatch");
    }
    Ok(())
}

/// `BrunsliDecodeJpeg`: parses a brunsli stream into `JpegData`.
fn brunsli_decode_jpeg<'a>(data: &'a [u8], use_brotli: bool) -> Res<JpegData<'a>> {
    let mut jpg = JpegData::new();
    let mut state = State {
        data,
        pos: 0,
        tags_met: 0,
        tag: 0,
        section_end: 0,
        use_brotli,
        meta: Vec::new(),
        context_map: Vec::new(),
        entropy_codes: Vec::new(),
        is_storage_allocated: false,
        is_meta_warm: false,
    };
    // SIGNATURE
    if !state.check_can_read(SIGNATURE.len()) {
        return err("not enough data");
    }
    if data[..SIGNATURE.len()] != SIGNATURE {
        return err("invalid signature");
    }
    state.pos += SIGNATURE.len();
    state.tags_met |= 1 << TAG_SIGNATURE;
    // HEADER
    if decode_header(&mut state, &mut jpg)? {
        // FALLBACK: original JPEG stored verbatim.
        if !state.check_can_read_byte() || state.read_byte() != section_marker(TAG_ORIGINAL_JPG) {
            return err("invalid fallback section");
        }
        let jpg_len = state.decode_data_length().ok_or("brunsli: invalid fallback length")?;
        jpg.original_jpg = Some(&data[state.pos..state.pos + jpg_len]);
        state.pos += jpg_len;
    } else {
        loop {
            // ParseSection
            if !state.check_can_read_byte() {
                if state.tags_met & (1 << TAG_AC_DATA) == 0 {
                    return err("not enough data");
                }
                break;
            }
            let marker = state.read_byte();
            let tag = u32::from(marker >> 3);
            if tag == 0 || tag > 15 {
                return err("invalid section tag");
            }
            let tag_bit = 1u32 << tag;
            let wiring_type = marker & 7;
            let is_section = wiring_type == WIRING_LENGTH_DELIMITED;
            if wiring_type != WIRING_VARINT && wiring_type != WIRING_LENGTH_DELIMITED {
                return err("invalid wiring type");
            }
            if state.tags_met & tag_bit != 0 {
                return err("duplicate section");
            }
            state.tags_met |= tag_bit;
            if !is_section {
                if KNOWN_SECTION_TAGS & tag_bit != 0 {
                    return err("invalid section");
                }
                state.decode_base128().ok_or("brunsli: invalid varint")?;
                continue;
            }
            let marker_len = state.decode_data_length().ok_or("brunsli: invalid section length")?;
            state.tag = tag;
            state.section_end = state.pos + marker_len;
            process_section(&mut state, &mut jpg)?;
        }
    }
    if state.pos != data.len() {
        return err("trailing data");
    }
    Ok(jpg)
}

/// Decodes a brunsli stream (as stored by precomp 0.4.8 for JPG streams with the brunsli flag)
/// back to the original JPEG file bytes (`BrunsliDecodeJpeg` + `WriteJpeg`).
pub fn decode_jpeg(data: &[u8], use_brotli: bool) -> Result<Vec<u8>, String> {
    let jpg = brunsli_decode_jpeg(data, use_brotli)?;
    let mut out = Vec::with_capacity(data.len() * 2 + 1024);
    writer::write_jpeg(&jpg, &mut out)?;
    Ok(out)
}
