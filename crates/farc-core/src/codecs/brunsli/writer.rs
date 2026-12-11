//! `WriteJpeg`: serializes decoded `JpegData` back to the original JPEG byte stream
//! (port of brunsli `dec/jpeg_data_writer.cc` + `dec/jpeg_bit_writer.h`).

use super::tables::JPEG_NATURAL_ORDER;
use super::{JpegData, ScanInfo};

const DCT_BLOCK_SIZE: usize = 64;
const JPEG_PRECISION: u8 = 8;
const JPEG_MAX_CORRECTION_BITS: usize = 1 << 16;
const MAX_HUFFMAN_TABLES: usize = 4;
const MAX_COMPONENTS: usize = 4;
const BW_LEN: usize = 1 << 17;

type Res<T> = Result<T, String>;

fn fail<T>(msg: &str) -> Res<T> {
    Err(format!("brunsli: failed to write JPEG ({msg})"))
}

#[inline]
fn log2_floor_nonzero(n: u32) -> i32 {
    (31 ^ n.leading_zeros()) as i32
}

#[derive(Clone)]
struct HuffmanCodeTable {
    depth: [i32; 256],
    code: [i32; 256],
}

impl Default for HuffmanCodeTable {
    fn default() -> Self {
        Self { depth: [0; 256], code: [0; 256] }
    }
}

fn build_huffman_code_table(counts: &[i32; 17], values: &[i32; 257], table: &mut HuffmanCodeTable) -> bool {
    let mut huff_code = [0i32; 256];
    let mut huff_size = [0i32; 257];
    let mut p: usize = 0;
    for l in 1..=16usize {
        let i = counts[l];
        if i < 0 || p + i as usize > 257 {
            return false;
        }
        for _ in 0..i {
            huff_size[p] = l as i32;
            p += 1;
        }
    }
    if p == 0 {
        return true;
    }
    let last_p = p - 1;
    huff_size[last_p] = 0;
    let mut code: i32 = 0;
    let mut si = huff_size[0];
    p = 0;
    while huff_size[p] != 0 {
        while huff_size[p] == si {
            if p >= 256 {
                return false;
            }
            huff_code[p] = code;
            p += 1;
            code = code.wrapping_add(1);
        }
        code = code.wrapping_shl(1);
        si += 1;
    }
    for p in 0..last_p {
        let i = values[p];
        if !(0..256).contains(&i) {
            return false;
        }
        table.depth[i as usize] = huff_size[p];
        table.code[i as usize] = huff_code[p];
    }
    true
}

fn encode_sof(jpg: &JpegData, marker: u8, out: &mut Vec<u8>) -> bool {
    let n_comps = jpg.components.len();
    let marker_len = 8 + 3 * n_comps;
    out.extend_from_slice(&[
        0xff,
        marker,
        (marker_len >> 8) as u8,
        marker_len as u8,
        JPEG_PRECISION,
        (jpg.height >> 8) as u8,
        jpg.height as u8,
        (jpg.width >> 8) as u8,
        jpg.width as u8,
        n_comps as u8,
    ]);
    for c in jpg.components.iter() {
        out.push(c.id as u8);
        out.push(((c.h_samp_factor << 4) | c.v_samp_factor) as u8);
        match jpg.quant.get(c.quant_idx) {
            Some(q) => out.push(q.index as u8),
            None => return false,
        }
    }
    true
}

fn encode_sos(jpg: &JpegData, scan_info: &ScanInfo, out: &mut Vec<u8>) -> bool {
    let n_scans = scan_info.components.len();
    let marker_len = 6 + 2 * n_scans;
    out.extend_from_slice(&[0xFF, 0xDA, (marker_len >> 8) as u8, marker_len as u8, n_scans as u8]);
    for si in scan_info.components.iter() {
        let Some(c) = jpg.components.get(si.comp_idx) else { return false };
        out.push(c.id as u8);
        out.push(((si.dc_tbl_idx << 4) + si.ac_tbl_idx) as u8);
    }
    out.push(scan_info.ss as u8);
    out.push(scan_info.se as u8);
    out.push(((scan_info.ah << 4) | scan_info.al) as u8);
    true
}

fn encode_dht(
    jpg: &JpegData,
    dht_index: &mut usize,
    out: &mut Vec<u8>,
    dc_huff_table: &mut [HuffmanCodeTable],
    ac_huff_table: &mut [HuffmanCodeTable],
) -> bool {
    let huffman_code = &jpg.huffman_code;
    let mut marker_len: usize = 2;
    for huff in huffman_code.iter().skip(*dht_index) {
        marker_len += 16;
        for &c in huff.counts.iter() {
            marker_len = marker_len.wrapping_add(c as usize);
        }
        if huff.is_last {
            break;
        }
    }
    out.extend_from_slice(&[0xff, 0xc4, (marker_len >> 8) as u8, marker_len as u8]);
    loop {
        let idx = *dht_index;
        *dht_index += 1;
        let Some(huff) = huffman_code.get(idx) else { return false };
        let mut index = huff.slot_id as usize;
        let table = if index & 0x10 != 0 {
            index -= 0x10;
            ac_huff_table.get_mut(index)
        } else {
            dc_huff_table.get_mut(index)
        };
        let Some(table) = table else { return false };
        if !build_huffman_code_table(&huff.counts, &huff.values, table) {
            return false;
        }
        let mut total_count: usize = 0;
        let mut max_length = 0usize;
        for (i, &c) in huff.counts.iter().enumerate() {
            if c != 0 {
                max_length = i;
            }
            total_count = total_count.wrapping_add(c as usize);
        }
        if total_count == 0 || total_count > 257 {
            return false;
        }
        total_count -= 1;
        out.push(huff.slot_id as u8);
        for i in 1..=16 {
            let v = if i == max_length { huff.counts[i] - 1 } else { huff.counts[i] };
            out.push(v as u8);
        }
        for &v in huff.values.iter().take(total_count) {
            out.push(v as u8);
        }
        if huff.is_last {
            break;
        }
    }
    true
}

fn encode_dqt(jpg: &JpegData, dqt_index: &mut usize, out: &mut Vec<u8>) -> bool {
    let mut marker_len: i32 = 2;
    for t in jpg.quant.iter().skip(*dqt_index) {
        marker_len += 1 + if t.precision != 0 { 2 } else { 1 } * DCT_BLOCK_SIZE as i32;
        if t.is_last {
            break;
        }
    }
    out.extend_from_slice(&[0xFF, 0xDB, (marker_len >> 8) as u8, marker_len as u8]);
    loop {
        let idx = *dqt_index;
        *dqt_index += 1;
        let Some(t) = jpg.quant.get(idx) else { return false };
        out.push(((t.precision << 4) + t.index) as u8);
        for i in 0..DCT_BLOCK_SIZE {
            let val = t.values[JPEG_NATURAL_ORDER[i]];
            if t.precision != 0 {
                out.push((val >> 8) as u8);
            }
            out.push(val as u8);
        }
        if t.is_last {
            break;
        }
    }
    true
}

/// Brunsli's `BitWriter` with its fixed 128 KiB chunk buffer, flushed by the scan encoder.
struct BitWriter {
    data: Vec<u8>,
    put_buffer: u64,
    put_bits: i32,
    overflow: bool,
    invalid_write: bool,
}

#[inline]
fn has_zero_byte(x: u64) -> u64 {
    x.wrapping_sub(0x0101010101010101) & !x & 0x8080808080808080
}

impl BitWriter {
    fn new() -> Self {
        Self { data: Vec::with_capacity(BW_LEN), put_buffer: 0, put_bits: 64, overflow: false, invalid_write: false }
    }

    #[inline]
    fn write_bits(&mut self, nbits: i32, bits: u64) {
        if nbits == 0 {
            self.invalid_write = true;
            return;
        }
        self.put_bits -= nbits;
        if self.put_bits < 0 || nbits < 0 {
            // Undefined behaviour in the C++ original (shift by a negative amount).
            self.invalid_write = true;
            self.put_bits = 64;
            self.put_buffer = 0;
            return;
        }
        self.put_buffer |= bits.wrapping_shl(self.put_bits as u32);
        if self.put_bits <= 16 {
            if has_zero_byte(!self.put_buffer | 0xffff) != 0 {
                for s in [56, 48, 40, 32, 24, 16] {
                    self.emit_byte(((self.put_buffer >> s) & 0xff) as u8);
                }
            } else if self.data.len() + 6 < BW_LEN {
                let b = self.put_buffer.to_be_bytes();
                self.data.extend_from_slice(&b[..6]);
            } else {
                self.overflow = true;
            }
            self.put_buffer <<= 48;
            self.put_bits += 48;
        }
    }

    #[inline]
    fn emit_byte(&mut self, byte: u8) {
        if self.data.len() < BW_LEN {
            self.data.push(byte);
        } else {
            self.overflow = true;
        }
        if byte == 0xff {
            self.emit_byte(0);
        }
    }

    fn emit_marker(&mut self, marker: u8) {
        if self.data.len() + 1 < BW_LEN {
            self.data.push(0xff);
            self.data.push(marker);
        } else {
            self.overflow = true;
        }
    }

    fn jump_to_byte_boundary(&mut self, pad_pattern: u8) {
        while self.put_bits <= 56 {
            let c = ((self.put_buffer >> 56) & 0xff) as u8;
            self.emit_byte(c);
            self.put_buffer <<= 8;
            self.put_bits += 8;
        }
        if self.put_bits < 64 {
            let pad_mask = 0xFFu32 >> (64 - self.put_bits);
            let c = ((((self.put_buffer >> 56) as u32) & !pad_mask) | u32::from(pad_pattern)) as u8;
            self.emit_byte(c);
        }
        self.put_buffer = 0;
        self.put_bits = 64;
    }
}

/// Data buffered between 8x8 blocks in progressive mode (`DCTCodingState`).
struct DctCodingState {
    eob_run: i32,
    cur_ac_huff: usize,
    refinement_bits: Vec<u8>,
}

impl DctCodingState {
    fn flush(&mut self, bw: &mut BitWriter, ac_tables: &[HuffmanCodeTable]) {
        if self.eob_run > 0 {
            let nbits = log2_floor_nonzero(self.eob_run as u32);
            let symbol = (nbits << 4) as usize;
            let t = &ac_tables[self.cur_ac_huff];
            bw.write_bits(t.depth[symbol], t.code[symbol] as u64);
            if nbits > 0 {
                bw.write_bits(nbits, (self.eob_run & ((1 << nbits) - 1)) as u64);
            }
            self.eob_run = 0;
        }
        for &b in self.refinement_bits.iter() {
            bw.write_bits(1, u64::from(b));
        }
        self.refinement_bits.clear();
    }

    fn buffer_end_of_band(
        &mut self,
        ac_huff: usize,
        new_bits: Option<&[u8]>,
        bw: &mut BitWriter,
        ac_tables: &[HuffmanCodeTable],
    ) {
        if self.eob_run == 0 {
            self.cur_ac_huff = ac_huff;
        }
        self.eob_run += 1;
        if let Some(nb) = new_bits {
            self.refinement_bits.extend_from_slice(nb);
        }
        if self.eob_run == 0x7fff || self.refinement_bits.len() > JPEG_MAX_CORRECTION_BITS - DCT_BLOCK_SIZE + 1 {
            self.flush(bw, ac_tables);
        }
    }
}

/// `Log2FloorNonZero(temp) + 1` for a C++ `coeff_t` value (negative values reinterpret as
/// huge unsigned numbers, exactly like the original's implicit conversion).
#[inline]
fn nbits_of(temp: i16) -> i32 {
    if temp == 0 { 0 } else { log2_floor_nonzero(i32::from(temp) as u32) + 1 }
}

#[inline]
fn mask_bits(v: i32, nbits: i32) -> u64 {
    if nbits >= 32 { v as u32 as u64 } else { (v & ((1i32 << nbits) - 1)) as u32 as u64 }
}

#[allow(clippy::too_many_arguments)]
fn encode_dct_block_sequential(
    coeffs: &[i16],
    dc: &HuffmanCodeTable,
    ac: &HuffmanCodeTable,
    num_zero_runs: i32,
    last_dc_coeff: &mut i16,
    bw: &mut BitWriter,
) {
    let mut temp2: i16 = coeffs[0];
    let mut temp: i16 = temp2.wrapping_sub(*last_dc_coeff);
    *last_dc_coeff = temp2;
    temp2 = temp;
    if temp < 0 {
        temp = temp.wrapping_neg();
        temp2 = temp2.wrapping_sub(1);
    }
    let dc_nbits = nbits_of(temp);
    let ds = dc_nbits.clamp(0, 255) as usize;
    bw.write_bits(dc.depth[ds], dc.code[ds] as u32 as u64);
    if dc_nbits > 0 {
        bw.write_bits(dc_nbits, mask_bits(i32::from(temp2), dc_nbits));
    }
    let mut r = 0i32;
    for k in 1..64 {
        temp = coeffs[JPEG_NATURAL_ORDER[k]];
        if temp == 0 {
            r += 1;
            continue;
        }
        if temp < 0 {
            temp = temp.wrapping_neg();
            temp2 = !temp;
        } else {
            temp2 = temp;
        }
        while r > 15 {
            bw.write_bits(ac.depth[0xf0], ac.code[0xf0] as u32 as u64);
            r -= 16;
        }
        let ac_nbits = nbits_of(temp);
        let symbol = ((r << 4) + ac_nbits) as usize & 0xff;
        bw.write_bits(ac.depth[symbol], ac.code[symbol] as u32 as u64);
        bw.write_bits(ac_nbits, mask_bits(i32::from(temp2), ac_nbits));
        r = 0;
    }
    for _ in 0..num_zero_runs {
        bw.write_bits(ac.depth[0xf0], ac.code[0xf0] as u32 as u64);
        r -= 16;
    }
    if r > 0 {
        bw.write_bits(ac.depth[0], ac.code[0] as u32 as u64);
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_dct_block_progressive(
    coeffs: &[i16],
    dc: &HuffmanCodeTable,
    ac_idx: usize,
    ac_tables: &[HuffmanCodeTable],
    mut ss: i32,
    se: i32,
    al: i32,
    num_zero_runs: i32,
    cs: &mut DctCodingState,
    last_dc_coeff: &mut i16,
    bw: &mut BitWriter,
) {
    let ac = &ac_tables[ac_idx];
    let eob_run_allowed = ss > 0;
    let al = al as u32;
    if ss == 0 {
        let mut temp2: i16 = (i32::from(coeffs[0]) >> al.min(31)) as i16;
        let mut temp: i16 = temp2.wrapping_sub(*last_dc_coeff);
        *last_dc_coeff = temp2;
        temp2 = temp;
        if temp < 0 {
            temp = temp.wrapping_neg();
            temp2 = temp2.wrapping_sub(1);
        }
        let nbits = nbits_of(temp);
        let ds = nbits.clamp(0, 255) as usize;
        bw.write_bits(dc.depth[ds], dc.code[ds] as u32 as u64);
        if nbits > 0 {
            bw.write_bits(nbits, mask_bits(i32::from(temp2), nbits));
        }
        ss += 1;
    }
    if ss > se {
        return;
    }
    let mut r = 0i32;
    for k in ss..=se {
        let mut temp: i16 = coeffs[JPEG_NATURAL_ORDER[k as usize]];
        if temp == 0 {
            r += 1;
            continue;
        }
        let temp2: i16;
        if temp < 0 {
            temp = temp.wrapping_neg();
            temp = (i32::from(temp) >> al.min(31)) as i16;
            temp2 = !temp;
        } else {
            temp = (i32::from(temp) >> al.min(31)) as i16;
            temp2 = temp;
        }
        if temp == 0 {
            r += 1;
            continue;
        }
        cs.flush(bw, ac_tables);
        while r > 15 {
            bw.write_bits(ac.depth[0xf0], ac.code[0xf0] as u32 as u64);
            r -= 16;
        }
        let nbits = nbits_of(temp);
        let symbol = ((r << 4) + nbits) as usize & 0xff;
        bw.write_bits(ac.depth[symbol], ac.code[symbol] as u32 as u64);
        bw.write_bits(nbits, mask_bits(i32::from(temp2), nbits));
        r = 0;
    }
    if num_zero_runs > 0 {
        cs.flush(bw, ac_tables);
        for _ in 0..num_zero_runs {
            bw.write_bits(ac.depth[0xf0], ac.code[0xf0] as u32 as u64);
            r -= 16;
        }
    }
    if r > 0 {
        cs.buffer_end_of_band(ac_idx, None, bw, ac_tables);
        if !eob_run_allowed {
            cs.flush(bw, ac_tables);
        }
    }
}

fn encode_refinement_bits(
    coeffs: &[i16],
    ac_idx: usize,
    ac_tables: &[HuffmanCodeTable],
    mut ss: i32,
    se: i32,
    al: i32,
    cs: &mut DctCodingState,
    bw: &mut BitWriter,
) {
    let ac = &ac_tables[ac_idx];
    let eob_run_allowed = ss > 0;
    let al = (al as u32).min(31);
    if ss == 0 {
        bw.write_bits(1, ((i32::from(coeffs[0]) >> al) & 1) as u64);
        ss += 1;
    }
    if ss > se {
        return;
    }
    let mut abs_values = [0i32; DCT_BLOCK_SIZE];
    let mut eob = 0i32;
    for k in ss..=se {
        let abs_val: i16 = (i32::from(coeffs[JPEG_NATURAL_ORDER[k as usize]]).abs()) as i16;
        abs_values[k as usize] = i32::from(abs_val) >> al;
        if abs_values[k as usize] == 1 {
            eob = k;
        }
    }
    let mut r = 0i32;
    let mut refinement_bits: Vec<u8> = Vec::with_capacity(DCT_BLOCK_SIZE);
    for k in ss..=se {
        let av = abs_values[k as usize];
        if av == 0 {
            r += 1;
            continue;
        }
        while r > 15 && k <= eob {
            cs.flush(bw, ac_tables);
            bw.write_bits(ac.depth[0xf0], ac.code[0xf0] as u32 as u64);
            r -= 16;
            for &bit in refinement_bits.iter() {
                bw.write_bits(1, u64::from(bit));
            }
            refinement_bits.clear();
        }
        if av > 1 {
            refinement_bits.push((av & 1) as u8);
            continue;
        }
        cs.flush(bw, ac_tables);
        let symbol = ((r << 4) + 1) as usize & 0xff;
        let new_non_zero_bit = if coeffs[JPEG_NATURAL_ORDER[k as usize]] < 0 { 0 } else { 1 };
        bw.write_bits(ac.depth[symbol], ac.code[symbol] as u32 as u64);
        bw.write_bits(1, new_non_zero_bit);
        for &bit in refinement_bits.iter() {
            bw.write_bits(1, u64::from(bit));
        }
        refinement_bits.clear();
        r = 0;
    }
    if r > 0 || !refinement_bits.is_empty() {
        cs.buffer_end_of_band(ac_idx, Some(&refinement_bits), bw, ac_tables);
        if !eob_run_allowed {
            cs.flush(bw, ac_tables);
        }
    }
}

/// `GetNextPadPattern`. `pad_bits` is `None` for brunsli's null pointer (all-ones padding).
fn get_next_pad_pattern(pad_bits: &mut Option<usize>, all: &[u8], nbits: i32) -> Option<u8> {
    let Some(pos) = pad_bits.as_mut() else {
        return Some(((1u32 << nbits) - 1) as u8);
    };
    let mut p: u8 = 0;
    for _ in 0..nbits {
        p <<= 1;
        let &b = all.get(*pos)?;
        p |= b;
        *pos += 1;
    }
    Some(p)
}

fn div_ceil(a: i32, b: i32) -> i32 {
    (a + b - 1) / b
}

#[allow(clippy::too_many_arguments)]
fn encode_scan(
    jpg: &JpegData,
    scan_info: &ScanInfo,
    is_progressive: bool,
    dc_huff_table: &[HuffmanCodeTable],
    ac_huff_table: &[HuffmanCodeTable],
    restart_interval: i32,
    pad_bits: &mut Option<usize>,
    out: &mut Vec<u8>,
) -> Res<()> {
    if !encode_sos(jpg, scan_info, out) {
        return fail("SOS");
    }
    let is_interleaved = scan_info.components.len() > 1;
    let (mcus_per_row, mcu_rows) = if is_interleaved {
        (div_ceil(jpg.width, jpg.max_h_samp_factor * 8), div_ceil(jpg.height, jpg.max_v_samp_factor * 8))
    } else {
        let c = &jpg.components[scan_info.components[0].comp_idx];
        (
            div_ceil(jpg.width * c.h_samp_factor, 8 * jpg.max_h_samp_factor),
            div_ceil(jpg.height * c.v_samp_factor, 8 * jpg.max_v_samp_factor),
        )
    };
    let mut last_dc_coeff = [0i16; MAX_COMPONENTS];
    let mut bw = BitWriter::new();
    let mut restarts_to_go = restart_interval;
    let mut next_restart_marker = 0u8;
    let mut block_scan_index: i32 = 0;
    let mut extra_zero_runs_pos = 0usize;
    let mut next_extra_zero_run_index =
        scan_info.extra_zero_runs.first().map(|e| e.0).unwrap_or(-1);
    let mut reset_ptr = 0usize;
    let mut cs = DctCodingState { eob_run: 0, cur_ac_huff: 0, refinement_bits: Vec::new() };
    let al = if is_progressive { scan_info.al } else { 0 };
    let ah = if is_progressive { scan_info.ah } else { 0 };
    let ss = if is_progressive { scan_info.ss } else { 0 };
    let se = if is_progressive { scan_info.se } else { 63 };
    if !(0..=63).contains(&se) || ss < 0 {
        // Out-of-range spectral selection would index past brunsli's zig-zag table.
        if ss <= se {
            return fail("spectral selection");
        }
    }
    let need_sequential = !is_progressive || (ah == 0 && al == 0 && ss == 0 && se == 63);
    for _mcu_y in 0..mcu_rows {
        for mcu_x in 0..mcus_per_row {
            if restart_interval > 0 && restarts_to_go == 0 {
                cs.flush(&mut bw, ac_huff_table);
                let n_pad_bits = bw.put_bits & 7;
                let pad_pattern = get_next_pad_pattern(pad_bits, &jpg.padding_bits, n_pad_bits)
                    .ok_or("brunsli: out of padding bits")?;
                bw.jump_to_byte_boundary(pad_pattern);
                bw.emit_marker(0xd0 + next_restart_marker);
                next_restart_marker = (next_restart_marker + 1) & 7;
                restarts_to_go = restart_interval;
                last_dc_coeff = [0; MAX_COMPONENTS];
            }
            for si in scan_info.components.iter() {
                let c = &jpg.components[si.comp_idx];
                let dc_huff = &dc_huff_table[si.dc_tbl_idx];
                let n_blocks_y = if is_interleaved { c.v_samp_factor } else { 1 };
                let n_blocks_x = if is_interleaved { c.h_samp_factor } else { 1 };
                for iy in 0..n_blocks_y {
                    for ix in 0..n_blocks_x {
                        let block_y = _mcu_y * n_blocks_y + iy;
                        let block_x = mcu_x * n_blocks_x + ix;
                        let block_idx = i64::from(block_y) * i64::from(c.width_in_blocks) + i64::from(block_x);
                        while reset_ptr < scan_info.reset_points.len()
                            && scan_info.reset_points[reset_ptr] < block_scan_index
                        {
                            reset_ptr += 1;
                        }
                        if reset_ptr < scan_info.reset_points.len()
                            && scan_info.reset_points[reset_ptr] == block_scan_index
                        {
                            cs.flush(&mut bw, ac_huff_table);
                        }
                        let mut num_zero_runs = 0;
                        if block_scan_index == next_extra_zero_run_index {
                            num_zero_runs = scan_info.extra_zero_runs[extra_zero_runs_pos].1;
                            extra_zero_runs_pos += 1;
                            next_extra_zero_run_index = scan_info
                                .extra_zero_runs
                                .get(extra_zero_runs_pos)
                                .map(|e| e.0)
                                .unwrap_or(-1);
                        }
                        let start = usize::try_from(block_idx)
                            .ok()
                            .and_then(|b| b.checked_mul(DCT_BLOCK_SIZE))
                            .ok_or("brunsli: block index")?;
                        let coeffs = c
                            .coeffs
                            .get(start..start + DCT_BLOCK_SIZE)
                            .ok_or("brunsli: block index out of range")?;
                        let comp = si.comp_idx.min(MAX_COMPONENTS - 1);
                        if need_sequential {
                            encode_dct_block_sequential(
                                coeffs,
                                dc_huff,
                                &ac_huff_table[si.ac_tbl_idx],
                                num_zero_runs,
                                &mut last_dc_coeff[comp],
                                &mut bw,
                            );
                        } else if ah == 0 {
                            encode_dct_block_progressive(
                                coeffs,
                                dc_huff,
                                si.ac_tbl_idx,
                                ac_huff_table,
                                ss,
                                se,
                                al,
                                num_zero_runs,
                                &mut cs,
                                &mut last_dc_coeff[comp],
                                &mut bw,
                            );
                        } else {
                            encode_refinement_bits(
                                coeffs,
                                si.ac_tbl_idx,
                                ac_huff_table,
                                ss,
                                se,
                                al,
                                &mut cs,
                                &mut bw,
                            );
                        }
                        block_scan_index += 1;
                    }
                }
            }
            restarts_to_go -= 1;
            if bw.data.len() > (1 << 16) {
                out.extend_from_slice(&bw.data);
                bw.data.clear();
            }
        }
    }
    cs.flush(&mut bw, ac_huff_table);
    let n_pad_bits = bw.put_bits & 7;
    let pad_pattern =
        get_next_pad_pattern(pad_bits, &jpg.padding_bits, n_pad_bits).ok_or("brunsli: out of padding bits")?;
    bw.jump_to_byte_boundary(pad_pattern);
    if bw.overflow || bw.invalid_write {
        return fail("scan data");
    }
    out.extend_from_slice(&bw.data);
    Ok(())
}

pub(super) fn write_jpeg(jpg: &JpegData, out: &mut Vec<u8>) -> Res<()> {
    if jpg.version == 1 {
        return match jpg.original_jpg {
            Some(d) => {
                out.extend_from_slice(d);
                Ok(())
            }
            None => fail("missing original JPEG"),
        };
    }
    if jpg.marker_order.is_empty() {
        return fail("no markers");
    }
    out.extend_from_slice(&[0xff, 0xd8]);
    let mut dht_index = 0usize;
    let mut dqt_index = 0usize;
    let mut app_index = 0usize;
    let mut com_index = 0usize;
    let mut data_index = 0usize;
    let mut scan_index = 0usize;
    let mut dc_huff_table = vec![HuffmanCodeTable::default(); MAX_HUFFMAN_TABLES];
    let mut ac_huff_table = vec![HuffmanCodeTable::default(); MAX_HUFFMAN_TABLES];
    let mut pad_bits: Option<usize> = if jpg.has_zero_padding_bit { Some(0) } else { None };
    let mut seen_dri_marker = false;
    let mut is_progressive = false;
    for &marker in jpg.marker_order.iter() {
        let ok = match marker {
            0xc0..=0xc2 => {
                is_progressive = marker == 0xc2;
                encode_sof(jpg, marker, out)
            }
            0xc9 | 0xca => encode_sof(jpg, marker, out),
            0xc4 => encode_dht(jpg, &mut dht_index, out, &mut dc_huff_table, &mut ac_huff_table),
            0xd0..=0xd7 => {
                out.extend_from_slice(&[0xff, marker]);
                true
            }
            0xd9 => true,
            0xda => {
                let Some(si) = jpg.scan_info.get(scan_index) else { return fail("scan index") };
                scan_index += 1;
                encode_scan(
                    jpg,
                    si,
                    is_progressive,
                    &dc_huff_table,
                    &ac_huff_table,
                    if seen_dri_marker { jpg.restart_interval } else { 0 },
                    &mut pad_bits,
                    out,
                )?;
                true
            }
            0xdb => encode_dqt(jpg, &mut dqt_index, out),
            0xdd => {
                seen_dri_marker = true;
                out.extend_from_slice(&[
                    0xFF,
                    0xDD,
                    0,
                    4,
                    (jpg.restart_interval >> 8) as u8,
                    jpg.restart_interval as u8,
                ]);
                true
            }
            0xe0..=0xef => {
                let r = jpg.app_data.get(app_index);
                app_index += 1;
                match r {
                    Some(d) => {
                        out.push(0xff);
                        out.extend_from_slice(d);
                        true
                    }
                    None => false,
                }
            }
            0xfe => {
                let r = jpg.com_data.get(com_index);
                com_index += 1;
                match r {
                    Some(d) => {
                        out.extend_from_slice(&[0xff, 0xfe]);
                        out.extend_from_slice(d);
                        true
                    }
                    None => false,
                }
            }
            0xff => {
                let r = jpg.inter_marker_data.get(data_index);
                data_index += 1;
                match r {
                    Some(d) => {
                        out.extend_from_slice(d);
                        true
                    }
                    None => false,
                }
            }
            _ => false,
        };
        if !ok {
            return fail(&format!("marker 0x{marker:02x}"));
        }
    }
    out.extend_from_slice(&[0xff, 0xd9]);
    out.extend_from_slice(&jpg.tail_data);
    Ok(())
}
