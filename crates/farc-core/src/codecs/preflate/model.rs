//! preflate's arithmetic decoder, statistical sub-models and the meta-block header.
//!
//! All arithmetic is 32-bit wrapping, as in the C++ original: the encoder relied on it, so the
//! decoder must reproduce it bit for bit.

use super::bits::{bit_length, BitReader};
use super::consts::{ParserConfig, FAST_PARSER_SETTINGS, SLOW_PARSER_SETTINGS};
use super::PreflateError;

const NORM_CHECK_LUT: [u8; 8] = [0x33, 0x77, 0xff, 0xff, 0x33, 0x77, 0xff, 0xff];

/// Binary arithmetic decoder (`ArithmeticDecoder`).
pub(super) struct ArithDecoder<'a> {
    bis: BitReader<'a>,
    low: u32,
    high: u32,
    value: u32,
    /// Set on a division by zero (only reachable with corrupt input).
    pub broken: bool,
}

impl<'a> ArithDecoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        let mut bis = BitReader::new(data);
        let mut value = bis.get_reverse(16) << 15;
        value |= bis.get_reverse(15);
        Self { bis, low: 0, high: 0x7fff_ffff, value, broken: false }
    }

    #[inline]
    fn needs_normalization(&self) -> bool {
        (NORM_CHECK_LUT[(self.low >> 29) as usize & 7] & (1u8 << ((self.high >> 29) & 7))) != 0
    }

    #[inline]
    fn range(&self) -> u32 {
        self.high.wrapping_sub(self.low).wrapping_add(1)
    }

    /// Decode `bits` raw bits.
    pub fn decode_bits(&mut self, bits: u32) -> u32 {
        // x86 masks 32-bit shift counts; the C++ relied on that for bits == 32.
        let step = self.range().wrapping_shr(bits);
        if step == 0 {
            self.broken = true;
            return 0;
        }
        let result = self.value.wrapping_sub(self.low) / step;
        self.low = self.low.wrapping_add(step.wrapping_mul(result));
        self.high = self.low.wrapping_add(step).wrapping_sub(1);
        self.normalize();
        result
    }

    /// Decode a symbol with cumulative `bounds[0..=n]` scaled to `1 << shift`.
    #[inline]
    pub fn decode_shift_scale(&mut self, shift: u32, bounds: &[u32], n: usize) -> usize {
        let step = self.range().wrapping_shr(shift);
        if step == 0 {
            self.broken = true;
            return 0;
        }
        let diff = self.value.wrapping_sub(self.low);
        // Fast path: SubModel sorts symbols by frequency so `n - 1` is by far the most common.
        // Since `step * bounds[k] <= range <= 0x8000_0000`, `diff / step >= b` <=> `diff >= step * b`
        // with zero hardware division!
        if n >= 2 {
            let b_last = bounds[n - 1];
            let lo_last = step.wrapping_mul(b_last);
            if diff >= lo_last {
                self.high = self.low.wrapping_add(step.wrapping_mul(bounds[n])).wrapping_sub(1);
                self.low = self.low.wrapping_add(lo_last);
                if self.needs_normalization() {
                    self.normalize();
                }
                return n - 1;
            }
            if n == 2 {
                self.high = self.low.wrapping_add(lo_last).wrapping_sub(1);
                if self.needs_normalization() {
                    self.normalize();
                }
                return 0;
            }
        }
        let val = diff / step;
        let mut result = 0;
        let mut i = n - 1;
        while i > 1 {
            if val >= bounds[i - 1] {
                result = i - 1;
                break;
            }
            i -= 1;
        }
        self.high = self.low.wrapping_add(step.wrapping_mul(bounds[result + 1])).wrapping_sub(1);
        self.low = self.low.wrapping_add(step.wrapping_mul(bounds[result]));
        if self.needs_normalization() {
            self.normalize();
        }
        result
    }

    fn normalize(&mut self) {
        let lh = !self.low & self.high;
        if lh & 0x4000_0000 == 0 {
            if lh & 0x2000_0000 == 0 {
                let l = (lh.wrapping_shl(2).wrapping_add(3)).leading_zeros();
                self.low = self.low.wrapping_shl(l + 1) & 0x7fff_ffff;
                self.high = (self.high.wrapping_add(1).wrapping_shl(l + 1)).wrapping_sub(1) & 0x7fff_ffff;
                if l <= 15 {
                    let r = self.bis.get_reverse(l + 1);
                    self.value = self.value.wrapping_shl(l + 1).wrapping_add(r) & 0x7fff_ffff;
                } else {
                    let r = self.bis.get_reverse(16);
                    self.value = self.value.wrapping_shl(16).wrapping_add(r) & 0x7fff_ffff;
                    let r = self.bis.get_reverse(l - 15);
                    self.value = self.value.wrapping_shl(l - 15).wrapping_add(r) & 0x7fff_ffff;
                }
            } else {
                self.low = self.low.wrapping_shl(1) & 0x7fff_ffff;
                self.high = self.high.wrapping_shl(1).wrapping_add(1) & 0x7fff_ffff;
                let r = self.bis.get(1);
                self.value = self.value.wrapping_shl(1).wrapping_add(r) & 0x7fff_ffff;
            }
        }
        let lh = !self.low | self.high;
        if lh & 0x2000_0000 == 0 {
            let l = (lh.wrapping_shl(2).wrapping_add(3)).leading_zeros();
            self.low = self.low.wrapping_shl(l) & 0x3fff_ffff;
            self.high = ((self.high.wrapping_add(1).wrapping_shl(l)).wrapping_sub(1) & 0x3fff_ffff) | 0x4000_0000;
            if l <= 16 {
                let r = self.bis.get_reverse(l);
                self.value = (self.value.wrapping_shl(l).wrapping_add(r)).wrapping_sub(0x4000_0000) & 0x7fff_ffff;
            } else {
                let r = self.bis.get_reverse(16);
                self.value = self.value.wrapping_shl(16).wrapping_add(r);
                let r = self.bis.get_reverse(l - 16);
                self.value = (self.value.wrapping_shl(l - 16).wrapping_add(r)).wrapping_sub(0x4000_0000) & 0x7fff_ffff;
            }
        }
    }
}

const MAX_N: usize = 8;

/// `PreflateSubModel<N>` with runtime `n` (0..=6).
#[derive(Clone, Copy, Default)]
pub(super) struct SubModel {
    n: usize,
    bounds: [u32; MAX_N],
    scaled: [u32; MAX_N],
    ids: [u16; MAX_N],
    rids: [u16; MAX_N],
    scale_down_bits: u8,
    is_fixed: bool,
}

impl SubModel {
    fn new(n: usize) -> Self {
        Self { n, ..Default::default() }
    }

    #[inline]
    pub fn decode(&self, d: &mut ArithDecoder) -> u32 {
        if self.n == 0 {
            return 0;
        }
        if self.is_fixed {
            return self.ids[self.n - 1] as u32;
        }
        let v = d.decode_shift_scale(self.scale_down_bits as u32, &self.scaled, self.n);
        self.ids[v] as u32
    }

    fn build_scale_down(&mut self) {
        let n = self.n;
        let mut bound_bits = !0xFFFFu32;
        for &b in &self.bounds[..=n] {
            bound_bits |= b;
        }
        let zero_junk = bound_bits.trailing_zeros();
        self.scale_down_bits = (16 - zero_junk) as u8;
        for i in 0..=n {
            self.scaled[i] = self.bounds[i] >> zero_junk;
        }
        self.is_fixed = self.bounds[n - 1] == 0;
    }

    fn build_default(&mut self, defval: u32) {
        let n = self.n;
        if n == 0 {
            return;
        }
        for i in 0..n {
            self.bounds[i] = 0;
            self.scaled[i] = 0;
        }
        self.bounds[n] = 0x10000;
        self.ids[n - 1] = defval as u16;
        self.rids[defval as usize & (MAX_N - 1)] = (n - 1) as u16;
        self.build_scale_down();
    }

    fn build(&mut self, arr: &[u32]) {
        let n = self.n;
        if n == 0 {
            return;
        }
        let mut order: [u16; MAX_N] = [0; MAX_N];
        for (i, o) in order.iter_mut().enumerate().take(n) {
            *o = i as u16;
        }
        order[..n].sort_by(|&a, &b| arr[a as usize].cmp(&arr[b as usize]).then(a.cmp(&b)));
        for i in 0..n {
            self.ids[i] = order[i];
            self.bounds[i] = arr[order[i] as usize];
            self.rids[order[i] as usize] = i as u16;
        }
        let sum = self.bounds[..n].iter().fold(0u32, |a, &b| a.wrapping_add(b));
        let mut acc: u32 = 0;
        let mut prev = self.bounds[0];
        self.bounds[0] = 0;
        for i in 0..n {
            if prev != 0 {
                acc = acc.wrapping_add(prev);
                prev = self.bounds[i + 1];
                let q = ((acc as u64) << 16) / sum as u64;
                let mut diff = q.wrapping_sub(self.bounds[i] as u64) as i32;
                let diff_bits = bit_length(diff as u32);
                const K: u32 = 5;
                if diff > 0 && diff_bits > K {
                    diff &= ((1i32 << K) - 1) << (diff_bits - K);
                }
                self.bounds[i + 1] = self.bounds[i].wrapping_add(diff as u32);
                if self.bounds[i + 1] <= self.bounds[i] {
                    self.bounds[i + 1] = self.bounds[i].wrapping_add(1);
                }
            } else {
                prev = self.bounds[i + 1];
                self.bounds[i + 1] = self.bounds[i];
            }
        }
        if self.bounds[n] > 0 {
            self.bounds[n] = 1 << 16;
        }
        self.build_scale_down();
    }

    fn extract(&self, arr: &mut [u32]) {
        for (i, a) in arr.iter_mut().enumerate().take(self.n) {
            let r = self.rids[i] as usize;
            *a = self.bounds[r + 1].wrapping_sub(self.bounds[r]);
        }
    }

    fn read(&mut self, d: &mut ArithDecoder) {
        let n = self.n;
        if n == 0 {
            return;
        }
        let zeros = d.decode_bits(bit_length(n as u32 - 1)) as usize;
        self.bounds = [0; MAX_N];
        for i in (1 + zeros)..n {
            self.bounds[i] = decode_prob(d).wrapping_add(self.bounds[i - 1]);
        }
        self.bounds[n] = 1 << 16;
        for i in zeros..n {
            let id = d.decode_bits(bit_length(n as u32 - 1)) as usize & (MAX_N - 1);
            self.ids[i] = id as u16;
            self.rids[id] = i as u16;
        }
        self.build_scale_down();
    }
}

fn decode_prob(d: &mut ArithDecoder) -> u32 {
    // Values only exceed 4 bits on corrupt input; shifts wrap like the x86 C++ build.
    let bits = d.decode_bits(4).wrapping_add(1);
    if bits >= 5 {
        (d.decode_bits(4) | 0x10).wrapping_shl(bits - 5)
    } else {
        d.decode_bits(bits.wrapping_sub(1)) | 1u32.wrapping_shl(bits.wrapping_sub(1))
    }
}

/// `PreflateCorrectionSubModel<NEG, POS>`.
#[derive(Clone, Copy, Default)]
pub(super) struct CorrectionModel {
    neg_n: u32,
    pos_n: u32,
    sign: SubModel,
    pos: SubModel,
    neg: SubModel,
}

impl CorrectionModel {
    fn new(neg_n: u32, pos_n: u32) -> Self {
        Self {
            neg_n,
            pos_n,
            sign: SubModel::new(3),
            pos: SubModel::new(pos_n as usize),
            neg: SubModel::new(neg_n as usize),
        }
    }

    /// Decode the actual value given the predicted `refvalue` within `[minvalue, maxvalue]`.
    #[inline]
    pub fn decode(&self, d: &mut ArithDecoder, refvalue: u32, minvalue: u32, maxvalue: u32) -> u32 {
        let s = self.sign.decode(d);
        if s == 0 {
            return refvalue;
        }
        if s == 1 {
            let diff = self.pos.decode(d) as i32;
            if diff >= self.pos_n.wrapping_sub(1) as i32 {
                let bits = bit_length(maxvalue.wrapping_sub(self.pos_n).wrapping_sub(refvalue));
                refvalue.wrapping_add(d.decode_bits(bits)).wrapping_add(self.pos_n)
            } else {
                refvalue.wrapping_add(diff as u32).wrapping_add(1)
            }
        } else {
            let diff = self.neg.decode(d) as i32;
            if diff >= self.neg_n.wrapping_sub(1) as i32 {
                let bits = bit_length(refvalue.wrapping_sub(self.neg_n).wrapping_sub(minvalue));
                refvalue.wrapping_sub(d.decode_bits(bits)).wrapping_sub(self.neg_n)
            } else {
                refvalue.wrapping_sub(diff as u32).wrapping_sub(1)
            }
        }
    }

    fn build_default(&mut self) {
        self.sign.build_default(0);
        if self.pos_n > 0 {
            self.pos.build_default(self.pos_n - 1);
        }
        if self.neg_n > 0 {
            self.neg.build_default(self.neg_n - 1);
        }
    }

    fn read(&mut self, d: &mut ArithDecoder) {
        self.sign.read(d);
        if self.pos_n > 0 {
            self.pos.read(d);
        }
        if self.neg_n > 0 {
            self.neg.read(d);
        }
    }
}

/// `PreflateModelCodec`: which sub-models are transmitted.
#[derive(Clone, Copy, Default)]
struct ModelCodec {
    non_default_value: SubModel,
    block_full_default: bool,
    treecode_full_default: bool,
    token_full_default: bool,
}

impl ModelCodec {
    fn full_default() -> Self {
        Self {
            non_default_value: SubModel::new(2),
            block_full_default: true,
            treecode_full_default: true,
            token_full_default: true,
        }
    }

    fn read(d: &mut ArithDecoder) -> Self {
        let mut c = Self::full_default();
        c.block_full_default = d.decode_bits(1) != 0;
        c.treecode_full_default = d.decode_bits(1) != 0;
        c.token_full_default = d.decode_bits(1) != 0;
        let mut total = 0u32;
        if !c.block_full_default {
            total += 3;
        }
        if !c.treecode_full_default {
            total += 11;
        }
        if !c.token_full_default {
            total += 6;
        }
        let defaulting = d.decode_bits(bit_length(total));
        if total > 0 {
            c.non_default_value.build(&[defaulting, total.wrapping_sub(defaulting)]);
        }
        c
    }
}

trait ReadSub {
    fn set_default(&mut self, defval: u32);
    fn read_from(&mut self, d: &mut ArithDecoder);
}
impl ReadSub for SubModel {
    fn set_default(&mut self, defval: u32) {
        self.build_default(defval);
    }
    fn read_from(&mut self, d: &mut ArithDecoder) {
        self.read(d);
    }
}
impl ReadSub for CorrectionModel {
    fn set_default(&mut self, _defval: u32) {
        self.build_default();
    }
    fn read_from(&mut self, d: &mut ArithDecoder) {
        self.read(d);
    }
}

fn read_sub<M: ReadSub>(
    m: &mut M,
    full_default: bool,
    cc: &ModelCodec,
    d: &mut Option<&mut ArithDecoder>,
    defval: u32,
) {
    if !full_default
        && let Some(d) = d.as_deref_mut()
        && cc.non_default_value.decode(d) != 0
    {
        m.read_from(d);
        return;
    }
    m.set_default(defval);
}

/// All prediction sub-models of one meta block (`PreflatePredictionModel`).
#[derive(Clone)]
pub(super) struct PredictionModel {
    // block
    pub block_type: SubModel,
    pub eob_misprediction: SubModel,
    pub non_zero_padding: SubModel,
    // tree codes
    pub tc_count_misprediction: SubModel,
    pub l_count_misprediction: SubModel,
    pub d_count_misprediction: SubModel,
    ld_type_misprediction: [SubModel; 4],
    ld_type_replacement_base: SubModel,
    pub ld_repeat_count_correction: CorrectionModel,
    pub tc_bitlength_correction: CorrectionModel,
    pub ld_bitlength_correction: CorrectionModel,
    pub derived_ld_type_replacement: [SubModel; 4],
    // tokens
    pub lit_misprediction: SubModel,
    pub ref_misprediction: SubModel,
    pub len_correction: CorrectionModel,
    pub dist_after_len_correction: CorrectionModel,
    pub dist_only_correction: CorrectionModel,
    pub irregular_len258: SubModel,
}

impl PredictionModel {
    fn new() -> Self {
        Self {
            block_type: SubModel::new(3),
            eob_misprediction: SubModel::new(2),
            non_zero_padding: SubModel::new(2),
            tc_count_misprediction: SubModel::new(2),
            l_count_misprediction: SubModel::new(2),
            d_count_misprediction: SubModel::new(2),
            ld_type_misprediction: [SubModel::new(2); 4],
            ld_type_replacement_base: SubModel::new(4),
            ld_repeat_count_correction: CorrectionModel::new(1, 1),
            tc_bitlength_correction: CorrectionModel::new(3, 3),
            ld_bitlength_correction: CorrectionModel::new(4, 4),
            derived_ld_type_replacement: [SubModel::new(4); 4],
            lit_misprediction: SubModel::new(2),
            ref_misprediction: SubModel::new(2),
            len_correction: CorrectionModel::new(6, 6),
            dist_after_len_correction: CorrectionModel::new(0, 3),
            dist_only_correction: CorrectionModel::new(0, 3),
            irregular_len258: SubModel::new(2),
        }
    }

    /// `readFromStream`; `d` is `None` for the perfect-zlib case (everything default).
    fn read(cc: &ModelCodec, mut d: Option<&mut ArithDecoder>) -> Self {
        let mut m = Self::new();
        let (b, t, k) = (cc.block_full_default, cc.treecode_full_default, cc.token_full_default);
        const DYNAMIC_HUFF: u32 = 1;
        read_sub(&mut m.block_type, b, cc, &mut d, DYNAMIC_HUFF);
        read_sub(&mut m.eob_misprediction, b, cc, &mut d, 0);
        read_sub(&mut m.non_zero_padding, b, cc, &mut d, 0);

        read_sub(&mut m.tc_count_misprediction, t, cc, &mut d, 0);
        read_sub(&mut m.l_count_misprediction, t, cc, &mut d, 0);
        read_sub(&mut m.d_count_misprediction, t, cc, &mut d, 0);
        for sub in &mut m.ld_type_misprediction {
            read_sub(sub, t, cc, &mut d, 0);
        }
        read_sub(&mut m.ld_type_replacement_base, t, cc, &mut d, 0);
        read_sub(&mut m.tc_bitlength_correction, t, cc, &mut d, 0);
        read_sub(&mut m.ld_bitlength_correction, t, cc, &mut d, 0);
        read_sub(&mut m.ld_repeat_count_correction, t, cc, &mut d, 0);
        m.derive_ld_type_replacement();

        read_sub(&mut m.lit_misprediction, k, cc, &mut d, 0);
        read_sub(&mut m.ref_misprediction, k, cc, &mut d, 0);
        read_sub(&mut m.len_correction, k, cc, &mut d, 0);
        read_sub(&mut m.dist_after_len_correction, k, cc, &mut d, 0);
        read_sub(&mut m.dist_only_correction, k, cc, &mut d, 0);
        read_sub(&mut m.irregular_len258, k, cc, &mut d, 0);
        m
    }

    fn derive_ld_type_replacement(&mut self) {
        let mut arr = [0u32; 4];
        self.ld_type_replacement_base.extract(&mut arr);
        for i in 0..4 {
            let mut arr_mp = [0u32; 2];
            self.ld_type_misprediction[i].extract(&mut arr_mp);
            if arr_mp[1] == 0 {
                self.derived_ld_type_replacement[i].build_default(i as u32);
                continue;
            }
            if arr_mp[0] == 0 {
                arr_mp[1] = 1;
            }
            let mut hit = [0u32; 4];
            let mut miss = [0u32; 4];
            let mut sumhit = 0u32;
            for j in 0..4 {
                hit[j] = arr[j].wrapping_mul(arr_mp[0]);
                miss[j] = arr[j].wrapping_mul(arr_mp[1]);
                sumhit = sumhit.wrapping_add(hit[j]);
            }
            miss[i] = sumhit.wrapping_sub(hit[i]);
            for m in miss.iter_mut() {
                if *m > 0 && *m < 16 {
                    *m = 1;
                } else {
                    *m >>= 4;
                }
            }
            self.derived_ld_type_replacement[i].build(&miss);
        }
    }
}

/// Deflate parameters of a meta block (`PreflateParameters`).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Params {
    pub zlib_compatible: bool,
    pub window_bits: u32,
    pub mem_level: u32,
    pub comp_level: u32,
    pub very_far_matches: bool,
    pub matches_to_start: bool,
    pub log2_of_max_chain_depth_m1: u32,
}

impl Params {
    pub fn is_fast(&self) -> bool {
        (1..=3).contains(&self.comp_level)
    }
    pub fn config(&self) -> ParserConfig {
        if self.is_fast() {
            FAST_PARSER_SETTINGS[self.comp_level as usize - 1]
        } else if (4..=9).contains(&self.comp_level) {
            SLOW_PARSER_SETTINGS[self.comp_level as usize - 4]
        } else {
            SLOW_PARSER_SETTINGS[5]
        }
    }
}

/// Per-meta-block decoder: the model plus the arithmetic decoder over its reconstruction data.
pub(super) struct PredictionDecoder<'a> {
    pub m: PredictionModel,
    pub d: ArithDecoder<'a>,
}

impl PredictionDecoder<'_> {
    #[inline]
    pub fn value(&mut self, bits: u32) -> u32 {
        self.d.decode_bits(bits)
    }
}

pub(super) struct MetaBlock {
    model: usize,
    recon_start: usize,
    recon_size: usize,
    pub unc_start: u64,
    pub unc_size: u64,
}

/// Parsed preflate diff header (`PreflateMetaDecoder`).
pub(super) struct MetaDecoder<'a> {
    recon: &'a [u8],
    models: Vec<(Params, PredictionModel)>,
    pub blocks: Vec<MetaBlock>,
}

impl<'a> MetaDecoder<'a> {
    pub fn new(recon: &'a [u8], uncompressed_size: u64) -> Result<Self, PreflateError> {
        let bad = |what| Err(PreflateError(what));
        if recon.is_empty() {
            return bad("empty reconstruction data");
        }
        let mut bis = BitReader::new(recon);
        if bis.get(1) != 0 {
            return bad("unsupported header extension");
        }
        let block_count = if bis.get(1) == 0 { 1 } else { bis.get_vli().saturating_add(2) };
        if block_count > recon.len() as u64 * 4 + 2 {
            return bad("implausible meta block count");
        }
        let mut models = Vec::new();
        let mut infos: Vec<(usize, usize, u64)> = Vec::new();
        for i in 0..block_count {
            if i > 0 && bis.get(2) != 3 {
                return bad("unsupported model reuse");
            }
            let perfect_zlib = bis.get(1) == 0;
            let mut p = Params {
                comp_level: bis.get(4),
                mem_level: bis.get(4),
                window_bits: bis.get(3) + 8,
                ..Default::default()
            };
            let model = if perfect_zlib {
                p.zlib_compatible = true;
                PredictionModel::read(&ModelCodec::full_default(), None)
            } else {
                p.zlib_compatible = bis.get(1) != 0;
                if !p.zlib_compatible {
                    p.very_far_matches = bis.get(1) != 0;
                    p.matches_to_start = bis.get(1) != 0;
                }
                p.log2_of_max_chain_depth_m1 = bis.get(4);
                let size = bis.get_vli();
                let bytes = bis.copy_bytes(usize::try_from(size).unwrap_or(usize::MAX));
                let mut d = ArithDecoder::new(bytes);
                let cc = ModelCodec::read(&mut d);
                let m = PredictionModel::read(&cc, Some(&mut d));
                if d.broken {
                    return bad("corrupt model data");
                }
                m
            };
            models.push((p, model));
            let (rs, us) =
                if i != block_count - 1 { (bis.get_vli(), bis.get_vli()) } else { (0, 0) };
            infos.push((models.len() - 1, rs as usize, us));
        }
        bis.skip_to_byte();
        let mut recon_start = bis.bit_pos() >> 3;
        let mut unc_start = 0u64;
        let n = infos.len();
        let mut blocks = Vec::with_capacity(n);
        for (i, (model, rs, us)) in infos.into_iter().enumerate() {
            if i != n - 1 {
                blocks.push(MetaBlock { model, recon_start, recon_size: rs, unc_start, unc_size: us });
                recon_start = recon_start.saturating_add(rs);
                unc_start = unc_start.saturating_add(us);
                if recon_start > recon.len() || unc_start > uncompressed_size {
                    return bad("meta block exceeds data");
                }
            } else {
                if recon_start > recon.len() {
                    return bad("meta block exceeds data");
                }
                blocks.push(MetaBlock {
                    model,
                    recon_start,
                    recon_size: recon.len() - recon_start,
                    unc_start,
                    unc_size: uncompressed_size - unc_start,
                });
            }
        }
        Ok(Self { recon, models, blocks })
    }

    pub fn begin(&self, index: usize) -> (Params, PredictionDecoder<'a>) {
        let mb = &self.blocks[index];
        let (params, model) = &self.models[mb.model];
        let end = mb.recon_start.saturating_add(mb.recon_size).min(self.recon.len());
        let data = &self.recon[mb.recon_start.min(end)..end];
        (*params, PredictionDecoder { m: model.clone(), d: ArithDecoder::new(data) })
    }
}
