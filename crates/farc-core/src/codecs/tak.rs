//! Decoder for TAK lossless audio, as embedded in `msc` containers.
//!
//! A file is `"tBaK"`, metadata blocks and frames, all read least significant bit first. Each
//! channel of a frame is split into subframes, coded as residuals of a long-term FIR predictor
//! whose coefficients are sent as reflection coefficients. On top of that, whole channels may be
//! stored as differences of up to third order, and channel pairs may be decorrelated.
//!
//! Everything wraps around like the 32-bit arithmetic of the encoder.

use crate::error::{FarcError, Result};

const MAGIC: &[u8; 4] = b"tBaK";
const FRAME_SYNC: u32 = 0xA0FF;
/// Frames shorter than this are not compressed.
const MIN_CODED_SAMPLES: usize = 16;

fn corrupted(reason: &str) -> FarcError {
    FarcError::CorruptedBlock {
        offset: 0,
        reason: format!("TAK audio: {reason}"),
    }
}

fn unsupported(what: impl std::fmt::Display) -> FarcError {
    FarcError::UnsupportedCodec(format!("TAK audio: {what}"))
}

/// Bits, least significant first. Reading past the end gives zeros, see [`Bits::check`].
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// At least the next 57 bits.
    #[inline]
    fn peek(&self) -> u64 {
        let at = self.pos >> 3;
        let word = match self.data.get(at..at + 8) {
            Some(bytes) => u64::from_le_bytes(std::array::from_fn(|i| bytes[i])),
            None => (0..8).fold(0, |word, i| {
                word | u64::from(self.data.get(at + i).copied().unwrap_or(0)) << (8 * i)
            }),
        };
        word >> (self.pos & 7)
    }

    /// Reads up to 32 bits.
    #[inline]
    fn get(&mut self, len: u32) -> u32 {
        let value = self.peek() & ((1 << len) - 1);
        self.pos += len as usize;
        value as u32
    }

    #[inline]
    fn flag(&mut self) -> bool {
        self.get(1) != 0
    }

    /// Reads a two's complement number of 1 to 32 bits.
    #[inline]
    fn signed(&mut self, len: u32) -> i32 {
        let shift = 32 - len;
        ((self.get(len) << shift) as i32) >> shift
    }

    /// Counts zeros up to the next one, or up to `max` without a terminating one.
    #[inline]
    fn zeros(&mut self, max: u32) -> u32 {
        let count = self.peek().trailing_zeros().min(max);
        self.pos += (count + u32::from(count < max)) as usize;
        count
    }

    /// Reads an optional shift of 1 to 16 bits.
    fn shift(&mut self) -> u32 {
        if self.flag() { self.get(4) + 1 } else { 0 }
    }

    fn check(&self) -> Result<()> {
        if self.pos > self.data.len() * 8 {
            return Err(FarcError::UnexpectedEof("TAK audio"));
        }
        Ok(())
    }

    /// Moves to the next whole byte and checks the CRC-24 of everything since the byte `start`.
    fn check_crc(&mut self, start: usize) -> Result<()> {
        let end = self.pos.div_ceil(8);
        let stored = self.data.get(end..end + 3);
        let stored = stored.ok_or(FarcError::UnexpectedEof("TAK audio"))?;
        let expected = u32::from_le_bytes([stored[0], stored[1], stored[2], 0]);
        let actual = crc24(&self.data[start..end]);
        if actual != expected {
            return Err(FarcError::CrcMismatch { expected, actual });
        }
        self.pos = (end + 3) * 8;
        Ok(())
    }
}

/// The CRC-24 of OpenPGP.
fn crc24(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < 256 {
            let mut crc = (i as u32) << 16;
            let mut bit = 0;
            while bit < 8 {
                crc = crc << 1 ^ if crc >> 23 & 1 != 0 { 0x86_4CFB } else { 0 };
                bit += 1;
            }
            table[i] = crc & 0xFF_FFFF;
            i += 1;
        }
        table
    };
    data.iter().fold(0xB7_04CE, |crc, &byte| {
        (crc << 8 & 0xFF_FFFF) ^ TABLE[(crc >> 16) as usize ^ usize::from(byte)]
    })
}

#[derive(Clone, Copy)]
struct StreamInfo {
    multichannel: bool,
    samples: u64,
    bits: u32,
    channels: usize,
    frame_samples: usize,
    /// Subframe sizes are multiples of this.
    subframe_unit: usize,
    /// Residuals change their code after this many samples.
    residual_unit: usize,
}

impl StreamInfo {
    fn read(bits: &mut Bits) -> Result<Self> {
        let codec = bits.get(6);
        let _profile = bits.get(4);
        let duration = bits.get(4);
        let samples = u64::from(bits.get(32)) | u64::from(bits.get(3)) << 32;
        let data_type = bits.get(3);
        let rate = bits.get(18) as usize + 6000;
        let depth = bits.get(5) + 8;
        let channels = bits.get(4) as usize + 1;
        if bits.flag() {
            let _valid_bits = bits.get(5);
            if bits.flag() {
                // Speaker positions.
                bits.pos += channels * 6;
            }
        }
        bits.check()?;

        let multichannel = match codec {
            2 => false,
            4 => true,
            _ => return Err(unsupported(format_args!("codec {codec}"))),
        };
        if data_type != 0 || !matches!(depth, 8 | 16 | 24) {
            return Err(unsupported("sample format"));
        }
        if !multichannel && channels > 2 {
            return Err(corrupted("invalid channel count"));
        }
        let frame_samples = match duration {
            // 94, 125, 188 or 250 ms.
            0..=3 => rate * [3, 4, 6, 8][duration as usize] >> 5,
            4..=6 => 4096 << (duration - 4),
            7..=9 => 512 << (duration - 7),
            _ => return Err(corrupted("invalid frame duration")),
        };
        let unit = rate.div_ceil(512).next_multiple_of(4);
        let low_rate = [11_025, 22_050, 44_100]
            .iter()
            .filter(|&&r| rate < r)
            .count();
        Ok(Self {
            multichannel,
            samples,
            bits: depth,
            channels,
            frame_samples,
            subframe_unit: unit * 2,
            residual_unit: unit << low_rate,
        })
    }
}

/// Appends the samples of a TAK file as little-endian PCM, laid out as in a WAV file.
pub(super) fn decode_tak(data: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if !data.starts_with(MAGIC) {
        return Err(corrupted("missing signature"));
    }
    let mut bits = Bits::new(data);
    bits.pos = 32;
    let mut info = None;
    loop {
        let kind = bits.get(8) & 0x7F;
        let size = bits.get(24) as usize;
        bits.check()?;
        let start = bits.pos;
        match kind {
            0 => break,
            1 => info = Some(StreamInfo::read(&mut bits)?),
            _ => {}
        }
        bits.pos = start + size * 8;
        bits.check()?;
    }
    let info = info.ok_or_else(|| corrupted("missing stream information"))?;

    let mut left = info.samples;
    let mut decoder = FrameDecoder::new(info);
    while left != 0 {
        let samples = decoder.frame(&mut bits)?;
        if samples as u64 > left {
            return Err(corrupted("too many samples"));
        }
        left -= samples as u64;
        decoder.write(samples, out);
    }
    Ok(())
}

struct FrameDecoder {
    info: StreamInfo,
    channels: Vec<Vec<i32>>,
    /// What the predictors see: earlier samples, reduced to 16 bits.
    history: Vec<i16>,
}

impl FrameDecoder {
    fn new(info: StreamInfo) -> Self {
        Self {
            info,
            channels: vec![vec![0; info.frame_samples]; info.channels],
            history: Vec::new(),
        }
    }

    /// Decodes a frame and returns its number of samples per channel.
    fn frame(&mut self, bits: &mut Bits) -> Result<usize> {
        let start = bits.pos / 8;
        if bits.get(16) != FRAME_SYNC {
            return Err(corrupted("missing frame"));
        }
        let (last, has_info, has_metadata) = (bits.flag(), bits.flag(), bits.flag());
        let _number = bits.get(21);
        let mut samples = self.info.frame_samples;
        if last {
            samples = bits.get(14) as usize + 1;
            bits.get(2);
            if samples > self.info.frame_samples {
                return Err(corrupted("invalid frame size"));
            }
        }
        if has_info {
            // A repetition of what the file starts with.
            StreamInfo::read(bits)?;
            if bits.get(6) != 0 {
                bits.get(25);
            }
        }
        if has_metadata {
            return Err(unsupported("metadata in frames"));
        }
        bits.check_crc(start)?;

        let start = bits.pos / 8;
        if samples < MIN_CODED_SAMPLES {
            for channel in &mut self.channels {
                channel[..samples].fill_with(|| bits.signed(self.info.bits));
            }
        } else {
            let formats = if self.info.multichannel {
                self.channel_set(bits, samples)?
            } else {
                self.channel_pair(bits, samples)?
            };
            for (channel, format) in self.channels.iter_mut().zip(formats) {
                integrate(&mut channel[..samples], format.differences);
                if format.shift != 0 {
                    for sample in &mut channel[..samples] {
                        *sample <<= format.shift;
                    }
                }
            }
        }
        bits.check()?;
        bits.check_crc(start)?;
        Ok(samples)
    }

    fn channel_pair(&mut self, bits: &mut Bits, samples: usize) -> Result<Vec<Format>> {
        let mut formats = Vec::new();
        for channel in 0..self.info.channels {
            formats.push(self.channel(bits, channel, samples)?);
        }
        if self.info.channels == 2 {
            // A split into two parts is not used by any known encoder.
            if bits.flag() {
                bits.get(6);
            }
            let mode = bits.get(3);
            self.decorrelate(bits, mode, (0, 1), samples)?;
        }
        Ok(formats)
    }

    fn channel_set(&mut self, bits: &mut Bits, samples: usize) -> Result<Vec<Format>> {
        let channels = self.info.channels;
        let mut formats = vec![Format::default(); channels];
        if !bits.flag() {
            for (channel, format) in formats.iter_mut().enumerate() {
                *format = self.channel(bits, channel, samples)?;
            }
            return Ok(formats);
        }

        // Channels in coding order, each with a decorrelation mode and the channel it refers to.
        let mut order = Vec::new();
        let mut seen = 0u32;
        for _ in 0..bits.get(4) + 1 {
            let channel = bits.get(4) as usize;
            let mut relation = None;
            if bits.flag() {
                let mode = bits.get(2) as usize;
                let other = bits.get(4) as usize;
                // Only a side/mid pair brings its other channel along.
                let pair = mode == 1;
                if other >= channels || (seen >> other & 1 == 0) != pair {
                    return Err(corrupted("invalid channel order"));
                }
                seen |= 1 << other;
                relation = Some((pair, [1, 3, 4, 6][mode], other));
            }
            if channel >= channels || seen >> channel & 1 != 0 {
                return Err(corrupted("invalid channel order"));
            }
            seen |= 1 << channel;
            order.push((channel, relation));
        }
        if seen.count_ones() as usize != channels {
            return Err(corrupted("missing channel"));
        }
        for (channel, relation) in order {
            if let Some((true, _, other)) = relation {
                formats[other] = self.channel(bits, other, samples)?;
            }
            formats[channel] = self.channel(bits, channel, samples)?;
            if let Some((_, mode, other)) = relation {
                self.decorrelate(bits, mode, (other, channel), samples)?;
            }
        }
        Ok(formats)
    }

    fn channel(&mut self, bits: &mut Bits, channel: usize, samples: usize) -> Result<Format> {
        let shift = bits.shift();
        if shift >= self.info.bits {
            return Err(corrupted("invalid sample shift"));
        }
        let output = &mut self.channels[channel][..samples];
        output[0] = bits.signed(self.info.bits - shift);
        let differences = bits.get(2);

        let subframes = bits.get(3) as usize + 1;
        let mut ends = [samples; 8];
        for end in &mut ends[..subframes - 1] {
            *end = 1 + bits.get(6) as usize * self.info.subframe_unit;
        }
        let mut start = 1;
        let mut previous = 0;
        for &end in &ends[..subframes] {
            if end <= start || end > samples {
                return Err(corrupted("invalid subframe size"));
            }
            subframe(
                bits,
                &mut output[start - previous..end],
                previous,
                self.info.residual_unit,
                &mut self.history,
            )?;
            bits.check()?;
            previous = end - start;
            start = end;
        }
        Ok(Format { shift, differences })
    }

    fn decorrelate(
        &mut self,
        bits: &mut Bits,
        mode: u32,
        (first, second): (usize, usize),
        samples: usize,
    ) -> Result<()> {
        let Ok([a, b]) = self.channels.get_disjoint_mut([first, second]) else {
            return Err(corrupted("invalid channel pair"));
        };
        // The first sample is always stored as it is.
        let (mut a, mut b) = (&mut a[1..samples], &mut b[1..samples]);
        if matches!(mode, 4 | 6) {
            std::mem::swap(&mut a, &mut b);
        }
        let pairs = a.iter_mut().zip(b.iter_mut());
        match mode {
            0 => {}
            1 => pairs.for_each(|(a, b)| *b = b.wrapping_add(*a)),
            2 => pairs.for_each(|(a, b)| *a = b.wrapping_sub(*a)),
            3 => pairs.for_each(|(a, b)| {
                *a = a.wrapping_sub(*b >> 1);
                *b = b.wrapping_add(*a);
            }),
            4 | 5 => {
                let shift = bits.shift();
                let factor = bits.signed(10);
                pairs.for_each(|(a, b)| {
                    let scaled = factor.wrapping_mul(*b >> shift).wrapping_add(128) >> 8;
                    *a = (scaled << shift).wrapping_sub(*a);
                });
            }
            _ => predict_channel(bits, a, b, &mut self.history)?,
        }
        Ok(())
    }

    fn write(&self, samples: usize, out: &mut Vec<u8>) {
        let size = self.info.bits as usize / 8;
        let stride = size * self.info.channels;
        let start = out.len();
        out.resize(start + samples * stride, 0);
        // 8-bit samples are unsigned in WAV files.
        let offset = if size == 1 { 128 } else { 0 };
        for (i, channel) in self.channels.iter().enumerate() {
            let frames = out[start..].chunks_exact_mut(stride);
            for (frame, &sample) in frames.zip(&channel[..samples]) {
                let bytes = sample.wrapping_add(offset).to_le_bytes();
                frame[i * size..][..size].copy_from_slice(&bytes[..size]);
            }
        }
    }
}

/// How the samples of a channel were transformed before they were coded.
#[derive(Clone, Copy, Default)]
struct Format {
    /// Unused low bits.
    shift: u32,
    /// Order of the differences, 0 to 3.
    differences: u32,
}

/// Undoes differences. The first sample is stored as it is, the second as a first difference and
/// so on, until the full order is reached.
fn integrate(samples: &mut [i32], order: u32) {
    for skip in (0..order as usize).rev() {
        let mut sum = 0i32;
        for sample in samples.iter_mut().skip(skip) {
            sum = sum.wrapping_add(*sample);
            *sample = sum;
        }
    }
}

/// Rounds, limits and scales the output of a predictor.
#[inline]
fn finish_prediction(sum: i32, precision: u32, shift: u32) -> i32 {
    (sum >> precision).clamp(-0x2000, 0x1FFF) << shift
}

#[inline]
fn dot(a: &[i16], b: &[i16]) -> i32 {
    a.iter().zip(b).fold(0, |sum, (&a, &b)| {
        sum.wrapping_add(i32::from(a) * i32::from(b))
    })
}

/// Predicts most of channel `a` from the samples of channel `b` around the same time.
fn predict_channel(
    bits: &mut Bits,
    a: &mut [i32],
    b: &[i32],
    history: &mut Vec<i16>,
) -> Result<()> {
    let shift = bits.shift();
    let order = if bits.flag() { 16 } else { 8 };
    if a.len() < order {
        return Err(corrupted("frame is too short for its predictor"));
    }
    let (add_start, add_end) = (bits.flag(), bits.flag());
    let mut filter = [0i16; 16];
    for group in filter[..order].chunks_mut(4) {
        let len = 14 - bits.get(3);
        group.fill_with(|| bits.signed(len) as i16);
    }

    // The edges have no full window; they are coded as plain differences or not at all.
    let (start, end) = (order / 2, a.len() + 1 - order / 2);
    let add = |range: std::ops::Range<usize>, a: &mut [i32]| {
        for (a, b) in a[range.clone()].iter_mut().zip(&b[range]) {
            *a = a.wrapping_add(*b);
        }
    };
    if add_start {
        add(0..start, a);
    }
    if add_end {
        add(end..a.len(), a);
    }
    history.clear();
    history.extend(b.iter().map(|&b| (b >> shift) as i16));
    for (a, window) in a[start..end].iter_mut().zip(history.windows(order)) {
        let sum = dot(window, &filter[..order]).wrapping_add(1 << 9);
        *a = finish_prediction(sum, 10, shift).wrapping_sub(*a);
    }
    Ok(())
}

/// Decodes a subframe. `samples` starts with the `previous` samples of the subframe before it.
fn subframe(
    bits: &mut Bits,
    samples: &mut [i32],
    previous: usize,
    unit: usize,
    history: &mut Vec<i16>,
) -> Result<()> {
    if !bits.flag() {
        return residuals(bits, &mut samples[previous..], unit);
    }
    const ORDERS: [usize; 15] = [
        4, 8, 12, 16, 24, 32, 48, 64, 80, 96, 128, 160, 192, 224, 256,
    ];
    let order = ORDERS.get(bits.get(4) as usize).copied();
    let order = order.ok_or_else(|| corrupted("invalid predictor order"))?;
    let samples = if previous > 0 && bits.flag() {
        // Go on from the last samples of the previous subframe.
        let start = previous.checked_sub(order);
        &mut samples[start.ok_or_else(|| corrupted("invalid predictor order"))?..]
    } else {
        let samples = &mut samples[previous..];
        let differences = bits.get(2);
        let warm_up = samples.get_mut(..order);
        let warm_up = warm_up.ok_or_else(|| corrupted("invalid predictor order"))?;
        if differences > 2 {
            return Err(corrupted("invalid predictor start"));
        }
        residuals(bits, warm_up, unit)?;
        integrate(warm_up, differences);
        samples
    };

    let shift = bits.shift();
    let (filter, precision) = read_filter(bits, order)?;
    let filter = &filter[..order];
    let (start, rest) = samples.split_at_mut(order);
    residuals(bits, rest, unit)?;

    history.clear();
    history.reserve(order + rest.len());
    history.extend(start.iter().map(|&s| (s >> shift) as i16));
    for (i, sample) in rest.iter_mut().enumerate() {
        let sum = dot(&history[i..], filter).wrapping_add(1 << (precision - 1));
        *sample = finish_prediction(sum, precision, shift).wrapping_sub(*sample);
        history.push((*sample >> shift) as i16);
    }
    Ok(())
}

/// Reads reflection coefficients and turns them into a filter, for the oldest sample first.
/// Also returns the number of fractional bits.
fn read_filter(bits: &mut Bits, order: usize) -> Result<([i16; 256], u32)> {
    let size = bits.get(1) + 6;
    let mut precision = 10;
    if bits.flag() {
        precision -= bits.get(3) + 1;
        if precision < 3 {
            return Err(corrupted("invalid predictor precision"));
        }
    }
    let scale = 10 - size;
    let mut reflection = [0i32; 256];
    reflection[0] = bits.signed(10);
    reflection[1] = bits.signed(10);
    reflection[2] = bits.signed(size) << scale;
    reflection[3] = bits.signed(size) << scale;
    if order > 4 {
        let size = size - bits.get(1);
        for group in reflection[4..order].chunks_mut(4) {
            let len = size - bits.get(2);
            group.fill_with(|| bits.signed(len) << scale);
        }
    }

    // Levinson recursion in fixed point.
    let mut direct = [0i32; 256];
    for (i, &k) in reflection[..order].iter().enumerate() {
        let scaled = |x: i32| k.wrapping_mul(x).wrapping_add(256) >> 9;
        for j in 0..i.div_ceil(2) {
            let (near, far) = (direct[j], direct[i - 1 - j]);
            // In this order, as both are the same in the middle.
            direct[i - 1 - j] = far.wrapping_add(scaled(near));
            direct[j] = near.wrapping_add(scaled(far));
        }
        direct[i] = k * 64;
    }
    let drop = 15 - precision;
    let mut filter = [0; 256];
    for (to, &from) in filter[..order].iter_mut().zip(direct[..order].iter().rev()) {
        *to = (from.wrapping_add(1 << (drop - 1)) >> drop).wrapping_neg() as i16;
    }
    Ok((filter, precision))
}

/// Code of a residual: `len` bits, then escapes for larger values.
struct ResidualCode {
    len: u32,
    escape: u32,
    scale: u32,
    second_escape: u32,
    bias: u32,
}

/// The codes of modes 1 to 50. From mode 5 on, two codes are scaled by powers of two.
static CODES: [ResidualCode; 50] = {
    const fn code(mode: usize) -> ResidualCode {
        let (len, escape, scale, second_escape, bias) = match mode {
            1 => (1, 1, 1, 3, 8),
            2 => (2, 3, 1, 7, 6),
            3 => (3, 5, 2, 14, 13),
            4 => (3, 3, 3, 13, 24),
            _ if mode % 2 == 1 => (4, 11, 4, 28, 25),
            _ => (4, 6, 6, 26, 48),
        };
        let shift = if mode < 5 { 0 } else { (mode as u32 - 5) / 2 };
        ResidualCode {
            len: len + shift,
            escape: escape << shift,
            scale: scale << shift,
            second_escape: second_escape << shift,
            bias: bias << shift,
        }
    }
    let mut codes = [const { code(1) }; 50];
    let mut i = 0;
    while i < 50 {
        codes[i] = code(i + 1);
        i += 1;
    }
    codes
};

impl ResidualCode {
    #[inline]
    fn read(&self, bits: &mut Bits) -> Result<i32> {
        let mut value = bits.get(self.len);
        if value >= self.escape && bits.flag() {
            value |= 1 << self.len;
            if value < self.second_escape {
                value -= self.escape;
            } else {
                let steps = bits.zeros(9);
                value = if steps < 9 {
                    value + self.scale * steps - self.escape
                } else {
                    self.large(bits, value)?
                };
            }
        }
        Ok((value >> 1) as i32 ^ -((value & 1) as i32))
    }

    #[cold]
    fn large(&self, bits: &mut Bits, value: u32) -> Result<u32> {
        let mut len = bits.get(3);
        if len == 7 {
            len += bits.get(5);
            if len > 29 {
                return Err(corrupted("invalid residual"));
            }
        }
        let steps = if len > 0 { bits.get(len) + 1 } else { 0 };
        Ok(value
            .wrapping_add(self.scale.wrapping_mul(steps))
            .wrapping_add(self.bias))
    }
}

/// Decodes residuals, with one code for all or one for every `unit` samples.
fn residuals(bits: &mut Bits, samples: &mut [i32], unit: usize) -> Result<()> {
    if !bits.flag() {
        let mode = bits.get(6) as i32;
        return residual_run(bits, samples, mode);
    }
    // A short rest belongs to the last unit.
    let units = (samples.len() + unit / 2) / unit;
    if !(2..=128).contains(&units) {
        return Err(corrupted("invalid residual units"));
    }
    let mut modes = [0i32; 128];
    let mut mode = bits.get(6) as i32;
    modes[0] = mode;
    for slot in &mut modes[1..units] {
        match bits.zeros(6) {
            0 => {}
            1 => mode -= 1,
            2 => mode += 1,
            6 => mode = bits.get(6) as i32,
            step => {
                mode += if bits.flag() {
                    1 - step as i32
                } else {
                    step as i32 - 1
                }
            }
        }
        *slot = mode;
    }
    let (head, tail) = samples.split_at_mut((units - 1) * unit);
    let runs = head.chunks_mut(unit).chain(std::iter::once(tail));
    for (run, &mode) in runs.zip(&modes[..units]) {
        residual_run(bits, run, mode)?;
    }
    Ok(())
}

fn residual_run(bits: &mut Bits, samples: &mut [i32], mode: i32) -> Result<()> {
    if mode == 0 {
        samples.fill(0);
        return Ok(());
    }
    let code = usize::try_from(mode - 1).ok().and_then(|i| CODES.get(i));
    let code = code.ok_or_else(|| corrupted("invalid residual code"))?;
    for sample in samples {
        *sample = code.read(bits)?;
    }
    bits.check()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_start_with_lower_orders() {
        for (order, expected) in [
            (0, [1, 2, 3, 4, 5]),
            (1, [1, 3, 6, 10, 15]),
            (2, [1, 3, 8, 17, 31]),
            (3, [1, 3, 8, 20, 44]),
        ] {
            let mut samples = [1, 2, 3, 4, 5];
            integrate(&mut samples, order);
            assert_eq!(samples, expected, "order {order}");
        }
    }

    /// Damage normally stops at the checksums. Without them, frames of random bits must still
    /// not cause a panic.
    #[test]
    fn random_frames_do_not_panic() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..3000 {
            let data: Vec<u8> = (0..1500).map(|_| random() as u8).collect();
            let rate = [6000, 44_100, 192_000][round % 3];
            let samples = [300, 1024, 5000][round / 3 % 3];
            let info = StreamInfo {
                multichannel: round % 2 == 0,
                samples: 0,
                bits: [8, 16, 24][round / 9 % 3],
                channels: 2,
                frame_samples: samples,
                subframe_unit: rate / 256,
                residual_unit: rate / 512,
            };
            let mut decoder = FrameDecoder::new(info);
            let mut bits = Bits::new(&data);
            let _ = if info.multichannel {
                decoder.channel_set(&mut bits, samples)
            } else {
                decoder.channel_pair(&mut bits, samples)
            };
            // Later stages see arbitrary samples as well.
            for mode in 0..8 {
                let mut bits = Bits::new(&data[mode as usize..]);
                let _ = decoder.decorrelate(&mut bits, mode, (0, 1), samples);
            }
            for order in [4, 32, 256] {
                let _ = read_filter(&mut Bits::new(&data), order);
            }
            integrate(&mut decoder.channels[0], 3);
        }
    }
}
