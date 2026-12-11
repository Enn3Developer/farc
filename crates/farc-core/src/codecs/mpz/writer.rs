//! Frame writer: serialise the frame held in [`Mp3`] as
//! an MPEG audio Layer III frame, place its main data into the bit
//! reservoir, and output the frames no later frame can reach any more.
//!
//! # Bit buffer
//! The writer works on [`BitWriter`]: a byte buffer filled *downwards*.  A
//! field of `n` bits is written by `bit_pos -= n` and OR-ing the value,
//! shifted left by `bit_pos & 7`, as a little-endian 32-bit word into the
//! buffer at byte `bit_pos >> 3`.  Reading the buffer from high to low
//! addresses therefore yields the bitstream MSB first.  Values are *not*
//! masked to their field width, exactly like MpzSlimmer: a value wider
//! than its field spills into the bits written before it.  This matters
//! only for corrupt input and is reproduced as far as it stays inside the
//! buffer (an access outside the buffer is an error; MpzSlimmer would
//! scribble over its own fields).
//!
//! # A frame
//! 1. The 0x800 bytes below the cursor are zeroed; header (and CRC
//!    placeholder) and side info are written at the cursor, the CRC (if any)
//!    is computed over them, and these bytes are moved out of the buffer
//!    into the next [`PendingFrame`] slot of the queue together with the
//!    frame's main-data size.  The cursor is now the frame's own start
//!    `S`: everything the frame still writes is main data.
//! 2. Normal frames: the [`Ancillary`] bits (stuffing after the previous
//!    frame's Huffman data) are placed so that they end at the frame's
//!    main-data start `D = S + 8 * main_data_begin_used`; from `D` on the
//!    granules' scale factors and Huffman data follow
//!    ([`write_main_data_mpeg1`] / [`write_main_data_lsf`]).  Frames whose
//!    `part2_3_length` is coded explicitly carry no Huffman data; their
//!    ancillary bits are placed to end at `S` instead.
//! 3. The cursor moves to `S - 8 * main_len` (the end of the frame).
//! 4. Queued frames are output ([`output_oldest_frame`]) while the oldest
//!    one lies more than 0x2000 bytes above the cursor (no later frame's
//!    `main_data_begin`, at most 511 bytes, can reach into it) or the queue
//!    is full.
//! 5. When the output position has dropped below the middle of the buffer
//!    the lower half is moved up by 0x4000 bytes.
//!
//! # Huffman data of a granule ([`write_spectrum`])
//! `part2_3_length` decides everything: starting at the granule's first
//! bit, the end position `end = start - part2_3_length` is fixed.  The big
//! values are coded pairwise in up to three regions (boundaries from
//! `region0_count` / `region1_count` and the long-block scale-factor bands,
//! clipped to `2 * big_values`; a region with `table_select == 0` is
//! skipped), then quadruples of the count1 region (lines `2 * big_values`
//! .. 576); every loop stops as soon as the cursor has reached `end`.  If
//! bits are left, they are filled with ones; if the last code went past
//! `end`, the cursor is put back to `end` and the 24 bits below it are
//! cleared (the excess is cut off).

// Entry point for the frame codec (integration in mod.rs).

use super::huffman::{COUNT1_SIGNED, HUFF_SHAPE, huffman_codes, huffman_lengths};
use super::mp3::{
    Ancillary, BitWriter, FrameHeader, GranuleChannel, LINES, LSF_SLEN, LSF_SLEN_IS, Mp3,
    PendingFrame, QUEUE_LEN, ScaleFactors, SideInfo, WRITE_BUF_LEN,
};
use super::process::{BITRATE, SAMPLE_RATE};
use super::sideinfo::{LSF_NR_OF_SFB, SLEN1, SLEN2};
use super::spectral_tables::SFB_LONG_START;
use super::unit::{Output, output_oldest_frame};

/// MPEG-1 long-block scale-factor bands grouped for `scfsi` (bands 0..6,
/// 6..11, 11..16, 16..21).
const SCFSI_BANDS: [(usize, usize); 4] = [(0, 6), (6, 11), (11, 16), (16, 21)];

/// Last line at which a count1 quadruple may start (MpzSlimmer tests
/// `line <= 0x23c`).
const COUNT1_LAST_START: usize = LINES - 4;

/// Bytes the writer zeroes below its cursor before a frame.
const CLEAR_AHEAD: i32 = 0x800;

/// A queued frame is output once the cursor is this many bytes below it.
const OUTPUT_DISTANCE: i32 = 0x2000;

/// Half the buffer: when the output position drops below it, the lower
/// half moves up by this many bytes.
const HALF: usize = WRITE_BUF_LEN / 2;

fn outside(pos: i32) -> String {
    format!("mpz: frame writer outside its buffer (bit {pos})")
}

impl BitWriter {
    /// OR the 32-bit word `v << (pos & 7)` (bits shifted out are lost, as on
    /// x86) into the buffer at byte `pos >> 3`.
    #[inline]
    fn or_word(&mut self, pos: i32, v: u32) -> Result<(), String> {
        let i = usize::try_from(pos >> 3).map_err(|_| outside(pos))?;
        let w = (v << (pos & 7)).to_le_bytes();
        match self.buf.get_mut(i..i + 4) {
            Some(d) => {
                for (d, w) in d.iter_mut().zip(w) {
                    *d |= w;
                }
            }
            None => {
                // Near the top of the buffer: only bytes that change matter.
                for (k, w) in w.into_iter().enumerate().filter(|&(_, w)| w != 0) {
                    *self.buf.get_mut(i + k).ok_or_else(|| outside(pos))? |= w;
                }
            }
        }
        Ok(())
    }

    /// Write `v` as an `n`-bit field (not masked).
    #[inline]
    fn put(&mut self, v: u32, n: u32) -> Result<(), String> {
        self.bit_pos = self.bit_pos.wrapping_sub(n as i32);
        self.or_word(self.bit_pos, v)
    }

    /// Clear the 24 bits below `pos` (MpzSlimmer ANDs the word at byte
    /// `(pos - 24) >> 3` with `!(0xffffff << (pos & 7))`).
    fn clear_below(&mut self, pos: i32) -> Result<(), String> {
        let at = pos.wrapping_sub(24);
        let i = usize::try_from(at >> 3).map_err(|_| outside(at))?;
        let mask = (!(0x00ff_ffffu32 << (pos & 7))).to_le_bytes();
        for (k, m) in mask.into_iter().enumerate().filter(|&(_, m)| m != 0xff) {
            *self.buf.get_mut(i + k).ok_or_else(|| outside(at))? &= m;
        }
        Ok(())
    }

    /// Byte index of a bit position, rounding towards zero like the
    /// original's signed division by 8.
    fn byte_of(pos: i32) -> i32 {
        pos / 8
    }

    /// Place `anc.bits` ancillary bits so that they end at bit `end`: full
    /// bytes from `end + bits` downwards, then the remaining `r` bits, which
    /// the last byte holds in its high bits.  Leaves the cursor at `end`.
    fn put_ancillary(&mut self, anc: &Ancillary, end: i32) -> Result<(), String> {
        let bits = anc.bits;
        self.bit_pos = end.wrapping_add(bits);
        let full = ((bits - 1) / 8) as usize;
        let bytes = anc
            .bytes
            .get(..=full)
            .ok_or("mpz: ancillary data longer than its buffer")?;
        for &b in &bytes[..full] {
            self.put(b as u32, 8)?;
        }
        let rest = bits - 8 * full as i32;
        self.put(
            (bytes[full] >> (bits.wrapping_neg() & 7)) as u32,
            rest as u32,
        )
    }
}

/// Frame length in bytes (`samples / 8 * bitrate / sampling rate +
/// padding`), or an error for a reserved sampling rate (MpzSlimmer
/// divides by zero).
fn frame_bytes(h: FrameHeader) -> Result<i32, String> {
    let id = h.is_mpeg1() as usize;
    let rate = SAMPLE_RATE[id][h.not_mpeg25() as usize][h.sampling_frequency() as usize];
    if rate == 0 {
        return Err("mpz: frame with reserved sampling rate".into());
    }
    let per_bitrate = if id == 1 { 1152 / 8 } else { 576 / 8 };
    Ok(
        (per_bitrate * BITRATE[id][h.bitrate_index() as usize] / rate) as i32
            + h.padding_bit() as i32,
    )
}

/// Row of [`SFB_LONG_START`]: sampling-frequency index + 3 for MPEG-2 + 3
/// more for MPEG-2.5.
fn sfb_row(h: FrameHeader) -> Result<&'static [u16; 23], String> {
    let row =
        h.sampling_frequency() as usize + 3 * (!h.is_mpeg1() as usize + !h.not_mpeg25() as usize);
    SFB_LONG_START
        .get(row)
        .ok_or_else(|| "mpz: frame with reserved sampling rate".into())
}

/// Write one frame: see the module doc.
pub(crate) fn write_frame(mp3: &mut Mp3, out: &mut Output) -> Result<(), String> {
    let start = mp3.writer.bit_pos;
    let explicit = mp3.side.part2_3_length_explicit;
    let h = mp3.header;

    // Header, CRC and side info, moved into the queue.
    let head_len = write_head(mp3, start)?;
    let main_len = frame_bytes(h)? - head_len as i32;
    let slot = &mut mp3.queue.slots[mp3.queue.write as usize % QUEUE_LEN];
    slot.head_len = head_len as i32;
    slot.main_len = main_len;
    mp3.queue.write = (mp3.queue.write + 1) % QUEUE_LEN as u16;

    // Main data.
    if explicit {
        if mp3.ancillary.bits > 0 {
            mp3.writer.put_ancillary(&mp3.ancillary, start)?;
        }
    } else {
        let data_start = start.wrapping_add(mp3.side.main_data_begin_used.wrapping_mul(8));
        if mp3.ancillary.bits > 0 {
            mp3.writer.put_ancillary(&mp3.ancillary, data_start)?;
        }
        mp3.writer.bit_pos = data_start;
        if h.is_mpeg1() {
            write_main_data_mpeg1(mp3)?;
        } else {
            write_main_data_lsf(mp3)?;
        }
    }
    mp3.writer.bit_pos = start.wrapping_sub(8 * main_len);

    // Output the frames that are complete.
    loop {
        let (read, write) = (mp3.queue.read as u32, mp3.queue.write as u32);
        let far_enough = read != write
            && BitWriter::byte_of(mp3.writer.bit_pos).wrapping_add(OUTPUT_DISTANCE)
                < mp3.writer.flush_pos.wrapping_add(1);
        // The original compares `write + 1` with `read` without wrapping it.
        if !far_enough && write + 1 != read {
            break;
        }
        output_oldest_frame(mp3, out)?;
    }

    // Keep the live part of the buffer in its upper half.
    if mp3.writer.flush_pos < HALF as i32 {
        mp3.writer.buf.copy_within(..HALF, HALF);
        mp3.writer.bit_pos = mp3.writer.bit_pos.wrapping_add(8 * HALF as i32);
        mp3.writer.flush_pos = mp3.writer.flush_pos.wrapping_add(HALF as i32);
    }
    mp3.reservoir_reset = false;
    Ok(())
}

/// Write header, CRC and side info at `start`, set the side-info fields the
/// writer derives, compute the CRC, and move the bytes into the queue slot
/// [`FrameQueue::write`](super::mp3::FrameQueue::write).  Returns their
/// length.
fn write_head(mp3: &mut Mp3, start: i32) -> Result<usize, String> {
    let Mp3 {
        header: h,
        side,
        writer: w,
        queue,
        reservoir_reset,
        ..
    } = mp3;
    let h = *h;

    // Zero the area below the cursor.
    let top = BitWriter::byte_of(start.wrapping_sub(8));
    let from = top.saturating_sub(CLEAR_AHEAD).max(0);
    if top >= from {
        let range = from as usize..=top as usize;
        w.buf.get_mut(range).ok_or_else(|| outside(start))?.fill(0);
    }

    // Header word (stored, not OR-ed) and the CRC placeholder: the low 16
    // bits of the header word, i.e. stream header bytes 2 and 3, which makes
    // the CRC below cover them as ISO 11172-3 requires.
    w.bit_pos = start.wrapping_sub(32);
    let i = usize::try_from(w.bit_pos >> 3).map_err(|_| outside(w.bit_pos))?;
    w.buf
        .get_mut(i..i + 4)
        .ok_or_else(|| outside(start))?
        .copy_from_slice(&h.0.to_le_bytes());
    let crc = !h.protection_bit();
    if crc {
        w.put(h.0 & 0xffff, 16)?;
    }

    write_side_info(h, side, w, *reservoir_reset)?;

    let side_len = h.side_info_len();
    let head_len = 4 + 2 * crc as usize + side_len;
    let low = usize::try_from(BitWriter::byte_of(w.bit_pos)).map_err(|_| outside(w.bit_pos))?;
    let bytes = w
        .buf
        .get_mut(low..low + head_len)
        .ok_or_else(|| outside(w.bit_pos))?;
    if crc {
        // CRC-16 (poly 0x8005, init 0xffff, MSB first) over the placeholder
        // and the side info, stored over the placeholder.
        let covered = &bytes[..side_len + 2];
        let crc = covered.iter().rev().fold(0xffffu32, |mut crc, &b| {
            let mut data = (b as u32) << 8;
            for _ in 0..8 {
                crc <<= 1;
                data <<= 1;
                if (data ^ crc) & 0x1_0000 != 0 {
                    crc ^= 0x8005;
                }
            }
            crc
        });
        bytes[side_len..side_len + 2].copy_from_slice(&(crc as u16).to_le_bytes());
    }

    // Move the bytes into the queue (in stream order) and out of the buffer.
    let slot: &mut PendingFrame = &mut queue.slots[queue.write as usize % QUEUE_LEN];
    for (d, s) in slot.head[..head_len].iter_mut().zip(bytes.iter().rev()) {
        *d = *s;
    }
    bytes.fill(0);
    Ok(head_len)
}

/// Side info (ISO 11172-3 2.4.1.7 / 13818-3 2.4.1.7).  Also derives
/// `main_data_begin_used`, `total_part2_3_length` and, with window
/// switching, the implied `table_select[2]`, `region0_count` and
/// `region1_count`.
fn write_side_info(
    h: FrameHeader,
    side: &mut SideInfo,
    w: &mut BitWriter,
    reset: bool,
) -> Result<(), String> {
    let mpeg1 = h.is_mpeg1();
    let nch = h.channels();
    w.put(side.main_data_begin as u32, if mpeg1 { 9 } else { 8 })?;
    side.main_data_begin_used = if reset { 0 } else { side.main_data_begin };
    let private_len = match (mpeg1, nch) {
        (true, 1) => 5,
        (true, _) => 3,
        (false, 1) => 1,
        (false, _) => 2,
    };
    w.put(side.private_bits as u32, private_len)?;
    if mpeg1 {
        for scfsi in &side.scfsi[..nch] {
            for &s in scfsi {
                w.put(s as u32, 1)?;
            }
        }
    }
    side.total_part2_3_length = 0;
    let explicit = side.part2_3_length_explicit;
    for gr in 0..h.granules() {
        for ch in 0..nch {
            let g: &mut GranuleChannel = &mut side.gc[gr][ch];
            w.put(
                if explicit {
                    g.coded_part2_3_length
                } else {
                    g.part2_3_length
                } as u32,
                12,
            )?;
            side.total_part2_3_length = side.total_part2_3_length.wrapping_add(g.part2_3_length);
            w.put(g.big_values as u32, 9)?;
            w.put(g.global_gain as u32, 8)?;
            w.put(g.scalefac_compress as u32, if mpeg1 { 4 } else { 9 })?;
            w.put(g.window_switching_flag as u32, 1)?;
            if g.window_switching_flag {
                w.put(g.block_type as u32, 2)?;
                w.put(g.mixed_block_flag as u32, 1)?;
                w.put(g.table_select[0] as u32, 5)?;
                w.put(g.table_select[1] as u32, 5)?;
                g.table_select[2] = 0;
                for &gain in &g.subblock_gain {
                    w.put(gain as u32, 3)?;
                }
                g.region0_count = if !mpeg1 && g.block_type == 2 { 5 } else { 7 };
                g.region1_count = 22;
            } else {
                for &t in &g.table_select {
                    w.put(t as u32, 5)?;
                }
                w.put(g.region0_count as u32, 4)?;
                w.put(g.region1_count as u32, 3)?;
            }
            if mpeg1 {
                w.put(g.preflag as u32, 1)?;
            }
            w.put(g.scalefac_scale as u32, 1)?;
            w.put(g.count1table_select as u32, 1)?;
        }
    }
    Ok(())
}

/// The spectrum as MpzSlimmer addresses it: one array of
/// `[gr][ch][576]` lines, so that a corrupt `big_values` reads on into the
/// next channel like MpzSlimmer (and fails beyond the last one).
fn flat(spectrum: &[[[i16; LINES]; 2]; 2]) -> &[i16] {
    spectrum.as_flattened().as_flattened()
}

/// Main data of an MPEG-1 frame: per
/// granule and channel with `part2_3_length > 0`, the scale factors (long
/// blocks: per `scfsi` band either copied from granule 0 or written with
/// slen1 for bands 0..11 and slen2 above; short/mixed blocks: mixed long
/// bands 0..8 with slen1, then short bands 0 (3 if mixed)..12 x 3 windows
/// with slen1 below band 6), then the Huffman data.
fn write_main_data_mpeg1(mp3: &mut Mp3) -> Result<(), String> {
    let Mp3 {
        header,
        side,
        scalefac,
        spectrum,
        writer: w,
        ..
    } = mp3;
    let h = *header;
    let sfb = sfb_row(h)?;
    for gr in 0..2 {
        for ch in 0..h.channels() {
            let g = &side.gc[gr][ch];
            if g.part2_3_length == 0 {
                continue;
            }
            let end = w.bit_pos.wrapping_sub(g.part2_3_length as i32);
            let sfc = g.scalefac_compress as usize;
            let (Some(&slen1), Some(&slen2)) = (SLEN1.get(sfc), SLEN2.get(sfc)) else {
                return Err("mpz: MPEG-1 scalefac_compress out of range".into());
            };
            let (slen1, slen2) = (u32::from(slen1), u32::from(slen2));
            if g.block_type == 2 {
                let first_short = if g.mixed_block_flag {
                    for &s in &scalefac[gr][ch].long[..8] {
                        w.put(s as u32, slen1)?;
                    }
                    3
                } else {
                    0
                };
                for (band, windows) in scalefac[gr][ch]
                    .short
                    .iter()
                    .enumerate()
                    .take(12)
                    .skip(first_short)
                {
                    for &s in windows {
                        w.put(s as u32, if band < 6 { slen1 } else { slen2 })?;
                    }
                }
            } else {
                for (k, &(lo, hi)) in SCFSI_BANDS.iter().enumerate() {
                    if gr == 1 && side.scfsi[ch][k] {
                        let granule0 = scalefac[0][ch].long;
                        scalefac[1][ch].long[lo..hi].copy_from_slice(&granule0[lo..hi]);
                        continue;
                    }
                    for &s in &scalefac[gr][ch].long[lo..hi] {
                        w.put(s as u32, if lo < 11 { slen1 } else { slen2 })?;
                    }
                }
            }
            write_spectrum(g, sfb, flat(spectrum), (2 * gr + ch) * LINES, end, w)?;
        }
    }
    Ok(())
}

/// Main data of an MPEG-2/2.5 (LSF) frame:
/// one granule; per channel the scale factors in the four `nr_of_sfb`
/// partitions of the slen entry (the intensity-stereo table for the right
/// channel when `mode_extension` has intensity stereo), then the Huffman
/// data.  Also sets `preflag` from the slen entry, zeroes the scale factors
/// of partitions with slen 0 and the `2 * kind + 1` slots after the last
/// one (kind 0 long, 1 short, 2 mixed), as MpzSlimmer does.
fn write_main_data_lsf(mp3: &mut Mp3) -> Result<(), String> {
    let Mp3 {
        header,
        side,
        scalefac,
        spectrum,
        writer: w,
        ..
    } = mp3;
    let h = *header;
    let sfb = sfb_row(h)?;
    for ch in 0..h.channels() {
        let g = &mut side.gc[0][ch];
        let end = w.bit_pos.wrapping_sub(g.part2_3_length as i32);
        let intensity_right = h.mode_extension() & 1 != 0 && ch == 1;
        let sfc = g.scalefac_compress as usize;
        let entry = *if intensity_right {
            LSF_SLEN_IS.get(sfc >> 1)
        } else {
            LSF_SLEN.get(sfc)
        }
        .ok_or("mpz: LSF scalefac_compress out of range")?;
        g.preflag = entry >> 15 & 1 != 0;
        let kind = match (g.block_type, g.mixed_block_flag) {
            (2, false) => 1,
            (2, true) => 2,
            _ => 0,
        };
        let counts = LSF_NR_OF_SFB
            .get((entry >> 12 & 7) as usize)
            .ok_or("mpz: LSF slen entry")?[kind];
        let sf = &mut scalefac[0][ch];
        let mut k = 0;
        for (part, &n) in counts.iter().enumerate() {
            let slen = entry >> (3 * part) & 7;
            for _ in 0..n {
                let s = sf_slot(sf, k)?;
                if slen == 0 {
                    *s = 0;
                } else {
                    w.put(*s as u32, slen)?;
                }
                k += 1;
            }
        }
        for _ in 0..2 * kind + 1 {
            *sf_slot(sf, k)? = 0;
            k += 1;
        }
        write_spectrum(g, sfb, flat(spectrum), ch * LINES, end, w)?;
    }
    Ok(())
}

/// Scale-factor slot `k` of a granule/channel as the LSF code addresses it:
/// slots `0..39` are [`ScaleFactors::long`], `39..78` [`ScaleFactors::short`].
fn sf_slot(sf: &mut ScaleFactors, k: usize) -> Result<&mut u8, String> {
    let s = k.checked_sub(39);
    match s {
        None => sf.long.get_mut(k),
        Some(s) => sf.short.get_mut(s / 3).and_then(|w| w.get_mut(s % 3)),
    }
    .ok_or_else(|| "mpz: LSF scale factors out of range".into())
}

/// Huffman data of one granule/channel from `spectrum[base..]` up to the
/// bit position `end` (see the module doc).
fn write_spectrum(
    g: &GranuleChannel,
    sfb: &[u16; 23],
    spectrum: &[i16],
    base: usize,
    end: i32,
    w: &mut BitWriter,
) -> Result<(), String> {
    let big = 2 * g.big_values as usize;
    let boundary = |i: usize| {
        sfb.get(i)
            .map(|&b| (b as usize).min(big))
            .ok_or("mpz: region0_count out of range")
    };
    let region1 = boundary(g.region0_count as usize + 1)?;
    let region2 = boundary((g.region0_count as usize + g.region1_count as usize + 2).min(22))?;
    let regions = [(0, region1), (region1, region2), (region2, big)];
    for (&(lo, hi), &table) in regions.iter().zip(&g.table_select) {
        if table == 0 || w.bit_pos <= end {
            continue;
        }
        let table = PairTable::new(table as usize)?;
        let mut line = lo;
        while line < hi {
            let pair = spectrum
                .get(base + line..base + line + 2)
                .ok_or("mpz: big_values beyond the spectrum")?;
            table.put_pair(w, pair[0], pair[1])?;
            line += 2;
            if w.bit_pos <= end {
                break;
            }
        }
    }

    let count1 = &COUNT1_SIGNED[g.count1table_select as usize];
    let mut line = big;
    while w.bit_pos > end && line <= COUNT1_LAST_START {
        let q = &spectrum[base + line..base + line + 4];
        let index = q.iter().fold(0, |i, &v| i << 2 | (v as u16 & 3) as usize);
        let e = count1[index] as u32;
        w.put(e & 0x3ff, e >> 10)?;
        line += 4;
    }

    while w.bit_pos > end {
        w.put(1, 1)?;
    }
    w.bit_pos = end;
    w.clear_below(end)
}

/// A big-value Huffman table: code words, lengths, row length and linbits.
struct PairTable {
    codes: &'static [u16],
    lengths: &'static [u8],
    xlen: usize,
    linbits: u32,
}

impl PairTable {
    fn new(t: usize) -> Result<Self, String> {
        let &(xlen, linbits) = HUFF_SHAPE.get(t).ok_or("mpz: table_select out of range")?;
        Ok(PairTable {
            codes: huffman_codes(t),
            lengths: huffman_lengths(t),
            xlen: xlen as usize,
            linbits: linbits as u32,
        })
    }

    /// Code word of the clamped magnitudes, then per value its linbits
    /// (magnitude >= 15) and sign (nonzero; 1 = negative).  A value of 0
    /// counts as "negative" but has no sign bit.
    #[inline]
    fn put_pair(&self, w: &mut BitWriter, x: i16, y: i16) -> Result<(), String> {
        let (ax, sx) = magnitude_sign(x);
        let (ay, sy) = magnitude_sign(y);
        let index = ax.min(15) as usize * self.xlen + ay.min(15) as usize;
        let (code, len) = match (self.codes.get(index), self.lengths.get(index)) {
            (Some(&c), Some(&l)) => (c, l),
            _ => return Err("mpz: spectral value outside its Huffman table".into()),
        };
        w.put(code as u32, len as u32)?;
        for (a, s) in [(ax, sx), (ay, sy)] {
            if a >= 15 {
                w.put(a - 15, self.linbits)?;
            }
            if a != 0 {
                w.put(s, 1)?;
            }
        }
        Ok(())
    }
}

fn magnitude_sign(v: i16) -> (u32, u32) {
    if v > 0 {
        (v as u32, 0)
    } else {
        ((v as i32).unsigned_abs(), 1)
    }
}
