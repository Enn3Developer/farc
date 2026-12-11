//! Native pure-Rust decoder for Christian Schneider's **Precomp 0.4.8** PCF streams
//! (FreeArc `pref` / `precomp` method), ported from `schnaader/precomp-cpp` (`precomp.cpp`,
//! Apache-2.0) with zero `unsafe`.
//!
//! Supported stream types (everything `precomp -r` 0.4.8 handles except GIF, Base64, bZip2 and
//! MP3, which are reported as errors):
//! * PDF (incl. 8/24-bit BMP row padding), ZIP, GZIP, PNG, multi-IDAT PNG, SWF, brute and raw
//!   zLib/deflate streams, rebuilt bit-exactly with the pure-Rust preflate reencoder,
//!   including recursion (nested PCF bodies);
//! * JPG streams compressed with brunsli (`crate::codecs::brunsli`, optionally with brotli-compressed
//!   metadata via `crate::codecs::brotli`) or packJPG (`crate::codecs::packjpg`), including the
//!   Motion-JPEG
//!   DHT removal.
//!
//! Independent streams are reconstructed in parallel on a worker pool; output order and bytes
//! are identical to the sequential decoder. Memory in flight is bounded.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use crate::codecs::preflate::preflate_reencode;

const D_PDF: u8 = 0;
const D_ZIP: u8 = 1;
const D_GZIP: u8 = 2;
const D_PNG: u8 = 3;
const D_MULTIPNG: u8 = 4;
const D_GIF: u8 = 5;
const D_JPG: u8 = 6;
const D_SWF: u8 = 7;
const D_BASE64: u8 = 8;
const D_BZIP2: u8 = 9;
const D_MP3: u8 = 10;
const D_BRUTE: u8 = 254;
const D_RAW: u8 = 255;

/// `JPG_MAX_MEMORY_SIZE` from precomp's `precomp_jpg.h`: above it precomp always uses packJPG.
const JPG_MAX_MEMORY_SIZE: u64 = 512 * 1024 * 1024;
/// `MJPGDHT_LEN`: size of the standard Motion-JPEG DHT segment precomp inserts.
const MJPGDHT_LEN: usize = 420;
/// Nesting limit for recursive PCF bodies (precomp's default maximum is 10).
const MAX_RECURSION_DEPTH: usize = 64;
/// Raw (uncompressed) blocks are forwarded in chunks of this size.
const RAW_CHUNK: u64 = 8 << 20;
/// Upper bound for bytes buffered by the parallel pipeline (inputs + expected outputs).
const PIPELINE_BUDGET: usize = 768 << 20;

type Res<T> = Result<T, String>;

fn corrupt<T>(msg: impl std::fmt::Display) -> Res<T> {
    Err(format!("precomp: {msg}"))
}

/// Byte reader over the PCF input with precomp's integer encodings.
struct Reader<'a> {
    inner: &'a mut dyn Read,
}

impl Reader<'_> {
    fn u8_opt(&mut self) -> Res<Option<u8>> {
        let mut b = [0u8; 1];
        loop {
            match self.inner.read(&mut b) {
                Ok(0) => return Ok(None),
                Ok(_) => return Ok(Some(b[0])),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return corrupt(format!("read error: {e}")),
            }
        }
    }

    fn u8(&mut self) -> Res<u8> {
        match self.u8_opt()? {
            Some(b) => Ok(b),
            None => corrupt("unexpected end of input"),
        }
    }

    fn u32_be(&mut self) -> Res<u32> {
        let mut b = [0u8; 4];
        self.exact(&mut b)?;
        Ok(u32::from_be_bytes(b))
    }

    fn exact(&mut self, buf: &mut [u8]) -> Res<()> {
        self.inner.read_exact(buf).or_else(|e| corrupt(format!("unexpected end of input ({e})")))
    }

    /// Reads exactly `len` bytes. The buffer grows with the data actually read, so a corrupt
    /// huge length fails at end of input instead of allocating.
    fn vec(&mut self, len: u64) -> Res<Vec<u8>> {
        let mut v = Vec::with_capacity(len.min(64 << 20) as usize);
        (&mut *self.inner)
            .take(len)
            .read_to_end(&mut v)
            .or_else(|e| corrupt(format!("read error: {e}")))?;
        if v.len() as u64 != len {
            return corrupt("unexpected end of input");
        }
        Ok(v)
    }

    /// Reads up to `len` bytes, tolerating end of input (C `fread` semantics).
    fn upto(&mut self, len: usize) -> Res<usize> {
        let mut buf = [0u8; 8];
        let mut got = 0;
        while got < len {
            let n = len - got;
            match self.inner.read(&mut buf[..n.min(8)]) {
                Ok(0) => break,
                Ok(k) => got += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return corrupt(format!("read error: {e}")),
            }
        }
        Ok(got)
    }

    /// `fin_fget_vlint`: precomp's bijective base-128 variable-length integer.
    fn vlint(&mut self) -> Res<u64> {
        let mut v: u64 = 0;
        let mut o: u64 = 0;
        let mut s: u32 = 0;
        loop {
            let c = u64::from(self.u8()?);
            if c < 128 {
                let tail = c.checked_shl(s).filter(|x| x >> s == c);
                return tail
                    .and_then(|t| v.checked_add(o)?.checked_add(t))
                    .filter(|&x| x <= i64::MAX as u64)
                    .ok_or_else(|| "precomp: vlint overflow".to_string());
            }
            v = v
                .checked_add((c & 127).checked_shl(s).filter(|x| x >> s == c & 127).ok_or("precomp: vlint overflow")?)
                .ok_or("precomp: vlint overflow")?;
            s += 7;
            if s > 63 {
                return corrupt("vlint too long");
            }
            o = (o + 1).checked_shl(7).filter(|x| x >> 7 == o + 1).ok_or("precomp: vlint overflow")?;
        }
    }
}

/// How the uncompressed data of a deflate stream is stored.
enum Unpacked {
    Plain(Vec<u8>),
    /// Recursion: a nested PCF body decoding to the uncompressed data.
    Recursion(Vec<u8>),
}

struct DeflateJob {
    /// Bytes emitted before the deflate stream (type prefix + stored header).
    prefix: Vec<u8>,
    recon: Vec<u8>,
    compressed_size: u64,
    uncompressed_size: u64,
    unpacked: Unpacked,
    /// Multi-IDAT PNG: (crcs, lengths); `None` for a contiguous deflate stream.
    multipng: Option<(Vec<u32>, Vec<u32>)>,
}

struct JpgJob {
    header1: u8,
    recompressed_len: u64,
    data: Vec<u8>,
}

enum Job {
    Deflate(DeflateJob),
    Jpg(JpgJob),
}

impl Job {
    /// Approximate bytes held while the job is queued plus the bytes it will produce.
    fn cost(&self) -> usize {
        let c = match self {
            Job::Deflate(d) => {
                let u = match &d.unpacked {
                    Unpacked::Plain(v) | Unpacked::Recursion(v) => v.len() as u64,
                };
                u + d.uncompressed_size + d.recon.len() as u64 + d.compressed_size
            }
            Job::Jpg(j) => j.data.len() as u64 + 2 * j.recompressed_len,
        };
        c.min(usize::MAX as u64) as usize
    }
}

enum Item {
    /// Uncompressed bytes copied verbatim (length).
    Raw(u64),
    Job(Job),
    /// `header1 == 0` with length 0: end of the PCF body.
    End,
}

/// `fin_fget_deflate_hdr`: returns the reconstructed header bytes.
fn read_deflate_hdr(r: &mut Reader, header1: u8, inc_last_hdr_byte: bool) -> Res<Vec<u8>> {
    let zlib_perfect = (header1 & 2) == 0;
    if zlib_perfect {
        let _zlib_params = r.u8()?;
    }
    let hdr_len = r.vlint()?;
    if hdr_len > (1 << 20) {
        return corrupt(format!("unreasonable deflate header length {hdr_len}"));
    }
    let mut hdr = r.vec(hdr_len)?;
    if inc_last_hdr_byte {
        match hdr.last_mut() {
            Some(b) => *b = b.wrapping_sub(1),
            None => return corrupt("empty deflate header"),
        }
    }
    if zlib_perfect {
        // Precomp 0.4.8 only writes preflate streams; reconstruction of zLib-perfect streams
        // would need reconstruction data that is never stored.
        return corrupt("legacy zLib-perfect stream (not produced by precomp 0.4.8)");
    }
    Ok(hdr)
}

/// `fin_fget_recon_data`: (recon data, compressed size, uncompressed size).
fn read_recon_data(r: &mut Reader) -> Res<(Vec<u8>, u64, u64)> {
    let sz = r.vlint()?;
    let recon = r.vec(sz)?;
    let compressed_size = r.vlint()?;
    let uncompressed_size = r.vlint()?;
    if uncompressed_size > u64::from(u32::MAX) {
        return corrupt("deflate stream too large");
    }
    Ok((recon, compressed_size, uncompressed_size))
}

/// `fin_fget_deflate_rec` (ZIP / GZIP / SWF / brute / raw).
fn read_deflate_rec(r: &mut Reader, header1: u8, prefix: &[u8], inc_last: bool) -> Res<Job> {
    let mut out = prefix.to_vec();
    out.extend_from_slice(&read_deflate_hdr(r, header1, inc_last)?);
    let (recon, compressed_size, uncompressed_size) = read_recon_data(r)?;
    let unpacked = if header1 & 128 != 0 {
        let rec_len = r.vlint()?;
        Unpacked::Recursion(r.vec(rec_len)?)
    } else {
        Unpacked::Plain(r.vec(uncompressed_size)?)
    };
    Ok(Job::Deflate(DeflateJob {
        prefix: out,
        recon,
        compressed_size,
        uncompressed_size,
        unpacked,
        multipng: None,
    }))
}

fn parse_item(r: &mut Reader) -> Res<Item> {
    let Some(header1) = r.u8_opt()? else { return Ok(Item::End) };
    if header1 == 0 {
        let len = r.vlint()?;
        return Ok(if len == 0 { Item::End } else { Item::Raw(len) });
    }
    let headertype = r.u8()?;
    let job = match headertype {
        D_PDF => {
            let mut prefix = b"/FlateDecode".to_vec();
            prefix.extend_from_slice(&read_deflate_hdr(r, header1, false)?);
            let (recon, compressed_size, uncompressed_size) = read_recon_data(r)?;
            let bmp_c = header1 >> 6;
            let mut bmp_width: i32 = 0;
            if bmp_c == 1 || bmp_c == 2 {
                let mut bmp_hdr = vec![0u8; if bmp_c == 1 { 54 + 1024 } else { 54 }];
                r.exact(&mut bmp_hdr)?;
                bmp_width = i32::from_le_bytes([bmp_hdr[18], bmp_hdr[19], bmp_hdr[20], bmp_hdr[21]]);
                if bmp_c == 2 {
                    bmp_width = bmp_width.wrapping_mul(3);
                }
            }
            let unpacked = if bmp_c == 0 || bmp_width % 4 == 0 {
                r.vec(uncompressed_size)?
            } else {
                // fread_skip: lines of `bmp_width` bytes, each followed by 4-byte alignment padding.
                let line_len = u64::from(bmp_width as u32);
                let skip_len = (bmp_width.wrapping_neg() & 3) as usize;
                let mut buf = Vec::with_capacity(uncompressed_size.min(64 << 20) as usize);
                loop {
                    let remaining = uncompressed_size - buf.len() as u64;
                    if remaining == 0 {
                        break;
                    }
                    if remaining >= line_len {
                        let line = r.vec(line_len)?;
                        buf.extend_from_slice(&line);
                        if r.upto(skip_len)? == 0 && (buf.len() as u64) < uncompressed_size {
                            return corrupt("unexpected end of input in BMP data");
                        }
                    } else {
                        let rest = r.vec(remaining)?;
                        buf.extend_from_slice(&rest);
                    }
                }
                buf
            };
            Job::Deflate(DeflateJob {
                prefix,
                recon,
                compressed_size,
                uncompressed_size,
                unpacked: Unpacked::Plain(unpacked),
                multipng: None,
            })
        }
        D_ZIP => read_deflate_rec(r, header1, b"PK\x03\x04", false)?,
        D_GZIP => read_deflate_rec(r, header1, &[31, 139], false)?,
        D_SWF => read_deflate_rec(r, header1, b"CWS", true)?,
        D_BRUTE => read_deflate_rec(r, header1, b"", false)?,
        D_RAW => read_deflate_rec(r, header1, b"", true)?,
        D_PNG => {
            let mut prefix = b"IDAT".to_vec();
            prefix.extend_from_slice(&read_deflate_hdr(r, header1, true)?);
            let (recon, compressed_size, uncompressed_size) = read_recon_data(r)?;
            let unpacked = Unpacked::Plain(r.vec(uncompressed_size)?);
            Job::Deflate(DeflateJob { prefix, recon, compressed_size, uncompressed_size, unpacked, multipng: None })
        }
        D_MULTIPNG => {
            let mut prefix = b"IDAT".to_vec();
            prefix.extend_from_slice(&read_deflate_hdr(r, header1, true)?);
            let idat_count = r
                .vlint()?
                .checked_add(1)
                .filter(|&c| c <= i32::MAX as u64)
                .ok_or("precomp: invalid IDAT count")?;
            let mut crcs = Vec::with_capacity(idat_count.min(1 << 16) as usize);
            let mut lengths = Vec::with_capacity(idat_count.min(1 << 16) as usize);
            crcs.push(0u32);
            lengths.push((r.vlint()? as u32).wrapping_sub(2));
            for _ in 1..idat_count {
                crcs.push(r.u32_be()?);
                lengths.push(r.vlint()? as u32);
            }
            let (recon, compressed_size, uncompressed_size) = read_recon_data(r)?;
            let unpacked = Unpacked::Plain(r.vec(uncompressed_size)?);
            Job::Deflate(DeflateJob {
                prefix,
                recon,
                compressed_size,
                uncompressed_size,
                unpacked,
                multipng: Some((crcs, lengths)),
            })
        }
        D_JPG => {
            let recompressed_len = r.vlint()?;
            let decompressed_len = r.vlint()?;
            let data = r.vec(decompressed_len)?;
            Job::Jpg(JpgJob { header1, recompressed_len, data })
        }
        D_GIF => return Err(format!("{UNSUPPORTED_PREFIX}GIF streams")),
        D_BASE64 => return Err(format!("{UNSUPPORTED_PREFIX}Base64 streams")),
        D_BZIP2 => return Err(format!("{UNSUPPORTED_PREFIX}bZip2 streams")),
        D_MP3 => return Err(format!("{UNSUPPORTED_PREFIX}MP3 streams")),
        other => return Err(format!("{UNSUPPORTED_PREFIX}stream type {other}")),
    };
    Ok(Item::Job(job))
}

/// `OwnFileOutputStreamMultiPNG::write` applied to the whole reencoded stream.
fn split_multipng(out: &mut Vec<u8>, data: &[u8], crcs: &[u32], lengths: &[u32]) {
    let count = lengths.len();
    let mut idx = 0usize;
    let mut to_read = lengths[0] as usize;
    let mut buf = data;
    while buf.len() > to_read {
        out.extend_from_slice(&buf[..to_read]);
        buf = &buf[to_read..];
        idx += 1;
        if idx >= count {
            return;
        }
        out.extend_from_slice(&crcs[idx].to_be_bytes());
        to_read = lengths[idx] as usize;
        out.extend_from_slice(&lengths[idx].to_be_bytes());
        out.extend_from_slice(b"IDAT");
    }
    out.extend_from_slice(buf);
}

fn process_deflate(job: DeflateJob, depth: usize) -> Res<Vec<u8>> {
    let DeflateJob { mut prefix, recon, compressed_size, uncompressed_size, unpacked, multipng } = job;
    let data = match unpacked {
        Unpacked::Plain(v) => v,
        Unpacked::Recursion(body) => {
            let mut v = Vec::with_capacity(uncompressed_size.min(1 << 30) as usize);
            decode_body_sequential(&mut Reader { inner: &mut Cursor::new(body) }, &mut v, depth + 1)?;
            if (v.len() as u64) < uncompressed_size {
                return corrupt("recursion output shorter than the deflate stream's data");
            }
            v.truncate(uncompressed_size as usize);
            v
        }
    };
    let reencoded = preflate_reencode(&recon, &data).or_else(|e| corrupt(format!("preflate reencode failed: {e}")))?;
    if reencoded.len() as u64 != compressed_size {
        return corrupt(format!(
            "reencoded deflate stream has {} bytes, expected {compressed_size}",
            reencoded.len()
        ));
    }
    match multipng {
        None => prefix.extend_from_slice(&reencoded),
        Some((crcs, lengths)) => split_multipng(&mut prefix, &reencoded, &crcs, &lengths),
    }
    Ok(prefix)
}

fn process_jpg(job: JpgJob) -> Res<Vec<u8>> {
    let mjpg_dht_used = job.header1 & 4 != 0;
    let brunsli_used = job.header1 & 8 != 0;
    let brotli_used = job.header1 & 16 != 0;
    let in_memory = job.recompressed_len <= JPG_MAX_MEMORY_SIZE;
    let out = if in_memory && brunsli_used {
        crate::codecs::brunsli::decode_jpeg(&job.data, brotli_used)?
    } else {
        crate::codecs::packjpg::decompress(&job.data)?
    };
    let rlen = usize::try_from(job.recompressed_len).or_else(|_| corrupt("JPG too large"))?;
    if mjpg_dht_used {
        // Find the first 0xFF 0xDA exactly like precomp's search loop.
        let mut found_ff = false;
        let mut ffda_pos: Option<usize> = None;
        for (i, &b) in out.iter().enumerate() {
            if found_ff {
                if b == 0xDA {
                    ffda_pos = Some(i);
                    break;
                }
                found_ff = false;
            } else {
                found_ff = b == 0xFF;
            }
        }
        let Some(p) = ffda_pos.filter(|&p| p >= 1 + MJPGDHT_LEN) else {
            return corrupt("Motion JPG stream corrupted");
        };
        let start2 = p - 1;
        let len2 = (rlen + MJPGDHT_LEN).checked_sub(start2).ok_or("precomp: Motion JPG length mismatch")?;
        let part2 = out.get(start2..start2 + len2).ok_or("precomp: JPG output shorter than expected")?;
        let mut res = Vec::with_capacity(rlen);
        res.extend_from_slice(&out[..start2 - MJPGDHT_LEN]);
        res.extend_from_slice(part2);
        Ok(res)
    } else {
        let mut out = out;
        if out.len() < rlen {
            return corrupt(format!("JPG reconstruction produced {} bytes, expected {rlen}", out.len()));
        }
        out.truncate(rlen);
        Ok(out)
    }
}

fn process_job(job: Job, depth: usize) -> Res<Vec<u8>> {
    match job {
        Job::Deflate(d) => process_deflate(d, depth),
        Job::Jpg(j) => process_jpg(j),
    }
}

fn copy_raw(r: &mut Reader, out: &mut dyn Write, mut len: u64) -> Res<u64> {
    let total = len;
    let mut buf = vec![0u8; len.min(1 << 20) as usize];
    while len > 0 {
        let n = len.min(buf.len() as u64) as usize;
        r.exact(&mut buf[..n])?;
        out.write_all(&buf[..n]).or_else(|e| corrupt(format!("write error: {e}")))?;
        len -= n as u64;
    }
    Ok(total)
}

/// Decodes a PCF body (without file header) sequentially; used for recursion and as the
/// single-threaded path.
fn decode_body_sequential(r: &mut Reader, out: &mut dyn Write, depth: usize) -> Res<u64> {
    if depth > MAX_RECURSION_DEPTH {
        return corrupt("recursion depth exceeded");
    }
    let mut written = 0u64;
    loop {
        match parse_item(r)? {
            Item::End => return Ok(written),
            Item::Raw(len) => written += copy_raw(r, out, len)?,
            Item::Job(job) => {
                let data = process_job(job, depth)?;
                out.write_all(&data).or_else(|e| corrupt(format!("write error: {e}")))?;
                written += data.len() as u64;
            }
        }
    }
}

/// Parallel top-level body decoding: the calling thread parses and writes in order, a pool of
/// workers reconstructs deflate / JPG streams.
fn decode_body_parallel(r: &mut Reader, out: &mut dyn Write, threads: usize) -> Res<u64> {
    let (job_tx, job_rx) = mpsc::channel::<(usize, Job)>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (res_tx, res_rx) = mpsc::channel::<(usize, Res<Vec<u8>>)>();

    std::thread::scope(|scope| -> Res<u64> {
        for _ in 0..threads {
            let rx = Arc::clone(&job_rx);
            let tx = res_tx.clone();
            scope.spawn(move || {
                loop {
                    let msg = match rx.lock() {
                        Ok(guard) => guard.recv(),
                        Err(_) => return,
                    };
                    let Ok((idx, job)) = msg else { return };
                    // With `panic = "unwind"` a bug must surface as an error instead of a
                    // deadlocked pipeline (with `panic = "abort"` this is a no-op).
                    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| process_job(job, 0)))
                        .unwrap_or_else(|_| corrupt("internal error (panic) while reconstructing a stream"));
                    if tx.send((idx, res)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(res_tx);

        // Everything below runs on the calling thread; dropping `job_tx` (on any return path)
        // makes the workers exit, so the scope always terminates.
        let job_tx = job_tx;
        let mut next_idx = 0usize; // next sequence number to assign
        let mut write_idx = 0usize; // next sequence number to write
        let mut pending: BTreeMap<usize, (Vec<u8>, usize)> = BTreeMap::new();
        let mut costs: BTreeMap<usize, usize> = BTreeMap::new();
        let mut in_flight = 0usize;
        let mut written = 0u64;

        let mut flush = |pending: &mut BTreeMap<usize, (Vec<u8>, usize)>,
                         write_idx: &mut usize,
                         in_flight: &mut usize,
                         written: &mut u64|
         -> Res<()> {
            while let Some((data, cost)) = pending.remove(write_idx) {
                out.write_all(&data).or_else(|e| corrupt(format!("write error: {e}")))?;
                *written += data.len() as u64;
                *in_flight -= cost;
                *write_idx += 1;
            }
            Ok(())
        };
        let receive = |blocking: bool,
                           pending: &mut BTreeMap<usize, (Vec<u8>, usize)>,
                           costs: &mut BTreeMap<usize, usize>|
         -> Res<bool> {
            let msg = if blocking {
                match res_rx.recv() {
                    Ok(m) => m,
                    Err(_) => return corrupt("worker pool terminated unexpectedly"),
                }
            } else {
                match res_rx.try_recv() {
                    Ok(m) => m,
                    Err(_) => return Ok(false),
                }
            };
            let (idx, res) = msg;
            let data = res?;
            let cost = costs.remove(&idx).unwrap_or(0);
            pending.insert(idx, (data, cost));
            Ok(true)
        };

        loop {
            while receive(false, &mut pending, &mut costs)? {}
            flush(&mut pending, &mut write_idx, &mut in_flight, &mut written)?;
            match parse_item(r)? {
                Item::End => break,
                Item::Raw(mut len) => {
                    while len > 0 {
                        let n = len.min(RAW_CHUNK);
                        let data = r.vec(n)?;
                        len -= n;
                        let cost = data.len();
                        while in_flight > 0 && in_flight + cost > PIPELINE_BUDGET {
                            receive(true, &mut pending, &mut costs)?;
                            flush(&mut pending, &mut write_idx, &mut in_flight, &mut written)?;
                        }
                        in_flight += cost;
                        pending.insert(next_idx, (data, cost));
                        next_idx += 1;
                        flush(&mut pending, &mut write_idx, &mut in_flight, &mut written)?;
                    }
                }
                Item::Job(job) => {
                    let cost = job.cost().min(PIPELINE_BUDGET);
                    while in_flight > 0 && in_flight + cost > PIPELINE_BUDGET {
                        receive(true, &mut pending, &mut costs)?;
                        flush(&mut pending, &mut write_idx, &mut in_flight, &mut written)?;
                    }
                    in_flight += cost;
                    costs.insert(next_idx, cost);
                    if job_tx.send((next_idx, job)).is_err() {
                        return corrupt("worker pool terminated unexpectedly");
                    }
                    next_idx += 1;
                }
            }
        }
        drop(job_tx);
        while write_idx < next_idx {
            if !pending.contains_key(&write_idx) {
                receive(true, &mut pending, &mut costs)?;
            }
            flush(&mut pending, &mut write_idx, &mut in_flight, &mut written)?;
        }
        Ok(written)
    })
}

/// Reads and validates the PCF file header (`read_header`); returns the OTF method.
fn read_pcf_header(r: &mut Reader) -> Res<Option<u8>> {
    let Some(p) = r.u8_opt()? else { return Ok(None) };
    let mut magic = [p, 0, 0];
    r.exact(&mut magic[1..])?;
    if &magic != b"PCF" {
        return corrupt(format!("invalid PCF signature {magic:02x?}"));
    }
    let mut ver = [0u8; 3];
    r.exact(&mut ver)?;
    if ver[0] != 0 || ver[1] != 4 || !(6..=8).contains(&ver[2]) {
        return corrupt(format!("unsupported PCF version {}.{}.{}", ver[0], ver[1], ver[2]));
    }
    let otf = r.u8()?;
    let mut name_len = 0usize;
    while r.u8()? != 0 {
        name_len += 1;
        if name_len > 65536 {
            return corrupt("PCF file name not NUL-terminated");
        }
    }
    Ok(Some(otf))
}

/// Error-message prefix for features that are recognised but not supported.
const UNSUPPORTED_PREFIX: &str = "unsupported: ";

/// FreeArc `precomp` / `pref` codec.
pub struct PrecompCodec;

impl crate::codec::CodecDecoder for PrecompCodec {
    fn info(&self) -> crate::codec::CodecInfo {
        crate::codec::CodecInfo {
            name: "precomp".to_string(),
            kind: crate::codec::CodecKind::Native,
            description: "Precomp 0.4.8 PCF decoder (preflate, brunsli, packJPG, brotli; pure Rust)".to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        _params: &[String],
        _orig_size: Option<u64>,
    ) -> crate::error::Result<u64> {
        decode_pcf_stream(input, output).map_err(|e| match e.strip_prefix(UNSUPPORTED_PREFIX) {
            Some(what) => crate::error::FarcError::UnsupportedCodec(format!("precomp: {what}")),
            None => crate::error::FarcError::CorruptedBlock { offset: 0, reason: format!("precomp: {e}") },
        })
    }
}

/// Decodes a complete Precomp PCF stream (header + body) from `input` to `output`, using all
/// available CPU cores. Returns the number of bytes written. An empty input yields 0 bytes.
pub fn decode_pcf_stream(input: &mut dyn Read, output: &mut dyn Write) -> Result<u64, String> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    decode_pcf_stream_with_threads(input, output, threads)
}

/// Like [`decode_pcf_stream`] with an explicit worker count (`threads <= 1` decodes on the
/// calling thread only).
pub fn decode_pcf_stream_with_threads(
    input: &mut dyn Read,
    output: &mut dyn Write,
    threads: usize,
) -> Result<u64, String> {
    let mut r = Reader { inner: input };
    let Some(otf) = read_pcf_header(&mut r)? else { return Ok(0) };
    if otf != 0 {
        return Err(format!("{UNSUPPORTED_PREFIX}on-the-fly compression method {otf} (only OTF_NONE)"));
    }
    if threads <= 1 {
        decode_body_sequential(&mut r, output, 0)
    } else {
        decode_body_parallel(&mut r, output, threads)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcf(body: &[u8]) -> Vec<u8> {
        let mut v = b"PCF\x00\x04\x08\x00test.bin\x00".to_vec();
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn raw_blocks() {
        let data = pcf(&[0, 5, b'h', b'e', b'l', b'l', b'o', 0, 1, b'!', 0, 0, 9, 9]);
        for t in [1, 4] {
            let mut out = Vec::new();
            let n = decode_pcf_stream_with_threads(&mut Cursor::new(&data), &mut out, t).unwrap();
            assert_eq!(n, 6);
            assert_eq!(out, b"hello!");
        }
    }

    #[test]
    fn vlint_roundtrip() {
        fn put(mut v: u64, out: &mut Vec<u8>) {
            while v >= 128 {
                out.push(((v & 127) + 128) as u8);
                v = (v >> 7) - 1;
            }
            out.push(v as u8);
        }
        for v in [0u64, 1, 127, 128, 255, 16383, 16384, 1 << 20, 905_823_852, 1 << 40] {
            let mut b = Vec::new();
            put(v, &mut b);
            let mut c = Cursor::new(b);
            assert_eq!(Reader { inner: &mut c }.vlint().unwrap(), v);
        }
    }

    #[test]
    fn empty_and_garbage_inputs_do_not_panic() {
        let mut out = Vec::new();
        assert_eq!(decode_pcf_stream(&mut Cursor::new(&[][..]), &mut out).unwrap(), 0);
        for bad in [&b"PCX"[..], b"PCF\x00\x04\x08", b"PCF\x00\x04\x08\x00a", b"PCF\x00\x04\x08\x01a\x00"] {
            assert!(decode_pcf_stream(&mut Cursor::new(bad), &mut out).is_err());
        }
        // Truncated typed records must error, not panic.
        for t in [D_PDF, D_ZIP, D_PNG, D_MULTIPNG, D_JPG, D_RAW, D_GIF, 77] {
            let data = pcf(&[3, t, 0x80, 0x80, 1]);
            assert!(decode_pcf_stream_with_threads(&mut Cursor::new(&data), &mut out, 2).is_err());
        }
    }

    #[test]
    fn multipng_split_matches_precomp() {
        let mut out = Vec::new();
        split_multipng(&mut out, b"abcdefg", &[0, 0x11223344, 0x55667788], &[3, 2, 5]);
        assert_eq!(out, b"abc\x11\x22\x33\x44\x00\x00\x00\x02IDATde\x55\x66\x77\x88\x00\x00\x00\x05IDATfg");
        let mut out = Vec::new();
        split_multipng(&mut out, b"abcde", &[0, 1], &[3, 2]);
        assert_eq!(out, b"abc\x00\x00\x00\x01\x00\x00\x00\x02IDATde");
    }
}
