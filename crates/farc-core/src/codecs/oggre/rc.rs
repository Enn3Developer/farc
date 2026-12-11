//! Input cursor and the binary range decoder used by OGGRE.

use std::cell::Cell;

/// Shared sequential input cursor (the original reads the input through a
/// background reader thread; consumption order is fully deterministic).
pub struct Input<'a> {
    data: &'a [u8],
    pos: Cell<usize>,
    exhausted: Cell<bool>,
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Input { data, pos: Cell::new(0), exhausted: Cell::new(false) }
    }

    #[inline]
    pub fn pos(&self) -> usize {
        self.pos.get()
    }

    pub fn exhausted(&self) -> bool {
        self.exhausted.get()
    }

    /// Takes up to `n` bytes. If fewer are available the cursor is marked as
    /// exhausted (mirrors the reader's EOF flag).
    pub fn take(&self, n: usize) -> &'a [u8] {
        let p = self.pos.get();
        let avail = self.data.len() - p;
        let k = n.min(avail);
        if k < n {
            self.exhausted.set(true);
        }
        self.pos.set(p + k);
        &self.data[p..p + k]
    }

    pub fn byte(&self) -> Option<u8> {
        let p = self.pos.get();
        if p < self.data.len() {
            self.pos.set(p + 1);
            Some(self.data[p])
        } else {
            self.exhausted.set(true);
            None
        }
    }

    /// Variable length integer: low two bits of the first byte give the number
    /// of extra bytes (little endian), value is the whole thing >> 2.
    pub fn varint(&self) -> Result<u32, String> {
        let b0 = self.byte().ok_or("oggre: truncated input (varint)")? as u32;
        let mut v = b0;
        for i in 0..(b0 & 3) {
            let b = self.byte().ok_or("oggre: truncated input (varint)")? as u32;
            v = v.wrapping_add(b << (8 * (i + 1)));
        }
        Ok(v >> 2)
    }

    /// Reads a length-prefixed block.
    pub fn block(&self) -> Result<&'a [u8], String> {
        if self.exhausted() {
            return Err("oggre: truncated input (block)".into());
        }
        let n = self.varint()? as usize;
        let s = self.take(n);
        if s.len() != n {
            return Err("oggre: truncated input (block data)".into());
        }
        Ok(s)
    }
}

/// Range decoder. `win` is the current input window; streaming decoders pull a
/// new window from `src` exactly when the last byte of the previous window is
/// consumed (this interleaves with other reads of the input, so the timing
/// matters).
pub struct Rc<'a> {
    pub code: u32,
    pub range: u32,
    win: &'a [u8],
    wlen: usize,
    ptr: usize,
    remaining: i64,
    src: Option<&'a Input<'a>>,
    /// bytes consumed beyond the end of the coded data (corruption guard)
    over: u32,
}

impl<'a> Rc<'a> {
    pub fn empty() -> Self {
        Rc { code: 0, range: 0xffff_ffff, win: &[], wlen: 0, ptr: 0, remaining: 0, src: None, over: 0 }
    }

    /// Decoder over a fully preloaded block.
    pub fn new_block(data: &'a [u8]) -> Self {
        let mut rc = Rc { code: 0, range: 0xffff_ffff, win: data, wlen: data.len(), ptr: 0, remaining: data.len() as i64, src: None, over: 0 };
        rc.init_code(data.len());
        rc
    }

    /// Streaming decoder of `total` bytes fetched in windows of up to 64 KiB.
    pub fn new_stream(src: &'a Input<'a>, total: u32) -> Self {
        let n = (total as usize).min(0x10000);
        let win = if src.exhausted() { &[][..] } else { src.take(n) };
        let mut rc = Rc { code: 0, range: 0xffff_ffff, win, wlen: n, ptr: 0, remaining: total as i64, src: Some(src), over: 0 };
        rc.init_code(total as usize);
        rc
    }

    fn init_code(&mut self, total: usize) {
        let k = total.min(4);
        let mut code = 0u32;
        for i in 0..k {
            let b = self.win.get(i).copied().unwrap_or(0) as u32;
            code = code.wrapping_add(b << (24 - 8 * i));
        }
        self.code = code;
        self.ptr = k;
        self.range = 0xffff_ffff;
    }

    #[cold]
    fn refill(&mut self) {
        let consumed = (self.ptr + 1) as i64;
        let rem2 = self.remaining - consumed;
        if rem2 <= 0 {
            self.over = self.over.saturating_add(1);
            return; // keep re-reading the last byte
        }
        self.remaining = rem2;
        let n = (consumed.min(rem2)) as usize;
        self.wlen = n;
        if let Some(src) = self.src {
            if !src.exhausted() {
                self.win = src.take(n);
            }
            if src.exhausted() {
                self.over = u32::MAX;
            }
        }
        self.ptr = 0;
    }

    #[inline(always)]
    fn next_byte(&mut self) -> u32 {
        let b = match self.win.get(self.ptr) {
            Some(&b) => b as u32,
            None => 0,
        };
        if self.ptr + 1 < self.wlen {
            self.ptr += 1;
        } else {
            self.refill();
        }
        b
    }

    /// True once the decoder has read well past the end of its data, which
    /// never happens for well-formed input.
    #[inline]
    pub fn overrun(&self) -> bool {
        self.over > 64
    }

    #[inline(always)]
    pub fn bit(&mut self, p: &mut u16) -> u32 {
        while self.range < 0x0100_0000 {
            self.code = (self.code << 8) | self.next_byte();
            self.range <<= 8;
        }
        let pv = *p as u32;
        let bound = (self.range >> 16) * pv;
        // branchless: the decoded bit is unpredictable by design
        let bit = (self.code >= bound) as u32;
        let m = bit.wrapping_neg();
        self.code -= bound & m;
        self.range = (bound & !m) | (self.range.wrapping_sub(bound) & m);
        let up = pv + ((0xffff - pv) >> 6);
        let dn = pv - (pv >> 6);
        *p = ((up & !m) | (dn & m)) as u16;
        bit
    }
}