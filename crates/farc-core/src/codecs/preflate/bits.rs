//! LSB-first bit streams with preflate's exact semantics.

/// Reverse the low `bits` bits of `v` exactly like preflate's table-based `bitReverse`
/// (which only looks at the low 8/16/32 bits depending on `bits`).
#[inline]
pub(super) fn bit_reverse(v: u32, bits: u32) -> u32 {
    if bits <= 8 {
        ((v as u8).reverse_bits() as u32) >> (8 - bits)
    } else if bits <= 16 {
        ((v as u16).reverse_bits() as u32) >> (16 - bits)
    } else {
        v.reverse_bits() >> (32 - bits)
    }
}

/// Number of significant bits of `v` (0 for 0).
#[inline]
pub(super) fn bit_length(v: u32) -> u32 {
    32 - v.leading_zeros()
}

/// Bit reader over a byte slice. Reading past the end yields zero bits, like preflate's
/// `BitInputStream` over an exhausted `MemStream`.
pub(super) struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    /// Current position in bits.
    pub fn bit_pos(&self) -> usize {
        self.pos
    }

    /// Read `n <= 32` bits.
    #[inline]
    pub fn get(&mut self, n: u32) -> u32 {
        if n == 0 {
            return 0;
        }
        let byte = self.pos >> 3;
        let shift = (self.pos & 7) as u32;
        let word = match self.data.get(byte..byte + 8) {
            Some(s) => u64::from_le_bytes(s.try_into().unwrap()),
            None => {
                let mut buf = [0u8; 8];
                if byte < self.data.len() {
                    let tail = &self.data[byte..];
                    buf[..tail.len()].copy_from_slice(tail);
                }
                u64::from_le_bytes(buf)
            }
        };
        self.pos += n as usize;
        ((word >> shift) & ((1u64 << n) - 1)) as u32
    }

    #[inline]
    pub fn get_reverse(&mut self, n: u32) -> u32 {
        bit_reverse(self.get(n), n)
    }

    pub fn skip_to_byte(&mut self) {
        self.pos = (self.pos + 7) & !7;
    }

    /// preflate's variable-length integer (first group fills the current byte).
    pub fn get_vli(&mut self) -> u64 {
        let mut result: u64 = 0;
        let mut o: u64 = 0;
        let mut s: u32 = 0;
        let mut bits = 8 - (self.pos & 7) as u32;
        let mut limit = 1u32 << (bits - 1);
        let mut c;
        loop {
            c = self.get(bits);
            if c < limit {
                break;
            }
            if s < 64 {
                result = result.wrapping_add(((c & (limit - 1)) as u64) << s);
            }
            s += bits - 1;
            o = (o.wrapping_add(1)).wrapping_shl(bits - 1);
            bits = 8;
            limit = 128;
            if s > 70 {
                // Corrupt input: keep going would only produce garbage.
                break;
            }
        }
        let tail = if s < 64 { (c as u64) << s } else { 0 };
        result.wrapping_add(o).wrapping_add(tail)
    }

    /// Byte-aligned copy of up to `len` bytes; empty when not on a byte boundary.
    pub fn copy_bytes(&mut self, len: usize) -> &'a [u8] {
        if self.pos & 7 != 0 {
            return &[];
        }
        let start = (self.pos >> 3).min(self.data.len());
        let end = start.saturating_add(len).min(self.data.len());
        self.pos += (end - start) * 8;
        &self.data[start..end]
    }
}

/// LSB-first bit writer (preflate's `BitOutputStream`).
pub(super) struct BitWriter {
    out: Vec<u8>,
    bits: u64,
    nbits: u32,
}

impl BitWriter {
    pub fn with_capacity(cap: usize) -> Self {
        Self { out: Vec::with_capacity(cap), bits: 0, nbits: 0 }
    }

    /// Write the low `n <= 32` bits of `value`.
    #[inline]
    pub fn put(&mut self, value: u32, n: u32) {
        if self.nbits + n > 56 {
            self.drain();
        }
        let masked = (value as u64) & ((1u64 << n) - 1);
        self.bits |= masked << self.nbits;
        self.nbits += n;
    }

    #[inline]
    fn drain(&mut self) {
        while self.nbits >= 8 {
            self.out.push(self.bits as u8);
            self.bits >>= 8;
            self.nbits -= 8;
        }
    }

    /// Pad with zero bits to the next byte boundary.
    pub fn fill_byte(&mut self) {
        self.nbits = (self.nbits + 7) & !7;
    }

    /// Flush (zero-padding a partial byte), then append raw bytes.
    pub fn put_bytes(&mut self, data: &[u8]) {
        self.flush();
        self.out.extend_from_slice(data);
    }

    pub fn flush(&mut self) {
        self.drain();
        if self.nbits > 0 {
            self.out.push(self.bits as u8);
            self.bits = 0;
            self.nbits = 0;
        }
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.flush();
        self.out
    }
}
