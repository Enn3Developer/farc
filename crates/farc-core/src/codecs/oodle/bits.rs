//! Most-significant-bit-first writer used by all entropy coder headers.

#[derive(Default)]
pub(super) struct BitWriter {
    bytes: Vec<u8>,
    acc: u64,
    count: u32,
}

impl BitWriter {
    pub fn put(&mut self, value: u32, bits: u32) {
        debug_assert!(bits <= 32 && (bits == 32 || value >> bits == 0));
        self.acc = self.acc << bits | u64::from(value);
        self.count += bits;
        while self.count >= 8 {
            self.count -= 8;
            self.bytes.push((self.acc >> self.count) as u8);
        }
    }

    /// `zeros` zero bits and a one.
    pub fn put_unary(&mut self, mut zeros: u32) {
        while zeros > 24 {
            self.put(0, 24);
            zeros -= 24;
        }
        self.put(1, zeros + 1);
    }

    /// `value` in `0..range` with a truncated binary code, where only `min(range, 257 - range)`
    /// values are possible.
    pub fn put_run_count(&mut self, value: u32, symbols: u32) {
        if symbols == 256 {
            return;
        }
        let range = symbols.min(257 - symbols) * 2;
        let low_bits = (range - 1).ilog2();
        let spare = (2 << low_bits) - range;
        if value < spare {
            self.put(value, low_bits);
        } else {
            self.put(value + spare, low_bits + 1);
        }
    }

    /// Pad with zero bits to a whole byte.
    pub fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.put(0, 8 - self.count);
        }
        self.bytes
    }
}

/// Lengths of the alternating runs of unused and used symbols in a 256-symbol alphabet, starting
/// with a (possibly empty) unused one and always ending with an unused one.
pub(super) fn symbol_runs(used: impl Fn(usize) -> bool) -> Vec<u32> {
    let mut runs = Vec::with_capacity(16);
    let (mut at, mut state) = (0, false);
    while at < 256 || runs.len() % 2 == 0 {
        let start = at;
        while at < 256 && used(at) == state {
            at += 1;
        }
        runs.push((at - start) as u32);
        state = !state;
    }
    runs
}

/// Exp-Golomb codes of the runs between used symbols.
pub(super) struct RunCodes {
    pub prefixes: Vec<u8>,
    /// Value and bit count.
    pub suffixes: Vec<(u32, u32)>,
}

pub(super) fn code_runs(runs: &[u32], used: u32) -> RunCodes {
    let mut codes = RunCodes { prefixes: Vec::new(), suffixes: Vec::new() };
    if used > 255 {
        return codes;
    }
    let first = usize::from(runs[0] == 0);
    for (i, &run) in runs[first..].iter().enumerate().take(1 - first + (runs.len() - 3) / 2 * 2) {
        // Gaps are longer than runs of used symbols and get a coarser code.
        let k = u32::from((first + i) % 2 == 0);
        let value = (1 << k) + run - 1;
        let prefix = (value >> k).ilog2();
        codes.prefixes.push(prefix as u8);
        codes.suffixes.push((value & ((1 << (prefix + k)) - 1), prefix + k));
    }
    codes
}
