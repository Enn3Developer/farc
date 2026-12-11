// Deterministic test-data generator shared by the unit tests and the `lz4diff gen` command.
// (Included with `include!` so the module itself stays free of test-only public items.)

/// Mixed, LZ-friendly pseudo-random data: random literals, byte runs, short periodic
/// patterns and back-references up to ~70 KB away.
pub fn test_data(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut v: Vec<u8> = Vec::with_capacity(n + 600);
    while v.len() < n {
        let r = next();
        match r % 6 {
            0 | 1 => {
                for _ in 0..(r >> 8) % 24 + 1 {
                    v.push(next() as u8);
                }
            }
            2 => {
                let b = (r >> 16) as u8;
                for _ in 0..(r >> 24) % 300 + 1 {
                    v.push(b);
                }
            }
            3 => {
                let p = [(r >> 8) as u8, (r >> 16) as u8, (r >> 24) as u8];
                let period = 1 + (r >> 32) as usize % 3;
                for i in 0..(r >> 40) % 64 + 4 {
                    v.push(p[i as usize % period]);
                }
            }
            _ => {
                if v.len() > 4 {
                    let d = 1 + (r >> 8) as usize % v.len().min(70_000);
                    for _ in 0..(r >> 32) % 200 + 4 {
                        let b = v[v.len() - d];
                        v.push(b);
                    }
                }
            }
        }
    }
    v.truncate(n);
    v
}
