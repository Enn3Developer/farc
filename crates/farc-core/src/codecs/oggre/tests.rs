use super::*;

#[test]
fn crc_table_and_patch() {
    assert_eq!(CRC[1], 0x04c1_1db7);
    // minimal page: header + 1 segment of 3 bytes
    let mut p = vec![0u8; 27 + 1 + 3];
    p[..4].copy_from_slice(b"OggS");
    p[5] = 2;
    p[26] = 1;
    p[27] = 3;
    p[28..].copy_from_slice(b"abc");
    assert_eq!(patch_page(&mut p, 0x1234_5678), Some(31));
    assert_eq!(&p[14..18], &0x1234_5678u32.to_le_bytes());
    let stored = u32::from_le_bytes([p[22], p[23], p[24], p[25]]);
    let mut q = p.clone();
    q[22..26].copy_from_slice(&[0; 4]);
    assert_eq!(crc_update(0, &q), stored);
    // truncated pages are rejected, not panicking
    assert_eq!(patch_page(&mut p[..30], 1), None);
    assert_eq!(patch_page(&mut [0u8; 5], 1), None);
}

#[test]
fn canonical_codewords() {
    assert_eq!(make_codes(&[2, 2, 2, 2]), Some(vec![0, 2, 1, 3]));
    assert_eq!(make_codes(&[1, 2, 3, 3]), Some(vec![0, 1, 3, 7]));
    // unused entries are skipped
    assert_eq!(make_codes(&[0xff, 1, 1]), Some(vec![0, 0, 1]));
    // overspecified tree
    assert_eq!(make_codes(&[1, 1, 1]), None);
    assert_eq!(make_codes(&[0]), None);
}

#[test]
fn lattice_quantvals() {
    assert_eq!(lookup1_values(81, 4), 3);
    assert_eq!(lookup1_values(6561, 8), 3);
    assert_eq!(lookup1_values(625, 4), 5);
    assert_eq!(lookup1_values(100, 2), 10);
    assert_eq!(lookup1_values(99, 2), 9);
    assert_eq!(lookup1_values(0, 2), 0);
    assert_eq!(lookup1_values(5, 0), 0);
}

#[test]
fn ilog_matches_table_version() {
    assert_eq!(ilog(0), 0);
    assert_eq!(ilog(1), 1);
    assert_eq!(ilog(255), 8);
    assert_eq!(ilog(256), 9);
    assert_eq!(ilog(-1), 0);
    assert_eq!(ilog(0x2000_0000), 0);
}

#[test]
fn range_decoder_basics() {
    // all-zero data always decodes 0 and drives the probability up
    let data = [0u8; 16];
    let mut rc = Rc::new_block(&data);
    let mut p = 0x8000u16;
    for _ in 0..200 {
        assert_eq!(rc.bit(&mut p), 0);
    }
    assert!(p > 0xf000);
    // 0xff data decodes ones
    let data = [0xffu8; 16];
    let mut rc = Rc::new_block(&data);
    let mut p = 0x8000u16;
    assert_eq!(rc.bit(&mut p), 1);
    assert!(p < 0x8000);
    // empty block: reading past the end flags an overrun instead of panicking
    let mut rc = Rc::new_block(&[]);
    let mut p = 0x8000u16;
    for _ in 0..3_000_000 {
        rc.bit(&mut p);
    }
    assert!(rc.overrun());
}

#[test]
fn integer_model_zero() {
    let data = [0u8; 8];
    let mut rc = Rc::new_block(&data);
    let mut m = Model::new();
    // zero data => zero flag 0 => value 0, delta keeps the running sum
    m.sum = 7;
    assert_eq!(dec_int(&mut rc, &mut m, T_C870, false, 1), 7);
    assert_eq!(m.c_k, 0);
}

#[test]
fn empty_container() {
    // magic, flags, rc0 block of 4 zero bytes (first decision: raw chunk),
    // raw chunk length 0 = end of file
    let input = [b'O', b'G', b'G', b'R', b'E', 0, 0x09, 4 << 2, 0, 0, 0, 0, 0];
    assert_eq!(decode_oggre(&input), Ok(Vec::new()));
}

#[test]
fn rejects_garbage_without_panicking() {
    assert!(decode_oggre(b"").is_err());
    assert!(decode_oggre(b"OGGRE\0").is_err());
    assert!(decode_oggre(b"OGGRE\0\x0f").is_err());
    let mut x = 0x1234_5678u32;
    for len in [7usize, 8, 9, 16, 64, 300, 5000] {
        for _ in 0..20 {
            let mut v = b"OGGRE\0\x09".to_vec();
            while v.len() < len {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                v.push(x as u8);
            }
            let _ = decode_oggre(&v);
        }
    }
}

fn data_dir() -> Option<std::path::PathBuf> {
    let p = std::path::PathBuf::from(std::env::var_os("OGGRE_TEST_DIR")?);
    p.is_dir().then_some(p)
}

/// Needs OGGRE_TEST_DIR with `fg01_mpzz_in.bin` and `inner_ref.fgpack`.
#[test]
#[ignore]
fn reference_file_bit_exact() {
    let Some(dir) = data_dir() else { return };
    let input = std::fs::read(dir.join("fg01_mpzz_in.bin")).unwrap();
    let reference = std::fs::read(dir.join("inner_ref.fgpack")).unwrap();
    let out = decode_oggre(&input).unwrap();
    assert!(out == reference, "output differs from reference");
}

/// Truncated inputs must fail cleanly (and decode a correct prefix).
#[test]
#[ignore]
fn reference_file_truncations() {
    let Some(dir) = data_dir() else { return };
    let input = std::fs::read(dir.join("fg01_mpzz_in.bin")).unwrap();
    let reference = std::fs::read(dir.join("inner_ref.fgpack")).unwrap();
    for cut in [7usize, 100, 10_000, 1_000_000, 4_000_000] {
        let mut out = Vec::new();
        let r = decode_oggre_to(&input[..cut], &mut out);
        assert!(r.is_err());
        // pages emitted before the truncation point are correct
        let good = out.len().min(reference.len());
        let k = (0..good).find(|&i| out[i] != reference[i]).unwrap_or(good);
        assert!(k + 70_000 >= good, "cut {cut}: mismatch at {k} of {good}");
    }
}
