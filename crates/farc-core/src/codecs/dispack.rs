use std::io::{Read, Write};

use crate::codec::{CodecDecoder, CodecInfo, CodecKind};
use crate::error::{FarcError, Result};

const DEFAULT_BLOCK_SIZE: usize = 8 * 1024 * 1024;
const TAG_DATA: u32 = 0xC71B_3AE1;
const TAG_EXE: u32 = 0xC71B_3AE2;

#[inline]
fn is_tag(x: u32) -> bool {
    (x ^ TAG_DATA) < 0x10
}

// Special x86 1-byte opcodes
const OP_2BYTE: u8 = 0x0F;
const OP_OSIZE: u8 = 0x66;
const OP_CALLF: u8 = 0x9A;
const OP_RETNI: u8 = 0xC2;
const OP_RETN: u8 = 0xC3;
const OP_ENTER: u8 = 0xC8;
const OP_INT3: u8 = 0xCC;
const OP_INTO: u8 = 0xCE;
const OP_CALLN: u8 = 0xE8;
const OP_JMPF: u8 = 0xEA;
const OP_ICEBP: u8 = 0xF1;

const ESCAPE: u8 = OP_ICEBP;
const JUMPTAB: u8 = OP_INTO;

// Instruction format flags
const F_NM: u8 = 0x0;
const F_AM: u8 = 0x1;
const F_MR: u8 = 0x2;
const F_MEXTRA: u8 = 0x3;
const F_MODE: u8 = 0x3;

const F_NI: u8 = 0x0;
const F_BI: u8 = 0x4;
const F_WI: u8 = 0x8;
const F_DI: u8 = 0xC;
const F_TYPE: u8 = 0xC;

const F_AD: u8 = 0x0;
const F_DA: u8 = 0x4;
const F_BR: u8 = 0x8;
const F_DR: u8 = 0xC;

const F_ERR: u8 = 0xF;

// Stream indices (matches DisPack.cpp `enum Streams`)
const ST_OP: usize = 0;
const ST_SIB: usize = 1;
const ST_CALL_IDX: usize = 2;
const ST_DISP8_R0: usize = 3;
const ST_JUMP8: usize = 11;
const ST_IMM8: usize = 12;
const ST_IMM16: usize = 13;
const ST_IMM32: usize = 14;
const ST_DISP32: usize = 15;
const ST_ADDR32: usize = 16;
const ST_CALL32: usize = 17;
const ST_JUMP32: usize = 18;
const ST_MAX: usize = 19;

const ST_MODRM: usize = ST_OP;
const ST_OP2: usize = ST_OP;
const ST_AJUMP32: usize = ST_JUMP32;
const ST_JUMPTBL_COUNT: usize = ST_OP;

// 1-byte x86 opcode table (exact match to DisPack.cpp `Table1`)
#[rustfmt::skip]
const TABLE1: [u8; 256] = [
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,

    F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_DI,F_MR|F_DI,F_NM|F_BI,F_MR|F_BI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,

    F_MR|F_BI,F_MR|F_DI,F_MR|F_BI,F_MR|F_BI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_AM|F_DA,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_AM|F_AD,F_AM|F_AD,F_AM|F_AD,F_AM|F_AD,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_BI,F_NM|F_DI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_DI,F_NM|F_DI,F_NM|F_DI,F_NM|F_DI,F_NM|F_DI,F_NM|F_DI,F_NM|F_DI,F_NM|F_DI,

    F_MR|F_BI,F_MR|F_BI,F_NM|F_WI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_BI,F_MR|F_DI,F_NM|F_BI,F_NM|F_NI,F_NM|F_WI,F_NM|F_NI,F_NM|F_NI,F_NM|F_BI,F_ERR    ,F_NM|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_BI,F_NM|F_BI,F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_AM|F_BR,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_NM|F_BI,F_AM|F_DR,F_AM|F_DR,F_AM|F_AD,F_AM|F_BR,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_NM|F_NI,F_ERR    ,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_MEXTRA ,F_MEXTRA ,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_MEXTRA ,F_MEXTRA ,
];

// 2-byte x86 opcode table (exact match to DisPack.cpp `Table2`)
#[rustfmt::skip]
const TABLE2: [u8; 256] = [
    F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_NM|F_NI,F_ERR    ,F_NM|F_NI,F_NM|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_ERR    ,F_NM|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,

    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_MR|F_BI,F_MR|F_BI,F_MR|F_BI,F_MR|F_BI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_MR|F_NI,F_MR|F_NI,

    F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,F_AM|F_DR,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_MR|F_NI,F_MR|F_BI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_MR|F_NI,F_MR|F_BI,F_MR|F_NI,F_ERR    ,F_MR|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,

    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,F_NM|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_ERR    ,
];

// Escape opcodes using ModRM reg bits (0xF6, 0xF7, 0xFE, 0xFF)
#[rustfmt::skip]
const TABLEX: [u8; 32] = [
    F_MR|F_BI,F_ERR    ,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI, // 0xF6
    F_MR|F_DI,F_ERR    ,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_MR|F_NI, // 0xF7
    F_MR|F_NI,F_MR|F_NI,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    ,F_ERR    , // 0xFE
    F_MR|F_NI,F_MR|F_NI,F_MR|F_NI,F_ERR    ,F_MR|F_NI,F_ERR    ,F_MR|F_NI,F_ERR    , // 0xFF
];

#[inline]
fn move_to_front(table: &mut [u32; 256], pos: usize, val: u32) -> u32 {
    table.copy_within(0..pos, 1);
    table[0] = val;
    val
}

#[inline]
fn add_mtf(table: &mut [u32; 256], val: u32) {
    move_to_front(table, 255, val);
}

#[inline]
fn read_u8<'a>(s: &mut &'a [u8]) -> Option<u8> {
    let (&first, rest) = s.split_first()?;
    *s = rest;
    Some(first)
}

#[inline]
fn read_u16_be<'a>(s: &mut &'a [u8]) -> Option<u16> {
    if s.len() < 2 {
        return None;
    }
    let v = u16::from_be_bytes([s[0], s[1]]);
    *s = &s[2..];
    Some(v)
}

#[inline]
fn read_u32_be<'a>(s: &mut &'a [u8]) -> Option<u32> {
    if s.len() < 4 {
        return None;
    }
    let v = u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
    *s = &s[4..];
    Some(v)
}

#[inline]
fn write_u8(dest: &mut [u8], pos: &mut usize, v: u8) -> bool {
    if *pos >= dest.len() {
        return false;
    }
    dest[*pos] = v;
    *pos += 1;
    true
}

#[inline]
fn write_u16_le(dest: &mut [u8], pos: &mut usize, v: u16) -> bool {
    if *pos + 2 > dest.len() {
        return false;
    }
    dest[*pos..*pos + 2].copy_from_slice(&v.to_le_bytes());
    *pos += 2;
    true
}

#[inline]
fn write_u32_le(dest: &mut [u8], pos: &mut usize, v: u32) -> bool {
    if *pos + 4 > dest.len() {
        return false;
    }
    dest[*pos..*pos + 4].copy_from_slice(&v.to_le_bytes());
    *pos += 4;
    true
}

/// Undo Fabian Giesen's / FreeArc's `DisFilter` x86 split-stream transform (`DisPack.cpp`).
pub fn dis_unfilter(source: &[u8], dest: &mut [u8], mem_start: u32) -> bool {
    if source.len() < ST_MAX * 4 {
        return false;
    }

    let mut streams: [&[u8]; ST_MAX] = [&[]; ST_MAX];
    let mut cur = ST_MAX * 4;
    for (i, slot) in streams.iter_mut().enumerate() {
        let off = i * 4;
        let len = u32::from_le_bytes([
            source[off],
            source[off + 1],
            source[off + 2],
            source[off + 3],
        ]) as usize;
        let end = match cur.checked_add(len) {
            Some(e) if e <= source.len() => e,
            _ => return false,
        };
        *slot = &source[cur..end];
        cur = end;
    }

    if cur != source.len() {
        return false;
    }

    let mut func_table = [0u32; 256];
    let mut next_is_func = true;
    let mut dest_pos = 0usize;

    while !streams[ST_OP].is_empty() {
        let start_pos = dest_pos;
        let memory = mem_start.wrapping_add(dest_pos as u32);

        let code = match read_u8(&mut streams[ST_OP]) {
            Some(c) => c,
            None => return false,
        };

        if code == JUMPTAB {
            let count = match read_u8(&mut streams[ST_JUMPTBL_COUNT]) {
                Some(c) => (c as usize) + 1,
                None => return false,
            };
            for _ in 0..count {
                let ind = match read_u8(&mut streams[ST_CALL_IDX]) {
                    Some(v) => v as usize,
                    None => return false,
                };
                let target = if ind != 0 {
                    let val = func_table[ind - 1];
                    move_to_front(&mut func_table, ind - 1, val)
                } else {
                    let t = match read_u32_be(&mut streams[ST_CALL32]) {
                        Some(v) => v,
                        None => return false,
                    };
                    add_mtf(&mut func_table, t);
                    t
                };
                if !write_u32_le(dest, &mut dest_pos, target) {
                    return false;
                }
            }
            continue;
        }

        if next_is_func && code != OP_INT3 {
            add_mtf(&mut func_table, memory);
            next_is_func = false;
        }

        if code == ESCAPE {
            let raw = match read_u8(&mut streams[ST_OP]) {
                Some(v) => v,
                None => return false,
            };
            if !write_u8(dest, &mut dest_pos, raw) {
                return false;
            }
            continue;
        }

        if !write_u8(dest, &mut dest_pos, code) {
            return false;
        }

        let mut opcode = code;
        let mut o16 = false;
        if opcode == OP_OSIZE {
            o16 = true;
            opcode = match read_u8(&mut streams[ST_OP]) {
                Some(v) => v,
                None => return false,
            };
            if !write_u8(dest, &mut dest_pos, opcode) {
                return false;
            }
        }

        if opcode == OP_RETNI || opcode == OP_RETN || opcode == OP_INT3 {
            next_is_func = true;
        }

        let mut flags = if opcode == OP_2BYTE {
            let op2 = match read_u8(&mut streams[ST_OP2]) {
                Some(v) => v,
                None => return false,
            };
            if !write_u8(dest, &mut dest_pos, op2) {
                return false;
            }
            TABLE2[op2 as usize]
        } else {
            TABLE1[opcode as usize]
        };

        if flags == F_ERR {
            return false;
        }

        if opcode == OP_CALLF || opcode == OP_JMPF || opcode == OP_ENTER {
            let v = match read_u16_be(&mut streams[ST_IMM16]) {
                Some(x) => x,
                None => return false,
            };
            if !write_u16_le(dest, &mut dest_pos, v) {
                return false;
            }
        }

        if (flags & F_MR) != 0 {
            let modrm = match read_u8(&mut streams[ST_MODRM]) {
                Some(v) => v,
                None => return false,
            };
            if !write_u8(dest, &mut dest_pos, modrm) {
                return false;
            }

            if flags == F_MEXTRA {
                let idx = (((modrm >> 3) & 7) | ((opcode & 0x01) << 3) | ((opcode & 0x08) << 1))
                    as usize;
                flags = TABLEX[idx];
                if flags == F_ERR {
                    return false;
                }
            }

            let mut sib = 0u8;
            if (modrm & 0x07) == 4 && modrm < 0xC0 {
                sib = match read_u8(&mut streams[ST_SIB]) {
                    Some(v) => v,
                    None => return false,
                };
                if !write_u8(dest, &mut dest_pos, sib) {
                    return false;
                }
            }

            if (modrm & 0xC0) == 0x40 {
                let st = ST_DISP8_R0 + (modrm & 0x07) as usize;
                let v = match read_u8(&mut streams[st]) {
                    Some(x) => x,
                    None => return false,
                };
                if !write_u8(dest, &mut dest_pos, v) {
                    return false;
                }
            }

            if (modrm & 0xC0) == 0x80
                || (modrm & 0xC7) == 0x05
                || (modrm < 0x40 && (sib & 0x07) == 0x05)
            {
                let st = if (modrm & 0xC7) == 5 {
                    ST_ADDR32
                } else {
                    ST_DISP32
                };
                let v = match read_u32_be(&mut streams[st]) {
                    Some(x) => x,
                    None => return false,
                };
                if !write_u32_le(dest, &mut dest_pos, v) {
                    return false;
                }
            }
        }

        if (flags & F_MODE) == F_AM {
            match flags & F_TYPE {
                F_AD => {
                    let v = match read_u32_be(&mut streams[ST_ADDR32]) {
                        Some(x) => x,
                        None => return false,
                    };
                    if !write_u32_le(dest, &mut dest_pos, v) {
                        return false;
                    }
                }
                F_DA => {
                    let v = match read_u32_be(&mut streams[ST_AJUMP32]) {
                        Some(x) => x,
                        None => return false,
                    };
                    if !write_u32_le(dest, &mut dest_pos, v) {
                        return false;
                    }
                }
                F_BR => {
                    let v = match read_u8(&mut streams[ST_JUMP8]) {
                        Some(x) => x,
                        None => return false,
                    };
                    if !write_u8(dest, &mut dest_pos, v) {
                        return false;
                    }
                }
                F_DR => {
                    let mut target = if opcode == OP_CALLN {
                        let ind = match read_u8(&mut streams[ST_CALL_IDX]) {
                            Some(v) => v as usize,
                            None => return false,
                        };
                        if ind != 0 {
                            let val = func_table[ind - 1];
                            move_to_front(&mut func_table, ind - 1, val)
                        } else {
                            let t = match read_u32_be(&mut streams[ST_CALL32]) {
                                Some(v) => v,
                                None => return false,
                            };
                            add_mtf(&mut func_table, t);
                            t
                        }
                    } else {
                        match read_u32_be(&mut streams[ST_JUMP32]) {
                            Some(v) => v,
                            None => return false,
                        }
                    };

                    let instr_len = (dest_pos - start_pos) as u32;
                    target = target.wrapping_sub(instr_len.wrapping_add(4).wrapping_add(memory));
                    if !write_u32_le(dest, &mut dest_pos, target) {
                        return false;
                    }
                }
                _ => {}
            }
        } else {
            match flags & F_TYPE {
                F_BI => {
                    let v = match read_u8(&mut streams[ST_IMM8]) {
                        Some(x) => x,
                        None => return false,
                    };
                    if !write_u8(dest, &mut dest_pos, v) {
                        return false;
                    }
                }
                F_WI => {
                    let v = match read_u16_be(&mut streams[ST_IMM16]) {
                        Some(x) => x,
                        None => return false,
                    };
                    if !write_u16_le(dest, &mut dest_pos, v) {
                        return false;
                    }
                }
                F_DI => {
                    if !o16 {
                        let v = match read_u32_be(&mut streams[ST_IMM32]) {
                            Some(x) => x,
                            None => return false,
                        };
                        if !write_u32_le(dest, &mut dest_pos, v) {
                            return false;
                        }
                    } else {
                        let v = match read_u16_be(&mut streams[ST_IMM16]) {
                            Some(x) => x,
                            None => return false,
                        };
                        if !write_u16_le(dest, &mut dest_pos, v) {
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    true
}

fn parse_mem_size(raw: &str) -> Option<usize> {
    let lower = raw.to_ascii_lowercase();
    let (num_str, shift) = if let Some(s) = lower.strip_suffix("gb").or_else(|| lower.strip_suffix('g')) {
        (s, 30u32)
    } else if let Some(s) = lower.strip_suffix("mb").or_else(|| lower.strip_suffix('m')) {
        (s, 20u32)
    } else if let Some(s) = lower.strip_suffix("kb").or_else(|| lower.strip_suffix('k')) {
        (s, 10u32)
    } else if let Some(s) = lower.strip_suffix('b') {
        (s, 0u32)
    } else {
        (lower.as_str(), 0u32)
    };
    let base: u64 = num_str.parse().ok()?;
    let bytes = base.checked_shl(shift)?;
    usize::try_from(bytes).ok()
}

fn read_u32_le_or_eof(input: &mut dyn Read) -> Result<Option<u32>> {
    let mut buf = [0u8; 4];
    let mut got = 0usize;
    while got < 4 {
        let n = input.read(&mut buf[got..])?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(FarcError::UnexpectedEof("dispack u32 field"));
        }
        got += n;
    }
    Ok(Some(u32::from_le_bytes(buf)))
}

fn read_u32_le(input: &mut dyn Read) -> Result<u32> {
    read_u32_le_or_eof(input)?.ok_or(FarcError::UnexpectedEof("dispack u32 field"))
}

/// Native Rust decoder for FreeArc's `dispack070` / `dispack` x86 disassembling filter (`C_DisPack.cpp`).
pub struct DisPackCodec;

impl CodecDecoder for DisPackCodec {
    fn info(&self) -> CodecInfo {
        CodecInfo {
            name: "dispack070".to_string(),
            kind: CodecKind::Native,
            description: "Native Rust DisPack 0.70 x86 disassembling executable filter".to_string(),
            available: true,
        }
    }

    fn decode(
        &self,
        input: &mut dyn Read,
        output: &mut dyn Write,
        params: &[String],
        _orig_size: Option<u64>,
    ) -> Result<u64> {
        let mut block_size = DEFAULT_BLOCK_SIZE;
        for param in params {
            if param == "x" {
                continue;
            }
            if let Some(rest) = param.strip_prefix('b') {
                if let Some(sz) = parse_mem_size(rest) {
                    block_size = sz;
                }
            } else if let Some(sz) = parse_mem_size(param) {
                block_size = sz;
            }
        }

        let chunk_size = match read_u32_le_or_eof(input)? {
            Some(v) => v as usize,
            None => return Ok(0),
        };
        if chunk_size > block_size {
            return Err(FarcError::CorruptedBlock {
                offset: 0,
                reason: format!("dispack CHUNK_SIZE ({chunk_size}) > BlockSize ({block_size})"),
            });
        }

        let in_buf_size = block_size + block_size / 4 + 1024;
        let mut in_buf = vec![0u8; in_buf_size + 2];
        let mut out_buf = vec![0u8; block_size + 2];
        let mut base_address: u32 = 1u32 << 30;
        let mut total_written: u64 = 0;

        while let Some(tag) = read_u32_le_or_eof(input)? {
            if !is_tag(tag) || tag == TAG_DATA {
                let (done, len) = if tag == TAG_DATA {
                    (0usize, read_u32_le(input)? as usize)
                } else {
                    in_buf[..4].copy_from_slice(&tag.to_le_bytes());
                    (4usize, chunk_size)
                };
                if len > in_buf_size || len < done {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!("dispack raw chunk length ({len}) out of bounds"),
                    });
                }
                input.read_exact(&mut in_buf[done..len])?;
                output.write_all(&in_buf[..len])?;
                base_address = base_address.wrapping_add(len as u32);
                total_written += len as u64;
            } else if tag == TAG_EXE {
                let out_size = read_u32_le(input)? as usize;
                let in_size = read_u32_le(input)? as usize;
                if out_size > block_size || in_size > in_buf_size {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: format!(
                            "dispack EXE block size out of bounds (in={in_size}, out={out_size})"
                        ),
                    });
                }
                input.read_exact(&mut in_buf[..in_size])?;
                if !dis_unfilter(&in_buf[..in_size], &mut out_buf[..out_size], base_address) {
                    return Err(FarcError::CorruptedBlock {
                        offset: total_written,
                        reason: "dispack DisUnFilter failed".to_string(),
                    });
                }
                output.write_all(&out_buf[..out_size])?;
                base_address = base_address.wrapping_add(out_size as u32);
                total_written += out_size as u64;
            } else {
                return Err(FarcError::CorruptedBlock {
                    offset: total_written,
                    reason: format!("unknown dispack tag {tag:#010x}"),
                });
            }

            if base_address >= (3u32 << 30) {
                base_address = base_address.wrapping_sub(2u32 << 30);
            }
        }

        Ok(total_written)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn decodes_dispack_exe_and_data_blocks() {
        // Build a valid DisPack stream with:
        // 1) TAG_EXE block containing:
        //    - NOP (0x90)
        //    - CALL rel32 (0xE8) targeting abs_addr = base + 0x100 (MTF miss -> ST_CALL_IDX=0, ST_CALL32=BE)
        //    - CALL rel32 (0xE8) targeting same abs_addr (MTF hit -> ST_CALL_IDX=1)
        //    - RET (0xC3)
        // 2) TAG_DATA block with raw bytes "HELLO"
        let base: u32 = 1u32 << 30;
        let target_abs: u32 = base + 0x100;

        let mut streams: [Vec<u8>; ST_MAX] = std::array::from_fn(|_| Vec::new());
        // Instr 0 at offset 0: NOP (0x90) -> sets next_is_func=false, adds `base` to MTF[0]
        streams[ST_OP].push(0x90);
        // Instr 1 at offset 1: CALL target_abs (5 bytes, next_ip = base + 6)
        streams[ST_OP].push(OP_CALLN);
        streams[ST_CALL_IDX].push(0); // miss -> read from ST_CALL32, adds target_abs to MTF[0]
        streams[ST_CALL32].extend_from_slice(&target_abs.to_be_bytes());
        // Instr 2 at offset 6: CALL target_abs (5 bytes, next_ip = base + 11)
        streams[ST_OP].push(OP_CALLN);
        streams[ST_CALL_IDX].push(1); // MTF hit at index 0!
        // Instr 3 at offset 11: RET (0xC3)
        streams[ST_OP].push(OP_RETN);

        let mut exe_payload = Vec::new();
        for s in &streams {
            exe_payload.extend_from_slice(&(s.len() as u32).to_le_bytes());
        }
        for s in &streams {
            exe_payload.extend_from_slice(s);
        }

        let expected_exe_len = 1 + 5 + 5 + 1;
        let mut expected = Vec::new();
        expected.push(0x90);
        expected.push(0xE8);
        expected.extend_from_slice(&(target_abs.wrapping_sub(base + 6)).to_le_bytes());
        expected.push(0xE8);
        expected.extend_from_slice(&(target_abs.wrapping_sub(base + 11)).to_le_bytes());
        expected.push(0xC3);
        assert_eq!(expected.len(), expected_exe_len);

        let raw_tail = b"HELLO";
        expected.extend_from_slice(raw_tail);

        let mut packed = Vec::new();
        packed.extend_from_slice(&(16384u32).to_le_bytes()); // CHUNK_SIZE
        packed.extend_from_slice(&TAG_EXE.to_le_bytes());
        packed.extend_from_slice(&(expected_exe_len as u32).to_le_bytes());
        packed.extend_from_slice(&(exe_payload.len() as u32).to_le_bytes());
        packed.extend_from_slice(&exe_payload);
        packed.extend_from_slice(&TAG_DATA.to_le_bytes());
        packed.extend_from_slice(&(raw_tail.len() as u32).to_le_bytes());
        packed.extend_from_slice(raw_tail);

        let codec = DisPackCodec;
        let mut output = Vec::new();
        let written = codec
            .decode(&mut Cursor::new(&packed), &mut output, &[], None)
            .unwrap();

        assert_eq!(written as usize, expected.len());
        assert_eq!(output, expected);
    }
}
