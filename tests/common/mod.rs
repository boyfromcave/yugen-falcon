//! Shared by the test binaries: the known-answer inputs and a SHAKE256 helper.
#![allow(dead_code)]

use fn_dsa_comm::shake::SHAKE256;

pub const KAT_COUNT: u32 = 128;

pub fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut sh = SHAKE256::new();
    for p in parts {
        sh.inject(p);
    }
    sh.flip();
    sh.extract(out);
}

/// SHAKE256 with a 32-byte output: the hash the vectors file records.
pub fn h256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    shake(&[data], &mut out);
    out
}

/// Inputs of known-answer vector `i`:
///   seed    = SHAKE256("yugen-falcon-kat-seed" || le32(i))[0..32]
///   message = SHAKE256("yugen-falcon-kat-msg"  || le32(i))[0..L], L = (32, 0, 1, 300)[i mod 4]
///   context = ("", "yugen-transfer", 255 bytes of 0xA5)[i mod 3]
pub fn kat_inputs(i: u32) -> ([u8; 32], Vec<u8>, Vec<u8>) {
    let mut seed = [0u8; 32];
    shake(&[b"yugen-falcon-kat-seed", &i.to_le_bytes()], &mut seed);
    let len = [32usize, 0, 1, 300][(i % 4) as usize];
    let mut msg = vec![0u8; len];
    shake(&[b"yugen-falcon-kat-msg", &i.to_le_bytes()], &mut msg);
    let ctx: Vec<u8> = match i % 3 {
        0 => Vec::new(),
        1 => b"yugen-transfer".to_vec(),
        _ => vec![0xA5; 255],
    };
    (seed, msg, ctx)
}
pub mod model;
