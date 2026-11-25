//! An independent model of the acceptance rule that docs/circuit-notes.md
//! states, written from that document and not from the pinned verifier: byte
//! decoding of the public key and of the padded signature bit by bit,
//! hash-to-point with a draw counter, a schoolbook negacyclic product mod q,
//! centred `s1`, the exact integer norm. Shares only SHAKE256 with the code
//! under test. Used to measure what a circuit needs (draws, ranges, norms).
#![allow(dead_code)]

use fn_dsa_comm::shake::SHAKE256;

pub const Q: i64 = 12289;

#[derive(Debug, Clone, Copy)]
pub struct Measured {
    /// Hash-to-point draws until the n-th accepted one.
    pub draws: usize,
    /// |s1|^2 + |s2|^2, exact.
    pub sqnorm: u64,
    pub max_abs_s1: i64,
    pub max_abs_s2: i64,
    /// Bits of the compressed s2 actually used (before the zero padding).
    pub s2_bits: usize,
}

pub fn decode_pk(logn: u32, pk: &[u8]) -> Result<Vec<i64>, &'static str> {
    let n = 1usize << logn;
    if pk.len() != 1 + 14 * n / 8 {
        return Err("pk length");
    }
    if pk[0] != logn as u8 {
        return Err("pk header");
    }
    let mut h = Vec::with_capacity(n);
    let bit = |i: usize| (pk[1 + i / 8] >> (7 - i % 8)) & 1;
    for j in 0..n {
        let mut v = 0i64;
        for b in 0..14 {
            v = (v << 1) | bit(14 * j + b) as i64;
        }
        if v >= Q {
            return Err("pk coefficient >= q");
        }
        h.push(v);
    }
    Ok(h)
}

/// Route (b) of circuit-notes.md: sign bit, 7 low bits, unary high part.
pub fn decode_sig(logn: u32, sig: &[u8], sig_len: usize) -> Result<(Vec<i64>, usize), &'static str> {
    let n = 1usize << logn;
    if sig.len() != sig_len {
        return Err("sig length");
    }
    if sig[0] != 0x30 + logn as u8 {
        return Err("sig header");
    }
    let body = &sig[41..];
    let total = body.len() * 8;
    let bit = |i: usize| (body[i / 8] >> (7 - i % 8)) & 1;
    let mut pos = 0usize;
    let mut s2 = Vec::with_capacity(n);
    for _ in 0..n {
        if pos + 8 > total {
            return Err("sig ends early");
        }
        let s = bit(pos);
        let mut lo = 0i64;
        for b in 1..8 {
            lo = (lo << 1) | bit(pos + b) as i64;
        }
        pos += 8;
        let mut k = 0i64;
        loop {
            if pos >= total {
                return Err("sig ends early");
            }
            let b = bit(pos);
            pos += 1;
            if b == 1 {
                break;
            }
            k += 1;
            if lo + 128 * k > 2047 {
                return Err("coefficient > 2047");
            }
        }
        let a = lo + 128 * k;
        if s == 1 && a == 0 {
            return Err("negative zero");
        }
        s2.push(if s == 1 { -a } else { a });
    }
    for i in pos..total {
        if bit(i) != 0 {
            return Err("non-zero padding");
        }
    }
    Ok((s2, pos))
}

/// Hash-to-point; returns c and the number of draws used.
pub fn hash_to_point(n: usize, nonce: &[u8], m: &[u8]) -> (Vec<i64>, usize) {
    let mut sh = SHAKE256::new();
    sh.inject(nonce);
    sh.inject(m);
    sh.flip();
    let mut c = Vec::with_capacity(n);
    let mut draws = 0;
    while c.len() < n {
        let mut b = [0u8; 2];
        sh.extract(&mut b);
        draws += 1;
        let t = 256 * b[0] as i64 + b[1] as i64;
        if t < 5 * Q {
            c.push(t % Q);
        }
    }
    (c, draws)
}

/// The acceptance rule; returns the measurements of an accepted signature.
pub fn check(logn: u32, pk: &[u8], m: &[u8; 64], sig: &[u8], sig_len: usize, sq_beta: u64)
    -> Result<Measured, &'static str>
{
    let n = 1usize << logn;
    let h = decode_pk(logn, pk)?;
    let (s2, s2_bits) = decode_sig(logn, sig, sig_len)?;
    let (c, draws) = hash_to_point(n, &sig[1..41], m);
    // s1 = c - s2*h in Z_q[x]/(x^n + 1), centred.
    let mut prod = vec![0i64; n];
    for (j, &a) in s2.iter().enumerate() {
        if a == 0 {
            continue;
        }
        for (l, &b) in h.iter().enumerate() {
            let k = j + l;
            if k < n {
                prod[k] += a * b;
            } else {
                prod[k - n] -= a * b;
            }
        }
    }
    let mut sqnorm = 0u64;
    let mut max_abs_s1 = 0;
    let mut max_abs_s2 = 0;
    for i in 0..n {
        let mut r = (c[i] - prod[i]).rem_euclid(Q);
        if r > Q / 2 {
            r -= Q;
        }
        max_abs_s1 = max_abs_s1.max(r.abs());
        max_abs_s2 = max_abs_s2.max(s2[i].abs());
        sqnorm += (r * r + s2[i] * s2[i]) as u64;
    }
    if sqnorm > sq_beta {
        return Err("norm above bound");
    }
    Ok(Measured { draws, sqnorm, max_abs_s1, max_abs_s2, s2_bits })
}
