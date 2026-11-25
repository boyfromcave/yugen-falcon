//! Wall-clock time of key generation, signing and verification, and the size
//! of the working state each needs, for one parameter set.
//!
//!   cargo run --release --example bench -- <512|1024> <keygen|sign|verify|all> [count]
//!
//! Run one operation per process under `/usr/bin/time -l` to read its peak
//! memory footprint. Timings are medians over `count` runs (default 50).

use std::time::Instant;
use yugen_falcon::*;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn seed(i: u32) -> [u8; 32] {
    let mut s = [0u8; 32];
    s[..4].copy_from_slice(&i.to_le_bytes());
    s[4..].copy_from_slice(b"yugen-falcon-bench-seed.....");
    s
}

fn run<P: SigningSet>(op: &str, count: u32) {
    println!(
        "{}: working state on the stack: key generator {} B, signer {} B, verifier {} B",
        P::NAME,
        if P::LOGN == 9 {
            core::mem::size_of::<yugen_fn_dsa_kgen::KeyPairGenerator512>()
        } else {
            core::mem::size_of::<yugen_fn_dsa_kgen::KeyPairGenerator1024>()
        },
        if P::LOGN == 9 {
            core::mem::size_of::<yugen_fn_dsa_sign::SigningKey512>()
        } else {
            core::mem::size_of::<yugen_fn_dsa_sign::SigningKey1024>()
        },
        if P::LOGN == 9 {
            core::mem::size_of::<fn_dsa_vrfy::VerifyingKey512>()
        } else {
            core::mem::size_of::<fn_dsa_vrfy::VerifyingKey1024>()
        },
    );
    let (sk, pk) = keygen_from_seed_for::<P>(&seed(0));
    if op == "keygen" || op == "all" {
        let mut t = Vec::new();
        for i in 0..count {
            let s = Instant::now();
            let k = keygen_from_seed_for::<P>(&seed(i));
            t.push(s.elapsed().as_secs_f64() * 1e3);
            std::hint::black_box(k);
        }
        let mean = t.iter().sum::<f64>() / t.len() as f64;
        let max = t.iter().cloned().fold(0.0, f64::max);
        println!("  keygen: median {:.1} ms, mean {:.1} ms, max {:.1} ms ({} keys)", median(t), mean, max, count);
    }
    let mut sigs = Vec::new();
    if op == "sign" || op == "all" || op == "verify" {
        let mut t = Vec::new();
        for i in 0..count {
            let msg = i.to_le_bytes();
            let s = Instant::now();
            let sig = sign_deterministic(&sk, &msg, b"YugenTransferV1").unwrap();
            t.push(s.elapsed().as_secs_f64() * 1e3);
            sigs.push(sig);
        }
        if op != "verify" {
            println!("  sign (key decode + basis + sampling): median {:.2} ms ({} signatures)", median(t), count);
        }
    }
    if op == "verify" || op == "all" {
        let mut t = Vec::new();
        for (i, sig) in sigs.iter().enumerate() {
            let msg = (i as u32).to_le_bytes();
            let s = Instant::now();
            verify(&pk, &msg, b"YugenTransferV1", sig).unwrap();
            t.push(s.elapsed().as_secs_f64() * 1e3);
        }
        println!("  verify: median {:.3} ms", median(t));
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let op = a.get(2).cloned().unwrap_or_else(|| "all".into());
    let count = a.get(3).map(|s| s.parse().unwrap()).unwrap_or(50);
    match a.get(1).map(|s| s.as_str()) {
        Some("512") => run::<Falcon512>(&op, count),
        _ => run::<Falcon1024>(&op, count),
    }
}
