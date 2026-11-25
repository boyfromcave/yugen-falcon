//! Retry counter, hash-to-point draws, norms and compressed lengths over a
//! sample of deterministic signatures, for one parameter set.
//!
//!   cargo run --release --example stats -- <512|1024> <keys> <messages per key>
//!
//! Key i is keygen_from_seed_for(SHAKE256("yugen-falcon-stats-seed" || le32(i))),
//! message j of key i is SHAKE256("yugen-falcon-stats-msg" || le32(i) || le32(j))[0..32]
//! under the context "YugenTransferV1". Each signature is made twice: once by
//! the crate's `sign_deterministic` and once by the vendored signer over a
//! counting copy of the same SHAKE256 stream; the two must be equal, and the
//! bytes read give the attempt count: (bytes - 40) / 56.

#[path = "../tests/common/model.rs"]
mod model;

use fn_dsa_comm::shake::SHAKE256;
use fn_dsa_comm::{CryptoRng, RngCore, RngError};
use yugen_falcon::*;
use yugen_fn_dsa_sign::{SigningKey, SigningKey1024, SigningKey512};

struct Counting(SHAKE256, usize);
impl RngCore for Counting {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, d: &mut [u8]) {
        self.0.extract(d);
        self.1 += d.len();
    }
    fn try_fill_bytes(&mut self, d: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(d);
        Ok(())
    }
}
impl CryptoRng for Counting {}

fn shake(parts: &[&[u8]], out: &mut [u8]) {
    let mut sh = SHAKE256::new();
    for p in parts {
        sh.inject(p);
    }
    sh.flip();
    sh.extract(out);
}

fn attempts<P: SigningSet>(sk: &[u8], m: &[u8; 64], expect: &[u8]) -> usize {
    let mut sh = SHAKE256::new();
    sh.inject(P::LABEL_SIGN_RNG);
    sh.inject(sk);
    sh.inject(m);
    sh.flip();
    let mut rng = Counting(sh, 0);
    let mut sig = vec![0u8; P::SIGNATURE_LEN];
    let id = fn_dsa_comm::HASH_ID_ORIGINAL_FALCON;
    if P::LOGN == 9 {
        SigningKey512::decode(sk).unwrap().sign(&mut rng, &fn_dsa_comm::DOMAIN_NONE, &id, m, &mut sig);
    } else {
        SigningKey1024::decode(sk).unwrap().sign(&mut rng, &fn_dsa_comm::DOMAIN_NONE, &id, m, &mut sig);
    }
    assert_eq!(sig, expect, "counting signer differs from sign_deterministic");
    assert_eq!((rng.1 - 40) % 56, 0);
    (rng.1 - 40) / 56
}

fn run<P: SigningSet>(keys: u32, per: u32) {
    let mut hist = [0u64; 8];
    let mut draws_max = 0usize;
    let mut draws_sum = 0u64;
    let mut norm_max = 0u64;
    let mut norm_sum = 0u128;
    let mut bits_max = 0usize;
    let mut bits_sum = 0u64;
    let mut total = 0u64;
    for i in 0..keys {
        let mut seed = [0u8; 32];
        shake(&[b"yugen-falcon-stats-seed", &i.to_le_bytes()], &mut seed);
        let (sk, pk) = keygen_from_seed_for::<P>(&seed);
        for j in 0..per {
            let mut th = [0u8; 32];
            shake(&[b"yugen-falcon-stats-msg", &i.to_le_bytes(), &j.to_le_bytes()], &mut th);
            let sig = sign_deterministic(&sk, &th, b"YugenTransferV1").unwrap();
            let m = message_digest(&th, b"YugenTransferV1").unwrap();
            let a = attempts::<P>(sk.as_bytes().as_ref(), &m, sig.as_bytes().as_ref());
            hist[a.min(7)] += 1;
            let r = model::check(P::LOGN, pk.as_bytes().as_ref(), &m, sig.as_bytes().as_ref(),
                                 P::SIGNATURE_LEN, P::SQ_BETA as u64).unwrap();
            draws_max = draws_max.max(r.draws);
            draws_sum += r.draws as u64;
            norm_max = norm_max.max(r.sqnorm);
            norm_sum += r.sqnorm as u128;
            bits_max = bits_max.max(r.s2_bits);
            bits_sum += r.s2_bits as u64;
            total += 1;
        }
    }
    let cap = (P::SIGNATURE_LEN - 41) * 8;
    println!("{}: {} signatures ({} keys x {} messages)", P::NAME, total, keys, per);
    println!("  attempts: {}", (1..8).filter(|&k| hist[k] > 0)
        .map(|k| format!("{}{} -> {}", k, if k == 7 { "+" } else { "" }, hist[k]))
        .collect::<Vec<_>>().join(", "));
    println!("  retry rate (attempts > 1): {} / {} = {:.5}", total - hist[1], total,
             (total - hist[1]) as f64 / total as f64);
    println!("  hash-to-point draws: mean {:.1}, max {}", draws_sum as f64 / total as f64, draws_max);
    println!("  squared norm: mean {:.0} ({:.3} of beta^2 = {}), max {} ({:.3})",
             norm_sum as f64 / total as f64, norm_sum as f64 / total as f64 / P::SQ_BETA as f64,
             P::SQ_BETA, norm_max, norm_max as f64 / P::SQ_BETA as f64);
    println!("  compressed s2 bits: mean {:.0}, max {}, capacity {} (padded {} bytes)",
             bits_sum as f64 / total as f64, bits_max, cap, P::SIGNATURE_LEN);
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let keys = a.get(2).map(|s| s.parse().unwrap()).unwrap_or(16);
    let per = a.get(3).map(|s| s.parse().unwrap()).unwrap_or(64);
    match a.get(1).map(|s| s.as_str()) {
        Some("512") => run::<Falcon512>(keys, per),
        _ => run::<Falcon1024>(keys, per),
    }
}
