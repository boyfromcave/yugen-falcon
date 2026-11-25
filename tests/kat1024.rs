//! Falcon-1024: known-answer tests, encodings, determinism and refusals, the
//! counterpart of `kat.rs` for the second parameter set.
//!
//! Expected values: `tests/vectors/kat-v1-1024*.txt`, compiled in so that
//! every target checks the same bytes. To regenerate (only for a new scheme
//! version): `YUGEN_FALCON_WRITE_VECTORS=1 cargo test --test kat1024` on a
//! native target.

mod common;
use common::{h256, kat_inputs, model, KAT_COUNT};
use yugen_falcon::{
    keygen_from_seed, keygen_from_seed_for, message_digest, sign_deterministic, verify, Error,
    Falcon1024, ParameterSet, PublicKey1024, SecretKey1024, Signature1024,
};

type P = Falcon1024;

const VECTORS: &str = include_str!("vectors/kat-v1-1024.txt");
const FULL: &str = include_str!("vectors/kat-v1-1024-full.txt");
const TRANSFER: &str = include_str!("vectors/kat-v1-1024-transfer.txt");

const TRANSFER_CONTEXT: &[u8] = b"YugenTransferV1";
const TRANSFER_COUNT: u32 = 64;

fn kg(seed: &[u8; 32]) -> (SecretKey1024, PublicKey1024) {
    keygen_from_seed_for::<P>(seed)
}

fn transfer_line(i: u32) -> String {
    let (seed, _, _) = kat_inputs(i);
    let mut th = [0u8; 32];
    common::shake(&[b"yugen-falcon-kat-transfer", &i.to_le_bytes()], &mut th);
    let (sk, pk) = kg(&seed);
    let sig = sign_deterministic(&sk, &th, TRANSFER_CONTEXT).unwrap();
    verify(&pk, &th, TRANSFER_CONTEXT, &sig).unwrap();
    let digest = message_digest(&th, TRANSFER_CONTEXT).unwrap();
    let (a, b) = if i < 4 {
        (hex::encode(pk.as_bytes()), hex::encode(sig.as_bytes()))
    } else {
        (hex::encode(h256(pk.as_bytes())), hex::encode(h256(sig.as_bytes())))
    };
    format!("{} {} {} {} {} {}", i, hex::encode(seed), hex::encode(th), hex::encode(digest), a, b)
}

fn line(i: u32) -> String {
    let (seed, msg, ctx) = kat_inputs(i);
    let (sk, pk) = kg(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    verify(&pk, &msg, &ctx, &sig).unwrap();
    format!(
        "{} {} {} {} {}",
        i,
        hex::encode(seed),
        hex::encode(h256(pk.as_bytes())),
        hex::encode(h256(sk.as_bytes())),
        hex::encode(h256(sig.as_bytes()))
    )
}

fn full(i: u32) -> String {
    let (seed, msg, ctx) = kat_inputs(i);
    let (sk, pk) = kg(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    format!(
        "index = {}\nseed = {}\nmsg = {}\ncontext = {}\ndigest = {}\nsk = {}\npk = {}\nsig = {}\n",
        i,
        hex::encode(seed),
        hex::encode(&msg),
        hex::encode(&ctx),
        hex::encode(message_digest(&msg, &ctx).unwrap()),
        hex::encode(sk.as_bytes()),
        hex::encode(pk.as_bytes()),
        hex::encode(sig.as_bytes())
    )
}

const HEADER: &str = "\
# yugen-falcon known-answer vectors, scheme version 1, parameter set Falcon-1024.
# One line per vector: index, seed, then SHAKE256 (32-byte output) of the
# 1793-byte public key, of the 2305-byte signing key and of the 1280-byte
# signature. Inputs of vector i are those of kat-v1.txt (tests/common/mod.rs);
# the key is keygen_from_seed_for::<Falcon1024>(seed) (label \"YugenFn1024KeyV1\").
";

const TRANSFER_HEADER: &str = "\
# yugen-falcon transfer-signature vectors, scheme version 1, parameter set Falcon-1024.
# context = \"YugenTransferV1\" (15 bytes), message = the 32-byte transfer hash.
# One line per vector: index, seed, transfer hash, 64-byte digest m, then
#   vectors 0 to 3: the 1793-byte public key and the 1280-byte signature in full;
#   vectors 4 on:   SHAKE256 (32-byte output) of each.
#   seed          = SHAKE256(\"yugen-falcon-kat-seed\" || le32(i))[0..32]
#   transfer hash = SHAKE256(\"yugen-falcon-kat-transfer\" || le32(i))[0..32]
";

#[cfg(not(target_family = "wasm"))]
#[test]
fn write_vectors_when_asked() {
    if std::env::var_os("YUGEN_FALCON_WRITE_VECTORS").is_none() {
        return;
    }
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let mut out = String::from(HEADER);
    for i in 0..KAT_COUNT {
        out.push_str(&line(i));
        out.push('\n');
    }
    std::fs::write(dir.join("kat-v1-1024.txt"), out).unwrap();
    let mut out = String::from(
        "# yugen-falcon full vectors, scheme version 1, Falcon-1024: vectors 0, 1 and 2 of kat-v1-1024.txt in full (hex).\n",
    );
    for i in 0..3 {
        out.push('\n');
        out.push_str(&full(i));
    }
    std::fs::write(dir.join("kat-v1-1024-full.txt"), out).unwrap();
    let mut out = String::from(TRANSFER_HEADER);
    for i in 0..TRANSFER_COUNT {
        out.push_str(&transfer_line(i));
        out.push('\n');
    }
    std::fs::write(dir.join("kat-v1-1024-transfer.txt"), out).unwrap();
}

fn data_lines(s: &str) -> Vec<&str> {
    s.lines().filter(|l| !l.starts_with('#') && !l.is_empty()).collect()
}

#[test]
fn known_answers() {
    let expected = data_lines(VECTORS);
    assert_eq!(expected.len() as u32, KAT_COUNT);
    for i in 0..KAT_COUNT {
        assert_eq!(line(i), expected[i as usize], "vector {}", i);
    }
}

#[test]
fn transfer_known_answers() {
    let expected = data_lines(TRANSFER);
    assert_eq!(expected.len() as u32, TRANSFER_COUNT);
    for i in 0..TRANSFER_COUNT {
        assert_eq!(transfer_line(i), expected[i as usize], "transfer vector {}", i);
    }
}

#[test]
fn full_vectors() {
    let mut expected = String::new();
    for l in FULL.lines().filter(|l| !l.starts_with('#')) {
        expected.push_str(l);
        expected.push('\n');
    }
    let mut got = String::new();
    for i in 0..3 {
        got.push('\n');
        got.push_str(&full(i));
    }
    assert_eq!(got, expected);
}

#[test]
fn encodings_and_constants() {
    assert_eq!(
        (P::N, P::PUBLIC_KEY_LEN, P::SECRET_KEY_LEN, P::SIGNATURE_LEN, P::SQ_BETA),
        (1024, 1793, 2305, 1280, 70_265_242)
    );
    let (seed, msg, ctx) = kat_inputs(1);
    let (sk, pk) = kg(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    assert_eq!(pk.as_bytes().len(), 1793);
    assert_eq!(sk.as_bytes().len(), 2305);
    assert_eq!(sig.as_bytes().len(), 1280);
    assert_eq!(pk.as_bytes()[0], 0x0A);
    assert_eq!(sk.as_bytes()[0], 0x5A);
    assert_eq!(sig.as_bytes()[0], 0x3A);
    assert_eq!(sig.nonce().len(), 40);

    assert_eq!(PublicKey1024::from_bytes(pk.as_bytes()).unwrap(), pk);
    let sk2 = SecretKey1024::from_bytes(sk.as_bytes()).unwrap();
    assert_eq!(sk2.public_key().unwrap(), pk);
    assert_eq!(sign_deterministic(&sk2, &msg, &ctx).unwrap(), sig);

    let mut b = *pk.as_bytes();
    b[0] = 0x09;
    assert_eq!(PublicKey1024::from_bytes(&b).unwrap_err(), Error::InvalidPublicKey);
    let mut b = *sk.as_bytes();
    b[0] = 0x59;
    assert_eq!(SecretKey1024::from_bytes(&b).unwrap_err(), Error::InvalidSecretKey);
    // A coefficient of h equal to q is refused: set the first 14 bits to 12289.
    let mut b = *pk.as_bytes();
    b[1] = (12289u16 >> 6) as u8;
    b[2] = (b[2] & 0x03) | (((12289u16 & 0x3F) as u8) << 2);
    assert_eq!(PublicKey1024::from_bytes(&b).unwrap_err(), Error::InvalidPublicKey);
}

/// The same seed under the two parameter sets gives unrelated keys.
#[test]
fn parameter_sets_are_separated() {
    let (seed, msg, ctx) = kat_inputs(0);
    let (_, pk512) = keygen_from_seed(&seed);
    let (sk, pk) = kg(&seed);
    assert_ne!(&pk512.as_bytes()[1..], &pk.as_bytes()[1..897]);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    let (sk512, _) = keygen_from_seed(&seed);
    let sig512 = sign_deterministic(&sk512, &msg, &ctx).unwrap();
    assert_ne!(sig.nonce(), sig512.nonce());
}

#[test]
fn signing_is_a_function_of_key_message_and_context() {
    let (seed, msg, ctx) = kat_inputs(4);
    let (sk, pk) = kg(&seed);
    let a = sign_deterministic(&sk, &msg, &ctx).unwrap();
    assert_eq!(a, sign_deterministic(&sk, &msg, &ctx).unwrap());
    let mut msg2 = msg.clone();
    msg2[0] ^= 1;
    let c = sign_deterministic(&sk, &msg2, &ctx).unwrap();
    assert_ne!(a.nonce(), c.nonce());
    let d = sign_deterministic(&sk, &msg, b"other").unwrap();
    assert_ne!(a.nonce(), d.nonce());
    let (sk2, _) = kg(&kat_inputs(5).0);
    assert_ne!(a.nonce(), sign_deterministic(&sk2, &msg, &ctx).unwrap().nonce());
    verify(&pk, &msg2, &ctx, &c).unwrap();
    verify(&pk, &msg, b"other", &d).unwrap();
}

#[test]
fn verification_refuses_what_it_should() {
    let (seed, msg, ctx) = kat_inputs(4);
    let (sk, pk) = kg(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    let bad = Err(Error::InvalidSignature);

    let mut msg2 = msg.clone();
    msg2[0] ^= 1;
    assert_eq!(verify(&pk, &msg2, &ctx, &sig), bad);
    assert_eq!(verify(&pk, &msg, b"yugen-transfeR", &sig), bad);
    assert_eq!(verify(&pk, &msg, b"", &sig), bad);
    let mut moved = ctx.clone();
    moved.push(msg[0]);
    assert_eq!(verify(&pk, &msg[1..], &moved, &sig), bad);
    let (_, pk2) = kg(&kat_inputs(2).0);
    assert_eq!(verify(&pk2, &msg, &ctx, &sig), bad);

    // Every single-bit change to the header and nonce, and a sample of the rest.
    for bit in (0..41 * 8).chain((41 * 8..P::SIGNATURE_LEN * 8).step_by(37)) {
        let mut b = *sig.as_bytes();
        b[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(verify(&pk, &msg, &ctx, &Signature1024::from_bytes(&b)), bad, "bit {}", bit);
    }
    // A Falcon-512-shaped header on a 1024 signature.
    let mut b = *sig.as_bytes();
    b[0] = 0x39;
    assert_eq!(verify(&pk, &msg, &ctx, &Signature1024::from_bytes(&b)), bad);

    let long = [0u8; 256];
    assert_eq!(verify(&pk, &msg, &long, &sig), Err(Error::ContextTooLong));
    assert_eq!(sign_deterministic(&sk, &msg, &long).unwrap_err(), Error::ContextTooLong);
}

/// Mutations a circuit test must refuse, checked here against the pinned
/// verifier and the independent model together.
#[test]
fn malformed_signatures_are_refused() {
    let (seed, msg, ctx) = kat_inputs(7);
    let (sk, pk) = kg(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    let m = message_digest(&msg, &ctx).unwrap();
    let ok = model::check(10, pk.as_bytes(), &m, sig.as_bytes(), 1280, 70_265_242).unwrap();
    let bad = Err(Error::InvalidSignature);
    let used = ok.s2_bits;
    let body = 41 * 8;

    // A non-zero padding bit (the first unused bit, and the last bit).
    for bit in [body + used, 1280 * 8 - 1] {
        let mut b = *sig.as_bytes();
        b[bit / 8] |= 0x80 >> (bit % 8);
        assert_eq!(verify(&pk, &msg, &ctx, &Signature1024::from_bytes(&b)), bad);
        assert!(model::check(10, pk.as_bytes(), &m, &b, 1280, 70_265_242).is_err());
    }
    // Negative zero: the first coefficient re-encoded as sign 1, value 0,
    // high part "1" (one bit): 1 0000000 1. Only possible to splice when the
    // first coefficient's encoding is also 9 bits; search for a vector where it is.
    let mut found = false;
    for i in 0..32 {
        let (seed, msg, ctx) = kat_inputs(i);
        let (sk, pk) = kg(&seed);
        let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
        let m = message_digest(&msg, &ctx).unwrap();
        let (s2, _) = model::decode_sig(10, sig.as_bytes(), 1280).unwrap();
        if s2[0].abs() < 128 {
            let mut b = *sig.as_bytes();
            b[41] = 0x80; // sign 1, low bits 0000000
            b[42] = (b[42] & 0x7F) | 0x80; // terminating one bit
            assert_eq!(verify(&pk, &msg, &ctx, &Signature1024::from_bytes(&b)), bad);
            assert_eq!(model::check(10, pk.as_bytes(), &m, &b, 1280, 70_265_242).unwrap_err(),
                       "negative zero");
            found = true;
            break;
        }
    }
    assert!(found);
    // Truncated: all-zero body after the nonce (unary part never terminates).
    let mut b = *sig.as_bytes();
    for x in &mut b[41..] {
        *x = 0;
    }
    assert_eq!(verify(&pk, &msg, &ctx, &Signature1024::from_bytes(&b)), bad);
    assert!(model::check(10, pk.as_bytes(), &m, &b, 1280, 70_265_242).is_err());
}

/// The norm bound, re-established with the independent model on every
/// known-answer signature: each verifies there, and the measured norms and
/// ranges are reported (cargo test -- --nocapture).
#[test]
fn model_accepts_every_vector_and_norms_are_below_the_bound() {
    let mut max_norm = 0u64;
    let mut max_draws = 0;
    let mut max_s1 = 0;
    let mut max_s2 = 0;
    let mut max_bits = 0;
    for i in 0..KAT_COUNT {
        let (seed, msg, ctx) = kat_inputs(i);
        let (sk, pk) = kg(&seed);
        let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
        let m = message_digest(&msg, &ctx).unwrap();
        let r = model::check(10, pk.as_bytes(), &m, sig.as_bytes(), 1280, 70_265_242)
            .unwrap_or_else(|e| panic!("vector {}: {}", i, e));
        assert!(r.sqnorm <= P::SQ_BETA as u64);
        max_norm = max_norm.max(r.sqnorm);
        max_draws = max_draws.max(r.draws);
        max_s1 = max_s1.max(r.max_abs_s1);
        max_s2 = max_s2.max(r.max_abs_s2);
        max_bits = max_bits.max(r.s2_bits);
    }
    println!(
        "Falcon-1024, {} vectors: max |s|^2 = {} ({:.3} of beta^2), max draws = {}, \
         max |s1_i| = {}, max |s2_i| = {}, max compressed s2 bits = {} of {}",
        KAT_COUNT, max_norm, max_norm as f64 / P::SQ_BETA as f64, max_draws, max_s1, max_s2,
        max_bits, (1280 - 41) * 8
    );
}

#[test]
fn self_test_passes() {
    let (pk, sig) = yugen_falcon::self_test_hashes_for::<P>();
    println!("pk  {}\nsig {}", hex::encode(pk), hex::encode(sig));
    assert!(yugen_falcon::self_test_for::<P>());
}
