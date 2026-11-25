//! Known-answer tests: 128 seeds, each with the expected hash of the public
//! key, of the signing key and of the deterministic signature.
//!
//! The expected values are `tests/vectors/kat-v1.txt`, compiled into the test
//! binary so the same test runs on targets with no file system. To regenerate
//! (only for a new scheme version): `YUGEN_FALCON_WRITE_VECTORS=1 cargo test
//! --test kat` on a native target.

mod common;
use common::{h256, kat_inputs, KAT_COUNT};
use yugen_falcon::{
    keygen_from_seed, message_digest, sign_deterministic, verify, Error, PublicKey, SecretKey,
    Signature, PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN,
};

const VECTORS: &str = include_str!("vectors/kat-v1.txt");
const FULL: &str = include_str!("vectors/kat-v1-full.txt");
const TRANSFER: &str = include_str!("vectors/kat-v1-transfer.txt");

/// The context of a transfer signature; the message is the 32-byte transfer hash.
const TRANSFER_CONTEXT: &[u8] = b"YugenTransferV1";
const TRANSFER_COUNT: u32 = 64;

/// Transfer vector `i`: the key of seed `i` (as in kat-v1.txt) signs
///   transfer hash = SHAKE256("yugen-falcon-kat-transfer" || le32(i))[0..32]
/// under the context "YugenTransferV1". The first four lines are given in full.
fn transfer_line(i: u32) -> String {
    let (seed, _, _) = kat_inputs(i);
    let mut th = [0u8; 32];
    common::shake(&[b"yugen-falcon-kat-transfer", &i.to_le_bytes()], &mut th);
    let (sk, pk) = keygen_from_seed(&seed);
    let sig = sign_deterministic(&sk, &th, TRANSFER_CONTEXT).unwrap();
    verify(&pk, &th, TRANSFER_CONTEXT, &sig).unwrap();
    let digest = message_digest(&th, TRANSFER_CONTEXT).unwrap();
    if i < 4 {
        format!(
            "{} {} {} {} {} {}",
            i,
            hex::encode(seed),
            hex::encode(th),
            hex::encode(digest),
            hex::encode(pk.as_bytes()),
            hex::encode(sig.as_bytes())
        )
    } else {
        format!(
            "{} {} {} {} {} {}",
            i,
            hex::encode(seed),
            hex::encode(th),
            hex::encode(digest),
            hex::encode(h256(pk.as_bytes())),
            hex::encode(h256(sig.as_bytes()))
        )
    }
}

const TRANSFER_HEADER: &str = "\
# yugen-falcon transfer-signature vectors, scheme version 1.
# context = \"YugenTransferV1\" (15 bytes), message = the 32-byte transfer hash.
# One line per vector: index, seed, transfer hash, 64-byte digest m, then
#   vectors 0 to 3: the 897-byte public key and the 666-byte signature in full;
#   vectors 4 on:   SHAKE256 (32-byte output) of each.
#   seed          = SHAKE256(\"yugen-falcon-kat-seed\" || le32(i))[0..32]
#   transfer hash = SHAKE256(\"yugen-falcon-kat-transfer\" || le32(i))[0..32]
";

#[test]
fn transfer_known_answers() {
    let expected: Vec<&str> = TRANSFER
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .collect();
    assert_eq!(expected.len() as u32, TRANSFER_COUNT);
    for i in 0..TRANSFER_COUNT {
        assert_eq!(transfer_line(i), expected[i as usize], "transfer vector {}", i);
    }
}

fn line(i: u32) -> String {
    let (seed, msg, ctx) = kat_inputs(i);
    let (sk, pk) = keygen_from_seed(&seed);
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
    let (sk, pk) = keygen_from_seed(&seed);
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
# yugen-falcon known-answer vectors, scheme version 1.
# One line per vector: index, seed, then SHAKE256 (32-byte output) of the
# 897-byte public key, of the 1281-byte signing key and of the 666-byte
# signature. Inputs of vector i (tests/common/mod.rs):
#   seed    = SHAKE256(\"yugen-falcon-kat-seed\" || le32(i))[0..32]
#   message = SHAKE256(\"yugen-falcon-kat-msg\"  || le32(i))[0..L], L = (32, 0, 1, 300)[i mod 4]
#   context = (\"\", \"yugen-transfer\", 255 bytes of 0xA5)[i mod 3]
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
    std::fs::write(dir.join("kat-v1.txt"), out).unwrap();
    let mut out = String::from(
        "# yugen-falcon full vectors, scheme version 1: vectors 0, 1 and 2 of kat-v1.txt in full (hex).\n",
    );
    for i in 0..3 {
        out.push('\n');
        out.push_str(&full(i));
    }
    std::fs::write(dir.join("kat-v1-full.txt"), out).unwrap();
    let mut out = String::from(TRANSFER_HEADER);
    for i in 0..TRANSFER_COUNT {
        out.push_str(&transfer_line(i));
        out.push('\n');
    }
    std::fs::write(dir.join("kat-v1-transfer.txt"), out).unwrap();
}

#[test]
fn known_answers() {
    let expected: Vec<&str> = VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .collect();
    assert_eq!(expected.len() as u32, KAT_COUNT);
    assert!(KAT_COUNT >= 100);
    for i in 0..KAT_COUNT {
        assert_eq!(line(i), expected[i as usize], "vector {}", i);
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
fn encodings() {
    let (seed, msg, ctx) = kat_inputs(1);
    let (sk, pk) = keygen_from_seed(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_LEN);
    assert_eq!(sk.as_bytes().len(), SECRET_KEY_LEN);
    assert_eq!(sig.as_bytes().len(), SIGNATURE_LEN);
    assert_eq!((PUBLIC_KEY_LEN, SECRET_KEY_LEN, SIGNATURE_LEN), (897, 1281, 666));
    assert_eq!(pk.as_bytes()[0], 0x09);
    assert_eq!(sk.as_bytes()[0], 0x59);
    assert_eq!(sig.as_bytes()[0], 0x39);
    assert_eq!(sig.nonce().len(), 40);

    // Round trips, and the public key rebuilt from the signing key.
    assert_eq!(PublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
    let sk2 = SecretKey::from_bytes(sk.as_bytes()).unwrap();
    assert_eq!(sk2.public_key().unwrap(), pk);
    assert_eq!(sign_deterministic(&sk2, &msg, &ctx).unwrap(), sig);

    // Wrong headers are refused.
    let mut b = *pk.as_bytes();
    b[0] = 0x0A;
    assert_eq!(PublicKey::from_bytes(&b).unwrap_err(), Error::InvalidPublicKey);
    let mut b = *sk.as_bytes();
    b[0] = 0x5A;
    assert_eq!(SecretKey::from_bytes(&b).unwrap_err(), Error::InvalidSecretKey);
}

#[test]
fn signing_is_a_function_of_key_message_and_context() {
    let (seed, msg, ctx) = kat_inputs(4);
    let (sk, pk) = keygen_from_seed(&seed);
    let a = sign_deterministic(&sk, &msg, &ctx).unwrap();
    let b = sign_deterministic(&sk, &msg, &ctx).unwrap();
    assert_eq!(a, b);

    // Another message or another context: another nonce, another signature.
    let mut msg2 = msg.clone();
    msg2[0] ^= 1;
    let c = sign_deterministic(&sk, &msg2, &ctx).unwrap();
    assert_ne!(a.nonce(), c.nonce());
    let d = sign_deterministic(&sk, &msg, b"other").unwrap();
    assert_ne!(a.nonce(), d.nonce());

    // Another key on the same message: another nonce.
    let (sk2, _) = keygen_from_seed(&kat_inputs(5).0);
    let e = sign_deterministic(&sk2, &msg, &ctx).unwrap();
    assert_ne!(a.nonce(), e.nonce());

    verify(&pk, &msg2, &ctx, &c).unwrap();
    verify(&pk, &msg, b"other", &d).unwrap();
}

#[test]
fn verification_refuses_what_it_should() {
    let (seed, msg, ctx) = kat_inputs(4);
    let (sk, pk) = keygen_from_seed(&seed);
    let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
    let bad = Err(Error::InvalidSignature);

    let mut msg2 = msg.clone();
    msg2[0] ^= 1;
    assert_eq!(verify(&pk, &msg2, &ctx, &sig), bad);
    assert_eq!(verify(&pk, &msg, b"yugen-transfeR", &sig), bad);
    assert_eq!(verify(&pk, &msg, b"", &sig), bad);

    // The context is length-prefixed: moving a byte between context and
    // message changes the digest.
    let mut moved = ctx.clone();
    moved.push(msg[0]);
    assert_eq!(verify(&pk, &msg[1..], &moved, &sig), bad);

    let (_, pk2) = keygen_from_seed(&kat_inputs(2).0);
    assert_eq!(verify(&pk2, &msg, &ctx, &sig), bad);

    // Every single-bit change to the header and nonce, and a sample of the rest.
    for bit in (0..41 * 8).chain((41 * 8..SIGNATURE_LEN * 8).step_by(37)) {
        let mut b = *sig.as_bytes();
        b[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(verify(&pk, &msg, &ctx, &Signature::from_bytes(&b)), bad, "bit {}", bit);
    }

    let long = [0u8; 256];
    assert_eq!(verify(&pk, &msg, &long, &sig), Err(Error::ContextTooLong));
    assert_eq!(sign_deterministic(&sk, &msg, &long).unwrap_err(), Error::ContextTooLong);
}

#[test]
fn self_test_passes() {
    let (pk, sig) = yugen_falcon::self_test_hashes();
    println!("pk  {}\nsig {}", hex::encode(pk), hex::encode(sig));
    assert!(yugen_falcon::self_test());
}
