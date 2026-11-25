//! Falcon-1024 cross-checks against code that shares nothing with the signing
//! path under test (the counterpart of `cross.rs`).
//!
//! 1. Every known-answer signature verifies under PQClean's
//!    `falcon-padded-1024` verifier (C, `pqcrypto-falcon` 0.4.1), given the
//!    64-byte digest as the message; and PQClean's own signatures verify here.
//!    Native targets only. The Ycash node lines carry a Falcon-512 verifier
//!    only, so there is no node-verifier check at 1024.
//! 2. Upstream's unedited fn-dsa-kgen and fn-dsa-sign 0.3.0 (native floating
//!    point on arm64 and x86-64) give the same 1024 keys and signatures as the
//!    vendored integer-only build from the same random stream.

mod common;
use common::{kat_inputs, KAT_COUNT};
use fn_dsa_comm::shake::SHAKE256;
use fn_dsa_comm::{CryptoRng, RngCore, RngError};
use yugen_falcon::{
    keygen_from_seed_for, message_digest, sign_deterministic, Falcon1024, LABEL_KEYGEN_1024,
    LABEL_SIGN_RNG_1024,
};

struct Stream(SHAKE256);

impl Stream {
    fn new(parts: &[&[u8]]) -> Self {
        let mut sh = SHAKE256::new();
        for p in parts {
            sh.inject(p);
        }
        sh.flip();
        Stream(sh)
    }
}

impl RngCore for Stream {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.0.extract(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.0.extract(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.extract(dest);
        Ok(())
    }
}

impl CryptoRng for Stream {}

#[test]
fn upstream_unedited_build_gives_the_same_1024_keys_and_signatures() {
    use fn_dsa_kgen::{KeyPairGenerator, KeyPairGenerator1024};
    use fn_dsa_sign::{SigningKey, SigningKey1024, DOMAIN_NONE, HASH_ID_ORIGINAL_FALCON};

    for i in 0..KAT_COUNT {
        let (seed, msg, ctx) = kat_inputs(i);
        let (sk, pk) = keygen_from_seed_for::<Falcon1024>(&seed);
        let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();

        let mut usk = [0u8; 2305];
        let mut upk = [0u8; 1793];
        let mut rng = Stream::new(&[LABEL_KEYGEN_1024, &seed]);
        KeyPairGenerator1024::default().keygen(10, &mut rng, &mut usk, &mut upk);
        assert_eq!(&usk, sk.as_bytes(), "signing key {}", i);
        assert_eq!(&upk, pk.as_bytes(), "public key {}", i);

        let m = message_digest(&msg, &ctx).unwrap();
        let mut rng = Stream::new(&[LABEL_SIGN_RNG_1024, &usk, &m]);
        let mut usig = [0u8; 1280];
        SigningKey1024::decode(&usk).unwrap().sign(
            &mut rng,
            &DOMAIN_NONE,
            &HASH_ID_ORIGINAL_FALCON,
            &m,
            &mut usig,
        );
        assert_eq!(&usig, sig.as_bytes(), "signature {}", i);
    }
}

#[cfg(not(target_family = "wasm"))]
#[test]
fn pqclean_accepts_every_1024_known_answer_signature() {
    use pqcrypto_falcon::falconpadded1024 as pq;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey};

    assert_eq!(pq::public_key_bytes(), 1793);
    assert_eq!(pq::secret_key_bytes(), 2305);
    assert_eq!(pq::signature_bytes(), 1280);
    for i in 0..KAT_COUNT {
        let (seed, msg, ctx) = kat_inputs(i);
        let (sk, pk) = keygen_from_seed_for::<Falcon1024>(&seed);
        let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
        let m = message_digest(&msg, &ctx).unwrap();

        let ppk = pq::PublicKey::from_bytes(pk.as_bytes()).unwrap();
        let psig = pq::DetachedSignature::from_bytes(sig.as_bytes()).unwrap();
        pq::verify_detached_signature(&psig, &m, &ppk).expect("PQClean accepts");

        let mut m2 = m;
        m2[i as usize % 64] ^= 0x80;
        assert!(pq::verify_detached_signature(&psig, &m2, &ppk).is_err());
        let mut b = *sig.as_bytes();
        b[1 + (i as usize % 40)] ^= 1;
        let psig2 = pq::DetachedSignature::from_bytes(&b).unwrap();
        assert!(pq::verify_detached_signature(&psig2, &m, &ppk).is_err());
    }
}

/// PQClean's own Falcon-1024 keys and signatures verify under this crate's
/// verifier, and under the independent model of docs/circuit-notes.md.
#[cfg(not(target_family = "wasm"))]
#[test]
fn this_verifier_accepts_pqclean_1024_signatures() {
    use pqcrypto_falcon::falconpadded1024 as pq;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
    use yugen_falcon::{verify_digest, Error, PublicKey1024, Signature1024};

    for i in 0..8u32 {
        let (ppk, psk) = pq::keypair();
        let (_, msg, ctx) = kat_inputs(i);
        let m = message_digest(&msg, &ctx).unwrap();
        let psig = pq::detached_sign(&m, &psk);
        let pk = PublicKey1024::from_bytes(ppk.as_bytes().try_into().unwrap()).unwrap();
        let sig = Signature1024::from_bytes(psig.as_bytes().try_into().unwrap());
        verify_digest(&pk, &m, &sig).unwrap();
        common::model::check(10, ppk.as_bytes(), &m, psig.as_bytes(), 1280, 70_265_242).unwrap();
        let mut m2 = m;
        m2[0] ^= 1;
        assert_eq!(verify_digest(&pk, &m2, &sig), Err(Error::InvalidSignature));
    }
}
