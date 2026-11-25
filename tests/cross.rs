//! Cross-checks against code that shares nothing with the signing path under test.
//!
//! 1. Every known-answer signature verifies under PQClean's
//!    `falcon-padded-512` verifier (C, the implementation the Ycash node lines
//!    verify `OP_CHECKPQSIG` with), given the 64-byte digest as the message.
//!    Native targets only: the C code is not built for WebAssembly.
//! 2. Upstream's unedited fn-dsa-kgen and fn-dsa-sign 0.3.0, which use native
//!    floating point for signing on arm64 (NEON) and x86-64 (SSE2), produce
//!    the same keys and the same signatures as the vendored integer-only build
//!    when fed the same random stream. (Upstream's AVX2 paths are not built.)

mod common;
use common::{kat_inputs, KAT_COUNT};
use fn_dsa_comm::shake::SHAKE256;
use fn_dsa_comm::{CryptoRng, RngCore, RngError};
use yugen_falcon::{
    keygen_from_seed, message_digest, sign_deterministic, LABEL_KEYGEN, LABEL_SIGN_RNG,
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
fn upstream_unedited_build_gives_the_same_keys_and_signatures() {
    use fn_dsa_kgen::{KeyPairGenerator, KeyPairGenerator512};
    use fn_dsa_sign::{SigningKey, SigningKey512, DOMAIN_NONE, HASH_ID_ORIGINAL_FALCON};

    for i in 0..KAT_COUNT {
        let (seed, msg, ctx) = kat_inputs(i);
        let (sk, pk) = keygen_from_seed(&seed);
        let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();

        let mut usk = [0u8; 1281];
        let mut upk = [0u8; 897];
        let mut rng = Stream::new(&[LABEL_KEYGEN, &seed]);
        KeyPairGenerator512::default().keygen(9, &mut rng, &mut usk, &mut upk);
        assert_eq!(&usk, sk.as_bytes(), "signing key {}", i);
        assert_eq!(&upk, pk.as_bytes(), "public key {}", i);

        let m = message_digest(&msg, &ctx).unwrap();
        let mut rng = Stream::new(&[LABEL_SIGN_RNG, &usk, &m]);
        let mut usig = [0u8; 666];
        SigningKey512::decode(&usk).unwrap().sign(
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
fn pqclean_accepts_every_known_answer_signature() {
    use pqcrypto_falcon::falconpadded512 as pq;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey};

    assert_eq!(pq::public_key_bytes(), 897);
    assert_eq!(pq::signature_bytes(), 666);
    for i in 0..KAT_COUNT {
        let (seed, msg, ctx) = kat_inputs(i);
        let (sk, pk) = keygen_from_seed(&seed);
        let sig = sign_deterministic(&sk, &msg, &ctx).unwrap();
        let m = message_digest(&msg, &ctx).unwrap();

        let ppk = pq::PublicKey::from_bytes(pk.as_bytes()).unwrap();
        let psig = pq::DetachedSignature::from_bytes(sig.as_bytes()).unwrap();
        pq::verify_detached_signature(&psig, &m, &ppk).expect("PQClean accepts");

        // PQClean refuses the same signature on another digest, and a
        // signature with one bit changed.
        let mut m2 = m;
        m2[i as usize % 64] ^= 0x80;
        assert!(pq::verify_detached_signature(&psig, &m2, &ppk).is_err());
        let mut b = *sig.as_bytes();
        b[1 + (i as usize % 40)] ^= 1;
        let psig2 = pq::DetachedSignature::from_bytes(&b).unwrap();
        assert!(pq::verify_detached_signature(&psig2, &m, &ppk).is_err());
    }
}

/// The reverse direction: a signature made by PQClean's own signer (its own
/// key generation, its own sampler, the operating system's randomness)
/// verifies under this crate's verifier.
#[cfg(not(target_family = "wasm"))]
#[test]
fn this_verifier_accepts_pqclean_signatures() {
    use pqcrypto_falcon::falconpadded512 as pq;
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
    use yugen_falcon::{verify_digest, Error, Signature};

    for i in 0..8u32 {
        let (ppk, psk) = pq::keypair();
        let (_, msg, ctx) = kat_inputs(i);
        let m = message_digest(&msg, &ctx).unwrap();
        let psig = pq::detached_sign(&m, &psk);
        let pk = yugen_falcon::PublicKey::from_bytes(ppk.as_bytes().try_into().unwrap()).unwrap();
        let sig = Signature::from_bytes(psig.as_bytes().try_into().unwrap());
        verify_digest(&pk, &m, &sig).unwrap();
        let mut m2 = m;
        m2[0] ^= 1;
        assert_eq!(verify_digest(&pk, &m2, &sig), Err(Error::InvalidSignature));
    }
}
