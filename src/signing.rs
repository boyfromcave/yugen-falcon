//! Key generation and deterministic signing.

use fn_dsa_comm::shake::SHAKE256;
use fn_dsa_comm::{CryptoRng, RngCore, RngError};
use yugen_fn_dsa_kgen::{KeyPairGenerator, KeyPairGenerator1024, KeyPairGenerator512};
use yugen_fn_dsa_sign::{SigningKey, SigningKey1024, SigningKey512};
use zeroize::Zeroize;

use crate::{
    message_digest, ByteArray, Error, Falcon1024, Falcon512, ParameterSet, PublicKeyOf,
    SignatureOf, DIGEST_LEN, ORIGINAL_FALCON, SEED_LEN,
};

/// A parameter set with key generation and signing. Sealed; implemented by
/// [`Falcon512`] and [`Falcon1024`].
pub trait SigningSet: ParameterSet {
    #[doc(hidden)]
    const SELF_TEST_PK_HASH: [u8; 32];
    #[doc(hidden)]
    const SELF_TEST_SIG_HASH: [u8; 32];
    #[doc(hidden)]
    fn keygen_raw<R: CryptoRng + RngCore>(rng: &mut R, sk: &mut [u8], pk: &mut [u8]);
    #[doc(hidden)]
    fn decode_secret_key(sk: &[u8]) -> bool;
    #[doc(hidden)]
    fn secret_to_public(sk: &[u8], pk: &mut [u8]) -> Result<(), Error>;
    #[doc(hidden)]
    fn sign_raw<R: CryptoRng + RngCore>(
        sk: &[u8],
        rng: &mut R,
        digest: &[u8; DIGEST_LEN],
        sig: &mut [u8],
    ) -> Result<(), Error>;
}

macro_rules! signing_set {
    ($set:ty, $kg:ty, $sk:ty, $pkh:expr, $sigh:expr) => {
        impl SigningSet for $set {
            const SELF_TEST_PK_HASH: [u8; 32] = $pkh;
            const SELF_TEST_SIG_HASH: [u8; 32] = $sigh;
            fn keygen_raw<R: CryptoRng + RngCore>(rng: &mut R, sk: &mut [u8], pk: &mut [u8]) {
                let mut kg = <$kg>::default();
                kg.keygen(<$set as ParameterSet>::LOGN, rng, sk, pk);
            }
            fn decode_secret_key(sk: &[u8]) -> bool {
                <$sk>::decode(sk).is_some()
            }
            fn secret_to_public(sk: &[u8], pk: &mut [u8]) -> Result<(), Error> {
                let k = <$sk>::decode(sk).ok_or(Error::InvalidSecretKey)?;
                k.to_verifying_key(pk);
                Ok(())
            }
            fn sign_raw<R: CryptoRng + RngCore>(
                sk: &[u8],
                rng: &mut R,
                digest: &[u8; DIGEST_LEN],
                sig: &mut [u8],
            ) -> Result<(), Error> {
                let mut key = <$sk>::decode(sk).ok_or(Error::InvalidSecretKey)?;
                key.sign(rng, &fn_dsa_comm::DOMAIN_NONE, &ORIGINAL_FALCON, digest, sig);
                Ok(())
            }
        }
    };
}

signing_set!(
    Falcon512,
    KeyPairGenerator512,
    SigningKey512,
    [
        0xc7, 0xf9, 0xfc, 0x72, 0x59, 0xbb, 0x46, 0x1f,
        0x8b, 0xfe, 0x4a, 0xd8, 0x06, 0x24, 0xf4, 0x33,
        0x1c, 0x73, 0x22, 0x3a, 0x4b, 0x13, 0xba, 0x2d,
        0xf5, 0xbb, 0xe0, 0xba, 0xaa, 0x1b, 0xf6, 0x7c,
    ],
    [
        0xbd, 0x00, 0x56, 0x6a, 0x9f, 0xe5, 0x7c, 0x16,
        0x3f, 0x27, 0x57, 0xca, 0x1b, 0xf2, 0x08, 0x89,
        0x01, 0x66, 0xa9, 0x65, 0xf2, 0xf3, 0x58, 0x9d,
        0x84, 0x99, 0x81, 0xf0, 0xab, 0x7b, 0x73, 0xbe,
    ]
);

signing_set!(
    Falcon1024,
    KeyPairGenerator1024,
    SigningKey1024,
    [
        0x6a, 0xef, 0x63, 0x70, 0x73, 0x77, 0x51, 0x9f,
        0x72, 0x08, 0x90, 0x21, 0x90, 0x3f, 0xac, 0x1d,
        0x35, 0xb5, 0x3f, 0x84, 0x1a, 0x9e, 0xc3, 0xa9,
        0xc6, 0xd0, 0xe3, 0x40, 0xb7, 0xb8, 0x2f, 0x2a,
    ],
    [
        0x24, 0xe8, 0x69, 0xc9, 0x41, 0xc0, 0x4a, 0xff,
        0xbb, 0x3c, 0x92, 0xf1, 0x7d, 0xf5, 0x51, 0xd1,
        0x3f, 0x32, 0x13, 0x74, 0xb2, 0x48, 0x85, 0xe8,
        0x4f, 0x06, 0x0b, 0xc5, 0x18, 0x4e, 0x4d, 0x12,
    ]
);

/// A signing key of parameter set `P`. Zeroized on drop.
pub struct SecretKeyOf<P: SigningSet>(P::SecretKeyBytes);

/// A Falcon-512 signing key, 1281 bytes.
pub type SecretKey = SecretKeyOf<Falcon512>;
/// A Falcon-1024 signing key, 2305 bytes.
pub type SecretKey1024 = SecretKeyOf<Falcon1024>;

impl<P: SigningSet> SecretKeyOf<P> {
    /// Accepts a well-formed signing key: the header of the set and an
    /// `(f, g, F)` for which the matching `G` exists and is small.
    pub fn from_bytes(bytes: &P::SecretKeyBytes) -> Result<Self, Error> {
        if bytes.as_ref()[0] != P::HEADER_SECRET_KEY || !P::decode_secret_key(bytes.as_ref()) {
            return Err(Error::InvalidSecretKey);
        }
        Ok(SecretKeyOf(*bytes))
    }

    pub fn as_bytes(&self) -> &P::SecretKeyBytes {
        &self.0
    }

    /// Recomputes the public key from the signing key.
    pub fn public_key(&self) -> Result<PublicKeyOf<P>, Error> {
        let mut pk = P::PublicKeyBytes::zeroed();
        P::secret_to_public(self.0.as_ref(), pk.as_mut())?;
        Ok(PublicKeyOf(pk))
    }
}

impl<P: SigningSet> Drop for SecretKeyOf<P> {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

impl<P: SigningSet> core::fmt::Debug for SecretKeyOf<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(..)")
    }
}

/// A SHAKE256 output stream presented as the random source the pinned key
/// generation and signer read from. Everything they draw comes from here.
struct ShakeStream(SHAKE256);

impl ShakeStream {
    fn new(parts: &[&[u8]]) -> Self {
        let mut sh = SHAKE256::new();
        for p in parts {
            sh.inject(p);
        }
        sh.flip();
        ShakeStream(sh)
    }
}

impl RngCore for ShakeStream {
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

impl CryptoRng for ShakeStream {}

impl Drop for ShakeStream {
    fn drop(&mut self) {
        self.0.reset();
    }
}

/// Derives the Falcon-512 key pair of `seed`.
///
/// `ks = SHAKE256("YugenFalconKeyV1" || seed)[0..32]` seeds the pinned key
/// generation (fn-dsa-kgen 0.3.0: SHAKE256 generator, fixed-point NTRU solver,
/// no floating point). The result is a function of `seed` alone.
pub fn keygen_from_seed(seed: &[u8; SEED_LEN]) -> (SecretKeyOf<Falcon512>, PublicKeyOf<Falcon512>) {
    keygen_from_seed_for::<Falcon512>(seed)
}

/// Derives the key pair of `seed` in parameter set `P`:
/// `SHAKE256(P::LABEL_KEYGEN || seed)` is the random stream of the pinned key
/// generation at degree `P::N`. The result is a function of `seed` alone.
pub fn keygen_from_seed_for<P: SigningSet>(seed: &[u8; SEED_LEN]) -> (SecretKeyOf<P>, PublicKeyOf<P>) {
    let mut rng = ShakeStream::new(&[P::LABEL_KEYGEN, seed]);
    let mut sk = P::SecretKeyBytes::zeroed();
    let mut pk = P::PublicKeyBytes::zeroed();
    P::keygen_raw(&mut rng, sk.as_mut(), pk.as_mut());
    let out = (SecretKeyOf(sk), PublicKeyOf(pk));
    sk.as_mut().zeroize();
    out
}

/// Signs `msg` under `context`. The signature is a function of the signing
/// key, the message and the context alone.
///
/// The Falcon message is `m = message_digest(msg, context)`. The nonce and the
/// sampler seeds are read from
/// `SHAKE256(P::LABEL_SIGN_RNG || signing key || m)`: 40 bytes of nonce, then
/// 56 bytes of sampler seed per attempt. The sampler is the pinned one
/// (fn-dsa-sign 0.3.0 over integer-emulated IEEE-754).
pub fn sign_deterministic<P: SigningSet>(
    sk: &SecretKeyOf<P>,
    msg: &[u8],
    context: &[u8],
) -> Result<SignatureOf<P>, Error> {
    let m = message_digest(msg, context)?;
    sign_digest_deterministic(sk, &m)
}

/// Signs a digest already computed with [`message_digest`].
pub fn sign_digest_deterministic<P: SigningSet>(
    sk: &SecretKeyOf<P>,
    digest: &[u8; DIGEST_LEN],
) -> Result<SignatureOf<P>, Error> {
    let mut rng = ShakeStream::new(&[P::LABEL_SIGN_RNG, sk.0.as_ref(), digest]);
    let mut sig = P::SignatureBytes::zeroed();
    P::sign_raw(sk.0.as_ref(), &mut rng, digest, sig.as_mut())?;
    Ok(SignatureOf(sig))
}

const SELF_TEST_SEED: [u8; SEED_LEN] = *b"yugen-falcon self-test seed v1..";
const SELF_TEST_MSG: &[u8] = b"yugen-falcon self-test message";
const SELF_TEST_CONTEXT: &[u8] = b"yugen-falcon self-test";

fn h256(data: &[u8]) -> [u8; 32] {
    let mut sh = SHAKE256::new();
    sh.inject(data);
    sh.flip();
    let mut out = [0u8; 32];
    sh.extract(&mut out);
    out
}

/// SHAKE256 (32-byte output) of the Falcon-512 self-test public key and
/// signature, as this build computes them.
pub fn self_test_hashes() -> ([u8; 32], [u8; 32]) {
    self_test_hashes_for::<Falcon512>()
}

/// [`self_test_hashes`] for parameter set `P`.
pub fn self_test_hashes_for<P: SigningSet>() -> ([u8; 32], [u8; 32]) {
    let (sk, pk) = keygen_from_seed_for::<P>(&SELF_TEST_SEED);
    let sig = sign_digest_deterministic(
        &sk,
        &message_digest(SELF_TEST_MSG, SELF_TEST_CONTEXT).expect("short context"),
    )
    .expect("generated key");
    (h256(pk.0.as_ref()), h256(sig.0.as_ref()))
}

/// Derives one fixed Falcon-512 key and signs one fixed message, and compares
/// both with the values recorded in this source file.
///
/// A wallet calls this once at start and refuses to derive keys or sign when it
/// returns `false`: a build that computes anything else here would regenerate
/// other keys from the same seed, or sign the same nonce with another sampler
/// output (docs/determinism.md, "Why one sampler").
pub fn self_test() -> bool {
    self_test_for::<Falcon512>()
}

/// [`self_test`] for parameter set `P`. A wallet that uses Falcon-1024 calls
/// `self_test_for::<Falcon1024>()`.
pub fn self_test_for<P: SigningSet>() -> bool {
    self_test_hashes_for::<P>() == (P::SELF_TEST_PK_HASH, P::SELF_TEST_SIG_HASH)
}
