//! Falcon-512 and Falcon-1024 for Yugen: one key generation, one signer, one
//! verifier per parameter set, the same bytes on every platform.
//!
//! A Yugen note is bound to a Falcon-512 public key that the wallet rebuilds from
//! its seed on restore. This crate fixes that rebuild: [`keygen_from_seed`] is a
//! pure function of 32 bytes, computed with integer arithmetic only, and
//! [`sign_deterministic`] is a pure function of the signing key, the message and
//! the context, computed with integer-emulated IEEE-754. `docs/determinism.md`
//! gives the argument and the evidence.
//!
//! # The scheme (version 1)
//!
//! The signature scheme is round-3 Falcon-512 in its padded encoding, the one
//! the Ycash node lines verify for `OP_CHECKPQSIG` (PQClean
//! `falcon-padded-512`). Encodings:
//!
//! | Object | Length | Layout |
//! |---|---|---|
//! | public key | 897 | `0x09`, then 512 coefficients of `h`, 14 bits each |
//! | signing key | 1281 | `0x59`, then `f`, `g` (6 bits per coefficient), `F` (8 bits) |
//! | signature | 666 | `0x39`, 40-byte nonce, compressed `s2`, zero padding |
//!
//! Three SHAKE256 calls carry the Yugen personalization. Every label is 16
//! bytes of ASCII.
//!
//! ```text
//! keygen seed  ks = SHAKE256("YugenFalconKeyV1" || seed)[0..32]
//!              (ks seeds the pinned key generation's SHAKE256 generator)
//!
//! digest       m  = SHAKE256("YugenFalconSigV1" || len(context) || context || msg)[0..64]
//!              (len(context) is one byte; context is at most 255 bytes)
//!
//! signing      R  = SHAKE256("YugenFalconRngV1" || signing key (1281 bytes) || m)
//!              (R is read as a stream: first the 40-byte nonce, then one
//!               56-byte sampler seed per signing attempt)
//! ```
//!
//! The Falcon message is the 64-byte digest `m`: hash-to-point absorbs
//! `nonce || m`, 104 bytes, one SHAKE256 block. A standard Falcon-512 verifier
//! accepts the signature when given `m` as the message.
//!
//! # `no_std`
//!
//! The crate is `no_std` and does not allocate. With `default-features = false`
//! it is the verifier alone.

#![no_std]
#![forbid(unsafe_code)]

use fn_dsa_comm::shake::SHAKE256;
use fn_dsa_vrfy::{VerifyingKey, VerifyingKey1024, VerifyingKey512};

/// Length of an encoded public key (Falcon-512).
pub const PUBLIC_KEY_LEN: usize = 897;
/// Length of an encoded signing key (Falcon-512).
pub const SECRET_KEY_LEN: usize = 1281;
/// Length of a signature, padded encoding, fixed (Falcon-512).
pub const SIGNATURE_LEN: usize = 666;
/// Length of the key generation seed.
pub const SEED_LEN: usize = 32;
/// Length of the nonce inside a signature (bytes 1 to 40).
pub const NONCE_LEN: usize = 40;
/// Length of the message digest that Falcon signs.
pub const DIGEST_LEN: usize = 64;
/// Longest context accepted.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Version of the derivations in this crate. A change to any label, to the
/// pinned key generation or to the pinned sampler is a new version, with new
/// labels, and never reuses this number.
pub const SCHEME_VERSION: u8 = 1;

/// Personalization of the key generation seed (Falcon-512).
pub const LABEL_KEYGEN: &[u8; 16] = b"YugenFalconKeyV1";
/// Personalization of the signed digest (both parameter sets).
pub const LABEL_DIGEST: &[u8; 16] = b"YugenFalconSigV1";
/// Personalization of the signing randomness (Falcon-512).
pub const LABEL_SIGN_RNG: &[u8; 16] = b"YugenFalconRngV1";
/// Personalization of the key generation seed (Falcon-1024).
pub const LABEL_KEYGEN_1024: &[u8; 16] = b"YugenFn1024KeyV1";
/// Personalization of the signing randomness (Falcon-1024).
pub const LABEL_SIGN_RNG_1024: &[u8; 16] = b"YugenFn1024RngV1";

/// Round-3 Falcon message binding: hash-to-point absorbs `nonce || message`.
const ORIGINAL_FALCON: fn_dsa_comm::HashIdentifier<'static> =
    fn_dsa_comm::HASH_ID_ORIGINAL_FALCON;

/// Why an operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The context is longer than [`MAX_CONTEXT_LEN`].
    ContextTooLong,
    /// The bytes are not a valid public key of the parameter set.
    InvalidPublicKey,
    /// The bytes are not a valid signing key of the parameter set.
    InvalidSecretKey,
    /// The signature does not verify.
    InvalidSignature,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::ContextTooLong => "context longer than 255 bytes",
            Error::InvalidPublicKey => "invalid Falcon public key",
            Error::InvalidSecretKey => "invalid Falcon signing key",
            Error::InvalidSignature => "invalid Falcon signature",
        })
    }
}

mod sealed {
    pub trait Sealed {}
}

/// A fixed-length byte array: the storage of keys and signatures.
pub trait ByteArray: AsRef<[u8]> + AsMut<[u8]> + Copy + Eq + 'static {
    /// The all-zero array.
    fn zeroed() -> Self;
}

impl<const L: usize> ByteArray for [u8; L] {
    fn zeroed() -> Self {
        [0u8; L]
    }
}

/// A Falcon parameter set: [`Falcon512`] or [`Falcon1024`]. Sealed.
///
/// Every constant is taken from, and checked at compile time against, the
/// pinned `fn-dsa-comm` 0.3.0 (`vrfy_key_size`, `sign_key_size`,
/// `signature_size`, `mq::SQBETA`).
pub trait ParameterSet: sealed::Sealed + Sized + 'static {
    /// "Falcon-512" or "Falcon-1024".
    const NAME: &'static str;
    /// `log2(n)`.
    const LOGN: u32;
    /// Degree `n`.
    const N: usize;
    /// Encoded public key length.
    const PUBLIC_KEY_LEN: usize;
    /// Encoded signing key length.
    const SECRET_KEY_LEN: usize;
    /// Padded signature length.
    const SIGNATURE_LEN: usize;
    /// Squared-norm bound: a signature is valid when `|(s1, s2)|^2 <= SQ_BETA`.
    const SQ_BETA: u32;
    /// Header bytes: `0x00 + logn`, `0x50 + logn`, `0x30 + logn`.
    const HEADER_PUBLIC_KEY: u8;
    const HEADER_SECRET_KEY: u8;
    const HEADER_SIGNATURE: u8;
    /// Personalization of the key generation seed.
    const LABEL_KEYGEN: &'static [u8; 16];
    /// Personalization of the signing randomness.
    const LABEL_SIGN_RNG: &'static [u8; 16];

    type PublicKeyBytes: ByteArray;
    type SecretKeyBytes: ByteArray;
    type SignatureBytes: ByteArray;

    #[doc(hidden)]
    fn decode_public_key(pk: &[u8]) -> bool;
    #[doc(hidden)]
    fn verify_raw(pk: &[u8], digest: &[u8; DIGEST_LEN], sig: &[u8]) -> Result<(), Error>;
}

/// Round-3 Falcon-512, padded encoding (PQClean `falcon-padded-512`): the
/// set the Ycash node lines verify for `OP_CHECKPQSIG`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Falcon512 {}

/// Round-3 Falcon-1024, padded encoding (PQClean `falcon-padded-1024`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Falcon1024 {}

impl sealed::Sealed for Falcon512 {}
impl sealed::Sealed for Falcon1024 {}

impl ParameterSet for Falcon512 {
    const NAME: &'static str = "Falcon-512";
    const LOGN: u32 = 9;
    const N: usize = 512;
    const PUBLIC_KEY_LEN: usize = PUBLIC_KEY_LEN;
    const SECRET_KEY_LEN: usize = SECRET_KEY_LEN;
    const SIGNATURE_LEN: usize = SIGNATURE_LEN;
    const SQ_BETA: u32 = 34_034_726;
    const HEADER_PUBLIC_KEY: u8 = 0x09;
    const HEADER_SECRET_KEY: u8 = 0x59;
    const HEADER_SIGNATURE: u8 = 0x39;
    const LABEL_KEYGEN: &'static [u8; 16] = LABEL_KEYGEN;
    const LABEL_SIGN_RNG: &'static [u8; 16] = LABEL_SIGN_RNG;
    type PublicKeyBytes = [u8; PUBLIC_KEY_LEN];
    type SecretKeyBytes = [u8; SECRET_KEY_LEN];
    type SignatureBytes = [u8; SIGNATURE_LEN];

    fn decode_public_key(pk: &[u8]) -> bool {
        VerifyingKey512::decode(pk).is_some()
    }
    fn verify_raw(pk: &[u8], digest: &[u8; DIGEST_LEN], sig: &[u8]) -> Result<(), Error> {
        let vk = VerifyingKey512::decode(pk).ok_or(Error::InvalidPublicKey)?;
        if vk.verify(sig, &fn_dsa_comm::DOMAIN_NONE, &ORIGINAL_FALCON, digest) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

impl ParameterSet for Falcon1024 {
    const NAME: &'static str = "Falcon-1024";
    const LOGN: u32 = 10;
    const N: usize = 1024;
    const PUBLIC_KEY_LEN: usize = 1793;
    const SECRET_KEY_LEN: usize = 2305;
    const SIGNATURE_LEN: usize = 1280;
    const SQ_BETA: u32 = 70_265_242;
    const HEADER_PUBLIC_KEY: u8 = 0x0A;
    const HEADER_SECRET_KEY: u8 = 0x5A;
    const HEADER_SIGNATURE: u8 = 0x3A;
    const LABEL_KEYGEN: &'static [u8; 16] = LABEL_KEYGEN_1024;
    const LABEL_SIGN_RNG: &'static [u8; 16] = LABEL_SIGN_RNG_1024;
    type PublicKeyBytes = [u8; 1793];
    type SecretKeyBytes = [u8; 2305];
    type SignatureBytes = [u8; 1280];

    fn decode_public_key(pk: &[u8]) -> bool {
        VerifyingKey1024::decode(pk).is_some()
    }
    fn verify_raw(pk: &[u8], digest: &[u8; DIGEST_LEN], sig: &[u8]) -> Result<(), Error> {
        let vk = VerifyingKey1024::decode(pk).ok_or(Error::InvalidPublicKey)?;
        if vk.verify(sig, &fn_dsa_comm::DOMAIN_NONE, &ORIGINAL_FALCON, digest) {
            Ok(())
        } else {
            Err(Error::InvalidSignature)
        }
    }
}

// Every constant above against the pinned fn-dsa-comm 0.3.0.
macro_rules! check_set {
    ($p:ty) => {
        const _: () = {
            use fn_dsa_comm::{sign_key_size, signature_size, vrfy_key_size};
            let l = <$p as ParameterSet>::LOGN;
            assert!(<$p as ParameterSet>::N == 1usize << l);
            assert!(<$p as ParameterSet>::PUBLIC_KEY_LEN == vrfy_key_size(l));
            assert!(<$p as ParameterSet>::SECRET_KEY_LEN == sign_key_size(l));
            assert!(<$p as ParameterSet>::SIGNATURE_LEN == signature_size(l));
            assert!(<$p as ParameterSet>::SQ_BETA == fn_dsa_comm::mq::SQBETA[l as usize]);
            assert!(<$p as ParameterSet>::HEADER_PUBLIC_KEY == l as u8);
            assert!(<$p as ParameterSet>::HEADER_SECRET_KEY == 0x50 + l as u8);
            assert!(<$p as ParameterSet>::HEADER_SIGNATURE == 0x30 + l as u8);
        };
    };
}
check_set!(Falcon512);
check_set!(Falcon1024);

/// A public key of parameter set `P`.
pub struct PublicKeyOf<P: ParameterSet>(P::PublicKeyBytes);
/// A signature of parameter set `P`, padded encoding.
pub struct SignatureOf<P: ParameterSet>(P::SignatureBytes);

/// A Falcon-512 public key, 897 bytes.
pub type PublicKey = PublicKeyOf<Falcon512>;
/// A Falcon-512 signature in the padded encoding, 666 bytes.
pub type Signature = SignatureOf<Falcon512>;
/// A Falcon-1024 public key, 1793 bytes.
pub type PublicKey1024 = PublicKeyOf<Falcon1024>;
/// A Falcon-1024 signature in the padded encoding, 1280 bytes.
pub type Signature1024 = SignatureOf<Falcon1024>;

impl<P: ParameterSet> Clone for PublicKeyOf<P> {
    fn clone(&self) -> Self {
        PublicKeyOf(self.0)
    }
}
impl<P: ParameterSet> PartialEq for PublicKeyOf<P> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<P: ParameterSet> Eq for PublicKeyOf<P> {}

impl<P: ParameterSet> PublicKeyOf<P> {
    /// Accepts exactly the canonical encoding: the header of the set and `n`
    /// coefficients below 12289.
    pub fn from_bytes(bytes: &P::PublicKeyBytes) -> Result<Self, Error> {
        if bytes.as_ref()[0] != P::HEADER_PUBLIC_KEY || !P::decode_public_key(bytes.as_ref()) {
            return Err(Error::InvalidPublicKey);
        }
        Ok(PublicKeyOf(*bytes))
    }

    pub fn as_bytes(&self) -> &P::PublicKeyBytes {
        &self.0
    }
}

impl<P: ParameterSet> core::fmt::Debug for PublicKeyOf<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PublicKey(..)")
    }
}

impl<P: ParameterSet> Clone for SignatureOf<P> {
    fn clone(&self) -> Self {
        SignatureOf(self.0)
    }
}
impl<P: ParameterSet> PartialEq for SignatureOf<P> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<P: ParameterSet> Eq for SignatureOf<P> {}

impl<P: ParameterSet> SignatureOf<P> {
    /// Wraps the bytes. Validity is decided by [`verify`].
    pub fn from_bytes(bytes: &P::SignatureBytes) -> Self {
        SignatureOf(*bytes)
    }

    pub fn as_bytes(&self) -> &P::SignatureBytes {
        &self.0
    }

    /// The 40-byte nonce.
    pub fn nonce(&self) -> &[u8] {
        &self.0.as_ref()[1..1 + NONCE_LEN]
    }
}

impl<P: ParameterSet> core::fmt::Debug for SignatureOf<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Signature(..)")
    }
}

/// The 64-byte digest that Falcon signs:
/// `SHAKE256("YugenFalconSigV1" || len(context) || context || msg)[0..64]`.
/// The same for both parameter sets.
///
/// A standard Falcon verifier of the set accepts a Yugen signature when this
/// digest is given to it as the message.
pub fn message_digest(msg: &[u8], context: &[u8]) -> Result<[u8; DIGEST_LEN], Error> {
    if context.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    let mut sh = SHAKE256::new();
    sh.inject(LABEL_DIGEST);
    sh.inject(&[context.len() as u8]);
    sh.inject(context);
    sh.inject(msg);
    sh.flip();
    let mut m = [0u8; DIGEST_LEN];
    sh.extract(&mut m);
    Ok(m)
}

/// Verifies `sig` on `msg` under `context`. Integer arithmetic only.
pub fn verify<P: ParameterSet>(
    pk: &PublicKeyOf<P>,
    msg: &[u8],
    context: &[u8],
    sig: &SignatureOf<P>,
) -> Result<(), Error> {
    let m = message_digest(msg, context)?;
    verify_digest(pk, &m, sig)
}

/// Verifies `sig` on a digest already computed with [`message_digest`].
pub fn verify_digest<P: ParameterSet>(
    pk: &PublicKeyOf<P>,
    digest: &[u8; DIGEST_LEN],
    sig: &SignatureOf<P>,
) -> Result<(), Error> {
    if sig.0.as_ref()[0] != P::HEADER_SIGNATURE {
        return Err(Error::InvalidSignature);
    }
    P::verify_raw(pk.0.as_ref(), digest, sig.0.as_ref())
}

#[cfg(feature = "sign")]
mod signing;
#[cfg(feature = "sign")]
pub use signing::{
    keygen_from_seed, keygen_from_seed_for, self_test, self_test_for, self_test_hashes,
    self_test_hashes_for, sign_deterministic, sign_digest_deterministic, SecretKey, SecretKey1024,
    SecretKeyOf, SigningSet,
};
