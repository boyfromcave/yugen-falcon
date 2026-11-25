# yugen-falcon: determinism

Step 0.2 of the Yugen plan. A Yugen note is bound to a Falcon-512 public key that the wallet
rebuilds from its seed on restore (plan §4, "The Falcon key"). This document states where a
build could produce other bytes, how each place is closed, how signing is made deterministic
and why that is safe, and what was run to show it.

## 1. What is built

| Function | Definition |
|---|---|
| `keygen_from_seed(seed[32]) -> (sk, pk)` | `ks = SHAKE256("YugenFalconKeyV1" ‖ seed)[0..32]`; `ks` seeds the pinned key generation |
| `message_digest(msg, context) -> m[64]` | `m = SHAKE256("YugenFalconSigV1" ‖ len(context) ‖ context ‖ msg)[0..64]`, `len` one byte, context at most 255 bytes |
| `sign_deterministic(sk, msg, context) -> sig` | Falcon-512 signature on `m`; all randomness from `R = SHAKE256("YugenFalconRngV1" ‖ sk ‖ m)` |
| `verify(pk, msg, context, sig)` | round-3 Falcon-512 verification of `sig` on `m` |
| `self_test() -> bool` | one fixed key and signature compared with constants in the source |

**Scheme.** Round-3 Falcon-512, padded encoding: the scheme the Ycash node lines verify for
`OP_CHECKPQSIG` (PQClean `falcon-padded-512`, `src/crypto/pq/falcon/` in ycash-dd and ycash6,
`crates/kogany-pq/csrc/falcon` in kogany). Hash-to-point is SHAKE256 over `nonce ‖ m`
(40 + 64 = 104 bytes, one SHAKE256 block), 16-bit big-endian draws, rejection at 61445.

**Encodings the specification consumes.**

| Object | Bytes | Layout |
|---|---|---|
| public key | 897 | `0x09`, then `h`: 512 coefficients, 14 bits each, big-endian bit order |
| signing key | 1281 | `0x59`, then `f` and `g` at 6 bits per coefficient, `F` at 8 bits |
| signature | 666 | `0x39`, 40-byte nonce, compressed `s2`, zero padding to the fixed length |
| seed | 32 | output of the wallet's hardened derivation path for the Falcon key (specification, step 0.1) |
| digest `m` | 64 | the message a standard Falcon-512 verifier is given |

**Implementation.** Thomas Pornin's `fn-dsa` crates, version 0.3.0 (Unlicense), the last
release that still offers the round-3 message binding (`HASH_ID_ORIGINAL_FALCON`). Version
0.4.0 follows the unpublished FIPS 206 draft (message representative with the hashed public
key, little-endian hash-to-point draws, a larger signing key): its signatures do not verify
under the node lines' verifier, so it is not used.

| Crate | Use | Pin (crates.io SHA-256) |
|---|---|---|
| `fn-dsa-comm` 0.3.0 | SHAKE256, codecs, arithmetic mod 12289 | `28104bba227c79bff8ffe34dff7c5a5631fd790dfd4d4f0a84b01952ef7c6f46`, `Cargo.lock` |
| `fn-dsa-vrfy` 0.3.0 | verification | `bc96b904b213160c8804cc2642ccd15cb968318a64648fc5ca3edab9153cda2b`, `Cargo.lock` |
| `fn-dsa-kgen` 0.3.0 | key generation, vendored as `vendor/yugen-fn-dsa-kgen` | `b8a04fe82799cc1550d32778b415648d1962a7b4b4860ff5f2e6ca32494fc9aa`, `scripts/vendor.sh` |
| `fn-dsa-sign` 0.3.0 | signing, vendored as `vendor/yugen-fn-dsa-sign` | `4ffb7d9c94e56de7e64019849b3b6110b1495690da2e9e1decef8f1744b3bab4`, `scripts/vendor.sh` |

No lattice code is written here. `src/` holds the three SHAKE256 derivations, the byte types
and the calls into the pinned crates.

## 2. Where other bytes could come from, and how each place is closed

Read from the 0.3.0 sources, not assumed.

| # | Place | Upstream 0.3.0 | Closed by |
|---|---|---|---|
| 1 | Key generation arithmetic (NTRU solver, orthogonalized-norm check) | Integer only: 31-bit limbs (`zint31.rs`, `mp31.rs`) and a 32.32 fixed-point type `FXR(u64)` (`fxp.rs`). No `f64` anywhere outside the AVX2 files | Nothing to close. Test `number_types_are_integers` fails if a float type appears in these files |
| 2 | Signing arithmetic (FFT of the basis, Gram matrix, fast Fourier sampling, the Gaussian sampler's exponential, rounding) | `flr.rs` picks **native `f64`** (`flr_native.rs`, plus NEON and SSE2 intrinsics in `poly.rs`) on x86-64, arm64, arm64ec and riscv64, and integer-emulated IEEE-754 (`flr_emu.rs`, `FLR(u64)`) elsewhere. There is no feature that selects the emulation | `scripts/vendor.sh` turns every such predicate into the constant-false `any()` in `flr.rs`, `poly.rs` and `sampler.rs` and deletes `flr_native.rs`. The type every target compiles is `flr_emu.rs`. Test `no_live_predicate_selects_…` fails if a predicate comes back |
| 3 | AVX2 code, chosen at run time by CPU detection, in key generation, signing and verification | Present on x86 and x86-64 unless the `no_avx2` feature is set | Vendored crates: predicate made constant false, `*_avx2.rs` deleted. `fn-dsa-comm` and `fn-dsa-vrfy`: built with `no_avx2`, a feature no other crate in a build can switch off |
| 4 | The `shake256x4` cargo feature, which swaps the generator inside key generation and the sampler: **other keys and other signatures from the same seed** | Off by default; cargo's feature unification lets any crate in the build switch it on | Vendored crates: predicate made constant false and the packages renamed, so no other crate's feature choice reaches them |
| 5 | Integer code with two branches by word size (64×64→128 multiply or 32-bit pieces in `fxp.rs` and `flr_emu.rs`; a 64-bit shift and a leading-zero count in `sampler.rs` and `flr_emu.rs`; limb helpers in `zint31.rs`) | Both branches compute the same integers | `fxp.rs` (key generation) is fixed to the 32-bit multiplication on every target (section 4). The others are left as upstream wrote them; the known-answer vectors pass on wasm32 (32-bit branches) and on arm64 and x86-64 (64-bit branches) |
| 6 | Compiler: optimization level, overflow checks | No effect on integer results | Known answers pass at `opt-level` 0 (overflow checks on), 2 and 3 |
| 7 | Verification | Integer NTT mod 12289 | Nothing to close |
| 8 | A later release of any of the four crates | — | Exact `=0.3.0` requirements, `Cargo.lock` checksums, vendored sources rebuilt from checksummed archives |

**The vendored crates.** `scripts/vendor.sh` downloads the two archives, checks the SHA-256,
applies these text substitutions and nothing else, and writes a manifest with no features:

- `not(feature = "no_avx2")` → `any()`; `feature = "shake256x4"` → `any()` (both crates);
- in `yugen-fn-dsa-sign` `flr.rs`, `poly.rs`, `sampler.rs`: `target_arch = "x86_64" | "aarch64" |
  "arm64ec" | "riscv64"` → `any()` and `target_feature = "sse2"` → `any()`;
- in `yugen-fn-dsa-kgen` `fxp.rs`: the same four `target_arch` predicates → `any()`;
- `flr_native.rs` and every `*_avx2.rs` deleted.

Running the script again and `git diff --exit-code vendor/` shows the committed tree is exactly
that. Upstream's own unit tests, which include its key generation and signing reference
vectors, pass on the edited crates (`cargo test -p yugen-fn-dsa-kgen -p yugen-fn-dsa-sign`).

## 3. Deterministic signing

**Derivation.** `R = SHAKE256("YugenFalconRngV1" ‖ sk ‖ m)` with `sk` the 1281-byte signing key
and `m` the 64-byte digest; both have fixed length, so the input needs no separators. The signer
reads `R` as a stream: 40 bytes are the nonce; then, per attempt, 56 bytes seed the sampler's
SHAKE256 generator. A second attempt happens only when the sampled vector is too long or does
not fit the padded encoding; it keeps the nonce and reads the next 56 bytes. The nonce is in the
signature, so a standard verifier needs nothing beyond `(pk, m, sig)`.

**Why the digest.** Falcon signs `m`, not `msg`. The Yugen personalization and the context are
hashed outside the signature, and what the in-proof verification gadget absorbs is always
`nonce ‖ m`, 104 bytes, one SHAKE256 block of fixed shape, whatever the context. `m` is a
function of public data (the transfer hash and a context string), so nodes compute it and the
proof takes it as public input. 64 bytes give 256-bit collision resistance.

**Why one sampler.** <a id="why-one-sampler"></a>A Falcon signature is a short preimage of the
point `c = HashToPoint(nonce ‖ m)`. Two *different* short preimages of the *same* `c` differ by
a short lattice vector, and such vectors reveal the secret basis; this is why randomized Falcon
draws a fresh nonce per signature. Deterministic signing fixes the nonce for `(sk, m)`, so it is
safe exactly when the whole computation from `R` to the signature is a function: the same
`(sk, m)` must always give the same bytes. A second sampler implementation, or the same
implementation with one differently rounded floating-point operation, signing the same `(sk, m)`
with the same nonce would publish a second preimage. So bit-reproducibility of signing is a
security requirement here, not a convenience. It is held by:

1. **One pinned sampler**: the vendored `yugen-fn-dsa-sign`, integer arithmetic only, the same
   source on every target, checksummed against upstream, no feature or CPU switch left in it.
2. **A versioned derivation.** The labels carry `V1`. Any change to the sampler, to its
   arithmetic, to the order in which `R` is read, or to the key generation is scheme version 2
   with labels ending `V2`. Then `R`, and so the nonce and `c`, are unrelated to version 1's for
   the same `(sk, m)`, which is the situation of ordinary randomized Falcon. Version numbers are
   never reused.
3. **Known-answer vectors as the gate.** 128 vectors fix the signature bytes. A build that does
   not reproduce them is not this scheme version and must not sign.
4. **`self_test()` at wallet start.** It derives one key and one signature and compares them
   with constants in the source; a wallet refuses to derive or sign when it fails. This catches
   a miscompiled or altered build on the device itself.

**Other signers of the same key.** The hazard is a second *deterministic* signer that reaches
the same nonce by another route. A signer that draws its nonce from fresh randomness is safe
beside this one. Requirement for the specification: a Yugen Falcon key is signed only by this
scheme version, or by a signer with a fresh random 40-byte nonce; the offline signing device of
plan §4 runs this crate at the same scheme version.

**Secrecy of `R`.** `R` is SHAKE256 keyed with the signing key, whose entropy exceeds 256 bits;
without the key, the nonce and sampler seeds are indistinguishable from random, which is the
randomized scheme's assumption.

**Faults.** Deterministic signing lets a fault during sampling (a glitch, a flipped bit in
memory) produce a second, valid-looking signature under the same nonce. For a phone or desktop
wallet this is outside the threat model. For a dedicated signing device the fix is to sign
twice and release only when both results are equal; the function is cheap enough for that.

## 4. Constant-time notes

From upstream's source comments and structure; no timing measurement was made here.

- **Signing.** The emulated `FLR` operations are written to be constant-time (the design of the
  Falcon reference's emulated mode). They assume 64×64→128 multiplication and 64-bit shifts take
  constant time on 64-bit targets; on other targets the 32-bit forms are used. The sampler's
  rejection loops and the signer's retry depend on rejected candidates only.
- **Key generation.** Upstream notes (`fxp.rs`, `set_mul`) that 64-bit multiplication is not
  strictly constant-time on some arm64 cores (Cortex-A53 and A55 finish sooner when both operands
  fit 32 bits), and accepts this for key generation because each run makes a new key, adding
  that the argument "does not hold if somebody is using this code to repeatedly regenerate the
  same key pair, deterministically, from a stored seed". Yugen regenerates the key from the seed
  on restore. Both fixes are taken (lead architect's decision):
  1. **The 32-bit multiplication on every target.** `scripts/vendor.sh` makes the predicate in
     `fxp.rs` constant false, so `FXR` multiplication is built from 32×32→64 products on arm64
     and x86-64 as it already was on wasm32. The 128 vectors, the full vectors and the
     `self_test()` constants were checked against the committed files before anything was
     regenerated, and are unchanged on arm64, x86-64 (Rosetta) and wasm32. Whether 32×32→64
     multiplication is constant-time on every arm64 core was not measured here; it is the form
     upstream uses where it does not trust the wide multiplication.
  2. **Wallets store the derived signing key** (encrypted, with the seed) and run key generation
     only on creation and restore. Acceptance, in the wallet: key generation is not called on
     unlock.
  The other 64-bit branches in key generation (`zint31.rs`: a leading-zero count and limb
  helpers) and the 64-bit multiplications inside the signer's emulated floats (`flr_emu.rs`) are
  as upstream wrote them.
- **WebAssembly.** No constant-time guarantee survives a JIT. The web build has the timing
  profile of its engine.
- **Verification** handles public data only.
- **Zeroization.** `SecretKey` is wiped on drop; upstream's key generation and signing contexts
  are `ZeroizeOnDrop`; the SHAKE256 stream is reset on drop. Copies the compiler leaves on the
  stack are not controlled.

## 5. Evidence

Machine: Apple silicon, macOS 26.0, rustc 1.99.1, Node 23.3.0. Run on 2026-11-18.

**Vectors.** `tests/vectors/kat-v1.txt`: 128 seeds, each with SHAKE256-256 of the public key, of
the signing key and of the signature; messages of 0, 1, 32 and 300 bytes and contexts of 0, 14
and 255 bytes. `tests/vectors/kat-v1-full.txt`: vectors 0 to 2 in full hex, with the digest.
`tests/vectors/kat-v1-transfer.txt`: 64 transfer signatures, context `YugenTransferV1` on a
32-byte transfer hash, each with its digest; the first four carry the public key and signature
in full, for the circuit of step 0.4. All three are compiled into the test binary (`include_str!`), so every target checks the same bytes.

| Target | How | Result |
|---|---|---|
| `aarch64-apple-darwin` | run natively; `opt-level` 0, 2 and release | all tests pass |
| `x86_64-apple-darwin` | **run** under Rosetta 2 (translated x86-64, not x86-64 hardware); `opt-level` 2 and release | all tests pass |
| `wasm32-wasip1` | **run** in Node 23.3.0 (V8) through `scripts/wasi-run.mjs`; `opt-level` 2 and release | all tests pass (the C cross-check and the source test are native-only) |
| `wasm32-unknown-unknown` | compiled only (library, with and without `sign`) | builds |
| `aarch64-apple-ios`, `aarch64-linux-android`, `x86_64-linux-android` | compiled only (library) | builds |

Tests, and what each shows:

| Test | Shows |
|---|---|
| `kat::known_answers`, `kat::full_vectors`, `kat::transfer_known_answers` | the same keys and signatures from the same seeds on every target run |
| `kat::signing_is_a_function_…`, `kat::verification_refuses_…`, `kat::encodings` | determinism; another message, context or key gives another nonce; altered message, context, key or signature bit is refused; lengths and headers |
| `kat::self_test_passes` | the constants in `self_test()` |
| `cross::pqclean_accepts_every_known_answer_signature` | all 128 signatures verify under PQClean `falcon-padded-512` (`pqcrypto-falcon` 0.4.1, C), given `m`; altered inputs are refused. arm64 and x86-64 |
| `cross::this_verifier_accepts_pqclean_signatures` | the reverse: PQClean's own keys and signatures verify here |
| `cross::upstream_unedited_build_gives_the_same_…` | upstream's unedited 0.3.0 crates, which sign with native `f64` on arm64 (NEON) and x86-64 (SSE2), give the same 128 keys and signatures as the integer-only build |
| `vendor_source::*` | the vendored file sets and predicates are as section 2 states |
| upstream unit tests of both vendored crates | upstream's reference vectors pass on the edited sources; arm64, x86-64 (Rosetta), wasm32-wasip1 |
| `scripts/node-verify.sh` (run by hand) | the three full vectors verify under `ycash_falcon512_verify` compiled from ycash6 (`c8f25b0ba`), ycash-dd (`00247d5c3`) and kogany (`2f247bd32`), and each altered digest is refused |
| `cargo clippy … -D clippy::float_arithmetic -D clippy::float_cmp` on the three library crates (run by hand) | no floating-point operator in compiled code (the lint does not see intrinsics; section 2 rows 2 and 3 cover those) |

Commands:

```
cargo test
cargo test --target x86_64-apple-darwin
CARGO_TARGET_WASM32_WASIP1_RUNNER="node --no-warnings $PWD/scripts/wasi-run.mjs" cargo test --target wasm32-wasip1
cargo test -p yugen-fn-dsa-kgen -p yugen-fn-dsa-sign
scripts/vendor.sh && git diff --exit-code vendor/
scripts/node-verify.sh <node>/src/crypto/pq/falcon
```

## 6. Not verified

- **x86-64 hardware.** The x86-64 run is Rosetta translation on arm64. The code under test is
  integer-only, so the risk is low; a run on an Intel or AMD machine is still owed.
- **Phones and browsers.** iOS and Android are compiled, not run. WebAssembly ran in V8 only,
  not in JavaScriptCore or SpiderMonkey. WebAssembly integer semantics are fully specified.
- **Big-endian targets.** None was built or run.
- **Timing.** No constant-time measurement or analysis tool was run (section 4).
- **Upstream review status.** No third-party audit of `fn-dsa` 0.3.0 is known to the author
  (from memory, not checked). Its README warns that its formats may change before FIPS 206;
  this crate pins the round-3 format and does not follow such a change.
- **Agreement of native and emulated floats** is shown on 128 vectors plus upstream's own, not
  proved. The shipped build never uses native floats, so this is supporting evidence only.
- **Upstream's AVX2 paths** were not compared with the integer build (they are not compiled).
- **Reference Falcon key generation vectors.** The key generation here is not the reference
  algorithm, so the NIST round-3 key pairs are not reproduced, by design. Interoperability is
  at the signature: any round-3 Falcon-512 verifier accepts `(pk, m, sig)`.
- **The in-proof gadget** (step 0.4) must reproduce hash-to-point and the norm bound of this
  scheme; the full vectors are its test input. Not part of this step.

## 7. For the specification (step 0.1)

- The Falcon key seed is 32 bytes from a hardened path used for nothing else; `keygen_from_seed`
  is the only consumer.
- The transfer signature is `sign_deterministic(sk, transfer_hash, "YugenTransferV1")` on the
  32-byte transfer hash (lead architect's decision); network and branch ID are already inside
  the transfer hash.
- A Yugen Falcon key is signed only by this scheme version, or by a signer that draws a fresh
  random 40-byte nonce (section 3).
- What a circuit checks to accept a signature: `docs/circuit-notes.md`.
- The wallet statement verifies round-3 Falcon-512 on `m = message_digest(transfer_hash,
  context)`, with `m` computed outside the proof.
- If FIPS 206 is published and Yugen adopts it, that is scheme version 2: new labels, new
  vectors, and a different in-proof hash-to-point. Keys do not carry over unless version 2 keeps
  this key generation.

## 8. Falcon-1024

Added 2026-11-19. The lead architect wants Yugen at NIST security categories 3 to 5. The
categories are defined by reference primitives (category 3: key search on a 192-bit block
cipher; 5: 256-bit), and a parameter set that meets a higher category counts for all lower ones
(NIST, "Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography
Standardization Process", December 2016, section 4.A.5, pp. 16 to 18). Falcon has two parameter
sets; the pinned code labels degree 512 "level I" and 1024 "level V" (`fn-dsa-sign` 0.3.0
`lib.rs` lines 29 to 30). So the spend authority moves to Falcon-1024 for any category from 2 up.

### 8.1 What is built

| Function | Definition |
|---|---|
| `keygen_from_seed_for::<Falcon1024>(seed[32])` | the pinned key generation at `logn = 10`, random stream `SHAKE256("YugenFn1024KeyV1" ‖ seed)` |
| `sign_deterministic(&SecretKey1024, msg, context)` | Falcon-1024 signature on `m = message_digest(msg, context)` (unchanged function); randomness `R = SHAKE256("YugenFn1024RngV1" ‖ sk ‖ m)`, read as for 512 (40-byte nonce, then 56 bytes per attempt) |
| `verify(&PublicKey1024, msg, context, &Signature1024)` | round-3 Falcon-1024 verification (`fn-dsa-vrfy` 0.3.0 `VerifyingKey1024`) |
| `self_test_for::<Falcon1024>()` | one fixed 1024 key and signature against constants in the source |

**Parameter-set type.** `ParameterSet` (sealed) is implemented by the marker types `Falcon512`
and `Falcon1024`; keys and signatures are `PublicKeyOf<P>`, `SecretKeyOf<P>`, `SignatureOf<P>`.
The unqualified names (`PublicKey`, `SecretKey`, `Signature`, `keygen_from_seed`, `self_test`,
`PUBLIC_KEY_LEN`, ...) are aliases for Falcon-512 and unchanged, and every Falcon-512 known
answer is byte-identical (the three vector files are untouched since `f0a04e5`). A key of one set
cannot be passed where the other is expected: the types differ.

**Labels.** Key generation and signing randomness have their own 1024 labels, so one seed under
the two sets gives unrelated keys and unrelated nonces (test `parameter_sets_are_separated`);
the digest `m` is the same function for both sets, so the statement's public input does not
depend on the set. The scheme version stays 1 and the labels end `V1`: Falcon-1024 is a second
parameter set of version 1, not a change of version 1's derivations. For the specification
(step 0.1): the Falcon-1024 key is `keygen_from_seed_for::<Falcon1024>(falcon_seed)` and
`sig_d` uses a new scheme byte (`0x02`, specification 5.1 and SPEC-11 already provide for it).
A wallet that holds both a 512 and a 1024 key should still derive their seeds under different
PRF identifiers; the labels make reuse safe, not recommended.

### 8.2 Parameters, and where each was read

Every constant is compared at compile time with the pinned `fn-dsa-comm` 0.3.0 functions
(`check_set!` in `src/lib.rs`), and the encoded lengths are checked at run time against PQClean
(`tests/cross1024.rs`).

| Parameter | Falcon-1024 | Sources that agree |
|---|---|---|
| `n`, `q` | 1024, 12289 | fn-dsa-comm; PQClean |
| public key | 1793 bytes, header `0x0A` | fn-dsa-comm `vrfy_key_size(10)`; PQClean `CRYPTO_PUBLICKEYBYTES`; draft-ietf-cose-falcon-05 Table 1 |
| signing key | 2305 bytes, header `0x5A`, `f`, `g` at 5 bits | fn-dsa-comm `sign_key_size(10)`; PQClean `CRYPTO_SECRETKEYBYTES`; draft-ietf-cose-falcon-05 Table 1 |
| signature (padded) | 1280 bytes, header `0x3A`, 40-byte nonce ("salt"), 1239-byte body | fn-dsa-comm `signature_size(10)`; PQClean `falcon-padded-1024` `CRYPTO_BYTES`; draft-ietf-cose-falcon-05 Table 1 (gives 1280 without saying padded or compressed) |
| `⌊β²⌋` | 70 265 242 | fn-dsa-comm `mq::SQBETA[10]`; PQClean `common.c` `l2bound[10]` |
| signing `σ` | `1/INV_SIGMA[10]` = 168.3886 (`INV_SIGMA[10]` = 0.0059386453095331150985) | fn-dsa-sign `sampler.rs`; PQClean `fpr_inv_sigma[10]` is one unit in the last place higher, which fn-dsa's comment explains (a precision loss in the reference's generation script); the same one-ulp difference exists at 512 |
| `σ_min` | `SIGMA_MIN[10]` = 1.2982803343442918540 | fn-dsa-sign `sampler.rs`; PQClean `fpr_sigma_min[10]`: bit-identical |
| sampler base table | `GAUSS0` (18 entries, `σ0` = 1.8205) | fn-dsa-sign `sampler.rs`; independent of `n` |
| key-generation Gaussian for `f`, `g` | `GTAB_10` (24 entries of 16 bits); its standard deviation is 2.86637 | fn-dsa-kgen `gauss.rs`. PQClean's 63-bit table `gauss_1024_12289` has 2.86602, matching its stated `1.17·sqrt(q/(2N))` = 2.86602; fn-dsa's 16-bit table is 0.012 % wider (at 512, `GTAB_9`: 4.05354 against 4.05316) |

### 8.3 Where other bytes could come from, at 1024

Section 2's table holds for 1024 unchanged: the vendored edits are textual and independent of
the degree, `KeyPairGenerator1024` and `SigningKey1024` are the same generic code instantiated
with larger arrays (`kgen_impl!`, `sign_key_impl!`), and no file has a degree-specific branch
outside the constant tables above. Section 3's argument (one pinned sampler, versioned labels,
known answers as the gate, the self-test at start) applies per parameter set; a wallet that
signs with Falcon-1024 calls `self_test_for::<Falcon1024>()` at start.

### 8.4 Evidence

Machine and toolchain as in section 5; run on 2026-11-19.

**Vectors.** `tests/vectors/kat-v1-1024.txt` (128: the seeds, messages and contexts of
`kat-v1.txt`, keys under the 1024 label), `kat-v1-1024-full.txt` (3 in full),
`kat-v1-1024-transfer.txt` (64 transfer signatures, the first four in full). Compiled in.

| Target | How | Result |
|---|---|---|
| `aarch64-apple-darwin` | native; `opt-level` 0 (`kat`, `kat1024`), 2 (all), release (all) | all tests pass |
| `x86_64-apple-darwin` | run under Rosetta 2 (binary checked to be x86-64 Mach-O); `opt-level` 2 | all tests pass |
| `wasm32-wasip1` | run in Node 23.3.0 through `scripts/wasi-run.mjs`; `opt-level` 2 | all tests pass (native-only tests excluded as for 512) |

| Test | Shows |
|---|---|
| `kat1024::known_answers`, `full_vectors`, `transfer_known_answers` | the same 1024 keys and signatures on every target run |
| `kat1024::encodings_and_constants`, `signing_is_a_function_…`, `verification_refuses_…`, `malformed_signatures_are_refused`, `parameter_sets_are_separated` | lengths, headers, round trips, an `h_i = q` refused, determinism, every bit of header and nonce and a sample of the body refused, padding bits, negative zero and truncation refused by the verifier and by the independent model, set separation |
| `kat1024::model_accepts_every_vector_…` | every vector accepted by `tests/common/model.rs`, written from `docs/circuit-notes.md` (bit-level decoding, hash-to-point with a draw counter, schoolbook product, exact norm), with norm below `β²` |
| `cross1024::pqclean_accepts_every_1024_known_answer_signature` | all 128 signatures verify under PQClean `falcon-padded-1024` (C), given `m`; altered digest and nonce refused (arm64, x86-64) |
| `cross1024::this_verifier_accepts_pqclean_1024_signatures` | PQClean's own 1024 keys and signatures verify here and under the model |
| `cross1024::upstream_unedited_build_gives_the_same_1024_…` | the unedited 0.3.0 crates (native `f64` with NEON or SSE2 on the native targets) give the same 128 keys and signatures |
| upstream unit tests of the vendored crates | include upstream's degree-1024 key-generation and signing reference vectors; pass |

**Independent verifier.** PQClean `falcon-padded-1024` is the independent Falcon-1024 verifier
used. The Ycash node lines verify Falcon-512 only, so `scripts/node-verify.sh` has no 1024
counterpart; no other Falcon-1024 verifier is available locally.

### 8.5 Signing behaviour, measured

`examples/stats.rs` signs transfer hashes with keys `SHAKE256("yugen-falcon-stats-seed" ‖ i)` and
counts attempts by re-running the vendored signer over a counting copy of the same stream (the
result is asserted equal to `sign_deterministic`'s). Results in `measurements/`.

| Set | Sample | Attempts 1 / 2 / 3+ | Retry rate | Hash-to-point draws, mean / max | `|s|²`, mean / max, as a share of `β²` | Compressed `s2` bits, mean / max / capacity |
|---|---|---|---|---|---|---|
| Falcon-512 | 8 192 (64 keys × 128) | 8 192 / 0 / 0 | 0 (below about 3.7·10⁻⁴ at 95 %) | 546.0 / 569 | 0.827 / 0.972 | 4 909 / 4 976 / 5 000 |
| Falcon-1024 | 32 768 (256 keys × 128) | 32 739 / 29 / 0 | 8.9·10⁻⁴ (95 % interval about 5.9·10⁻⁴ to 1.3·10⁻³, Poisson) | 1 092.2 / 1 128 | 0.826 / 0.935 | 9 834 / 9 912 / 9 912 |

The 1024 sample includes the first 8 192 (`measurements/stats-1024.txt`: 6 retries). No
signature needed more than two attempts. The retry counter is therefore almost always 1, and the
running time of signing is one attempt in all but about one signature in 1 100 at 1024.

**Rejection behaviour.** The signer retries when `|(s1, s2)|² > β²` or when `s2` does not fit
the padded body; the nonce, and so `c`, is kept, and the next 56 bytes of `R` seed the next
attempt (`fn-dsa-sign` 0.3.0 `sign_inner`, round-3 mode). No rejected candidate is ever output.
At 1024 the measured norms stay far below the bound (largest observed 0.935 of `β²`), while the
compressed `s2` reached all 9912 available bits, so the retries observed come from the
fixed 1280-byte length, not from the norm (an inference from these two observations; the signer
does not report the reason). The retry rate is a property of padded Falcon-1024, not of this
crate: the upstream build gives the same signatures.

### 8.6 Sizes, time and memory for a wallet

Release build, `aarch64-apple-darwin`, this machine (Apple silicon, 10 cores, shared), run at
`nice 10` with the 1-minute load at 7.44 (5- and 15-minute: 20.05, 34.65), 100 runs each,
`examples/bench.rs`, output in `measurements/timing.txt`. Memory: one operation per process
under `/usr/bin/time -l`, `measurements/memory.txt` (taken at a load above 8; memory does not
depend on load). The working-state sizes are `size_of` of the vendored types; they live on the
stack, nothing is allocated.

| | Falcon-512 | Falcon-1024 |
|---|---|---|
| public key / signing key / signature | 897 / 1281 / 666 bytes | 1793 / 2305 / 1280 bytes |
| key generation, median (mean, max) | 2.7 ms (2.9, 6.2) | 10.8 ms (12.5, 39.3) |
| signing, median (includes decoding the key and building the basis) | 1.04 ms | 2.25 ms |
| verification, median | 0.016 ms | 0.032 ms |
| working state: key generator / signer / verifier | 26 624 / 59 336 / 1 092 bytes | 53 248 / 118 600 / 2 116 bytes |
| peak memory footprint of the whole process (keygen run / sign run) | 0.97 / 1.13 MB | 0.98 / 1.33 MB |

For a wallet: everything fits in a phone's default thread stack except where a platform gives
threads less than about 256 KB (some WebAssembly hosts and secondary threads); sign on a thread
with at least 512 KB of stack. Phones and browsers were not timed.

### 8.7 To be verified against the Falcon specification

The round-3 specification and the FN-DSA (FIPS 206) draft are not in the reference folder. Every
value above agrees between fn-dsa 0.3.0 and PQClean (two independent codes) and, for the three
lengths, the COSE draft; the following can only be confirmed against the specification:

- that 1280 bytes is the specified fixed length of a padded Falcon-1024 signature (the COSE draft
  gives 1280 without naming the format; PQClean's padded variant uses it);
- `⌊β²⌋` = 70 265 242 for `n = 1024`;
- `σ` and `σ_min` for `n = 1024` as specified (the codes differ by one ulp in `1/σ`);
- the specified distribution of `f`, `g` at `n = 1024` and the precision a key-generation
  table must have (fn-dsa's 16-bit `GTAB_10` against the 63-bit reference table);
- the NIST level of each set (stated here from the fn-dsa source comment).
