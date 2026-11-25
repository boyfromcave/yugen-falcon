# yugen-falcon: what a circuit checks to accept a signature

For step 0.4 (the Falcon verification gadget). This is the acceptance rule of
`yugen_falcon::verify`, which is round-3 Falcon-512 verification as the Ycash node lines run it
(PQClean `falcon-padded-512`), written as a list of checks with every constant. Sources read:
`fn-dsa-vrfy` 0.3.0 `verify_inner`, `fn-dsa-comm` 0.3.0 `hash_to_point`, `codec.rs`, `mq.rs`.

## Constants

| Name | Value |
|---|---|
| `n` | 512 |
| `q` | 12289 |
| ring | `Z_q[x] / (x^512 + 1)` |
| squared-norm bound `β²` | 34 034 726 (`⌊β²⌋`, between 2^25 and 2^26) |
| nonce | 40 bytes |
| digest `m` | 64 bytes |
| hash-to-point acceptance threshold | 61445 = 5·q |
| coefficient bound of the compressed encoding | 2047 |
| signature | 666 bytes: `0x39` ‖ nonce (40) ‖ compressed `s2` zero-padded to 625 bytes |
| public key | 897 bytes: `0x09` ‖ 512 coefficients of `h`, 14 bits each, most significant bit first |
| transfer context | `YugenTransferV1` (15 bytes) |

## Inputs

- Public: the digest `m`. For a transfer,
  `m = SHAKE256("YugenFalconSigV1" ‖ 0x0F ‖ "YugenTransferV1" ‖ transfer_hash)[0..64]`
  (16 + 1 + 15 + 32 = 64 input bytes, one SHAKE256 block). `m` depends on public data only, so
  it is computed outside the circuit by whoever checks the proof, and the circuit takes `m`, or
  the transfer hash it is bound to, as public input.
- Witness: the public key `h` (512 values), the nonce (40 bytes), `s2` (512 values).

## Checks

**1. Public key.** `0 ≤ h_i ≤ 12288` for all 512 coefficients. Nothing else is required of `h`
(no invertibility check). The circuit binds `h` to `auth_d` through the 897-byte encoding:
header `0x09`, then the coefficients packed 14 bits each, big-endian, four coefficients per 7
bytes.

**2. Hash-to-point.** `c = HashToPoint(nonce ‖ m)`, 512 values in `[0, 12288]`:

- absorb the 104 bytes `nonce ‖ m` into SHAKE256 (rate 136 bytes: one padded block);
- squeeze two bytes at a time; `t = 256·b0 + b1` (**big-endian**);
- if `t < 61445`, the next coefficient is `t mod 12289` (subtract `q` up to four times);
  otherwise the draw is skipped;
- stop when 512 coefficients are filled.

A draw is skipped with probability 4091/65536 ≈ 6.24 %, so the loop has no fixed length. A
circuit fixes the number of draws `K` and fails to prove any signature that needs more. The
probability that `K` draws give fewer than 512 coefficients (exact binomial tail):

| `K` draws | Output bytes | SHAKE256 permutations in total | Probability of running out |
|---|---|---|---|
| 612 | 1224 | 9 | 2^-60 |
| 640 | 1280 | 10 | 2^-104 |
| 680 | 1360 | 10 (fills the tenth block exactly) | 2^-178 |
| 748 | 1496 | 11 (fills the eleventh block exactly) | 2^-326 |

Recommended: `K = 680`, ten permutations. The specification states `K`; at 2^-178 the signer
needs no retry path. The circuit must reproduce the loop exactly: for each of the `K` draws a
bit "accepted" (`t < 61445`), a running count, and coefficient `i` equal to the reduced value of
the `i`-th accepted draw; and the count must reach 512. Draws after the 512th accepted one are
ignored.

**3. `s2`.** Two routes.

- *(a) Witness coefficients (recommended).* Take `s2` as 512 signed integers with the range
  check `−2047 ≤ s2_i ≤ 2047`. The signature bytes are never on chain and are not hashed into
  anything, so the circuit does not need them. Difference from the byte-level verifier: the
  circuit also accepts an `s2` within the norm bound whose compressed form is longer than 625
  bytes. Unforgeability rests on the norm bound, not on the length, and this crate's signer
  only emits signatures that fit, so the difference is not reachable by an honest wallet and
  gives a forger nothing. If the specification wants exact equality with the byte-level rule,
  use route (b).
- *(b) Decode the padded compressed encoding.* The 625 bytes are a bit string, most
  significant bit first. For each of the 512 coefficients in order: 1 sign bit `s`; 7 bits, the
  low part `lo` of the absolute value; then a unary high part: `k` zero bits followed by a one
  bit. The absolute value is `a = lo + 128·k`. Rejections: `a > 2047` (so `k ≤ 15`); `s = 1`
  with `a = 0` (no negative zero); the bit string ending before 512 coefficients are read; any
  non-zero bit after the last coefficient (all padding bits and bytes are zero). The value is
  `−a` if `s = 1`, else `a`. The encoding of a given `s2` is unique. Also check the header
  byte `0x39`.

**4. `s1`.** `s1 = c − s2·h mod q` in `Z_q[x]/(x^512 + 1)` (negacyclic product: `x^512 = −1`),
each coefficient taken as its centred representative in `[−6144, 6144]` (a residue `r` in
`[0, 12288]` stands for `r` if `r ≤ 6144`, else `r − 12289`). As integer constraints, with
witnesses `s1` and a quotient `k`:

```
c_i − Σ_{j+l=i} s2_j·h_l + Σ_{j+l=i+512} s2_j·h_l − s1_i = 12289·k_i      for i = 0..511
```

- range check `−6144 ≤ s1_i ≤ 6144`. This makes the centred representative unique; without it
  a prover could add multiples of `q`.
- range check on `k_i`: with `|s2_j| ≤ 2047` and `0 ≤ h_l ≤ 12288`, the convolution term is at
  most 512·2047·12288 = 12 878 610 432 < 2^34 in absolute value, so `|k_i| ≤ 1 047 980 < 2^20`.
- no term may wrap the proof field: the left side is below 2^34 in absolute value before
  reduction. In a 31-bit field the products and sums are carried in limbs or the identity is
  checked as a polynomial identity at a random point of a large extension, drawn after `h`,
  `s2`, `s1` and `k` are committed (plan §4, "Falcon gadget as integer arithmetic").

**5. Norm.** `Σ s1_i² + Σ s2_i² ≤ 34 034 726`, as integers, exactly.

- each square is at most 6144² = 37 748 736 < 2^26; the sum of all 1024 squares is below 2^36.
  The comparison is on the true integer sum: accumulate without wrapping (36 bits), then
  compare. The reference code saturates at 2^32 to the same effect.
- the bound implies `|s1_i|, |s2_i| ≤ 5833`, so the range checks in 3 and 4 never reject a
  signature that passes this check; they are needed for soundness, not as extra restrictions.

**6. Nothing else.** There is no check on the nonce (any 40 bytes), no check that `s2 ≠ 0`,
and no canonical-signature rule beyond route (b)'s encoding. Falcon signatures are not strongly
unforgeable: a second valid signature on the same message does not contradict the scheme. The
statement must not rely on the signature being unique; the nullifier is what prevents a replay.

## Test input

`tests/vectors/kat-v1-transfer.txt`: 64 transfer signatures with their 64-byte digests; vectors
0 to 3 carry the public key and the signature in full, so `h`, the nonce and `s2` can be decoded
and fed to the gadget. Negative cases a gadget test should include: one bit of `m` changed; one
coefficient of `s2` changed by 1; `s1` replaced by `s1 + q` in one coefficient; an `h_i` of
12289; a negative-zero coefficient and a non-zero padding bit (route (b)).

---

# Falcon-1024

Added for the move of the spend authority to NIST category 3 to 5 (`yugen-proofs`
`docs/decision-security-category.md`, tasks K3-4 and K3-5). Falcon has no parameter set between
512 and 1024, so category 3 already means Falcon-1024. The acceptance rule is the one above with
`n = 1024`; this section gives every constant that changes, the checks where something other than
a constant changes, the witness, and the cost against Falcon-512 by count. Sources read:
`fn-dsa-comm` 0.3.0 (`vrfy_key_size`, `sign_key_size`, `signature_size`, `mq::SQBETA`,
`hash_to_point`, `codec::comp_decode`), `fn-dsa-vrfy` 0.3.0 `verify_inner`, PQClean
`falcon-padded-1024` 0.4.1 (`api.h`, `common.c` `l2bound`), and the IETF draft
draft-ietf-cose-falcon-05 (section 1, Table 1). Provenance: the rule is **Published** (round-3
Falcon as implemented by the two codes named); the counts and the draw budget are **Original
(the Ycash developers, 2026)** derivations from that rule.

## Constants (Falcon-1024)

| Name | Falcon-1024 | Falcon-512 | Where read, and agreement |
|---|---|---|---|
| `n` | 1024 | 512 | `FN_DSA_LOGN_1024 = 10` |
| `q` | 12289 | 12289 | `mq.rs`; PQClean `Q` |
| ring | `Z_q[x]/(x^1024 + 1)` | `Z_q[x]/(x^512 + 1)` | |
| squared-norm bound `⌊β²⌋` | **70 265 242** (between 2^26 and 2^27) | 34 034 726 | `fn-dsa-comm` `mq::SQBETA[10]` and PQClean `l2bound[10]`: equal |
| public key | **1793** bytes: `0x0A` ‖ 1024 coefficients, 14 bits each | 897 | `vrfy_key_size(10) = 1 + 7·256`; PQClean `CRYPTO_PUBLICKEYBYTES`; COSE draft Table 1: all three equal |
| signing key | **2305** bytes: `0x5A` ‖ `f`, `g` at 5 bits ‖ `F` at 8 bits | 1281 | `sign_key_size(10)`; PQClean `CRYPTO_SECRETKEYBYTES`; COSE draft Table 1: equal |
| signature | **1280** bytes: `0x3A` ‖ nonce (40) ‖ compressed `s2` zero-padded to **1239** bytes (9912 bits) | 666 (625 bytes, 5000 bits) | `signature_size(10)`; PQClean `CRYPTO_BYTES` of `falcon-padded-1024`; COSE draft Table 1 gives 1280: equal |
| nonce, digest `m` | 40, 64 bytes | same | unchanged: `nonce ‖ m` is still 104 bytes, one SHAKE256 block |
| hash-to-point threshold | 61445 = 5q | same | `hash_to_point` (independent of `n`) |
| coefficient bound of the encoding | 2047 | same | `comp_decode` (independent of `n`) |

The COSE draft (Prorock, Steele, Tschofenig, "FN-DSA for JOSE and COSE",
draft-ietf-cose-falcon-05, 1 November 2026, section 1, Table 1) states that the sizes are "the
same as in the original Falcon specification" and lists signature 666 / 1280, public key 897 /
1793, private key 1281 / 2305. **What it says about padded against compressed signatures:
nothing.** The words "padded" and "compressed" do not occur in it; it gives one fixed signature
size per set and does not say whether a signature may be shorter. 666 and 1280 are the fixed
lengths of PQClean's padded variants, and fn-dsa 0.3.0 produces exactly those lengths. Its
examples (Figures 8 and 9) begin with `0x39` and `0x3A`, the headers here, but the example
signatures in the draft are visibly abridged, so their lengths cannot be checked. Whether the
round-3 specification or FIPS 206 fixes 1280 as a padded length or as a maximum of a
variable-length encoding is **to be verified against the Falcon specification**.

## Checks that differ from Falcon-512

1. **Public key.** `0 ≤ h_i ≤ 12288` for 1024 coefficients, packed four per 7 bytes after the
   header `0x0A`. The binding to `auth_d` is through `sig_d = H_sig(scheme ‖ pk ‖ salt_d)` with
   the 1793-byte encoding (specification 5.1; a new scheme byte, `0x02`, for Falcon-1024).
2. **Hash-to-point.** As for 512, with 1024 coefficients and `K = 1292` draws (the derivation
   follows). 2584 output bytes, **19 permutations**: the permutation that closes absorption gives
   bytes 0 to 135, and each further 136 bytes take one more; 2584 = 19 · 136, so the 19th block is
   used exactly.
3. **`s2`.** Route (a): 1024 range checks `−2047 ≤ s2_i ≤ 2047`. Route (b): decode 1024
   coefficients from the 1239-byte body (9912 bits), same bit rules, zero padding after the last
   coefficient.
4. **`s1`.** `c_i − Σ_{j+l=i} s2_j·h_l + Σ_{j+l=i+1024} s2_j·h_l − s1_i = 12289·k_i` for `i = 0..1023`,
   `−6144 ≤ s1_i ≤ 6144`. The convolution term is at most 1024·2047·12288 = 25 757 220 864 < 2^35
   in absolute value, so with `|c_i| ≤ 12288` and `|s1_i| ≤ 6144`, `|k_i| ≤ 2 095 958 < 2^21`
   (512: `< 2^20`). The left side is below 2^35 before reduction (512: 2^34).
5. **Norm.** `Σ s1_i² + Σ s2_i² ≤ 70 265 242` over 2048 squares; the true sum is below
   2048 · 6144² < 2^37, so accumulate in 37 bits (512: 36) and compare against a 27-bit constant.
   **Correction of a 512 statement that does not carry over:** at 512 the bound implies
   `|s_i| ≤ 5833`, inside the range checks. At 1024, `⌊√70 265 242⌋ = 8382 > 6144`, so the norm
   implies nothing about single coefficients beyond the range checks. The range checks still
   never reject a valid signature (`s1` is a centred residue and `s2` comes from an encoding
   bounded by 2047); they remain required for soundness exactly as at 512.

Nothing else changes: no check on the nonce, no strong unforgeability, `m` computed outside the
proof with the same function for both sets (`message_digest`, label `YugenFalconSigV1`).

## The hash-to-point draw budget, derived

Each draw is two SHAKE256 output bytes read big-endian, accepted when below 61445. In the random
oracle model that the Falcon argument already uses for hash-to-point, the draws are independent
and each is accepted with probability `p = 61445/65536 = 0.937576` (rejected with
4091/65536 = 6.24 %). The number of accepted draws among the first `K` is Binomial(`K`, `p`), and
the circuit runs out exactly when fewer than 1024 of the `K` draws are accepted:

```
P(run out) = P(Bin(K, p) ≤ 1023) = Σ_{i=0}^{1023} C(K, i) · 61445^i · 4091^(K−i) / 65536^K
```

`scripts/htp_tail.py` evaluates this sum exactly, as an integer numerator over `65536^K` (a
computation, not an approximation), and prints beside it the Chernoff bound
`exp(−K · D(1023/K ‖ p))`, an independent upper bound that is always larger, as a check:

| `K` | bytes | permutations | last block full | `log2 P(run out)`, exact | Chernoff bound |
|---|---|---|---|---|---|
| 1156 | 2312 | 17 | yes | −35.8 | −32.1 |
| 1224 | 2448 | 18 | yes | −115.3 | −110.9 |
| 1266 | 2532 | 19 | no | −179.0 | −174.4 |
| **1292** | **2584** | **19** | **yes** | **−222.8** | −218.1 |
| 1293 | 2586 | 20 | no | −224.6 | −219.8 |
| 1360 | 2720 | 20 | yes | −350.2 | −345.2 |

Falcon-512 rows from the same script reproduce this file's earlier table (`K = 680`: 10
permutations, −178.2).

**Verification of `yugen-proofs` decision-security-category.md 3.7 ("K = 1,292 draws, 2,584
bytes, 19 SHAKE256 permutations, fills the 19th block exactly, 2^-223"; "1,266 draws give
2^-179"):** the draw count, byte count, permutation count and the 1,266 row are confirmed. The
tail is `2^-222.8`, which that document rounds to `2^-223`; strictly it is slightly *larger* than
`2^-223` (the smallest `K` with tail at most `2^-223` is 1293, which needs a 20th permutation).
The figures are otherwise correct.

**What the tail buys.** This probability is a completeness parameter, not a soundness one: a
signature that needs more than `K` draws is valid but cannot be proven; no forgery becomes
possible. Deterministic signing makes such a signature permanent for its `(sk, m)`; the wallet
would change the transfer (for example its `rcm`) to get another `m`. At `2^-222.8` this never
happens; at `K = 1224` (18 permutations, one fewer) it happens with probability `2^-115.3` per
signature, also negligible for liveness. Recommendation to the lead architect: `K = 1292`, 19
permutations, for parity with the 512 choice; `K = 1224` is the cheaper admissible choice if a
permutation matters. Measured over 8192 Falcon-1024 signatures (`examples/stats.rs`): mean 1092.0
draws, maximum 1128.

## Witness and cost against Falcon-512, by count (one signature)

Counts follow from the checks; they do not depend on a proof system. "Multiplications" are
integer multiplications whose result is reduced mod `q` or checked in an identity; how many
constraints each costs is the proof-system team's figure.

| Item | Falcon-512 | Falcon-1024 | Ratio |
|---|---|---|---|
| Witness: `h` | 512 × 14 bits | 1024 × 14 bits | 2 |
| Witness: `s2`, `s1`, `k` | 512 each (12, 14, 21 bits signed) | 1024 each (12, 14, 22 bits signed) | 2 |
| Witness: nonce | 40 bytes | 40 bytes | 1 |
| Witness: hash-to-point accept bits and quotients `⌊t/q⌋ ∈ [0, 4]` | 680 + 680 | 1292 + 1292 | 1.90 |
| Witness: compressed signature body (route (b) only) | 625 bytes | 1239 bytes | 1.98 |
| Negacyclic product, schoolbook | 262 144 | 1 048 576 | 4 |
| Negacyclic product, NTT (3 transforms of `(n/2)·log2 n` butterflies, `n` pointwise) | 3 · 2304 + 512 = 7 424 | 3 · 5120 + 1024 = 16 384 | 2.21 |
| Negacyclic product, identity at a random point (evaluate `s2`, `h`, `c`, `s1`, `k`: about `5n`, in the extension field) | about 2 560 | about 5 120 | 2 |
| Norm squares | 1024 | 2048 | 2 |
| Range checks: `h` (≤ 12288), `s2`, `s1`, `k` | 4 · 512 = 2 048 | 4 · 1024 = 4 096 | 2 |
| Range checks: draws (`t < 61445`) and remainders (`< q`) | 2 · 680 = 1 360 | 2 · 1292 = 2 584 | 1.90 |
| Range check: the norm against `⌊β²⌋` | one, 26 bits | one, 27 bits | 1 |
| Keccak-f[1600]: hash-to-point | 10 | 19 | 1.90 |
| Keccak-f[1600]: `sig_d = H_sig(scheme ‖ pk ‖ salt_d)` (framing 4 + 1 + pk + 32 bytes, rate 136, specification 3.1) | 934 bytes: 7 | 1830 bytes: 14 | 2 |
| Public input bytes | 64 (`m`, or the 32-byte transfer hash it is bound to) | 64 (same) | 1 |

The public key and the signature are witness only and never on chain, so the larger sizes cost
wallet memory and prover work, not chain space or verifier input. The node lines' `OP_CHECKPQSIG`
verifies Falcon-512 only; a Falcon-1024 key used outside the shielded pool would need a node
verifier at 1024 (the node lines carry PQClean's Falcon-512 files only).

## Test input (Falcon-1024)

`tests/vectors/kat-v1-1024-transfer.txt`: 64 transfer signatures with their digests; vectors 0
to 3 carry the 1793-byte public key and the 1280-byte signature in full.
`tests/vectors/kat-v1-1024-full.txt`: three vectors with the signing key. The negative cases
listed for 512 apply unchanged, with the 1024 headers; `tests/kat1024.rs`
(`malformed_signatures_are_refused`) builds the padding-bit, negative-zero and truncation cases
and shows that both the pinned verifier and the independent model of this document
(`tests/common/model.rs`) refuse them.
