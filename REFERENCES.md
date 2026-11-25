# yugen-falcon: references and provenance

Sources are listed with what was used from them and which files rely on it. No
academic paper is used by this repository: the Falcon round-3 specification and the FN-DSA
(FIPS 206) draft are not in the lead architect's reference folder, and every Falcon constant here
is taken from code (below) and cross-checked between two independent codes where possible.
Values that only those two documents can confirm are marked "to be verified against the Falcon
specification" where they appear (`docs/determinism.md` section 8.6).

## Part 1. Sources used

| Key | Source | What is used, and where it was read | Relied on by |
|---|---|---|---|
| [CFP16] | National Institute of Standards and Technology, "Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process", December 2016 (the lead architect's file `call-for-proposals-final-dec-2016.pdf`; title from its first page). | Section 4.A.5, pp. 16 to 18: the five security categories (1: key search on a 128-bit block cipher; 3: 192-bit; 5: 256-bit) and the statement that a parameter set meeting a higher category is considered to meet all lower ones (p. 18). | `docs/determinism.md` 8.1 (why Falcon-1024 serves category 3) |
| [COSE-FN] | M. Prorock, O. Steele, H. Tschofenig, "FN-DSA for JOSE and COSE", Internet-Draft draft-ietf-cose-falcon-05, 1 November 2026 (file `draft-ietf-cose-falcon-05.txt`; authors and title from its first page). | Section 1, Table 1 ("Key Sizes for FN-DSA"): 666 / 897 / 1281 bytes for FN-DSA-512 and 1280 / 1793 / 2305 for FN-DSA-1024; Figures 8 and 9 (example signatures beginning `0x39` and `0x3A`, abridged). Checked: the draft does not use the words "padded" or "compressed". | `docs/circuit-notes.md` "Falcon-1024", constants; `docs/determinism.md` 8.2 |
| [FNDSA03] | Thomas Pornin, `fn-dsa-comm`, `fn-dsa-kgen`, `fn-dsa-sign`, `fn-dsa-vrfy` 0.3.0 (Rust, Unlicense), crates.io, checksums in `docs/determinism.md` section 1. Code, not a paper. | All lattice code (vendored key generation and signer, verifier); constants `vrfy_key_size`, `sign_key_size`, `signature_size`, `mq::SQBETA`, `hash_to_point`, `comp_decode`; sampler tables `INV_SIGMA`, `SIGMA_MIN`; key-generation tables `GTAB_9`, `GTAB_10`; the source comment that degree 512 is "level I" and 1024 "level V". | everything under `src/`, `vendor/`; both documents |
| [PQC-FAL] | PQClean `falcon-padded-512` and `falcon-padded-1024` (C), as shipped in `pqcrypto-falcon` 0.4.1. Code. | Independent verifier in `tests/cross.rs` and `tests/cross1024.rs`; `api.h` sizes; `common.c` `l2bound`; `fpr.h` `fpr_inv_sigma`, `fpr_sigma_min`; `keygen.c` `gauss_1024_12289` and its comment that the key-generation Gaussian has standard deviation `1.17·sqrt(q/(2N))`. | `tests/cross*.rs`; `docs/determinism.md` 8.2, 8.6; `docs/circuit-notes.md` |

## Part 2. Original contributions

Attribution: the Ycash developers. Review status of every row: unreviewed.

| Name | Statement | Where | First commit, date | Support | Novelty |
|---|---|---|---|---|---|
| Seed-to-key and deterministic-signing derivations, version 1 | `keygen_from_seed`, `message_digest`, `sign_deterministic`: three personalised SHAKE256 derivations around the pinned fn-dsa 0.3.0 code | `docs/determinism.md` 1, 3 | `37b5af6`, 2026-11-18 | known-answer vectors on three targets; PQClean and node-verifier acceptance | Original as far as checked (sources consulted: fn-dsa 0.3.0 and PQClean code; no paper); deterministic Falcon signing as an idea is not claimed as new |
| Integer-only vendoring of fn-dsa 0.3.0 | the mechanical edits of `scripts/vendor.sh` that leave only integer arithmetic | `docs/determinism.md` 2 | `37b5af6`, `f0a04e5`, 2026-11-18 | `tests/vendor_source.rs`; upstream unit tests; differential test against the unedited crates | Adapted from [FNDSA03] (its own emulated-float mode; change: the mode is forced on every target) |
| Falcon-1024 parameter-set separation | separate key-generation and signing labels (`YugenFn1024KeyV1`, `YugenFn1024RngV1`), shared digest; one generic API | `docs/determinism.md` 8.1 | `76570cb`, 2026-11-19 | `tests/kat1024.rs` `parameter_sets_are_separated` | Original as far as checked (sources consulted: as above) |
| Hash-to-point draw budget for a fixed-length circuit loop | exact binomial tail `P(Bin(K, 61445/65536) < n)`, with permutation counts; `K = 1292`, 19 permutations, `2^-222.8` at `n = 1024` | `docs/circuit-notes.md` "The hash-to-point draw budget" | `d394a73`, 2026-11-19 | `scripts/htp_tail.py` (exact integer arithmetic and a Chernoff cross-check); measured draws in `examples/stats.rs` | Original as far as checked; the acceptance rule is [FNDSA03]/[PQC-FAL]; it confirms the figures of `yugen-proofs` decision-security-category 3.7 up to rounding |
| Falcon-1024 in-circuit cost by count | witness, multiplications, range checks, Keccak-f and public input against Falcon-512 | `docs/circuit-notes.md` "Witness and cost" | `d394a73`, 2026-11-19 | arithmetic in the document | Original as far as checked |
| Independent acceptance-rule model | a second implementation of the acceptance rule of `docs/circuit-notes.md`, written from the document | `tests/common/model.rs` | `da7988f`, 2026-11-19 | accepts all 1024 vectors and PQClean's signatures; refuses the malformed cases | Original as far as checked |

## Provenance labels

Each part of this repository, labelled by origin. Commit references above point to the
development history, which was squashed into one commit at publication.

| Part | Label |
|---|---|
| Lattice arithmetic, key generation, signing and verification (`vendor/yugen-fn-dsa-*`) | **Published**: [FNDSA03] (fn-dsa 0.3.0, Unlicense), vendored; the integer-only edits are **Adapted** |
| Sizes and security categories of Falcon-512 / Falcon-1024 | **Published**: [CFP16], [COSE-FN] |
| Independent verifier used in the cross tests | **Published**: [PQC-FAL] |
| Seed-to-key and deterministic-signing derivations, parameter-set separation | **Original** (the Ycash developers) |
| Hash-to-point draw budget, in-circuit cost count, independent acceptance-rule model | **Original** (the Ycash developers) |
