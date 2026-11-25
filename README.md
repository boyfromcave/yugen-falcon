# yugen-falcon

Part of Yugen, the post-quantum shielded pool for Ycash.

Falcon-512 and Falcon-1024 key generation, deterministic signing and verification that give the
same bytes on every platform: the same 32-byte seed gives the same key pair, and the same key, message and
context give the same signature, on arm64, x86-64 and WebAssembly.

```rust
let (sk, pk) = yugen_falcon::keygen_from_seed(&seed);          // 1281 and 897 bytes
let sig = yugen_falcon::sign_deterministic(&sk, msg, context)?; // 666 bytes
yugen_falcon::verify(&pk, msg, context, &sig)?;
assert!(yugen_falcon::self_test());                             // once, at wallet start

// Falcon-1024 (NIST category 3 and up), selected by type:
use yugen_falcon::{keygen_from_seed_for, self_test_for, Falcon1024};
let (sk, pk) = keygen_from_seed_for::<Falcon1024>(&seed);       // 2305 and 1793 bytes
let sig = yugen_falcon::sign_deterministic(&sk, msg, context)?; // 1280 bytes
assert!(self_test_for::<Falcon1024>());
```

- Falcon-1024 is round-3 Falcon-1024, padded encoding (PQClean `falcon-padded-1024`), with its own
  key-generation and signing labels; `docs/determinism.md` section 8.
- The scheme is round-3 Falcon-512 in the padded encoding, the one the Ycash node lines verify
  for `OP_CHECKPQSIG`. A standard verifier accepts a signature given
  `yugen_falcon::message_digest(msg, context)` as the message.
- `no_std`, no allocation. `default-features = false` is the verifier alone.
- The lattice code is Thomas Pornin's `fn-dsa` 0.3.0, pinned. Key generation and signing are
  vendored under `vendor/` with every floating-point and CPU-specific path removed by
  `scripts/vendor.sh`.
- `docs/determinism.md`: the derivations, where floating point could enter and how each place is
  closed, the security argument for deterministic signing, and the evidence.
- `tests/vectors/`: per parameter set, 128 known-answer vectors, three in full and 64 transfer
  vectors (`kat-v1*.txt` for 512, `kat-v1-1024*.txt` for 1024).
- `docs/circuit-notes.md`: what a wallet proof checks, for both sets, with costs by count.
- `examples/stats.rs`, `examples/bench.rs`: retry and norm statistics; time and memory.

```
cargo test
cargo test --target x86_64-apple-darwin
CARGO_TARGET_WASM32_WASIP1_RUNNER="node --no-warnings $PWD/scripts/wasi-run.mjs" cargo test --target wasm32-wasip1
```

Run cargo with `-j 3` under `nice -n 10` and `CARGO_TARGET_DIR=$PWD/target` on the shared machine.
