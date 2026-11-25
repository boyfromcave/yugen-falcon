#!/bin/bash
# Rebuild vendor/ from the pinned upstream crates.
#
# Downloads fn-dsa-kgen 0.3.0 and fn-dsa-sign 0.3.0 from crates.io (read only),
# checks each archive against the SHA-256 recorded here (the crates.io checksum),
# and applies the mechanical edits below. Nothing else is changed: after a run,
# `git diff --exit-code vendor/` must be clean.
#
# Edits (docs/determinism.md, "The vendored crates"):
#   both   `not(feature = "no_avx2")`  -> `any()`   every AVX2 path is compiled out
#   both   `feature = "shake256x4"`    -> `any()`   the PRNG is always SHAKE256_PRNG
#   sign   flr.rs, poly.rs, sampler.rs: every `target_arch = "x86_64" | "aarch64" |
#          "arm64ec" | "riscv64"` and `target_feature = "sse2"` predicate -> `any()`,
#          so the FLR type is always flr_emu.rs (integers) and every polynomial
#          routine takes its generic, intrinsic-free branch
#   kgen   fxp.rs: the same four `target_arch` predicates -> `any()`, so the
#          fixed-point multiplication is built from 32-bit pieces on every target
#          (upstream: a 64x64->128 multiplication on 64-bit targets, which is not
#          constant-time on some arm64 cores)
#   sign   flr_native.rs and every *_avx2.rs file are deleted (kgen: *_avx2.rs)
#   both   Cargo.toml replaced: renamed package, no features, exact fn-dsa-comm pin
set -euo pipefail
cd "$(dirname "$0")/.."

KGEN_SHA=b8a04fe82799cc1550d32778b415648d1962a7b4b4860ff5f2e6ca32494fc9aa
SIGN_SHA=4ffb7d9c94e56de7e64019849b3b6110b1495690da2e9e1decef8f1744b3bab4

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch() { # name sha
    local f="$work/$1.crate"
    curl -sSfL -A cargo-client -o "$f" "https://static.crates.io/crates/$1/$1-0.3.0.crate"
    echo "$2  $f" | shasum -a 256 -c - >/dev/null
    tar -xzf "$f" -C "$work"
}

never='s/not\(feature = "no_avx2"\)/any()/g; s/feature = "shake256x4"/any()/g;'
noarch='s/target_arch = "(x86_64|aarch64|arm64ec|riscv64)"/any()/g; s/target_feature = "sse2"/any()/g;'

install() { # upstream-name vendored-name
    local src="$work/$1-0.3.0" dst="vendor/$2"
    rm -rf "$dst"
    mkdir -p "$dst/src"
    cp "$src"/src/*.rs "$dst/src/"
    cp "$src/README.md" "$dst/README.upstream.md"
    rm -f "$dst"/src/*_avx2.rs "$dst/src/flr_native.rs"
    perl -pi -e "$never" "$dst"/src/*.rs
}

fetch fn-dsa-kgen "$KGEN_SHA"
fetch fn-dsa-sign "$SIGN_SHA"
install fn-dsa-kgen yugen-fn-dsa-kgen
install fn-dsa-sign yugen-fn-dsa-sign
perl -pi -e "$noarch" vendor/yugen-fn-dsa-sign/src/{flr,poly,sampler}.rs
perl -pi -e "$noarch" vendor/yugen-fn-dsa-kgen/src/fxp.rs

manifest() { # vendored-name upstream-name extra-dev-deps
    cat > "vendor/$1/Cargo.toml" <<TOML
# $2 0.3.0 (Thomas Pornin, Unlicense), vendored and edited by scripts/vendor.sh.
# Do not edit by hand: change the script and run it.
[package]
name = "$1"
version = "0.3.0"
edition = "2021"
license = "Unlicense"
publish = false

[dependencies]
fn-dsa-comm = { version = "=0.3.0", default-features = false, features = ["no_avx2"] }
zeroize = { version = "1.8", default-features = false, features = ["zeroize_derive"] }

[dev-dependencies]
hex = "0.4.3"
$3

# The edits leave cfg predicates that name no declared feature (they are false).
[lints.rust]
unexpected_cfgs = "allow"
TOML
}
manifest yugen-fn-dsa-kgen fn-dsa-kgen 'num-bigint = "0.4.3"
num-traits = "0.2"
sha2 = "0.10"'
manifest yugen-fn-dsa-sign fn-dsa-sign ''
echo "vendor/ rebuilt from fn-dsa-kgen 0.3.0 and fn-dsa-sign 0.3.0"
