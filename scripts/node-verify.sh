#!/bin/bash
# Verifies tests/vectors/kat-v1-full.txt with a Ycash node line's Falcon-512
# verifier. Argument: the node's src/crypto/pq/falcon directory (read only).
#   scripts/node-verify.sh /path/to/ycash6/src/crypto/pq/falcon
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
falcon="${1:?usage: node-verify.sh <node>/src/crypto/pq/falcon}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc -std=c99 -O2 -I"$falcon" -o "$work/node_verify" "$here/scripts/node_verify.c" \
    "$falcon"/{codec,common,fips202,vrfy,ycash_falcon_verify}.c
awk -F' = ' '$1=="digest"{d=$2} $1=="pk"{p=$2} $1=="sig"{print p, d, $2}' \
    "$here/tests/vectors/kat-v1-full.txt" | "$work/node_verify"
