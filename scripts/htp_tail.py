#!/usr/bin/env python3
"""Hash-to-point draw budget for a fixed-length in-circuit loop.

Round-3 Falcon hash-to-point (fn-dsa-comm 0.3.0 `hash_to_point`, PQClean
`hash_to_point_vartime`) squeezes SHAKE256 two bytes at a time, reads
t = 256*b0 + b1 and accepts t when t < 61445 (= 5q, q = 12289). A circuit
fixes the number of draws K; it fails to prove a signature whose first n
accepted draws need more than K draws.

Model: SHAKE256 output bytes are independent and uniform (the random-oracle
model the Falcon security argument already uses for hash-to-point). Then the
number of accepted draws among K is Binomial(K, p) with p = 61445/65536, and

    P(run out) = P(Bin(K, p) <= n - 1) = sum_{i=0}^{n-1} C(K,i) p^i (1-p)^(K-i).

This script evaluates that sum exactly in rational arithmetic (so the printed
exponent is a computation, not an approximation), and prints the Chernoff
bound exp(-K * D((n-1)/K || p)) beside it as an independent upper bound.

Permutations: the input nonce || m is 40 + 64 = 104 bytes, below the
SHAKE256 rate of 136 bytes, so absorbing takes one block; the permutation
applied at the end of absorption yields the first 136 output bytes, and each
further 136 bytes take one more. Total = ceil(2K / 136).

Standard library only:  python3 -I scripts/htp_tail.py
"""
import math
from fractions import Fraction

Q = 12289
ACCEPT = 5 * Q          # 61445
P = Fraction(ACCEPT, 65536)
RATE = 136


def log2_frac(x: Fraction) -> float:
    return math.log2(x.numerator) - math.log2(x.denominator)


def tail(n: int, k: int) -> Fraction:
    # P(Bin(k, P) <= n - 1), exact: an integer numerator over 65536^k.
    a, r = ACCEPT, 65536 - ACCEPT
    num = sum(math.comb(k, i) * a**i * r ** (k - i) for i in range(n))
    return Fraction(num, 65536**k)


def chernoff_log2(n: int, k: int) -> float:
    a = (n - 1) / k
    p = float(P)
    d = a * math.log(a / p) + (1 - a) * math.log((1 - a) / (1 - p))
    return -k * d / math.log(2)


def perms(k: int) -> int:
    return -(-2 * k // RATE)


def main() -> None:
    print(f"p = {ACCEPT}/65536 = {float(P):.6f}; rejection probability {65536 - ACCEPT}/65536"
          f" = {1 - float(P):.6f}")
    for n, ks in (
        (512, (612, 640, 680, 748)),
        (1024, (1156, 1190, 1224, 1258, 1266, 1292, 1293, 1326, 1360)),
    ):
        print(f"\nn = {n}: expected draws n/p = {n / float(P):.1f}")
        print("| K | bytes | permutations | fills last block | log2 P(run out), exact | Chernoff bound |")
        print("|---|---|---|---|---|---|")
        for k in ks:
            full = "yes" if (2 * k) % RATE == 0 else "no"
            print(f"| {k} | {2 * k} | {perms(k)} | {full} | {log2_frac(tail(n, k)):.1f} |"
                  f" {chernoff_log2(n, k):.1f} |")
    # Smallest K (any K, then the block-filling K) reaching each target, n = 1024.
    print("\nn = 1024, smallest K for a target:")
    for target in (-64, -128, -178, -192, -223, -256):
        k = 1024
        while log2_frac(tail(1024, k)) > target:
            k += 1
        b = perms(k)
        print(f"  2^{target}: K = {k} ({b} permutations); block-filling K = {68 * b}"
              f" gives 2^{log2_frac(tail(1024, 68 * b)):.1f}")


if __name__ == "__main__":
    main()
