/*
 * Checks the full known-answer vectors under the Ycash node lines' own
 * Falcon-512 verifier (ycash_falcon512_verify, the OP_CHECKPQSIG code).
 * Built and run by scripts/node-verify.sh; reads "pk digest sig" hex triples
 * from standard input, one per line.
 */
#include <stdio.h>
#include <string.h>
#include "ycash_falcon.h"

static int unhex(const char *s, unsigned char *out, size_t n) {
    size_t i;
    if (strlen(s) != 2 * n) return -1;
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (unsigned char)v;
    }
    return 0;
}

int main(void) {
    static char a[4096], b[4096], c[4096];
    unsigned char pk[897], m[64], sig[666];
    int n = 0;
    while (scanf("%4095s %4095s %4095s", a, b, c) == 3) {
        if (unhex(a, pk, sizeof pk) || unhex(b, m, sizeof m) || unhex(c, sig, sizeof sig)) {
            fprintf(stderr, "vector %d: bad lengths\n", n);
            return 1;
        }
        if (ycash_falcon512_verify(sig, sizeof sig, m, sizeof m, pk, sizeof pk) != 0) {
            fprintf(stderr, "vector %d: REFUSED by the node verifier\n", n);
            return 1;
        }
        m[0] ^= 1;
        if (ycash_falcon512_verify(sig, sizeof sig, m, sizeof m, pk, sizeof pk) == 0) {
            fprintf(stderr, "vector %d: altered digest accepted\n", n);
            return 1;
        }
        n++;
    }
    printf("node verifier accepted %d vectors and refused each altered digest\n", n);
    return n > 0 ? 0 : 1;
}
