// Signs with every algorithm and prints name, public key, digest and signature in hex, for test/native.test.mjs
#include "pq_native.h"
#include <stdio.h>
#include <string.h>
static void hex(const uint8_t* p, size_t n) { while (n--) printf("%02x", *p++); }
int main(void) {
    static uint8_t pk[4096], pk2[4096], sk[4096], sig[8192], msg[32];
    for (int i = 0; i < 8; i++) for (int k = 0; k < 3; k++) {
        const pq_algorithm* a = &pq_algorithms[i];
        for (int j = 0; j < 32; j++) msg[j] = (uint8_t)(i * 41 + k * 7 + j * 3);
        if (!a->keygen(pk, sk) || !a->sign(sig, a->signature, msg, 32, sk) || !a->verify(sig, a->signature, msg, 32, pk)) return printf("FAILED %s\n", a->name), 1;
        if (a->publickey && (!a->publickey(pk2, sk) || memcmp(pk, pk2, a->public_key))) return printf("FAILED public key %s\n", a->name), 1;
        printf("%s ", a->name); hex(pk, a->public_key); printf(" "); hex(msg, 32); printf(" "); hex(sig, a->signature); printf("\n");
        msg[5] ^= 1;
        if (a->verify(sig, a->signature, msg, 32, pk)) return printf("ACCEPTED ANOTHER MESSAGE %s\n", a->name), 1;
    }
    return 0;
}
