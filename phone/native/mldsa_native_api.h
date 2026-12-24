// The functions of mldsa-native that shim.c calls; MLDSA is the namespace of one parameter set
#pragma once
#include <stddef.h>
#include <stdint.h>
#define DECLARE_(P)                                                                                          \
    int P##_keypair_internal(uint8_t* pk, uint8_t* sk, const uint8_t seed[32]);                              \
    int P##_signature(uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx, size_t ctxlen, const uint8_t* sk); \
    int P##_verify(const uint8_t* sig, const uint8_t* m, size_t mlen, const uint8_t* ctx, size_t ctxlen, const uint8_t* pk);
#define DECLARE(P) DECLARE_(P)
DECLARE(MLDSA)
