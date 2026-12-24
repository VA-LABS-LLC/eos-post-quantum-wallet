// The eight post-quantum account key types as native code. Return 1 on success. Private keys as fc stores them, without
// the public key that fc appends for FN-DSA and MAYO.
#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    const char* name;
    size_t public_key, secret_key, signature;
    int (*keygen)(uint8_t* pk, uint8_t* sk);
    int (*sign)(uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* sk);
    int (*verify)(const uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* pk);
    int (*publickey)(uint8_t* pk, const uint8_t* sk); // ML-DSA only
} pq_algorithm;
extern const pq_algorithm pq_algorithms[8];

// Key and signature strings without their prefix: Base58 of data and checksum, suffix being the type's name.
enum { PQ_BASE58_OK, PQ_BASE58_CHARACTER, PQ_BASE58_CHECKSUM, PQ_BASE58_MEMORY };
size_t pq_base58_text_size(size_t len); // room that encode needs, with the final 0
size_t pq_base58_encode(char* out, const uint8_t* data, size_t len, const char* suffix); // length of the text, 0: no memory
// out: at least len bytes. Time grows with the square of len: limit it first.
int pq_base58_decode(uint8_t* out, size_t* out_len, const char* text, size_t len, const char* suffix);
#ifdef __cplusplus
}
#endif
