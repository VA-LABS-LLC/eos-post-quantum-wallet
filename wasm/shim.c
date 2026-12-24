// Glue around the C code of one scheme: keygen, sign and verify with the same arguments for all of them.
// Built by wasm/build.sh as a WebAssembly module with two imports, random bytes and a place to put a result, and by
// phone/native/build.sh as native code (then keygen, sign and verify get other names, and js_random is the system's).
// The JavaScript side makes a fresh instance for every operation, so malloc never needs to give memory back.
#define __STDC_WANT_LIB_EXT1__ 1
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __wasm__
__attribute__((import_module("env"), import_name("random"))) void js_random(uint8_t* out, size_t len);
__attribute__((import_module("env"), import_name("result"))) void js_result(uint32_t value);

void* memcpy(void* d, const void* s, size_t n) { uint8_t* a = d; const uint8_t* b = s; while (n--) *a++ = *b++; return d; }
void* memset(void* d, int c, size_t n) { uint8_t* a = d; while (n--) *a++ = (uint8_t)c; return d; }
void* memmove(void* d, const void* s, size_t n) {
    uint8_t* a = d; const uint8_t* b = s;
    if (a < b) while (n--) *a++ = *b++;
    else while (n--) a[n] = b[n];
    return d;
}
int memcmp(const void* x, const void* y, size_t n) {
    const uint8_t *a = x, *b = y;
    for (; n--; a++, b++) if (*a != *b) return *a < *b ? -1 : 1;
    return 0;
}

extern uint8_t __heap_base;
static uint32_t used;
void* malloc(size_t n) {
    uint32_t at = ((uint32_t)&__heap_base + 15 & ~15u) + used;
    n = (n + 15) & ~(size_t)15;
    while (at + n > __builtin_wasm_memory_size(0) << 16)
        if (__builtin_wasm_memory_grow(0, 1) == (size_t)-1) __builtin_trap();
    used += n;
    return (void*)at;
}

// 128-bit product, which the compiler calls for in 64 x 64 -> 128 bit multiplications
__int128 __multi3(__int128 x, __int128 y) {
    uint64_t a = (uint64_t)x, b = (uint64_t)y;
    uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    union { struct { uint64_t lo, hi; } w; __int128 all; } r;
    r.w.lo = (mid << 32) | (uint32_t)p00;
    r.w.hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32)
           + a * (uint64_t)((unsigned __int128)y >> 64) + b * (uint64_t)((unsigned __int128)x >> 64);
    return r.all;
}

#else
void js_random(uint8_t* out, size_t len);
#endif

#if defined(FNDSA_LOGN)
// the private key is kept as fc keeps it: signing key || public key; keygen writes the two parts
#include "inner.h"
int sysrng(void* dst, size_t len) { js_random(dst, len); return 1; }
int keygen(uint8_t* pk, uint8_t* sk) { return fndsa_keygen(FNDSA_LOGN, sk, pk); }
int sign(uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* sk) {
    return fndsa_sign(sk, FNDSA_SIGN_KEY_SIZE(FNDSA_LOGN), 0, 0, FNDSA_HASH_ID_RAW, msg, len, sig, sig_size) == sig_size;
}
int verify(const uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* pk) {
    return fndsa_verify(sig, sig_size, pk, FNDSA_VRFY_KEY_SIZE(FNDSA_LOGN), 0, 0, FNDSA_HASH_ID_RAW, msg, len);
}
#elif defined(MAYO_VARIANT)
#include "inner.h"   // SHAKE of c-fn-dsa
#include <oqs/common.h>
#include <randombytes.h>
#include <fips202.h>
void OQS_MEM_cleanse(void* p, size_t n) { volatile uint8_t* v = p; while (n--) *v++ = 0; }
void randombytes(uint8_t* out, size_t len) { js_random(out, len); }
void shake256(uint8_t* out, size_t outlen, const uint8_t* in, size_t inlen) {
    shake_context sc;
    shake_init(&sc, 256);
    shake_inject(&sc, in, inlen);
    shake_flip(&sc);
    shake_extract(&sc, out, outlen);
}
// AES-128 from liboqs' portable (bitsliced, constant time) code; same conventions as its aes_glue.c
void oqs_aes128_load_schedule_c(const uint8_t* key, void** schedule);
void oqs_aes128_ecb_enc_sch_c(const uint8_t* in, const size_t len, const void* schedule, uint8_t* out);
void oqs_aes128_ctr_enc_sch_c(const uint8_t* iv, const size_t iv_len, const void* schedule, uint8_t* out, size_t len);
void oqs_aes128_free_schedule_c(void* schedule);
int AES_128_CTR(unsigned char* out, size_t len, const unsigned char* key, size_t key_len) {
    uint8_t nonce[12] = {0};
    void*   schedule = NULL;
    (void)key_len;
    oqs_aes128_load_schedule_c(key, &schedule);
    oqs_aes128_ctr_enc_sch_c(nonce, sizeof nonce, schedule, out, len);
    oqs_aes128_free_schedule_c(schedule);
    return (int)len;
}
int AES_128_ECB_C(unsigned char* out, const unsigned char* in, size_t nblocks, const unsigned char* key) {
    void* schedule = NULL;
    oqs_aes128_load_schedule_c(key, &schedule);
    oqs_aes128_ecb_enc_sch_c(in, nblocks * 16, schedule, out);
    oqs_aes128_free_schedule_c(schedule);
    return (int)(nblocks * 16);
}
#include <api.h>
int keygen(uint8_t* pk, uint8_t* sk) { return crypto_sign_keypair(pk, sk) == 0; }
int sign(uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* sk) {
    size_t n = sig_size;
    return crypto_sign_signature(sig, &n, msg, len, sk) == 0 && n == sig_size;
}
int verify(const uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* pk) {
    return crypto_sign_verify(sig, sig_size, msg, len, pk) == 0;
}
#elif defined(MLDSA)
// the private key is the 32-byte seed, as in fc
#include "mldsa_native_api.h"
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
int keygen(uint8_t* pk, uint8_t* sk) {
    static _Thread_local uint8_t expanded[4896];
    js_random(sk, 32);
    int ok = CAT(MLDSA, _keypair_internal)(pk, expanded, sk) == 0;
    memset_s(expanded, sizeof expanded, 0, sizeof expanded);
    return ok;
}
int publickey(uint8_t* pk, const uint8_t* sk) {
    static _Thread_local uint8_t expanded[4896];
    int ok = CAT(MLDSA, _keypair_internal)(pk, expanded, sk) == 0;
    memset_s(expanded, sizeof expanded, 0, sizeof expanded);
    return ok;
}
int sign(uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* sk) {
    static _Thread_local uint8_t expanded[4896];
    uint8_t pk[2592];
    (void)sig_size;
    int ok = CAT(MLDSA, _keypair_internal)(pk, expanded, sk) == 0 && CAT(MLDSA, _signature)(sig, msg, len, 0, 0, expanded) == 0;
    memset_s(expanded, sizeof expanded, 0, sizeof expanded);
    return ok;
}
int verify(const uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* pk) {
    (void)sig_size;
    return CAT(MLDSA, _verify)(sig, msg, len, 0, 0, pk) == 0;
}
#elif defined(SLHDSA)
// the private key is the standard's 64 bytes, which end with the public key
#include "slh_dsa.h"
static int rbg(uint8_t* x, size_t n) { js_random(x, n); return 0; }
int keygen(uint8_t* pk, uint8_t* sk) { return slh_keygen(sk, pk, rbg, &slh_dsa_sha2_128s) == 0; }
int sign(uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* sk) {
    uint8_t fresh[16];
    js_random(fresh, sizeof fresh);
    return slh_sign(sig, msg, len, 0, 0, sk, fresh, &slh_dsa_sha2_128s) == sig_size;
}
int verify(const uint8_t* sig, size_t sig_size, const uint8_t* msg, size_t len, const uint8_t* pk) {
    return slh_verify(msg, len, sig, sig_size, 0, 0, pk, &slh_dsa_sha2_128s) == 1;
}
#else
#error "no scheme chosen"
#endif

#ifdef __wasm__
// CDT's linker exports one function only, a contract's entry point, so everything goes through it:
//   what = 0: allocate b bytes; 1: keygen(pk, sk); 2: sign(sig, size, msg, len, sk); 3: verify(sig, size, msg, len, pk)
// with the arguments of 1 to 3 as 32-bit numbers at b.
void apply(uint64_t what, uint64_t b, uint64_t unused) {
    const uint32_t* a = (const uint32_t*)(uint32_t)b;
    (void)unused;
    switch (what) {
    case 0: js_result((uint32_t)malloc((size_t)b)); break;
    case 1: js_result(keygen((uint8_t*)a[0], (uint8_t*)a[1])); break;
    case 2: js_result(sign((uint8_t*)a[0], a[1], (const uint8_t*)a[2], a[3], (const uint8_t*)a[4])); break;
    case 3: js_result(verify((const uint8_t*)a[0], a[1], (const uint8_t*)a[2], a[3], (const uint8_t*)a[4])); break;
    default: __builtin_trap();
    }
}
#endif
