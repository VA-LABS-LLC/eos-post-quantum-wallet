// Base58 with the checksum of EOSIO key and signature strings (first 4 bytes of RIPEMD-160 over data and type name), the
// same strings as src/base58.js. Plain C, no platform code. Not constant time, like every other Base58.
#include <stdlib.h>
#include <string.h>
#include "pq_native.h"

static const char CHARS[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
enum { DIGITS = 5, BLOCK = 656356768 }; // 58^5; BLOCK * 2^32 < 2^62
static void wipe(void* p, size_t n) { volatile uint8_t* v = p; while (n--) *v++ = 0; }
static void drop(void* p, size_t n) { if (p) wipe(p, n); free(p); }

static uint32_t rol(uint32_t x, int n) { return x << n | x >> (32 - n); }
static uint32_t f(int j, uint32_t x, uint32_t y, uint32_t z) {
    switch (j) {
    case 0: return x ^ y ^ z;
    case 1: return (x & y) | (~x & z);
    case 2: return (x | ~y) ^ z;
    case 3: return (x & z) | (y & ~z);
    default: return x ^ (y | ~z);
    }
}
static void ripemd160_block(uint32_t h[5], const uint8_t* p) {
    static const uint8_t r[80] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13};
    static const uint8_t rr[80] = {5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11};
    static const uint8_t s[80] = {11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6};
    static const uint8_t ss[80] = {8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11};
    static const uint32_t K[5] = {0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e}, KK[5] = {0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0};
    uint32_t x[16], a[2][5];
    for (int i = 0; i < 16; i++) x[i] = p[4 * i] | p[4 * i + 1] << 8 | p[4 * i + 2] << 16 | (uint32_t)p[4 * i + 3] << 24;
    memcpy(a[0], h, 20); memcpy(a[1], h, 20);
    for (int i = 0; i < 80; i++) for (int k = 0; k < 2; k++) {
        uint32_t* v = a[k];
        uint32_t t = v[0] + f(k ? 4 - i / 16 : i / 16, v[1], v[2], v[3]) + x[k ? rr[i] : r[i]] + (k ? KK : K)[i / 16];
        t = rol(t, k ? ss[i] : s[i]) + v[4];
        v[0] = v[4]; v[4] = v[3]; v[3] = rol(v[2], 10); v[2] = v[1]; v[1] = t;
    }
    const uint32_t t = h[1] + a[0][2] + a[1][3];
    h[1] = h[2] + a[0][3] + a[1][4]; h[2] = h[3] + a[0][4] + a[1][0]; h[3] = h[4] + a[0][0] + a[1][1]; h[4] = h[0] + a[0][1] + a[1][2];
    h[0] = t;
    wipe(x, sizeof x);
}
static int checksum(uint8_t out[4], const uint8_t* data, size_t len, const char* suffix) {
    const size_t tail = strlen(suffix), total = len + tail, padded = (total + 9 + 63) / 64 * 64;
    uint8_t* m = calloc(padded, 1);
    if (!m) return 0;
    if (len) memcpy(m, data, len);
    memcpy(m + len, suffix, tail);
    m[total] = 0x80;
    for (int i = 0; i < 8; i++) m[padded - 8 + i] = (uint8_t)((uint64_t)total * 8 >> 8 * i);
    uint32_t h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    for (size_t i = 0; i < padded; i += 64) ripemd160_block(h, m + i);
    for (int i = 0; i < 4; i++) out[i] = (uint8_t)(h[0] >> 8 * i);
    drop(m, padded);
    return 1;
}

size_t pq_base58_text_size(size_t len) { return (len + 4) * 138 / 100 + DIGITS + 2; }

size_t pq_base58_encode(char* out, const uint8_t* data, size_t len, const char* suffix) {
    const size_t size = len + 4, words = size / 3 + 2; // a limb holds more than 29 bits
    uint8_t* all = malloc(size);
    uint32_t* limb = calloc(words, 4); // base 58^5, lowest first
    size_t used = 0, zeros = 0, n = 0;
    if (all && limb && checksum(all + len, data, len, suffix)) {
        if (len) memcpy(all, data, len);
        for (size_t at = 0; at < size;) {
            // the first word takes what is left over, so that all others are full
            const size_t end = at + (at == 0 && size % 4 ? size % 4 : 4);
            uint64_t carry = 0;
            while (at < end) carry = carry << 8 | all[at++];
            for (size_t i = 0; i < used; i++) {
                const uint64_t x = ((uint64_t)limb[i] << 32) + carry;
                carry = x / BLOCK;
                limb[i] = (uint32_t)(x - carry * BLOCK);
            }
            for (; carry; carry /= BLOCK) limb[used++] = (uint32_t)(carry % BLOCK);
        }
        while (zeros < size && all[zeros] == 0) zeros++;
        memset(out, '1', zeros);
        n = zeros;
        for (size_t i = used; i-- > 0;) {
            char digits[DIGITS];
            uint32_t x = limb[i];
            for (int k = DIGITS; k-- > 0; x /= 58) digits[k] = CHARS[x % 58];
            int from = 0;
            if (i == used - 1) while (digits[from] == '1') from++; // the highest limb is never 0
            memcpy(out + n, digits + from, (size_t)(DIGITS - from));
            n += (size_t)(DIGITS - from);
        }
        out[n] = 0;
    }
    drop(all, size); drop(limb, words * 4);
    return n;
}

int pq_base58_decode(uint8_t* out, size_t* out_len, const char* text, size_t len, const char* suffix) {
    const size_t words = len / 5 + 2;
    uint32_t* limb = calloc(words, 4); // base 2^32, lowest first
    uint8_t* all = calloc(len + words * 4, 1);
    size_t used = 0, zeros = 0;
    int result = PQ_BASE58_CHARACTER;
    if (!limb || !all) { result = PQ_BASE58_MEMORY; goto end; }
    for (size_t at = 0; at < len;) {
        const size_t end = at + (at == 0 && len % DIGITS ? len % DIGITS : DIGITS);
        uint64_t carry = 0, scale = 1;
        for (; at < end; scale *= 58) {
            const char* digit = text[at] ? strchr(CHARS, text[at]) : 0;
            if (!digit) goto end;
            carry = carry * 58 + (uint64_t)(digit - CHARS);
            at++;
        }
        for (size_t i = 0; i < used; i++) {
            const uint64_t x = limb[i] * scale + carry;
            limb[i] = (uint32_t)x;
            carry = x >> 32;
        }
        if (carry) limb[used++] = (uint32_t)carry;
    }
    while (zeros < len && text[zeros] == '1') zeros++;
    size_t size = zeros, i = used * 4;
    while (i > 0 && (uint8_t)(limb[(i - 1) / 4] >> 8 * ((i - 1) % 4)) == 0) i--;
    while (i-- > 0) all[size++] = (uint8_t)(limb[i / 4] >> 8 * (i % 4));
    uint8_t sum[4];
    result = PQ_BASE58_CHECKSUM;
    if (size < 4) goto end;
    if (!checksum(sum, all, size - 4, suffix)) { result = PQ_BASE58_MEMORY; goto end; }
    if (memcmp(sum, all + size - 4, 4)) goto end;
    memcpy(out, all, size - 4);
    *out_len = size - 4;
    result = PQ_BASE58_OK;
end:
    drop(limb, words * 4); drop(all, len + words * 4);
    return result;
}
