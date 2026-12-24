// SHA-256's compression function with the instructions every 64-bit iPhone and nearly every 64-bit Android phone has,
// in place of slhdsa-c's portable one. v: the state (8 big-endian words), then the 64-byte block, as slhdsa-c lays them out.
#include <arm_neon.h>
#include <stdint.h>
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
    0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
    0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
    0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
static uint32x4_t load(const uint8_t* p) { return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))); }
void sha2_256_compress(void* v) {
    uint8_t* s = v;
    const uint8_t* m = s + 32;
    const uint32x4_t s0 = load(s), s1 = load(s + 16);
    uint32x4_t a = s0, e = s1, w[4] = {load(m), load(m + 16), load(m + 32), load(m + 48)};
    for (int i = 0; i < 16; i++) {
        const uint32x4_t x = vaddq_u32(w[i & 3], vld1q_u32(K + 4 * i)), old = a;
        a = vsha256hq_u32(a, e, x);
        e = vsha256h2q_u32(e, old, x);
        if (i < 12) w[i & 3] = vsha256su1q_u32(vsha256su0q_u32(w[i & 3], w[(i + 1) & 3]), w[(i + 2) & 3], w[(i + 3) & 3]);
    }
    vst1q_u8(s, vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(a, s0))));
    vst1q_u8(s + 16, vrev32q_u8(vreinterpretq_u8_u32(vaddq_u32(e, s1))));
}
