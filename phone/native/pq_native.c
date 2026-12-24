#include "pq_native.h"
#include <Security/SecRandom.h>
#include <stdlib.h>

// the only source of randomness of all eight; a signature with bad randomness can give the key away, so stop instead
void js_random(uint8_t* out, size_t len) { if (SecRandomCopyBytes(kSecRandomDefault, len, out) != errSecSuccess) abort(); }
int fc_mldsa_randombytes(uint8_t* out, size_t len) { js_random(out, len); return 0; }

#define D(N)                                                                                         \
    int pq_##N##_keygen(uint8_t*, uint8_t*);                                                         \
    int pq_##N##_sign(uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);                     \
    int pq_##N##_verify(const uint8_t*, size_t, const uint8_t*, size_t, const uint8_t*);             \
    int pq_##N##_publickey(uint8_t*, const uint8_t*);
D(MLDSA65) D(SLHDSA128S) D(FNDSA512) D(FNDSA1024) D(MLDSA44) D(MLDSA87) D(MAYO1) D(MAYO2)
#define A(N, PK, SK, SIG, P) {#N, PK, SK, SIG, pq_##N##_keygen, pq_##N##_sign, pq_##N##_verify, P}
const pq_algorithm pq_algorithms[8] = {
    A(MLDSA65, 1952, 32, 3309, pq_MLDSA65_publickey), A(SLHDSA128S, 32, 64, 7856, 0),
    A(FNDSA512, 897, 1345, 666, 0),                   A(FNDSA1024, 1793, 2369, 1280, 0),
    A(MLDSA44, 1312, 32, 2420, pq_MLDSA44_publickey), A(MLDSA87, 2592, 32, 4627, pq_MLDSA87_publickey),
    A(MAYO1, 1456, 24, 464, 0),                       A(MAYO2, 2928, 24, 239, 0),
};
