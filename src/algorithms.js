// The post-quantum account key types with a final standard, in JavaScript (@noble/post-quantum). The others are in
// wasm-algorithms.js. Same names and byte formats as fc (libraries/libfc/include/fc/crypto/elliptic_pq.hpp).
//
// Every entry: name (as in PUB_<name>_...), standard name, sizes of the full public key, the signature and the
// private key as fc stores it, and generate() / publicKey(priv) / sign(priv, digest) / verify(pub, digest, sig).
import {ml_dsa44, ml_dsa65, ml_dsa87} from '@noble/post-quantum/ml-dsa.js'
import {slh_dsa_sha2_128s} from '@noble/post-quantum/slh-dsa.js'
import {randomBytes} from '@noble/post-quantum/utils.js'

// FIPS 204. The private key is the 32-byte seed; messages are signed with the "pure" interface, no context.
function mldsa(name, standard, scheme, publicKey, signature) {
    return {
        name, standard, publicKeySize: publicKey, signatureSize: signature, privateKeySize: 32,
        generate: () => randomBytes(32),
        publicKey: (seed) => scheme.keygen(seed).publicKey,
        sign(seed, digest) {
            const {secretKey} = scheme.keygen(seed)
            try {
                return scheme.sign(digest, secretKey)
            } finally {
                secretKey.fill(0)
            }
        },
        verify: (pub, digest, sig) => scheme.verify(sig, digest, pub),
    }
}

export const algorithms = [
    mldsa('MLDSA65', 'ML-DSA-65', ml_dsa65, 1952, 3309),
    {
        name: 'SLHDSA128S', standard: 'SLH-DSA-SHA2-128s', publicKeySize: 32, signatureSize: 7856, privateKeySize: 64,
        keyIsId: true,
        generate: () => slh_dsa_sha2_128s.keygen().secretKey,
        publicKey: (priv) => slh_dsa_sha2_128s.getPublicKey(priv),
        sign: (priv, digest) => slh_dsa_sha2_128s.sign(digest, priv),
        verify: (pub, digest, sig) => slh_dsa_sha2_128s.verify(sig, digest, pub),
    },
    mldsa('MLDSA44', 'ML-DSA-44', ml_dsa44, 1312, 2420),
    mldsa('MLDSA87', 'ML-DSA-87', ml_dsa87, 2592, 4627),
]
