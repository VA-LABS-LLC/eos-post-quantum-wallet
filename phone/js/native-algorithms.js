// The wallet's algorithms on top of phone/native: the same interface as src/algorithms.js and src/wasm-algorithms.js.
// call(name, operation, ...Uint8Array): what the app provides. keygen -> [public key, secret key], publicKey -> bytes,
// sign -> bytes, verify -> boolean. In a React Native wallet this is the native module.
import {shake256} from '@noble/hashes/sha3.js'
import {concatBytes} from '@noble/hashes/utils.js'

const params = { // secret: without the public key, which fc appends when the scheme cannot derive it
    MLDSA65: {standard: 'ML-DSA-65', publicKey: 1952, signature: 3309, secret: 32, derive: true},
    SLHDSA128S: {standard: 'SLH-DSA-SHA2-128s', publicKey: 32, signature: 7856, secret: 64, keyIsId: true},
    FNDSA512: {standard: 'FN-DSA-512', publicKey: 897, signature: 666, secret: 1345, append: true, hashedKey: true},
    FNDSA1024: {standard: 'FN-DSA-1024', publicKey: 1793, signature: 1280, secret: 2369, append: true, hashedKey: true},
    MLDSA44: {standard: 'ML-DSA-44', publicKey: 1312, signature: 2420, secret: 32, derive: true},
    MLDSA87: {standard: 'ML-DSA-87', publicKey: 2592, signature: 4627, secret: 32, derive: true},
    MAYO1: {standard: 'MAYO-1', publicKey: 1456, signature: 464, secret: 24, append: true},
    MAYO2: {standard: 'MAYO-2', publicKey: 2928, signature: 239, secret: 24, append: true},
}

// for setBase58. text('encode', bytes, type) -> string, text('decode', string, type) -> bytes, throws on a bad string
export const nativeBase58 = (text) => ({encodeCheck: (data, type) => text('encode', data, type), decodeCheck: (value, type) => text('decode', value, type)})

export const nativeAlgorithms = (call) => Object.entries(params).map(([name, p]) => ({
    name, standard: p.standard, publicKeySize: p.publicKey, signatureSize: p.signature, keyIsId: p.keyIsId,
    privateKeySize: p.secret + (p.append ? p.publicKey : 0),
    generate() {
        const [pk, sk] = call(name, 'keygen')
        return p.append ? concatBytes(sk, pk) : sk
    },
    publicKey(priv) {
        if (p.derive) return call(name, 'publicKey', priv)
        if (p.keyIsId) return priv.slice(32)
        const pk = priv.slice(p.secret)
        if (p.hashedKey && shake256(pk, {dkLen: 64}).some((b, i) => b !== priv[p.secret - 64 + i])) {
            throw new Error(`${p.standard} private key: the two halves do not match`)
        }
        return pk
    },
    sign: (priv, digest) => call(name, 'sign', priv.slice(0, p.secret), digest),
    verify: (pub, digest, sig) => call(name, 'verify', pub, digest, sig),
}))
