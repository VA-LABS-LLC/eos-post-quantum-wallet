// FN-DSA-512, FN-DSA-1024, MAYO-1 and MAYO-2, as C code compiled to WebAssembly (see wasm/build.sh).
//  - FN-DSA is the node's own c-fn-dsa. JavaScript libraries have Falcon round 3, which does not interoperate: the
//    signed input differs, and so does the byte order in which hash output is turned into numbers.
//  - No JavaScript library has the other two. They are candidates for measurement only.
// None of the four is a final standard.
import {shake256} from '@noble/hashes/sha3.js'
import {concatBytes, randomBytes} from '@noble/hashes/utils.js'

const params = {
    FNDSA512: {standard: 'FN-DSA-512', publicKey: 897, signature: 666, secret: 1345, hashedKey: true},
    FNDSA1024: {standard: 'FN-DSA-1024', publicKey: 1793, signature: 1280, secret: 2369, hashedKey: true},
    MAYO1: {standard: 'MAYO-1', publicKey: 1456, signature: 464, secret: 24},
    MAYO2: {standard: 'MAYO-2', publicKey: 2928, signature: 239, secret: 24},
}

/** wasm: the bytes of the module for this type (fndsa512.wasm, mayo1.wasm, ...). */
export async function loadWasmAlgorithm(name, wasm) {
    const p = params[name]
    if (!p) throw new Error(`No WebAssembly build for: ${name}`)
    const module = await WebAssembly.compile(wasm)

    // Every operation gets a new instance and clears its memory afterwards, so no key stays behind.
    function run(operation) {
        const memory = new WebAssembly.Memory({initial: 32}) // 2 MiB; the module grows it if it must
        const random = (at, length) => {
            // getRandomValues fills at most 65536 bytes a call; these schemes ask for far less
            new Uint8Array(memory.buffer, at, length).set(randomBytes(length))
        }
        let value
        const result = (v) => { value = v }
        const {exports} = new WebAssembly.Instance(module, {env: {random, result, memory}})
        // the module has one entry point; wasm/shim.c says what its numbers mean
        const call = (what, argument) => {
            exports.apply(BigInt(what), BigInt(argument), 0n)
            return value
        }
        const malloc = (size) => call(0, size)
        const put = (bytes) => {
            const at = malloc(bytes.length)
            new Uint8Array(memory.buffer, at, bytes.length).set(bytes)
            return at
        }
        const get = (at, length) => new Uint8Array(memory.buffer, at, length).slice()
        const entry = (what) => (...args) => call(what, put(new Uint8Array(Uint32Array.from(args).buffer)))
        try {
            return operation({malloc, keygen: entry(1), sign: entry(2), verify: entry(3)}, put, get)
        } finally {
            new Uint8Array(memory.buffer).fill(0)
        }
    }

    // As in fc, a private key is the scheme's secret key followed by the full public key, since these schemes have no
    // call that derives the one from the other. An FN-DSA secret key ends with a hash of its public key: check it.
    const publicKey = (priv) => {
        const pk = priv.slice(p.secret)
        if (p.hashedKey && shake256(pk, {dkLen: 64}).some((b, i) => b !== priv[p.secret - 64 + i])) {
            throw new Error(`${p.standard} private key: the two halves do not match`)
        }
        return pk
    }
    return {
        name, standard: p.standard, publicKeySize: p.publicKey, signatureSize: p.signature, privateKeySize: p.secret + p.publicKey,
        generate: () => run((c, _put, get) => {
            const pk = c.malloc(p.publicKey), sk = c.malloc(p.secret)
            if (c.keygen(pk, sk) !== 1) throw new Error(`${p.standard} key generation failed`)
            return concatBytes(get(sk, p.secret), get(pk, p.publicKey))
        }),
        publicKey,
        sign: (priv, digest) => run((c, put, get) => {
            const sig = c.malloc(p.signature)
            if (c.sign(sig, p.signature, put(digest), digest.length, put(priv.subarray(0, p.secret))) !== 1) {
                throw new Error(`${p.standard} signing failed`)
            }
            return get(sig, p.signature)
        }),
        verify: (pub, digest, sig) => run((c, put) => c.verify(put(sig), sig.length, put(digest), digest.length, put(pub)) === 1),
    }
}
