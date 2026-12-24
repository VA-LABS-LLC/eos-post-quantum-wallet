// Teaches WharfKit (@wharfkit/antelope 4.0.2) the post-quantum key types, without changing its code.
//
// WharfKit looks every key type up through KeyType.indexFor / KeyType.from and the static and prototype methods
// of PublicKey, PrivateKey and Signature. installPq() wraps those; K1, R1 and WA keep going to the original code.
// All WharfKit packages that share this copy of @wharfkit/antelope (session, contract, signing-request, ...)
// then accept the new keys too.
//
// On chain, as in the node prototype:
//   public key = 32-byte key id: SHA-256 of the full public key (SLH-DSA: the key itself)
//   signature  = full public key || raw signature, over the 32-byte transaction digest
//   "recovering" a key means: check the signature with the key it carries, then return that key's id
import {Bytes, Checksum256, KeyType, PrivateKey, PublicKey, Signature} from '@wharfkit/antelope'
import {sha256} from '@noble/hashes/sha2.js'
import {concatBytes} from '@noble/hashes/utils.js'
import {algorithms as builtin} from './algorithms.js'
import * as base58InJavaScript from './base58.js'

// The binary form of a key starts with its type number, and the two chains number the new types differently:
// Alcor already uses 3 and 4 for its own EM and ED keys. Strings (PUB_..., SIG_...) are the same on both.
const firstIndex = {spring: 3, alcor: 5}
const order = ['MLDSA65', 'SLHDSA128S', 'FNDSA512', 'FNDSA1024', 'MLDSA44', 'MLDSA87', 'MAYO1', 'MAYO2']

const byName = new Map(builtin.map((a) => [a.name, a]))
let base = firstIndex.spring
let installed = false
let base58 = base58InJavaScript

const PUBLIC_KEY_ID_SIZE = 32

/** Add an algorithm that is not in algorithms.js (wasm-algorithms.js, or a hardware signer). */
export function registerAlgorithm(algorithm) {
    if (!order.includes(algorithm.name)) throw new Error(`Not a key type of the chain: ${algorithm.name}`)
    byName.set(algorithm.name, algorithm)
}

/** Replace the Base58 code for post-quantum strings, {encodeCheck, decodeCheck} as in base58.js, by a native one. */
export function setBase58(code) {
    base58 = code
}

/** Which numbering the binary form uses: 'spring' or 'alcor'. Holds for everything serialized after the call. */
export function setPqChain(chain) {
    if (!(chain in firstIndex)) throw new Error(`Unknown chain: ${chain}`)
    base = firstIndex[chain]
}

export const isPqType = (type) => order.includes(type)
export const pqTypes = () => order.filter((name) => byName.has(name))

function algorithm(type) {
    const a = byName.get(type)
    if (!a) throw new Error(`${type} keys need an algorithm that is not loaded`)
    return a
}

// sizes are needed to read binary data even when the algorithm's code is not loaded
const sizes = {
    MLDSA65: [1952, 3309], SLHDSA128S: [32, 7856], FNDSA512: [897, 666], FNDSA1024: [1793, 1280],
    MLDSA44: [1312, 2420], MLDSA87: [2592, 4627], MAYO1: [1456, 464], MAYO2: [2928, 239],
}
/** name -> [full public key, raw signature], in bytes */
export const algorithmSizes = sizes
const signatureSize = (type) => sizes[type][0] + sizes[type][1]

/** Key id of a full public key: what an account permission stores. */
export function keyId(type, fullPublicKey) {
    if (fullPublicKey.length !== sizes[type][0]) throw new Error(`Invalid ${type} public key length`)
    return type === 'SLHDSA128S' ? fullPublicKey.slice() : sha256(fullPublicKey)
}

function parse(value, kind) {
    const parts = value.split('_')
    return parts.length === 3 && parts[0] === kind && isPqType(parts[1]) ? {type: parts[1], text: parts[2]} : undefined
}

function decode(value, kind, expected) {
    const {type, text} = parse(value, kind)
    // Base58 decoding takes time quadratic in the length: refuse oversized strings first
    const size = expected(type)
    if (text.length > Math.ceil((size + 4) * 1.37) + 1) throw new Error(`Invalid ${type} length`)
    const data = new Bytes(base58.decodeCheck(text, type))
    if (data.array.length !== size) throw new Error(`Invalid ${type} length`)
    return {type, data}
}

const isPqString = (value, kind) => typeof value === 'string' && parse(value, kind) !== undefined

export function installPq({chain = 'spring'} = {}) {
    setPqChain(chain)
    if (installed) return
    installed = true

    // --- key types
    for (const name of order) KeyType[name] = name
    const {indexFor, from} = KeyType
    KeyType.indexFor = (value) => (isPqType(value) ? base + order.indexOf(value) : indexFor(value))
    KeyType.from = (value) => {
        if (isPqType(value)) return value
        if (typeof value === 'number' && value >= base && value < base + order.length) return order[value - base]
        return from(value)
    }

    // --- public keys
    const publicFrom = PublicKey.from
    PublicKey.from = function (value) {
        if (isPqString(value, 'PUB')) {
            const {type, data} = decode(value, 'PUB', () => PUBLIC_KEY_ID_SIZE)
            return new PublicKey(type, data)
        }
        const key = publicFrom.call(this, value)
        if (isPqType(key.type) && key.data.array.length !== PUBLIC_KEY_ID_SIZE) throw new Error(`Invalid ${key.type} length`)
        return key
    }
    const publicFromABI = PublicKey.fromABI
    PublicKey.fromABI = function (decoder) {
        const position = decoder.getPosition()
        const type = KeyType.from(decoder.readByte())
        if (isPqType(type)) return new PublicKey(type, new Bytes(decoder.readArray(PUBLIC_KEY_ID_SIZE)))
        decoder.setPosition(position)
        return publicFromABI.call(this, decoder)
    }
    const compressed = PublicKey.prototype.getCompressedKeyBytes
    PublicKey.prototype.getCompressedKeyBytes = function () {
        // a caller wants something to verify with, and a key id is not that
        if (isPqType(this.type)) throw new Error(`${this.type}: a public key on chain is a key id, the full key is in each signature`)
        return compressed.call(this)
    }

    // --- signatures
    const signatureFrom = Signature.from
    Signature.from = function (value) {
        if (isPqString(value, 'SIG')) {
            const {type, data} = decode(value, 'SIG', signatureSize)
            return new Signature(type, data)
        }
        return signatureFrom.call(this, value)
    }
    const signatureFromABI = Signature.fromABI
    Signature.fromABI = function (decoder) {
        const position = decoder.getPosition()
        const type = KeyType.from(decoder.readByte())
        if (isPqType(type)) return new Signature(type, new Bytes(decoder.readArray(signatureSize(type))))
        decoder.setPosition(position)
        return signatureFromABI.call(this, decoder)
    }
    const signatureString = Signature.prototype.toString
    Signature.prototype.toString = function () {
        return isPqType(this.type) ? `SIG_${this.type}_${base58.encodeCheck(this.data.array, this.type)}` : signatureString.call(this)
    }
    const recoverDigest = Signature.prototype.recoverDigest
    Signature.prototype.recoverDigest = function (digest) {
        if (!isPqType(this.type)) return recoverDigest.call(this, digest)
        if (this.data.array.length !== signatureSize(this.type)) throw new Error(`Invalid ${this.type} signature length`)
        const full = this.data.array.slice(0, sizes[this.type][0])
        const raw = this.data.array.slice(sizes[this.type][0])
        if (!algorithm(this.type).verify(full, Checksum256.from(digest).array, raw)) {
            throw new Error(`${this.type} signature does not verify`)
        }
        return new PublicKey(this.type, new Bytes(keyId(this.type, full)))
    }
    const verifyDigest = Signature.prototype.verifyDigest
    Signature.prototype.verifyDigest = function (digest, publicKey) {
        if (!isPqType(this.type)) return verifyDigest.call(this, digest, publicKey)
        // compare the id first: it is cheap, and a signature by another key is not worth checking
        if (publicKey.type !== this.type || this.data.array.length !== signatureSize(this.type)) return false
        const full = this.data.array.slice(0, sizes[this.type][0])
        if (!publicKey.data.equals(new Bytes(keyId(this.type, full)))) return false
        return algorithm(this.type).verify(full, Checksum256.from(digest).array, this.data.array.slice(full.length))
    }

    // --- private keys
    const fromString = PrivateKey.fromString
    PrivateKey.fromString = function (value, ignoreChecksumError = false) {
        if (!isPqString(value, 'PVT')) return fromString.call(this, value, ignoreChecksumError)
        // the original falls back to a K1 key when told to ignore a bad checksum; never do that here
        try {
            const {type, data} = decode(value, 'PVT', (t) => algorithm(t).privateKeySize)
            if (PrivateKey.isAllZero(data)) throw new Error('All-zero private key is not allowed')
            return new PrivateKey(type, data)
        } catch (error) {
            throw new Error(`Invalid private key (${error.message})`)
        }
    }
    const privateString = PrivateKey.prototype.toString
    PrivateKey.prototype.toString = function () {
        return isPqType(this.type) ? `PVT_${this.type}_${base58.encodeCheck(this.data.array, this.type)}` : privateString.call(this)
    }
    const generate = PrivateKey.generate
    PrivateKey.generate = function (type) {
        return isPqType(type) ? new PrivateKey(type, new Bytes(algorithm(type).generate())) : generate.call(this, type)
    }
    const toPublic = PrivateKey.prototype.toPublic
    PrivateKey.prototype.toPublic = function () {
        if (!isPqType(this.type)) return toPublic.call(this)
        return new PublicKey(this.type, new Bytes(keyId(this.type, algorithm(this.type).publicKey(this.data.array))))
    }
    const signDigest = PrivateKey.prototype.signDigest
    PrivateKey.prototype.signDigest = function (digest) {
        if (!isPqType(this.type)) return signDigest.call(this, digest)
        const a = algorithm(this.type)
        const message = Checksum256.from(digest).array
        const full = a.publicKey(this.data.array)
        const raw = a.sign(this.data.array, message)
        // a faulty signature can reveal key material in these schemes, so none leaves unchecked
        if (raw.length !== sizes[this.type][1] || !a.verify(full, message, raw)) throw new Error(`${this.type} signing failed`)
        return new Signature(this.type, new Bytes(concatBytes(full, raw)))
    }
    const sharedSecret = PrivateKey.prototype.sharedSecret
    PrivateKey.prototype.sharedSecret = function (publicKey, options) {
        if (isPqType(this.type)) throw new Error(`${this.type} keys do not support shared secrets`)
        return sharedSecret.call(this, publicKey, options)
    }
}
