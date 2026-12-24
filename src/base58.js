// Base58 with the checksum of key and signature strings, for data of several KB. WharfKit's own goes byte by byte, which
// takes 0.1 s for an ML-DSA-65 signature in Node and 5 s in Hermes, the engine of React Native. This one takes three
// bytes and four digits at a time, in plain numbers (Hermes divides large BigInts far too slowly). Same strings; used
// for post-quantum types only.
import {ripemd160} from '@noble/hashes/legacy.js'
import {concatBytes, utf8ToBytes} from '@noble/hashes/utils.js'

const CHARS = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const DIGITS = 4, BLOCK = 58 ** DIGITS, BYTES = 3, LIMB = 256 ** BYTES // BLOCK * LIMB < 2^53
const checksum = (data, suffix) => ripemd160(concatBytes(data, utf8ToBytes(suffix))).subarray(0, 4)

export function encodeCheck(data, suffix) {
    const all = concatBytes(data, checksum(data, suffix))
    const blocks = new Float64Array(Math.ceil(all.length / 2.9) + 1) // base 58^4, lowest first
    let used = 0, zeros = 0
    for (let at = 0; at < all.length;) {
        // the first limb takes what is left over, so that all others are full
        const end = at + (at === 0 ? all.length % BYTES || BYTES : BYTES)
        let carry = 0
        while (at < end) carry = carry * 256 + all[at++]
        for (let i = 0; i < used; i++) {
            const x = blocks[i] * LIMB + carry
            carry = Math.floor(x / BLOCK)
            blocks[i] = x - carry * BLOCK
        }
        for (; carry > 0; carry = Math.floor(carry / BLOCK)) blocks[used++] = carry % BLOCK
    }
    let text = ''
    while (used-- > 0) {
        let x = blocks[used], digits = ''
        for (let i = 0; i < DIGITS; i++) { digits = CHARS[x % 58] + digits; x = Math.floor(x / 58) }
        text += digits
    }
    while (zeros < all.length && all[zeros] === 0) zeros++
    return '1'.repeat(zeros) + text.replace(/^1+/, '')
}

export function decodeCheck(text, suffix) {
    const limbs = new Float64Array(Math.ceil(text.length / 4) + 1) // base 2^24, lowest first
    let used = 0, zeros = 0
    for (let at = 0; at < text.length;) {
        const end = at + (at === 0 ? text.length % DIGITS || DIGITS : DIGITS)
        let carry = 0, scale = 1
        for (; at < end; scale *= 58) {
            const digit = CHARS.indexOf(text[at++])
            if (digit < 0) throw new Error('Invalid Base58 character encountered')
            carry = carry * 58 + digit
        }
        for (let i = 0; i < used; i++) {
            const x = limbs[i] * scale + carry
            carry = Math.floor(x / LIMB)
            limbs[i] = x - carry * LIMB
        }
        if (carry > 0) limbs[used++] = carry
    }
    while (text[zeros] === '1') zeros++
    const number = new Uint8Array(used * BYTES)
    for (let i = 0; i < used; i++) for (let k = 0, x = limbs[i]; k < BYTES; k++, x = Math.floor(x / 256)) number[number.length - 1 - i * BYTES - k] = x % 256
    let first = 0
    while (first < number.length && number[first] === 0) first++
    const all = concatBytes(new Uint8Array(zeros), number.subarray(first))
    if (all.length < 4) throw new Error('Invalid Base58 length')
    const data = all.slice(0, -4), actual = checksum(data, suffix)
    if (actual.some((b, i) => b !== all[data.length + i])) throw new Error('Checksum mismatch')
    return data
}
