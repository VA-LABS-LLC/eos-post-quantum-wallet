// How long the wallet takes: median of 21 runs (5 for SLH-DSA). "sign" is PrivateKey.signDigest, with its self-check.
import {Bytes, Checksum256, PrivateKey, Signature} from '@wharfkit/antelope'
import {installPq, pqTypes} from '../src/index.js'
import {loadBuilt} from './load-built.mjs'
installPq()
await loadBuilt()
const median = (n, f) => {
    const t = []
    for (let i = 0; i < n; i++) { const s = performance.now(); f(i); t.push(performance.now() - s) }
    return t.sort((a, b) => a - b)[n >> 1].toFixed(1).padStart(9)
}
console.log('milliseconds  new key     sign    check  sig text')
for (const type of ['K1', ...pqTypes()]) {
    const n = type === 'SLHDSA128S' ? 5 : 21
    const key = PrivateKey.generate(type), d = (i) => Checksum256.hash(Bytes.fromString(String(i), 'utf8'))
    let sig
    const make = median(n, () => PrivateKey.generate(type).toPublic())
    const sign = median(n, (i) => { sig = key.signDigest(d(i)) })
    const check = median(n, () => sig.recoverDigest(d(n - 1)))
    const text = median(n, () => Signature.from(String(sig)))
    console.log(type.padEnd(11), make, sign, check, text)
}
