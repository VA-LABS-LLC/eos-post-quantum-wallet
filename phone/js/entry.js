// What the test app runs inside Hermes, the JavaScript engine of React Native: the wallet's own code with the native
// algorithms, and for comparison the algorithms that exist in JavaScript. Keys are made here and thrown away.
import './shims.js'
import {Action, Bytes, Checksum256, PrivateKey, PublicKey, Serializer, Signature, Transaction} from '@wharfkit/antelope'
import * as slowBase58 from '../../src/base58.js'
import {installPq, pqTypes, registerAlgorithm, setBase58} from '../../src/install.js'
import {algorithms as inJavaScript} from '../../src/algorithms.js'
import {nativeAlgorithms, nativeBase58} from './native-algorithms.js'

const host = globalThis.host
const log = (s) => host.log(s)
const median = (n, f) => {
    const t = []
    for (let i = 0; i < n; i++) { const a = host.now(); f(i); t.push(host.now() - a) }
    return t.sort((x, y) => x - y)[n >> 1]
}
const ms = (x, n = 9) => (x < 10 ? x.toFixed(2) : x.toFixed(0)).padStart(n)
let checks = 0
const must = (ok, what) => { if (!ok) throw new Error(`FAILED: ${what}`); checks++ }

try {
    installPq({chain: 'spring'})
    const native = nativeAlgorithms(host.pq)
    native.forEach(registerAlgorithm)
    const fast = nativeBase58(host.text)
    setBase58(fast)
    const digest = (i) => Checksum256.hash(Bytes.from(Uint8Array.of(i, 1, 2, 3)))

    log('1. native code called from JavaScript, ms')
    log('type          new key     sign    check')
    for (const a of native) {
        const n = host.quick ? 3 : a.name === 'SLHDSA128S' ? 5 : 101
        let priv, sig
        const make = median(Math.min(n, 21), () => { priv = a.generate() })
        const pub = a.publicKey(priv), d = digest(0).array
        const sign = median(n, () => { sig = a.sign(priv, d) })
        const check = median(n, () => must(a.verify(pub, d, sig), a.name))
        sig[50] ^= 1
        must(!a.verify(pub, d, sig), `${a.name}: changed signature`)
        log(a.name.padEnd(12) + ms(make) + ms(sign) + ms(check))
    }

    log('2. the same in JavaScript (Hermes, no native code), ms')
    for (const a of inJavaScript) {
        if (a.name === 'SLHDSA128S' && !host.slow) { log('SLHDSA128S   left out: minutes for one signature'); continue }
        const other = native.find((x) => x.name === a.name), slow = a.name === 'SLHDSA128S', n = slow || host.quick ? 1 : 5
        let priv, sig
        const make = median(slow ? 1 : n, () => { priv = a.generate() })
        const pub = a.publicKey(priv), d = digest(0).array
        const sign = median(n, () => { sig = a.sign(priv, d) })
        const check = median(n, () => must(a.verify(pub, d, sig), a.name))
        must(other.verify(pub, d, sig), `${a.name}: native verifies JavaScript`)
        must(a.verify(pub, d, other.sign(priv, d)), `${a.name}: JavaScript verifies native`)
        log(a.name.padEnd(12) + ms(make) + ms(sign) + ms(check))
    }

    log('3. WharfKit, native algorithms: one transfer, ms')
    log('type         sign+check  to text    total  from text  text in JS')
    const refuses = (text, type) => { try { fast.decodeCheck(text, type) } catch { return true } return false }
    const transaction = (i) => Transaction.from({expiration: '2026-12-31T00:00:00', ref_block_num: i, ref_block_prefix: 7, max_net_usage_words: 0, max_cpu_usage_ms: 0, delay_sec: 0,
        context_free_actions: [], transaction_extensions: [], actions: [Action.from({account: 'eosio.token', name: 'transfer', authorization: [{actor: 'alice', permission: 'active'}], data: '0000000000855c340000000000000e3d102700000000000004454f530000000000'})]})
    const chainId = Checksum256.hash(Bytes.from(Uint8Array.of(9)))
    for (const type of ['K1', ...pqTypes()]) {
        const key = PrivateKey.generate(type), pub = String(key.toPublic()), n = host.quick ? 1 : 5
        let sig, text, bytes
        const sign = median(n, (i) => { sig = key.signDigest(transaction(i).signingDigest(chainId)) })
        const toText = median(n, () => { text = String(sig) })
        const fromText = median(n, () => { Signature.from(text) })
        let inJs = 0
        if (type !== 'K1') {
            let same
            inJs = median(Math.min(n, 3), () => { same = slowBase58.encodeCheck(sig.data.array, type) })
            must(`SIG_${type}_${same}` === text, `${type}: native text is the same as JavaScript's`)
            const body = text.split('_')[2]
            must(refuses(body.slice(0, 9) + (body[9] === '2' ? '3' : '2') + body.slice(10), type), `${type}: changed text`)
            must(refuses(body, 'K1') && refuses(body.slice(0, -1), type) && refuses('0' + body, type), `${type}: bad text`)
        }
        bytes = Serializer.encode({object: sig})
        must(String(Serializer.decode({data: bytes, type: Signature})) === text, `${type}: bytes`)
        must(String(Signature.from(text)) === text && String(PrivateKey.from(String(key)).toPublic()) === pub && PublicKey.from(pub).type === type, `${type}: text`)
        must(String(sig.recoverDigest(transaction(n - 1).signingDigest(chainId))) === pub, `${type}: recover`)
        log(type.padEnd(12) + ms(sign, 11) + ms(toText) + ms(sign + toText) + ms(fromText, 11) + (type === 'K1' ? '' : ms(inJs, 12)))
        // for the check against the node (phone/check-node.sh)
        host.vector(JSON.stringify({type, pub, chain: chainId.hexString, transaction: {...JSON.parse(JSON.stringify(transaction(n - 1))), signatures: [text], context_free_data: []}}))
    }
    log(`PASS ${checks} checks`)
} catch (e) {
    log(`ERROR ${e?.message}\n${String(e?.stack).slice(0, 1500)}`)
}
