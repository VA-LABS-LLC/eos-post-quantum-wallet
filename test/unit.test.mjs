// node --test test/unit.test.mjs : the key types inside WharfKit, no chain needed
import {test, before} from 'node:test'
import assert from 'node:assert/strict'
import {Authority, Base58, Bytes, Checksum256, KeyType, PrivateKey, PublicKey, Serializer, Signature, SignedTransaction, Transaction} from '@wharfkit/antelope'
import {decodeCheck, encodeCheck} from '../src/base58.js'
import {installPq, pqTypes, setPqChain, keyId} from '../src/index.js'
import {loadBuilt} from './load-built.mjs'

const digest = Checksum256.hash(Bytes.fromString('a transaction', 'utf8'))
const other = Checksum256.hash(Bytes.fromString('another transaction', 'utf8'))
const flip = (bytes, at) => { const b = bytes.slice(); b[at] ^= 1; return b }

const k1Before = (() => {
    const k = PrivateKey.from('5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3') // the public EOSIO development key
    return {pub: String(k.toPublic()), sig: String(k.signDigest(digest))}
})()
before(async () => { installPq(); console.log('WebAssembly:', (await loadBuilt()).join(' ')) })

test('K1 and R1 keys work as before', () => {
    const k = PrivateKey.from('5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3')
    assert.equal(String(k.toPublic()), k1Before.pub)
    assert.equal(String(k.signDigest(digest)), k1Before.sig)
    for (const type of ['K1', 'R1']) {
        const key = PrivateKey.generate(type), sig = key.signDigest(digest)
        assert.ok(sig.recoverDigest(digest).equals(key.toPublic()))
        assert.ok(sig.verifyDigest(digest, key.toPublic()))
        const again = Serializer.decode({data: Serializer.encode({object: sig}), type: Signature})
        assert.ok(again.equals(sig))
        assert.ok(Serializer.decode({data: Serializer.encode({object: key.toPublic()}), type: PublicKey}).equals(key.toPublic()))
    }
    assert.throws(() => KeyType.from(99), /Unknown/)
    assert.throws(() => KeyType.from('XX'), /Unknown/)
})

test('every post-quantum type', async (t) => {
    for (const type of pqTypes()) await t.test(type, () => {
        const key = PrivateKey.generate(type), pub = key.toPublic()
        assert.equal(pub.data.array.length, 32)
        // strings
        assert.ok(String(pub).startsWith(`PUB_${type}_`))
        assert.ok(PublicKey.from(String(pub)).equals(pub))
        assert.ok(PrivateKey.from(String(key)).data.equals(key.data))
        const sig = key.signDigest(digest)
        assert.ok(Signature.from(String(sig)).equals(sig))
        // binary, on both chains
        for (const [chain, first] of [['spring', 3], ['alcor', 5]]) {
            setPqChain(chain)
            for (const [object, cls] of [[pub, PublicKey], [sig, Signature]]) {
                const data = Serializer.encode({object})
                assert.equal(data.array[0], first + ['MLDSA65', 'SLHDSA128S', 'FNDSA512', 'FNDSA1024', 'MLDSA44', 'MLDSA87', 'MAYO1', 'MAYO2'].indexOf(type))
                assert.ok(Serializer.decode({data, type: cls}).equals(object))
                assert.throws(() => Serializer.decode({data: data.array.slice(0, -1), type: cls}))
            }
        }
        setPqChain('spring')
        // signatures
        assert.ok(sig.recoverDigest(digest).equals(pub))
        assert.ok(sig.verifyDigest(digest, pub))
        assert.throws(() => sig.recoverDigest(other), /does not verify/)
        assert.equal(sig.verifyDigest(other, pub), false)
        for (const at of [0, sig.data.array.length - 1, sig.data.array.length >> 1]) {
            const bad = new Signature(type, new Bytes(flip(sig.data.array, at)))
            assert.equal(bad.verifyDigest(digest, pub), false)
            assert.throws(() => bad.recoverDigest(digest))
        }
        assert.equal(sig.verifyDigest(digest, new PublicKey(type, new Bytes(flip(pub.data.array, 3)))), false)
        // refused
        assert.throws(() => PublicKey.from(String(pub).slice(0, -1) + (String(pub).endsWith('2') ? '3' : '2')), /hecksum/)
        assert.throws(() => PrivateKey.fromString(String(key).slice(0, -1) + (String(key).endsWith('2') ? '3' : '2'), true), /Invalid private key/)
        assert.throws(() => Signature.from(String(sig) + '2'))
        assert.throws(() => Signature.from(`SIG_${type}_` + '2'.repeat(200000)), /length/)
        assert.throws(() => key.sharedSecret(pub), /shared secrets/)
        assert.throws(() => pub.getCompressedKeyBytes(), /key id/)
        assert.throws(() => PublicKey.from({type, compressed: new Uint8Array(33)}), /length/)
    })
})

test('a private key whose halves do not match is refused', () => {
    for (const type of ['FNDSA512', 'FNDSA1024']) {
        const a = PrivateKey.generate(type)
        const bad = new PrivateKey(type, new Bytes(flip(a.data.array, a.data.array.length - 1)))
        assert.throws(() => bad.signDigest(digest), /halves/)
        assert.throws(() => bad.toPublic(), /halves/)
    }
})

test('an authority with several key types keeps the order nodeos wants', () => {
    const keys = ['K1', ...pqTypes()].map((t) => ({key: PrivateKey.generate(t).toPublic(), weight: 1}))
    const auth = Authority.from({threshold: 2, keys: keys.slice().reverse(), accounts: [], waits: []})
    auth.sort?.()
    const types = auth.keys.map((k) => k.key.type)
    assert.deepEqual(types, keys.map((k) => k.key.type))
    assert.ok(auth.keyWeight(keys[1].key) === 1)
    const back = Serializer.decode({data: Serializer.encode({object: auth}), type: Authority})
    assert.ok(back.equals(auth))
})

test('a signed transaction survives packing', () => {
    const tx = Transaction.from({expiration: '2026-12-19T12:00:00', ref_block_num: 1, ref_block_prefix: 2, max_net_usage_words: 0, max_cpu_usage_ms: 0, delay_sec: 0, context_free_actions: [], actions: [], transaction_extensions: []})
    const chain = Checksum256.hash(Bytes.fromString('chain', 'utf8'))
    const key = PrivateKey.generate('FNDSA512')
    const signed = SignedTransaction.from({...tx, signatures: [key.signDigest(tx.signingDigest(chain))]})
    const again = Serializer.decode({data: Serializer.encode({object: signed}), type: SignedTransaction})
    assert.ok(again.signatures[0].recoverDigest(again.transaction.signingDigest(chain)).equals(key.toPublic()))
})

test('Base58 gives the same strings as WharfKit, with leading zeros too', () => {
    for (const size of [1, 4, 32, 33, 239, 898, 1345, 5261]) for (const zeros of [0, 1, 3]) {
        const data = crypto.getRandomValues(new Uint8Array(size))
        data.fill(0, 0, Math.min(zeros, size))
        const text = encodeCheck(data, 'MLDSA65')
        assert.equal(text, Base58.encodeRipemd160Check(new Bytes(data), 'MLDSA65'))
        assert.deepEqual(decodeCheck(text, 'MLDSA65'), data)
        assert.throws(() => decodeCheck(text, 'MLDSA44'), /Checksum/)
        assert.throws(() => decodeCheck(text.slice(0, -1) + (text.at(-1) === '2' ? '3' : '2'), 'MLDSA65'), /Checksum/)
    }
    for (const bad of ['', '1', '0OIl', 'abc def']) assert.throws(() => decodeCheck(bad, 'MLDSA65'))
})
