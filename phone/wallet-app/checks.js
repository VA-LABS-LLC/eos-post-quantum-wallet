// What the app checks by itself, without a person: keys of every type, made, listed, used through a WharfKit session
// plugin, deleted. Keys with protection 'unlocked' only, since nobody is there to show a face.
import {Action, Checksum256, PublicKey, Serializer, Signature, Transaction} from '@wharfkit/antelope'
import {createKey, deleteKey, isPqType, listKeys, pqTypes, signDigest, support} from 'react-native-pq-prototype'
import {PqKeyStoreWalletPlugin} from 'react-native-pq-prototype/src/session'
import {algorithms as inJavaScript} from 'react-native-pq-prototype/lib/algorithms'

const now = () => globalThis.performance.now()
const ms = (x) => (x < 10 ? x.toFixed(1) : x.toFixed(0)).padStart(8)
export const chainId = Checksum256.hash('09')
export const transfer = (i) => Transaction.from({expiration: '2026-12-31T00:00:00', ref_block_num: i, ref_block_prefix: 7, max_net_usage_words: 0, max_cpu_usage_ms: 0, delay_sec: 0,
    context_free_actions: [], transaction_extensions: [], actions: [Action.from({account: 'eosio.token', name: 'transfer', authorization: [{actor: 'alice', permission: 'active'}], data: '0000000000855c340000000000000e3d102700000000000004454f530000000000'})]})
export const vector = (type, pub, tx, sig) =>
    JSON.stringify({type, pub: String(pub), chain: chainId.hexString, transaction: {...JSON.parse(JSON.stringify(tx)), signatures: [String(sig)], context_free_data: []}})

export async function runChecks(log, saveVector) {
    let checks = 0
    const must = (ok, what) => { if (!ok) throw new Error(`FAILED: ${what}`); checks++ }
    const refused = async (code, f, what) => { let e; try { await f() } catch (x) { e = x } must(e && (!code || e.code === code), `${what}: ${e ? `${e.code} ${e.message}` : 'accepted'}`) }
    const offers = await support()
    log(`enclave ${offers.enclave}, passcode ${offers.passcode}`)
    must(Object.keys(globalThis.__pqKeys).sort().join() === 'decode,encode,verify', 'JavaScript gets three functions')
    // not those a person makes with the buttons meanwhile
    const mine = async () => (await listKeys()).filter((k) => k.protection === 'unlocked').length, before = await mine()
    log('type        kept in    new key    sign')
    for (const type of pqTypes()) {
        let t = now()
        const key = await createKey(type, {protection: 'unlocked'})
        const made = now() - t
        must(key.type === type && key.publicKey.type === type && isPqType(type), `${type}: key`)
        must(key.storage === (offers.enclave && /^MLDSA(65|87)$/.test(type) ? 'enclave' : 'keychain'), `${type}: storage`)
        must(Object.keys(key).sort().join() === 'created,protection,publicKey,storage,type', `${type}: nothing else comes back`)
        must((await listKeys()).some((k) => k.publicKey.equals(key.publicKey)), `${type}: listed`)

        const plugin = new PqKeyStoreWalletPlugin({publicKey: key.publicKey}), times = []
        let tx, sig
        for (let i = 0; i < 7; i++) {
            tx = transfer(i)
            t = now()
            ;[sig] = (await plugin.sign({transaction: tx}, {chain: {id: chainId}})).signatures
            times.push(now() - t)
        }
        const digest = tx.signingDigest(chainId)
        must(sig.recoverDigest(digest).equals(key.publicKey), `${type}: the signature names the key`)
        must(sig.verifyDigest(digest, key.publicKey), `${type}: verifies`)
        must(!sig.verifyDigest(transfer(99).signingDigest(chainId), key.publicKey), `${type}: not for another transaction`)
        const js = inJavaScript.find((a) => a.name === type)
        if (js) must(js.verify(sig.data.array.slice(0, js.publicKeySize), digest.array, sig.data.array.slice(js.publicKeySize)), `${type}: the JavaScript code agrees`)
        must(String(Serializer.decode({data: Serializer.encode({object: sig}), type: Signature})) === String(sig), `${type}: bytes`)
        const restored = new PqKeyStoreWalletPlugin()
        restored.data = JSON.parse(JSON.stringify(plugin.data))
        must((await restored.sign({transaction: tx}, {chain: {id: chainId}})).signatures[0].verifyDigest(digest, key.publicKey), `${type}: a restored session signs`)
        saveVector(vector(type, key.publicKey, tx, sig))

        const both = await Promise.allSettled([signDigest(key.publicKey, digest), signDigest(key.publicKey, digest)])
        must(both.some((x) => x.status === 'fulfilled') && both.every((x) => x.status === 'fulfilled' || x.reason.code === 'busy'), `${type}: two at once`)
        must(await deleteKey(key.publicKey), `${type}: deleted`)
        must(!(await deleteKey(key.publicKey)), `${type}: deleted only once`)
        await refused('not_found', () => signDigest(key.publicKey, digest), `${type}: signing with a deleted key`)
        log(type.padEnd(12) + key.storage.padEnd(9) + ms(made) + ms(times.sort((a, b) => a - b)[3]))
    }
    must((await mine()) === before, 'nothing left behind')
    await refused('unsupported', () => createKey('K1', {protection: 'unlocked'}), 'a K1 key')
    await refused('unsupported', () => createKey('MLDSA44', {protection: 'none'}), 'an unknown protection')
    if (!offers.passcode) for (const type of pqTypes()) await refused('no_passcode', () => createKey(type), `${type}: a protected key without a passcode`)
    const {__pqKeys: native} = globalThis
    for (const bad of [{buffer: new ArrayBuffer(4), byteOffset: 0, byteLength: 9999}, {buffer: new ArrayBuffer(4), byteOffset: -1, byteLength: 2}, {}, null, 'x'])
        await refused(undefined, () => native.encode(bad, 'K1'), 'encode of something else')
    must(!native.verify('MLDSA44', new Uint8Array(3), new Uint8Array(32), new Uint8Array(3)), 'short input does not verify')
    log(`PASS ${checks} checks`)
}
