// The wallet against a real node: a local one-node chain with the prototype's nodeos and system contract.
//   BIN=<nodeos, cleos> CONTRACTS=<built system contracts> CHAIN=spring|alcor node test/chain.mjs
// Every key is a throwaway of this local chain; the genesis key is the published EOSIO development key.
import {execFileSync, spawn} from 'node:child_process'
import {mkdtempSync, openSync, readFileSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {APIClient, Authority, Bytes, Checksum256, PrivateKey, PublicKey, Signature, SignedTransaction} from '@wharfkit/session'
import {installPq, pqTypes} from '../src/index.js'
import {bootChain, check, dev, genesis, result, sleep} from './boot.mjs'
import {loadBuilt} from './load-built.mjs'

const {BIN, CONTRACTS, CHAIN = 'spring'} = process.env
installPq({chain: CHAIN})
await loadBuilt()

const url = 'http://127.0.0.1:8888'
const dir = mkdtempSync(join(tmpdir(), 'wallet-pq-'))
// an expected refusal: the error has to be the one meant, not just any
const refused = async (name, pattern, f) => {
    try {
        await f()
        check(name, false, 'was accepted')
    } catch (e) {
        const text = [e.message, e.details?.map?.((d) => d.message).join(' '), JSON.stringify(e.error ?? '')].join(' ')
        check(name, pattern.test(text), text.slice(0, 160).replace(/\s+/g, ' '))
    }
}

// ---- start the node
writeFileSync(join(dir, 'genesis.json'), JSON.stringify(genesis(CHAIN)))
const log = openSync(join(dir, 'nodeos.log'), 'w')
const node = spawn(`${BIN}/nodeos`, ['-e', '-p', 'eosio', '--data-dir', join(dir, 'data'), '--config-dir', join(dir, 'config'),
    '--genesis-json', join(dir, 'genesis.json'), '--plugin', 'eosio::chain_api_plugin', '--plugin', 'eosio::producer_api_plugin',
    '--http-server-address', '127.0.0.1:8888', '--chain-state-db-size-mb', '1024', '--wasm-runtime', 'eos-vm-jit',
    '--signature-provider', `${dev.toPublic().toLegacyString()}=KEY:${dev.toWif()}`], {stdio: ['ignore', log, log]})
process.on('exit', () => node.kill('SIGKILL'))
const client = new APIClient({url})
for (let i = 0; ; i++) {
    try { await client.v1.chain.get_info(); break } catch (e) {
        if (i > 60) { console.log(readFileSync(join(dir, 'nodeos.log'), 'utf8').slice(-3000)); throw e }
        await sleep(500)
    }
}
const {post, chain, session, eosio, auth, single, keysOf, balance, transfer, updateauth, create} = await bootChain({url, CONTRACTS})
console.log(`chain is up (${CHAIN})`)

const cleos = (...args) => execFileSync(`${BIN}/cleos`, ['-u', url, '--no-auto-keosd', ...args], {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']})
const median = (a) => a.slice().sort((x, y) => x - y)[a.length >> 1]
const figures = []

// ---- one old account per key type
let n = 0
for (const type of ['K1', ...pqTypes()]) {
    const account = `user${'abcdefghij'[n++]}`
    const oldKey = PrivateKey.generate('K1'), key = PrivateKey.generate(type), pub = key.toPublic()
    await create(account, oldKey.toPublic())
    const old = session(account, oldKey), wallet = session(account, key)

    // the move: active first, then owner with the old owner key
    await old.transact({action: updateauth(account, 'active', 'owner', single(pub))})
    check(`${type}: an old account takes the new key as active`, (await keysOf(account, 'active')).join() === String(pub), `${String(pub).slice(0, 28)}...`)
    await refused(`${type}: the old key no longer signs`, /unsatisfied|irrelevant|provided keys/i, () => old.transact({action: transfer(account, '1.0000 EOS', 'old')}))
    await wallet.transact({action: transfer(account)})
    check(`${type}: a transfer signed by the wallet arrives`, (await balance(account)) === '99.0000 EOS')
    await session(account, oldKey, 'owner').transact({action: updateauth(account, 'owner', '', single(pub))})
    check(`${type}: owner moved too`, (await keysOf(account, 'owner')).join() === String(pub))

    // what it costs, and how long the wallet takes
    const net = [], cpu = [], sign = []
    for (let i = 0; i < 15; i++) {
        const r = (await wallet.transact({action: transfer(account, '0.0001 EOS', `n${i}`.padEnd(4))})).response.processed
        net.push(r.receipt.net_usage_words * 8)
        cpu.push(r.receipt.cpu_usage_us)
        const t = performance.now()
        key.signDigest(Checksum256.hash(Bytes.fromString(`${i}`, 'utf8')))
        sign.push(performance.now() - t)
    }
    figures.push({type, net: median(net), cpu: median(cpu), sign: median(sign)})
    if (type === 'K1') continue

    // what the node must refuse. The wallet's signature, for another transaction and with one changed bit
    const {signatures, resolved} = await wallet.transact({action: transfer(account, '1.0000 EOS', 'a')}, {broadcast: false})
    const other = await wallet.transact({action: transfer(account, '2.0000 EOS', 'b')}, {broadcast: false})
    const send = (transaction, s) => client.v1.chain.send_transaction(SignedTransaction.from({...transaction, signatures: s}))
    await refused(`${type}: a signature of another transaction is refused`, /does not verify/i, () => send(other.resolved.transaction, signatures))
    const bad = signatures[0].data.array.slice()
    bad[bad.length - 20] ^= 4
    await refused(`${type}: a changed signature is refused`, /does not verify/i, () => send(resolved.transaction, [new Signature(type, new Bytes(bad))]))
    await send(resolved.transaction, signatures)
    check(`${type}: the unchanged one is accepted`, true)

    // the node's C++ code against the wallet's, both ways
    const out = cleos('create', 'key', '--key-type', type, '--to-console')
    const cppPrivate = out.match(/Private key: (\S+)/)[1], cppPublic = out.match(/Public key: (\S+)/)[1]
    const cppKey = PrivateKey.from(cppPrivate)
    check(`${type}: a key made by cleos gives the same public key in the wallet`, String(cppKey.toPublic()) === cppPublic)
    check(`${type}: strings survive the round trip`, String(PrivateKey.from(cppPrivate)) === cppPrivate && String(PublicKey.from(cppPublic)) === cppPublic)
    const tx = resolved.transaction
    const json = join(dir, 'tx.json')
    writeFileSync(json, JSON.stringify({...JSON.parse(JSON.stringify(tx)), signatures: [], context_free_data: []}))
    const signed = JSON.parse(cleos('sign', json, '-c', String(chain.id), '-k', cppPrivate))
    const cppSignature = Signature.from(signed.signatures[0])
    check(`${type}: the wallet verifies a signature made by cleos`, String(cppSignature.recoverDigest(tx.signingDigest(chain.id))) === cppPublic)
    const back = JSON.parse(cleos('sign', json, '-c', String(chain.id), '-k', String(key)))
    check(`${type}: cleos takes the wallet's private key and gets the same public key`,
        String(Signature.from(back.signatures[0]).recoverDigest(tx.signingDigest(chain.id))) === String(pub))
    const created = `new${'abcdefghij'[n]}`
    await create(created, cppPublic)
    check(`${type}: a new account starts with a key made by cleos`, (await keysOf(created, 'active')).join() === cppPublic)
}

// ---- several key types in one permission
{
    const all = ['K1', ...pqTypes()].map((type) => PrivateKey.generate(type))
    const first = PrivateKey.generate('K1')
    await create('mixed', first.toPublic())
    const authority = Authority.from({threshold: 2, keys: all.map((k) => ({key: k.toPublic(), weight: 1})).reverse(), accounts: [], waits: []})
    await session('mixed', first).transact({action: updateauth('mixed', 'active', 'owner', authority)})
    check('one permission holds all key types, in the order the node wants', (await keysOf('mixed', 'active')).length === all.length)
    const {resolved} = await session('mixed', all[0]).transact({action: transfer('mixed')}, {broadcast: false})
    const digest = resolved.transaction.signingDigest(chain.id)
    const by = (...keys) => client.v1.chain.send_transaction(SignedTransaction.from({...resolved.transaction, signatures: keys.map((k) => k.signDigest(digest))}))
    const fndsa = all.find((k) => k.type === 'FNDSA512'), mldsa = all.find((k) => k.type === 'MLDSA65')
    await refused('2 signatures of 10 keys: one signature is not enough', /unsatisfied|not have signatures|provided keys/i, () => by(fndsa))
    await by(fndsa, mldsa)
    check('2 signatures of 10 keys: two different algorithms together are', (await balance('mixed')) === '99.0000 EOS')
    const required = (await post('/v1/chain/get_required_keys', {transaction: resolved.transaction, available_keys: [fndsa, mldsa].map((k) => String(k.toPublic()))})).required_keys
    check('the node names the keys it needs (get_required_keys)', required.length === 2)
}

console.log('\ntype        NET (B)  CPU (us)  wallet signs (ms)')
for (const f of figures) console.log(`${f.type.padEnd(11)} ${String(f.net).padStart(6)}  ${String(f.cpu).padStart(7)}  ${f.sign.toFixed(1).padStart(8)}`)
console.log(`\n${result.passed} passed, ${result.failed} failed`)
process.exit(result.failed ? 1 : 0)
