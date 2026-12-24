// What a producer needs around its post-quantum keys: registering them with the command line tools, block keys held by
// keosd, peer keys with which producers' nodes find and recognise each other, and reading the blocks back through state
// history (SHiP).
//   BIN=<nodeos, cleos, keosd, spring-util> SHIP=<ship_streamer> CONTRACTS=<built system contracts> CHAIN=spring|alcor \
//     [DIR=...] node test/bp.mjs
// Node 0 starts the chain and serves the API; node 7 serves SHiP; nodes 1 to 4 host 21 elected producers (on Alcor 1, 2 and
// 4: every node checks every vote, at 5 blocks a second too much for one machine with more); node 4 signs its blocks
// through keosd. With gossip on, the others are told about node 1 only and must find each other. Nodes 5 and 6 test connections that need a known key. All on one machine. About 25 minutes.
// Every key is a throwaway of this chain, kept in files under DIR, never in the output.
import {execFileSync, spawn} from 'node:child_process'
import {existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {ABI, PrivateKey, PublicKey, Serializer} from '@wharfkit/session'
import {installPq, pqTypes} from '../src/index.js'
import {bootChain, check, dev, genesis, result, sleep} from './boot.mjs'
import {loadBuilt} from './load-built.mjs'

const {BIN, SHIP, CONTRACTS, CHAIN = 'spring'} = process.env
const DIR = process.env.DIR ?? mkdtempSync(join(tmpdir(), 'bp-pq-'))
installPq({chain: CHAIN})
await loadBuilt()
const SLOT = CHAIN === 'alcor' ? 200 : 500, REPEAT = CHAIN === 'alcor' ? 30 : 12, ROUND = 21 * REPEAT
const EPOCH = Date.UTC(CHAIN === 'alcor' ? 2025 : 2000, 0)
const HOSTS = CHAIN === 'alcor' ? [1, 2, 4] : [1, 2, 3, 4], OTHERS = HOSTS.filter((i) => i !== 4)
const t0 = Date.now()
const say = (text) => console.log(`--- ${((Date.now() - t0) / 60000).toFixed(1)} min: ${text}`)
const hide = (text) => String(text).replace(/PVT_\w+|\b5[HJK][1-9A-HJ-NP-Za-km-z]{48,50}\b/g, '***')
async function until(what, f, seconds = 900) {
    const end = Date.now() + seconds * 1000
    for (;;) {
        try {
            const v = await f()
            if (v) return v
        } catch {}
        if (Date.now() > end) { console.log(`timed out: ${what}`); return null }
        await sleep(500)
    }
}
async function must(what, f, seconds) {
    const v = await until(what, f, seconds)
    check(what, v)
    if (!v) { await stopAll(); console.log(`\n${result.passed} passed, ${result.failed} failed, stopped early`); process.exit(1) }
    return v
}
function run(program, args, {ok = true} = {}) {
    try {
        return execFileSync(`${BIN}/${program}`, args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 1 << 26})
    } catch (e) {
        if (!ok) return null
        throw new Error(hide(`${program} ${args.join(' ')}: ${e.stderr ?? ''} ${e.stdout ?? ''}`).slice(0, 1500))
    }
}
const field = (text, name) => text.match(new RegExp(`^${name}: (\\S+)$`, 'm'))[1]

// ---- producers; their finalizer keys come from spring-util, as a producer would make them
const TYPES = pqTypes().filter((t) => t !== 'SLHDSA128S')
const pick = (i) => TYPES[i % TYPES.length]
mkdirSync(join(DIR, 'keys'), {recursive: true, mode: 0o700})
const fromCleos = (type) => PrivateKey.from(field(run('cleos', ['create', 'key', '--key-type', type, '--to-console']), 'Private key'))
const producers = [...'abcdefghijklmnopqrstu'].map((c, i) => {
    const name = `producer${c}`, file = join(DIR, 'keys', `${name}.finalizer`)
    rmSync(file, {force: true})
    const bls = run('spring-util', ['bls', 'create', 'key', '--to-console'])
    run('spring-util', ['pq-finalizer', 'create', 'key', '--key-type', pick(i + 3), '--file', file])
    const make = i === 0 ? fromCleos : (type) => PrivateKey.generate(type)
    return {
        name, node: i < 8 ? 4 : OTHERS[i % OTHERS.length], account: make(pick(i + 1)), block: make(pick(i)), block2: make(pick(i + 4)), peer: make(pick(i + 2)),
        bls: {priv: field(bls, 'Private key'), pub: field(bls, 'Public key'), pop: field(bls, 'Proof of Possession')},
        fin: {file, priv: field(readFileSync(file, 'utf8'), 'Private key'), pub: field(readFileSync(file, 'utf8'), 'Finalizer key')},
    }
})
check('spring-util does not overwrite a key file', run('spring-util', ['pq-finalizer', 'create', 'key', '--file', producers[0].fin.file], {ok: false}) === null)
const proof = (p) => run('spring-util', ['pq-finalizer', 'create', 'proof', '--file', p.fin.file, '--finalizer', p.name, '--bls-key', p.bls.pub])
check('spring-util names the same public key for the proof', field(proof(producers[0]), 'Finalizer key') === producers[0].fin.pub)

// ---- keosd with the block keys of node 4
const KEOSD = 'http://127.0.0.1:18999'
rmSync(join(DIR, 'keosd'), {recursive: true, force: true})
mkdirSync(join(DIR, 'keosd'), {recursive: true, mode: 0o700})
const procs = {}
const launch = (name, program, args) => {
    const log = openSync(join(DIR, `${name}.log`), 'a')
    const p = spawn(`${BIN}/${program}`, args, {stdio: ['ignore', log, log]})
    p.done = new Promise((r) => p.on('exit', r))
    return (procs[name] = p)
}
const stopAll = () => Promise.all(Object.values(procs).map((p) => { if (p.exitCode === null) p.kill('SIGTERM'); return p.done }))
process.on('exit', () => Object.values(procs).forEach((p) => p.kill('SIGKILL')))
const keosd = async (path, body) => {
    const r = await fetch(`${KEOSD}/v1/wallet/${path}`, {method: 'POST', body: JSON.stringify(body)})
    const answer = await r.json()
    if (!r.ok) throw new Error(`keosd ${path}: ${hide(JSON.stringify(answer)).slice(0, 300)}`)
    return answer
}
launch('keosd', 'keosd', ['--data-dir', join(DIR, 'keosd'), '--config-dir', join(DIR, 'keosd'), '--http-server-address', '127.0.0.1:18999', '--unlock-timeout', '1000000'])
await must('keosd answers', async () => Array.isArray(await keosd('list_wallets', {})), 30)
await keosd('create', 'bp')
const k1 = PrivateKey.generate('K1')
for (const key of [k1, ...producers.filter((p) => p.node === 4).map((p) => p.block), producers[0].account]) await keosd('import_key', ['bp', String(key)])
{
    console.log('\nkeosd, one signature through HTTP   median ms   95 %   worst')
    const digest = 'ab'.repeat(32)
    for (const key of [k1, ...producers.slice(0, 8).map((p) => p.block)]) {
        const ms = []
        for (let n = 0; n < 220; n++) {
            const t = performance.now()
            await keosd('sign_digest', [digest, String(key.toPublic())])
            if (n >= 20) ms.push(performance.now() - t)
        }
        ms.sort((a, b) => a - b)
        console.log(`${key.type.padEnd(34)} ${ms[100].toFixed(2).padStart(10)} ${ms[190].toFixed(2).padStart(7)} ${ms[199].toFixed(2).padStart(7)}`)
    }
    console.log('')
}

// ---- nodes
const http = (i) => 18880 + i, p2p = (i) => 19870 + i, SHIP_AT = '127.0.0.1:18890'
const provider = (key) => `signature-provider = ${key.toPublic()}=KEY:${key}`
function config(i, {gossip = false, keosdTimeout, extra = []} = {}) {
    const lines = [`http-server-address = 127.0.0.1:${http(i)}`, `p2p-listen-endpoint = 127.0.0.1:${p2p(i)}`, `agent-name = node${i}`,
        'plugin = eosio::chain_api_plugin', 'plugin = eosio::net_api_plugin', 'p2p-max-nodes-per-host = 30', 'connection-cleanup-period = 5', 'chain-state-db-size-mb = 1024',
        'wasm-runtime = eos-vm-jit', `vote-threads = ${i < 5 ? 2 : 0}`, `chain-threads = ${i < 5 ? 2 : 1}`, `net-threads = ${i < 5 ? 2 : 1}`, 'http-max-response-time-ms = 5000', 'max-transaction-time = 150']
    if (i > 0 && i < 5) lines.push(`p2p-peer-address = 127.0.0.1:${p2p(0)}`)
    if (gossip && i > 1) lines.push(`p2p-peer-address = 127.0.0.1:${p2p(1)}`) // only nodes with gossip on pass it on
    if (i === 0) lines.push('producer-name = eosio', 'enable-stale-production = true', 'plugin = eosio::producer_api_plugin', provider(dev))
    if (i === 7) lines.push(`p2p-peer-address = 127.0.0.1:${p2p(0)}`, 'plugin = eosio::state_history_plugin', `state-history-endpoint = ${SHIP_AT}`, 'trace-history = true', 'chain-state-history = true')
    if (keosdTimeout) lines.push(`keosd-provider-timeout = ${keosdTimeout}`)
    for (const p of producers.filter((x) => x.node === i)) {
        lines.push(`producer-name = ${p.name}`, `signature-provider = ${p.bls.pub}=KEY:${p.bls.priv}`, `finalizer-pq-key = ${p.bls.pub}=KEY:${p.fin.priv}`,
            i === 4 ? `signature-provider = ${p.block.toPublic()}=KEOSD:${KEOSD}/v1/wallet/sign_digest` : provider(p.block))
        if (gossip) lines.push(provider(p.peer), provider(p.block2), `p2p-bp-gossip-endpoint = ${p.name},127.0.0.1:${p2p(i)},127.0.0.1`)
    }
    mkdirSync(join(DIR, `node${i}`), {recursive: true, mode: 0o700})
    writeFileSync(join(DIR, `node${i}`, 'config.ini'), [...lines, ...extra].join('\n') + '\n', {mode: 0o600})
}
writeFileSync(join(DIR, 'genesis.json'), JSON.stringify(genesis(CHAIN)))
writeFileSync(join(DIR, 'logging.json'), JSON.stringify({includes: [], appenders: [{name: 'stderr', type: 'console', args: {stream: 'std_error'}, enabled: true}],
    loggers: [{name: 'default', level: 'info', enabled: true, additivity: false, appenders: ['stderr']}]}))
const logOf = (i) => readFileSync(join(DIR, `node${i}.log`), 'utf8')
function start(i) {
    const d = join(DIR, `node${i}`)
    launch(`node${i}`, 'nodeos', ['--data-dir', join(d, 'data'), '--config-dir', d, '--logconf', join(DIR, 'logging.json'),
        ...(existsSync(join(d, 'data')) ? [] : ['--genesis-json', join(DIR, 'genesis.json')])])
}
const stop = async (i) => { procs[`node${i}`].kill('SIGTERM'); return procs[`node${i}`].done }
const get = async (i, path, body = {}) => (await fetch(`http://127.0.0.1:${http(i)}/v1/${path}`, {method: 'POST', body: JSON.stringify(body)})).json()
const info = async (i = 0) => { const x = await get(i, 'chain/get_info'); return {head: x.head_block_num, lib: x.last_irreversible_block_num} }
const block = (n, i = 0) => get(i, 'chain/get_block', {block_num_or_id: n})
const policy = async () => (await get(0, 'chain/get_finalizer_info')).active_finalizer_policy

for (const i of [0, ...HOSTS, 7]) { config(i); start(i) }
await until('node 0 answers', () => info(), 60)
const {session, eosio, auth, create} = await bootChain({url: `http://127.0.0.1:${http(0)}`, CONTRACTS})
const act = (name, actor, data) => ({account: 'eosio', name, authorization: auth(actor), data})
const authority = (key) => ['block_signing_authority_v0', {threshold: 1, keys: [{key: key.toPublic(), weight: 1}]}]

// ---- 1. a node that takes only peers with a key it knows; first, while the chain is short and nodes 5 and 6 sync fast
for (const [i, from] of [[5, 0], [6, 5]]) { // one after the other, to spare the machine
    config(i, {extra: [`p2p-peer-address = 127.0.0.1:${p2p(from)}`]})
    start(i)
    await must(`node ${i} joins and catches up`, async () => (await info()).head - (await info(i)).head <= 3, 400)
}
await Promise.all([stop(6), stop(5)])
for (const type of ['K1', ...TYPES]) {
    const key = PrivateKey.generate(type), other = PrivateKey.generate(type)
    const own = (k) => [`peer-private-key = ["${k.toPublic()}","${k}"]`]
    const seen = async (known) => {
        config(5, {extra: [...own(key), `p2p-peer-address = 127.0.0.1:${p2p(0)}`]})
        config(6, {extra: ['allowed-connection = specified', `peer-key = "${known.toPublic()}"`, `p2p-peer-address = 127.0.0.1:${p2p(5)}`]})
        const before = existsSync(join(DIR, 'node6.log')) ? logOf(6).length : 0
        start(5)
        await until('node 5', async () => (await info()).head - (await info(5)).head <= 3, 180)
        start(6)
        await until('node 6 answers', () => info(6), 30)
        // nodeos still takes a block that was under way when it refused the peer, so one or two do not count
        const from = (await info()).head
        const ok = await until(`${type} handshake`, async () => (await info(6)).head >= from + 3000 / SLOT, known === key ? 180 : 12)
        const refused = /unauthorized key/.test(logOf(6).slice(before))
        await stop(6); await stop(5)
        return {ok: Boolean(ok), refused}
    }
    const good = await seen(key), bad = await seen(other)
    check(`${type}: a peer with the known key is let in, one with another key is not`, good.ok && !good.refused && !bad.ok && bad.refused, JSON.stringify({good, bad}))
}

say('known peers done')

// ---- 2. registration; the first producer does it with cleos only
for (const p of producers) await create(p.name, p.account.toPublic())
await eosio().transact({actions: producers.map((p) => act('buyrambytes', 'eosio', {payer: 'eosio', receiver: p.name, bytes: 30000}))})
for (const p of producers) {
    const actions = [
        ['regproducer2', {producer: p.name, producer_authority: authority(p.block), url: '', location: 0}],
        ['regfinkey', {finalizer_name: p.name, finalizer_key: p.bls.pub, proof_of_possession: p.bls.pop}],
        ['regfinpqkey', {finalizer_name: p.name, finalizer_key: p.bls.pub, proof_of_possession: field(proof(p), 'Proof of Possession')}],
        ['regpeerkey', {proposer_finalizer_name: p.name, key: String(p.peer.toPublic())}]]
    if (p === producers[0]) {
        for (const [name, data] of actions) run('cleos', ['-u', `http://127.0.0.1:${http(0)}`, '--wallet-url', KEOSD, 'push', 'action', 'eosio', name, JSON.stringify(data), '-p', `${p.name}@active`])
        check('a producer makes and registers its block, finalizer and peer keys with cleos, spring-util and keosd alone', true)
    } else await session(p.name, p.account).transact({actions: actions.map(([name, data]) => act(name, p.name, data))})
}
const rows = async (table) => (await get(0, 'chain/get_table_rows', {code: 'eosio', scope: 'eosio', table, json: true, limit: 50})).rows
check('the proofs made by spring-util are accepted for all 21 (eight key types)', (await rows('finpqkeys')).length === 21)
check('all 21 have a post-quantum peer key', (await rows('peerkeys')).length === 21)
const voterKey = PrivateKey.generate('K1')
await create('voter', voterKey.toPublic())
await eosio().transact({action: act('delegatebw', 'eosio', {from: 'eosio', receiver: 'voter', stake_net_quantity: '100000000.0000 EOS', stake_cpu_quantity: '100000000.0000 EOS', transfer: true})})
await session('voter', voterKey).transact({action: act('voteproducer', 'voter', {voter: 'voter', proxy: '', producers: producers.map((p) => p.name)})})
await must('the elected schedule of 21 becomes active', async () => (await get(0, 'chain/get_producer_schedule')).active.producers.length === 21)
await must('the elected producers make the blocks', async () => (await get(0, 'chain/get_info')).head_block_producer !== 'eosio', 300)
await eosio().transact({action: act('switchtosvnn', 'eosio', {})})
await must('BLS finality with 21 finalizers', async () => { const p = await policy(), i = await info(); return p?.finalizers.length === 21 && i.head - i.lib < 8 }, 1200)
// Finality data only from here on. During the change to Savanna, stock nodeos works out the finality data of each block
// from all blocks since the change began, over a second a block after 1,000 blocks; a node that records it falls behind.
await stop(7)
config(7, {extra: ['finality-data-history = true']})
start(7)
await must('the state history node records finality data from now on', async () => (await info()).head - (await info(7)).head <= 3, 120)
await eosio().transact({action: act('switchpqfin', 'eosio', {})})
await must('every finalizer has a post-quantum key', async () => (await policy()).pq_keys?.length === 21)
say('21 producers, all keys post-quantum')

// ---- 3. block keys in keosd: slots missed with the standard time limit (5 ms) and with a larger one
async function watch(label) {
    const from = (await info()).head
    await until(label, async () => (await info()).head >= from + ROUND + 2, 600)
    const missed = new Map(producers.map((p) => [p.name, 0])), slots = []
    for (let n = from; n <= from + ROUND + 1; n++) { const b = await block(n); slots.push([Math.round((Date.parse(b.timestamp + 'Z') - EPOCH) / SLOT), b.producer]) }
    const order = (await get(0, 'chain/get_producer_schedule')).active.producers.map((p) => p.producer_name)
    const made = new Set(slots.map((s) => s[0]))
    for (let s = slots[0][0] + 1; s <= slots[0][0] + ROUND; s++) if (!made.has(s)) {
        const name = order[Math.floor(s / REPEAT) % 21]
        missed.set(name, missed.get(name) + 1)
    }
    const wrong = slots.filter(([s, name]) => order[Math.floor(s / REPEAT) % 21] !== name)
    check(`${label}: every block comes from the producer whose turn it is`, wrong.length === 0, wrong.slice(0, 3).join(' '))
    console.log(`    ${label}, slots missed of ${REPEAT} by the eight that use keosd: ${producers.slice(0, 8).map((p) => `${p.block.type} ${missed.get(p.name)}`).join(', ')}`)
    const others = producers.slice(8).reduce((a, p) => a + missed.get(p.name), 0)
    check(`${label}: at most 1 % of the slots missed by those with the key in the node`, others <= 13 * REPEAT / 100, `${others} of ${13 * REPEAT}`)
    return producers.slice(0, 8).reduce((a, p) => a + missed.get(p.name), 0)
}
await watch('keosd, 5 ms limit')
for (const i of HOSTS) {
    const from = (await info()).head
    await stop(i)
    config(i, {gossip: true, keosdTimeout: i === 4 ? 100 : undefined})
    start(i)
    // A producer that restarts makes no block until it has received a new one. So the next node must wait for that: if all
    // restart without a new block in between, each waits for the others and the chain stands still.
    await must(`node ${i} restarts with its producers' peer keys and takes new blocks`, async () => (await info(i)).head >= from + 6000 / SLOT, 240)
}
const missedByKeosd = await watch('keosd, 100 ms limit')
check('with a limit of 100 ms the producers that use keosd miss at most 1 % of their slots', missedByKeosd <= 8 * REPEAT / 100, `${missedByKeosd} of ${8 * REPEAT}`)

// ---- 4. the producers' nodes, the others told only about nodes 0 and 1, find each other with the peer keys on chain
for (const i of HOSTS) {
    check(`node ${i} has the signed address of all 21 producers`, await until('gossip', async () => new Set((await get(i, 'net/bp_gossip_peers')).map((p) => p.producer_name)).size === 21, 120))
    const want = HOSTS.filter((j) => j !== i)
    const linked = async () => new Set((await get(i, 'net/connections')).filter((c) => c.is_socket_open && c.is_bp_gossip_peer).map((c) => Number(c.last_handshake.agent.slice(4))))
    check(`node ${i} is connected to the other producer nodes as known producers`, await until('connections', async () => { const s = await linked(); return want.every((j) => s.has(j)) }, 120), [...await linked()].join())
}
check('no node turned a peer key down', HOSTS.every((i) => !/peer key did not match|Invalid signature for/i.test(logOf(i))))
{
    const p = producers[20], scheduled = async () => JSON.stringify((await get(0, 'chain/get_producer_schedule')).active).includes(String(p.block2.toPublic()))
    await session(p.name, p.account).transact({action: act('regproducer2', p.name, {producer: p.name, producer_authority: authority(p.block2), url: '', location: 0})})
    check(`a producer changes its block key from ${p.block.type} to ${p.block2.type}`, await until('the new key in the schedule', scheduled, 400))
}
say('gossip done')

// ---- 5. state history: the C++ reader (abieos) and WharfKit decode what nodeos sends
const last = (await info()).lib - 2
await must('the state history node has these blocks', async () => (await info(7)).lib > last + 2, 120)
{
    const file = join(DIR, 'ship.json')
    const p = spawn(SHIP, ['-a', SHIP_AT, '--start-block-num', '2', '--end-block-num', String(last + 1), '--irreversible-only', '--fetch-block', '--fetch-finality-data', '--decode-blocks'],
        {stdio: ['ignore', openSync(file, 'w'), openSync(join(DIR, 'ship.log'), 'w')]})
    const code = await new Promise((r) => p.on('exit', r))
    let read = []
    try { read = JSON.parse(readFileSync(file, 'utf8')) } catch (e) { console.log('    ship output: ' + hide(e.message).slice(0, 200)) }
    check('ship_streamer (abieos) decodes every block from 2 on', code === 0 && read.length >= last - 1, `exit ${code}, ${read.length} blocks, ${readFileSync(join(DIR, 'ship.log'), 'utf8').slice(0, 200)}`)
    const decoded = read.map((x) => [x.get_blocks_result_v1.this_block.block_num, x.decoded_block])
    const kinds = new Map()
    let differ = 0
    for (const [n, d] of decoded) {
        const kind = d.signed_block.producer_signature.split('_')[1]
        if ((kinds.get(kind) ?? 0) < 20) { if ((await block(n)).producer_signature !== d.signed_block.producer_signature) differ++ }
        kinds.set(kind, (kinds.get(kind) ?? 0) + 1)
    }
    check('its producer signatures of all eight types are those of the API', differ === 0 && TYPES.every((t) => kinds.get(t) > 0), [...kinds].map(([k, n]) => `${k} ${n}`).join(', '))
    const diffs = decoded.map(([, d]) => d.finality_extension?.new_finalizer_policy_diff).filter(Boolean)
    const pq = diffs.filter((d) => d.pq_keys), name = {0: 'FNDSA512', 1: 'FNDSA1024', 2: 'MLDSA65', 4: 'MLDSA44', 5: 'MLDSA87', 6: 'MAYO1', 7: 'MAYO2'}
    const now = (await policy()).pq_keys.map((k) => `${k.type} ${k.data}`.toLowerCase()).sort().join()
    check('the block that sets the post-quantum finalizer policy decodes, with the 21 whole keys', pq.length >= 1 && pq.at(-1).pq_keys.map((k) => `${k.type} ${k.data}`.toLowerCase()).sort().join() === now,
        `${diffs.length} policy changes, ${pq.length} with post-quantum keys; types ${[...new Set(pq.at(-1)?.pq_keys.map((k) => name[k.type]))].join(' ')}`)
    const proposed = decoded.map(([, d]) => d.finality_extension?.new_proposer_policy_diff).filter(Boolean)
    check('the block that changes a block key carries the new schedule, decoded', proposed.some((d) => JSON.stringify(d).includes(String(producers[20].block2.toPublic()))), `${proposed.length} schedule changes`)
}
{
    const socket = new WebSocket(`ws://${SHIP_AT}`)
    socket.binaryType = 'arraybuffer'
    const inbox = [], waiting = []
    socket.onmessage = (m) => (waiting.length ? waiting.shift()(m.data) : inbox.push(m.data))
    const next = () => new Promise((r) => (inbox.length ? r(inbox.shift()) : waiting.push(r)))
    const abi = ABI.from(await next())
    const decode = (type, data) => Serializer.objectify(Serializer.decode({data, type, abi}))
    const request = {start_block_num: 2, end_block_num: last + 1, max_messages_in_flight: 0xffffffff, have_positions: [], irreversible_only: true, fetch_block: true, fetch_traces: true, fetch_deltas: true, fetch_finality_data: true}
    socket.send(Serializer.encode({object: ['get_blocks_request_v1', request], type: 'request', abi}).array)
    const signed = new Map(), permissions = new Map(), errors = []
    let traces = 0, scheduleKeys = 0
    for (let n = 2; n <= last; n++) {
        const [, r] = decode('result', new Uint8Array(await next()))
        try {
            const b = decode('signed_block', r.block)
            const kind = b.producer_signature.split('_')[1]
            signed.set(kind, (signed.get(kind) ?? 0) + 1)
            if (r.traces) traces += decode('transaction_trace[]', r.traces).length
            for (const [, d] of r.deltas ? decode('table_delta[]', r.deltas) : []) {
                if (d.name === 'permission') for (const row of d.rows) {
                    const [, p] = decode('permission', row.data)
                    for (const k of p.auth.keys) if (producers.some((x) => x.name === p.owner)) permissions.set(`${p.owner} ${p.name}`, k.key)
                }
            }
            for (const e of b.header_extensions) if (e.type === 2) {
                const x = Buffer.from(e.data, 'hex'), f = decode(x.length > 9 && x[5] && x[9] & 0x80 ? 'finality_extension_pq' : 'finality_extension', e.data)
                for (const i of f.new_proposer_policy_diff?.insert_indexes ?? []) for (const k of i.value.authority[1].keys) if (String(k.key) === String(producers[20].block2.toPublic())) scheduleKeys++
            }
        } catch (e) { errors.push(`block ${n}: ${hide(e.message).slice(0, 160)}`) }
    }
    socket.close()
    check('WharfKit decodes blocks, traces and table changes of every block', errors.length === 0, errors.slice(0, 3).join(' | ') || `${last - 1} blocks, ${traces} traces`)
    check('WharfKit reads block signatures of all eight types', TYPES.every((t) => signed.get(t) > 0))
    check('and the post-quantum account keys of the 21 producers', producers.every((p) => ['owner', 'active'].every((x) => permissions.get(`${p.name} ${x}`) === String(p.account.toPublic()))))
    check('and the changed block key in the schedule change', scheduleKeys > 0)
}

const codes = await Promise.all([7, ...HOSTS, 0].map(stop))
check('every node shuts down cleanly', codes.every((c) => c === 0), codes.join())
for (const i of [0, ...HOSTS, 5, 6, 7]) {
    const seen = new Map()
    for (const m of logOf(i).matchAll(/^(warn|error) .{31} *\S+ +(\S+) +\]/gm)) seen.set(`${m[1]} ${m[2]}`, (seen.get(`${m[1]} ${m[2]}`) ?? 0) + 1)
    console.log(`    node ${i} logged: ${[...seen].map(([k, v]) => `${k} x${v}`).join(', ') || 'no warnings'}`)
}
say('done')
console.log(`\n${result.passed} passed, ${result.failed} failed`)
await stopAll()
process.exit(result.failed ? 1 : 0)
