// Disk growth and producer RAM with ONE algorithm for all block signatures and all finalizer votes: 21 elected producers and
// 21 finalizers on HOSTS (4) nodes, node 0 is the API node whose blocks.log is measured. Empty blocks, no transfers.
//   BIN=... CONTRACTS=... CHAIN=spring|alcor TYPE=K1|FNDSA512|... [SECONDS=600] [LATENCY=50] [HOSTS=4] [DIR=...] node test/disk.mjs
// TYPE=K1 is today: K1 block signatures, BLS votes. Every key is a throwaway of this chain; never printed.
import {execFileSync, spawn} from 'node:child_process'
import {createHash} from 'node:crypto'
import {mkdirSync, mkdtempSync, openSync, readFileSync, statSync, writeFileSync} from 'node:fs'
import {loadavg, tmpdir} from 'node:os'
import {join} from 'node:path'
import {APIClient, Checksum256, Name, PrivateKey, PublicKey} from '@wharfkit/session'
import {installPq} from '../src/index.js'
import {bootChain, check, dev, genesis, result, sleep} from './boot.mjs'
import {loadBuilt} from './load-built.mjs'

const {BIN, CONTRACTS, CHAIN = 'spring', LATENCY = '50', TYPE = 'K1'} = process.env
const SECONDS = Number(process.env.SECONDS ?? 600), PQ = TYPE !== 'K1'
const DIR = process.env.DIR ?? mkdtempSync(join(tmpdir(), 'disk-pq-'))
installPq({chain: CHAIN})
await loadBuilt()

const SLOT = CHAIN === 'alcor' ? 200 : 500, REPEAT = CHAIN === 'alcor' ? 30 : 12
const HOSTS = Number(process.env.HOSTS ?? 4)
const t0 = Date.now()
const say = (text) => console.log(`--- ${((Date.now() - t0) / 60000).toFixed(1)} min: ${text}`)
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
// what the rest depends on: no point in going on without it
async function must(what, f, seconds) {
    const v = await until(what, f, seconds)
    check(what, v)
    if (!v) { await stopAll(); console.log(`\n${result.passed} passed, ${result.failed} failed, stopped early`); process.exit(1) }
    return v
}

// ---- producers and their keys
const bls = () => {
    const out = execFileSync(`${BIN}/spring-util`, ['bls', 'create', 'key', '--to-console'], {encoding: 'utf8'})
    const [priv, pub, pop] = [/(PVT_BLS_\S+)/, /(PUB_BLS_\S+)/, /(SIG_BLS_\S+)/].map((r) => out.match(r)[1])
    return {priv, pub, pop, raw: Buffer.from(pub.slice(8), 'base64url').subarray(0, 96)}
}
const producers = [...'abcdefghijklmnopqrstu'].map((c, i) => ({
    name: `producer${c}`, node: 1 + (i % HOSTS), account: PrivateKey.generate('K1'),
    block: PrivateKey.generate(TYPE), bls: bls(), fin: PQ ? PrivateKey.generate(TYPE) : null}))

// ---- nodes
const http = (i) => 18880 + i, p2p = (i) => 19870 + i, link = (i, j) => 20000 + i * 10 + j
const NODES = HOSTS + 1, RUNNING = [...Array(NODES).keys()], procs = []
const provider = (key) => `signature-provider = ${key.toPublic()}=KEY:${key}`
function config(i) {
    const lines = [`http-server-address = 127.0.0.1:${http(i)}`, `p2p-listen-endpoint = 127.0.0.1:${p2p(i)}`, `agent-name = node${i}`,
        'plugin = eosio::chain_api_plugin', 'p2p-max-nodes-per-host = 30', 'connection-cleanup-period = 5', 'chain-state-db-size-mb = 1024',
        'wasm-runtime = eos-vm-jit', 'vote-threads = 2', 'chain-threads = 2', 'net-threads = 2', 'http-max-response-time-ms = 5000', 'abi-serializer-max-time-ms = 1000', 'max-transaction-time = 150']
    for (let j = 0; j < i; j++) lines.push(`p2p-peer-address = 127.0.0.1:${link(i, j)}`)
    if (i === 0) lines.push('producer-name = eosio', 'enable-stale-production = true', 'plugin = eosio::producer_api_plugin', provider(dev))
    for (const p of producers.filter((x) => x.node === i)) {
        lines.push(`producer-name = ${p.name}`, provider(p.block), `signature-provider = ${p.bls.pub}=KEY:${p.bls.priv}`)
        if (PQ) lines.push(`finalizer-pq-key = ${p.bls.pub}=KEY:${p.fin}`)
    }
    mkdirSync(join(DIR, `node${i}`), {recursive: true})
    writeFileSync(join(DIR, `node${i}`, 'config.ini'), lines.join('\n') + '\n', {mode: 0o600})
}
writeFileSync(join(DIR, 'genesis.json'), JSON.stringify(genesis(CHAIN)))
writeFileSync(join(DIR, 'logging.json'), JSON.stringify({includes: [], appenders: [{name: 'stderr', type: 'console', args: {stream: 'std_error'}, enabled: true}],
    loggers: [{name: 'default', level: 'info', enabled: true, additivity: false, appenders: ['stderr']}]}))
const logOf = (i) => join(DIR, `node${i}.log`)
function start(i) {
    const d = join(DIR, `node${i}`), log = openSync(logOf(i), 'a')
    const fresh = !procs[i]
    procs[i] = spawn(`${BIN}/nodeos`, ['--data-dir', join(d, 'data'), '--config-dir', d, '--logconf', join(DIR, 'logging.json'),
        ...(fresh ? ['--genesis-json', join(DIR, 'genesis.json')] : [])], {stdio: ['ignore', log, log]})
    procs[i].done = new Promise((r) => procs[i].on('exit', r))
}
const stop = async (i) => { procs[i].kill('SIGTERM'); return procs[i].done }
const stopAll = () => Promise.all(procs.map((p, i) => (p.exitCode === null ? stop(i) : 0)))
const api = [...Array(NODES).keys()].map((i) => new APIClient({url: `http://127.0.0.1:${http(i)}`}))
const info = async (i = 0) => {
    const x = await api[i].v1.chain.get_info()
    return {head: Number(x.head_block_num), lib: Number(x.last_irreversible_block_num), producer: String(x.head_block_producer)}
}
const links = []
for (let i = 0; i < NODES; i++) for (let j = 0; j < i; j++) links.push(`${link(i, j)}:${p2p(j)}`)
const proxy = spawn(process.execPath, [new URL('delay-proxy.mjs', import.meta.url).pathname, LATENCY, ...links], {stdio: 'inherit'})
process.on('exit', () => { proxy.kill('SIGKILL'); procs.forEach((p) => p.kill('SIGKILL')) })

for (const i of RUNNING) config(i)
for (const i of RUNNING) start(i)
await until('node 0 answers', () => info(), 60)
const {session, eosio, auth, create} = await bootChain({url: `http://127.0.0.1:${http(0)}`, CONTRACTS})
say(`chain is up (${CHAIN}, ${TYPE}), ${LATENCY} ms between nodes each way`)

const act = (name, actor, data, permission = 'active') => ({account: 'eosio', name, authorization: auth(actor, permission), data})
const get = async (path, body, i = 0) => (await fetch(`http://127.0.0.1:${http(i)}/v1/chain/${path}`, {method: 'POST', body: JSON.stringify(body ?? {})})).json()
const policy = async (i = 0) => (await get('get_finalizer_info', {}, i)).active_finalizer_policy
const ram = async (name) => Number((await get('get_account', {account_name: name})).ram_usage)
const inBlocks = async () => { const n = (await info()).head + 6; await until(`block ${n}`, async () => (await info()).head >= n, 60) }

// ---- registration, with the RAM each step takes (paid by the producer; eosio's own usage is watched as well)
for (const p of producers) await create(p.name, p.account.toPublic())
await eosio().transact({actions: producers.map((p) => act('buyrambytes', 'eosio', {payer: 'eosio', receiver: p.name, bytes: 30000}))})
const authority = (k) => ['block_signing_authority_v0', {threshold: 1, keys: [{key: k.toPublic(), weight: 1}]}]
const proof = (p) => {
    const data = Buffer.concat([Buffer.from([11]), Buffer.from('regfinpqkey'), Buffer.from(Name.from('eosio').value.byteArray), Buffer.from(Name.from(p.name).value.byteArray), Buffer.from([96]), p.bls.raw])
    return String(p.fin.signDigest(Checksum256.from(createHash('sha256').update(data).digest('hex'))))
}
async function step(label, action) {
    await inBlocks()
    const names = [...producers.map((p) => p.name), 'eosio'], before = await Promise.all(names.map(ram))
    for (const p of producers) await session(p.name, p.account).transact({action: action(p)})
    await inBlocks()
    const d = (await Promise.all(names.map(ram))).map((x, i) => x - before[i]), own = d.slice(0, 21)
    console.log(`RAM ${TYPE} ${label}: ${[...own].sort((x, y) => x - y)[10]} B for a producer (median of 21; ${Math.min(...own)} to ${Math.max(...own)}); eosio itself ${d[21]} B in all`)
}
await step('regproducer2 (block key)', (p) => act('regproducer2', p.name, {producer: p.name, producer_authority: authority(p.block), url: '', location: 0}))
await step('regfinkey (BLS key)', (p) => act('regfinkey', p.name, {finalizer_name: p.name, finalizer_key: p.bls.pub, proof_of_possession: p.bls.pop}))
if (PQ) await step('regfinpqkey (post-quantum vote key)', (p) => act('regfinpqkey', p.name, {finalizer_name: p.name, finalizer_key: p.bls.pub, proof_of_possession: proof(p)}))

const voterKey = PrivateKey.generate('K1')
await create('voter', voterKey.toPublic())
await eosio().transact({action: act('delegatebw', 'eosio', {from: 'eosio', receiver: 'voter', stake_net_quantity: '100000000.0000 EOS', stake_cpu_quantity: '100000000.0000 EOS', transfer: true})})
await session('voter', voterKey).transact({action: act('voteproducer', 'voter', {voter: 'voter', proxy: '', producers: producers.map((p) => p.name).sort()})})
await must('21 producers with their keys are the active schedule', async () => {
    const s = (await get('get_producer_schedule')).active
    return s.producers.length === 21 && s.producers.every((x) => String(PublicKey.from(x.authority[1].keys[0].key)) === String(producers.find((p) => p.name === x.producer_name)?.block.toPublic()))
})
await until('a producer of the schedule makes blocks', async () => (await info()).producer.startsWith('producer'), 300)
await eosio().transact({action: act('switchtosvnn', 'eosio', {})})
await must('BLS finality with 21 finalizers', async () => { const p = await policy(), i = await info(); return p?.finalizers.length === 21 && i.head - i.lib < 8 }, 1200)

// ---- the disk: blocks.log and blocks.index of node 0, which hold final blocks only
const sizes = () => ['log', 'index'].map((x) => statSync(join(DIR, `node0/data/blocks/blocks.${x}`)).size)
async function sample() { // right after the last final block moved, so that size and block number belong together
    const was = (await info()).lib
    for (;;) { const n = (await info()).lib; if (n !== was) { await sleep(20); const [log, index] = sizes(), i = await info(); if (i.lib === n) return {t: Date.now(), lib: n, log, index} } await sleep(15) }
}
async function measure(label, seconds) {
    const a = await sample(), end = a.t + seconds * 1000
    let next = a.t + 300000, worst = 0, high = 0
    while (Date.now() < end) {
        await sleep(2000)
        const i = await info(); worst = Math.max(worst, i.head - i.lib); high = Math.max(high, loadavg()[0])
        if (Date.now() > next && end - Date.now() > 60000) { next += 300000; const s = await sample(); say(`${label}: ${s.lib - a.lib} blocks so far, ${((s.log - a.log) / (s.lib - a.lib)).toFixed(1)} B per block, load ${loadavg()[0].toFixed(1)}`) }
    }
    const b = await sample(), n = b.lib - a.lib, ms = b.t - a.t
    const first = await get('get_block', {block_num_or_id: a.lib}), last = await get('get_block', {block_num_or_id: b.lib})
    const missed = (Date.parse(last.timestamp + 'Z') - Date.parse(first.timestamp + 'Z')) / SLOT - n
    const makers = new Set(), kinds = new Set(); let trx = 0
    for (let k = b.lib - 21 * REPEAT + 1; k <= b.lib; k++) { const x = await get('get_block', {block_num_or_id: k}); makers.add(x.producer); kinds.add(x.producer_signature.split('_')[1]); trx += x.transactions.length }
    const bytes = b.log - a.log, idx = b.index - a.index, year = 365 * 86400000 / SLOT
    const r = {chain: CHAIN, type: TYPE, label, seconds: ms / 1000, blocks: n, missed, logBytes: bytes, indexBytes: idx, perBlock: bytes / n, perHour: (bytes + idx) / ms * 3600000,
        yearTB: (bytes + idx) / n * year / 1e12, makers: makers.size, kinds: [...kinds].join('+'), trxLastRound: trx, worstLag: worst, highLoad: high}
    console.log(`DISK ${JSON.stringify(r)}`)
    check(`${label}: 21 producers made the blocks, all signed with ${TYPE}`, makers.size === 21 && r.kinds === (first && producers[0].block.type === 'K1' ? 'K1' : TYPE), r.kinds)
    check(`${label}: no slot missed`, missed === 0, `${missed}`)
    return r
}
await sleep(2 * REPEAT * SLOT)
if (!PQ) await measure('today', SECONDS)
else {
    await measure('block signatures only (votes still BLS)', Math.min(SECONDS, 180))
    await eosio().transact({action: act('switchpqfin', 'eosio', {})})
    await must('switchpqfin: 21 finalizers, each with a post-quantum key', async () => { const p = await policy(); return p.finalizers.length === 21 && p.pq_keys?.length === 21 })
const types = new Set((await policy()).pq_keys.map((k) => k.type))
    check('all 21 vote keys are of one type', types.size === 1, [...types].join())
    await sleep(2 * REPEAT * SLOT)
    await measure('blocks and 21 votes', SECONDS)
}
const codes = await stopAll()
check('every node shuts down cleanly', codes.every((c) => c === 0), codes.join())
say('done')
console.log(`\n${result.passed} passed, ${result.failed} failed`)
process.exit(result.failed ? 1 : 0)
