// The whole move to post-quantum keys on a running network: accounts, block signing and finality, with the
// prototype's nodeos and its eosio.system, as a live chain would do it.
//   BIN=<nodeos, cleos, spring-util> CONTRACTS=<built system contracts> CHAIN=spring|alcor [LATENCY=50] [DIR=...] \
//     node test/net.mjs
// Node 0 starts the chain and serves the API; nodes 1 to HOSTS (4) host 21 elected producers and one standby; one more node joins at the
// end, after K1 keys were retired (DISABLE_CLASSIC_KEYS_STAGE_1 and _2). All on one machine, every connection between nodes
// delayed by LATENCY ms each way. About half an hour.
// Every key is a throwaway of this chain. They are in the nodes' config.ini under DIR, never in the output.
import {execFileSync, spawn} from 'node:child_process'
import {createHash} from 'node:crypto'
import {mkdirSync, mkdtempSync, openSync, readFileSync, statSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {APIClient, Action, Checksum256, Name, PrivateKey, PublicKey, SignedTransaction, Transaction} from '@wharfkit/session'
import {installPq, pqTypes} from '../src/index.js'
import {bootChain, check, dev, genesis, result, sleep} from './boot.mjs'
import {loadBuilt} from './load-built.mjs'

const {BIN, CONTRACTS, CHAIN = 'spring', LATENCY = '50'} = process.env
const DIR = process.env.DIR ?? mkdtempSync(join(tmpdir(), 'net-pq-'))
installPq({chain: CHAIN})
await loadBuilt()

const SLOT = CHAIN === 'alcor' ? 200 : 500, REPEAT = CHAIN === 'alcor' ? 30 : 12
const ROUND = 21 * REPEAT
const HOSTS = Number(process.env.HOSTS ?? 4) // 3 on a small machine; section 5 needs 4
const QUICK = !!process.env.QUICK // to try a change of this file: leaves out section 5 and every round but the last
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
const ACCOUNT_TYPES = pqTypes()
const TYPES = ACCOUNT_TYPES.filter((t) => t !== 'SLHDSA128S') // too slow for blocks and votes
const pick = (list, i) => list[i % list.length]
const bls = () => {
    const out = execFileSync(`${BIN}/spring-util`, ['bls', 'create', 'key', '--to-console'], {encoding: 'utf8'})
    const [priv, pub, pop] = [/(PVT_BLS_\S+)/, /(PUB_BLS_\S+)/, /(SIG_BLS_\S+)/].map((r) => out.match(r)[1])
    return {priv, pub, pop, raw: Buffer.from(pub.slice(8), 'base64url').subarray(0, 96)}
}
const producers = [...'abcdefghijklmnopqrstuv'].map((c, i) => {
    const type = pick(TYPES, i), k1 = PrivateKey.generate('K1')
    const p = {
        name: `producer${c}`, node: 1 + (i % HOSTS), standby: i === 21,
        account: {k1: PrivateKey.generate('K1'), pq: PrivateKey.generate(pick(ACCOUNT_TYPES, i))},
        k1, block: [PrivateKey.generate(type)], bls: bls(), fin: PrivateKey.generate(pick(TYPES, i + 3)),
    }
    if (i === 19) p.block = [k1, p.block[0]]                                   // two signatures: old and new
    if (i === 20) p.block = [p.block[0], PrivateKey.generate(pick(TYPES, 21))] // two post-quantum signatures
    return p
})
const elected = producers.filter((p) => !p.standby), standby = producers[21]
// a second set of finalizer keys for the producer that changes its keys while the chain runs
const spare = {bls: bls(), fin: PrivateKey.generate('FNDSA512'), block: PrivateKey.generate('MLDSA44')}

// ---- nodes
const http = (i) => 18880 + i, p2p = (i) => 19870 + i, link = (i, j) => 20000 + i * 10 + j
const NODES = HOSTS + 2, LATE = NODES - 1, RUNNING = [...Array(LATE).keys()], procs = []
const provider = (key) => `signature-provider = ${key.toPublic()}=KEY:${key}`
function config(i, withPq) {
    const lines = [`http-server-address = 127.0.0.1:${http(i)}`, `p2p-listen-endpoint = 127.0.0.1:${p2p(i)}`, `agent-name = node${i}`,
        'plugin = eosio::chain_api_plugin', 'p2p-max-nodes-per-host = 30', 'connection-cleanup-period = 5', 'chain-state-db-size-mb = 1024',
        'wasm-runtime = eos-vm-jit', 'vote-threads = 2', 'chain-threads = 2', 'net-threads = 2', 'http-max-response-time-ms = 5000', 'abi-serializer-max-time-ms = 1000', 'max-transaction-time = 150']
    for (let j = 0; j < i; j++) if (j < NODES - 1) lines.push(`p2p-peer-address = 127.0.0.1:${link(i, j)}`)
    if (i === 0) lines.push('producer-name = eosio', 'enable-stale-production = true', 'plugin = eosio::producer_api_plugin', provider(dev))
    for (const p of producers.filter((x) => x.node === i)) {
        lines.push(`producer-name = ${p.name}`, provider(p.k1), `signature-provider = ${p.bls.pub}=KEY:${p.bls.priv}`)
        if (!withPq) continue
        for (const k of p.block) if (k !== p.k1) lines.push(provider(k))
        lines.push(`finalizer-pq-key = ${p.bls.pub}=KEY:${p.fin}`)
        if (p === producers[0]) lines.push(provider(spare.block), `signature-provider = ${spare.bls.pub}=KEY:${spare.bls.priv}`, `finalizer-pq-key = ${spare.bls.pub}=KEY:${spare.fin}`)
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

for (let i = 0; i < NODES; i++) config(i, false)
for (const i of RUNNING) start(i)
await until('node 0 answers', () => info(), 60)
const {post, session, eosio, auth, single, keysOf, balance, transfer, updateauth, create, client, chain, activation, setcode} = await bootChain({url: `http://127.0.0.1:${http(0)}`, CONTRACTS})
say(`chain is up (${CHAIN}), ${LATENCY} ms between nodes each way`)

const act = (name, actor, data, permission = 'active') => ({account: 'eosio', name, authorization: auth(actor, permission), data})
const schedule = async (i = 0) => (await (await fetch(`http://127.0.0.1:${http(i)}/v1/chain/get_producer_schedule`)).json()).active
const policy = async (i = 0) => (await (await fetch(`http://127.0.0.1:${http(i)}/v1/chain/get_finalizer_info`)).json()).active_finalizer_policy
const scheduleHas = (s, want) => s.producers.length === want.size && s.producers.every((p) => p.authority[1].keys.map((k) => String(PublicKey.from(k.key))).sort().join() === want.get(p.producer_name))
const keysWanted = (list, f) => new Map(list.map((p) => [p.name, f(p).map((k) => String(k.toPublic())).sort().join()]))
const block = async (n, i = 0) => (await fetch(`http://127.0.0.1:${http(i)}/v1/chain/get_block`, {method: 'POST', body: JSON.stringify({block_num_or_id: n})})).json()
const kinds = (b) => [b.producer_signature, ...(b.additional_signatures?.signatures ?? [])].map((s) => s.split('_')[1]).sort().join('+')
const logSize = () => statSync(join(DIR, 'node0/data/blocks/blocks.log')).size
const updated = async () => (await post('/v1/chain/get_table_rows', {code: 'eosio', scope: 'eosio', table: 'global', json: true})).rows[0].last_producer_schedule_update

// Watches a number of blocks go by: finality, missed slots, who signed with what, delay at the API node
async function watch(label, blocks, {away = []} = {}) {
    const from = (await info()).head, lags = [], size = logSize(), lib = (await info()).lib, upd = await updated()
    let now
    do { now = await info(); lags.push(now.head - now.lib); await sleep(300) } while (now.head < from + blocks)
    const grown = logSize() - size, libs = now.lib - lib
    const made = new Map(); let missed = 0, last = null
    for (let n = from + 1; n <= from + blocks; n++) {
        const b = await block(n), time = Date.parse(b.timestamp + 'Z')
        if (last) missed += (time - last) / SLOT - 1
        last = time
        made.set(b.producer, [...(made.get(b.producer) ?? []), kinds(b)])
    }
    const late = [...readFileSync(logOf(0), 'utf8').matchAll(/Received block \S+ #(\d+) .*?latency: (-?\d+) ms/g)]
        .filter((m) => Number(m[1]) > from && Number(m[1]) <= from + blocks).map((m) => Number(m[2])).sort((a, b) => a - b)
    const r = {label, blocks, missed, made, lag: lags.reduce((a, b) => a + b, 0) / lags.length, worst: Math.max(...lags),
        bytes: libs > 0 ? grown / libs : 0, late: late[late.length >> 1], latest: late[late.length - 1], libs, onblock: (await updated()) !== upd}
    console.log(`    ${label}: ${blocks} blocks, ${missed} slots missed, head - LIB ${r.lag.toFixed(1)} (at most ${r.worst}), ${r.bytes.toFixed(0)} B per block, blocks reach node 0 at ${r.late} ms from their slot time (at most ${r.latest})`)
    return r
}
const figures = []
async function round(label, want) {
    if (QUICK && label !== 'K1 retired') { const r = {label, blocks: 0, missed: 0, lag: 0, bytes: 0}; figures.push(r); return r }
    const r = await watch(label, ROUND)
    figures.push(r)
    check(`${label}: all 21 producers sign their blocks, with the keys they should`,
        r.made.size === 21 && [...r.made].every(([name, s]) => s.every((x) => x === want(producers.find((p) => p.name === name)))),
        [...new Set([...r.made.values()].flat())].join(', '))
    check(`${label}: at most 1 % of the slots missed`, r.missed <= ROUND / 100, `${r.missed} of ${ROUND}`)
    check(`${label}: onblock works (the contract went over the schedule again)`, r.onblock)
    return r
}
const sameChain = async (what, nodes) => {
    const n = (await info()).lib - 5
    const ids = await Promise.all(nodes.map(async (i) => { await until(`node ${i} reaches ${n}`, async () => (await info(i)).head >= n, 120); return (await block(n, i)).id }))
    check(`${what}: ${nodes.length} nodes have the same block ${n}`, ids[0] && new Set(ids).size === 1)
}

// ---- 1. today: 21 elected producers, K1 keys, BLS finality
for (const p of producers) await create(p.name, p.account.k1.toPublic())
await eosio().transact({actions: producers.map((p) => act('buyrambytes', 'eosio', {payer: 'eosio', receiver: p.name, bytes: 30000}))})
for (const p of producers) await session(p.name, p.account.k1).transact({actions: [
    act('regproducer', p.name, {producer: p.name, producer_key: p.k1.toPublic(), url: '', location: 0}),
    act('regfinkey', p.name, {finalizer_name: p.name, finalizer_key: p.bls.pub, proof_of_possession: p.bls.pop})]})
const voterKey = PrivateKey.generate('K1')
await create('voter', voterKey.toPublic())
const lateKey = PrivateKey.generate('K1') // an owner who never moves
await create('latecomer', lateKey.toPublic())
await eosio().transact({action: act('delegatebw', 'eosio', {from: 'eosio', receiver: 'voter', stake_net_quantity: '100000000.0000 EOS', stake_cpu_quantity: '100000000.0000 EOS', transfer: true})})
const vote = (list) => session('voter', voterKey).transact({action: act('voteproducer', 'voter', {voter: 'voter', proxy: '', producers: list.map((p) => p.name).sort()})})
await vote(elected)
say('21 producers voted in')
await must('the elected schedule of 21 K1 producers becomes active', async () => scheduleHas(await schedule(), keysWanted(elected, (p) => [p.k1])))
await until('a producer of the schedule makes blocks', async () => (await info()).producer.startsWith('producer'), 300)
await eosio().transact({action: act('switchtosvnn', 'eosio', {})})
await must('switchtosvnn: BLS finality with 21 finalizers', async () => {
    const p = await policy(), i = await info()
    return p?.finalizers.length === 21 && !p.pq_keys?.length && i.head - i.lib < 8
}, 1200)
say('running as EOS does today')
await round('before (K1 and BLS)', () => 'K1')

// ---- 2. the nodes get their new keys, one restart at a time
for (let i = 1; i <= HOSTS; i++) {
    await stop(i)
    config(i, true)
    start(i)
    check(`node ${i} restarts with the new keys and catches up`, await until(`node ${i}`, async () => Math.abs((await info()).head - (await info(i)).head) <= 2, 180))
    await sleep(5000)
}

// ---- 3. the producers move: account, finalizer key, block key
const proof = (p, b, key) => {
    const data = Buffer.concat([Buffer.from([11]), Buffer.from('regfinpqkey'), Buffer.from(Name.from('eosio').value.byteArray), Buffer.from(Name.from(p.name).value.byteArray), Buffer.from([96]), b.raw])
    return String(key.signDigest(Checksum256.from(createHash('sha256').update(data).digest('hex'))))
}
// node 0 does not make the blocks any more: what was sent to it counts only once another node's block holds it
const inBlocks = async () => { const n = (await info()).head + 6; await until(`block ${n}`, async () => (await info()).head >= n, 60) }
const wallet = (p) => session(p.name, p.account.pq)
const authority = (keys) => ['block_signing_authority_v0', {threshold: keys.length, keys: keys.map((k) => ({key: k.toPublic(), weight: 1})).sort((a, b) => (String(a.key) < String(b.key) ? -1 : 1))}]
for (const p of producers) {
    const pub = p.account.pq.toPublic()
    await session(p.name, p.account.k1, 'owner').transact({actions: [
        act('updateauth', p.name, {account: p.name, permission: 'active', parent: 'owner', auth: single(pub)}, 'owner'),
        act('updateauth', p.name, {account: p.name, permission: 'owner', parent: '', auth: single(pub)}, 'owner')]})
}
await inBlocks()
for (const p of producers) {
    await wallet(p).transact({action: act('regfinpqkey', p.name, {finalizer_name: p.name, finalizer_key: p.bls.pub, proof_of_possession: proof(p, p.bls, p.fin)})})
    await wallet(p).transact({action: act('regproducer2', p.name, {producer: p.name, producer_authority: authority(p.block), url: '', location: 0})})
}
await inBlocks()
const moved = []
for (const p of producers) for (const perm of ['owner', 'active']) moved.push((await keysOf(p.name, perm)).join() === String(p.account.pq.toPublic()))
check('all 22 producer accounts hold a post-quantum key only', moved.length === 44 && moved.every(Boolean))
say('all producers registered post-quantum keys')
const blockKinds = (p) => p.block.map((k) => k.type).sort().join('+')
await must('the schedule with post-quantum block keys becomes active', async () => scheduleHas(await schedule(), keysWanted(elected, (p) => p.block)))
await until('it is in use', async () => kinds(await block((await info()).head)) !== 'K1', 60)
await sleep(REPEAT * SLOT)
check('finality is still BLS only', !(await policy()).pq_keys?.length)
await round('post-quantum block keys', blockKinds)
await eosio().transact({action: act('switchpqfin', 'eosio', {})})
await must('switchpqfin: every finalizer has a post-quantum key', async () => {
    const p = await policy()
    return p.finalizers.length === 21 && p.pq_keys?.length === 21
})
check('the nodes agree on the new policy', (await Promise.all(RUNNING.slice(1).map((i) => until(`policy on node ${i}`, async () => (await policy(i)).pq_keys?.length === 21, 30)))).every(Boolean))
check('the policy holds eight different algorithms', new Set((await policy()).pq_keys.map((k) => k.type)).size === TYPES.length)
say('accounts, blocks and finality all post-quantum')
const after = await round('everything post-quantum', blockKinds)
check('everything post-quantum: finality as close behind as before', after.lag < figures[0].lag + 2, `${after.lag.toFixed(1)} blocks, ${figures[0].lag.toFixed(1)} before`)
await sameChain('everything post-quantum', RUNNING)

// ---- 4. transfers from all 22 accounts, sent to several nodes
{
    const each = 10, trxs = []
    const before = (await Promise.all(producers.map((p) => balance(p.name)))).map(parseFloat)
    for (const p of producers) for (let n = 0; n < each; n++) {
        const {resolved, signatures} = await wallet(p).transact({action: transfer(p.name, '0.1000 EOS', `t${n}`)}, {broadcast: false, expireSeconds: 600})
        trxs.push(SignedTransaction.from({...resolved.transaction, signatures}))
    }
    const from = (await info()).head, errors = []
    await Promise.all(trxs.map((t, i) => api[i % LATE].v1.chain.send_transaction(t).catch((e) => errors.push(String(e.message).slice(0, 200)))))
    check(`${trxs.length} transfers signed with ${ACCOUNT_TYPES.length} algorithms are accepted by ${LATE} nodes`, errors.length === 0, errors.slice(0, 2).join(' | '))
    const head = (await info()).head + 5
    await until('they are final', async () => (await info()).lib > head, 120)
    const now = (await Promise.all(producers.map((p) => balance(p.name)))).map(parseFloat)
    check('every one of them arrived, once', now.every((b, i) => Math.abs(before[i] - b - each / 10) < 1e-6))
    let most = 0
    for (let n = from; n <= head; n++) most = Math.max(most, (await block(n)).transactions.length)
    console.log(`    at most ${most} of them in one block`)
}

// ---- 5. nodes fail and come back
if (!QUICK && HOSTS === 4) {
await stop(4)
let w = await watch('node 4 (5 producers) down', ROUND)
check('one node of four down: finality goes on with 16 of 21 finalizers', w.worst < ROUND / 4 && w.libs > ROUND * 0.8, `${w.libs} blocks became final`)
check('one node of four down: only its producers miss their blocks', w.made.size === 16 && ![...w.made.keys()].some((n) => producers.find((p) => p.name === n).node === 4))
start(4)
check('node 4 comes back and catches up', await until('node 4', async () => (await info()).head - (await info(4)).head <= 2, 180))
await sleep(5000)
await stop(3)
w = await watch('node 3 (5 producers) down', ROUND)
check('now node 3 down: finality needs, and gets, the votes of node 4', w.worst < ROUND / 4 && w.libs > ROUND * 0.8, `${w.libs} blocks became final`)
await stop(4)
await sleep(5000)
const halted = (await info())
await sleep(40 * SLOT + 20000)
let i1 = await info()
check('two nodes down (11 of 21 finalizers left): nothing becomes final, as it must be', i1.lib - halted.lib <= 2, `LIB ${halted.lib} -> ${i1.lib}`)
check('two nodes down: blocks are still made', i1.head > halted.head, `head ${halted.head} -> ${i1.head}`)
start(3); start(4)
check('both come back: finality catches up with the head', await until('finality', async () => { const i = await info(); return i.lib > i1.head && i.head - i.lib < 8 }, 300))
await sameChain('after the failures', RUNNING)
}

// ---- 6. a producer changes its keys, and the standby takes another one's place
{
    const p = producers[0]
    await wallet(p).transact({actions: [
        act('regfinkey', p.name, {finalizer_name: p.name, finalizer_key: spare.bls.pub, proof_of_possession: spare.bls.pop}),
        act('regfinpqkey', p.name, {finalizer_name: p.name, finalizer_key: spare.bls.pub, proof_of_possession: proof(p, spare.bls, spare.fin)}),
        act('actfinkey', p.name, {finalizer_name: p.name, finalizer_key: spare.bls.pub}),
        act('regproducer2', p.name, {producer: p.name, producer_authority: authority([spare.block]), url: '', location: 0})]})
    p.bls = spare.bls; p.fin = spare.fin; p.block = [spare.block]
    const out = elected[1], list = [...elected.filter((x) => x !== out), standby]
    await vote(list)
    await must('new keys of one producer, and the standby voted in: the schedule follows', async () => scheduleHas(await schedule(), keysWanted(list, (x) => x.block)))
    const want = list.map((x) => x.bls.raw.toString('hex')).sort().join()
    await must('the finalizer policy follows too', async () => {
        const f = await policy()
        return f.pq_keys?.length === 21 && f.finalizers.map((x) => Buffer.from((x.public_key.startsWith('PUB_BLS_') ? x.public_key.slice(8) : ''), 'base64url').subarray(0, 96).toString('hex')).sort().join() === want
    })
    await until('the new schedule is in use', async () => (await info()).producer === standby.name, 400)
    await sleep(REPEAT * SLOT)
    await round('after the change', blockKinds)
}

// ---- 7. K1 keys are retired. The system account passes to the producers, 15 of 21, as on EOS.
{
    const now = [...elected.filter((x) => x !== elected[1]), standby], cause = (e) => String(e?.details?.[0]?.message ?? e?.message ?? e).replace(/\s+/g, ' ')
    const refused = async (what, why, f) => {
        let m = 'it was accepted'
        try { await f() } catch (e) { m = cause(e) }
        check(what, m.includes(why), m.slice(0, 160))
    }
    // a transaction signed by several accounts
    const push = async (actions, keys) => {
        const tx = Transaction.from({...(await client.v1.chain.get_info()).getTransactionHeader(120), actions})
        return client.v1.chain.send_transaction(SignedTransaction.from({...tx, signatures: keys.map((k) => k.signDigest(tx.signingDigest(chain.id)))}))
    }
    const keys = (n) => now.slice(0, n).map((p) => p.account.pq)
    const late = () => session('latecomer', lateKey)
    const newcomer = (name, key) => ({account: 'eosio', name: 'newaccount', authorization: auth('eosio'), data: {creator: 'eosio', name, owner: single(key), active: single(key)}})

    await create('eosio.wrap', dev.toPublic())
    await inBlocks()
    await eosio().transact({actions: [act('setpriv', 'eosio', {account: 'eosio.wrap', is_priv: 1}),
        act('buyrambytes', 'eosio', {payer: 'eosio', receiver: 'eosio.wrap', bytes: 200000})]})
    await inBlocks()
    await push(setcode('eosio.wrap', 'eosio.wrap'), [dev])
    const both = now.find((p) => p.block.includes(p.k1)) // signs its blocks with K1 and a post-quantum key
    await refused('switchpqblk is refused while one of 21 producers still has a K1 block key', 'has 20, require 21', () => eosio().transact({action: act('switchpqblk', 'eosio', {})}))
    both.block = both.block.filter((k) => k !== both.k1)
    await wallet(both).transact({action: act('regproducer2', both.name, {producer: both.name, producer_authority: authority(both.block), url: '', location: 0})})
    await must('that producer drops the K1 key, and the schedule follows', async () => scheduleHas(await schedule(), keysWanted(now, (x) => x.block)))
    await eosio().transact({action: act('switchpqblk', 'eosio', {})})
    await inBlocks()
    await refused('after switchpqblk a producer cannot register a K1 block key', 'only post-quantum keys can sign blocks', () =>
        wallet(now[0]).transact({action: act('regproducer', now[0].name, {producer: now[0].name, producer_key: now[0].k1.toPublic(), url: '', location: 0})}))

    await push([activation('DISABLE_CLASSIC_KEYS_STAGE_1')], [dev])
    await inBlocks()
    await refused('stage 1: no new account with a K1 key', 'only post-quantum keys can be put in an authority', () => eosio().transact({action: newcomer('newk', lateKey.toPublic())}))
    await eosio().transact({actions: [newcomer('newpq', PrivateKey.generate('FNDSA512').toPublic()), act('buyrambytes', 'eosio', {payer: 'eosio', receiver: 'newpq', bytes: 10000})]})
    await late().transact({action: transfer('latecomer')})
    check('stage 1: a new account with a post-quantum key, and an old account still signs with K1', true)

    await refused('stage 2 is refused while a K1 key runs the system account', 'usable with post-quantum keys alone', () => push([activation('DISABLE_CLASSIC_KEYS_STAGE_2')], [dev]))
    const producersOnly = {threshold: 1, keys: [], accounts: [{permission: {actor: 'eosio', permission: 'eosio.code'}, weight: 1}, {permission: {actor: 'eosio.prods', permission: 'active'}, weight: 1}], waits: []}
    for (const a of ['eosio.wrap', 'eosio']) await session(a, dev, 'owner').transact({actions: ['active', 'owner'].map((p) =>
        ({...updateauth(a, p, p === 'active' ? 'owner' : '', producersOnly), authorization: auth(a, 'owner')}))})
    await inBlocks()
    await refused('14 of 21 producers cannot activate stage 2', 'does not have signatures', () => push([activation('DISABLE_CLASSIC_KEYS_STAGE_2')], keys(14)))
    const t = await push([activation('DISABLE_CLASSIC_KEYS_STAGE_2')], keys(15))
    check('15 of 21 producers, with post-quantum signatures, activate stage 2', t.processed?.receipt?.status === 'executed')
    await inBlocks()

    const why = 'only signatures of post-quantum keys are accepted'
    await refused('stage 2: an account with a K1 key can send nothing', why, () => late().transact({action: transfer('latecomer')}))
    await refused('stage 2: and cannot change its key', why, () => session('latecomer', lateKey, 'owner').transact({action: {...updateauth('latecomer', 'active', 'owner', single(standby.account.pq.toPublic())), authorization: auth('latecomer', 'owner')}}))
    const sent = await Promise.allSettled(producers.map((p) => wallet(p).transact({action: transfer(p.name, '0.1000 EOS', 'after')})))
    check(`stage 2: transfers signed with each of the ${ACCOUNT_TYPES.length} post-quantum algorithms go on`, sent.every((x) => x.status === 'fulfilled'), sent.filter((x) => x.reason).map((x) => cause(x.reason).slice(0, 120))[0] ?? '')

    // the producers give the frozen account a key its owner has shown to them in some other way
    const rescued = PrivateKey.generate('MLDSA44'), wrapAbi = (await client.v1.chain.get_abi('eosio.wrap')).abi, sysAbi = (await client.v1.chain.get_abi('eosio')).abi
    const inner = Transaction.from({...(await client.v1.chain.get_info()).getTransactionHeader(120), actions: ['active', 'owner'].map((p) =>
        Action.from({...updateauth('latecomer', p, p === 'active' ? 'owner' : '', single(rescued.toPublic())), authorization: auth('latecomer', 'owner')}, sysAbi))})
    await push([Action.from({account: 'eosio.wrap', name: 'exec', authorization: [...auth('eosio'), ...auth('eosio.wrap')], data: {executer: 'eosio', trx: inner}}, wrapAbi)], keys(15))
    await inBlocks()
    await session('latecomer', rescued).transact({action: transfer('latecomer')})
    check('15 of 21 producers can give the frozen account a new key through eosio.wrap, and it works again', true)
    await round('K1 retired', blockKinds)
    check('stage 2: finality goes on', figures.at(-1).worst < ROUND / 4 && figures.at(-1).libs > ROUND * 0.9, `${figures.at(-1).libs} blocks became final`)
    await sameChain('K1 retired', RUNNING)
    say('K1 keys are retired')
}

// ---- 8. a node that was not there takes the whole history from genesis, with K1 signatures up to stage 2
start(LATE)
const target = (await info()).head
check('a new node syncs from genesis through the whole move', await until('the new node', async () => (await info(LATE)).lib >= target, 900))
await sameChain('at the end', [...RUNNING, LATE])

const codes = (await stopAll())
check('every node shuts down cleanly', codes.every((c) => c === 0), codes.join())
for (let i = 0; i < NODES; i++) { // read these: the checks above do not look at them
    const seen = new Map()
    for (const m of readFileSync(logOf(i), 'utf8').matchAll(/^(warn|error) .{31} *\S+ +(\S+) +\]/gm)) seen.set(`${m[1]} ${m[2]}`, (seen.get(`${m[1]} ${m[2]}`) ?? 0) + 1)
    console.log(`    node ${i} logged: ${[...seen].map(([k, v]) => `${k} x${v}`).join(', ') || 'no warnings'}`)
}
console.log('\nphase                          head - LIB   bytes per block   at node 0 (ms)     slots missed')
for (const f of figures) console.log(`${f.label.padEnd(30)} ${f.lag.toFixed(1).padStart(10)} ${f.bytes.toFixed(0).padStart(17)} ${String(f.late).padStart(12)} / ${String(f.latest).padEnd(5)} ${String(f.missed).padStart(8)} of ${f.blocks}`)
say('done')
console.log(`\n${result.passed} passed, ${result.failed} failed`)
process.exit(result.failed ? 1 : 0)
