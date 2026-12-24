// How many token transfers a second fit, for each account key type, under the main net's block limits
// (1 MiB of net and 200 ms of billed CPU per block; read from the chain on 2026-12-20).
//   BIN=<nodeos> LOAD=<trx_load> CONTRACTS=<built system contracts> CHAIN=spring|alcor [TYPES=K1,FNDSA512] [BLOCKS=40] \
//     node test/tps.mjs
// One producer and one node that follows it. The transfers are signed beforehand, then sent to the producer: first faster
// than it can take them, to see what a full block holds, then for twenty seconds at 90 % of that (less if it does not
// keep up), which is the rate to quote. CHAIN_THREADS sets the nodes' chain-threads, FULL_ONLY=1 leaves the steady part out. Block signatures are K1 throughout, so that only the
// transfers differ. Keys are throwaways of this chain; they go to files under DIR, never to the output.
import {execFileSync, spawn} from 'node:child_process'
import {mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createInterface} from 'node:readline'
import {ABI, APIClient, Action, PrivateKey} from '@wharfkit/session'
import {installPq, pqTypes} from '../src/index.js'
import {bootChain, check, dev, genesis, result, sleep} from './boot.mjs'
import {loadBuilt} from './load-built.mjs'

const {BIN, LOAD, CONTRACTS, CHAIN = 'spring'} = process.env
const DIR = process.env.DIR ?? mkdtempSync(join(tmpdir(), 'tps-pq-'))
installPq({chain: CHAIN})
await loadBuilt()
const ALL = ['K1', ...pqTypes()]
const TYPES = process.env.TYPES ? process.env.TYPES.split(',') : ALL
const BLOCKS = Number(process.env.BLOCKS ?? 40), THREADS = Number(process.env.THREADS ?? 4)
const FULL_ONLY = !!process.env.FULL_ONLY // leave out the steady runs
const SLOT = CHAIN === 'alcor' ? 200 : 500, SENDERS = 10, SECONDS = 20
const limits = genesis(CHAIN).initial_configuration
const NET = limits.max_block_net_usage, CPU = limits.max_block_cpu_usage

// Savanna, as on the main net, with one BLS finalizer: the producer. LEGACY=1 keeps the old consensus a new chain starts with.
const LEGACY = !!process.env.LEGACY
const made = LEGACY ? '' : execFileSync(`${BIN}/spring-util`, ['bls', 'create', 'key', '--to-console'], {encoding: 'utf8'})
const bls = LEGACY ? null : {priv: made.match(/PVT_BLS_\S+/)[0], pub: made.match(/PUB_BLS_\S+/)[0], pop: made.match(/SIG_BLS_\S+/)[0]}

const http = [18880, 18881], p2p = [19870, 19871], procs = []
writeFileSync(join(DIR, 'genesis.json'), JSON.stringify(genesis(CHAIN)))
for (const i of [0, 1]) {
    const d = join(DIR, `node${i}`)
    mkdirSync(d, {recursive: true})
    const lines = [`http-server-address = 127.0.0.1:${http[i]}`, `p2p-listen-endpoint = 127.0.0.1:${p2p[i]}`, 'plugin = eosio::chain_api_plugin',
        'chain-state-db-size-mb = 1024', 'http-max-response-time-ms = 10000', 'abi-serializer-max-time-ms = 1000', 'p2p-max-nodes-per-host = 10']
    if (i === 0) lines.push('producer-name = eosio', 'enable-stale-production = true', 'plugin = eosio::producer_api_plugin', `signature-provider = ${dev.toPublic()}=KEY:${dev}`)
    if (i === 0 && bls) lines.push(`signature-provider = ${bls.pub}=KEY:${bls.priv}`)
    if (process.env.CHAIN_THREADS) lines.push(`chain-threads = ${process.env.CHAIN_THREADS}`)
    if (i !== 0) lines.push(`p2p-peer-address = 127.0.0.1:${p2p[0]}`)
    writeFileSync(join(d, 'config.ini'), lines.join('\n') + '\n', {mode: 0o600})
    const log = openSync(join(DIR, `node${i}.log`), 'a')
    procs[i] = spawn(`${BIN}/nodeos`, ['--data-dir', join(d, 'data'), '--config-dir', d, '--genesis-json', join(DIR, 'genesis.json')], {stdio: ['ignore', log, log]})
}
process.on('exit', () => procs.forEach((p) => p.kill('SIGKILL')))
const api = http.map((p) => new APIClient({url: `http://127.0.0.1:${p}`}))
const head = async (i) => Number((await api[i].v1.chain.get_info()).head_block_num)
for (let k = 0; ; k++) {
    try { await head(0); await head(1); break } catch (e) { if (k > 60) throw new Error('the nodes do not answer'); await sleep(500) }
}
const {client, chain, create, eosio, push, setcode} = await bootChain({url: `http://127.0.0.1:${http[0]}`, CONTRACTS})

const info = async (i) => { const x = await (await fetch(`http://127.0.0.1:${http[i]}/v1/chain/get_info`)).json(); return {head: x.head_block_num, lib: x.last_irreversible_block_num} }
const finalizers = async (i) => (await (await fetch(`http://127.0.0.1:${http[i]}/v1/chain/get_finalizer_info`)).json()).active_finalizer_policy?.finalizers?.length ?? 0
if (bls) { // eosio.system's own switch wants 21 elected producers, so eosio.bios does it, and eosio.system comes back
    await push(setcode('eosio.bios', 'eosio'))
    await push([Action.from({account: 'eosio', name: 'setfinalizer', authorization: [{actor: 'eosio', permission: 'active'}],
        data: {finalizer_policy: {threshold: 1, finalizers: [{description: 'eosio', weight: 1, public_key: bls.pub, pop: bls.pop}]}}},
    ABI.from(readFileSync(`${CONTRACTS}/eosio.bios/eosio.bios.abi`, 'utf8')))])
    await sleep(2500) // bootChain pushed this very transaction a moment ago; another second gives it another id
    await push(setcode('eosio.system', 'eosio'))
    for (let k = 0; k < 120 && !(await finalizers(0) === 1 && await finalizers(1) === 1); k++) await sleep(500)
    await sleep(20 * SLOT)
}
const now = await info(0)
check(LEGACY ? 'the chain runs the old consensus' : 'the chain runs Savanna with one finalizer, and blocks become final',
    await finalizers(0) === (LEGACY ? 0 : 1) && now.head - now.lib < 8, `head ${now.head}, final ${now.lib}`)

// The producer's blocks, from its log: asking the API for full blocks of post-quantum signatures takes seconds each
const produced = () => [...readFileSync(join(DIR, 'node0.log'), 'utf8').matchAll(/^info\s+(\S+) .*Produced block \S+ #(\d+) @ (\S+) signed by eosio \[trxs: (\d+),.* cpu: (\d+) us, elapsed: (\d+) us/gm)]
    .map(([, made, num, time, n, cpu, elapsed]) => ({num: +num, time: Date.parse(time + 'Z'), made: Date.parse(made + 'Z'), n: +n, cpu: +cpu - 100, elapsed: +elapsed})) // 100 us: onblock
const ticks = (pid) => { const f = readFileSync(`/proc/${pid}/stat`, 'utf8').split(') ')[1].split(' '); return (Number(f[11]) + Number(f[12])) * 10 } // ms of CPU
const load1 = () => Number(readFileSync('/proc/loadavg', 'utf8').split(' ')[0])
const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)]
const letters = 'abcdefghij'

// Signs count transfers, sends them at rate a second, and looks at the blocks until all are in
async function load(type, file, count, rate, label) {
    const info = await client.v1.chain.get_info(), t0 = Date.now()
    const tool = spawn(LOAD, ['--chain-id', String(chain.id), '--ref-block-id', String(info.last_irreversible_block_id), '--keys', file,
        '--count', count, '--rate', rate, '--threads', THREADS, '--port', p2p[0]].map(String), {stdio: ['pipe', 'pipe', 'inherit']})
    const lines = createInterface({input: tool.stdout})[Symbol.asyncIterator]()
    if ((await lines.next()).value !== 'ready') throw new Error(`${type}: signing failed`)
    const signed = Math.round((Date.now() - t0) / 1000)
    while (load1() > 4) await sleep(3000)

    const from = await head(0) + 1, cpu0 = procs.map((p) => ticks(p.pid)), w0 = Date.now(), lags = []
    let peak = 0, sentAt = 0, idle = 0, list = [], cpu1 = cpu0, w1 = w0
    const seen = () => list.reduce((s, x) => s + x.n, 0)
    tool.stdin.write('go\n')
    lines.next().then(() => { sentAt = Date.now() })
    while (seen() < count && idle < 60) {
        await sleep(SLOT / 2)
        const [a, b] = [await head(0), await head(1)]
        lags.push(a - b); peak = Math.max(peak, load1())
        const before = list.length
        list = produced().filter((x) => x.num >= from)
        if (list.slice(before).some((x) => x.n)) { idle = 0; cpu1 = procs.map((p) => ticks(p.pid)); w1 = Date.now() } else if (sentAt) idle++
    }
    tool.stdin.end('stop\n')
    await new Promise((r) => tool.on('exit', r))
    writeFileSync(join(DIR, `blocks-${type}-${label}.json`), JSON.stringify(list))
    const span = list.slice(list.findIndex((x) => x.n), list.findLastIndex((x) => x.n) + 1)
    const missed = (span.at(-1).time - span[0].time) / SLOT + 1 - span.length
    const cores = cpu1.map((c, i) => +((c - cpu0[i]) / (w1 - w0)).toFixed(2))
    const behind = sentAt ? Math.round(span.at(-1).made - sentAt) : null // when the block with the last transfer was made
    for (let k = 0; k < 60 && await head(1) < span.at(-1).num; k++) await sleep(1000)
    const n = Math.min(await head(1), await head(0)), same = n >= span.at(-1).num && String((await api[0].v1.chain.get_block_info(n)).id) === String((await api[1].v1.chain.get_block_info(n)).id)
    return {span, seen: seen(), missed, behind, cores, same, lag: Math.max(...lags), signed, peak}
}

const rows = []
// 12-19 figures; only to choose how much to send
const NETS = {K1: 128, FNDSA512: 416, FNDSA1024: 720, MLDSA44: 856, MLDSA65: 1160, MLDSA87: 1552, SLHDSA128S: 1680, MAYO1: 488, MAYO2: 744}
for (const type of TYPES) {
    while (load1() > 4) await sleep(5000)
    // ---- ten senders with their own keys
    const t = ALL.indexOf(type), keys = []
    for (let i = 0; i < SENDERS; i++) {
        const name = `load${letters[t]}${letters[i]}`, key = PrivateKey.generate(type)
        await create(name, key.toPublic())
        await eosio().transact({action: {account: 'eosio.token', name: 'transfer', authorization: [{actor: 'eosio', permission: 'active'}], data: {from: 'eosio', to: name, quantity: '100000.0000 EOS', memo: ''}}})
        keys.push(`${name} ${key}`)
    }
    const file = join(DIR, `keys-${type}`)
    writeFileSync(file, keys.join('\n') + '\n', {mode: 0o600})

    // ---- more than fits: what a full block holds
    const slow = type === 'SLHDSA128S' // signing takes 1.25 s each
    const most = Math.min(NET / NETS[type], CPU / limits.min_transaction_cpu_usage)
    const a = await load(type, file, Math.ceil(most * (slow ? Math.min(BLOCKS, 7) : BLOCKS)), Math.ceil(most * 1.3 * 1000 / SLOT), 'full')
    const one = (await client.v1.chain.get_block(a.span.filter((x) => x.n).sort((x, y) => x.n - y.n)[0].num)).transactions[0]
    const net = Number(one.net_usage_words) * 8
    const atLimit = a.span.filter((x) => x.cpu >= CPU * 0.97 || x.n * net >= NET - 4096)
    const full = atLimit.length >= 4 ? atLimit : a.span.slice(2, -2), n = full.reduce((s, x) => s + x.n, 0)
    const row = {
        type, perBlock: median(full.map((x) => x.n)), fullBlocks: full.length, atLimit: atLimit.length, max: Math.round(median(full.map((x) => x.n)) * 1000 / SLOT),
        netPct: Math.round(median(full.map((x) => x.n)) * net / NET * 100), cpuPct: Math.round(median(full.map((x) => x.cpu)) / CPU * 100),
        net, cpu: Math.round(full.reduce((s, x) => s + x.cpu, 0) / n), elapsed: Math.round(full.reduce((s, x) => s + x.elapsed, 0) / n),
        missed: a.missed, cores: a.cores, lag: a.lag, signed: a.signed, peak: a.peak,
    }
    check(`${type}, more than fits: every transfer gets into a block, both nodes agree`, a.same && a.seen === Math.ceil(most * (slow ? Math.min(BLOCKS, 7) : BLOCKS)), `${a.seen}, ${row.perBlock} in a full block`)

    // ---- a rate the chain keeps up with for twenty seconds
    for (const share of slow || FULL_ONLY ? [] : [0.9, 0.8, 0.7, 0.6]) {
        const rate = Math.floor(row.max * share), count = rate * SECONDS
        const s = await load(type, file, count, rate, `steady${share * 100}`)
        const ok = s.seen === count && s.same && s.missed === 0 && s.behind !== null && s.behind < 1500 && s.lag * SLOT <= 3000 // the second node keeps up too
        console.log(`    ${type} at ${rate} a second (${share * 100} %): ${s.seen} of ${count}, missed ${s.missed}, last one made ${s.behind} ms after the last was sent, lag ${s.lag}, cores ${s.cores}, load ${s.peak}${ok ? '' : ' -- not steady'}`)
        if (!ok) continue
        Object.assign(row, {steady: rate, share, steadyCores: s.cores, steadyLag: s.lag, steadyLoad: s.peak})
        break
    }
    if (!slow && !FULL_ONLY) check(`${type}: a steady rate was found`, row.steady, `${row.steady} a second for ${SECONDS} s`)
    rows.push(row)
    console.log(JSON.stringify(row))
}
writeFileSync(join(DIR, 'tps.json'), JSON.stringify(rows, null, 1))
console.log(`\n${result.passed} passed, ${result.failed} failed`)
process.exit(result.failed ? 1 : 0)
