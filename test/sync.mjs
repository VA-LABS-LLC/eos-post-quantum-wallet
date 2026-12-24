// How a new node takes over the history that test/net.mjs left in DIR: with one peer or five, with and without delay.
//   BIN=... DIR=<DIR of net.mjs> [LATENCY=50] node test/sync.mjs
import {spawn} from 'node:child_process'
import {mkdirSync, openSync, readFileSync, writeFileSync} from 'node:fs'
import {join} from 'node:path'

const {BIN, DIR, LATENCY = '50'} = process.env
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const info = async (port) => (await fetch(`http://127.0.0.1:${port}/v1/chain/get_info`)).json()
const run = (args, log) => { const f = openSync(log, 'w'); const p = spawn(`${BIN}/nodeos`, args, {stdio: ['ignore', f, f]}); p.done = new Promise((r) => p.on('exit', r)); return p }
const old = []
for (let i = 0; i < 5; i++) {
    const d = join(DIR, `node${i}`)
    old.push(run(['--data-dir', join(d, 'data'), '--config-dir', d, '--logconf', join(DIR, 'logging.json')], join(DIR, `again${i}.log`)))
}
const proxy = spawn(process.execPath, [new URL('delay-proxy.mjs', import.meta.url).pathname, LATENCY, ...[0, 1, 2, 3, 4].map((j) => `${21000 + j}:${19870 + j}`)], {stdio: 'inherit'})
process.on('exit', () => { proxy.kill('SIGKILL'); old.forEach((p) => p.kill('SIGKILL')) })
await sleep(8000)
const {head_block_num: head, last_irreversible_block_num: lib} = await info(18880)
console.log(`history of ${head} blocks, LIB ${lib}`)
writeFileSync(join(DIR, 'debug.json'), readFileSync(join(DIR, 'logging.json'), 'utf8').replace('"loggers":[', '"loggers":[{"name":"net_plugin_impl","level":"debug","enabled":true,"additivity":false,"appenders":["stderr"]},'))
let n = 0
for (const [label, ports] of [[`1 peer, ${LATENCY} ms`, [21001]], [`5 peers, ${LATENCY} ms`, [21000, 21001, 21002, 21003, 21004]], ['1 peer, no delay', [19871]], ['5 peers, no delay', [19870, 19871, 19872, 19873, 19874]]]) {
    const d = join(DIR, `sync${n++}`), log = `${d}.log`
    mkdirSync(d, {recursive: true})
    writeFileSync(join(d, 'config.ini'), ['http-server-address = 127.0.0.1:18890', 'p2p-listen-endpoint = 127.0.0.1:19890', 'plugin = eosio::chain_api_plugin', 'p2p-max-nodes-per-host = 30',
        'connection-cleanup-period = 5', 'chain-state-db-size-mb = 1024', 'wasm-runtime = eos-vm-jit', 'chain-threads = 2', 'net-threads = 2', ...ports.map((p) => `p2p-peer-address = 127.0.0.1:${p}`)].join('\n'))
    const t = Date.now()
    const p = run(['--data-dir', join(d, 'data'), '--config-dir', d, '--logconf', join(DIR, 'debug.json'), '--genesis-json', join(DIR, 'genesis.json')], log)
    const marks = []
    let at = 0
    while (Date.now() - t < 240000 && at < lib) { await sleep(250); try { at = (await info(18890)).head_block_num } catch { continue } if (at >= (marks.length + 1) * 500) marks.push(((Date.now() - t) / 1000).toFixed(0)) }
    const s = ((Date.now() - t) / 1000).toFixed(1)
    p.kill('SIGTERM'); await p.done
    const text = readFileSync(log, 'utf8'), count = (r) => (text.match(r) ?? []).length
    console.log(`${label}: ${at >= lib ? `synced in ${s} s` : `NOT synced, at ${at}`}; blocks not linkable yet or any more ${count(/ rejected block \d+ [0-9a-f]{64}/g)}, bad block ${count(/bad block|invalid QC/g)}, connections closed ${count(/max violations reached/g)}; seconds at every 500 blocks: ${marks.join(' ')}`)
}
await Promise.all(old.map((p) => { p.kill('SIGTERM'); return p.done }))
process.exit(0)
