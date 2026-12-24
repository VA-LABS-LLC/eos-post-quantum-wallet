// A fresh local chain for the tests: genesis, every protocol feature, eosio.token and the prototype eosio.system.
// Every key is a throwaway of this local chain; the genesis key is the published EOSIO development key.
import {readFileSync} from 'node:fs'
import {ABI, APIClient, Action, Bytes, PrivateKey, Serializer, Session, SignedTransaction, Transaction} from '@wharfkit/session'
import {MemoryKeyWalletPlugin} from '../src/index.js'

export const dev = PrivateKey.from('5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3')
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

export const result = {passed: 0, failed: 0}
export const check = (name, ok, detail = '') => {
    ok ? result.passed++ : result.failed++
    console.log(`[${ok ? 'PASS' : 'FAIL'}] ${name}${detail ? ' -- ' + detail : ''}`)
    return ok
}

export const genesis = (chain) => ({
    initial_timestamp: chain === 'alcor' ? '2025-06-01T12:00:00.000' : '2018-06-01T12:00:00.000', initial_key: dev.toPublic().toLegacyString(),
    initial_configuration: {
        max_block_net_usage: 1048576, target_block_net_usage_pct: 1000, max_transaction_net_usage: 524288,
        base_per_transaction_net_usage: 12, net_usage_leeway: 500, context_free_discount_net_usage_num: 20,
        context_free_discount_net_usage_den: 100, max_block_cpu_usage: 200000, target_block_cpu_usage_pct: 1000,
        max_transaction_cpu_usage: 150000, min_transaction_cpu_usage: 100, max_transaction_lifetime: 3600,
        deferred_trx_expiration_window: 600, max_transaction_delay: 3888000, max_inline_action_size: 524288,
        max_inline_action_depth: 4, max_authority_depth: 6,
    },
})

// url: an API node of the chain that also produces (as eosio) and runs producer_api_plugin
export async function bootChain({url, CONTRACTS}) {
    const client = new APIClient({url})
    const post = async (path, body) => (await fetch(url + path, {method: 'POST', body: JSON.stringify(body)})).json()
    const chain = {id: (await client.v1.chain.get_info()).chain_id, url}

    // ---- set the chain up (K1 keys, through WharfKit as well)
    const abis = [] // set below; the session fetches the rest from the node
    const session = (actor, key, permission = 'active', options = {}) =>
        new Session({chain, actor, permission, walletPlugin: new MemoryKeyWalletPlugin(key)}, {abis, ...options})
    const eosio = (o) => session('eosio', dev, 'active', o)
    const auth = (actor, permission = 'active') => [{actor, permission}]
    const bootABI = ABI.from(readFileSync(`${CONTRACTS}/eosio.boot/eosio.boot.abi`, 'utf8'))
    const setcode = (contract, account) => [
        // the two native actions, encoded by hand: no contract is there yet to give their ABI
        Action.from({account: 'eosio', name: 'setcode', authorization: auth(account), data: {account, vmtype: 0, vmversion: 0, code: Bytes.from(readFileSync(`${CONTRACTS}/${contract}/${contract}.wasm`))}}, nativeABI),
        Action.from({account: 'eosio', name: 'setabi', authorization: auth(account), data: {account, abi: Serializer.encode({object: ABI.from(readFileSync(`${CONTRACTS}/${contract}/${contract}.abi`, 'utf8'))})}}, nativeABI),
    ]
    const nativeABI = ABI.from({
        version: 'eosio::abi/1.1',
        structs: [
            {name: 'setcode', base: '', fields: [{name: 'account', type: 'name'}, {name: 'vmtype', type: 'uint8'}, {name: 'vmversion', type: 'uint8'}, {name: 'code', type: 'bytes'}]},
            {name: 'setabi', base: '', fields: [{name: 'account', type: 'name'}, {name: 'abi', type: 'bytes'}]},
            {name: 'newaccount', base: '', fields: [{name: 'creator', type: 'name'}, {name: 'name', type: 'name'}, {name: 'owner', type: 'authority'}, {name: 'active', type: 'authority'}]},
            {name: 'permission_level', base: '', fields: [{name: 'actor', type: 'name'}, {name: 'permission', type: 'name'}]},
            {name: 'key_weight', base: '', fields: [{name: 'key', type: 'public_key'}, {name: 'weight', type: 'uint16'}]},
            {name: 'permission_level_weight', base: '', fields: [{name: 'permission', type: 'permission_level'}, {name: 'weight', type: 'uint16'}]},
            {name: 'wait_weight', base: '', fields: [{name: 'wait_sec', type: 'uint32'}, {name: 'weight', type: 'uint16'}]},
            {name: 'authority', base: '', fields: [{name: 'threshold', type: 'uint32'}, {name: 'keys', type: 'key_weight[]'}, {name: 'accounts', type: 'permission_level_weight[]'}, {name: 'waits', type: 'wait_weight[]'}]},
        ],
        actions: [{name: 'setcode', type: 'setcode'}, {name: 'setabi', type: 'setabi'}, {name: 'newaccount', type: 'newaccount'}],
    })
    const single = (key) => ({threshold: 1, keys: [{key, weight: 1}], accounts: [], waits: []})
    async function push(actions, key = dev) {
        const info = await client.v1.chain.get_info()
        const tx = Transaction.from({...info.getTransactionHeader(60), actions})
        return client.v1.chain.send_transaction(SignedTransaction.from({...tx, signatures: [key.signDigest(tx.signingDigest(chain.id))]}))
    }
    const newaccount = (name, key, creator = 'eosio') =>
        Action.from({account: 'eosio', name: 'newaccount', authorization: auth(creator), data: {creator, name, owner: single(key), active: single(key)}}, nativeABI)

    const features = (await post('/v1/producer/get_supported_protocol_features', {exclude_disabled: true, exclude_unactivatable: true}))
    const named = (f) => f.specification.find((s) => s.name === 'builtin_feature_codename')?.value
    const preactivate = features.find((f) => named(f) === 'PREACTIVATE_FEATURE').feature_digest
    await post('/v1/producer/schedule_protocol_feature_activations', {protocol_features_to_activate: [preactivate]})
    await sleep(1500)
    await push(setcode('eosio.boot', 'eosio'))
    // all but the two that retire the K1 keys this chain starts with
    const activation = (name) => Action.from({account: 'eosio', name: 'activate', authorization: auth('eosio'), data: {feature_digest: features.find((f) => named(f) === name).feature_digest}}, bootABI)
    for (const f of features.filter((x) => x.feature_digest !== preactivate && !named(x).startsWith('DISABLE_CLASSIC_KEYS'))) {
        await push([activation(named(f))])
    }
    await sleep(1500)
    const missing = ['PQ_KEYS', 'PQ_FNDSA_PRESTANDARD', 'PQ_MLDSA44', 'PQ_MLDSA87', 'PQ_CANDIDATES'].filter((n) => !features.some((f) => named(f) === n))
    check('the node has every post-quantum account key feature, all activated', missing.length === 0, missing.join(' '))
    await push(['eosio.token', 'eosio.ram', 'eosio.ramfee', 'eosio.stake', 'eosio.bpay', 'eosio.vpay', 'eosio.saving', 'eosio.names', 'eosio.rex', 'eosio.reserv', 'eosio.fees', 'eosio.reward', 'eosio.wram', 'eosio.tedp']
        .map((n) => newaccount(n, dev.toPublic())))
    await push(setcode('eosio.token', 'eosio.token'))
    await eosio().transact({actions: [
        {account: 'eosio.token', name: 'create', authorization: auth('eosio.token'), data: {issuer: 'eosio', maximum_supply: '10000000000.0000 EOS'}},
        {account: 'eosio.token', name: 'issue', authorization: auth('eosio'), data: {to: 'eosio', quantity: '1000000000.0000 EOS', memo: ''}},
    ]})
    await push(setcode('eosio.system', 'eosio'))
    await eosio().transact({action: {account: 'eosio', name: 'init', authorization: auth('eosio'), data: {version: 0, core: '4,EOS'}}})

    // ---- helpers for what follows
    const keysOf = async (account, permission) =>
        (await client.v1.chain.get_account(account)).permissions.find((p) => String(p.perm_name) === permission).required_auth.keys.map((k) => String(k.key))
    const balance = async (account) => String((await client.v1.chain.get_currency_balance('eosio.token', account))[0] ?? '0.0000 EOS')
    const transfer = (from, quantity = '1.0000 EOS', memo = '') =>
        ({account: 'eosio.token', name: 'transfer', authorization: auth(from), data: {from, to: 'eosio', quantity, memo}})
    const updateauth = (account, permission, parent, authority) =>
        ({account: 'eosio', name: 'updateauth', authorization: auth(account, permission), data: {account, permission, parent, auth: authority}})
    const create = (name, key) => eosio().transact({actions: [
        {account: 'eosio', name: 'newaccount', authorization: auth('eosio'), data: {creator: 'eosio', name, owner: single(key), active: single(key)}},
        {account: 'eosio', name: 'buyrambytes', authorization: auth('eosio'), data: {payer: 'eosio', receiver: name, bytes: 10000}},
        {account: 'eosio', name: 'delegatebw', authorization: auth('eosio'), data: {from: 'eosio', receiver: name, stake_net_quantity: '1000000.0000 EOS', stake_cpu_quantity: '1000000.0000 EOS', transfer: 0}},
        {account: 'eosio.token', name: 'transfer', authorization: auth('eosio'), data: {from: 'eosio', to: name, quantity: '100.0000 EOS', memo: ''}},
    ]})
    return {client, post, chain, session, eosio, auth, single, push, newaccount, keysOf, balance, transfer, updateauth, create, activation, setcode}
}
