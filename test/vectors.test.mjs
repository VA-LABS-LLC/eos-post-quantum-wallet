// The wallet's implementations against the vector files the node's tests use (../eos-post-quantum-spring).
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {existsSync, readFileSync} from 'node:fs'
import {ml_dsa44, ml_dsa65, ml_dsa87} from '@noble/post-quantum/ml-dsa.js'
import {slh_dsa_sha2_128s} from '@noble/post-quantum/slh-dsa.js'
import {loadWasmAlgorithm} from '../src/index.js'

const dir = new URL('../../eos-post-quantum-spring/libraries/libfc/test/crypto/vectors/', import.meta.url)
const skip = !existsSync(dir) && 'the node repository is not next to this one'
const bytes = (hex) => new Uint8Array(Buffer.from(hex, 'hex'))

for (const [file, scheme] of [['mldsa44', ml_dsa44], ['mldsa65', ml_dsa65], ['mldsa87', ml_dsa87], ['slhdsa128s', slh_dsa_sha2_128s]]) {
    test(`NIST ACVP sigVer, ${file}`, {skip}, () => {
        const cases = readFileSync(new URL(`acvp_${file}_sigver_pure.txt`, dir), 'utf8').split('\n\n').filter((b) => b.includes('tcId:'))
            .map((b) => Object.fromEntries(b.split('\n').filter((l) => l.includes(': ') || l.endsWith(':')).map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()])))
        let valid = 0
        for (const c of cases) {
            let ok = false
            try {
                ok = scheme.verify(bytes(c.sig), bytes(c.msg), bytes(c.pk), {context: bytes(c.ctx)})
            } catch {} // a wrong length throws; the node says false
            assert.equal(ok, c.pass === 'true', `tcId ${c.tcId}`)
            valid += ok
        }
        assert.ok(cases.length >= 14 && valid > 0, `${cases.length} cases, ${valid} valid`)
    })
}

test('draft FN-DSA host vectors (antelope-rust)', {skip}, async () => {
    const {blobs, cases} = JSON.parse(readFileSync(new URL('host_vectors_fndsa_verify.json', dir), 'utf8'))
    const load = async (name) => loadWasmAlgorithm(name, readFileSync(new URL(`../wasm/out/${name.toLowerCase()}.wasm`, import.meta.url)))
    const algorithms = [await load('FNDSA512'), await load('FNDSA1024')]
    const data = (span) => span?.data && (span.data.blob ? bytes(blobs[span.data.blob]) : span.data.hex !== undefined ? bytes(span.data.hex) : undefined)
    let valid = 0, invalid = 0
    for (const c of cases) {
        const [msg, sig, pk] = [data(c.inputs?.msg), data(c.inputs?.sig), data(c.inputs?.pk)]
        const a = algorithms.find((x) => pk?.length === x.publicKeySize && sig?.length === x.signatureSize)
        // the others are about the contract function: other sizes, key hints, memory spans
        if (!a || !msg || c.expect.return === undefined) continue
        assert.equal(a.verify(pk, msg, sig), c.expect.return === 1, c.id)
        c.expect.return ? valid++ : invalid++
    }
    assert.ok(valid >= 6 && invalid >= 8, `${valid} valid, ${invalid} invalid`)
    console.log(`FN-DSA vectors used: ${valid} valid, ${invalid} invalid`)
})
