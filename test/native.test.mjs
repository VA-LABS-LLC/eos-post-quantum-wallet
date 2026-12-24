// The native code of phone/ against the wallet's JavaScript and WebAssembly code, which the node has checked (chain.mjs).
// Needs: sh phone/native/build.sh macosx phone/out/macosx
import {execFileSync} from 'node:child_process'
import {existsSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import test from 'node:test'
import assert from 'node:assert/strict'
import {algorithms} from '../src/algorithms.js'
import {decodeCheck, encodeCheck} from '../src/base58.js'
import {loadWasmAlgorithm} from '../src/index.js'
import {Base58, Bytes} from '@wharfkit/antelope'
import {readFileSync} from 'node:fs'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))
test("signatures of the native code verify in the wallet", {skip: !existsSync(here('../phone/out/macosx/libpq.a')) && 'not built'}, async () => {
    execFileSync('xcrun', ['clang', '-O2', '-o', here('../phone/out/macosx/test'), here('../phone/native/test.c'), here('../phone/out/macosx/libpq.a'), '-framework', 'Security'])
    const lines = execFileSync(here('../phone/out/macosx/test'), {encoding: 'utf8'}).trim().split('\n')
    assert.equal(lines.length, 24)
    const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex'))
    for (const line of lines) {
        const [name, pub, msg, sig] = line.split(' ')
        const a = algorithms.find((x) => x.name === name) ?? await loadWasmAlgorithm(name, readFileSync(here(`../wasm/out/${name.toLowerCase()}.wasm`)))
        assert.equal(pub.length, 2 * a.publicKeySize)
        assert.equal(sig.length, 2 * a.signatureSize)
        assert.ok(a.verify(bytes(pub), bytes(msg), bytes(sig)), name)
        const bad = bytes(sig); bad[40] ^= 1
        assert.ok(!a.verify(bytes(pub), bytes(msg), bad), name)
    }
})

test("native Base58 gives the same strings as WharfKit and reads them back", () => {
    const program = here('../phone/out/base58-test')
    execFileSync('mkdir', ['-p', here('../phone/out')])
    execFileSync('cc', ['-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-o', program, here('../phone/native/base58_test.c'), here('../phone/native/base58.c')])
    const run = (lines) => execFileSync(program, {input: lines.join('\n') + '\n', encoding: 'utf8', maxBuffer: 1 << 28}).trim().split('\n')
    const hex = (d) => Buffer.from(d).toString('hex') || '-'
    const cases = []
    for (let size = 0; size < 300; size++) for (const kind of ['random', 'zeros first', 'all 255', 'all 0']) {
        const data = crypto.getRandomValues(new Uint8Array(size))
        if (kind === 'zeros first') data.fill(0, 0, 1 + size % 9)
        if (kind.startsWith('all')) data.fill(+kind.slice(4))
        cases.push([data, size % 2 ? 'K1' : 'MLDSA65'])
    }
    for (const size of [1563, 3073, 3732, 5261, 7219, 7888, 12000]) for (const fill of [null, 255]) {
        const data = crypto.getRandomValues(new Uint8Array(size))
        if (fill !== null) data.fill(fill)
        cases.push([data, 'SLHDSA128S'])
    }
    const texts = run(cases.map(([d, t]) => `e ${hex(d)} ${t}`))
    cases.forEach(([d, t], i) => {
        assert.equal(texts[i], encodeCheck(d, t))
        if (d.length < 2000) assert.equal(texts[i], Base58.encodeRipemd160Check(new Bytes(d), t))
    })
    const back = run(cases.map(([, t], i) => `d ${texts[i]} ${t}`))
    cases.forEach(([d], i) => assert.equal(back[i], '-' + Buffer.from(d).toString('hex')))
    // changed strings: the same answer as the JavaScript code, whatever it is
    const bad = []
    cases.forEach(([, t], i) => {
        const at = (i * 31) % texts[i].length, put = (c) => texts[i].slice(0, at) + c + texts[i].slice(at + 1)
        bad.push([put(texts[i][at] === '7' ? '8' : '7'), t], [put('0'), t], [put('~'), t], [texts[i].slice(0, at + 1), t], ['1' + texts[i], t], [texts[i], 'R1'])
    })
    const answers = run(bad.map(([s, t]) => `d ${s} ${t}`))
    bad.forEach(([s, t], i) => {
        let expected
        try { expected = '-' + Buffer.from(decodeCheck(s, t)).toString('hex') } catch (e) { expected = /character/.test(e.message) ? 'error 1' : 'error 2' }
        assert.equal(answers[i], expected, `${s.slice(0, 60)} ${t}`)
    })
})
