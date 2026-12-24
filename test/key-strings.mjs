// Writes one throwaway public key and signature of each post-quantum type, as text and hex, for the tests of other
// programs that read them (eos-post-quantum-abieos/test/pq_keys.txt):  node test/key-strings.mjs <file>
import {writeFileSync} from 'node:fs'
import {Checksum256, PrivateKey} from '@wharfkit/antelope'
import {installPq, pqTypes} from '../src/index.js'
import {loadBuilt} from './load-built.mjs'

installPq()
await loadBuilt()
const lines = pqTypes().map((type) => {
    const key = PrivateKey.generate(type), pub = key.toPublic(), sig = key.signDigest(Checksum256.from('ab'.repeat(32)))
    return [type, pub, pub.data.hexString, sig, sig.data.hexString].join(' ')
})
writeFileSync(process.argv[2], lines.join('\n') + '\n')
