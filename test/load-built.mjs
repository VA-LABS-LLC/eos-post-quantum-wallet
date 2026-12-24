import {readFile} from 'node:fs/promises'
import {loadWasmAlgorithm, registerAlgorithm} from '../src/index.js'
/** Registers the algorithms whose wasm file has been built; returns the names. */
export async function loadBuilt() {
    const loaded = []
    for (const name of ['FNDSA512', 'FNDSA1024', 'MAYO1', 'MAYO2']) {
        let bytes
        try {
            bytes = await readFile(new URL(`../wasm/out/${name.toLowerCase()}.wasm`, import.meta.url))
        } catch {
            continue
        }
        registerAlgorithm(await loadWasmAlgorithm(name, bytes))
        loaded.push(name)
    }
    return loaded
}
