// A WharfKit wallet plugin that holds one private key in memory, for tests and demos only. A real wallet keeps the
// key in its own secure storage and calls PrivateKey.signDigest there.
import {AbstractWalletPlugin} from '@wharfkit/session'
import {Checksum256, PrivateKey} from '@wharfkit/antelope'

export class MemoryKeyWalletPlugin extends AbstractWalletPlugin {
    #key
    constructor(privateKey) {
        super()
        this.#key = PrivateKey.from(privateKey)
    }
    get id() {
        return 'memory-key-prototype'
    }
    // nothing secret goes into what a session stores
    get data() {
        return {}
    }
    set data(_) {}
    async login(context) {
        if (!context.permissionLevel || !context.chain) throw new Error('Choose a chain and a permission')
        return {chain: context.chain.id, permissionLevel: context.permissionLevel}
    }
    async sign(resolved, context) {
        const digest = resolved.transaction.signingDigest(Checksum256.from(context.chain.id))
        return {signatures: [this.#key.signDigest(digest)]}
    }
}
