// A WharfKit wallet plugin on top of the key store: a Session signs with a key of this phone.
import {AbstractWalletPlugin} from '@wharfkit/session'
import {Checksum256} from '@wharfkit/antelope'
import {signDigest} from './index'

export class PqKeyStoreWalletPlugin extends AbstractWalletPlugin {
    #reason
    /** reason(resolved) -> the text the system shows while it asks for Face ID */
    constructor({publicKey, reason = () => 'Sign a transaction'} = {}) {
        super()
        if (publicKey) this.data = {publicKey: String(publicKey)}
        this.#reason = reason
    }
    get id() {
        return 'pq-key-store-prototype'
    }
    async login(context) {
        if (!context.permissionLevel || !context.chain) throw new Error('Choose a chain and a permission')
        return {chain: context.chain.id, permissionLevel: context.permissionLevel}
    }
    async sign(resolved, context) {
        const digest = resolved.transaction.signingDigest(Checksum256.from(context.chain.id))
        return {signatures: [await signDigest(this.data.publicKey, digest, {reason: this.#reason(resolved)})]}
    }
}
