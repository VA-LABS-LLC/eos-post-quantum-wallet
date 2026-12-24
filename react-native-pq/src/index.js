// Post-quantum keys for a React Native wallet built on WharfKit.
//   installPqKeys({chain: 'spring' | 'alcor'})   once, before any key or signature is read
//   createKey, listKeys, deleteKey, signDigest   private keys stay in native code; there is no call that returns one
import {Checksum256, PublicKey, Signature} from '@wharfkit/antelope'
import {algorithmSizes, installPq, isPqType, pqTypes, registerAlgorithm, setBase58, setPqChain} from '../lib/install.js'
import NativePqKeys from './NativePqKeys'

export {isPqType, pqTypes, setPqChain}

const inStore = (name) => () => { throw new Error(`${name}: private keys are made and used in the key store only`) }

export function installPqKeys({chain = 'spring'} = {}) {
    const native = globalThis.__pqKeys
    if (!native || !NativePqKeys) throw new Error('The native module PqKeys is not in this app')
    for (const [name, [publicKeySize, signatureSize]] of Object.entries(algorithmSizes)) {
        registerAlgorithm({
            name, publicKeySize, signatureSize, privateKeySize: 0,
            generate: inStore(name), publicKey: inStore(name), sign: inStore(name),
            verify: (pub, digest, sig) => native.verify(name, pub, digest, sig),
        })
    }
    setBase58({encodeCheck: native.encode, decodeCheck: native.decode})
    installPq({chain})
}

/** What this phone offers: {enclave: ML-DSA-65 and ML-DSA-87 keys in the Secure Enclave, passcode: a passcode is set} */
export const support = () => NativePqKeys.support()

/**
 * Makes a key on this phone; it can neither be read out nor moved to another one.
 * protection: 'userPresence' asks for Face ID, Touch ID or the passcode at every signature; 'unlocked' only needs an
 * unlocked phone, for keys of little worth.
 */
export async function createKey(type, {protection = 'userPresence'} = {}) {
    const key = await NativePqKeys.create(type, protection)
    return {...key, publicKey: PublicKey.from(key.publicKey)}
}
export const listKeys = async () => (await NativePqKeys.list()).map((key) => ({...key, publicKey: PublicKey.from(key.publicKey)}))

/** Deletes the private key for good. Make sure first that no account depends on it. */
export const deleteKey = (publicKey) => NativePqKeys.remove(String(publicKey))

/** reason: shown to the user by the system when it asks for Face ID. The phone cannot check it against the digest. */
export const signDigest = async (publicKey, digest, {reason = 'Sign a transaction'} = {}) =>
    Signature.from(await NativePqKeys.sign(String(publicKey), Checksum256.from(digest).hexString, reason))
