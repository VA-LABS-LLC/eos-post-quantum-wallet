// The asynchronous half of the native module. The synchronous half, checking signatures and key text, is put on the
// JavaScript runtime when this module loads (globalThis.__pqKeys, see index.js).
import type {TurboModule} from 'react-native'
import {TurboModuleRegistry} from 'react-native'

export type Key = {
  publicKey: string // PUB_<type>_..., also the key's name in the store
  type: string
  storage: string // 'enclave' or 'keychain'
  protection: string // 'userPresence' or 'unlocked'
  created: number // seconds since 1970
}

export interface Spec extends TurboModule {
  support(): Promise<{enclave: boolean; passcode: boolean}>
  create(type: string, protection: string): Promise<Key>
  list(): Promise<Array<Key>>
  remove(publicKey: string): Promise<boolean>
  sign(publicKey: string, digest: string, reason: string): Promise<string>
}

export default TurboModuleRegistry.getEnforcing<Spec>('PqKeys')
