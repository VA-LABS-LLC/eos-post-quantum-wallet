# Post-quantum keys in a wallet (WharfKit), prototype

> [!WARNING]
> **Prototype for testing and discussion. It has had no external audit. Do not use it on a main network or with real
> assets.** Interfaces, key formats and feature digests can change. FN-DSA here follows a pre-standard version, and MAYO
> is a candidate, not a standard. Not affiliated with or endorsed by the upstream projects.
>
> **测试版，没有经过外部审计。不能用于主网，也不能用于真实资产。**

Repositories of this prototype:
[node (Spring and Alcor)](https://github.com/VA-LABS-LLC/eos-post-quantum-spring) ·
[system contracts](https://github.com/VA-LABS-LLC/eos-post-quantum-system-contracts) ·
[CDT headers](https://github.com/VA-LABS-LLC/eos-post-quantum-cdt) ·
[abieos](https://github.com/VA-LABS-LLC/eos-post-quantum-abieos) ·
[wallet](https://github.com/VA-LABS-LLC/eos-post-quantum-wallet)

Lets WharfKit use the eight post-quantum account key types of the Spring and Alcor prototypes: create keys, move an
existing account to one, sign transactions, check signatures. It is an add-on; WharfKit's own code is not changed.

```js
import {installPq, loadWasmAlgorithm, registerAlgorithm} from './src/index.js'

installPq({chain: 'spring'})                                            // or 'alcor', see below
registerAlgorithm(await loadWasmAlgorithm('FNDSA512', wasmBytes))       // wasm/out/fndsa512.wasm

const key = PrivateKey.generate('FNDSA512')                             // WharfKit's own classes from here on
await session.transact({action: updateauth})                            // with key.toPublic() in the authority
```

## What runs the algorithms

| Key types | Code |
|---|---|
| ML-DSA-44, -65, -87, SLH-DSA-SHA2-128s | `@noble/post-quantum` 0.8.0, JavaScript |
| FN-DSA-512, -1024 | the node's own c-fn-dsa, compiled to WebAssembly |
| MAYO-1, MAYO-2 (candidates, for measurement) | liboqs 0.17.0, compiled to WebAssembly |

FN-DSA does not use noble's Falcon. Noble has Falcon round 3, and the node's c-fn-dsa differs from it in two ways: what
is signed is a 64-byte value made from the public key, the context and the message, and the hash output is read as
little-endian 16-bit numbers instead of big-endian. With only the first difference handled, the wallet's own tests
passed and the node refused the signature. Any wallet or hardware signer for FN-DSA needs checking against the node's
code, not against itself.

`wasm/build.sh` builds the modules with the clang of CDT 4.1.1. The results are not in the repository.

HAWK-512 was a ninth type until 2026-12-21. Its authors withdrew it on 2026-07-29 after a key-recovery attack, and its
code is no longer here; the figures measured with it are kept in the tables below as a record.

## What a wallet must know

- A public key on chain is a 32-byte id. The full public key is in every signature, so a signature is 1.5 to 8 KB.
- "Recovering" a key from a signature means verifying it with the key it carries and returning that key's id.
- Private key strings have the node's format (`cleos create key --key-type ...`), and are interchangeable with it.
- The type number in binary data differs by chain: ML-DSA-65 is 3 on Spring and 5 on Alcor, where 3 and 4 are Alcor's
  own key types. The setting is global, so a wallet that talks to both kinds of chain at once must call
  `setPqChain` before it serializes or reads anything for the other one. Strings do not differ.
- Every signature is checked before it is handed out.

## Tests

- `node --test test/unit.test.mjs test/vectors.test.mjs`: strings, binary forms, authorities, refusals; NIST ACVP
  vectors for ML-DSA and SLH-DSA, the draft FN-DSA host vectors.
- `test/chain.mjs`: a one-node chain with the prototype's `nodeos` and the upgraded `eosio.system`. For each key type, an
  account made with a K1 key moves active and owner to the new key through a WharfKit session, the old key stops
  working, transfers signed by the wallet arrive, signatures that were altered or belong to another transaction are
  refused, and keys and signatures are exchanged with `cleos` both ways. Then one permission with all ten key types.

Results, 2026-12-19: unit and vector tests pass. `test/chain.mjs` passes 117 of
117 checks on the Spring build and 117 of 117 on the Alcor build.

Medians of the Spring run (15 transfers per key; node and wallet on the same shared server, so times vary):

| Key | Billed NET (B) | Billed CPU (µs) |
|---|---|---|
| K1 | 120 | 267 |
| ML-DSA-65 | 1160 | 467 |
| SLH-DSA-SHA2-128s | 1688 | 967 |
| FN-DSA-512 | 424 | 249 |
| FN-DSA-1024 | 720 | 271 |
| ML-DSA-44 | 856 | 328 |
| ML-DSA-87 | 1552 | 398 |
| MAYO-1 | 496 | 296 |
| MAYO-2 | 744 | 293 |
| HAWK-512 (withdrawn 2026-07-29, removed) | 424 | 283 |

Wallet side on an Apple laptop (`test/bench.mjs`, milliseconds, median of 21, 5 for SLH-DSA):

| Key | New key | Sign (with self-check) | Check | Signature to text and back |
|---|---|---|---|---|
| K1 | 0.4 | 0.5 | 1.2 | 0.2 |
| ML-DSA-65 | 0.4 | 1.7 | 0.2 | 110 |
| SLH-DSA-SHA2-128s | 71 | 525 | 0.6 | 236 |
| FN-DSA-512 | 4.2 | 3.3 | 0.3 | 9.6 |
| FN-DSA-1024 | 15 | 6.1 | 0.2 | 38 |
| ML-DSA-44 | 0.3 | 1.2 | 0.1 | 54 |
| ML-DSA-87 | 0.4 | 1.6 | 0.4 | 198 |
| MAYO-1 | 1.2 | 3.0 | 1.3 | 14 |
| MAYO-2 | 1.1 | 2.1 | 1.0 | 39 |
| HAWK-512 (withdrawn 2026-07-29, removed) | 3.2 | 0.5 | 0.3 | 9.7 |

The last column is with WharfKit's own Base58; with `src/base58.js`, added later, it is 5 to 7 times shorter.

## The whole move on a network

`test/net.mjs` does what a live chain would have to do, with the prototype `eosio.system` and this wallet: node 0 serves the
API, nodes 1 to 4 host 21 elected producers and a standby, node 5 joins at the end. They run on one machine; every
connection between them is delayed by 50 ms each way. The steps: 21 producers with K1 block keys and BLS finality, as EOS
has today; new keys into the nodes' config, one restart at a time; all producers move their accounts, bind a
post-quantum finalizer key (`regfinpqkey`) and register post-quantum block keys (`regproducer2`); `switchpqfin`;
220 transfers; nodes stop and return; one producer changes all its keys and the standby is voted in; K1 keys are retired for
good (below); a new node syncs from genesis.

The table and the two paragraphs after it are from 2026-12-19, without the retirement of K1 keys: 42 of 42 checks on the Spring
build and 42 of 42 on the Alcor build. Accounts used all nine algorithms, blocks
and finalizers the eight that are fast enough, two producers signed each block twice (K1 + ML-DSA-44, MAYO-1 + ML-DSA-87).

| Measured over one round of 21 producers | Spring (0.5 s blocks) | Alcor (0.2 s blocks) |
|---|---|---|
| Slots missed: before, with new block keys, with everything, after the key change | 0, 0, 0, 0 of 252 | 0, 0, 0, 0 of 630 |
| Head minus last irreversible block, before and with everything | 2.0 and 2.0 blocks | 2.2 and 2.5 blocks |
| Bytes per empty block: before | 411 | 395 |
| with post-quantum block keys | 4,062 | 4,033 |
| with post-quantum finality as well | 39,678 | 30,828 |
| 5 of 21 finalizers away | finality goes on | finality goes on |
| 10 of 21 finalizers away | finality stops, blocks go on; it catches up when they return | the same |

With this mix, 21 finalizer signatures are 35.4 KB, which accounts for the Spring figure within 1 %. Alcor's is lower because
a block there often comes before all 21 votes are in (15 are enough), with or without post-quantum keys.

A new node took the Spring history (2,844 blocks) in 17 s, and Alcor's (7,254 blocks) in 39 to 41 s (`test/sync.mjs`,
with 50 ms delay, one or five peers). While syncing it closed and reopened connections: 2 to 7 times there, and about
1,300 times in 21 s in the Spring run of `net.mjs`, with the chain running. It logged no bad block or bad vote. Two causes
are visible in the logs: blocks after the switch to Savanna arrive before the node has made the switch itself (a comment
in upstream's `net_plugin.cpp` describes this), and blocks that were asked for twice arrive after the node has
passed them. Both count as "not accepted", and 13 in a row close the connection. The prototype does not change that code,
but this was not compared with an unmodified build, and large blocks may make it more frequent.

**Retiring K1 keys**, 2026-12-20. The system account goes to the producers (15 of 21), as on EOS, and they activate
`DISABLE_CLASSIC_KEYS_STAGE_1` and `_STAGE_2` (see `docs/pq_keys.md` of the node). Checked on both builds:

- `switchpqblk` is refused while one of the 21 still has a K1 key next to a post-quantum one, and works once it is gone.
- Stage 1: no new account with a K1 key; an old account goes on signing with its K1 key.
- Stage 2 is refused while a K1 key runs the system account, and with 14 of 21 signatures; 15 activate it.
- Afterwards an account that never moved can send nothing and cannot change its key. Transfers with all nine post-quantum
  algorithms go on. 15 of 21 producers give the frozen account a new key through `eosio.wrap`, and it works again.
- A new node syncs from genesis, through K1 signatures made before and the rule after.

| One round of 21 producers after stage 2 | Spring (0.5 s blocks) | Alcor (0.2 s blocks) |
|---|---|---|
| Slots missed | 0 of 252 | 0 of 630 |
| Head minus last irreversible block, at the start of that run and after stage 2 | 2.0 and 2.0 blocks | 2.1 and 2.6 blocks |
| Bytes per empty block | 36,543 | 29,583 |

The whole run passed 59 of 59 checks on Spring. On Alcor, with three nodes for the producers (`HOSTS=3`, to keep the load of the
server under 8) and so without the part where nodes stop, it passed 49 of 50: the 50th asked a fourth node that was not
running. With that corrected, a short run (`QUICK=1`) passed this check and, once more, every check on retiring K1 keys; it was
stopped at the last step, the sync of a new node, when the load passed 8. The whole run had passed that step.

Not covered: separate machines, limited bandwidth, 21 separate nodes, hours of running, full blocks, hostile peers. On
Alcor, with six nodes on the shared server, the load average reached 10.

## Transfers per second

`test/tps.mjs` measures how many transfers fit for each key type under the main net's block limits: one producer, one
node that follows it, Savanna with one finalizer, transfers signed beforehand by `trx_load` (in `tests/trx_generator` of the node) and
sent over p2p. Set `BIN`, `LOAD`, `CONTRACTS` and `CHAIN`; `TYPES` picks key types, `CHAIN_THREADS` sets the nodes' chain threads,
`FULL_ONLY=1` leaves out the steady part and `LEGACY=1` keeps the old consensus. It needs Linux, writes about 1 GB of chain data per
type and node, and `nodeos` stops by itself when the disk is 90 % full.

Steady for 20 seconds on 2026-12-20, the lower of two rounds:

| Key | Spring (per second) | Alcor (per second) |
|---|---|---|
| K1 | 2,718 | 5,414 |
| FN-DSA-512 | 3,254 | 7,048 |
| HAWK-512 (withdrawn 2026-07-29, removed) | 2,919 | 5,406 |
| FN-DSA-1024 | 2,592 | 5,040 |
| MAYO-2 | 2,509 | 5,576 |
| MAYO-1 | 2,516 | 5,204 |
| ML-DSA-44 | 2,183 | 4,852 |
| ML-DSA-87 | 1,209 | 2,688 |
| ML-DSA-65 | 1,139 | 2,345 |

SLH-DSA-SHA2-128s was only run at overload: full blocks hold 552 a second on Spring and 1,275 on Alcor. The method, all
figures, what they do not show, and why Alcor missed slots on the old consensus are in `docs/pq_keys.md` of both node branches,
"Transfers per second".

## On a phone

A React Native wallet runs its JavaScript in Hermes, which has no WebAssembly and no just-in-time compiler. `phone/` has
the algorithms as native code for iOS (`native/`, one small library, 640 KB before linking), the adapter that gives
them to this wallet code (`js/native-algorithms.js`), and a test app that runs both inside the Hermes of React Native 0.81.
The C code is c-fn-dsa and mldsa-native as in the node, slhdsa-c and MAYO from liboqs 0.17.0.

A real iPhone 15 Pro Max (iPhone16,2, iOS 27.2.1), first run, Base58 still in JavaScript, 2026-12-19, milliseconds:

| Key | Native: new key | sign | check | JavaScript in Hermes: sign | One transfer through WharfKit: sign and check | signature to text | total |
|---|---|---|---|---|---|---|---|
| ML-DSA-65 | 0.08 | 0.34 | 0.08 | 93 | 0.95 | 62 | 63 |
| SLH-DSA-SHA2-128s | 18 | 96 | 0.10 | not run | 120 | 138 | 258 |
| FN-DSA-512 | 2.34 | 0.13 | 0.01 | none | 1.55 | 5.97 | 7.52 |
| FN-DSA-1024 | 13 | 0.28 | 0.02 | none | 2.34 | 22 | 24 |
| ML-DSA-44 | 0.05 | 0.19 | 0.05 | 39 | 0.80 | 33 | 33 |
| ML-DSA-87 | 0.13 | 0.44 | 0.14 | 139 | 1.12 | 119 | 120 |
| MAYO-1 | 0.80 | 1.16 | 0.75 | none | 2.59 | 8.99 | 12 |
| MAYO-2 | 0.67 | 0.72 | 0.51 | none | 1.90 | 23 | 25 |
| HAWK-512 (withdrawn 2026-07-29, removed) | 1.75 | 0.04 | 0.03 | none | 0.54 | 6.09 | 6.63 |
| K1, WharfKit's JavaScript | | | | | 12 | 0.40 | 12 |

With native Base58 (`native/base58.c`, switched on with `setBase58()`), same iPhone, a second run the same evening, one
transfer through WharfKit, milliseconds:

| Key | sign and check | signature to text | total | text to signature | to text in JavaScript |
|---|---|---|---|---|---|
| K1, WharfKit's JavaScript | 19 | 0.42 | 20 | 0.21 |  |
| ML-DSA-65 | 1.05 | 2.10 | 3.16 | 1.41 | 66 |
| SLH-DSA-SHA2-128s | 99 | 4.45 | 104 | 2.92 | 139 |
| FN-DSA-512 | 1.55 | 0.18 | 1.72 | 0.14 | 6.06 |
| FN-DSA-1024 | 2.60 | 0.68 | 3.28 | 0.48 | 22 |
| ML-DSA-44 | 0.84 | 1.00 | 1.84 | 0.69 | 32 |
| ML-DSA-87 | 1.33 | 3.73 | 5.06 | 2.46 | 119 |
| MAYO-1 | 2.62 | 0.27 | 2.89 | 0.20 | 8.92 |
| MAYO-2 | 1.88 | 0.72 | 2.60 | 0.51 | 23 |
| HAWK-512 (withdrawn 2026-07-29, removed) | 0.57 | 0.18 | 0.75 | 0.14 | 6.18 |

In this run the app's first part, the bare native calls, was up to about 3 times slower than in the table above
(SLH-DSA 312 against 96 ms, ML-DSA-65 0.88 against 0.34), while the transfers measured seconds later were not; probably the
processor had not reached full speed. So expect a single signature after a pause to take longer than these medians.

In both tables the K1 row is JavaScript against native code for the others, so it does not say that K1 is the slower algorithm.
Not measured: heat or battery after many signatures, older phones, low-power mode.

- The signature as text was the slow part: WharfKit's Base58 took 5 s for one ML-DSA-65 signature in Hermes (simulator on a
  laptop). `src/base58.js` gives the same strings 30 times faster there. The first iPhone
  table is with that code. `native/base58.c` is another 30 to 35 times faster on the iPhone. Tested against WharfKit's
  and the JavaScript code with 1,214 strings and 7,284 altered ones, with address and undefined-behaviour checks on
  (`test/native.test.mjs`).
- SLH-DSA needs native code on a phone, and there the processor's SHA-256 instructions (`native/sha256_arm.c`); with
  portable C it took three times as long (simulator: 1,065 against 350 ms), and in JavaScript 168 s.
- On the iPhone and in the simulator the app's own checks pass (863, and 900 with native Base58) (native against JavaScript both ways, altered signatures, strings). `cleos validate
  signatures` of the Spring and of the Alcor build names the right key for a transaction signed by the app with each of the
  nine types, and not after one field is changed (`phone/check-node.sh`).

Build: `RN=<React Native project> HERMES=<hermes-engine destroot> sh phone/build-app.sh <iphonesimulator|iphoneos>`;
`phone/install.sh <app> <bundle id> ...` signs an app and puts it on a connected iPhone.
Not done: Android.

## The module for React Native wallets

`react-native-pq/` packs all this as a React Native module (TurboModule, linked automatically, also by Expo; iOS only) with a
key store. `react-native-pq/build.sh` fills in what git does not hold. In a wallet:

```js
import {installPqKeys, createKey, listKeys, deleteKey, signDigest} from 'react-native-pq-prototype'
import {PqKeyStoreWalletPlugin} from 'react-native-pq-prototype/src/session'
installPqKeys({chain: 'spring'})
const {publicKey, storage} = await createKey('MLDSA65')
new Session({..., walletPlugin: new PqKeyStoreWalletPlugin({publicKey})})
```

- Private keys are made, kept and used in native code. JavaScript gets public keys and signatures; no call returns a
  private key.
- **ML-DSA-65 and ML-DSA-87 keys live in the Secure Enclave** on iOS 26 and later (CryptoKit). It signs plain ML-DSA with an
  empty context, which is what the node checks, so the chain needs no change for it. On a Mac's enclave one signature took 6 ms.
- The other seven types, and all types before iOS 26, are Keychain items: this device only, in no backup. iOS decrypts
  them for the app at each signature, so the key is in the app's memory for that moment.
- Every signature asks for Face ID, Touch ID or the passcode (`userPresence`, the default). `unlocked` leaves that out.
- Every signature is checked before it is given out.

`phone/wallet-app/` is a small wallet-like app around it. `phone/wallet-app/build.sh` builds it from files already on the
computer and blocks downloads. The app checks itself for all nine types: make, list, sign through the session plugin,
restore the session, two requests at once, delete, wrong input (131 checks in the simulator).

On a real iPhone 15 Pro Max (iOS 27.2.1), 2026-12-19, the first version: 122 checks pass; keys of all nine types were made
with `userPresence` and signed after Face ID; `cleos` of both chains accepts all 33 signatures of that evening. Milliseconds
from the app's own checks (no prompt), key and signature through JavaScript:

| Key | kept in | new key | sign |
|---|---|---|---|
| ML-DSA-65 | enclave | 27 | 15 |
| ML-DSA-87 | enclave | 16 | 26 |
| ML-DSA-44 | Keychain | 3.2 | 5.9 |
| FN-DSA-512 | Keychain | 5.9 | 4.2 |
| FN-DSA-1024 | Keychain | 25 | 5.7 |
| SLH-DSA-SHA2-128s | Keychain | 129 | 106 |
| MAYO-1 | Keychain | 5.6 | 6.6 |
| MAYO-2 | Keychain | 4.4 | 6.9 |
| HAWK-512 (withdrawn 2026-07-29, removed) | Keychain | 35 | 3.9 |

With Face ID an ML-DSA-65 signature from the enclave took 0.55 s in all. Keychain keys took 3.4 to 4.9 s, and two requests
failed with errSecAuthFailed; the phone's owner counted three Face ID prompts for one signature. That version asked itself,
read the locked item's description, and read its data. Now the description is an item of its own without a lock, only
reading the secret can open a prompt, only one request runs at a time, and errors name the step.

With that change, on the same iPhone, 2026-12-20: **one Face ID prompt** for a signature with an FN-DSA-512 key from the Keychain,
counted by the phone's owner; 0.75 s from the request to the signature, of which reading the key behind the prompt took 0.72 s and
signing 3 ms. All 131 checks pass, and `cleos` of both chains accepts the 10 signatures of that run.

Open:
- **No backup, by design so far**: a lost phone is a lost key. An account needs a second key elsewhere, say as its owner
  permission. Import, export or a recovery phrase are a decision still to be made; enclave keys can have none of them.
- The system's prompt shows a text from JavaScript; native code signs a digest and cannot check the text against it.
- Keychain items stay when the app is deleted.
- A wallet that carries several copies of `@wharfkit/antelope` (npm does that when versions differ) must have the key types
  installed in each copy it uses; this module does one. It was tried with version 4.0.2 only.

## What a producer needs around its keys

`test/bp.mjs` (Spring 52 of 52 checks, Alcor 49 of 49, 2026-12-19) runs 21 elected producers on four nodes, three on Alcor, and checks the tools around their keys: registering with `cleos` and
`spring-util pq-finalizer` only, block keys held by `keosd`, peer keys (a fixed list of known peers, and producers' nodes
that find each other with the keys on chain), a change of block key, and reading every block back through state history with
the C++ reader (`eos-post-quantum-abieos`) and with WharfKit. Results and figures: "Producer tools" in `docs/pq_keys.md` of the Spring and
Alcor trees. Two things it showed for the people who run such nodes:

- With block keys in `keosd`, raise `keosd-provider-timeout` from 5 to 100 ms. At 5 ms a producer with an ML-DSA-65 or
  ML-DSA-87 key loses nearly all its blocks.
- When restarting several producers, wait until one has received new blocks before restarting the next. `nodeos` makes no
  block after a restart until it has received a new one, so if all restart without a block in between, the chain stands
  still. This is stock behaviour, whatever the keys.

`test/key-strings.mjs` writes the keys and signatures that `eos-post-quantum-abieos` is tested with.

## Not done

- Not run in a browser, and on one iPhone model only, in a test app (see above).
- No protection against timing measurements is claimed for the JavaScript code, and noble has had no independent audit.
- No hardware wallet and no seed-phrase derivation (how a PQ key follows from a recovery phrase is an open design point).
  Key storage exists for iOS only (above); `MemoryKeyWalletPlugin` is for tests.
- Existing wallets and the published WharfKit packages do not know these keys.
