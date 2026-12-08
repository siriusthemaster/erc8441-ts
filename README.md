# erc8441-ts

Independent TypeScript implementation of [ERC-8441](https://eips.ethereum.org/EIPS/eip-8441), ERC-5564 `schemeId` 3: hybrid ML-KEM-768 and secp256k1 stealth addresses. It also has ERC-5564 Announcer and ERC-6538 registry calldata helpers.

This is a standalone package. It shares no code with the Rust reference ([pq-stealth-scheme3-public](https://github.com/namnc/pq-stealth-scheme3-public)) or `kohaku-stealth` in [kohaku-rs](https://github.com/ethereum/kohaku-rs). The tests check that this implementation and those fixtures agree.

No independent security review yet. Spending stays on secp256k1, so a quantum attacker can still spend from a stealth address. The scheme protects the announcement layer only (see the ERC).

Maintained by Sirius, an independent ERC-8441 implementer (not an author of the ERC).

Dependencies: `@noble/curves`, `@noble/hashes`, `@noble/post-quantum`, and `@scure/bip39` for the 24-word backup. No network calls and no key storage: the host wallet supplies keys and logs.

## Quick start

```ts
import {
  bindScanner,
  decodeAnnouncementLog,
  decodeMetaAddress,
  deriveKeys,
  encodeAnnounce,
  generateStealthAddress,
  scanAnnouncement,
  spendKey,
} from 'erc8441-ts';

// Recipient: keys from a 32-byte master (HKDF, same derivation as kohaku-stealth).
const me = deriveKeys(master);
// me.metaAddress  1250 B, register with ERC-6538 registerKeys(3, meta)
// me.masterKey    32 B spending key, never leaves the owner
// me.trackingKey  96 B viewing key, may go to a scanning service

// Sender: one-time address and the announcement for it.
const payment = generateStealthAddress(me.metaAddress);
const announceCalldata = encodeAnnounce({
  stealthAddress: payment.stealthAddress,
  ephemeralPubKey: payment.ephemeralPubKey, // epk || ct, 1121 B
  metadata: Uint8Array.of(payment.viewTag),
});
// Send `announceCalldata` to the Announcer, then fund payment.stealthAddress.

// Recipient: scan logs.
const scanner = bindScanner(me.trackingKey, decodeMetaAddress(me.metaAddress));

for (const log of logs) {
  const announcement = decodeAnnouncementLog(log);
  const match = announcement && scanAnnouncement(scanner, announcement);

  if (match) {
    const privateKey = spendKey(me.masterKey, match); // controls match.stealthAddress
  }
}
```

## API

| Function | Side | What it does |
| --- | --- | --- |
| `generateKeys(seed)`, `generateRandomKeys()` | recipient | ERC-8441 section 2.1 from a 128-byte seed, or from the CSPRNG |
| `deriveKeys(master, index?)`, `deriveKeygenSeed` | recipient | HKDF-SHA256 seed derivation, compatible with `kohaku-stealth` |
| `encodeMetaAddress`, `decodeMetaAddress`, `metaAddressToUri`, `parseMetaAddressUri` | both | 1250-byte meta-address with full validation, including the FIPS 203 `ek` check |
| `generateStealthAddress(meta)` | sender | one-time address, `epk \|\| ct`, view tag |
| `createScanner`, `bindScanner` | recipient | cache `ek`, `dk` and keys once. `bindScanner` also checks the tracking key against the meta-address |
| `scanAnnouncement`, `scanAnnouncements` | recipient | section 2.5, with every skip of section 2.7. Matches are deduplicated |
| `checkStealthAddress`, `computeStealthKey` | recipient | the ERC-5564 methods of section 2.8 |
| `spendKey(master, match)` | recipient | one-time key, verified against the matched address |
| `encodeAnnounce`, `encodeRegisterKeys`, `encodeStealthMetaAddressOf`, `decodeStealthMetaAddressResult` | both | calldata for the canonical Announcer `0x55649E01B5Df198D18D95b5cc5051630cfD45564` and registry `0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538` |
| `decodeAnnouncementLog` | recipient | `Announcement` log to fields. `null` for anything malformed |
| `nativeTransferMetadata`, `erc20TransferMetadata` | sender | ERC-5564 token metadata after the view tag |
| `checkCachedMetaAddress(cached, fresh)` | sender | compare a cached meta-address with a fresh ERC-6538 read: `current`, `stale` (with the fresh one), `cleared` or `invalid` |
| `createKeyHistory`, `scanKeyHistory` | recipient | scan every key generation ever registered under one `schemeId`, and flag a payment to an old one as `stale` |
| `backupSeedToWords`, `wordsToBackupSeed`, `generateBackupSeed` | recipient | the 32-byte backup seed `E` as 24 BIP-39 words |
| `deriveBackup(E, account)` | recipient | one backup for two things: the ERC-8543 recovery entry and the scheme 3 keys |
| `deriveRecoveryKey`, `deriveRotationSecret`, `recoveryCommitment`, `rotationHash`, `sealHash`, `registerDigest`, `encodeRecoveryRegister` | recipient | ERC-8543 values and calldata (built only, nothing is sent) |
| `chooseScheme(entries)`, `DEFAULT_SCHEME_ID` | sender | scheme 3 by default from fresh ERC-6538 entries. Falls back to a scheme 1 entry and returns the note `classical-only discovery privacy` |
| `discoveryPrivacy(schemeId)`, `CLASSICAL_ONLY_NOTE` | both | what protects discovery under a scheme (`hybrid` or `classical-only`). `spendingPostQuantum` is always `false` |
| `checkRecipientPoisoning(recipient, getCode)`, `classifyRecipientCode`, `parseDelegation`, `getCodeFromProvider`, `KNOWN_POISONING_DELEGATES` | sender | EIP-7702 address poisoning check: read `eth_getCode` before showing a recipient from history and warn when it delegates (`0xef0100` and delegate) to a known poisoning delegate |

Errors are `StealthError` with a stable `code`. Malformed announcements are never errors: they are skips. Malformed caller keys always are.

## Scheme 3 by default

New code should pay to and register under scheme 3. `chooseScheme` picks scheme 3 when the recipient has a valid scheme 3 entry and only falls back to scheme 1 with the note `classical-only discovery privacy`. Under both schemes the one-time address is a secp256k1 key, so spending is classical: `discoveryPrivacy(...).spendingPostQuantum` is always `false`.

## EIP-7702 address poisoning

Look-alike accounts that delegate (EIP-7702) to a poisoning contract get planted in transfer histories. Before a wallet shows a recipient from history:

```ts
import { checkRecipientPoisoning, getCodeFromProvider } from 'erc8441-ts';

const check = await checkRecipientPoisoning(recipient, getCodeFromProvider(window.ethereum));
if (check.knownPoisoning) showWarning(check.warning);
```

The initial list has the two delegates from the [Ethereum Magicians report](https://ethereum-magicians.org/t/unlabeled-eip-7702-address-poisoning-infrastructure-26-687-delegated-look-alike-accounts-two-delegates/30651): `0x7bafbC8C81159fDdF5e1b825D7BA88de0007E40a` and `0x0BcbfF74764Ca86325F0A3aCfC3deD47F2e7f9BE`. Pass your own list as the third argument to extend it.

## Scan cost

Scanning one `schemeId` 3 announcement costs one ECDH and one ML-KEM-768 decapsulation, with no cheaper prefilter. Cache the scanner and reuse it.

## Tests

```shell
npm test
```

Also available: `npm run typecheck`, `npm run lint`, and `npm run build`.

No network and no secrets. The suite is 192 tests across 16 files. Each file maps to the vectors it runs:

| Test file | Vectors |
| --- | --- |
| `tests/offset.test.ts` | `section-1.json`: all 6 official section 1 rows (V1-01, V1-02, V1-03, V1-04, V1-05, V1-07) |
| `tests/keys.test.ts` | `section-2.json`: official keygen and meta-address rows (V3-01, V3-02, V3-02a, V3-03, V3-09, V3-10, V3-11, V3-12, V3-19) |
| `tests/combiner.test.ts` | `section-2.json`: official combiner rows (V3-04, V3-05, V3-06, V3-06a, V3-06b, V3-07) |
| `tests/sender.test.ts` | `section-2.json`: official stealth-address and sender rows (V3-08, V3-13, V3-16). `ml-kem-768-acvp.json`: encapsulation key and randomness for the sender path |
| `tests/scanner.test.ts` | `section-2.json`: official scan and skip rows (V3-08a, V3-14, V3-15, V3-17, V3-18). `ml-kem-768-acvp.json`: decapsulation keys for those cases. `kohaku-rs-payment.json`: meta-address, scan, and spend key |
| `tests/kem.test.ts` | `ml-kem-768-acvp.json`: all vendored NIST ACVP ML-KEM-768 cases (3 keyGen, 3 encapsulation, 10 decapsulation, 10 encapsulationKeyCheck) |
| `tests/contracts.test.ts` | `abi-oracle.json`: calldata and log encoding against an independent viem encoder. `kohaku-rs-payment.json`: the announce, register, and log fixtures |
| `tests/derive.test.ts` | none in `tests/vectors/`. Inline Rust golden values from `namnc/pq-stealth-scheme3-public` for the HKDF keygen seed |
| `tests/retired-suite.test.ts` | `retired-suite.json`: a deterministic late schemeId 3 payment after the ERC-6538 entry is cleared, plus an in-memory registry flow |
| `tests/stale-meta.test.ts` | `stale-meta.json`: a key rotation inside schemeId 3, the stale cache flagged by the registry check, and a deterministic payment to the old meta-address found and flagged by the key history |
| `tests/erc8543.test.ts` | `erc8543-backup.json`: every ERC-8543 test case (tags, commitment, rotation hash, seal, EIP-712 digest and signature, the 24-word seed vector with its ML-DSA-44 key), plus the pinned scheme 3 keys from the same seed |
| `tests/differential.test.ts` | none fixed. 1000 fast-check runs at seed 20261206 against the MetaMask Snap's scheme 3 path and a from-the-ERC oracle; a mismatch prints a new vector |
| `tests/agility.test.ts` | none in `tests/vectors/`. Live construction of the pluggable KEM interface, suite registration, and an end-to-end swap to ML-KEM-1024 (not part of ERC-8441) |
| `tests/coverage.test.ts` | `section-1.json` and `section-2.json`: fails if any official vector row is not exercised by name (29 of 29) |
| `tests/poisoning.test.ts` | `poisoning.json`: 8 EIP-7702 code cases (P-01 to P-08: plain EOA, both listed delegates, an unlisted delegate, contract code, short, long and wrong-version designators), plus an EIP-1193 `eth_getCode` mock |
| `tests/privacy.test.ts` | none in `tests/vectors/`. Scheme 3 default, scheme 1 fallback with the `classical-only discovery privacy` note, and no PQ spending claim |

`tests/vectors/` holds copies. `section-*.json` come from `ethereum/ERCs` `assets/erc-8441/vectors` (CC0). `ml-kem-768-acvp.json` is the subset of NIST ACVP-Server data vendored by the Rust reference's `vectors/tier1`. `retired-suite.json` pins a deterministic late schemeId 3 payment. `stale-meta.json` pins a payment to a rotated-away meta-address. `poisoning.json` pins EIP-7702 code cases for the two delegates from the Ethereum Magicians report. `erc8543-backup.json` copies the ERC-8543 test cases from `ethereum/ERCs` PR 2313 (CC0) and adds this package's scheme 3 outputs for the same seed.

## Post-Quantum Account Facts (reader)

[ERCs PR 2327](https://github.com/ethereum/ERCs/pull/2327) (soli0x) defines `IPostQuantumAccount` and a tracker procedure that labels an account classical, hybrid, upgradeable by others, post-quantum only, or not stated. `readPqAccountFacts(provider, account)` runs that procedure over `eth_getCode` and `eth_call` at one block. An EIP-7702 delegated EOA (`0xef0100` and delegate) is always classical (step 1), whatever its delegate returns. An [EIP-7851](https://eips.ethereum.org/EIPS/eip-7851) account (`0xef0101` and delegate, spec at `2531ce09`, in hegota-devnet-0) has ECDSA disabled for transactions and 7702 authorizations, so step 1 does not fire and the facts its delegate states decide the label; the report carries `delegationPrefix`, `delegate` and `ecdsaDisabled`. Until EIP-8151 restricts `ecRecover`, the old key still passes contracts that check signatures themselves (ERC-2612 `permit`), so `residualEcrecover` is true and `spendingPostQuantum` stays false; pass `ecrecoverRestricted: true` on a chain with EIP-8151. `spendingPostQuantum` is true only for `post-quantum-only` on a code hash the caller has reviewed: the ERC requires saying so when the code has not been reviewed. Pure labelling of already-read code and facts is `labelPqAccount`.

Decision 1 of 8.12 (daily learning): our `PrivateReceive7702` delegate in the 7702-receive repo implements the interface honestly (empty scheme, itself as classical and upgrade authority). Stealth receive protects discovery, not spending: one-time addresses are still secp256k1, and the main EOA keeps its ECDSA key. `tests/account-facts.test.ts` replays anvil answers recorded against that delegate and against MockPqAccount variants for every tracker step.

## Negative vectors and the noble upgrade gate

`tests/wycheproof.test.ts` runs [Wycheproof](https://github.com/C2SP/wycheproof) negative vectors on every `npm test`, following the pattern of [noble-curves PR 264](https://github.com/paulmillr/noble-curves/pull/264): invalid rows go through the same parser and the same options as valid rows, so a check that a new release drops fails a test instead of being hidden by an early length error.

- ECDSA secp256k1 SHA-256 with DER signatures, all 476 rows, through `@noble/curves` with `format: 'der'` and `lowS: false` on every branch. A canary checks that a valid signature with one appended byte is refused by the DER parser, not by the signature check.
- ML-KEM-768 through this package's `ML_KEM_768` backend: decapsulation keys and ciphertexts that are too short or too long (our own checks must throw `StealthError` before the backend sees them), unreduced and wrong-length encapsulation keys, and the implicit-rejection and malleable-ciphertext rows, which must return Wycheproof's exact `K`.

The vectors are filtered copies (every invalid and flagged row, up to 24 plain valid rows per group) made by `scripts/vendor-wycheproof.py` from a pinned C2SP/wycheproof commit, recorded in each file's `vendored.from`.

**Before any bump of `@noble/post-quantum`** (or `@noble/curves`, `@noble/hashes`), run:

```sh
npm run gate:noble
```

It runs the NIST ACVP ML-KEM-768 KATs (`tests/kem.test.ts`), the Wycheproof negative vectors, the ERC-8441 key and sender vectors, and then `scripts/noble-gate-bench.ts`. The benchmark times ML-KEM-768 keygen, encapsulate and decapsulate relative to a dependency-free JavaScript workload in the same process, so it compares across machines, and fails if any ratio is more than 2.5 times its baseline in `bench/noble-gate-baseline.json` (`NOBLE_GATE_FACTOR` changes the bound). CI runs the gate on every pull request, so a Dependabot bump cannot merge without it. After a bump has been reviewed and passes, `npm run gate:noble:baseline` records the new baseline in the same commit.

## KEM agility

The KEM sits behind a small interface, so ML-KEM-768 is one backend, not a hard-coded primitive.

```ts
interface Kem {
  name: string;                 // 'ML-KEM-768', informational
  hpkeKemId: number;            // IANA HPKE KEM id, 0x0041 for ML-KEM-768, informational
  seedLength: number;           // 64, held in the tracking key
  encapsulationKeyLength: number;
  decapsulationKeyLength: number;
  ciphertextLength: number;
  sharedSecretLength: number;   // must be 32 for the combiner
  encapsulationRandomnessLength: number;
  isValidEncapsulationKey(ek): boolean;
  keygen(seed): { ek, dk };
  encapsulate(ek, randomness?): { ct, ss };
  decapsulate(ct, dk): ss;      // implicit rejection, never throws on a well-formed ct
}
```

A `HybridSuite` binds one backend to one ERC-5564 `schemeId`, a keygen name and a combiner domain separator, and derives every wire length from the backend. `SCHEME_3` is ERC-8441 as written (ML-KEM-768, `pq-stealth/hybrid-payment/v1`, 1250-byte meta-address, 1121-byte `ephemeralPubKey`) and is the default everywhere, so the existing API and all official vectors are unchanged.

The `schemeId` is the KEM identifier on the wire. It is already in every `Announcement` log and keys every ERC-6538 entry, so a swap needs no in-band KEM byte and no contract change: a new KEM is a new `schemeId`, a new domain separator and new vectors. `registerSuite` refuses to replace a registered `schemeId` or reuse a domain separator, so old announcements keep their derivation rules.

```ts
import { defineSuite, registerSuite, ML_KEM_1024, deriveKeys, generateStealthAddress, bindScanner, decodeMetaAddress } from 'erc8441-ts';

const suite = registerSuite(defineSuite({
  schemeId: 0xfff1,             // test-only id, not registered in ERC-5564
  name: 'experimental (direct KEM, hybrid, ML-KEM-1024)',
  kem: ML_KEM_1024,
  combinerDomain: 'pq-stealth/hybrid-payment/v1/ML-KEM-1024',
}));

const me = deriveKeys(master, 0, suite);                         // 1634-byte meta-address
const pay = generateStealthAddress(me.metaAddress, undefined, suite); // 1601-byte ephemeralPubKey
const scanner = bindScanner(me.trackingKey, decodeMetaAddress(me.metaAddress, suite), suite);
```

`ML_KEM_1024` ships only to prove the swap end to end in `tests/agility.test.ts`. It is not part of ERC-8441.

## Retiring a suite

A recipient retires a suite by clearing its ERC-6538 entry (`encodeRegisterKeys(new Uint8Array(0), schemeId)`). That stops senders who read the registry, not wallets that cached the old meta-address, so a payment can still arrive under the retired suite.

- `selectSuite(entries, preference)`: sender side. Takes a fresh registry read and the sender's preference order, and returns the first suite with a non-empty, valid entry. A cleared suite is never chosen. A malformed entry is skipped.
- `createScannerSet(scanners)` and `scanLog(set, announcements)`: recipient side. Each announcement is processed under the scanner for the `schemeId` it carries. There is no remove-on-retire: keep the scanner of every suite you ever registered, so late payments to a retired suite are still found. Matches carry `schemeId` and `metadata`, so the token metadata is available.

`tests/retired-suite.test.ts` runs the whole flow against an in-memory ERC-6538 model built from real calldata, and `tests/vectors/retired-suite.json` pins a deterministic late schemeId 3 payment.

## Stale cached meta-address

A recipient can also rotate keys without leaving schemeId 3: derive the next `keygenIndex` and register it again with `registerKeys(3, meta)`. A sender that cached the old meta-address keeps paying keys the recipient's current scanner no longer covers.

- Sender: `checkCachedMetaAddress(cached, freshRegistryRead)` before paying. `stale` comes back with the fresh meta-address to pay instead. `cleared` and `invalid` mean do not pay under schemeId 3.
- Recipient: `createKeyHistory(generations, current)` and `scanKeyHistory(history, announcements)`. Every generation stays in the history, so a payment made from a stale cache is still found, comes back with `stale: true` and its generation, and opens with that generation's master key.

## One backup for two things (ERC-8543)

ERC-8543 was tracked as ERC-8810 until z0r0z renumbered it in [ethereum/ERCs PR 2313](https://github.com/ethereum/ERCs/pull/2313). `ERC8810_REGISTRY` and `ERC8810_CODE_HASH` still work as deprecated aliases. The label of the scheme 3 master keeps its old bytes, so a backup made with 0.2.0 restores the same stealth keys.

[ERC-8543](https://ethereum-magicians.org/t/erc-8810-post-quantum-recovery-registry/30626) lets an account commit early to a post-quantum key in a registry at `0x0000000000002128fD14004c9f5EA831e93f2022` (Ethereum, Base, Arbitrum One, OP Mainnet). `deriveBackup(E, account)` turns one 32-byte seed `E`, written as 24 BIP-39 words, into both:

1. the ERC-8543 entry, exactly as the ERC recommends: `xi = keccak256(abi.encode(keccak256("PQRecoveryRegistry/ml-dsa-44/v1"), E, account))`, the ML-DSA-44 key from `ML-DSA.KeyGen_internal(xi)` (FIPS 204), `commitment = keccak256(0xD1 || pk)`, and the rotation secret and rotation hash for the entry's nonce;
2. the ERC-8441 scheme 3 keys, from `master = keccak256(abi.encode(keccak256("erc8441-ts/erc-8810-backup/erc-8441-scheme-3-master/v1"), E, account))` fed to `deriveKeys`. This part is this package's convention, not part of either ERC.

Every value is keccak256 over an ABI tuple that starts with a different tag hash, so the recovery key, the rotation secrets and the stealth keys never share bytes, and knowing one reveals nothing about another. `deriveBackup` also refuses outright if any two derived secrets coincide.

`0xD1` is the EIP-7932 algorithm type EIP-8051 assigns to ML-DSA (FIPS 204), and the one ERC-8543 lists for ML-DSA-44. The tests reproduce the ERC's seed vector byte for byte: `E = 0x68a7...ce7c` and account `0xf39F...2266` give the ML-DSA-44 seed `0x19da5e0c...de04`, `commitment = 0xc251c642014d96a4e928a3df1daa6fe84bb3809946e8356133303f16876a270e` and `rotationHash = 0x2806ebe5...3c4e`. `node scripts/check-erc8543-mainnet.ts` compares the same values with the deployed registry's `commitmentOf`, `rotationHashOf`, `sealOf` and `domainSeparator`, and its code hash, using `eth_call` only. Nothing in this package signs or sends a transaction.

```ts
import { generateBackupSeed, backupSeedToWords, deriveBackup, encodeRecoveryRegister } from 'erc8441-ts';

const E = generateBackupSeed();
const words = backupSeedToWords(E);          // write these down, offline
const b = deriveBackup(E, account);
b.stealth.metaAddress                        // register with ERC-6538 registerKeys(3, meta)
encodeRecoveryRegister(b.recovery.alg, b.recovery.commitment, b.recovery.rotationHash); // ERC-8543 register calldata
```


### E from a phrase the wallet already has (ERC-8499)

A wallet that already has a BIP-39 phrase does not need a second backup. `backupSeedFromPhrase(phrase, passphrase?)` returns `E` as ERC-8543 recommends: the [ERC-8499](https://github.com/ethereum/ERCs/blob/master/ERCS/erc-8499.md) application secret for account `0` under the label `PQRecoveryRegistry/E/v1`, that is `HKDF-Expand(R, 0x03 || be32(0) || be16(32) || len8(label) || label, 32)` with `R = HKDF-Extract("HBKD/v1", BIP39-Seed(M, P))`. Only hash functions are involved, never BIP-32. The phrase `abandon` x23 `art` gives `E = 0x0ae173a0...c678`, the ERC-8543 test case. `tests/erc8499.test.ts` also runs every ERC-8499 root and application-secret vector and its list of inputs to reject.

```ts
const E = backupSeedFromPhrase(phrase);   // same words restore the entry and the stealth keys
const b = deriveBackup(E, account);
```

`encodeEntryOf`, `decodeEntryOf`, `entryStorageSlot`, `decodeEntryStorage` and `checkRecoveryEntry` read an entry back (by `eth_call` or straight from storage, with the bit packing the ERC fixes) and give the warnings ERC-8543 asks wallets to show: an entry written by code with `keyAuthorized = false`, a contested entry, or an entry for a different key.
## Differential fuzz

`tests/differential.test.ts` runs three implementations on the same random inputs and requires byte-equal answers: this package, the MetaMask Snap's scheme 3 path (`tests/snap/`, copied from `eph-private-receive-snap` at `3c3fbcd`, running on the Snap's exact SDK pin `@ephmoney/stealth-receive` 0.2.0 with `@noble` 1.x), and a naive oracle written straight from the ERC text (`tests/oracle/`). Each run compares the meta-address of two key generations, the stealth address, the view tag, `epk || ct`, the announce calldata, and the scan result under the paid keys, the rotated keys and a stranger's keys, with random corruption of `ct`, `epk`, the view tag or the address. It also checks the stale cached meta-address case in every leg.

The SDK's scheme 3 module is itself vendored from this package, so the oracle is the independent leg. The Snap leg catches drift in the Snap's own decoding, wrapper and library versions.

```shell
npm test                                             # 1000 runs at seed 20261206
FUZZ_SEED=$RANDOM FUZZ_RUNS=5000 npx vitest run tests/differential.test.ts
```

A mismatch prints the fast-check seed and path and a JSON vector to pin in `tests/vectors/`.

## Benchmark

`npm run bench` (or `node bench/run.ts [runs] [out.json]`) compares schemeId 1 and schemeId 3 on sizes, sender time and scan time for 10k announcements. See [`bench/README.md`](bench/README.md).

## Interop report (7 December 2026)

This report is for the standalone package in this repository. It is an independent scheme 3 implementation, not a port of the Rust sources.

| Check | Result |
| --- | --- |
| Official ERC-8441 vectors (`section-1.json` 6 rows + `section-2.json` 23 rows) | 29 of 29 match, 0 mismatches |
| Every official vector row is exercised by a test | 29 of 29 |
| Rust `kohaku-stealth` payment fixture (`tests/vectors/kohaku-rs-payment.json`) | meta-address, announcement scan, and spend key match, 0 mismatches |
| Rust golden values for HKDF keygen seed derivation (from `namnc/pq-stealth-scheme3-public`) | match |
| Vendored NIST ACVP ML-KEM-768 cases | all 26 pass (3 keyGen, 3 encapsulation, 10 decapsulation, 10 encapsulationKeyCheck) |
| Retired-suite vector (`tests/vectors/retired-suite.json`) | late schemeId 3 payment after a cleared ERC-6538 entry matches, 0 mismatches |
| KEM agility (`tests/agility.test.ts`) | 13 tests pass. The ML-KEM-1024 swap is test-only and is not part of ERC-8441 |
| ERC-8543 backup vectors (`tests/vectors/erc8543-backup.json`) | every test case matches |
| Differential fuzz (`tests/differential.test.ts`) | 1000 runs at seed 20261206, 0 disagreements |
| EIP-7702 poisoning vectors (`tests/vectors/poisoning.json`) | 8 of 8 |
| Full unit suite | 192 tests pass, 0 failures |

How to reproduce:

```shell
npm ci
npm run typecheck
npm run lint
npm test
```

What this does not claim:

- No independent security review has been done.
- Spending keys remain secp256k1, as the ERC specifies. This is not a claim of quantum-safe spending.
- These results are from the fixtures and official vectors vendored in `tests/vectors/`. They are not a live-network survey.
- Byte-for-byte agreement with a future Rust or TypeScript revision is not guaranteed if those references change. Re-run the suite against updated fixtures if they do.

## License

MIT. Official ERC-8441 test vectors are CC0, from [ethereum/ERCs](https://github.com/ethereum/ERCs).
