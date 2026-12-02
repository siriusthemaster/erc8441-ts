# erc8441-ts

Independent TypeScript implementation of [ERC-8441](https://eips.ethereum.org/EIPS/eip-8441), ERC-5564 `schemeId` 3: hybrid ML-KEM-768 and secp256k1 stealth addresses. It also has ERC-5564 Announcer and ERC-6538 registry calldata helpers.

This is a standalone package. It shares no code with the Rust reference ([pq-stealth-scheme3-public](https://github.com/namnc/pq-stealth-scheme3-public)) or `kohaku-stealth` in [kohaku-rs](https://github.com/ethereum/kohaku-rs). The tests check that this implementation and those fixtures agree.

Not audited. Spending stays on secp256k1, so a quantum attacker can still spend from a stealth address. The scheme protects the announcement layer only (see the ERC).

Dependencies: `@noble/curves`, `@noble/hashes`, `@noble/post-quantum`. No network calls and no key storage: the host wallet supplies keys and logs.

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

Errors are `StealthError` with a stable `code`. Malformed announcements are never errors: they are skips. Malformed caller keys always are.

Scanning one `schemeId` 3 announcement costs one ECDH and one ML-KEM-768 decapsulation, with no cheaper prefilter. Cache the scanner and reuse it.

## Tests

```shell
npm test
```

Also available: `npm run typecheck`, `npm run lint`, and `npm run build`.

No network and no secrets. The suite is 140 tests across 11 files. Each file maps to the vectors it runs:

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
| `tests/agility.test.ts` | none in `tests/vectors/`. Live construction of the pluggable KEM interface, suite registration, and an end-to-end swap to ML-KEM-1024 (not part of ERC-8441) |
| `tests/coverage.test.ts` | `section-1.json` and `section-2.json`: fails if any official vector row is not exercised by name (29 of 29) |

`tests/vectors/` holds copies. `section-*.json` come from `ethereum/ERCs` `assets/erc-8441/vectors` (CC0). `ml-kem-768-acvp.json` is the subset of NIST ACVP-Server data vendored by the Rust reference's `vectors/tier1`. `retired-suite.json` pins a deterministic late schemeId 3 payment.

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

## Benchmark

`npm run bench` (or `node bench/run.ts [runs] [out.json]`) compares schemeId 1 and schemeId 3 on sizes, sender time and scan time for 10k announcements. See [`bench/README.md`](bench/README.md).

## Interop report (2 December 2026)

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
| Full unit suite | 140 tests pass, 0 failures |

How to reproduce:

```shell
npm ci
npm run typecheck
npm run lint
npm test
```

What this does not claim:

- The package is not audited.
- Spending keys remain secp256k1, as the ERC specifies. This is not a claim of quantum-safe spending.
- These results are from the fixtures and official vectors vendored in `tests/vectors/`. They are not a live-network survey.
- Byte-for-byte agreement with a future Rust or TypeScript revision is not guaranteed if those references change. Re-run the suite against updated fixtures if they do.

## License

MIT. Official ERC-8441 test vectors are CC0, from [ethereum/ERCs](https://github.com/ethereum/ERCs).
