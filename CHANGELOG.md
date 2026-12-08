# Changelog

## Unreleased

Changed
- ERC-8810 is now ERC-8543 (renumbered by z0r0z in ethereum/ERCs PR 2313). Module `src/erc8543.ts`, `ERC8543_REGISTRY`, `ERC8543_CODE_HASH`, vectors `erc8543-backup.json`, script `check-erc8543-mainnet.ts`. Constants and hashes checked against the PR text at commit af759c05: unchanged. `ERC8810_REGISTRY` and `ERC8810_CODE_HASH` stay as deprecated aliases. `STEALTH_MASTER_LABEL` keeps its bytes so 0.2.0 backups restore the same stealth keys.

Added
- `conformance/`: ERC-8441 scheme 3 conformance suite, 19 cases from the official Section 2 vectors plus frozen payments, a runner for TypeScript adapters and for any language over JSON lines on stdio, and a Rust adapter for the ERC author's reference. erc8441-ts, the Rust reference, Kohaku's TypeScript package and @ephmoney/stealth-receive `/pq` pass 19/19. `npm run conformance`.
- LeanSPHINCS spend gas estimates from qu0b's 7 December 2026 comment on ethereum/pm#2328 (unaggregated 4,660 B ~ 322k and 7,740 B ~ 520k calldata floor gas), kept apart from measured ERC-8441 receipts. The comment does not state 5.7 kB or 144-bit security; those are not used. Recomputed Glamsterdam payment and four-step totals in `src/estimates.ts` and `tests/estimates.test.ts`.
- `backupSeedFromPhrase`: `E` from an existing BIP-39 phrase per ERC-8499 (label `PQRecoveryRegistry/E/v1`), matching the ERC-8543 test case. ERC-8499 helpers `erc8499Root`, `erc8499RandomRoot`, `erc8499AppSecret`, `erc8499Info`, `normalizePhrase`, with all ERC-8499 root and application-secret vectors and its reject list (`tests/vectors/erc8499.json`).
- ERC-8543 entry reading: `encodeEntryOf`, `decodeEntryOf`, `entryStorageSlot`, `decodeEntryStorage`, `checkRecoveryEntry` (keyAuthorized, contested, key match, cutoff, with the warnings the ERC asks wallets to show).

## 0.2.0 (7 December 2026)

Added
- `chooseScheme` and `DEFAULT_SCHEME_ID`: scheme 3 (ERC-8441 hybrid ML-KEM-768 and secp256k1) is the default. A scheme 1 fallback returns the note `classical-only discovery privacy`.
- `discoveryPrivacy(schemeId)`: `hybrid` or `classical-only` discovery. `spendingPostQuantum` is always `false`, because one-time addresses are secp256k1 keys.
- EIP-7702 address poisoning check: `checkRecipientPoisoning`, `classifyRecipientCode`, `parseDelegation`, `getCodeFromProvider`, `KNOWN_POISONING_DELEGATES` with the two delegates from the Ethereum Magicians report.
- ERC-8810 backup module (PR 2): one 24-word seed for the PQ recovery entry and the scheme 3 keys.
- Stale cached meta-address check and key history scan.
- Differential fuzz against the MetaMask Snap scheme 3 path and a from-the-ERC oracle.
- Test vectors `poisoning.json`, `erc8810-backup.json`, `stale-meta.json`. README maps every test file to the vectors it runs.

Tests: 192 (was 140 at 0.1.0).

## 0.1.0 (2 December 2026)

First release: ERC-8441 scheme 3 keys, meta-address, sender, scanner, ERC-5564 methods, Announcer and registry calldata, KEM agility, retired suites. 140 tests.
