# Changelog

## Unreleased

Added
- `conformance/`: ERC-8441 scheme 3 conformance suite, 19 cases from the official Section 2 vectors plus frozen payments, a runner for TypeScript adapters and for any language over JSON lines on stdio, and a Rust adapter for the ERC author's reference. erc8441-ts, the Rust reference, Kohaku's TypeScript package and @ephmoney/stealth-receive `/pq` pass 19/19. `npm run conformance`.
- LeanSPHINCS spend gas estimates from qu0b's 7 December 2026 comment on ethereum/pm#2328 (unaggregated 4,660 B ~ 322k and 7,740 B ~ 520k calldata floor gas), kept apart from measured ERC-8441 receipts. The comment does not state 5.7 kB or 144-bit security; those are not used. Recomputed Glamsterdam payment and four-step totals in `src/estimates.ts` and `tests/estimates.test.ts`.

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
