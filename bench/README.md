# Benchmark: schemeId 1 vs schemeId 3

Compares ERC-5564 `schemeId` 1 (secp256k1 only) with ERC-8441 `schemeId` 3 (secp256k1 ECDH + ML-KEM-768) in this TypeScript implementation.

```shell
npm ci
node bench/run.ts 7 bench/results.json   # 7 runs, prints JSON, also writes the file
```

Node 22.6+ (type stripping) runs the `.ts` files directly. No network.

## What is measured

| Metric | How |
| --- | --- |
| Sizes | exact byte counts of real generated payloads: meta-address, `ephemeralPubKey`, `metadata` (view tag only), `announce()` calldata, `Announcement` log data |
| Sender | `generateStealthAddress` per payment (decode and validate meta-address, ephemeral key, ECDH, ML-KEM encapsulation for schemeId 3, combiner, offset, address) |
| Scan, 10k | one recipient scans 10,000 announcements: 10 addressed to it, 9,990 to 50 other recipients, shuffled. Wall time for the whole log, and that divided by 10,000. Matches are counted and must equal 10 |
| View tag | used in both. schemeId 1 checks it right after ECDH, so 255 of 256 foreign announcements skip the point multiply and address. schemeId 3 derives it from the hybrid `ss`, so every announcement pays ECDH, ML-KEM decapsulation and the combiner; the tag only skips the offset and address (ERC-8441 sections 2.5 and Rationale) |
| Non-spec variant | `hybrid_ec_prefilter_NOT_SPEC`: tag from `ss_ec` only, KEM run on about 1/256 of the log. ERC-8441 rejects this on purpose: a quantum adversary can compute `ss_ec` and use the tag to rule out about 255 of 256 candidate recipients. Shown only to price that decision |
| Micro | ECDH, ML-KEM-768 decapsulation and encapsulation, combiner hash, `ek` check, scanner setup |

Timing is `process.hrtime.bigint` wall clock on one thread, after one full warm-up pass. Each metric is reported as median, min and max over the runs.

`bench/classic.ts` is a minimal schemeId 1 on the same `@noble` libraries (shared secret: keccak256 of the compressed ECDH point, as in the ScopeLift SDK), so both sides use the same curve code.

## Caveats

- Pure JavaScript (`@noble/*`). A native or WASM backend is much faster; the ERC's Rust figures are about 150 µs per schemeId 3 scan and 55 µs per ECDH. Compare ratios, not absolute times, across stacks.
- The box is a shared VM: other jobs were running. The JSON records the 1-minute load average at the start and end. Median over runs limits, but does not remove, that noise.
- Gas is not measured here. ERC-8441's Cost section has measured Prague figures (28,313 gas vs 69,330 per `announce()`).
