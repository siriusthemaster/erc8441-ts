# Results, 27 November 2026

Machine: Intel Xeon (KVM VM, AVX-512), 8 vCPU, 15.6 GiB RAM, Linux 6.12 x64, Node v24.22.1, one thread.
Libraries: @noble/curves 2.4.0, @noble/hashes 2.4.0, @noble/post-quantum 0.5.4.
7 runs after a warm-up pass, median shown (min to max in brackets). Shared VM: 1-minute load average 1.11 at start, 1.68 at end.
Raw JSON: `results-2026-11-27.json`.

## Sizes (exact bytes)

| | schemeId 1 | schemeId 3 | ratio |
| --- | --- | --- | --- |
| meta-address (ERC-6538 entry) | 66 | 1250 | 18.9x |
| `ephemeralPubKey` | 33 | 1121 | 34.0x |
| `metadata` (view tag only) | 1 | 1 | |
| announced bytes (`ephemeralPubKey` + `metadata`) | 34 | 1122 | 33.0x |
| `announce()` calldata | 292 | 1380 | 4.7x |
| `Announcement` log data | 224 | 1312 | 5.9x |
| key a scanning service holds | 32 | 96 | 3.0x |

## Time

| | schemeId 1 | schemeId 3 | ratio |
| --- | --- | --- | --- |
| sender, per payment | 2.87 ms (2.84 to 2.99) | 3.54 ms (3.44 to 3.68) | 1.23x |
| scan, 10,000 announcements | 20.5 s (19.5 to 29.5) | 28.3 s (27.3 to 33.0) | 1.38x |
| scan, per announcement | 2.05 ms | 2.83 ms | 1.38x |
| matches found (expected 10) | 10 | 10 | |

Non-spec reference, tag from `ss_ec` only: 20.2 s per 10,000 (19.9 to 21.8), 2.02 ms each, KEM run on 43 of 10,000. ERC-8441 rejects this design for privacy reasons (see README); it only prices that choice at about +40% scan time.

## Where the time goes (per operation)

| step | median |
| --- | --- |
| secp256k1 ECDH (variable base) | 1957 µs |
| ML-KEM-768 decapsulation | 580 µs |
| ML-KEM-768 encapsulation | 523 µs |
| combiner, SHA3-256 over about 2.4 kB | 62 µs |
| FIPS 203 `ek` check | 0.65 µs |
| scanner setup (`bindScanner`, once per session) | 849 µs |

In pure JavaScript the variable-base secp256k1 multiply dominates both schemes, so schemeId 3 adds about 0.78 ms per scanned announcement (decapsulation plus combiner), 1.38x. The ERC's Rust figures (about 150 µs vs 55 µs) give 2 to 3x, because there ECDH is cheap. The added work per announcement is the same; the ratio depends on how fast the stack does ECDH.
