# Differential test: shared ERC-8441 scheme 3 vectors, v1 (6 December 2026)

Three independent implementations, one vector file, byte-equal answers required.

| Leg | Code | What runs | Checks | Mismatches |
| --- | --- | --- | --- | --- |
| erc8441-ts (this repo) | `main` @ f418f0c plus this branch | `tests/shared-vectors.test.ts` | 70 tests | 0 |
| ERC author's Rust reference | [namnc/pq-stealth-scheme3-public](https://github.com/namnc/pq-stealth-scheme3-public) @ `9e05321` (`crates/per-payment` `SchemeId3`) | `diff/rust-ref` (`cargo run --release -- <vectors>`) | 464 | 0 |
| Tacit | [z0r0z/tacit](https://github.com/z0r0z/tacit) @ `eae4dbe` `dapp/stealth-pq.js` (merged in [PR 235](https://github.com/z0r0z/tacit/pull/235)) | `diff/tacit/run.mjs` | 394 | 0 |

Reports: `diff/rust-ref/report.json`, `diff/tacit/report.json`. The author's committed `vectors/section-1.json` and
`section-2.json` at `9e05321` are identical to the copies in `tests/vectors/` (no drift).

## The vectors

`vectors/shared/erc8441-scheme3-shared-v1.json` (CC0). Every input is `SHA-256("erc8441-scheme3-shared-vectors/v1/<kind>/<i>/0")`,
so anyone can regenerate them without this code; `diff/gen-shared-vectors.ts` does, and a test checks the file
regenerates byte for byte.

- 64 payments: keygen seed, meta-address, tracking key, `esk`, `m`, `epk`, `ct`, `ss_ec`, `ss_pq`, `ss`, view tag,
  stealth address, one-time key. Checked per leg: meta-address (Rust, TS), `epk || ct`, view tag, stealth address,
  `ss` from the recipient's scan, one-time key.
- 68 scan cases on the wire bytes: 64 MUST skip without throwing (flipped `ct` bit, another valid `epk`, `epk` with
  SEC1 prefix `0x05`, `epk` x not on the curve, view tag off by one, empty metadata, flipped address bit, 1,120 byte
  `ephemeralPubKey`), 4 MUST match (ERC-5564 token fields after the view tag).
- 6 keygen seeds MUST be rejected (spending scalar 0 or n, viewing scalar above n, spending seed equal to the viewing
  seed or to `d`, 127 byte seed). Tacit has no keygen from a seed, so this block runs on Rust and TS only.
- 5 meta-addresses MUST be rejected at parse (prefix `0x05`, `0x04`, `0x00`, x not on the curve, 1,249 bytes).
- 1 meta-address whose `ek` fails the FIPS 203 input check (first coefficient 4095): sending MUST fail.

## Differences found (none is a spec violation)

1. **Where a bad `ek` is caught.** erc8441-ts rejects it when parsing the meta-address. The Rust reference
   (`meta_from_bytes`) and Tacit (`parsePqMeta`) accept it at parse and fail at encapsulation. ERC-8441 section 2.2
   says "error, at encapsulation" and "MUST pass the input check before its first use", so both behaviours conform.
   A wallet that caches a parsed meta-address from the Rust or Tacit code holds a key it can never pay; erc8441-ts
   surfaces that earlier. The vector is filed under `encapsulateReject` so all three legs pass on behaviour that
   matters (no payment goes out).
2. Tacit has no seed keygen, so 6 keygen rows and the meta-address equality are not covered on that leg.

No mismatch in any byte of any output.

## Limits

- All three legs use the same primitives family for ML-KEM where they overlap (noble in TS and Tacit, RustCrypto
  `ml-kem` in Rust). Agreement shows the scheme 3 composition matches, not that ML-KEM itself is correct; the
  vendored NIST ACVP cases cover that.
- This is not an independent review. It is a reproducible cross-check that reviewers can rerun.

## Reproduce

```shell
npm ci
npx vitest run tests/shared-vectors.test.ts
(cd diff/rust-ref && cargo run --release -q -- ../../vectors/shared/erc8441-scheme3-shared-v1.json)
node diff/tacit/run.mjs     # fetches the five pinned Tacit files from raw.githubusercontent.com
```
