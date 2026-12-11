# View tags and hash length (note, 11 Dec 2026)

Context: Vitalik's 10 Dec post on 100-year hash hardening (SHA3-384, 40 vs 48 byte digests) and
CruzMolina's benchmark on ethresear.ch ("SHA3-384 vs SHAKE256-384 and 40B vs 48B for 100-year Ethereum
state trees", topic 26397). That thread is about state trees, not stealth addresses. This note records
what it means for ERC-8441 scheme 3, so nobody "upgrades" the view tag for the wrong reason.

## What we hash today (schemeId 3)

| Value | Hash | Input bytes | Blocks / permutations |
|---|---|---|---|
| view tag `SHA256("pq-stealth/view-tag/v1" \|\| ss)[0]` | SHA-256 | 22 + 32 = 54 | 1 compression (limit 55) |
| offset base `SHA256("pq-stealth/offset/v1" \|\| ss)` | SHA-256 | 20 + 32 = 52 | 1 compression |
| combiner `SHA3-256(DS \|\| ss_ec \|\| ss_pq \|\| epk \|\| ct \|\| V \|\| ek)` | SHA3-256 (rate 136) | 2430 | 18 permutations |

`tests/hash-length.test.ts` pins these numbers.

## Findings

1. **The view tag does not need a longer hash.** It is one byte, a filter with a 1/256 false-positive
   rate. Its job is to skip the expensive scan step, not to resist collisions, so 128-bit quantum
   collision targets do not apply to it. A longer digest truncated to one byte changes nothing.
2. **The real cliff is SHA-256's 55-byte single block.** The view-tag input has 1 byte of headroom.
   If a later scheme ever moves to a 48-byte shared secret, `22 + 48 = 70` bytes spills SHA-256 to
   2 compressions for every announcement a wallet scans (about 2x on the hottest loop). Under SHA3-384
   (rate 104, at most 103 bytes per permutation) or SHAKE256 (rate 136) the same 70 bytes is still 1
   permutation. Keep the domain string short whatever hash is chosen.
3. **If the combiner ever moves to a 48-byte output, prefer SHAKE256 over SHA3-384.** The 2430-byte
   combiner input costs 18 permutations under SHA3-256 or SHAKE256 (rate 136) but 24 under SHA3-384
   (rate 104), +33% on every announcement whose view tag matches. This is the same rate argument as
   the 7-byte SHA3-384 cliff for 96-byte Merkle nodes in the ethresear.ch post, at stealth scale.
4. Not changed: the ERC-8441 text and all vectors. This is a design note for a future scheme id, not
   a proposal to change schemeId 3.

Formal verification point (Vitalik, 11 Dec, replying to Zodomo on EIP-8288): if privacy pools move into verified
contracts, the stealth side stays a tiny spec (derive, view tag, scan). These fixed-size inputs are
part of why it is small enough to verify end to end.
