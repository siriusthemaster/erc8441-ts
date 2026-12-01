# PQ KEM sizes and gas for ERC-5564 / ERC-6538

`node bench/pq-kem-gas.ts [rpc] [mcelieceDir] [out.json]`, raw output in `pq-kem-gas-results.json`.

Gas is the `gasUsed` of real transactions on anvil 1.9.0 (`--hardfork osaka --tx-gas-limit`) running the canonical
mainnet runtime bytecode of the ERC-5564 announcer (`0x55649E01B5Df198D18D95b5cc5051630cfD45564`) and the ERC-6538
registry (`0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538`), fetched with `cast code` on 1 Dec 2026. Every row is
cross-checked against EIP-7623 computed from the exact calldata bytes (21000 + 10 per token, tokens = zero bytes + 4 x
nonzero bytes). Announcements are hybrid like ERC-8441 schemeId 3: `ephemeralPubKey` = 33-byte secp256k1 point ||
KEM ciphertext, `metadata` = 1-byte view tag. 25 payloads per row, median shown. Registrations are first writes from
a fresh registrant. Non-3 schemeIds are unassigned experimental placeholders.

The two ERC-8441 reference vectors in `tests/vectors/abi-oracle.json` reproduce the ERC's Cost section exactly:
69330 (announce) and 964737 (registerKeys).

## Announce

| KEM (hybrid with secp256k1) | ct B | announced B | calldata B | gas (median, min to max) | pricing |
| --- | --- | --- | --- | --- | --- |
| out-of-band, nothing announced | 0 | 0 | 0 | 0 (payment alone 21000) | |
| ML-KEM-768, ERC-8441 reference vector | 1088 | 1122 | 1380 | 69330 | EIP-7623 floor |
| ML-KEM-768, generated | 1088 | 1122 | 1380 | 69210 (69120 to 69390) | floor |
| ML-KEM-1024 | 1568 | 1602 | 1860 | 88380 (88260 to 88440) | floor |
| FrodoKEM-640 | 9752 | 9786 | 10020 | 414630 (414270 to 414870) | floor |
| eFrodoKEM-640 | 9720 | 9754 | 9988 | 413320 | floor |
| FrodoKEM-1344 | 21696 | 21730 | 21988 | 891130 (890530 to 891640) | floor |
| eFrodoKEM-1344 | 21632 | 21666 | 21924 | 888720 | floor |
| mceliece348864 | 96 | 130 | 388 | 30894 | standard |
| mceliece460896 | 156 | 190 | 420 | 32074 | standard |
| mceliece6688128 | 208 | 242 | 484 | 34000 (33940 to 34000) | floor |
| mceliece6960119 | 194 | 228 | 484 | 33550 | floor |
| mceliece8192128 | 208 | 242 | 484 | 33970 (33910 to 34000) | floor |

Classic McEliece ciphertexts are real PQClean Round 4 encapsulations (`fixtures/*.cts25.bin`). FrodoKEM ciphertexts
are uniform random bytes of the exact length in the FrodoKEM ISO proposal (2025-09-29): gas depends only on length and
zero-byte count.

## Register (ERC-6538, first write)

| entry | meta-address B | calldata B | gas |
| --- | --- | --- | --- |
| schemeId 1 | 66 | 196 | 115310 |
| ML-KEM-768 schemeId 3 (reference vector) | 1250 | 1380 | 964737 |
| ML-KEM-1024 direct | 1634 | 1764 | 1240259 |
| FrodoKEM-640 direct | 9682 | 9796 | 7002945 |
| FrodoKEM-1344 direct | 21586 | 21700 | 15543862 (92.6% of the 2^24 tx cap) |
| 32-byte key digest (any KEM) | 98 | 228 | 138269 |
| mceliece8192128 direct | 1357890 | 1358020 | impossible: calldata floor 54176860 > EIP-7825 cap 16777216, and 1.36 MB > 128 KiB geth txpool limit |

With the key off-chain the 32-byte entry is `sha256(pk)`. A 1,357,824-byte key fits one raw IPFS block (Bitswap
requires support for blocks up to 2 MiB), so the digest is also the multihash of its CIDv1
(`0x01 0x55 0x12 0x20 || sha256(pk)`). `ipfs add` with default 256 KiB chunking gives a different CID; use
`ipfs block put` (raw codec, sha2-256).

## Classic McEliece speed (same VM, Intel Xeon, 2.4 GHz TSC, one thread)

| implementation | keygen | encaps | decaps |
| --- | --- | --- | --- |
| libmceliece 20260622 avx, 8192128 | 258.1M cycles (107.5 ms) | 58447 cycles | 160203 cycles (66.8 us) |
| libmceliece 20260622 vec (portable 64-bit bitsliced), 8192128 | 880.6M cycles (366.9 ms) | 93882 cycles | 1180915 cycles (492.0 us) |
| PQClean avx2, 8192128 (wall clock median) | 115 to 142 ms | 29.4 us | 60 to 66 us |
| PQClean clean (portable, not bitsliced), 8192128 | 196 ms | 197 us | 94.4 ms |

ERC-8441 derives the view tag from the hybrid secret, so a scanner decapsulates every announcement. Browser wallets
need a vectorized (WASM SIMD) port; WASM was not measured here.
