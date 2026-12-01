ERC-6538 content-addressed KEM key pointer (draft)
==================================================

Status: draft for discussion. Not an ERC. No schemeId is assigned. Experimental values in this
repository (0xfa) are unassigned placeholders and must not be used on mainnet.

Reference code: `src/cid.ts`, `src/pointer.ts`, `src/mceliece.ts`. Vectors:
`tests/vectors/mceliece-pointer.json`.


Summary
-------

A recipient registers a 98-byte ERC-6538 entry instead of a full hybrid meta-address:

```
entry = spending_pk(33) || viewing_pk_ec(33) || key_digest(32)
key_digest = SHA-256(kem_pk)
```

`kem_pk` is stored off chain as one raw IPFS block. Because the block is the key bytes with no
framing, its CIDv1 is a pure function of `key_digest`:

```
cid_bytes = 0x01 || 0x55 || 0x12 || 0x20 || key_digest      (36 bytes)
cid_text  = "b" || base32_lower_nopad(cid_bytes)             (59 characters, "bafkrei...")
```

0x01 is CIDv1, 0x55 the `raw` multicodec, 0x12 the `sha2-256` multihash and 0x20 its 32-byte
length. A sender reads the entry, derives the CID, fetches the block from any source, checks
`SHA-256(block) == key_digest` and the key length and encoding, then encapsulates exactly as with
an on-chain key. Nothing about the CID has to be stored or trusted.

The pointer works for any KEM whose public key fits in one block. It is what makes Classic
McEliece usable: an `mceliece8192128` key is 1,357,824 bytes, its calldata floor alone is about
54.2M gas, above the 2^24 transaction gas cap, so the key cannot be registered directly at all.


Motivation and cost
-------------------

Measured `gasUsed` on the canonical ERC-5564 announcer and ERC-6538 registry bytecode (local
Osaka node, hybrid with secp256k1, 1-byte view tag; see `bench/PQ-KEM-GAS.md` on branch
`bench/pq-kem-gas`):

| entry | registry value | registerKeys calldata | register gas | announce gas |
| --- | --- | --- | --- | --- |
| ERC-8441 schemeId 3 (ML-KEM-768 key on chain) | 1,250 B | 1,380 B | 964,737 | 69,330 |
| 32-byte key digest (any KEM, this draft) | 98 B | 228 B | 138,269 | depends on KEM |
| mceliece8192128 with this draft | 98 B | 228 B | 138,269 | 33,970 |

The announcement cost is set by the ciphertext, which stays on chain: 208 bytes for
`mceliece8192128` against 1,088 for ML-KEM-768.


Specification
-------------

The key words MUST, SHOULD and MAY are to be read as in RFC 2119.

1. Entry format

   - A pointer suite is identified only by its ERC-5564 `schemeId`. For a pointer suite the
     ERC-6538 value for that `schemeId` MUST be exactly 98 bytes:
     `spending_pk(33) || viewing_pk_ec(33) || key_digest(32)`.
   - Both points MUST be valid compressed secp256k1 points. Readers MUST reject any other length
     and MUST NOT try to read a pointer entry as a full meta-address or the reverse.
   - An empty value means unregistered, as in ERC-8441.
   - `key_digest` is plain SHA-256 of the exact KEM public key bytes, with no domain separator,
     because it must equal the multihash digest of the raw block.

2. Key block

   - The block MUST be exactly the KEM public key in the encoding the KEM specification defines
     (for Classic McEliece, the Round 4 public key `T`), with no header, padding or UnixFS framing.
   - The key MUST fit in one block of at most 2 MiB (2,097,152 bytes), the size every Bitswap
     implementation must support. All five Classic McEliece parameter sets fit; the largest is
     1,357,824 bytes.
   - The CID is CIDv1, codec `raw`, multihash `sha2-256`. CIDv0, `dag-pb`, chunked UnixFS files
     and other hash functions name different bytes and MUST NOT be used.

3. Sender

   1. Read the entry with `stealthMetaAddressOf(registrant, schemeId)` and decode it (1).
   2. Derive `cid_text` from `key_digest`.
   3. Fetch the block from any source: own IPFS node (Bitswap), a trustless gateway
      (`GET /ipfs/{cid}?format=raw` with `Accept: application/vnd.ipld.raw`), or any HTTP mirror.
      All sources are untrusted.
   4. Reject the block unless its length equals the suite's public key length, its SHA-256 equals
      `key_digest`, and it passes the KEM's public key input check. Stop reading at the expected
      length plus one byte.
   5. Cache the verified key by `key_digest`. A digest names immutable bytes, so the cache never
      needs invalidation; a new key means a new digest.
   6. Build the full meta-address in memory and continue exactly as ERC-8441 section 2.4 with the
      suite's KEM and combiner domain.
   7. If the block cannot be fetched or fails a check, the recipient is not payable through this
      suite. The sender SHOULD fall back to another `schemeId` the recipient registered and MUST NOT
      use unverified bytes.

4. Recipient

   1. Generate keys as for any hybrid suite. For Classic McEliece the KEM part of the tracking key
      is the 32-byte SeededKeyGen input `delta`; the 14 KB secret key is regenerated from it.
   2. Publish the key block and pin it (see Availability) before calling `registerKeys` or
      `registerKeysOnBehalf` with the 98-byte entry.
   3. Rotation is a new key, a new digest and a new registration. Keep scanning with the old
      tracking key while payments to the old key can still arrive (senders may hold a cached key).

5. Hybrid suite for Classic McEliece

   - Same construction as ERC-8441 schemeId 3 with the KEM swapped: secp256k1 ECDH, the hybrid
     combiner with a suite-specific domain separator
     (`pq-stealth/hybrid-payment/v1/mceliece8192128` in the reference code), the same offset and
     view tag rules.
   - Announcement field: `epk(33) || ct`, 241 bytes for `mceliece8192128`.
   - Sizes per parameter set (Round 4):

| parameter set | pk | sk | ct | NIST category |
| --- | --- | --- | --- | --- |
| mceliece348864 | 261,120 | 6,492 | 96 | 1 |
| mceliece460896 | 524,160 | 13,608 | 156 | 3 |
| mceliece6688128 | 1,044,992 | 13,932 | 208 | 5 |
| mceliece6960119 | 1,047,319 | 13,948 | 194 | 5 |
| mceliece8192128 | 1,357,824 | 14,120 | 208 | 5 |

   - Public key input check: exact length; for `mceliece6960119` (rows of 5,413 bits) the 3 unused
     high bits of the last byte of every 677-byte row MUST be zero. This only checks the encoding;
     it cannot tell whether a key is a real Goppa code.


Availability and pinning
------------------------

The digest on chain is permanent; the key behind it is only as available as its pins.

- An unpinned key makes the recipient unpayable through the pointer suite. It does not put funds at
  risk: a sender that cannot verify the key does not pay.
- Recipients SHOULD pin the block in at least two independent places (their own node and a pinning
  service, or two services) and SHOULD also register a fallback suite (schemeId 3 or schemeId 1) so
  that senders without IPFS access can still pay.
- Wallets SHOULD fetch and verify the key once, then cache it by digest. Each sender downloads
  about 1.36 MB once per recipient, not once per payment.
- Anyone can re-pin a key, since it is public: a wallet, an indexer or the sender itself can help
  keep a recipient payable. Re-hosting cannot forge a key because the digest check is local.
- Tooling: `ipfs block put --cid-codec=raw --mhtype=sha2-256 --pin key.bin` prints the CID. Kubo
  accepts blocks up to 2 MiB without flags since v0.40.0 (February 2026); older versions need
  `--allow-big-block` for anything over 1 MiB. `ipfs add` with default chunking produces a UnixFS
  CID that does NOT match the digest; do not use it.
- The 2 MiB bound is the Bitswap block size every implementation must accept. Blocks over 2 MiB are
  not portable, which is why the draft requires one block rather than a DAG.


Security considerations
-----------------------

Integrity. The registry binds the entry to `msg.sender` (or to the signer of
`registerKeysOnBehalf`), and SHA-256 binds the key to the entry. Substituting a key needs a second
preimage of SHA-256 (about 2^256 classically, about 2^128 with Grover), so the pointer adds no
weakness below the Category 5 level of `mceliece8192128`. Gateways, pinning services and peers are
untrusted by construction.

Bad keys. Only the registrant can publish a key for its own entry. A garbage key that passes the
encoding check makes payments unrecoverable for that registrant only. Senders cannot detect it, as
with any on-chain key.

Resource use. The fetch is bounded by the known key length. Senders should apply a timeout, refuse
oversized responses and keep a per-digest cache so a single entry cannot trigger repeated
downloads.

Fetch privacy. Fetching a CID tells the gateway, or DHT and Bitswap peers, that someone is
interested in that recipient's key, which links a sender's network identity to a recipient before
the payment. Reading an on-chain key through a third-party RPC leaks to that provider too, but a DHT
lookup or a public gateway request reaches a wider and less accountable set of parties. Mitigations: fetch through your own node or a node you trust, prefetch and cache keys well before
paying, fetch many keys at once, or use an anonymizing transport. Recipients can share their key
block directly (QR code, file, link) so that senders never query the network for it.

Ciphertext anonymity. Announcements are public, so a ciphertext must not reveal which public key it
was made for. ML-KEM (Maram and Xagawa, ePrint 2022/1696) and FrodoKEM (Grubbs, Maram and Paterson,
ePrint 2021/708) have anonymity proofs. For Classic McEliece the known result is conditional on an
additional pseudorandomness assumption (Xagawa, ePrint 2021/1323), and its designers list cross-key
indistinguishability of ciphertexts as an open question. Until that is settled the McEliece suite
should be treated as experimental. Robustness (one ciphertext giving meaningful secrets under two
keys) matters less here because each stealth address is bound to the recipient's spending key, but
it should be reviewed together with anonymity.

Scanning cost. A scanner decapsulates every announcement of the suite. Measured for
`mceliece8192128` on the benchmark machine: 67 µs with AVX2, 492 µs portable bitsliced, 94 ms in
naive C. Browser wallets need vectorized WASM or native code; a plain JavaScript port would not keep
up with a busy announcer.

Hash choice. SHA-256 is fixed so the digest doubles as the IPFS multihash. A future suite that wants
another hash would need a different CID prefix and a different entry layout, which is a new
`schemeId`.


Open questions
--------------

1. `schemeId` assignment for pointer suites, and whether one `schemeId` per (KEM, key transport)
   pair is the right granularity.
2. Whether the entry should carry a version byte. This draft keeps it at 98 bytes and lets the
   `schemeId` define the layout, as ERC-8441 does.
3. Whether to standardize a fallback rule in ERC-6538 readers (pointer suite first, then schemeId 3,
   then schemeId 1) or leave it to wallets (`selectSuite` in this package).
4. A pinning incentive or shared pinning set for wallets, so availability does not depend on each
   recipient alone.


Reference implementation and vectors
------------------------------------

- `src/cid.ts`: SHA-256 to and from raw CIDv1 (binary and base32 text), strict parsing, block check.
- `src/pointer.ts`: entry encoding and decoding, `pointerFromMetaAddress`,
  `resolvePointerMetaAddress` (fetch, verify, rebuild), registry calldata helpers.
- `src/mceliece.ts`: Round 4 parameter sets, public key input check, a `Kem` wrapper around a
  caller-supplied Classic McEliece backend, and `defineMcElieceSuite`. The package ships no
  McEliece implementation.
- `tools/mceliece-shim/`: test-only native backend over PQClean (clean, Round 4) with deterministic
  randomness, and the vector generator.
- `tests/vectors/mceliece-pointer.json`: CID known answers cross-checked with `multiformats`, one KEM
  vector per parameter set (seed, key digests and CID, ciphertext, shared secret), one full hybrid
  `mceliece8192128` payment (derivation, pointer entry, CID, registry calldata, announcement field,
  stealth address, view tag), and digests of the 25 real ciphertexts per parameter set used by the
  gas benchmark.
