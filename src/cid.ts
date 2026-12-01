import { sha256 } from '@noble/hashes/sha2.js';

import { assertLength, bytesEqual, concatBytes } from './bytes.ts';
import { StealthError } from './errors.ts';

/** Length of a SHA-256 digest, the key pointer stored in an ERC-6538 pointer entry. */
export const KEY_DIGEST_LENGTH = 32;

/** CIDv1 version byte. */
export const CID_VERSION_1 = 0x01;
/** Multicodec `raw`: the block is the key bytes, with no framing. */
export const MULTICODEC_RAW = 0x55;
/** Multihash code `sha2-256`. */
export const MULTIHASH_SHA2_256 = 0x12;

/** `0x01 0x55 0x12 0x20`: CIDv1, raw, sha2-256, 32-byte digest. Every varint here is one byte. */
export const RAW_SHA256_CID_PREFIX: Uint8Array = Uint8Array.of(CID_VERSION_1, MULTICODEC_RAW, MULTIHASH_SHA2_256, KEY_DIGEST_LENGTH);

/** Binary CID length: 4 prefix bytes and the digest. */
export const RAW_SHA256_CID_LENGTH = 36;

/**
 * Largest block that the Bitswap specification requires peers to accept (2 MiB). A key at or under
 * this size is one raw block, so its CID is exactly the SHA-256 of the key bytes and needs no UnixFS
 * DAG, chunker or importer settings to reproduce.
 */
export const MAX_SINGLE_BLOCK_BYTES: number = 2 * 1024 * 1024;

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
/** Multibase prefix for RFC 4648 base32, lower case, no padding. */
const MULTIBASE_BASE32 = 'b';

function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';

  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;

    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return out;
}

function base32Decode(text: string): Uint8Array {
  const out: number[] = [];
  let bits = 0;
  let value = 0;

  for (const char of text) {
    const index = BASE32_ALPHABET.indexOf(char);

    if (index < 0) {
      throw new StealthError('invalid-cid', 'CID text must be lower case base32 (multibase b)');
    }

    value = ((value << 5) | index) & 0xffff;
    bits += 5;

    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  // Leftover bits must be zero padding, otherwise two strings would name the same bytes.
  if (bits >= 5 || (value & ((1 << bits) - 1)) !== 0) {
    throw new StealthError('invalid-cid', 'CID text has non-canonical base32 padding bits');
  }

  return Uint8Array.from(out);
}

/** `SHA-256(key)`. The 32-byte value stored on chain in place of a large KEM public key. */
export function keyDigest(key: Uint8Array): Uint8Array {
  if (!(key instanceof Uint8Array)) {
    throw new StealthError('invalid-length', 'key must be bytes');
  }

  return sha256(key);
}

/** Binary CIDv1 (raw codec, sha2-256) for a 32-byte digest: `0x01551220 || digest`, 36 bytes. */
export function digestToCid(digest: Uint8Array): Uint8Array {
  assertLength(digest, KEY_DIGEST_LENGTH, 'SHA-256 digest');

  return concatBytes(RAW_SHA256_CID_PREFIX, digest);
}

/**
 * The digest inside a binary CID. Accepts only CIDv1, raw codec, sha2-256, 32-byte digest: anything
 * else (CIDv0, dag-pb, another hash) names bytes that are not the key itself and is rejected.
 */
export function cidToDigest(cid: Uint8Array): Uint8Array {
  if (!(cid instanceof Uint8Array) || cid.length !== RAW_SHA256_CID_LENGTH) {
    throw new StealthError('invalid-cid', `a raw sha2-256 CIDv1 is ${RAW_SHA256_CID_LENGTH} bytes`);
  }

  if (!bytesEqual(cid.slice(0, 4), RAW_SHA256_CID_PREFIX)) {
    throw new StealthError('invalid-cid', 'only CIDv1 with the raw codec and a 32-byte sha2-256 multihash is accepted');
  }

  return cid.slice(4);
}

/** Text CIDv1 (multibase base32, `bafkrei...`, 59 characters) for a 32-byte digest. */
export function digestToCidString(digest: Uint8Array): string {
  return MULTIBASE_BASE32 + base32Encode(digestToCid(digest));
}

/** The digest inside a text CID. Strict: lower case base32 only, raw codec, sha2-256. */
export function cidStringToDigest(cid: string): Uint8Array {
  if (typeof cid !== 'string' || !cid.startsWith(MULTIBASE_BASE32)) {
    throw new StealthError('invalid-cid', 'expected a base32 CIDv1 string (multibase prefix b)');
  }

  return cidToDigest(base32Decode(cid.slice(1)));
}

/** Text CID of the single raw block holding `key`. Throws when `key` does not fit in one block. */
export function keyCid(key: Uint8Array): string {
  if (key.length > MAX_SINGLE_BLOCK_BYTES) {
    throw new StealthError('invalid-length', `a single raw block holds at most ${MAX_SINGLE_BLOCK_BYTES} bytes`);
  }

  return digestToCidString(keyDigest(key));
}

/**
 * Check fetched key bytes against the on-chain digest and the expected key length. Returns the bytes
 * on success. A gateway, pinning service or peer is untrusted: this check is what makes the fetch safe.
 */
export function verifyKeyBlock(block: Uint8Array, digest: Uint8Array, expectedLength: number): Uint8Array {
  assertLength(digest, KEY_DIGEST_LENGTH, 'SHA-256 digest');

  if (!(block instanceof Uint8Array) || block.length !== expectedLength) {
    throw new StealthError('key-unavailable', `fetched key must be ${expectedLength} bytes`);
  }

  if (!bytesEqual(keyDigest(block), digest)) {
    throw new StealthError('key-unavailable', 'fetched key does not match the registered SHA-256 digest');
  }

  return block;
}
