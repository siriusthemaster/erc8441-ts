import { bytes, decodeBytesAt, encodeCall, uint256 } from './abi.ts';
import { assertLength, concatBytes, fromHex, toHex, type Hex } from './bytes.ts';
import { digestToCidString, KEY_DIGEST_LENGTH, keyDigest, MAX_SINGLE_BLOCK_BYTES, verifyKeyBlock } from './cid.ts';
import { POINT_LENGTH } from './constants.ts';
import { requireCompressedPoint } from './curve.ts';
import { StealthError } from './errors.ts';
import { encodeMetaAddress, type MetaAddress } from './meta.ts';
import type { HybridSuite } from './suite.ts';

/** `spending_pk(33) || viewing_pk_ec(33) || SHA-256(ek)(32)` */
export const POINTER_META_ADDRESS_LENGTH: number = 2 * POINT_LENGTH + KEY_DIGEST_LENGTH;

/**
 * An ERC-6538 entry that points at the KEM public key instead of holding it. The two secp256k1 keys
 * stay on chain; the KEM key lives off chain as one raw IPFS block whose CIDv1 is derived from
 * `keyDigest` alone.
 */
export type PointerMetaAddress = {
  spendingPublicKey: Uint8Array;
  viewingPublicKey: Uint8Array;
  /** SHA-256 of the KEM public key bytes. Also the multihash digest of its raw CIDv1. */
  keyDigest: Uint8Array;
};

/** Fetches one raw block by its text CIDv1. Untrusted: the result is verified before use. */
export type KeyBlockFetcher = (cid: string) => Uint8Array | Promise<Uint8Array>;

/** Encode a pointer entry, 98 bytes. Validates both points. */
export function encodePointerMetaAddress(pointer: PointerMetaAddress): Uint8Array {
  requireCompressedPoint(pointer.spendingPublicKey, 'spending public key');
  requireCompressedPoint(pointer.viewingPublicKey, 'viewing public key');
  assertLength(pointer.keyDigest, KEY_DIGEST_LENGTH, 'key digest');

  return concatBytes(pointer.spendingPublicKey, pointer.viewingPublicKey, pointer.keyDigest);
}

/** Decode and validate a 98-byte pointer entry. Any other length is rejected, never truncated. */
export function decodePointerMetaAddress(value: Uint8Array): PointerMetaAddress {
  if (!(value instanceof Uint8Array) || value.length !== POINTER_META_ADDRESS_LENGTH) {
    throw new StealthError('invalid-pointer', `a key pointer entry is ${POINTER_META_ADDRESS_LENGTH} bytes`);
  }

  const spendingPublicKey = value.slice(0, POINT_LENGTH);
  const viewingPublicKey = value.slice(POINT_LENGTH, 2 * POINT_LENGTH);

  requireCompressedPoint(spendingPublicKey, 'spending public key');
  requireCompressedPoint(viewingPublicKey, 'viewing public key');

  return { spendingPublicKey, viewingPublicKey, keyDigest: value.slice(2 * POINT_LENGTH) };
}

/**
 * The pointer entry for a full meta-address of `suite` (as produced by `generateKeys`). Checks the KEM
 * key with the suite's input check and that it fits in one raw block.
 */
export function pointerFromMetaAddress(metaAddress: Uint8Array, suite: HybridSuite): { pointer: Uint8Array; cid: string; key: Uint8Array } {
  if (!(metaAddress instanceof Uint8Array) || metaAddress.length !== suite.metaAddressLength) {
    throw new StealthError('invalid-meta-address', `a schemeId ${suite.schemeId} meta-address is ${suite.metaAddressLength} bytes`);
  }

  const key = metaAddress.slice(2 * POINT_LENGTH);

  if (!suite.kem.isValidEncapsulationKey(key)) {
    throw new StealthError('invalid-encapsulation-key', `${suite.kem.name} public key fails its input check`);
  }

  if (key.length > MAX_SINGLE_BLOCK_BYTES) {
    throw new StealthError('invalid-length', 'the KEM public key does not fit in one raw block');
  }

  const digest = keyDigest(key);
  const pointer = encodePointerMetaAddress({
    spendingPublicKey: metaAddress.slice(0, POINT_LENGTH),
    viewingPublicKey: metaAddress.slice(POINT_LENGTH, 2 * POINT_LENGTH),
    keyDigest: digest,
  });

  return { pointer, cid: digestToCidString(digest), key };
}

/** Text CIDv1 of the key block a pointer entry names. */
export function pointerCid(pointer: Uint8Array | PointerMetaAddress): string {
  const decoded = pointer instanceof Uint8Array ? decodePointerMetaAddress(pointer) : pointer;

  return digestToCidString(decoded.keyDigest);
}

/**
 * Rebuild the full meta-address of `suite` from a pointer entry and the fetched key block. The block
 * must have the suite's key length, hash to the registered digest and pass the KEM input check.
 */
export function assemblePointerMetaAddress(pointer: Uint8Array | PointerMetaAddress, keyBlock: Uint8Array, suite: HybridSuite): { meta: MetaAddress; metaAddress: Uint8Array } {
  const decoded = pointer instanceof Uint8Array ? decodePointerMetaAddress(pointer) : pointer;
  const key = verifyKeyBlock(keyBlock, decoded.keyDigest, suite.kem.encapsulationKeyLength);

  if (!suite.kem.isValidEncapsulationKey(key)) {
    throw new StealthError('invalid-encapsulation-key', `${suite.kem.name} public key fails its input check`);
  }

  const meta: MetaAddress = {
    spendingPublicKey: decoded.spendingPublicKey,
    viewingPublicKey: decoded.viewingPublicKey,
    encapsulationKey: key,
  };

  return { meta, metaAddress: encodeMetaAddress(meta, suite) };
}

/**
 * Resolve a pointer entry: fetch the block by CID from any untrusted source, verify it, and return the
 * full meta-address for `generateStealthAddress`. A sender should cache the verified key per digest.
 * Throws `key-unavailable` when the fetch fails or returns the wrong bytes: an unpinned key makes the
 * recipient unpayable through this suite, so callers should fall back to another registered suite.
 */
export async function resolvePointerMetaAddress(
  pointer: Uint8Array | PointerMetaAddress,
  fetchBlock: KeyBlockFetcher,
  suite: HybridSuite,
): Promise<{ meta: MetaAddress; metaAddress: Uint8Array; cid: string }> {
  const decoded = pointer instanceof Uint8Array ? decodePointerMetaAddress(pointer) : pointer;
  const cid = digestToCidString(decoded.keyDigest);
  let block: Uint8Array;

  try {
    block = await fetchBlock(cid);
  } catch (error) {
    throw new StealthError('key-unavailable', `key block ${cid} could not be fetched: ${error instanceof Error ? error.message : String(error)}`);
  }

  return { ...assemblePointerMetaAddress(decoded, block, suite), cid };
}

/** Calldata for `registerKeys(uint256 schemeId, bytes stealthMetaAddress)` with a pointer entry. */
export function encodeRegisterKeyPointer(pointer: Uint8Array, schemeId: number): Hex {
  decodePointerMetaAddress(pointer);

  if (!Number.isSafeInteger(schemeId) || schemeId < 0) {
    throw new StealthError('invalid-suite', 'schemeId must be a non-negative safe integer');
  }

  return toHex(encodeCall('registerKeys(uint256,bytes)', [uint256(BigInt(schemeId)), bytes(pointer)]));
}

/**
 * Decode the `eth_call` result of `stealthMetaAddressOf` for a pointer suite. `null` for an empty
 * entry (unregistered). Anything else must be a valid 98-byte pointer entry.
 */
export function decodePointerResult(returnData: string | Uint8Array): PointerMetaAddress | null {
  const data = typeof returnData === 'string' ? fromHex(returnData) : returnData;
  const value = decodeBytesAt(data, 0);

  return value.length === 0 ? null : decodePointerMetaAddress(value);
}
