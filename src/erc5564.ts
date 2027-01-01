/**
 * ERC-5564 schemeId 1 (secp256k1 with view tags) and the migration of a schemeId 1 wallet to
 * ERC-8441 schemeId 3. Pure functions: no network, no storage, no clock.
 *
 * Author: Sirius (@siriusthemaster)
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

import { assertLength, bigIntToBytes, bytesEqual, bytesToBigInt, concatBytes, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.ts';
import { POINT_LENGTH, SCALAR_LENGTH } from './constants.ts';
import { addressOfPoint, assertScalar, CURVE_ORDER, parseCompressedPoint, publicKeyOf, randomScalar, requireCompressedPoint } from './curve.ts';
import { StealthError } from './errors.ts';
import { generateKeys, type KeyGenOutput } from './keys.ts';
import { addressBytes, normalizeChainId, normalizeSchemeId, type AnnouncementFields } from './scanner.ts';
import type { GeneratedStealthAddress } from './sender.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

/** ERC-5564 schemeId 1. Discovery privacy is classical only. */
export const ERC5564_SCHEME_ID = 1;

/** `spending_pk(33) || viewing_pk(33)`. */
export const ERC5564_META_ADDRESS_LENGTH = 66;

/** The secp256k1 keys of an existing ERC-5564 schemeId 1 wallet. */
export type Erc5564Keys = {
  /** `p_spend`, 32 bytes. */
  spendingKey: Uint8Array;
  /** `p_view`, 32 bytes. */
  viewingKey: Uint8Array;
};

/** What a schemeId 1 scanner holds: the viewing key and the spending public key. */
export type Erc5564Scanner = { viewingKey: Uint8Array; spendingPublicKey: Uint8Array };

/** A schemeId 1 hit. `hashedSecret` is `keccak256(ss)`; never hand it out with the spending key. */
export type Erc5564Match = { chainId?: bigint; stealthAddress: Hex; hashedSecret: Uint8Array };

function assertKeys(keys: Erc5564Keys): void {
  assertScalar(keys.spendingKey, 'spending key');
  assertScalar(keys.viewingKey, 'viewing key');
}

/** `spending_pk || viewing_pk`, the 66-byte schemeId 1 meta-address of `keys`. */
export function erc5564MetaAddress(keys: Erc5564Keys): Uint8Array {
  assertKeys(keys);

  return concatBytes(publicKeyOf(keys.spendingKey), publicKeyOf(keys.viewingKey));
}

/** Split and validate a 66-byte schemeId 1 meta-address. Both halves must be compressed points. */
export function decodeErc5564MetaAddress(bytes: Uint8Array): { spendingPublicKey: Uint8Array; viewingPublicKey: Uint8Array } {
  if (!(bytes instanceof Uint8Array) || bytes.length !== ERC5564_META_ADDRESS_LENGTH) {
    throw new StealthError('invalid-meta-address', `a schemeId 1 meta-address is ${ERC5564_META_ADDRESS_LENGTH} bytes`);
  }

  const spendingPublicKey = bytes.slice(0, POINT_LENGTH);
  const viewingPublicKey = bytes.slice(POINT_LENGTH);

  requireCompressedPoint(spendingPublicKey, 'spending public key');
  requireCompressedPoint(viewingPublicKey, 'viewing public key');

  return { spendingPublicKey, viewingPublicKey };
}

/** `keccak256(compressed(secretKey * publicKey))`, the hashed shared secret of schemeId 1. */
function hashedSharedSecret(secretKey: Uint8Array, publicKey: Uint8Array): Uint8Array {
  return keccak_256(secp256k1.getSharedSecret(secretKey, publicKey, true));
}

/** The offset as a scalar, or `null` outside 1..n-1 (probability about 2^-128; sender redraws, scanner skips). */
function offsetOf(hashed: Uint8Array): bigint | null {
  const value = bytesToBigInt(hashed);

  return value > 0n && value < CURVE_ORDER ? value : null;
}

function stealthAddressOf(spendingPublicKey: Uint8Array, hashed: Uint8Array): Hex | null {
  const offset = offsetOf(hashed);

  if (offset === null) {
    return null;
  }

  const point = requireCompressedPoint(spendingPublicKey, 'spending public key').add(secp256k1.Point.BASE.multiply(offset));

  return point.is0() ? null : addressOfPoint(point);
}

/**
 * ERC-5564 schemeId 1 `generateStealthAddress`: `ss = p_sender * P_view` (compressed), `h =
 * keccak256(ss)`, view tag `h[0]`, `P_stealth = P_spend + h*G`. The sender key is fresh from the
 * platform CSPRNG unless `testing.senderKey` is given (tests only).
 */
export function generateErc5564StealthAddress(metaAddress: Uint8Array, testing?: { senderKey: Uint8Array }): GeneratedStealthAddress {
  const { spendingPublicKey, viewingPublicKey } = decodeErc5564MetaAddress(metaAddress);

  for (let draw = 0; draw < 8; draw++) {
    const senderKey = testing?.senderKey ?? randomScalar();

    assertScalar(senderKey, 'sender key');

    const hashed = hashedSharedSecret(senderKey, viewingPublicKey);
    const stealthAddress = stealthAddressOf(spendingPublicKey, hashed);

    if (stealthAddress !== null) {
      return { stealthAddress, ephemeralPubKey: publicKeyOf(senderKey), viewTag: hashed[0]!, schemeId: ERC5564_SCHEME_ID };
    }

    if (testing !== undefined) {
      throw new StealthError('no-valid-offset', 'keccak256(ss) is outside 1..n-1 for the supplied sender key');
    }
  }

  throw new StealthError('no-valid-offset', 'no usable sender key after repeated draws');
}

/** A schemeId 1 scanner. Throws on a malformed key instead of returning one that finds nothing. */
export function createErc5564Scanner(viewingKey: Uint8Array, spendingPublicKey: Uint8Array): Erc5564Scanner {
  assertScalar(viewingKey, 'viewing key');
  requireCompressedPoint(spendingPublicKey, 'spending public key');

  return { viewingKey: viewingKey.slice(), spendingPublicKey: spendingPublicKey.slice() };
}

/**
 * Scan one announcement under schemeId 1. `null` for every skip: another schemeId, an invalid
 * chainId, a sender key that is not a 33-byte compressed point, empty metadata, a view tag
 * mismatch, an offset outside 1..n-1, or an announced address that differs from the derived one.
 */
export function scanErc5564Announcement(scanner: Erc5564Scanner, announcement: AnnouncementFields): Erc5564Match | null {
  if (announcement.schemeId !== undefined && normalizeSchemeId(announcement.schemeId) !== BigInt(ERC5564_SCHEME_ID)) {
    return null;
  }

  let chainId: bigint | undefined;

  if (announcement.chainId !== undefined) {
    const normalized = normalizeChainId(announcement.chainId);

    if (normalized === null) {
      return null;
    }

    chainId = normalized;
  }

  const announced = addressBytes(announcement.stealthAddress);
  const senderPublicKey = announcement.ephemeralPubKey;

  if (announced === null || announcement.metadata.length === 0 || parseCompressedPoint(senderPublicKey) === null) {
    return null;
  }

  const hashed = hashedSharedSecret(scanner.viewingKey, senderPublicKey);

  if (hashed[0] !== announcement.metadata[0]) {
    return null;
  }

  const derived = stealthAddressOf(scanner.spendingPublicKey, hashed);

  if (derived === null || !bytesEqual(fromHex(derived), announced)) {
    return null;
  }

  return chainId === undefined ? { stealthAddress: derived, hashedSecret: hashed } : { chainId, stealthAddress: derived, hashedSecret: hashed };
}

/** `(p_spend + h) mod n` for a schemeId 1 match. Throws unless the key controls the matched address. */
export function erc5564StealthKey(spendingKey: Uint8Array, match: Erc5564Match): Uint8Array {
  assertScalar(spendingKey, 'spending key');

  const offset = offsetOf(match.hashedSecret);

  if (offset === null) {
    throw new StealthError('no-valid-offset', 'keccak256(ss) is outside 1..n-1');
  }

  const key = (bytesToBigInt(spendingKey) + offset) % CURVE_ORDER;

  if (key === 0n) {
    throw new StealthError('no-valid-offset', 'the stealth key would be zero');
  }

  const bytes = bigIntToBytes(key, SCALAR_LENGTH);

  if (addressOfPoint(requireCompressedPoint(publicKeyOf(bytes), 'stealth public key')).toLowerCase() !== match.stealthAddress.toLowerCase()) {
    throw new StealthError('key-mismatch', 'the key does not control the stealth address');
  }

  return bytes;
}

/** Domain label of the migration KEM seed. Bound with the suite into HKDF `info`. */
export const MIGRATION_KEM_LABEL = 'erc8441-ts/erc5564-migration/kem/v1';

/** Length of the separate secret the migration KEM seed comes from. */
export const MIGRATION_KEM_SECRET_LENGTH = 32;

/**
 * Input to the ERC-5564 migration. `kemSecret` MUST be fresh randomness (or come from a backup
 * root that is never published as a public key) and is backed up with the two secp256k1 keys.
 * Deriving it from `spendingKey` or `viewingKey` would let anyone who can solve discrete logs on
 * the published `viewing_pk` (a quantum attacker) rebuild the KEM key, so ML-KEM would add nothing.
 */
export type MigrationInput = Erc5564Keys & { kemSecret: Uint8Array };

/** Public, secret-free record of a migration. Lets a restore check that the keys reproduce the same wallet. */
export type MigrationDescriptor = {
  version: 1;
  kind: 'erc5564-to-erc8441';
  legacySchemeId: typeof ERC5564_SCHEME_ID;
  legacyMetaAddress: Hex;
  schemeId: number;
  kem: string;
  /** `keccak256(metaAddress)` of the schemeId 3 meta-address. */
  metaAddressHash: Hex;
};

/** `HKDF-SHA256(ikm = kemSecret, salt = absent, info = label || u64be(schemeId) || u64be(|name|) || name || kem name, L = kem.seedLength)`. */
function migrationKemSeed(kemSecret: Uint8Array, suite: HybridSuite): Uint8Array {
  const name = utf8ToBytes(suite.name);
  const info = concatBytes(
    utf8ToBytes(MIGRATION_KEM_LABEL),
    bigIntToBytes(BigInt(suite.schemeId), 8),
    bigIntToBytes(BigInt(name.length), 8),
    name,
    utf8ToBytes(suite.kem.name),
  );

  return hkdf(sha256, kemSecret, undefined, info, suite.kem.seedLength);
}

function assertMigrationInput(input: MigrationInput): void {
  assertKeys(input);
  assertLength(input.kemSecret, MIGRATION_KEM_SECRET_LENGTH, 'kem secret');

  if (input.kemSecret.every((byte) => byte === 0)) {
    throw new StealthError('invalid-key', 'the kem secret must not be all zero');
  }

  if (bytesEqual(input.kemSecret, input.spendingKey) || bytesEqual(input.kemSecret, input.viewingKey)) {
    throw new StealthError('invalid-key', 'the kem secret must be separate from the secp256k1 keys');
  }
}

/**
 * The schemeId 3 keygen seed of a migrated wallet: `spendingKey || viewingKey || kemSeed`. The
 * secp256k1 halves are the old ERC-5564 keys, so the old spending key keeps controlling every
 * stealth address and the old viewing key keeps finding schemeId 1 payments.
 */
export function migrationKeygenSeed(input: MigrationInput, suite: HybridSuite = SCHEME_3): Uint8Array {
  assertMigrationInput(input);

  return concatBytes(input.spendingKey, input.viewingKey, migrationKemSeed(input.kemSecret, suite));
}

/** Migrate ERC-5564 keys to ERC-8441: the schemeId 3 keys and the public descriptor. Deterministic. */
export function migrateErc5564Keys(input: MigrationInput, suite: HybridSuite = SCHEME_3): KeyGenOutput & { descriptor: MigrationDescriptor } {
  const keys = generateKeys(migrationKeygenSeed(input, suite), suite);

  return {
    ...keys,
    descriptor: {
      version: 1,
      kind: 'erc5564-to-erc8441',
      legacySchemeId: ERC5564_SCHEME_ID,
      legacyMetaAddress: toHex(erc5564MetaAddress(input)),
      schemeId: suite.schemeId,
      kem: suite.kem.name,
      metaAddressHash: toHex(keccak_256(keys.metaAddress)),
    },
  };
}

/**
 * Check that `input` reproduces `descriptor`. Throws `key-mismatch` naming the first difference, so
 * a restore with a wrong KEM secret or the wrong legacy keys fails before any scan.
 */
export function verifyMigrationDescriptor(descriptor: MigrationDescriptor, input: MigrationInput, suite: HybridSuite = SCHEME_3): void {
  if (descriptor.version !== 1 || descriptor.kind !== 'erc5564-to-erc8441') {
    throw new StealthError('invalid-key', 'unknown migration descriptor');
  }

  if (descriptor.schemeId !== suite.schemeId || descriptor.kem !== suite.kem.name) {
    throw new StealthError('invalid-suite', `the descriptor is for schemeId ${descriptor.schemeId} with ${descriptor.kem}`);
  }

  const restored = migrateErc5564Keys(input, suite).descriptor;

  if (restored.legacyMetaAddress !== descriptor.legacyMetaAddress.toLowerCase()) {
    throw new StealthError('key-mismatch', 'the secp256k1 keys do not match the descriptor');
  }

  if (restored.metaAddressHash !== descriptor.metaAddressHash.toLowerCase()) {
    throw new StealthError('key-mismatch', 'the kem secret does not match the descriptor');
  }
}
