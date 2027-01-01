import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import {
  createErc5564Scanner,
  decodeErc5564MetaAddress,
  decodeMetaAddress,
  erc5564MetaAddress,
  erc5564StealthKey,
  generateErc5564StealthAddress,
  migrateErc5564Keys,
  migrationKeygenSeed,
  MLKEM768_LEGACY_SUITE,
  scanErc5564Announcement,
  SCHEME_3,
  StealthError,
  verifyMigrationDescriptor,
} from '../src/index.ts';
import scopelift from './vectors/erc5564-scheme1-scopelift.json' with { type: 'json' };

/** E-169: ERC-5564 schemeId 1 and the migration of a schemeId 1 wallet to ERC-8441. Disposable keys only. */

const legacy = {
  spendingKey: fromHex(scopelift.vectors[0]!.spendingKey),
  viewingKey: fromHex(scopelift.vectors[0]!.viewingKey),
};
const kemSecret = Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + 3) & 0xff);

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof StealthError) return error.code;
    throw error;
  }

  return 'no-throw';
}

describe('ERC-5564 schemeId 1 against an independent SDK (ScopeLift stealth-address-sdk)', () => {
  it.each(scopelift.vectors)('$id: meta-address, payment, scan and stealth key match byte for byte', (v) => {
    const keys = { spendingKey: fromHex(v.spendingKey), viewingKey: fromHex(v.viewingKey) };

    expect(toHex(erc5564MetaAddress(keys))).toBe(v.metaAddress);

    const generated = generateErc5564StealthAddress(fromHex(v.metaAddress), { senderKey: fromHex(v.esk) });

    expect(generated.stealthAddress).toBe(v.stealthAddress);
    expect(toHex(generated.ephemeralPubKey)).toBe(v.ephemeralPubKey);
    expect(generated.viewTag).toBe(v.viewTag);
    expect(generated.schemeId).toBe(1);

    const scanner = createErc5564Scanner(keys.viewingKey, decodeErc5564MetaAddress(fromHex(v.metaAddress)).spendingPublicKey);
    const match = scanErc5564Announcement(scanner, {
      schemeId: 1,
      stealthAddress: v.stealthAddress,
      ephemeralPubKey: fromHex(v.ephemeralPubKey),
      metadata: Uint8Array.of(v.viewTag, 0xee),
    });

    expect(match?.stealthAddress).toBe(v.stealthAddress);
    expect(toHex(erc5564StealthKey(keys.spendingKey, match!))).toBe(v.stealthKey);
  });

  it('skips another schemeId, a wrong view tag, a bad sender key, empty metadata and another recipient', () => {
    const v = scopelift.vectors[0]!;
    const other = scopelift.vectors[3]!;
    const scanner = createErc5564Scanner(fromHex(v.viewingKey), decodeErc5564MetaAddress(fromHex(v.metaAddress)).spendingPublicKey);
    const base = { schemeId: 1, stealthAddress: v.stealthAddress, ephemeralPubKey: fromHex(v.ephemeralPubKey), metadata: Uint8Array.of(v.viewTag) };

    expect(scanErc5564Announcement(scanner, base)).not.toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, schemeId: 3 })).toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, chainId: Number.NaN })).toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, metadata: Uint8Array.of((v.viewTag + 1) & 0xff) })).toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, metadata: new Uint8Array(0) })).toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, ephemeralPubKey: new Uint8Array(33) })).toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, ephemeralPubKey: fromHex(v.ephemeralPubKey).slice(0, 32) })).toBeNull();
    expect(scanErc5564Announcement(scanner, { ...base, stealthAddress: other.stealthAddress, ephemeralPubKey: fromHex(other.ephemeralPubKey), metadata: Uint8Array.of(other.viewTag) })).toBeNull();
  });

  it('refuses a stealth key for an address the key does not control', () => {
    const v = scopelift.vectors[0]!;
    const scanner = createErc5564Scanner(fromHex(v.viewingKey), decodeErc5564MetaAddress(fromHex(v.metaAddress)).spendingPublicKey);
    const match = scanErc5564Announcement(scanner, { schemeId: 1, stealthAddress: v.stealthAddress, ephemeralPubKey: fromHex(v.ephemeralPubKey), metadata: Uint8Array.of(v.viewTag) })!;

    expect(codeOf(() => erc5564StealthKey(fromHex(scopelift.vectors[3]!.spendingKey), match))).toBe('key-mismatch');
  });

  it('rejects a meta-address of the wrong length or with a bad point', () => {
    expect(codeOf(() => decodeErc5564MetaAddress(new Uint8Array(65)))).toBe('invalid-meta-address');
    expect(codeOf(() => decodeErc5564MetaAddress(new Uint8Array(66)))).toBe('invalid-point');
    expect(codeOf(() => generateErc5564StealthAddress(new Uint8Array(1634)))).toBe('invalid-meta-address');
  });

  it('draws a fresh sender key per payment when none is given', () => {
    const meta = erc5564MetaAddress(legacy);
    const a = generateErc5564StealthAddress(meta);
    const b = generateErc5564StealthAddress(meta);

    expect(a.stealthAddress).not.toBe(b.stealthAddress);
  });
});

describe('ERC-5564 to ERC-8441 migration', () => {
  it('keeps the old spending and viewing public keys and adds an ML-KEM-1024 key', () => {
    const migrated = migrateErc5564Keys({ ...legacy, kemSecret });
    const meta = decodeMetaAddress(migrated.metaAddress, SCHEME_3);
    const old = decodeErc5564MetaAddress(erc5564MetaAddress(legacy));

    expect(migrated.metaAddress.length).toBe(1634);
    expect(toHex(meta.spendingPublicKey)).toBe(toHex(old.spendingPublicKey));
    expect(toHex(meta.viewingPublicKey)).toBe(toHex(old.viewingPublicKey));
    expect(toHex(migrated.masterKey)).toBe(toHex(legacy.spendingKey));
    expect(toHex(migrated.trackingKey.slice(0, 32))).toBe(toHex(legacy.viewingKey));
    expect(migrated.descriptor).toEqual({
      version: 1,
      kind: 'erc5564-to-erc8441',
      legacySchemeId: 1,
      legacyMetaAddress: toHex(erc5564MetaAddress(legacy)),
      schemeId: 3,
      kem: 'ML-KEM-1024',
      metaAddressHash: toHex(keccak_256(migrated.metaAddress)),
    });
  });

  it('is deterministic, and the KEM key depends on the KEM secret and the suite', () => {
    const a = migrateErc5564Keys({ ...legacy, kemSecret });
    const b = migrateErc5564Keys({ ...legacy, kemSecret: kemSecret.slice() });
    const other = kemSecret.slice();

    other[0]! ^= 1;

    const c = migrateErc5564Keys({ ...legacy, kemSecret: other });
    const d = migrateErc5564Keys({ ...legacy, kemSecret }, MLKEM768_LEGACY_SUITE);

    expect(toHex(a.metaAddress)).toBe(toHex(b.metaAddress));
    expect(toHex(a.metaAddress.slice(66))).not.toBe(toHex(c.metaAddress.slice(66)));
    expect(d.metaAddress.length).toBe(1250);
    expect(d.descriptor.kem).toBe('ML-KEM-768');
    expect(toHex(migrationKeygenSeed({ ...legacy, kemSecret }).slice(0, 64))).toBe(toHex(new Uint8Array([...legacy.spendingKey, ...legacy.viewingKey])));
  });

  it('refuses a KEM secret that is zero, short, or equal to one of the secp256k1 keys', () => {
    expect(codeOf(() => migrateErc5564Keys({ ...legacy, kemSecret: new Uint8Array(32) }))).toBe('invalid-key');
    expect(codeOf(() => migrateErc5564Keys({ ...legacy, kemSecret: new Uint8Array(31).fill(1) }))).toBe('invalid-length');
    expect(codeOf(() => migrateErc5564Keys({ ...legacy, kemSecret: legacy.spendingKey.slice() }))).toBe('invalid-key');
    expect(codeOf(() => migrateErc5564Keys({ ...legacy, kemSecret: legacy.viewingKey.slice() }))).toBe('invalid-key');
    expect(codeOf(() => migrateErc5564Keys({ spendingKey: legacy.spendingKey, viewingKey: legacy.spendingKey, kemSecret }))).toBe('invalid-key');
    expect(codeOf(() => migrateErc5564Keys({ spendingKey: new Uint8Array(32), viewingKey: legacy.viewingKey, kemSecret }))).toBe('invalid-scalar');
  });

  it('verifies a descriptor and names a wrong KEM secret or wrong legacy keys', () => {
    const { descriptor } = migrateErc5564Keys({ ...legacy, kemSecret });
    const other = kemSecret.slice();

    other[31]! ^= 0x80;

    expect(() => verifyMigrationDescriptor(descriptor, { ...legacy, kemSecret })).not.toThrow();
    expect(() => verifyMigrationDescriptor(descriptor, { ...legacy, kemSecret: other })).toThrow(/kem secret/);
    expect(() => verifyMigrationDescriptor(descriptor, {
      spendingKey: fromHex(scopelift.vectors[3]!.spendingKey),
      viewingKey: fromHex(scopelift.vectors[3]!.viewingKey),
      kemSecret,
    })).toThrow(/secp256k1 keys/);
    expect(codeOf(() => verifyMigrationDescriptor(descriptor, { ...legacy, kemSecret }, MLKEM768_LEGACY_SUITE))).toBe('invalid-suite');
    expect(codeOf(() => verifyMigrationDescriptor({ ...descriptor, version: 2 as 1 }, { ...legacy, kemSecret }))).toBe('invalid-key');
  });
});
