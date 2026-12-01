import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import {
  classicMcEliece,
  createScanner,
  defineMcElieceSuite,
  defineSuite,
  deriveKeys,
  digestToCidString,
  generateStealthAddress,
  isValidMcEliecePublicKey,
  MCELIECE_PARAMETERS,
  pointerFromMetaAddress,
  registeredSuites,
  resolvePointerMetaAddress,
  scanAnnouncement,
  spendKey,
  StealthError,
  suiteFor,
  type McElieceParameterSet,
} from '../src/index.ts';
import { toHex } from '../src/bytes.ts';
import { publicKeyOf } from '../src/curve.ts';
import { b } from './vectors.ts';
import { vectors } from './mceliece-vectors.ts';
import { hasShim, nativeBackend, unusedBackend } from './helpers/mceliece-native.ts';

const SETS = Object.keys(MCELIECE_PARAMETERS) as McElieceParameterSet[];
const sha = (bytes: Uint8Array): string => toHex(new Uint8Array(createHash('sha256').update(bytes).digest()));

function fixture(set: McElieceParameterSet): Uint8Array {
  return new Uint8Array(readFileSync(new URL(`./vectors/mceliece-fixtures/${set}.cts25.bin`, import.meta.url)));
}

describe('Classic McEliece parameter sets (Round 4)', () => {
  it.each([
    ['mceliece348864', 261120, 6492, 96, 1],
    ['mceliece460896', 524160, 13608, 156, 3],
    ['mceliece6688128', 1044992, 13932, 208, 5],
    ['mceliece6960119', 1047319, 13948, 194, 5],
    ['mceliece8192128', 1357824, 14120, 208, 5],
  ] as const)('%s: pk %i, sk %i, ct %i, category %i', (set, pk, sk, ct, category) => {
    expect(MCELIECE_PARAMETERS[set]).toMatchObject({ publicKeyLength: pk, secretKeyLength: sk, ciphertextLength: ct, category });
    expect(vectors.kem[set]).toMatchObject({ pk_length: pk, sk_length: sk });
    expect(b(vectors.kem[set].ct)).toHaveLength(ct);
  });

  it('every public key fits in one 2 MiB raw block', () => {
    for (const set of SETS) {
      expect(MCELIECE_PARAMETERS[set].publicKeyLength).toBeLessThanOrEqual(2 * 1024 * 1024);
    }
  });
});

describe('Kem wrapper and suite (no backend needed)', () => {
  const kem = classicMcEliece('mceliece8192128', unusedBackend);
  const suite = defineMcElieceSuite(0xfa, 'mceliece8192128', unusedBackend);

  it('exposes the Kem interface the hybrid scheme needs', () => {
    expect(kem).toMatchObject({
      name: 'mceliece8192128',
      hpkeKemId: 0,
      seedLength: 32,
      encapsulationKeyLength: 1357824,
      decapsulationKeyLength: 14120,
      ciphertextLength: 208,
      sharedSecretLength: 32,
      encapsulationRandomnessLength: 32,
    });
    expect(Object.isFrozen(kem)).toBe(true);
  });

  it('derives the hybrid wire lengths', () => {
    expect(suite).toMatchObject({
      schemeId: 0xfa,
      combinerDomain: 'pq-stealth/hybrid-payment/v1/mceliece8192128',
      metaAddressLength: 66 + 1357824,
      ephemeralPubKeyLength: 33 + 208,
      keygenSeedLength: 96,
      trackingKeyLength: 64,
    });
  });

  it('is not registered by default and cannot take a schemeId 1, 2 or 3 slot', () => {
    expect(suiteFor(0xfa)).toBeUndefined();
    expect(registeredSuites().map((s) => s.schemeId)).not.toContain(0xfa);
    expect(() => defineMcElieceSuite(1, 'mceliece8192128', unusedBackend)).toThrow(StealthError);
    expect(() => defineSuite({ ...suite, combinerDomain: '' })).toThrow(StealthError);
  });

  it('rejects an unknown parameter set', () => {
    expect(() => classicMcEliece('mceliece1' as McElieceParameterSet, unusedBackend)).toThrow(StealthError);
  });

  it('checks lengths before reaching the backend', () => {
    expect(() => kem.keygen(new Uint8Array(64))).toThrow(StealthError);
    expect(() => kem.decapsulate(new Uint8Array(207), new Uint8Array(14120))).toThrow(StealthError);
    expect(() => kem.decapsulate(new Uint8Array(208), new Uint8Array(14119))).toThrow(StealthError);
    expect(() => kem.encapsulate(new Uint8Array(1357823))).toThrow(expect.objectContaining({ code: 'invalid-encapsulation-key' }));
  });

  it('rejects backend output of the wrong length', () => {
    const lying = classicMcEliece('mceliece348864', {
      keypair: () => ({ pk: new Uint8Array(261120), sk: new Uint8Array(1) }),
      encapsulate: () => ({ ct: new Uint8Array(96), ss: new Uint8Array(31) }),
      decapsulate: () => new Uint8Array(33),
    });

    expect(() => lying.keygen(new Uint8Array(32))).toThrow(/secret key/);
    expect(() => lying.encapsulate(new Uint8Array(261120))).toThrow(/shared secret/);
    expect(() => lying.decapsulate(new Uint8Array(96), new Uint8Array(6492))).toThrow(/shared secret/);
  });
});

describe('public key input check', () => {
  it('is a length check for the sets with byte-aligned rows', () => {
    for (const set of ['mceliece348864', 'mceliece460896', 'mceliece6688128', 'mceliece8192128'] as const) {
      const p = MCELIECE_PARAMETERS[set];

      expect(isValidMcEliecePublicKey(new Uint8Array(p.publicKeyLength).fill(0xff), p)).toBe(true);
      expect(isValidMcEliecePublicKey(new Uint8Array(p.publicKeyLength + 1), p)).toBe(false);
    }
  });

  it('mceliece6960119: 1547 rows of 677 bytes, top 3 bits of each last byte must be zero', () => {
    const p = MCELIECE_PARAMETERS.mceliece6960119;
    const pk = new Uint8Array(p.publicKeyLength).fill(0xff);

    expect(isValidMcEliecePublicKey(pk, p)).toBe(false);

    for (let row = 0; row < 1547; row++) {
      pk[row * 677 + 676] = 0x1f;
    }

    expect(isValidMcEliecePublicKey(pk, p)).toBe(true);

    pk[1546 * 677 + 676] = 0x20;
    expect(isValidMcEliecePublicKey(pk, p)).toBe(false);
  });
});

describe('real PQClean ciphertext fixtures from the gas benchmark', () => {
  it.each(SETS)('%s: 25 ciphertexts of the spec length, each the right size for epk(33) || ct', (set) => {
    const bytes = fixture(set);
    const meta = vectors.bench_fixtures.sets[set];
    const len = MCELIECE_PARAMETERS[set].ciphertextLength;

    expect(sha(bytes)).toBe(meta.sha256);
    expect(bytes.length).toBe(meta.bytes);
    expect(bytes.length).toBe(25 * len);
    expect(meta.count).toBe(25);

    const cts = Array.from({ length: 25 }, (_, i) => bytes.slice(i * len, (i + 1) * len));

    // Fresh encapsulations never repeat.
    expect(new Set(cts.map((ct) => toHex(ct))).size).toBe(25);

    const suite = defineMcElieceSuite(0xf0, set, unusedBackend);
    const epk = publicKeyOf(new Uint8Array(32).fill(7));

    expect(epk.length + cts[0]!.length).toBe(suite.ephemeralPubKeyLength);
  });
});

describe.skipIf(!SETS.every(hasShim))('native backend (PQClean through tools/mceliece-shim)', () => {
  it.each(SETS)('%s: reproduces the KEM vector and round trips', (set) => {
    const row = vectors.kem[set];
    const kem = classicMcEliece(set, nativeBackend(set));
    const { ek, dk } = kem.keygen(b(row.delta));

    expect(sha(ek)).toBe(row.pk_sha256);
    expect(digestToCidString(b(sha(ek)))).toBe(row.pk_cid);
    expect(sha(dk)).toBe(row.sk_sha256);
    expect(toHex(dk.slice(0, 32))).toBe(row.sk_delta);
    expect(kem.isValidEncapsulationKey(ek)).toBe(true);

    const { ct, ss } = kem.encapsulate(ek, b(row.enc_randomness));

    expect(toHex(ct)).toBe(row.ct);
    expect(toHex(ss)).toBe(row.ss);
    expect(toHex(kem.decapsulate(ct, dk))).toBe(row.ss);

    // Implicit rejection: a flipped bit gives a different secret, no error.
    const tampered = ct.slice();
    tampered[0]! ^= 1;
    expect(toHex(kem.decapsulate(tampered, dk))).not.toBe(row.ss);
  }, 120_000);

  it('SeededKeyGen: the delta stored in sk regenerates the same key pair', () => {
    const row = vectors.kem.mceliece348864;
    const kem = classicMcEliece('mceliece348864', nativeBackend('mceliece348864'));
    const again = kem.keygen(b(row.sk_delta));

    expect(sha(again.ek)).toBe(row.pk_sha256);
    expect(sha(again.dk)).toBe(row.sk_sha256);
  }, 60_000);

  it.each(SETS)('%s: bench fixtures decapsulate under a foreign key without error (implicit rejection)', (set) => {
    const kem = classicMcEliece(set, nativeBackend(set));
    const { dk } = kem.keygen(b(vectors.kem[set].delta));
    const bytes = fixture(set);
    const len = kem.ciphertextLength;
    const secrets = new Set<string>();

    for (let i = 0; i < 3; i++) {
      const ss = kem.decapsulate(bytes.slice(i * len, (i + 1) * len), dk);

      expect(ss).toHaveLength(32);
      secrets.add(toHex(ss));
    }

    expect(secrets.size).toBe(3);
  }, 120_000);

  it('hybrid payment end to end: derive, publish pointer, resolve from a block store, pay, scan, spend', async () => {
    const p = vectors.payment;
    const backend = nativeBackend('mceliece8192128');
    const suite = defineMcElieceSuite(p.scheme_id, 'mceliece8192128', backend);

    // Recipient
    const keys = deriveKeys(b(p.master), 0, suite);

    expect(keys.keygenIndex).toBe(p.keygen_index);
    expect(toHex(keys.trackingKey)).toBe(p.tracking_key);
    expect(keys.metaAddress).toHaveLength(p.meta_address_length);
    expect(sha(keys.metaAddress)).toBe(p.meta_address_sha256);

    const { pointer, cid, key } = pointerFromMetaAddress(keys.metaAddress, suite);

    expect(toHex(pointer)).toBe(p.pointer_meta_address);
    expect(cid).toBe(p.key_cid);

    // Sender: only the 98-byte entry is on chain, the key comes from an untrusted store.
    const store = new Map([[cid, key]]);
    const resolved = await resolvePointerMetaAddress(pointer, (wanted) => store.get(wanted)!, suite);

    expect(resolved.metaAddress).toEqual(keys.metaAddress);

    const payment = generateStealthAddress(resolved.metaAddress, { ephemeralSecretKey: b(p.esk), encapsulationRandomness: b(p.enc_randomness) }, suite);

    expect(toHex(payment.ephemeralPubKey)).toBe(p.epk_ct);
    expect(payment.ephemeralPubKey).toHaveLength(241);
    expect(payment.stealthAddress).toBe(p.stealth_address);
    expect(payment.viewTag).toBe(p.view_tag);

    // Recipient scans with the 64-byte tracking key (the KEM half is delta, sk is regenerated).
    const scanner = createScanner(keys.trackingKey, pointer.slice(0, 33), suite);
    const match = scanAnnouncement(scanner, {
      schemeId: p.scheme_id,
      stealthAddress: payment.stealthAddress,
      ephemeralPubKey: payment.ephemeralPubKey,
      metadata: Uint8Array.of(payment.viewTag),
    });

    expect(match?.stealthAddress).toBe(p.stealth_address);
    expect(spendKey(keys.masterKey, match!)).toHaveLength(32);

    // The scanner skips the same bytes announced under another schemeId.
    expect(scanAnnouncement(scanner, { schemeId: 3, stealthAddress: payment.stealthAddress, ephemeralPubKey: payment.ephemeralPubKey, metadata: Uint8Array.of(payment.viewTag) })).toBeNull();
  }, 120_000);
});
