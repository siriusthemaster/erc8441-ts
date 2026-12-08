/**
 * Wycheproof negative vectors, run on every dependency bump (noble-curves PR 264 pattern): invalid
 * rows go through the same parser and the same options as valid rows, so a parser check that a
 * new release drops makes these tests fail instead of passing on a length error.
 *
 * - ECDSA secp256k1 SHA-256, DER signatures (`@noble/curves`), all 476 rows.
 * - ML-KEM-768 decapsulation and encapsulation through this package's `ML_KEM_768` backend
 *   (`@noble/post-quantum`): wrong-length keys and ciphertexts, unreduced encapsulation keys,
 *   implicit-rejection ciphertexts.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import { StealthError } from '../src/errors.ts';
import { isValidEncapsulationKey, kemDecapsulate, kemEncapsulate, kemKeygen, ML_KEM_768 } from '../src/kem.ts';
import ecdsa from './vectors/wycheproof/ecdsa_secp256k1_sha256_test.json' with { type: 'json' };
import mlkem from './vectors/wycheproof/mlkem_768_test.json' with { type: 'json' };
import encaps from './vectors/wycheproof/mlkem_768_encaps_test.json' with { type: 'json' };

type Row = { tcId: number | string; comment?: string; flags?: string[]; result: 'valid' | 'invalid' | 'acceptable' };
const h = (s: string): Uint8Array => fromHex(s.length === 0 ? '0x' : s);
const rows = <T extends Row>(file: { testGroups: { tests: T[] }[] }): T[] => file.testGroups.flatMap((g) => g.tests);

describe('Wycheproof ECDSA secp256k1 SHA-256, DER (noble-curves)', () => {
  type E = Row & { msg: string; sig: string };
  const cases = ecdsa.testGroups.flatMap((g) => (g.tests as E[]).map((t) => ({ ...t, pub: g.publicKey.uncompressed })));
  const verify = (t: (typeof cases)[number]): boolean => {
    try {
      // Same options on every branch: DER parsing, high S allowed, SHA-256 prehash.
      return secp256k1.verify(h(t.sig), h(t.msg), h(t.pub), { format: 'der', lowS: false, prehash: true });
    } catch {
      return false;
    }
  };

  it('has every upstream row', () => {
    expect(cases).toHaveLength(ecdsa.numberOfTests);
    expect(cases.filter((t) => t.result === 'invalid').length).toBeGreaterThan(300);
  });

  it.each(cases.filter((t) => t.result === 'invalid'))('invalid tcId $tcId: $comment', (t) => {
    expect(verify(t)).toBe(false);
  });

  it.each(cases.filter((t) => t.result !== 'invalid'))('valid tcId $tcId: $comment', (t) => {
    expect(verify(t)).toBe(true);
  });

  it('canary: a valid signature with one appended byte fails only because of DER', () => {
    const t = cases.find((c) => c.result === 'valid')!;
    const der = h(t.sig);
    const sig = secp256k1.Signature.fromBytes(der, 'der');

    expect(secp256k1.verify(sig.toBytes('compact'), h(t.msg), h(t.pub), { lowS: false })).toBe(true);
    expect(verify({ ...t, sig: toHex(new Uint8Array([...der, 0])).slice(2) })).toBe(false);
  });
});

describe('Wycheproof ML-KEM-768 decapsulation (keygen from seed, Decaps)', () => {
  type M = Row & { seed: string; ek: string; c: string; K: string };
  const cases = rows(mlkem as unknown as { testGroups: { tests: M[] }[] });
  const run = (t: M): Uint8Array => {
    const { ek, dk } = kemKeygen(h(t.seed));

    expect(toHex(ek).slice(2)).toBe(t.ek);

    return kemDecapsulate(h(t.c), dk);
  };

  it.each(cases.filter((t) => t.result === 'invalid'))('invalid tcId $tcId: $comment', (t) => {
    // Our own length checks must catch these, before the backend sees them.
    expect(() => run(t)).toThrow(StealthError);
  });

  it.each(cases.filter((t) => t.result !== 'invalid'))('valid tcId $tcId: $comment', (t) => {
    expect(toHex(run(t)).slice(2)).toBe(t.K);
  });

  it('covers wrong-length ciphertexts and keys and implicit rejection', () => {
    const comments = new Set(cases.map((t) => t.comment));

    for (const c of ['Ciphertext too short', 'Ciphertext too long', 'Private key too short', 'Private key too long']) {
      expect(comments.has(c)).toBe(true);
    }

    expect(cases.some((t) => t.flags?.includes('MalleableCiphertext'))).toBe(true);
  });
});

describe('Wycheproof ML-KEM-768 encapsulation (ek check, Encaps_internal)', () => {
  type N = Row & { m: string; ek: string; c: string; K: string };
  const cases = rows(encaps as unknown as { testGroups: { tests: N[] }[] });

  it.each(cases.filter((t) => t.result === 'invalid'))('invalid tcId $tcId: $comment', (t) => {
    const ek = h(t.ek);

    if (ek.length === ML_KEM_768.encapsulationKeyLength) {
      expect(isValidEncapsulationKey(ek)).toBe(false);
    }

    expect(() => kemEncapsulate(ek, h(t.m))).toThrow(StealthError);
  });

  it.each(cases.filter((t) => t.result !== 'invalid'))('valid tcId $tcId: $comment', (t) => {
    const { ct, ssPq } = kemEncapsulate(h(t.ek), h(t.m));

    expect(toHex(ct).slice(2)).toBe(t.c);
    expect(toHex(ssPq).slice(2)).toBe(t.K);
  });
});
