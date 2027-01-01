import { describe, expect, it } from 'vitest';
import {
  chooseScheme,
  CLASSICAL_ONLY_NOTE,
  DEFAULT_SCHEME_ID,
  discoveryPrivacy,
  generateKeys,
  MLKEM768_LEGACY_SUITE,
  SCHEME_ID,
} from '../src/index.ts';

const seed = Uint8Array.from({ length: 128 }, (_, i) => i + 1);
const keys = generateKeys(seed);
const pqMeta = keys.metaAddress;
const s1Meta = new Uint8Array(66).fill(2);

describe('scheme 3 by default, classical-only note for scheme 1', () => {
  it('default is scheme 3', () => {
    expect(DEFAULT_SCHEME_ID).toBe(3);
    expect(DEFAULT_SCHEME_ID).toBe(SCHEME_ID);
  });

  it('scheme 3 is hybrid discovery and never claims PQ spending', () => {
    expect(discoveryPrivacy(3)).toEqual({ schemeId: 3, discovery: 'hybrid', spendingPostQuantum: false, note: null });
  });

  it('scheme 1 returns the classical-only note', () => {
    const d = discoveryPrivacy(1n);
    expect(d.note).toBe('classical-only discovery privacy');
    expect(d.note).toBe(CLASSICAL_ONLY_NOTE);
    expect(d.spendingPostQuantum).toBe(false);
  });

  it('unknown schemes throw', () => {
    expect(() => discoveryPrivacy(2)).toThrow();
  });

  it('chooseScheme prefers scheme 3 when both are registered', () => {
    const c = chooseScheme(new Map([[1, s1Meta], [3, pqMeta]]));
    expect(c?.schemeId).toBe(3);
    expect(c?.note).toBeNull();
    expect(c?.metaAddress).toEqual(pqMeta);
  });

  it('chooseScheme falls back to scheme 1 with the note', () => {
    const c = chooseScheme(new Map<number, Uint8Array | null>([[1, s1Meta], [3, null]]));
    expect(c?.schemeId).toBe(1);
    expect(c?.note).toBe(CLASSICAL_ONLY_NOTE);
  });

  it('chooseScheme returns null when nothing is registered or the scheme 1 entry is malformed', () => {
    expect(chooseScheme(new Map([[1, new Uint8Array(65)]]))).toBeNull();
    expect(chooseScheme(new Map([[1, new Uint8Array(66).fill(0xff)]]))).toBeNull();
    expect(chooseScheme(new Map())).toBeNull();
  });

  // An entry registered before 0.4.0 (ML-KEM-768) is a real one that no longer decodes under scheme 3.
  const oldMeta = generateKeys(seed, MLKEM768_LEGACY_SUITE).metaAddress;
  const badPoint = pqMeta.slice();
  badPoint[0] = 0x04;

  it.each([
    ['an ML-KEM-768 entry from before 0.4.0', oldMeta],
    ['a wrong length', new Uint8Array(10)],
    ['an invalid spending point', badPoint],
  ])('chooseScheme never downgrades past a broken scheme 3 entry: %s', (_, broken) => {
    expect(() => chooseScheme(new Map([[3, broken], [1, s1Meta]]))).toThrow(expect.objectContaining({ code: 'downgrade-refused' }));
    expect(() => chooseScheme(new Map([[3, broken]]))).toThrow(expect.objectContaining({ code: 'invalid-meta-address' }));
  });
});
