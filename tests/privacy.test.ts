import { describe, expect, it } from 'vitest';
import {
  chooseScheme,
  CLASSICAL_ONLY_NOTE,
  DEFAULT_SCHEME_ID,
  discoveryPrivacy,
  generateKeys,
  SCHEME_ID,
} from '../src/index.ts';

const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => i + 1));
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

  it('chooseScheme skips a malformed scheme 3 entry and returns null when nothing is usable', () => {
    expect(chooseScheme(new Map([[3, new Uint8Array(10)], [1, s1Meta]]))?.schemeId).toBe(1);
    expect(chooseScheme(new Map([[1, new Uint8Array(65)]]))).toBeNull();
    expect(chooseScheme(new Map())).toBeNull();
  });
});
