import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  checkRecipientPoisoning,
  classifyRecipientCode,
  getCodeFromProvider,
  KNOWN_POISONING_DELEGATES,
  parseDelegation,
  POISONING_LIST_SOURCE,
  POISONING_WARNING,
} from '../src/index.ts';

type Case = { name: string; code: string; delegate: string | null; knownPoisoning: boolean };
const vectors = JSON.parse(readFileSync(new URL('./vectors/poisoning.json', import.meta.url), 'utf8')) as {
  source: string;
  cases: Case[];
};
const RECIPIENT = '0x1111111111111111111111111111111111111111';

describe('EIP-7702 address poisoning check', () => {
  it('ships the two delegates from the Magicians report', () => {
    expect(KNOWN_POISONING_DELEGATES.map((a) => a.toLowerCase())).toEqual([
      '0x7bafbc8c81159fddf5e1b825d7ba88de0007e40a',
      '0x0bcbff74764ca86325f0a3acfc3ded47f2e7f9be',
    ]);
    expect(POISONING_LIST_SOURCE).toBe(vectors.source);
    expect(Object.isFrozen(KNOWN_POISONING_DELEGATES)).toBe(true);
  });

  for (const c of vectors.cases) {
    it(`vector ${c.name}`, () => {
      expect(parseDelegation(c.code)).toBe(c.delegate);
      const r = classifyRecipientCode(RECIPIENT, c.code);
      expect(r.delegate).toBe(c.delegate);
      expect(r.knownPoisoning).toBe(c.knownPoisoning);
      expect(r.warning).toBe(c.knownPoisoning ? POISONING_WARNING : null);
    });
  }

  it('reads code through eth_getCode on an EIP-1193 provider and warns', async () => {
    const calls: unknown[] = [];
    const provider = {
      request: async (args: { method: string; params?: unknown[] }) => {
        calls.push(args);
        return '0xef01000bcbff74764ca86325f0a3acfc3ded47f2e7f9be';
      },
    };
    const r = await checkRecipientPoisoning(RECIPIENT, getCodeFromProvider(provider));
    expect(calls).toEqual([{ method: 'eth_getCode', params: [RECIPIENT, 'latest'] }]);
    expect(r.knownPoisoning).toBe(true);
    expect(r.warning).toContain('EIP-7702');
  });

  it('throws on an eth_getCode answer that is not whole hex bytes, instead of reporting a clean recipient', async () => {
    const truncated = '0xef01000bcbff74764ca86325f0a3acfc3ded47f2e7f9b';

    for (const bad of [null, undefined, '', 'not hex', truncated, 0, {}]) {
      await expect(checkRecipientPoisoning(RECIPIENT, getCodeFromProvider({ request: async () => bad }))).rejects.toThrow(
        'eth_getCode returned no valid code',
      );
    }
  });

  it('accepts 0x from the provider as an account without code', async () => {
    const r = await checkRecipientPoisoning(RECIPIENT, getCodeFromProvider({ request: async () => '0x' }));
    expect(r).toMatchObject({ code: '0x', delegate: null, knownPoisoning: false, warning: null });
  });

  it('takes a custom list', () => {
    const r = classifyRecipientCode(RECIPIENT, vectors.cases[3]!.code, ['0x63C0C19a282a1b52b07dD5a65b58948A07DAE32B']);
    expect(r.knownPoisoning).toBe(true);
  });

  it('rejects a non-address recipient and surfaces RPC errors', async () => {
    expect(() => classifyRecipientCode('0x1234', '0x')).toThrow(TypeError);
    await expect(checkRecipientPoisoning(RECIPIENT, async () => {
      throw new Error('rpc down');
    })).rejects.toThrow('rpc down');
  });

  it('public text has no em or en dashes', () => {
    expect(POISONING_WARNING).not.toMatch(/[\u2013\u2014#]/u);
  });
});
