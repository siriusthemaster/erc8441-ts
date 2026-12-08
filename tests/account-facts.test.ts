import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex, utf8ToBytes } from '../src/bytes.ts';
import { labelPqAccount, parseDelegationIndicator, PQ_ACCOUNT_FUNCTIONS, PQ_ACCOUNT_INTERFACE_ID, readPqAccountFacts, type PqAccountFacts } from '../src/index.ts';

const V = JSON.parse(readFileSync(new URL('./vectors/account-facts-anvil.json', import.meta.url), 'utf8'));
const replay = {
  async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
    const hit = V.log.find((e: { method: string; params: unknown[] }) => e.method === method && JSON.stringify(e.params) === JSON.stringify(params));

    if (!hit) throw new Error(`no recorded answer for ${method} ${JSON.stringify(params)}`);
    if (hit.result && typeof hit.result === 'object' && 'error' in hit.result) throw new Error(hit.result.error);

    return hit.result;
  },
};

describe('Post-Quantum Account Facts reader (ERCs PR 2327)', () => {
  it('interface id is the XOR of the six selectors (same as Solidity type(..).interfaceId)', () => {
    const x = PQ_ACCOUNT_FUNCTIONS.map((f) => keccak_256(utf8ToBytes(f)).slice(0, 4)).reduce((a, s) => a.map((b, i) => b ^ s[i]!));

    expect(PQ_ACCOUNT_INTERFACE_ID).toBe(toHex(x));
    expect(PQ_ACCOUNT_INTERFACE_ID).toBe('0xe8c2c2bc');
  });

  it('our 7702 delegate: classical by step 1, facts still read and honest', async () => {
    const r = await readPqAccountFacts(replay, V.accounts.delegated7702);

    expect(r.label).toBe('classical');
    expect(r.step).toBe(1);
    expect(r.delegate?.toLowerCase()).toBe(V.accounts.delegateItself.toLowerCase());
    expect(r.spendingPostQuantum).toBe(false);
    expect(r.facts).not.toBeNull();
    expect(r.facts!.pqScheme).toBe('');
    expect(r.facts!.classicalAuthorities.map((a) => a.toLowerCase())).toEqual([V.accounts.delegated7702.toLowerCase()]);
    expect(r.facts!.upgradeAuthorities.map((a) => a.toLowerCase())).toEqual([V.accounts.delegated7702.toLowerCase()]);
    expect(r.facts!.classicalCosigners).toEqual([]);
  });

  it.each([
    ['delegateItself', 'classical', 3],
    ['pqOnly', 'post-quantum-only', 6],
    ['hybrid', 'hybrid', 5],
    ['upgradeable', 'upgradeable-by-others', 4],
    ['classicalAuthority', 'classical', 3],
    ['plainEoa', 'not-stated', 2],
  ] as const)('%s -> %s (step %d)', async (name, label, step) => {
    const r = await readPqAccountFacts(replay, V.accounts[name]);

    expect(r.label).toBe(label);
    expect(r.step).toBe(step);
    expect(V.labels[name]).toBe(label);
  });

  it('post-quantum only on unreviewed code is a claim; on reviewed code it counts', async () => {
    const claim = await readPqAccountFacts(replay, V.accounts.pqOnly);

    expect(claim.reviewed).toBe(false);
    expect(claim.spendingPostQuantum).toBe(false);
    expect(claim.reason).toMatch(/not verified/);
    expect(claim.facts!.pqScheme).toBe('WOTS-keccak256-w16-n32');

    const reviewed = await readPqAccountFacts(replay, V.accounts.pqOnly, { reviewedCodeHashes: [claim.codeHash!] });

    expect(reviewed.reviewed).toBe(true);
    expect(reviewed.spendingPostQuantum).toBe(true);
  });

  it('a 7702 account stays classical even if its delegate claims post-quantum only', () => {
    const facts: PqAccountFacts = { pqScheme: 'ML-DSA-44', pqKeyCommitment: toHex(new Uint8Array(32)), pqKeyIndex: 0n, classicalAuthorities: [], classicalCosigners: [], upgradeAuthorities: [] };
    const account = '0xe05fcC23807536bEe418f142D19fa0d21BB0cfF7';
    const lying = labelPqAccount(account, '0xef0100' + '11'.repeat(20), facts, { reviewed: true });

    expect(lying.label).toBe('classical');
    expect(lying.spendingPostQuantum).toBe(false);
    expect(labelPqAccount(account, '0x6000', facts, { reviewed: true }).label).toBe('post-quantum-only');
  });

  it('malformed or reverting answers read as not stated', async () => {
    const broken = {
      async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
        if (method === 'eth_getCode') return '0x6000';
        const data = (params[0] as { data: string }).data;

        if (data.startsWith('0x01ffc9a7')) {
          const id = data.slice(10, 18);

          return '0x' + (id === 'ffffffff' ? '0' : '1').padStart(64, '0');
        }

        return '0x' + '00'.repeat(31) + '20'; // offset with no length word
      },
    };

    expect((await readPqAccountFacts(broken, V.accounts.pqOnly)).label).toBe('not-stated');
    expect(fromHex(PQ_ACCOUNT_INTERFACE_ID)).toHaveLength(4);
  });

  describe('EIP-7851 ECDSA-disabled delegation (0xef0101, spec 2531ce09)', () => {
    const account = '0xe05fcC23807536bEe418f142D19fa0d21BB0cfF7';
    const delegate = '11'.repeat(20);
    const pq: PqAccountFacts = { pqScheme: 'ML-DSA-44', pqKeyCommitment: toHex(new Uint8Array(32)), pqKeyIndex: 0n, classicalAuthorities: [], classicalCosigners: [], upgradeAuthorities: [account] };

    it('parses both delegation prefixes and nothing else', () => {
      expect(parseDelegationIndicator('0xef0100' + delegate)).toEqual({ prefix: '0xef0100', delegate: '0x' + delegate });
      expect(parseDelegationIndicator('0xEF0101' + delegate.toUpperCase())).toEqual({ prefix: '0xef0101', delegate: '0x' + delegate });
      for (const bad of ['0x', '0xef0102' + delegate, '0xef0101' + delegate + '00', '0xef0101' + delegate.slice(2), '0x6000', null]) {
        expect(parseDelegationIndicator(bad)).toBeNull();
      }
    });

    it('step 1 does not fire: the label comes from the stated facts, run as the delegate', () => {
      const r = labelPqAccount(account, '0xef0101' + delegate, pq, { reviewed: true, ecrecoverRestricted: true });

      expect(r.ecdsaDisabled).toBe(true);
      expect(r.delegationPrefix).toBe('0xef0101');
      expect(r.delegate?.toLowerCase()).toBe('0x' + delegate);
      expect(r.label).toBe('post-quantum-only');
      expect(r.step).toBe(6);
      expect(r.residualEcrecover).toBe(false);
      expect(r.spendingPostQuantum).toBe(true);
    });

    it('without EIP-8151 the old key still passes ecRecover, so spending is not counted as post-quantum', () => {
      const r = labelPqAccount(account, '0xef0101' + delegate, pq, { reviewed: true });

      expect(r.label).toBe('post-quantum-only');
      expect(r.residualEcrecover).toBe(true);
      expect(r.spendingPostQuantum).toBe(false);
      expect(r.reason).toMatch(/EIP-8151/);
    });

    it('a delegate that still names a classical key or another upgrader is labeled by it', () => {
      expect(labelPqAccount(account, '0xef0101' + delegate, { ...pq, classicalAuthorities: ['0x' + '22'.repeat(20) as `0x${string}`] }).label).toBe('classical');
      expect(labelPqAccount(account, '0xef0101' + delegate, { ...pq, upgradeAuthorities: ['0x' + '33'.repeat(20) as `0x${string}`] }).label).toBe('upgradeable-by-others');
      expect(labelPqAccount(account, '0xef0101' + delegate, null).label).toBe('not-stated');
    });

    it('0xef0100 stays classical at step 1 and reports ECDSA enabled', () => {
      const r = labelPqAccount(account, '0xef0100' + delegate, pq, { reviewed: true, ecrecoverRestricted: true });

      expect(r.label).toBe('classical');
      expect(r.step).toBe(1);
      expect(r.ecdsaDisabled).toBe(false);
      expect(r.delegationPrefix).toBe('0xef0100');
    });
  });
});
