import { afterEach, describe, expect, it } from 'vitest';
import {
  derivePqStealthMetaAddress,
  EPH_PQ_SNAP_MANIFEST,
  VERIFIED_PQ_DEPLOYMENTS,
  verifyDeploymentConfig,
  type VerifiedDeploymentConfig,
} from '../src/index.ts';

const MAINNET_CFG: VerifiedDeploymentConfig = {
  chainId: 1,
  registryAddress: VERIFIED_PQ_DEPLOYMENTS[1]!.registryAddress,
  schemeId: 8441,
  configHash: VERIFIED_PQ_DEPLOYMENTS[1]!.configHash,
};

const SEED = '0x' + '42'.repeat(32);

describe('ERC-8441 PQ stealth account derivation (PR #494 zero-I/O & verified-config gate)', () => {
  const originals = new Map<string, PropertyDescriptor | undefined>();

  function stubGlobal(name: string, value: unknown): void {
    if (!originals.has(name)) {
      originals.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    }
    Object.defineProperty(globalThis, name, {
      value,
      configurable: true,
      writable: true,
    });
  }

  afterEach(() => {
    for (const [name, desc] of originals.entries()) {
      if (desc) {
        Object.defineProperty(globalThis, name, desc);
      } else {
        delete (globalThis as Record<string, unknown>)[name];
      }
    }
    originals.clear();
  });

  it('performs 0 outbound calls and 0 storage/clipboard writes during derivation', () => {
    let calls = 0;
    const trap = (label: string) => () => {
      calls++;
      throw new Error(`Forbidden I/O during derivation: ${label}`);
    };

    stubGlobal('fetch', trap('fetch'));
    stubGlobal('WebSocket', class {
      constructor() {
        calls++;
        throw new Error('Forbidden I/O: WebSocket');
      }
    });
    stubGlobal('localStorage', { getItem: trap('localStorage.getItem'), setItem: trap('localStorage.setItem') });
    stubGlobal('sessionStorage', { getItem: trap('sessionStorage.getItem'), setItem: trap('sessionStorage.setItem') });
    stubGlobal('indexedDB', { open: trap('indexedDB.open') });
    stubGlobal('navigator', { clipboard: { writeText: trap('clipboard.writeText'), readText: trap('clipboard.readText') } });

    const meta = derivePqStealthMetaAddress(SEED, 0, MAINNET_CFG);
    expect(calls).toBe(0);
    expect(meta.uri.startsWith('st:eth:pq8441:')).toBe(true);
    expect(meta.kemReceiveKeyCommitment).toMatch(/^0x[0-9a-f]{64}$/);
    expect(meta.viewTagKey).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it('refuses to display or derive when chainId, registryAddress, or configHash is unverified', () => {
    expect(() =>
      verifyDeploymentConfig({ ...MAINNET_CFG, chainId: 999999 }),
    ).toThrow(/Unverified chainId/);
    expect(() =>
      verifyDeploymentConfig({ ...MAINNET_CFG, registryAddress: '0x000000000000000000000000000000000000dead' }),
    ).toThrow(/Unverified registryAddress/);
    expect(() =>
      verifyDeploymentConfig({ ...MAINNET_CFG, configHash: '0x' + '00'.repeat(32) }),
    ).toThrow(/Unverified deployment configHash/);
  });

  it('is deterministic and domain-separated across accountIndex and chainId', () => {
    const a0 = derivePqStealthMetaAddress(SEED, 0, MAINNET_CFG);
    const a0Again = derivePqStealthMetaAddress(SEED, 0, MAINNET_CFG);
    const a1 = derivePqStealthMetaAddress(SEED, 1, MAINNET_CFG);
    const sepolia = derivePqStealthMetaAddress(SEED, 0, {
      chainId: 11155111,
      registryAddress: VERIFIED_PQ_DEPLOYMENTS[11155111]!.registryAddress,
      schemeId: 8441,
      configHash: VERIFIED_PQ_DEPLOYMENTS[11155111]!.configHash,
    });

    expect(a0).toEqual(a0Again);
    expect(a0.uri).not.toBe(a1.uri);
    expect(a0.uri).not.toBe(sepolia.uri);
  });

  it('rejects short/malformed seeds and negative or non-integer account indices', () => {
    expect(() => derivePqStealthMetaAddress('0x1234', 0, MAINNET_CFG)).toThrow();
    expect(() => derivePqStealthMetaAddress(SEED, -1, MAINNET_CFG)).toThrow();
    expect(() => derivePqStealthMetaAddress(SEED, 1.5, MAINNET_CFG)).toThrow();
  });

  it('states accurate PQ boundary (receive derivation only, transitional ECDSA spending) and snap has no network permission', () => {
    const meta = derivePqStealthMetaAddress(SEED, 0, MAINNET_CFG);
    expect(meta.pqBoundaryNotice).toContain('receive derivation');
    expect(meta.pqBoundaryNotice).toContain('transitional ECDSA');
    expect(meta.pqBoundaryNotice.toLowerCase()).not.toContain('spending is post-quantum');
    expect('endowment:network-access' in EPH_PQ_SNAP_MANIFEST.initialPermissions).toBe(false);
  });
});
