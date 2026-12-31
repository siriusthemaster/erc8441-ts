import { readdirSync, readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';

import { encodeAnnounceFor, generateStealthAddress, SCHEME_3 } from '../src/index.ts';
import {
  createAmbireAdapter,
  createBitcoinComAdapter,
  createKeystoneAdapter,
  createKohakuAdapter,
  createStealthWalletAdapter,
  type StealthWalletAdapter,
} from '../src/wallet-kit/index.ts';

const MASTER = new Uint8Array(32).fill(7);

function host(master: Uint8Array = MASTER) {
  const saved: number[] = [];

  return {
    saved,
    masterSecret: () => master.slice(),
    loadKeygenIndex: () => 0,
    saveKeygenIndex: (index: number) => void saved.push(index),
  };
}

const FACTORIES: Array<[string, (h: ReturnType<typeof host>) => StealthWalletAdapter]> = [
  ['bitcoin-com', createBitcoinComAdapter],
  ['keystone', createKeystoneAdapter],
  ['ambire', createAmbireAdapter],
  ['kohaku', createKohakuAdapter],
];

describe('wallet adapter kit: zero outbound calls and zero writes (z0r0z/tacit PR 494 rule)', () => {
  const originals = new Map<string, PropertyDescriptor | undefined>();
  let calls = 0;

  function trap(name: string, value: unknown): void {
    if (!originals.has(name)) {
      originals.set(name, Object.getOwnPropertyDescriptor(globalThis, name));
    }

    Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  }

  function forbid(label: string): () => never {
    return () => {
      calls++;
      throw new Error(`Forbidden I/O: ${label}`);
    };
  }

  function installTraps(): void {
    calls = 0;
    trap('fetch', forbid('fetch'));
    trap('WebSocket', class { constructor() { forbid('WebSocket')(); } });
    trap('XMLHttpRequest', class { constructor() { forbid('XMLHttpRequest')(); } });
    trap('EventSource', class { constructor() { forbid('EventSource')(); } });
    trap('localStorage', { getItem: forbid('localStorage.getItem'), setItem: forbid('localStorage.setItem'), removeItem: forbid('localStorage.removeItem') });
    trap('sessionStorage', { getItem: forbid('sessionStorage.getItem'), setItem: forbid('sessionStorage.setItem'), removeItem: forbid('sessionStorage.removeItem') });
    trap('indexedDB', { open: forbid('indexedDB.open') });
    trap('navigator', { sendBeacon: forbid('sendBeacon'), clipboard: { writeText: forbid('clipboard.writeText'), readText: forbid('clipboard.readText') } });
  }

  afterEach(() => {
    for (const [name, descriptor] of originals) {
      if (descriptor) {
        Object.defineProperty(globalThis, name, descriptor);
      } else {
        delete (globalThis as Record<string, unknown>)[name];
      }
    }

    originals.clear();
  });

  it.each(FACTORIES)('%s: meta-address and receive address derivation make 0 calls and 0 writes', (_id, make) => {
    installTraps();

    const adapter = make(host());

    adapter.deriveKeys(MASTER);

    const exported = adapter.exportMetaAddress();
    const display = adapter.receiveAddressDisplay();

    expect(calls).toBe(0);
    expect(exported.bytes.length).toBe(SCHEME_3.metaAddressLength);
    expect(display.uri).toBe(exported.uri);
    expect(display.uri.startsWith('st:eth:0x')).toBe(true);
    expect(display.fingerprint).toMatch(/^[0-9a-f]{4} [0-9a-f]{4}$/);
    expect(display.short.length).toBeLessThan(40);
    adapter.close();
  });

  it('source files of the kit import no network, fs, storage or clipboard module', () => {
    const dir = new URL('../src/wallet-kit/', import.meta.url);
    const banned = /node:(fs|net|http|https|dgram|child_process|tls)|fetch\(|WebSocket|XMLHttpRequest|localStorage|sessionStorage|indexedDB|clipboard/;

    for (const file of readdirSync(dir)) {
      expect(readFileSync(new URL(file, dir), 'utf8'), file).not.toMatch(banned);
    }
  });
});

describe('wallet adapter kit behaviour', () => {
  it('every skeleton derives the same meta-address as the shared core for one master', () => {
    const core = createStealthWalletAdapter({ id: 'core', displayName: 'core', chain: 'eth' });

    core.deriveKeys(MASTER);

    const expected = core.exportMetaAddress().hex;

    for (const [, make] of FACTORIES) {
      const adapter = make(host());

      adapter.deriveKeys();
      expect(adapter.exportMetaAddress().hex).toBe(expected);
      adapter.close();
    }

    core.close();
  });

  it('scans an announcement and returns a spend key for the matching stealth address', () => {
    const adapter = createKeystoneAdapter(host());

    adapter.deriveKeys();

    const generated = generateStealthAddress(adapter.exportMetaAddress().bytes);
    const call = encodeAnnounceFor(generated);
    const matches = adapter.scanAnnouncements([
      { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: new Uint8Array([generated.viewTag]) },
      { stealthAddress: '0x' + '11'.repeat(20), ephemeralPubKey: generated.ephemeralPubKey, metadata: new Uint8Array([generated.viewTag]) },
    ]);

    expect(call).toBeDefined();
    expect(matches).toHaveLength(1);
    expect(matches[0]!.stealthAddress.toLowerCase()).toBe(generated.stealthAddress.toLowerCase());
    expect(adapter.spendKeyFor(matches[0]!)).toHaveLength(32);
    adapter.close();
  });

  it('persists the keygen index only inside deriveKeys', () => {
    const h = host();
    const adapter = createAmbireAdapter(h);

    adapter.deriveKeys();
    adapter.exportMetaAddress();
    adapter.receiveAddressDisplay();
    expect(h.saved).toEqual([0]);
    adapter.close();
  });

  it('throws before deriveKeys and after close', () => {
    const adapter = createKohakuAdapter(host());

    expect(() => adapter.exportMetaAddress()).toThrow(/deriveKeys/);
    adapter.deriveKeys();
    adapter.close();
    expect(() => adapter.receiveAddressDisplay()).toThrow();
  });
});
