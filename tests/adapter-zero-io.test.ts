import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { fromHex } from '../src/bytes.ts';
import { createWalletAdapter, EXPORT_CONFIRMATIONS, generateStealthAddress, migrateErc5564Keys, MLKEM768_LEGACY_SUITE, restoreWalletAdapter } from '../src/index.ts';
import { legacyAnnounce, LOCAL_OBSERVATION, LOCAL_PIN, logOfAnnounce } from './adapter-fixtures.ts';
import generated from '../conformance/generated.json' with { type: 'json' };
import scopelift from './vectors/erc5564-scheme1-scopelift.json' with { type: 'json' };

/**
 * E-169: deriving, displaying and scanning stealth addresses makes zero outbound calls and zero
 * writes. Every network, storage and clipboard entry point is replaced by a trap that records the
 * call; the whole adapter flow runs under the traps and the record must stay empty.
 */

const calls: string[] = [];

function trap(name: string): (...args: unknown[]) => never {
  return () => {
    calls.push(name);
    throw new Error(`forbidden I/O: ${name}`);
  };
}

function storage(name: string): Storage {
  return {
    length: 0,
    clear: trap(`${name}.clear`),
    getItem: trap(`${name}.getItem`),
    key: trap(`${name}.key`),
    removeItem: trap(`${name}.removeItem`),
    setItem: trap(`${name}.setItem`),
  };
}

beforeEach(() => {
  calls.length = 0;
  vi.stubGlobal('fetch', trap('fetch'));
  vi.stubGlobal('XMLHttpRequest', class {
    constructor() {
      calls.push('XMLHttpRequest');
      throw new Error('forbidden I/O: XMLHttpRequest');
    }
  });
  vi.stubGlobal('WebSocket', class {
    constructor() {
      calls.push('WebSocket');
      throw new Error('forbidden I/O: WebSocket');
    }
  });
  vi.stubGlobal('EventSource', class {
    constructor() {
      calls.push('EventSource');
      throw new Error('forbidden I/O: EventSource');
    }
  });
  vi.stubGlobal('indexedDB', { open: trap('indexedDB.open'), deleteDatabase: trap('indexedDB.deleteDatabase'), databases: trap('indexedDB.databases') });
  vi.stubGlobal('localStorage', storage('localStorage'));
  vi.stubGlobal('sessionStorage', storage('sessionStorage'));
  vi.stubGlobal('caches', { open: trap('caches.open'), match: trap('caches.match'), delete: trap('caches.delete') });
  vi.stubGlobal('navigator', {
    clipboard: { writeText: trap('clipboard.writeText'), write: trap('clipboard.write'), readText: trap('clipboard.readText'), read: trap('clipboard.read') },
    sendBeacon: trap('navigator.sendBeacon'),
    storage: { persist: trap('navigator.storage.persist'), getDirectory: trap('navigator.storage.getDirectory') },
  });
  vi.stubGlobal('document', { cookie: '', set: trap('document.cookie') });

  for (const name of ['writeFileSync', 'appendFileSync', 'mkdirSync', 'openSync', 'createWriteStream', 'writeFile', 'appendFile'] as const) {
    vi.spyOn(fs, name).mockImplementation(trap(`fs.${name}`) as never);
  }

  vi.spyOn(fs.promises, 'writeFile').mockImplementation(trap('fs.promises.writeFile') as never);
  vi.spyOn(http, 'request').mockImplementation(trap('http.request') as never);
  vi.spyOn(https, 'request').mockImplementation(trap('https.request') as never);
  vi.spyOn(net, 'connect').mockImplementation(trap('net.connect') as never);
  vi.spyOn(net, 'createConnection').mockImplementation(trap('net.createConnection') as never);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const SENDER = '0x00000000000000000000000000000000000a11ce';

describe('adapter derivation and display make zero outbound calls and zero writes', () => {
  it('the traps fire when touched (control)', () => {
    expect(() => fetch('http://127.0.0.1:1')).toThrow(/forbidden/);
    expect(() => globalThis.localStorage.setItem('k', 'v')).toThrow(/forbidden/);
    expect(() => fs.writeFileSync('/dev/null', 'x')).toThrow(/forbidden/);
    expect(() => navigator.clipboard.writeText('x')).toThrow(/forbidden/);
    expect(() => new WebSocket('ws://127.0.0.1:1')).toThrow(/forbidden/);
    expect(() => indexedDB.open('db')).toThrow(/forbidden/);
    expect(calls).toEqual(['fetch', 'localStorage.setItem', 'fs.writeFileSync', 'clipboard.writeText', 'WebSocket', 'indexedDB.open']);
  });

  it('ML-KEM-1024: create, verify, display, register, prepare, scan, export, restore, close', () => {
    const recipient = createWalletAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const sender = createWalletAdapter({ master: new Uint8Array(32).fill(5) });

    recipient.metaAddress();
    recipient.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    sender.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    recipient.displayMetaAddress();
    recipient.registerRequest();
    recipient.logFilters({ fromBlock: 0 });

    const logs = generated.paymentsA.map((p) => logOfAnnounce(sender.preparePayment(
      { entries: new Map([[3, recipient.metaAddress()]]) },
      { value: 1n, testing: { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) } },
    ).announce, SENDER));
    const matches = recipient.scan(logs);

    expect(matches).toHaveLength(generated.paymentsA.length);

    for (const match of matches) recipient.export('stealth-key', { confirm: EXPORT_CONFIRMATIONS['stealth-key'], match });

    recipient.export('tracking-key', { confirm: EXPORT_CONFIRMATIONS['tracking-key'] });
    recipient.export('meta-address');
    recipient.status();
    recipient.actions();

    const restored = restoreWalletAdapter(recipient.export('recovery-kit', { confirm: EXPORT_CONFIRMATIONS['recovery-kit'] }));

    restored.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    expect(restored.scan(logs)).toHaveLength(matches.length);
    recipient.close();
    restored.close();

    expect(calls).toEqual([]);
  });

  it('ML-KEM-768 and an ERC-5564 migration: derive, display, scan both schemes, export', () => {
    const v = scopelift.vectors[0]!;
    const input = { spendingKey: fromHex(v.spendingKey), viewingKey: fromHex(v.viewingKey), kemSecret: new Uint8Array(32).fill(9) };
    const migrated = createWalletAdapter({ erc5564: input, descriptor: migrateErc5564Keys(input).descriptor });
    const a768 = createWalletAdapter({ master: new Uint8Array(32).fill(7) }, { kem: 'ML-KEM-768' });

    migrated.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    a768.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    migrated.displayMetaAddress();
    a768.displayMetaAddress();
    migrated.clearLegacyRequest();

    const old = migrated.preparePayment({ entries: new Map([[1, migrated.legacyMetaAddress()!]]) }, { allowClassicalFallback: true });
    const fresh = migrated.preparePayment({ metaAddress: migrated.metaAddress() });
    const legacy768 = generateStealthAddress(a768.metaAddress(), undefined, MLKEM768_LEGACY_SUITE);
    const logs = [logOfAnnounce(old.announce, SENDER), logOfAnnounce(fresh.announce, SENDER), logOfAnnounce(legacyAnnounce(legacy768), SENDER)];
    const found = migrated.scan(logs);
    const found768 = a768.scan(logs);

    expect(found.map((m) => m.schemeId)).toEqual([1, 3]);
    expect(found768).toHaveLength(1);

    for (const match of found) migrated.export('stealth-key', { confirm: EXPORT_CONFIRMATIONS['stealth-key'], match });

    a768.export('stealth-key', { confirm: EXPORT_CONFIRMATIONS['stealth-key'], match: found768[0]! });

    expect(calls).toEqual([]);
  });
});

describe('static check: the adapter import closure has no I/O entry point', () => {
  it('src/adapter.ts and everything it imports name no network, storage or clipboard API and import no node module', () => {
    const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'src');
    const seen = new Set<string>();
    const queue = ['adapter.ts'];

    while (queue.length > 0) {
      const file = queue.pop()!;

      if (seen.has(file)) continue;
      seen.add(file);

      const text = fs.readFileSync(join(root, file), 'utf8');

      for (const [, spec] of text.matchAll(/from '(\.\/[^']+)'/gu)) queue.push(spec!.slice(2));
    }

    expect([...seen].sort()).toContain('erc5564.ts');

    for (const file of seen) {
      const code = fs.readFileSync(join(root, file), 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gmu, '');

      expect(code, file).not.toMatch(/\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|indexedDB|localStorage|sessionStorage|navigator\.|clipboard|document\.cookie|\bcaches\b|from 'node:|require\(|\.request\(/u);
    }
  });
});
