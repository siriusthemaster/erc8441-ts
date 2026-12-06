import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import { decodeMetaAddress } from '../src/meta.ts';
import { generateKeys } from '../src/keys.ts';
import { createScanner, scanAnnouncement } from '../src/scanner.ts';
import { generateStealthAddress } from '../src/sender.ts';
import { deriveStealthKey } from '../src/stealth.ts';

/**
 * Shared ERC-8441 scheme 3 vectors (vectors/shared, v1). The same file is run by the ERC author's
 * Rust reference (diff/rust-ref) and by Tacit's stealth-pq.js (diff/tacit); see diff/RESULTS.md.
 */
const PATH = 'vectors/shared/erc8441-scheme3-shared-v1.json';
const v = JSON.parse(readFileSync(PATH, 'utf8'));
const lower = (s: string) => s.toLowerCase();

describe('shared vectors v1', () => {
  it('has the documented shape', () => {
    expect(v.payments).toHaveLength(64);
    expect(v.scan).toHaveLength(68);
    expect(v.keygenReject).toHaveLength(6);
    expect(v.metaReject).toHaveLength(5);
    expect(v.encapsulateReject).toHaveLength(1);
  });

  it('regenerates byte for byte from the published labels', () => {
    const out = execFileSync('node', ['diff/gen-shared-vectors.ts'], { maxBuffer: 1 << 24 }).toString();
    expect(out).toBe(readFileSync(PATH, 'utf8'));
  }, 60_000);

  it.each(v.payments.map((p: Record<string, string>) => [p.id, p]))('%s: keygen, send, scan, spend key', (_id, p) => {
    const keys = generateKeys(fromHex(p.keygenSeed));
    expect(toHex(keys.metaAddress)).toBe(p.metaAddress);
    expect(toHex(keys.trackingKey)).toBe(p.trackingKey);
    const ann = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) });
    expect(lower(ann.stealthAddress)).toBe(lower(p.stealthAddress));
    expect(toHex(ann.ephemeralPubKey)).toBe(p.ephemeralPubKey);
    expect(ann.viewTag).toBe(Number(p.viewTag));
    const meta = decodeMetaAddress(keys.metaAddress);
    const m = scanAnnouncement(createScanner(keys.trackingKey, meta.spendingPublicKey), {
      stealthAddress: p.stealthAddress, ephemeralPubKey: fromHex(p.ephemeralPubKey), metadata: Uint8Array.of(Number(p.viewTag)),
    });
    expect(m).not.toBeNull();
    expect(toHex(m!.sharedSecret)).toBe(p.ss);
    expect(toHex(deriveStealthKey(keys.masterKey, m!.sharedSecret)!)).toBe(p.stealthKey);
  });

  it('scan cases: every skip is a skip (no throw), token metadata still matches', () => {
    const byId = Object.fromEntries(v.payments.map((p: Record<string, string>) => [p.id, p]));
    for (const c of v.scan) {
      const p = byId[c.payment];
      const keys = generateKeys(fromHex(p.keygenSeed));
      const sc = createScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress).spendingPublicKey);
      const got = scanAnnouncement(sc, { stealthAddress: c.stealthAddress, ephemeralPubKey: fromHex(c.ephemeralPubKey), metadata: fromHex(c.metadata) });
      expect(got === null ? 'skip' : 'match', c.id).toBe(c.expect);
    }
  });

  it('keygen rejects', () => {
    for (const c of v.keygenReject) expect(() => generateKeys(fromHex(c.keygenSeed)), c.id).toThrow();
  });

  it('meta-address rejects', () => {
    for (const c of v.metaReject) expect(() => decodeMetaAddress(fromHex(c.metaAddress)), c.id).toThrow();
  });

  it('an ek failing the FIPS 203 input check cannot be paid (erc8441-ts already rejects it at parse)', () => {
    for (const c of v.encapsulateReject) {
      expect(() => decodeMetaAddress(fromHex(c.metaAddress)), c.id).toThrow();
      expect(() => generateStealthAddress(fromHex(c.metaAddress), { ephemeralSecretKey: fromHex(c.esk), encapsulationRandomness: fromHex(c.m) })).toThrow();
    }
  });
});
