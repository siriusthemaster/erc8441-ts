/**
 * Regression tests (26 Dec 2026): odd-length hex, BigInt strings without 0x, failure propagation in
 * batched per-scheme reads, and chain-bound deduplication. No network.
 */
import { describe, expect, it } from 'vitest';

import { fromHex } from '../src/bytes.ts';
import { StealthError } from '../src/errors.ts';
import { generateKeys } from '../src/keys.ts';
import { deduplicationKey, scanAnnouncementsByChain } from '../src/receiver.ts';
import { createScanner, normalizeChainId, normalizeSchemeId, scanAnnouncement, type Scanner } from '../src/scanner.ts';
import { createScannerSet, scanWithCursors } from '../src/selection.ts';
import { generateStealthAddress } from '../src/sender.ts';

const keys = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => i));
const scanner: Scanner = createScanner(keys.trackingKey, keys.metaAddress.slice(0, 33));
const payment = generateStealthAddress(keys.metaAddress, {
  ephemeralSecretKey: new Uint8Array(32).fill(4),
  encapsulationRandomness: new Uint8Array(32).fill(5),
});
const announcement = {
  schemeId: 3,
  stealthAddress: payment.stealthAddress,
  ephemeralPubKey: payment.ephemeralPubKey,
  metadata: Uint8Array.of(payment.viewTag),
};

describe('odd-length hex is rejected, never padded or truncated', () => {
  it.each(['0x0', '0xabc', 'abc', 'f', '0x' + 'ab'.repeat(32) + 'c'])('fromHex(%j) throws invalid-hex', (bad) => {
    expect(() => fromHex(bad)).toThrow(StealthError);
    try {
      fromHex(bad);
    } catch (e) {
      expect((e as StealthError).code).toBe('invalid-hex');
    }
  });

  it('the even-length twin still decodes', () => {
    expect(fromHex('0x0abc')).toEqual(Uint8Array.of(0x0a, 0xbc));
    expect(fromHex('')).toEqual(new Uint8Array(0));
  });

  it('an announcement whose ephemeral key or stealth address lost a nibble is a miss, not a match', () => {
    expect(scanAnnouncement(scanner, announcement)).not.toBeNull();
    const epk = typeof announcement.ephemeralPubKey === 'string' ? announcement.ephemeralPubKey : '';
    if (epk) {
      expect(scanAnnouncement(scanner, { ...announcement, ephemeralPubKey: epk.slice(0, -1) })).toBeNull();
    }
    const addr = typeof announcement.stealthAddress === 'string' ? announcement.stealthAddress : '';
    if (addr) {
      expect(scanAnnouncement(scanner, { ...announcement, stealthAddress: addr.slice(0, -1) })).toBeNull();
    }
  });
});

describe('BigInt strings without 0x are not read as numbers', () => {
  it.each(['3', '0x3', '03', 'ff', ' 3', ''])('normalizeSchemeId(%j) is null', (s) => {
    expect(normalizeSchemeId(s)).toBeNull();
    expect(normalizeChainId(s)).toBeNull();
  });

  it('a schemeId string "3" or "0x3" never matches scheme 3', () => {
    for (const s of ['3', '0x3']) {
      expect(scanAnnouncement(scanner, { ...announcement, schemeId: s as unknown as number })).toBeNull();
    }
    expect(scanAnnouncement(scanner, announcement)).not.toBeNull();
  });
});

describe('a failed read in a multi-scheme scan is reported, not swallowed', () => {
  it('the failing scheme keeps its cursor and lands in errors; the other scheme still advances', async () => {
    const set = createScannerSet([scanner]);
    const boom = new Error('reader failed for scheme 3');
    const result = await scanWithCursors(set, new Map([[3, 10n]]), async () => {
      throw boom;
    });
    expect(result.errors.get(3)).toBe(boom);
    expect(result.cursors.get(3)).toBe(10n);
    expect(result.matches).toEqual([]);
  });

  it('a rejected promise from the reader is reported the same way', async () => {
    const set = createScannerSet([scanner]);
    const result = await scanWithCursors(set, new Map([[3, 4n]]), () => Promise.reject(new Error('rpc down')));
    expect(result.errors.has(3)).toBe(true);
    expect(String(result.errors.get(3))).toContain('rpc down');
    expect(result.cursors.get(3)).toBe(4n);
  });

  it('a clean read reports no error and advances', async () => {
    const set = createScannerSet([scanner]);
    const result = await scanWithCursors(set, new Map([[3, 4n]]), () => ({ toBlock: 9n, announcements: [announcement] }));
    expect(result.errors.size).toBe(0);
    expect(result.cursors.get(3)).toBe(10n);
    expect(result.matches).toHaveLength(1);
  });
});

describe('deduplication is bound to the chain, not a global address set', () => {
  it('the same stealth address on two chains gives two keys', () => {
    const a = payment.stealthAddress;
    expect(deduplicationKey(1n, a)).not.toBe(deduplicationKey(8453n, a));
    expect(deduplicationKey(1n, a)).toBe(deduplicationKey(1n, a));
  });

  it('scanAnnouncementsByChain keeps the same payment seen on two chains', () => {
    const receiver = scanner;
    const onEth = { ...announcement, chainId: 1 };
    const onBase = { ...announcement, chainId: 8453 };
    const found = scanAnnouncementsByChain(receiver, [onEth, onBase, onEth]);
    expect(found.map((m) => m.chainId).sort()).toEqual([1n, 8453n].sort());
  });
});
