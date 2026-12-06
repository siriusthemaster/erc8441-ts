import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { bytes, decodeBytesAt, encodeArguments } from '../src/abi.ts';
import { bigIntToBytes, bytesToBigInt, fromHex, toHex } from '../src/bytes.ts';
import { addressOfPoint, publicKeyOf, requireCompressedPoint } from '../src/curve.ts';
import {
  ANNOUNCEMENT_TOPIC,
  bindScanner,
  checkCachedMetaAddress,
  createKeyHistory,
  decodeAnnouncementLog,
  decodeMetaAddress,
  decodeStealthMetaAddressResult,
  deriveKeys,
  encodeAnnounce,
  encodeMetaAddress,
  encodeRegisterKeys,
  generateStealthAddress,
  metaAddressHash,
  nativeTransferMetadata,
  scanAnnouncement,
  scanKeyHistory,
  spendKey,
  StealthError,
  type AnnouncementFields,
} from '../src/index.ts';

/**
 * Stale cached meta-address. Unlike a retired suite (tests/retired-suite.test.ts), the recipient
 * stays on schemeId 3 and rotates keys: it registers the next keygen index under the same
 * schemeId. A sender holding the old meta-address in cache would pay keys the recipient's current
 * scanner no longer covers. The registry lookup must flag the cache, and the scan must still find,
 * and flag, a payment that was made from it anyway.
 */

const V = JSON.parse(readFileSync(new URL('./vectors/stale-meta.json', import.meta.url), 'utf8'));
const RECIPIENT = '0x1111111111111111111111111111111111111111';
const SENDER = '0x2222222222222222222222222222222222222222';

/** In-memory ERC-6538 that applies real `registerKeys` calldata and answers `stealthMetaAddressOf` as ABI bytes. */
class FakeRegistry {
  private readonly entries = new Map<string, Uint8Array>();

  apply(registrant: string, calldata: string): void {
    const data = fromHex(calldata).slice(4);

    this.entries.set(`${registrant.toLowerCase()}:${bytesToBigInt(data.slice(0, 32))}`, decodeBytesAt(data, 32));
  }

  stealthMetaAddressOf(registrant: string, schemeId: number): Uint8Array {
    return encodeArguments([bytes(this.entries.get(`${registrant.toLowerCase()}:${schemeId}`) ?? new Uint8Array(0))]);
  }

  /** The raw entry a sender reads fresh, `null` when empty. */
  read(registrant: string): Uint8Array | null {
    const value = decodeBytesAt(this.stealthMetaAddressOf(registrant, 3), 0);

    return value.length === 0 ? null : value;
  }
}

function announcementLog(calldata: string): { topics: string[]; data: string } {
  const data = fromHex(calldata).slice(4);

  return {
    topics: [ANNOUNCEMENT_TOPIC, toHex(data.slice(0, 32)), toHex(data.slice(32, 64)), toHex(bigIntToBytes(BigInt(SENDER), 32))],
    data: toHex(encodeArguments([bytes(decodeBytesAt(data, 64)), bytes(decodeBytesAt(data, 96))])),
  };
}

function payLog(metaAddress: Uint8Array, testing?: Parameters<typeof generateStealthAddress>[1]) {
  const payment = generateStealthAddress(metaAddress, testing);
  const log = announcementLog(
    encodeAnnounce({
      stealthAddress: payment.stealthAddress,
      ephemeralPubKey: payment.ephemeralPubKey,
      metadata: nativeTransferMetadata(payment.viewTag, 10n ** 15n),
    }),
  );

  return { payment, announcement: decodeAnnouncementLog(log)! as AnnouncementFields };
}

describe('stale cached meta-address after a same-scheme key rotation', () => {
  const master = fromHex(V.master);
  const gen0 = deriveKeys(master, 0);
  const gen1 = deriveKeys(master, gen0.keygenIndex + 1);
  const registry = new FakeRegistry();

  // Day 0: register generation 0. A wallet reads and caches it.
  registry.apply(RECIPIENT, encodeRegisterKeys(gen0.metaAddress));
  const cached = decodeStealthMetaAddressResult(registry.stealthMetaAddressOf(RECIPIENT, 3))!;
  const cachedBytes = encodeMetaAddress(cached);

  // Day 1: rotate to generation 1 under the same schemeId 3.
  registry.apply(RECIPIENT, encodeRegisterKeys(gen1.metaAddress));

  const history = createKeyHistory(
    [
      { generation: gen0.keygenIndex, trackingKey: gen0.trackingKey, metaAddress: gen0.metaAddress },
      { generation: gen1.keygenIndex, trackingKey: gen1.trackingKey, metaAddress: gen1.metaAddress },
    ],
    gen1.keygenIndex,
  );

  it('pins both generations (vector)', () => {
    expect(V.generations.map((g: { metaAddressHash: string }) => g.metaAddressHash)).toEqual([
      metaAddressHash(gen0.metaAddress),
      metaAddressHash(gen1.metaAddress),
    ]);
  });

  it('registry lookup: the cache is flagged stale and the fresh entry is returned', () => {
    const status = checkCachedMetaAddress(cachedBytes, registry.read(RECIPIENT));

    expect(status.status).toBe('stale');

    if (status.status === 'stale') {
      expect(status.metaAddress).toEqual(gen1.metaAddress);
      expect(status.cachedHash).toBe(V.generations[0].metaAddressHash);
      expect(status.currentHash).toBe(V.generations[1].metaAddressHash);
    }
  });

  it('registry lookup: current, cleared and malformed entries', () => {
    expect(checkCachedMetaAddress(gen1.metaAddress, registry.read(RECIPIENT)).status).toBe('current');
    expect(checkCachedMetaAddress(cachedBytes, null).status).toBe('cleared');
    expect(checkCachedMetaAddress(cachedBytes, new Uint8Array(0)).status).toBe('cleared');
    expect(checkCachedMetaAddress(cachedBytes, new Uint8Array(1250)).status).toBe('invalid');
    expect(checkCachedMetaAddress(cachedBytes, gen1.metaAddress.slice(0, 66)).status).toBe('invalid');
    expect(() => checkCachedMetaAddress(new Uint8Array(1250), gen1.metaAddress)).toThrow(StealthError);
  });

  it('a fresh-reading sender pays generation 1, never the cache', () => {
    const status = checkCachedMetaAddress(cachedBytes, registry.read(RECIPIENT));
    const target = status.status === 'stale' || status.status === 'current' ? status.metaAddress : cachedBytes;
    const { payment, announcement } = payLog(target);
    const [hit] = scanKeyHistory(history, [announcement]);

    expect(hit?.match.stealthAddress).toBe(payment.stealthAddress);
    expect(hit?.generation).toBe(gen1.keygenIndex);
    expect(hit?.stale).toBe(false);
  });

  it('a payment from the stale cache: the current scanner alone misses it', () => {
    const { announcement } = payLog(cachedBytes);
    const current = bindScanner(gen1.trackingKey, decodeMetaAddress(gen1.metaAddress));

    expect(scanAnnouncement(current, announcement)).toBeNull();
  });

  it('a payment from the stale cache: the key history finds it, flags it and opens it (vector)', () => {
    const { payment, announcement } = payLog(cachedBytes, {
      ephemeralSecretKey: fromHex(V.ephemeralSecretKey),
      encapsulationRandomness: fromHex(V.encapsulationRandomness),
    });

    expect(payment.stealthAddress).toBe(V.stalePayment.stealthAddress);
    expect(payment.viewTag).toBe(V.stalePayment.viewTag);
    expect(metaAddressHash(payment.ephemeralPubKey)).toBe(V.stalePayment.ephemeralPubKeyHash);

    const [hit, ...rest] = scanKeyHistory(history, [announcement, announcement]);

    expect(rest).toHaveLength(0);
    expect(hit?.stale).toBe(true);
    expect(hit?.generation).toBe(V.stalePayment.generation);
    expect(hit?.metaHash).toBe(V.generations[0].metaAddressHash);

    // The old generation's master key opens it, the new one does not.
    const key = spendKey(gen0.masterKey, hit!.match);

    expect(addressOfPoint(requireCompressedPoint(publicKeyOf(key), 'stealth pk'))).toBe(payment.stealthAddress);
    expect(() => spendKey(gen1.masterKey, hit!.match)).toThrow(StealthError);
  });

  it('the fresh payment vector', () => {
    const { payment } = payLog(gen1.metaAddress, {
      ephemeralSecretKey: fromHex(V.ephemeralSecretKey),
      encapsulationRandomness: fromHex(V.encapsulationRandomness),
    });

    expect(payment.stealthAddress).toBe(V.freshPayment.stealthAddress);
    expect(payment.viewTag).toBe(V.freshPayment.viewTag);
  });

  it('mixed batch: stale and fresh payments come back in log order, each flagged', () => {
    const a = payLog(cachedBytes);
    const b = payLog(gen1.metaAddress);
    const foreign = payLog(deriveKeys(new Uint8Array(32).fill(0x33)).metaAddress);
    const hits = scanKeyHistory(history, [a.announcement, foreign.announcement, b.announcement]);

    expect(hits.map((h) => [h.match.stealthAddress, h.stale])).toEqual([
      [a.payment.stealthAddress, true],
      [b.payment.stealthAddress, false],
    ]);
  });

  it('createKeyHistory refuses bad input', () => {
    const g0 = { generation: 0, trackingKey: gen0.trackingKey, metaAddress: gen0.metaAddress };

    expect(() => createKeyHistory([g0, { ...g0 }], 0)).toThrow(StealthError);
    expect(() => createKeyHistory([g0, { ...g0, generation: 1 }], 0)).toThrow(StealthError);
    expect(() => createKeyHistory([g0], 1)).toThrow(StealthError);
    expect(() => createKeyHistory([{ generation: 0, trackingKey: gen1.trackingKey, metaAddress: gen0.metaAddress }], 0)).toThrow(StealthError);
  });
});
