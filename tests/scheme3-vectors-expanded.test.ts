/**
 * Expanded scheme 3 vector checks (A-441), all derived from vectors/scheme3-v1.json:
 * byte-for-byte parity of every field, view-tag fast-skip, cross-chain domain separation
 * and a malformed-input negative matrix. Author: Sirius (@siriusthemaster).
 *
 * Scheme 3 derivation has no SLH-DSA step (SLH-DSA-SHA2-128s only appears on the spend side,
 * covered in tests/verifier-pin.test.ts), so nothing SLH-DSA specific is added here.
 */
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import {
  createScanner,
  generateKeys,
  generateStealthAddress,
  scanAnnouncement,
  scanAnnouncements,
  scanAnnouncementsByChain,
  SCHEME_3,
  viewTag,
} from '../src/index.ts';

type Recipient = { seed: string; metaAddress: string; trackingKey: string; spendingKey: string };
type Payment = { esk: string; m: string; stealthAddress: string; ephemeralPubKey: string; viewTag: number };
type V1 = {
  recipients: { A: Recipient; B: Recipient };
  paymentsA: Payment[];
  paymentB: Payment;
  extra: { recipients: Record<string, Recipient>; payments: Record<string, Payment> };
};

const v1 = JSON.parse(readFileSync(new URL('../vectors/scheme3-v1.json', import.meta.url), 'utf8')) as V1;

const all: { id: string; r: Recipient; p: Payment }[] = [
  ...v1.paymentsA.map((p, i) => ({ id: `A/${i}`, r: v1.recipients.A, p })),
  { id: 'B/0', r: v1.recipients.B, p: v1.paymentB },
  ...Object.entries(v1.extra.payments).map(([k, p]) => ({ id: k, r: v1.extra.recipients[k]!, p })),
];

const scannerOf = (r: Recipient) => createScanner(fromHex(r.trackingKey), spkOf(r));

function spkOf(r: Recipient): Uint8Array {
  // spending public key is the first 33 bytes of the meta-address
  return fromHex(r.metaAddress).slice(0, 33);
}

const announcement = (p: Payment, extra: Record<string, unknown> = {}) => ({
  stealthAddress: p.stealthAddress,
  ephemeralPubKey: fromHex(p.ephemeralPubKey),
  metadata: Uint8Array.of(p.viewTag),
  ...extra,
});

describe('scheme3-v1.json byte-for-byte parity', () => {
  it.each(all.map((x) => [x.id, x] as const))('%s regenerates every field', (_id, { r, p }) => {
    const keys = generateKeys(fromHex(r.seed));
    expect(toHex(keys.metaAddress)).toBe(r.metaAddress);
    expect(toHex(keys.trackingKey)).toBe(r.trackingKey);
    expect(toHex(keys.masterKey)).toBe(r.spendingKey);

    const g = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) });
    expect(g.stealthAddress).toBe(p.stealthAddress);
    expect(toHex(g.ephemeralPubKey)).toBe(p.ephemeralPubKey);
    expect(g.viewTag).toBe(p.viewTag);
    expect(fromHex(p.ephemeralPubKey)).toHaveLength(SCHEME_3.ephemeralPubKeyLength);
  });

  it('every payment scans to its own address and no other recipient matches it', () => {
    for (const { id, r, p } of all) {
      const match = scanAnnouncement(scannerOf(r), announcement(p));
      expect(match?.stealthAddress, id).toBe(p.stealthAddress);
    }

    const scannerB = scannerOf(v1.recipients.B);
    for (const p of v1.paymentsA) expect(scanAnnouncement(scannerB, announcement(p))).toBeNull();
  });
});

describe('view-tag fast-skip', () => {
  it('the tag is the first SHA-256 byte of the shared secret and matches the vector', () => {
    for (const { id, r, p } of all) {
      const match = scanAnnouncement(scannerOf(r), announcement(p))!;
      expect(viewTag(match.sharedSecret), id).toBe(p.viewTag);
    }
  });

  it('all 255 wrong tags skip, only the right tag matches', () => {
    const scanner = scannerOf(v1.recipients.A);
    const p = v1.paymentsA[0]!;
    let hits = 0;

    for (let t = 0; t < 256; t += 1) {
      const m = scanAnnouncement(scanner, { ...announcement(p), metadata: Uint8Array.of(t) });
      if (m !== null) hits += 1;
      expect(m === null, `tag ${t}`).toBe(t !== p.viewTag);
    }

    expect(hits).toBe(1);
  });

  it('bytes after the view tag never change the outcome', () => {
    const scanner = scannerOf(v1.recipients.A);
    const p = v1.paymentsA[1]!;
    const withTail = scanAnnouncement(scanner, { ...announcement(p), metadata: Uint8Array.of(p.viewTag, 0xff, 0x00, 0xaa) });
    expect(withTail?.stealthAddress).toBe(p.stealthAddress);
  });
});

describe('cross-chain domain separation', () => {
  const scanner = scannerOf(v1.recipients.A);
  const p = v1.paymentsA[0]!;

  it('the same announcement on two chains is two matches with the same address and secret', () => {
    const out = scanAnnouncementsByChain(scanner, [announcement(p, { chainId: 1 }), announcement(p, { chainId: 10 })]);
    expect(out.map((m) => m.chainId)).toEqual([1n, 10n]);
    expect(new Set(out.map((m) => m.stealthAddress)).size).toBe(1);
    expect(toHex(out[0]!.sharedSecret)).toBe(toHex(out[1]!.sharedSecret));
  });

  it('a replay on the same chain collapses; number and bigint chain ids are the same chain', () => {
    const out = scanAnnouncementsByChain(scanner, [announcement(p, { chainId: 1 }), announcement(p, { chainId: 1n }), announcement(p, { chainId: 1 })]);
    expect(out).toHaveLength(1);
  });

  it('without chainId, scanAnnouncements dedups by address alone; with chainId it keeps both chains', () => {
    expect(scanAnnouncements(scanner, [announcement(p), announcement(p)])).toHaveLength(1);
    expect(scanAnnouncements(scanner, [announcement(p, { chainId: 1 }), announcement(p, { chainId: 2 })])).toHaveLength(2);
  });

  it('announcements without a chainId are dropped by the by-chain scan', () => {
    expect(scanAnnouncementsByChain(scanner, [announcement(p)])).toHaveLength(0);
  });
});

describe('malformed-input negative matrix', () => {
  const scanner = scannerOf(v1.recipients.A);
  const p = v1.paymentsA[2]!;
  const good = announcement(p);
  const epk = fromHex(p.ephemeralPubKey);
  const flip = (b: Uint8Array, i: number) => { const c = b.slice(); c[i] = c[i]! ^ 1; return c; };

  it('the unmodified announcement matches', () => {
    expect(scanAnnouncement(scanner, good)).not.toBeNull();
  });

  const cases: [string, Record<string, unknown>][] = [
    ['empty metadata', { metadata: new Uint8Array(0) }],
    ['epk too short', { ephemeralPubKey: epk.slice(0, epk.length - 1) }],
    ['epk too long', { ephemeralPubKey: Uint8Array.of(...epk, 0) }],
    ['epk empty', { ephemeralPubKey: new Uint8Array(0) }],
    ['epk prefix byte 0x04', { ephemeralPubKey: Uint8Array.of(4, ...epk.slice(1)) }],
    ['epk prefix byte 0x00', { ephemeralPubKey: Uint8Array.of(0, ...epk.slice(1)) }],
    ['epk x set to 2^256-1 (off curve or out of field)', { ephemeralPubKey: Uint8Array.of(epk[0]!, ...new Uint8Array(32).fill(0xff), ...epk.slice(33)) }],
    ['ciphertext bit flipped (implicit rejection gives another secret)', { ephemeralPubKey: flip(epk, 100) }],
    ['ec point bit flipped in x', { ephemeralPubKey: flip(epk, 5) }],
    ['stealth address 19 bytes', { stealthAddress: p.stealthAddress.slice(0, -2) }],
    ['stealth address 21 bytes', { stealthAddress: `${p.stealthAddress}00` }],
    ['stealth address not hex', { stealthAddress: '0xzz' + p.stealthAddress.slice(4) }],
    ['stealth address off by one bit', { stealthAddress: `0x${toHex(flip(fromHex(p.stealthAddress), 19)).slice(2)}` }],
    ['schemeId 1', { schemeId: 1 }],
    ['schemeId 0', { schemeId: 0 }],
    ['schemeId NaN', { schemeId: Number.NaN }],
    ['schemeId negative', { schemeId: -3 }],
    ['schemeId 2^256', { schemeId: 1n << 256n }],
    ['chainId NaN', { chainId: Number.NaN }],
    ['chainId Infinity', { chainId: Number.POSITIVE_INFINITY }],
    ['chainId fraction', { chainId: 1.5 }],
    ['chainId negative', { chainId: -1 }],
    ['chainId 2^256', { chainId: 1n << 256n }],
    ['chainId unsafe integer', { chainId: 2 ** 53 }],
  ];

  it.each(cases)('skips: %s', (_name, patch) => {
    expect(scanAnnouncement(scanner, { ...good, ...patch })).toBeNull();
  });

  it('accepts the boundary values schemeId 3 and chainId 2^256-1', () => {
    expect(scanAnnouncement(scanner, { ...good, schemeId: 3 })).not.toBeNull();
    expect(scanAnnouncement(scanner, { ...good, chainId: (1n << 256n) - 1n })?.chainId).toBe((1n << 256n) - 1n);
  });

  it('createScanner throws on a short tracking key and on a bad spending key', () => {
    const r = v1.recipients.A;
    expect(() => createScanner(fromHex(r.trackingKey).slice(1), spkOf(r))).toThrow();
    expect(() => createScanner(fromHex(r.trackingKey), new Uint8Array(33))).toThrow();
    expect(() => createScanner(fromHex(r.trackingKey), spkOf(r).slice(1))).toThrow();
  });
});
