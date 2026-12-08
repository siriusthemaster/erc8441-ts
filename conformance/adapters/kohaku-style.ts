import type { Erc8441Adapter, Hex } from '../adapter.ts';

/**
 * Builds an adapter for any library with the Kohaku stealth package API (Kohaku TypeScript, erc8441-ts,
 * the @ephmoney/stealth-receive /pq entry): generateKeys, generateStealthAddress with TestRandomness,
 * createScanner, scanAnnouncement and computeStealthKey on byte arrays.
 */
export type KohakuStyleApi = {
  generateKeys(seed: Uint8Array): { metaAddress: Uint8Array; masterKey: Uint8Array; trackingKey: Uint8Array };
  generateStealthAddress(meta: Uint8Array, testing: { ephemeralSecretKey: Uint8Array; encapsulationRandomness: Uint8Array }): { stealthAddress: string; ephemeralPubKey: Uint8Array; viewTag: number };
  createScanner(trackingKey: Uint8Array, spendingPublicKey: Uint8Array): unknown;
  scanAnnouncement(scanner: never, a: { stealthAddress: string; ephemeralPubKey: Uint8Array; metadata: Uint8Array }): unknown;
  computeStealthKey(stealthAddress: string, ephemeralPubKey: Uint8Array, viewingKey: Uint8Array, spendingKey: Uint8Array): Uint8Array;
};

const fromHex = (h: string): Uint8Array => {
  const s = h.startsWith('0x') ? h.slice(2) : h;
  if (s.length % 2 !== 0 || /[^0-9a-f]/i.test(s)) throw new Error('bad hex');

  return Uint8Array.from(s.match(/../g) ?? [], (b) => parseInt(b, 16));
};
const toHex = (b: Uint8Array): Hex => `0x${Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')}`;

export function kohakuStyleAdapter(name: string, api: KohakuStyleApi): Erc8441Adapter {
  return {
    name,
    keygen(seed) {
      const k = api.generateKeys(fromHex(seed));

      return { metaAddress: toHex(k.metaAddress), trackingKey: toHex(k.trackingKey), spendingKey: toHex(k.masterKey) };
    },
    send(meta, { esk, m }) {
      const g = api.generateStealthAddress(fromHex(meta), { ephemeralSecretKey: fromHex(esk), encapsulationRandomness: fromHex(m) });

      return { stealthAddress: g.stealthAddress as Hex, ephemeralPubKey: toHex(g.ephemeralPubKey), viewTag: g.viewTag };
    },
    scan(keys, a) {
      const scanner = api.createScanner(fromHex(keys.trackingKey), fromHex(keys.spendingPublicKey));

      return api.scanAnnouncement(scanner as never, { stealthAddress: a.stealthAddress, ephemeralPubKey: fromHex(a.ephemeralPubKey), metadata: fromHex(a.metadata) }) != null;
    },
    stealthKey(keys, a) {
      return toHex(api.computeStealthKey(a.stealthAddress, fromHex(a.ephemeralPubKey), fromHex(keys.trackingKey), fromHex(keys.spendingKey)));
    },
  };
}
