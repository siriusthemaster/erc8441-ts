import { fromHex, toHex } from '../../src/bytes.ts';
import { computeStealthKey, createScanner, generateKeys, generateStealthAddress, scanAnnouncement } from '../../src/index.ts';
import type { Erc8441Adapter, Hex } from '../adapter.ts';

/** This package, wrapped for the conformance suite. Also the template for wrapping another TypeScript implementation. */
export const adapter: Erc8441Adapter = {
  name: 'erc8441-ts',
  keygen(seed) {
    const k = generateKeys(fromHex(seed));

    return { metaAddress: toHex(k.metaAddress), trackingKey: toHex(k.trackingKey), spendingKey: toHex(k.masterKey) };
  },
  send(metaAddress, { esk, m }) {
    const g = generateStealthAddress(fromHex(metaAddress), { ephemeralSecretKey: fromHex(esk), encapsulationRandomness: fromHex(m) });

    return { stealthAddress: g.stealthAddress as Hex, ephemeralPubKey: toHex(g.ephemeralPubKey), viewTag: g.viewTag };
  },
  scan(keys, a) {
    const scanner = createScanner(fromHex(keys.trackingKey), fromHex(keys.spendingPublicKey));

    return scanAnnouncement(scanner, { stealthAddress: a.stealthAddress, ephemeralPubKey: fromHex(a.ephemeralPubKey), metadata: fromHex(a.metadata) }) !== null;
  },
  stealthKey(keys, a) {
    return toHex(computeStealthKey(a.stealthAddress, fromHex(a.ephemeralPubKey), fromHex(keys.trackingKey), fromHex(keys.spendingKey)));
  },
};

export default adapter;

