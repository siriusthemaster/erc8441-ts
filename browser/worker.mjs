// Test harness only. All seeds/randomness below come from public test vectors or
// the browser CSPRNG; this is not an application wallet or a general worker API.
import {
  bindScanner, computeStealthKey, decodeMetaAddress, generateKeys,
  generateRandomKeys, generateStealthAddress, scanAnnouncement,
} from './sdk.js';

const fromHex = (hex) => Uint8Array.from(hex.slice(2).match(/../g) ?? [], (h) => parseInt(h, 16));
const toHex = (bytes) => `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;

globalThis.onmessage = ({ data: { operation, payload } }) => {
  try {
    const keys = operation === 'random' ? generateRandomKeys() : generateKeys(payload.seed);
    const scanner = bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress));
    if (operation === 'transfer') {
      globalThis.postMessage({ ok: true, result: { metaAddress: keys.metaAddress, seedLength: payload.seed.length } }, [keys.metaAddress.buffer]);
      return;
    }
    let result;
    if (operation === 'vector') {
      const v = payload.vector;
      const generated = generateStealthAddress(keys.metaAddress, {
        ephemeralSecretKey: fromHex(v.esk), encapsulationRandomness: fromHex(v.m),
      });
      const match = scanAnnouncement(scanner, {
        stealthAddress: v.stealthAddress, ephemeralPubKey: fromHex(v.ephemeralPubKey), metadata: Uint8Array.of(v.viewTag),
      });
      result = {
        metaAddress: toHex(keys.metaAddress), stealthAddress: generated.stealthAddress,
        ephemeralPubKey: toHex(generated.ephemeralPubKey), viewTag: generated.viewTag,
        scannedAddress: match?.stealthAddress,
        trackingKeyMatches: toHex(keys.trackingKey) === v.trackingKey,
        spendingKeyMatches: toHex(keys.masterKey) === v.spendingKey,
        stealthKeyMatches: toHex(computeStealthKey(v.stealthAddress, fromHex(v.ephemeralPubKey), keys.trackingKey, keys.masterKey)) === v.stealthKey,
      };
    } else if (operation === 'malformed') {
      const v = payload.vector;
      const good = { stealthAddress: v.stealthAddress, ephemeralPubKey: fromHex(v.ephemeralPubKey), metadata: Uint8Array.of(v.viewTag), schemeId: 3n };
      const invalidPoint = good.ephemeralPubKey.slice(); invalidPoint[0] = 0;
      const badCiphertext = good.ephemeralPubKey.slice(); badCiphertext[100] ^= 1;
      const variants = [
        { ...good, ephemeralPubKey: good.ephemeralPubKey.slice(1) },
        { ...good, ephemeralPubKey: new Uint8Array(good.ephemeralPubKey.length + 1) },
        { ...good, ephemeralPubKey: invalidPoint },
        { ...good, ephemeralPubKey: badCiphertext },
        { ...good, metadata: new Uint8Array() },
        { ...good, metadata: Uint8Array.of(v.viewTag ^ 1) },
        { ...good, stealthAddress: '0x' + '00'.repeat(20) },
        { ...good, schemeId: 1n },
        { ...good, schemeId: NaN },
      ];
      result = { skipped: variants.map((a) => scanAnnouncement(scanner, a) === null), goodStillMatches: scanAnnouncement(scanner, good)?.stealthAddress === v.stealthAddress };
    } else if (operation === 'errors') {
      const other = generateKeys(fromHex(payload.otherSeed));
      const checks = [
        () => generateKeys(new Uint8Array(127)),
        () => generateKeys(new Uint8Array(129)),
        () => decodeMetaAddress(new Uint8Array(keys.metaAddress.length - 1)),
        () => bindScanner(keys.trackingKey.slice(1), decodeMetaAddress(keys.metaAddress)),
        () => bindScanner(other.trackingKey, decodeMetaAddress(keys.metaAddress)),
      ];
      result = { errors: checks.map((check) => {
        try { check(); return null; } catch (error) { return { name: error.name, code: error.code }; }
      }) };
    } else if (operation === 'random') {
      const other = generateRandomKeys();
      const payment = generateStealthAddress(keys.metaAddress);
      const match = scanAnnouncement(scanner, { ...payment, metadata: Uint8Array.of(payment.viewTag) });
      result = { secureContext: globalThis.isSecureContext, csprng: typeof globalThis.crypto?.getRandomValues === 'function', seedLength: keys.seed.length,
        metaLength: keys.metaAddress.length, distinct: toHex(keys.metaAddress) !== toHex(other.metaAddress), matched: match?.stealthAddress === payment.stealthAddress };
    } else {
      throw new Error('unknown test operation');
    }
    globalThis.postMessage({ ok: true, result });
  } catch (error) {
    // Do not return inputs, secrets, or stack traces to the page/test reporter.
    globalThis.postMessage({ ok: false, error: { name: error.name, code: error.code ?? 'unexpected-error' } });
  }
};
