import { describe, expect, it } from 'vitest';

import {
  assemblePointerMetaAddress,
  decodeMetaAddress,
  decodePointerMetaAddress,
  decodePointerResult,
  defineMcElieceSuite,
  digestToCidString,
  encodePointerMetaAddress,
  encodeRegisterKeyPointer,
  encodeRegisterKeys,
  generateRandomKeys,
  generateStealthAddress,
  keyDigest,
  POINTER_META_ADDRESS_LENGTH,
  pointerCid,
  pointerFromMetaAddress,
  resolvePointerMetaAddress,
  SCHEME_3,
  StealthError,
} from '../src/index.ts';
import { bytes, encodeArguments } from '../src/abi.ts';
import { toHex } from '../src/bytes.ts';
import { b } from './vectors.ts';
import { vectors } from './mceliece-vectors.ts';
import { unusedBackend } from './helpers/mceliece-native.ts';

const keys = generateRandomKeys();
const spendingPublicKey = keys.metaAddress.slice(0, 33);
const viewingPublicKey = keys.metaAddress.slice(33, 66);
const ek = keys.metaAddress.slice(66);

describe('ERC-6538 pointer entry encoding', () => {
  it('is spending_pk(33) || viewing_pk_ec(33) || SHA-256(key)(32), 98 bytes', () => {
    const digest = keyDigest(ek);
    const pointer = encodePointerMetaAddress({ spendingPublicKey, viewingPublicKey, keyDigest: digest });

    expect(POINTER_META_ADDRESS_LENGTH).toBe(98);
    expect(pointer).toHaveLength(98);
    expect(pointer.slice(0, 33)).toEqual(spendingPublicKey);
    expect(pointer.slice(33, 66)).toEqual(viewingPublicKey);
    expect(pointer.slice(66)).toEqual(digest);
    expect(decodePointerMetaAddress(pointer)).toEqual({ spendingPublicKey, viewingPublicKey, keyDigest: digest });
  });

  it('pointerFromMetaAddress works for any suite (here schemeId 3, ML-KEM-768)', () => {
    const { pointer, cid, key } = pointerFromMetaAddress(keys.metaAddress, SCHEME_3);

    expect(key).toEqual(ek);
    expect(cid).toBe(digestToCidString(keyDigest(ek)));
    expect(pointerCid(pointer)).toBe(cid);
    expect(pointerCid(decodePointerMetaAddress(pointer))).toBe(cid);
  });

  it('rejects wrong lengths, off-curve points and uncompressed prefixes', () => {
    const { pointer } = pointerFromMetaAddress(keys.metaAddress, SCHEME_3);

    for (const length of [0, 66, 97, 99, 1250]) {
      expect(() => decodePointerMetaAddress(new Uint8Array(length))).toThrow(expect.objectContaining({ code: 'invalid-pointer' }));
    }

    const badPrefix = pointer.slice();
    badPrefix[0] = 0x04;
    expect(() => decodePointerMetaAddress(badPrefix)).toThrow(StealthError);

    const badViewing = pointer.slice();
    badViewing[33] = 0x05;
    expect(() => decodePointerMetaAddress(badViewing)).toThrow(StealthError);

    expect(() => encodePointerMetaAddress({ spendingPublicKey, viewingPublicKey, keyDigest: new Uint8Array(31) })).toThrow(StealthError);
    expect(() => pointerFromMetaAddress(keys.metaAddress.slice(1), SCHEME_3)).toThrow(expect.objectContaining({ code: 'invalid-meta-address' }));
  });

  it('a pointer entry is never accepted as a schemeId 3 meta-address and vice versa', () => {
    const { pointer } = pointerFromMetaAddress(keys.metaAddress, SCHEME_3);

    expect(() => decodeMetaAddress(pointer, SCHEME_3)).toThrow(StealthError);
    expect(() => decodePointerMetaAddress(keys.metaAddress)).toThrow(StealthError);
  });
});

describe('registry calldata', () => {
  it('encodeRegisterKeyPointer is registerKeys(uint256,bytes) with the 98-byte value', () => {
    const { pointer } = pointerFromMetaAddress(keys.metaAddress, SCHEME_3);
    const calldata = encodeRegisterKeyPointer(pointer, 0xfa);

    // Same ABI as the existing helper, which does not validate an unregistered schemeId.
    expect(calldata).toBe(encodeRegisterKeys(pointer, 0xfa));
    // 4 selector + 32 schemeId + 32 offset + 32 length + 128 (98 padded) = 228 bytes
    expect(b(calldata)).toHaveLength(228);
    expect(() => encodeRegisterKeyPointer(pointer.slice(1), 0xfa)).toThrow(StealthError);
    expect(() => encodeRegisterKeyPointer(pointer, -1)).toThrow(StealthError);
  });

  it('decodePointerResult reads the stealthMetaAddressOf return data', () => {
    const { pointer } = pointerFromMetaAddress(keys.metaAddress, SCHEME_3);

    expect(decodePointerResult(toHex(encodeArguments([bytes(pointer)])))).toEqual(decodePointerMetaAddress(pointer));
    expect(decodePointerResult(encodeArguments([bytes(new Uint8Array())]))).toBeNull();
    expect(() => decodePointerResult(encodeArguments([bytes(keys.metaAddress)]))).toThrow(StealthError);
  });

  it('the payment vector calldata decodes to the vector pointer', () => {
    const p = vectors.payment;

    expect(encodeRegisterKeyPointer(b(p.pointer_meta_address), p.scheme_id)).toBe(p.register_calldata);
    expect(b(p.pointer_meta_address)).toHaveLength(98);
    expect(pointerCid(b(p.pointer_meta_address))).toBe(p.key_cid);
  });
});

describe('resolving a pointer from an untrusted block store', () => {
  const { pointer, cid } = pointerFromMetaAddress(keys.metaAddress, SCHEME_3);

  it('fetches by CID, verifies and returns a meta-address the sender accepts', async () => {
    const asked: string[] = [];
    const store = new Map([[cid, ek]]);
    const resolved = await resolvePointerMetaAddress(pointer, (wanted) => {
      asked.push(wanted);
      const block = store.get(wanted);
      if (block === undefined) throw new Error('not pinned');
      return block;
    }, SCHEME_3);

    expect(asked).toEqual([cid]);
    expect(resolved.cid).toBe(cid);
    expect(resolved.metaAddress).toEqual(keys.metaAddress);
    expect(generateStealthAddress(resolved.metaAddress).ephemeralPubKey).toHaveLength(SCHEME_3.ephemeralPubKeyLength);
  });

  it('async fetchers work too', async () => {
    const resolved = await resolvePointerMetaAddress(pointer, async () => ek, SCHEME_3);

    expect(resolved.meta.encapsulationKey).toEqual(ek);
  });

  it('an unpinned key surfaces as key-unavailable', async () => {
    await expect(resolvePointerMetaAddress(pointer, () => {
      throw new Error('not pinned');
    }, SCHEME_3)).rejects.toMatchObject({ code: 'key-unavailable', message: expect.stringContaining('not pinned') });
  });

  it('a substituted, truncated or invalid key is rejected', async () => {
    const other = generateRandomKeys().metaAddress.slice(66);

    await expect(resolvePointerMetaAddress(pointer, () => other, SCHEME_3)).rejects.toMatchObject({ code: 'key-unavailable' });
    await expect(resolvePointerMetaAddress(pointer, () => ek.slice(1), SCHEME_3)).rejects.toMatchObject({ code: 'key-unavailable' });

    // Correct hash but the key fails the FIPS 203 check: the registrant published a bad key.
    const badKey = ek.slice();
    badKey[0] = 0xff;
    badKey[1] = 0xff;
    const badPointer = encodePointerMetaAddress({ spendingPublicKey, viewingPublicKey, keyDigest: keyDigest(badKey) });

    expect(() => assemblePointerMetaAddress(badPointer, badKey, SCHEME_3)).toThrow(expect.objectContaining({ code: 'invalid-encapsulation-key' }));
  });

  it('the mceliece8192128 suite expects a 1,357,824-byte block', async () => {
    const suite = defineMcElieceSuite(0xfa, 'mceliece8192128', unusedBackend);

    await expect(resolvePointerMetaAddress(pointer, () => ek, suite)).rejects.toMatchObject({ code: 'key-unavailable', message: expect.stringContaining('1357824') });
  });
});
