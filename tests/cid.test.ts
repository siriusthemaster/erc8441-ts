import { describe, expect, it } from 'vitest';

import {
  cidStringToDigest,
  cidToDigest,
  digestToCid,
  digestToCidString,
  keyCid,
  keyDigest,
  MAX_SINGLE_BLOCK_BYTES,
  RAW_SHA256_CID_LENGTH,
  StealthError,
  verifyKeyBlock,
} from '../src/index.ts';
import { toHex, utf8ToBytes } from '../src/bytes.ts';
import { b } from './vectors.ts';
import { vectors } from './mceliece-vectors.ts';

describe('SHA-256 <-> raw CIDv1 (known answers from multiformats)', () => {
  it.each(vectors.cid_known_answers)('"$input_utf8"', (row) => {
    const digest = keyDigest(utf8ToBytes(row.input_utf8));

    expect(toHex(digest)).toBe(row.sha256);
    expect(toHex(digestToCid(digest))).toBe(row.cid_bytes);
    expect(digestToCidString(digest)).toBe(row.cid);
    expect(keyCid(utf8ToBytes(row.input_utf8))).toBe(row.cid);
    expect(toHex(cidStringToDigest(row.cid))).toBe(row.sha256);
    expect(toHex(cidToDigest(b(row.cid_bytes)))).toBe(row.sha256);
  });

  it('every KEM vector: the CID is a pure function of the registered digest', () => {
    for (const row of Object.values(vectors.kem)) {
      expect(digestToCidString(b(row.pk_sha256))).toBe(row.pk_cid);
      expect(toHex(cidStringToDigest(row.pk_cid))).toBe(row.pk_sha256);
    }
  });

  it('the bench mceliece8192128 key CID matches the one published with the gas benchmark', () => {
    const pk = vectors.bench_fixtures.mceliece8192128_bench_pk;

    expect(pk).not.toBeNull();
    expect(pk!.bytes).toBe(1357824);
    expect(digestToCidString(b(pk!.sha256))).toBe(pk!.cid);
    expect(pk!.cid).toBe('bafkreif6ljuidcw42miljkj7d5sbohfhte2pvbw3gy2tepqosnp2izbwei');
  });

  it('text CIDs are 59 characters and binary CIDs 36 bytes', () => {
    const digest = new Uint8Array(32).fill(0xab);

    expect(digestToCidString(digest)).toHaveLength(59);
    expect(digestToCidString(digest).startsWith('bafkrei')).toBe(true);
    expect(digestToCid(digest)).toHaveLength(RAW_SHA256_CID_LENGTH);
  });

  it('round trips random digests', () => {
    for (let i = 0; i < 64; i++) {
      const digest = keyDigest(Uint8Array.of(i));

      expect(cidStringToDigest(digestToCidString(digest))).toEqual(digest);
      expect(cidToDigest(digestToCid(digest))).toEqual(digest);
    }
  });

  it('a 1,357,824-byte key fits in one block, one byte over 2 MiB does not', () => {
    expect(1357824 <= MAX_SINGLE_BLOCK_BYTES).toBe(true);
    expect(keyCid(new Uint8Array(MAX_SINGLE_BLOCK_BYTES))).toMatch(/^bafkrei/);
    expect(() => keyCid(new Uint8Array(MAX_SINGLE_BLOCK_BYTES + 1))).toThrow(StealthError);
  });
});

describe('strict CID parsing', () => {
  const good = vectors.cid_known_answers[1]!;

  it.each([
    ['CIDv0 base58', 'QmaozNR7DZHQK1ZcU9p7QdrshMvXqWK6gpu5rmrkPdT3L4'],
    ['upper case base32', good.cid.toUpperCase()],
    ['dag-pb codec (bafybei)', 'bafybeifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e'],
    ['truncated', good.cid.slice(0, -1)],
    ['extra character', `${good.cid}a`],
    ['non base32 character', `${good.cid.slice(0, -1)}1`],
    ['non canonical padding bits', `${good.cid.slice(0, -1)}f`],
    ['empty', ''],
  ])('rejects %s', (_label, cid) => {
    expect(() => cidStringToDigest(cid)).toThrow(StealthError);
  });

  it('rejects binary CIDs with another version, codec, hash or digest length', () => {
    const cid = b(good.cid_bytes);

    for (const [at, value] of [[0, 0x00], [1, 0x70], [2, 0x13], [3, 0x40]] as const) {
      const bad = cid.slice();
      bad[at] = value;
      expect(() => cidToDigest(bad)).toThrow(/raw codec/);
    }

    expect(() => cidToDigest(cid.slice(0, 35))).toThrow(/36 bytes/);
    expect(() => digestToCid(new Uint8Array(31))).toThrow(StealthError);
  });
});

describe('verifyKeyBlock', () => {
  const key = utf8ToBytes('hello world');
  const digest = keyDigest(key);

  it('accepts the exact block', () => {
    expect(verifyKeyBlock(key, digest, key.length)).toBe(key);
  });

  it('rejects a block with the wrong length or content', () => {
    expect(() => verifyKeyBlock(key.slice(0, 10), digest, key.length)).toThrow(expect.objectContaining({ code: 'key-unavailable' }));
    expect(() => verifyKeyBlock(key, digest, key.length + 1)).toThrow(expect.objectContaining({ code: 'key-unavailable' }));

    const tampered = key.slice();
    tampered[0]! ^= 1;
    expect(() => verifyKeyBlock(tampered, digest, key.length)).toThrow(/does not match/);
  });
});
