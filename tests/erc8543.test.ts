import { readFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';

import { bytesEqual, fromHex, toHex } from '../src/bytes.ts';
import {
  ALG_ML_DSA_44,
  backupSeedToWords,
  bindScanner,
  decodeMetaAddress,
  deriveBackup,
  deriveKeys,
  deriveRecoveryKey,
  deriveRecoveryKeySeed,
  deriveRotationSecret,
  deriveStealthMaster,
  encodeRecoveryRegister,
  ERC8543_REGISTRY,
  generateBackupSeed,
  generateStealthAddress,
  ML_DSA_44_KEY_TAG,
  recoveryCommitment,
  recoveryNativeAddress,
  REGISTER_TYPEHASH,
  registerDigest,
  ROTATION_TAG,
  rotationHash,
  scanAnnouncement,
  SEAL_TAG,
  sealHash,
  SECRET_TAG,
  spendKey,
  STEALTH_MASTER_TAG,
  StealthError,
  wordsToBackupSeed,
} from '../src/index.ts';

const V = JSON.parse(readFileSync(new URL('./vectors/erc8543-backup.json', import.meta.url), 'utf8'));
const E = fromHex(V.seed.E);

describe('ERC-8543 constants and hashes (ERC test cases)', () => {
  it('tags and the type hash', () => {
    expect(ROTATION_TAG).toBe(V.constants.ROTATION_TAG);
    expect(SEAL_TAG).toBe(V.constants.SEAL_TAG);
    expect(REGISTER_TYPEHASH).toBe(V.constants.REGISTER_TYPEHASH);
    expect(ALG_ML_DSA_44).toBe(0xd1);
  });

  it('commitment(0x01, 0xaabbccdd)', () => {
    expect(recoveryCommitment(V.hashes.commitmentAlg, fromHex(V.hashes.commitmentPk))).toBe(V.hashes.commitment);
  });

  it('rotationHash and seal', () => {
    const h = V.hashes;

    expect(rotationHash(h.chainId, h.registry, h.account, h.secret)).toBe(h.rotationHash);
    expect(sealHash(h.chainId, h.registry, h.account, h.sealAlg, h.commitment, h.nextRotationHash, h.secret)).toBe(h.seal);
  });

  it('hashes differ across accounts, chains and registries', () => {
    const h = V.hashes;
    const base = rotationHash(h.chainId, h.registry, h.account, h.secret);

    expect(rotationHash(2, h.registry, h.account, h.secret)).not.toBe(base);
    expect(rotationHash(h.chainId, h.registry, '0x0000000000000000000000000000000000000002', h.secret)).not.toBe(base);
    expect(rotationHash(h.chainId, '0x0000000000000000000000000000000000000003', h.account, h.secret)).not.toBe(base);
  });

  it('EIP-712 registerFor digest and the ERC signature', () => {
    const m = V.eip712;
    const out = registerDigest({ ...m });

    expect(out.structHash).toBe(m.structHash);
    expect(out.domainSeparator).toBe(m.domainSeparator);
    expect(out.digest).toBe(m.digest);

    // RFC 6979 signature with the ERC's public test key (the well-known first anvil key).
    const sig = secp256k1.sign(fromHex(out.digest), fromHex(m.signerKey), { prehash: false, format: 'recovered' });
    const rs = sig.slice(1);
    const v = 27 + sig[0]!;

    expect(toHex(new Uint8Array([...rs, v]))).toBe(m.signature);
  });

  it('register calldata', () => {
    const data = encodeRecoveryRegister(0xd1, V.seed.commitment, V.seed.rotationHash);

    expect(data.slice(0, 10)).toBe(toHex(keccak_256(new TextEncoder().encode('register(uint8,bytes32,bytes32)')).slice(0, 4)));
    expect(data.length).toBe(2 + 2 * (4 + 96));
    expect(data.slice(10 + 62, 10 + 64)).toBe('d1');
  });

  it('rejects alg 0 (secp256k1) and out-of-range types', () => {
    expect(() => recoveryCommitment(0, new Uint8Array(4))).toThrow(StealthError);
    expect(() => recoveryCommitment(256, new Uint8Array(4))).toThrow(StealthError);
    expect(() => recoveryCommitment(0xd1, new Uint8Array(1311))).toThrow(StealthError);
  });
});

describe('ERC-8543 key and secret from the 24 words (ERC seed vector)', () => {
  it('words <-> E', () => {
    expect(backupSeedToWords(E)).toBe(V.seed.words);
    expect(toHex(wordsToBackupSeed(V.seed.words))).toBe(V.seed.E);
    expect(toHex(wordsToBackupSeed(`  ${V.seed.words.toUpperCase().replace(/ /g, '   ')}\n`))).toBe(V.seed.E);
  });

  it('rejects 12 words, a bad checksum and unknown words', () => {
    const words = V.seed.words.split(' ');

    expect(() => wordsToBackupSeed(words.slice(0, 12).join(' '))).toThrow(StealthError);
    expect(() => wordsToBackupSeed([...words.slice(0, 23), words[0]].join(' '))).toThrow(StealthError);
    expect(() => wordsToBackupSeed([...words.slice(0, 23), 'notaword'].join(' '))).toThrow(StealthError);
  });

  it('ML-DSA-44 seed, pk, commitment, secret and rotation hash, byte for byte', () => {
    const s = V.seed;
    const key = deriveRecoveryKey(E, s.account);
    const secret = deriveRotationSecret(E, s.chainId, s.account, s.nonce);

    expect(toHex(deriveRecoveryKeySeed(E, s.account))).toBe(s.mlDsa44Seed);
    expect(key.publicKey.length).toBe(1312);
    expect(toHex(sha256(key.publicKey))).toBe(s.publicKeySha256);
    expect(toHex(key.publicKey)).toBe(s.publicKey);
    expect(key.commitment).toBe(s.commitment);
    expect(toHex(secret)).toBe(s.secret);
    expect(rotationHash(s.chainId, s.registry, s.account, secret)).toBe(s.rotationHash);
  });

  it('the recovery key signs and verifies under FIPS 204', () => {
    const key = deriveRecoveryKey(E, V.seed.account);
    const msg = new TextEncoder().encode('erc8441-ts recovery key self-test');

    expect(ml_dsa44.verify(ml_dsa44.sign(msg, key.secretKey), msg, key.publicKey)).toBe(true);
  });

  it('native address is the last 20 bytes of the commitment', () => {
    expect(recoveryNativeAddress(V.seed.commitment).toLowerCase()).toBe(`0x${V.seed.commitment.slice(-40)}`);
  });

  it('the next-epoch secret is pinned and differs from epoch 0', () => {
    const s = deriveRotationSecret(E, 1, V.seed.account, 1);

    expect(toHex(s)).toBe(V.nextEpoch.secret);
    expect(rotationHash(1, ERC8543_REGISTRY, V.seed.account, s)).toBe(V.nextEpoch.rotationHash);
    expect(V.nextEpoch.secret).not.toBe(V.seed.secret);
  });

  it('rejects a zero or short seed', () => {
    expect(() => deriveRecoveryKey(new Uint8Array(32), V.seed.account)).toThrow(StealthError);
    expect(() => deriveRecoveryKey(new Uint8Array(31).fill(1), V.seed.account)).toThrow(StealthError);
    expect(() => backupSeedToWords(new Uint8Array(32))).toThrow(StealthError);
  });
});

describe('one backup, two uses: scheme 3 keys from the same seed', () => {
  it('pins the scheme 3 keys this package derives from the ERC seed', () => {
    const b = deriveBackup(E, V.seed.account);
    const st = V.stealth;

    expect(toHex(keccak_256(new TextEncoder().encode(st.label)))).toBe(STEALTH_MASTER_TAG);
    expect(toHex(b.stealth.master)).toBe(st.master);
    expect(b.stealth.keygenIndex).toBe(st.keygenIndex);
    expect(toHex(keccak_256(b.stealth.metaAddress))).toBe(st.metaAddressKeccak);
    expect(toHex(b.stealth.metaAddress.slice(0, 33))).toBe(st.spendingPublicKey);
    expect(toHex(b.stealth.metaAddress.slice(33, 66))).toBe(st.viewingPublicKey);
    expect(toHex(sha256(b.stealth.metaAddress.slice(66)))).toBe(st.encapsulationKeySha256);
    expect(b.recovery.commitment).toBe(V.seed.commitment);
    expect(b.recovery.rotationHash).toBe(V.seed.rotationHash);
  });

  it('the scheme 3 master is deriveKeys input, and the keys work end to end', () => {
    const b = deriveBackup(E, V.seed.account);

    expect(bytesEqual(deriveKeys(deriveStealthMaster(E, V.seed.account)).metaAddress, b.stealth.metaAddress)).toBe(true);

    const pay = generateStealthAddress(b.stealth.metaAddress);
    const scanner = bindScanner(b.stealth.trackingKey, decodeMetaAddress(b.stealth.metaAddress));
    const match = scanAnnouncement(scanner, { stealthAddress: pay.stealthAddress, ephemeralPubKey: pay.ephemeralPubKey, metadata: Uint8Array.of(pay.viewTag) });

    expect(match?.stealthAddress).toBe(pay.stealthAddress);
    expect(spendKey(b.stealth.masterKey, match!).length).toBe(32);
  });

  it('every tag is distinct, so no preimage is shared between the two uses', () => {
    const tags = [ML_DSA_44_KEY_TAG, SECRET_TAG, ROTATION_TAG, SEAL_TAG, STEALTH_MASTER_TAG];

    expect(new Set(tags).size).toBe(tags.length);
  });

  it('no derived secret equals another, over 64 random seeds and accounts', () => {
    for (let i = 0; i < 64; i++) {
      const seed = generateBackupSeed();
      const account = toHex(seed.slice(0, 20));
      const b = deriveBackup(seed, account, { chainId: 1 + i, nonce: i });
      const pieces = [
        b.recovery.keySeed,
        b.recovery.secret,
        b.stealth.master,
        b.stealth.masterKey,
        b.stealth.trackingKey.slice(0, 32),
        b.stealth.trackingKey.slice(32, 64),
        b.stealth.trackingKey.slice(64, 96),
      ].map(toHex);

      expect(new Set(pieces).size).toBe(pieces.length);
      // The recovery seed is not reachable from the stealth side and vice versa: both are keyed by E.
      expect(toHex(deriveStealthMaster(seed, account))).not.toBe(toHex(deriveRecoveryKeySeed(seed, account)));
    }
  });

  it('a different account gets an unrelated recovery key and unrelated stealth keys', () => {
    const a = deriveBackup(E, V.seed.account);
    const b = deriveBackup(E, '0x0000000000000000000000000000000000000001');

    expect(a.recovery.commitment).not.toBe(b.recovery.commitment);
    expect(bytesEqual(a.stealth.metaAddress, b.stealth.metaAddress)).toBe(false);
  });

  it('a chain or nonce change moves only the rotation secret', () => {
    const a = deriveBackup(E, V.seed.account, { chainId: 1, nonce: 0 });
    const b = deriveBackup(E, V.seed.account, { chainId: 8453, nonce: 3 });

    expect(a.recovery.commitment).toBe(b.recovery.commitment);
    expect(bytesEqual(a.stealth.metaAddress, b.stealth.metaAddress)).toBe(true);
    expect(toHex(a.recovery.secret)).not.toBe(toHex(b.recovery.secret));
  });
});

describe('ERC-8543 rename: deprecated ERC-8810 names', () => {
  it('old names stay as aliases with the same values', async () => {
    const m = await import('../src/index.ts');

    expect(m.ERC8810_REGISTRY).toBe(m.ERC8543_REGISTRY);
    expect(m.ERC8810_CODE_HASH).toBe(m.ERC8543_CODE_HASH);
    expect(m.ERC8543_REGISTRY).toBe(V.seed.registry);
  });

  it('the stealth master label keeps its 0.2.0 bytes, so existing backups restore the same keys', async () => {
    const m = await import('../src/index.ts');

    expect(m.STEALTH_MASTER_LABEL).toBe('erc8441-ts/erc-8810-backup/erc-8441-scheme-3-master/v1');
    expect(toHex(deriveBackup(E, V.seed.account).stealth.master)).toBe(V.stealth.master);
  });
});

describe('ERC-8543 entry reading (entryOf, storage layout, wallet checks)', async () => {
  const m = await import('../src/index.ts');
  const recovery = deriveRecoveryKey(E, V.seed.account);
  const word = (v: bigint): string => v.toString(16).padStart(64, '0');
  const entryWords = (e: { registeredAt: bigint; updatedAt: bigint; nonce: bigint; alg: bigint; keyAuthorized: bigint; contestedAt: bigint }): string =>
    '0x' +
    recovery.commitment.slice(2) +
    V.seed.rotationHash.slice(2) +
    [e.registeredAt, e.updatedAt, e.nonce, e.alg, e.keyAuthorized, e.contestedAt].map(word).join('');

  it('entryOf calldata', () => {
    const data = m.encodeEntryOf(V.seed.account);

    expect(data.slice(0, 10)).toBe(toHex(keccak_256(new TextEncoder().encode('entryOf(address)')).slice(0, 4)));
    expect(data.length).toBe(2 + 2 * 36);
    expect(data.toLowerCase().endsWith(V.seed.account.slice(2).toLowerCase())).toBe(true);
  });

  it('decodes entryOf and refuses non-canonical words', () => {
    const e = m.decodeEntryOf(entryWords({ registeredAt: 1_765_000_000n, updatedAt: 1_765_000_000n, nonce: 0n, alg: 0xd1n, keyAuthorized: 1n, contestedAt: 0n }));

    expect(e).toEqual({
      commitment: recovery.commitment,
      rotationHash: V.seed.rotationHash,
      registeredAt: 1_765_000_000n,
      updatedAt: 1_765_000_000n,
      nonce: 0,
      alg: 0xd1,
      keyAuthorized: true,
      contestedAt: 0n,
    });
    expect(() => m.decodeEntryOf(entryWords({ registeredAt: 1n, updatedAt: 1n, nonce: 0n, alg: 0x1d1n, keyAuthorized: 1n, contestedAt: 0n }))).toThrow(StealthError);
    expect(() => m.decodeEntryOf(entryWords({ registeredAt: 1n, updatedAt: 1n, nonce: 0n, alg: 0xd1n, keyAuthorized: 2n, contestedAt: 0n }))).toThrow(StealthError);
    expect(() => m.decodeEntryOf('0x' + '00'.repeat(32 * 7))).toThrow(StealthError);
  });

  it('storage slot and bit packing match the ERC layout', () => {
    const slot = m.entryStorageSlot(V.seed.account);
    const padded = new Uint8Array(64);

    padded.set(fromHex(V.seed.account), 12);
    expect(slot).toBe(toHex(keccak_256(padded)));

    const packed =
      (1_765_000_123n) | (1_765_100_000n << 64n) | (3n << 128n) | (0xd1n << 160n) | (1n << 168n) | (1_765_200_000n << 176n);
    const e = m.decodeEntryStorage(recovery.commitment, V.seed.rotationHash, '0x' + word(packed));

    expect(e.registeredAt).toBe(1_765_000_123n);
    expect(e.updatedAt).toBe(1_765_100_000n);
    expect(e.nonce).toBe(3);
    expect(e.alg).toBe(0xd1);
    expect(e.keyAuthorized).toBe(true);
    expect(e.contestedAt).toBe(1_765_200_000n);
  });

  it('checkRecoveryEntry: own key, delegate-written, contested, other key, cutoff', () => {
    const base = m.decodeEntryOf(entryWords({ registeredAt: 100n, updatedAt: 100n, nonce: 0n, alg: 0xd1n, keyAuthorized: 1n, contestedAt: 0n }));
    const ok = m.checkRecoveryEntry(base, { alg: 0xd1, publicKey: recovery.publicKey }, 100);

    expect(ok).toMatchObject({ registered: true, matchesKey: true, keyAuthorized: true, contested: false, beforeCutoff: true, warnings: [] });
    expect(m.checkRecoveryEntry(base, { alg: 0xd1, commitment: recovery.commitment }, 99).beforeCutoff).toBe(false);

    const byCode = m.checkRecoveryEntry({ ...base, keyAuthorized: false, contestedAt: 200n }, { alg: 0xd1, publicKey: recovery.publicKey });

    expect(byCode.warnings).toHaveLength(2);
    expect(byCode.contested).toBe(true);

    const other = m.checkRecoveryEntry({ ...base, commitment: V.hashes.commitment }, { alg: 0xd1, publicKey: recovery.publicKey });

    expect(other.matchesKey).toBe(false);

    const empty = m.checkRecoveryEntry({ ...base, registeredAt: 0n, updatedAt: 0n }, { alg: 0xd1, publicKey: recovery.publicKey });

    expect(empty).toMatchObject({ registered: false, matchesKey: false });
  });
});
