import { readFileSync } from 'node:fs';

import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  buildMldsa44FrameProof,
  encodeMldsa44VerifierInput,
  MLDSA44_INPUT_LENGTH,
  MLDSA44_PK_LENGTH,
  MLDSA44_PROOF_LENGTH,
  MLDSA44_SIG_LENGTH,
  MLDSA44_VERIFIER,
  mldsa44VerifierModel,
  parseMldsa44FrameProof,
  signMldsa44Frame,
  StealthError,
} from '../src/index.ts';
import { fromHex } from '../src/bytes.ts';

const acvp = JSON.parse(readFileSync(new URL('./vectors/ml-dsa-44-sigver-acvp.json', import.meta.url), 'utf8')) as {
  cases: { tcId: number; pk: string; msg: string; ctx: string; sig: string; ok: boolean; reason: string }[];
};

const seed = new Uint8Array(32).fill(7);
const { publicKey, secretKey } = ml_dsa44.keygen(seed);
const msg = keccak_256(new TextEncoder().encode('eip-8141 frame test'));

describe('EIP-8141 ML-DSA-44 proof frame (PR 12902, experimental)', () => {
  it('constants match the draft', () => {
    expect(MLDSA44_PK_LENGTH).toBe(1312);
    expect(MLDSA44_SIG_LENGTH).toBe(2420);
    expect(MLDSA44_PROOF_LENGTH).toBe(MLDSA44_PK_LENGTH + MLDSA44_SIG_LENGTH);
    expect(MLDSA44_PROOF_LENGTH).toBe(3732);
    expect(MLDSA44_INPUT_LENGTH).toBe(3796);
    expect(MLDSA44_VERIFIER).toMatch(/^0x0{36}81a4$/);
    expect(publicKey.length).toBe(1312);
    expect(ml_dsa44.lengths.signature).toBe(2420);
  });

  it('key is keccak256(pk), proof is pk || sig (3732 bytes)', () => {
    const f = signMldsa44Frame(secretKey, publicKey, msg);
    expect(f.key).toEqual(keccak_256(publicKey));
    expect(f.key.length).toBe(32);
    expect(f.proof.length).toBe(3732);
    expect(f.proof.subarray(0, 1312)).toEqual(publicKey);
    const { pk, sig } = parseMldsa44FrameProof(f.proof);
    expect(pk).toEqual(publicKey);
    expect(sig.length).toBe(2420);
    expect(buildMldsa44FrameProof(pk, sig)).toEqual(f);
  });

  it('rejects wrong pk and sig lengths with invalid-length', () => {
    const sig = ml_dsa44.sign(msg, secretKey);
    for (const [pk, s] of [
      [publicKey.slice(0, 1311), sig],
      [new Uint8Array(1313), sig],
      [publicKey, sig.slice(0, 2419)],
      [publicKey, new Uint8Array(2421)],
      [new Uint8Array(0), new Uint8Array(0)],
    ] as const) {
      expect(() => buildMldsa44FrameProof(pk, s)).toThrow(StealthError);
      try { buildMldsa44FrameProof(pk, s); } catch (e) { expect((e as StealthError).code).toBe('invalid-length'); }
    }
    expect(() => parseMldsa44FrameProof(new Uint8Array(3731))).toThrow(StealthError);
    expect(() => parseMldsa44FrameProof(new Uint8Array(3733))).toThrow(StealthError);
    expect(() => encodeMldsa44VerifierInput(new Uint8Array(32), new Uint8Array(31), new Uint8Array(3732))).toThrow(StealthError);
  });

  it('verifier model: valid frame holds, only for its msg', () => {
    const f = signMldsa44Frame(secretKey, publicKey, msg);
    const input = encodeMldsa44VerifierInput(f.key, msg, f.proof);
    expect(input.length).toBe(3796);
    expect(mldsa44VerifierModel(input)).toBe(true);
    const other = msg.slice(); other[0]! ^= 1;
    expect(mldsa44VerifierModel(encodeMldsa44VerifierInput(f.key, other, f.proof))).toBe(false);
  });

  it('verifier model: key not keccak256(pk), swapped pk, 3731/3733 byte proofs, flipped sig byte all fail', () => {
    const f = signMldsa44Frame(secretKey, publicKey, msg);
    const badKey = f.key.slice(); badKey[31]! ^= 1;
    expect(mldsa44VerifierModel(encodeMldsa44VerifierInput(badKey, msg, f.proof))).toBe(false);
    const other = ml_dsa44.keygen(new Uint8Array(32).fill(9)).publicKey;
    const swapped = buildMldsa44FrameProof(other, f.proof.subarray(1312));
    expect(mldsa44VerifierModel(encodeMldsa44VerifierInput(swapped.key, msg, swapped.proof))).toBe(false);
    const good = encodeMldsa44VerifierInput(f.key, msg, f.proof);
    expect(mldsa44VerifierModel(good.slice(0, 3795))).toBe(false);
    const long = new Uint8Array(3797); long.set(good);
    expect(mldsa44VerifierModel(long)).toBe(false);
    const flipped = good.slice(); flipped[64 + 1312 + 100]! ^= 1;
    expect(mldsa44VerifierModel(flipped)).toBe(false);
  });

  it('a signature with a non-empty context does not verify as a frame claim (empty ctx rule)', () => {
    const sig = ml_dsa44.sign(msg, secretKey, { context: new Uint8Array([1]) });
    const f = buildMldsa44FrameProof(publicKey, sig);
    expect(mldsa44VerifierModel(encodeMldsa44VerifierInput(f.key, msg, f.proof))).toBe(false);
  });

  it('NIST ACVP ML-DSA-44 sigVer (15 cases): the verify under the model agrees, builder accepts every encoding', () => {
    expect(acvp.cases.length).toBe(15);
    for (const c of acvp.cases) {
      const pk = fromHex(c.pk); const sig = fromHex(c.sig);
      expect(ml_dsa44.verify(sig, fromHex(c.msg), pk, { context: fromHex(c.ctx) }), `tcId ${c.tcId} ${c.reason}`).toBe(c.ok);
      const f = buildMldsa44FrameProof(pk, sig);
      expect(f.proof.length).toBe(3732);
      expect(f.key).toEqual(keccak_256(pk));
    }
  });
});
