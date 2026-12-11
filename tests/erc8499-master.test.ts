import { expand } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { slh_dsa_sha2_128s, slh_dsa_sha2_192s, slh_dsa_shake_128f, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import { describe, expect, it } from 'vitest';

import { erc8499AppSecret, erc8499Info, erc8499RandomRoot, erc8499Root } from '../src/index.ts';

// Cross-test against the ERC-8499 Test Cases at ethereum/ERCs master e4f5340e (27 Nov 2026, "Key type names
// and the signature limit", which renamed the example key types and changed eleven seed values).
const STATELESS = utf8ToBytes('example.org/stateless/v1');
const ONE_TIME = utf8ToBytes('example.org/one-time/v1');
const context = Uint8Array.from({ length: 32 }, (_, i) => i);
const instance = new Uint8Array(32).fill(0xa5);
const be32 = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const seed = (R: Uint8Array, purpose: number, account: number, L: number, name: Uint8Array, tail = new Uint8Array()) =>
  bytesToHex(expand(sha512, R, erc8499Info(purpose, account, L, name, tail), L));
const MAX = 2 ** 32 - 1;
const abandon = Array(23).fill('abandon').join(' ') + ' art';

const cases = [
  { R: erc8499Root(abandon, ''), sl0: 'd724df7121d82fbc67c21468830ca1863081352c1391e18b7e1ffa888a95f246', sl1: '702abeccf825b2a720f7164ba6a907047ae27f95fe397e859ce04c80abd7c63b', sf0: 'edf35f12717e0c612004aa0bebf257422a75591dc5d75394ff44f2bff3982fe2', app0: '4a50286a3a17be26017002484f0e99f10b6a19bc6202fbc3f079760fd9b1c000' },
  { R: erc8499Root(abandon, 'TREZOR'), sl0: '9291d8cc2bf5b773de7a0e457238b9ccb52787e77c4b2574edd98cdff151f4ed', sl1: 'b9dd04f479458611e3bbf614dd578dde7a25704a493ff9d17bfe13319fa2f01b', sf0: 'd75fda6a87e808f67d32356ff43ed45f4e292b46723e08df840765010cbd4b24', app0: '63cf757802534428b39551535e5560831be70a5996f1eab6240d399a0798c151' },
  { R: erc8499Root('legal winner thank year wave sausage worth useful legal winner thank yellow', 'TREZOR'), sl0: '90852588b7c847b8ee95d8d9a09f2ee854c1e6ebb47a7ff57f7d47bbc377c7cd', sl1: '639eb64ad4b058fa9ff9c07672b7a981e3ccc778433bb1c322fd1f7cf8575eb3', sf0: '99284dd8df289a4dea3aea6ebfc1b038c7c8204a2cbd764c54d2a6afbb99514b', app0: '27ed4acb2aed9f052692619b763f96da377a3f96f2b242d8d636d19e1d06a3be' },
];

describe('ERC-8499 Test Cases at ERCs master e4f5340e (renamed example key types)', () => {
  it('stateless and stateful seeds and app secrets for the three phrases', () => {
    for (const c of cases) {
      expect(seed(c.R, 1, 0, 32, STATELESS)).toBe(c.sl0);
      expect(seed(c.R, 1, 1, 32, STATELESS)).toBe(c.sl1);
      expect(seed(c.R, 2, 0, 32, ONE_TIME, concatBytes(context, instance))).toBe(c.sf0);
      expect(bytesToHex(erc8499AppSecret(c.R, 'example.app.gas'))).toBe(c.app0);
    }
  });

  it('random root at max account', () => {
    const R = erc8499RandomRoot(hexToBytes('202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f'));
    expect(bytesToHex(R)).toBe('719bbea6f6e3bec595afff3dccc8558972a4aa4893a654ce6b793616eab6f3d5c18887c81e3a4009c5488c1070b86a65e6bb32279473b8d8a21548e8d02fc07a');
    expect(seed(R, 1, MAX, 32, STATELESS)).toBe('378b8c43ad96699148d8ea3c076901654ac7152fde1652f66b7649f8300d6c76');
    expect(seed(R, 2, MAX, 32, ONE_TIME, concatBytes(context, instance))).toBe('5a1d886007b055ec29075ff19bc752d36c49d89243fb4d9d4cd5f5561389133c');
    expect(bytesToHex(erc8499AppSecret(R, 'example.app.gas', MAX))).toBe('dadb75da4b8194cfac6575b65705b93e5343172e4c2ed271e2e3627ffadfa950');
    expect(bytesToHex(be32(MAX))).toBe('ffffffff');
  });

  it('four SLH-DSA key types from phrase to public key, and the fingerprint 35d10f26', () => {
    const R = cases[0]!.R;
    const types = [
      ['SLH-DSA-SHA2-128s', 48, slh_dsa_sha2_128s, '9feb56347e8b95e5c18e1879d3ecf3bd8aa1a5ce8e63e5240b7521b3648b8298'],
      ['SLH-DSA-SHA2-192s', 72, slh_dsa_sha2_192s, 'b2ee3215b5859539d83576885c3ec29135f387814858557560f7ac4140534ed355a93fffba557aeb7a425407ff4bdd96'],
      ['SLH-DSA-SHAKE-256s', 96, slh_dsa_shake_256s, 'be4e3fe70e626bafe1538ed6c50cdffe7918192469ce47798357d6ca901f3d787a7fd9278d47cc69476b93a1b22fe671b4c1c102e5dddaf05870138189dc068e'],
      ['SLH-DSA-SHAKE-128f', 48, slh_dsa_shake_128f, 'b5deb0a4a71c25b9dbaf6f870b09470e6a193927b7519f45abde3cc062c9751b'],
    ] as const;
    for (const [name, L, alg, pk] of types) {
      const s = expand(sha512, R, erc8499Info(1, 0, L, utf8ToBytes(name)), L);
      expect(bytesToHex(alg.keygen(s).publicKey), name).toBe(pk);
    }
    expect(bytesToHex(sha256(hexToBytes(types[0][3])).slice(0, 4))).toBe('35d10f26');
  });
});
