/**
 * Regenerate tests/vectors/mceliece-pointer.json with the native shim (see build.sh).
 *   node tools/mceliece-shim/make-vectors.ts [benchPkPath]
 * benchPkPath: the mceliece8192128 public key that the bench fixtures were encapsulated to (optional).
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

import {
  deriveKeys,
  digestToCidString,
  encodeRegisterKeyPointer,
  generateStealthAddress,
  MCELIECE_PARAMETERS,
  pointerFromMetaAddress,
  defineMcElieceSuite,
  type McElieceParameterSet,
} from '../../src/index.ts';
import { toHex } from '../../src/bytes.ts';
import { nativeBackend } from '../../tests/helpers/mceliece-native.ts';

const sha = (b: Uint8Array): Uint8Array => new Uint8Array(createHash('sha256').update(b).digest());
const fill = (byte: number): Uint8Array => new Uint8Array(32).fill(byte);
const DELTA = fill(0x42);
const R = fill(0x22);
const SETS = Object.keys(MCELIECE_PARAMETERS) as McElieceParameterSet[];

const kem: Record<string, unknown> = {};

for (const set of SETS) {
  const backend = nativeBackend(set);
  const { pk, sk } = backend.keypair(DELTA);
  const { ct, ss } = backend.encapsulate(pk, R);
  const digest = sha(pk);

  kem[set] = {
    delta: toHex(DELTA),
    pk_length: pk.length,
    pk_sha256: toHex(digest),
    pk_cid: digestToCidString(digest),
    sk_length: sk.length,
    sk_sha256: toHex(sha(sk)),
    sk_delta: toHex(sk.slice(0, 32)),
    enc_randomness: toHex(R),
    ct: toHex(ct),
    ss: toHex(ss),
  };
  console.error(`${set}: done`);
}

const SCHEME_ID = 0xfa;
const suite = defineMcElieceSuite(SCHEME_ID, 'mceliece8192128', nativeBackend('mceliece8192128'));
const master = fill(0x42);
const keys = deriveKeys(master, 0, suite);
const { pointer, cid } = pointerFromMetaAddress(keys.metaAddress, suite);
const esk = fill(0x11);
const payment = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: esk, encapsulationRandomness: R }, suite);

const fixtures: Record<string, unknown> = {};

for (const set of SETS) {
  const bytes = new Uint8Array(readFileSync(new URL(`../../tests/vectors/mceliece-fixtures/${set}.cts25.bin`, import.meta.url)));

  fixtures[set] = { file: `mceliece-fixtures/${set}.cts25.bin`, bytes: bytes.length, count: bytes.length / MCELIECE_PARAMETERS[set].ciphertextLength, sha256: toHex(sha(bytes)) };
}

const benchPk = process.argv[2];
const benchKey = benchPk && existsSync(benchPk) ? new Uint8Array(readFileSync(benchPk)) : null;

const out = {
  description: 'Classic McEliece suite and ERC-6538 content-addressed key pointer vectors. KEM rows: PQClean clean (Round 4) through tools/mceliece-shim with keypair randombytes = delta (SeededKeyGen) and encapsulation randombytes = SHAKE256(enc_randomness). Payment row: secp256k1 + mceliece8192128 hybrid under the unassigned experimental schemeId 0xfa, derived with deriveKeys (same HKDF as schemeId 3).',
  cid_known_answers: [
    { input_utf8: '', sha256: '0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', cid: 'bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku', cid_bytes: '0x01551220e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
    { input_utf8: 'hello world', sha256: '0xb94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9', cid: 'bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e', cid_bytes: '0x01551220b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9' },
  ],
  cid_known_answers_source: 'multiformats 13 (CID.create(1, raw.code, await sha256.digest(bytes)))',
  kem,
  payment: {
    scheme_id: SCHEME_ID,
    parameter_set: 'mceliece8192128',
    master: toHex(master),
    keygen_index: keys.keygenIndex,
    tracking_key: toHex(keys.trackingKey),
    meta_address_length: keys.metaAddress.length,
    meta_address_sha256: toHex(sha(keys.metaAddress)),
    pointer_meta_address: toHex(pointer),
    key_cid: cid,
    register_calldata: encodeRegisterKeyPointer(pointer, SCHEME_ID),
    esk: toHex(esk),
    enc_randomness: toHex(R),
    epk_ct: toHex(payment.ephemeralPubKey),
    stealth_address: payment.stealthAddress,
    view_tag: payment.viewTag,
  },
  bench_fixtures: {
    description: 'Real PQClean Round 4 encapsulations used by the gas benchmark (25 per set), copied unchanged from bench/fixtures of branch bench/pq-kem-gas. mceliece8192128_bench_pk is the public key saved by the same native bench run; the last 8192128 fixture ciphertext equals the ciphertext that run saved. The secret key was not kept, so these fixtures test parsing, lengths and implicit rejection only.',
    mceliece8192128_bench_pk: benchKey === null ? null : { bytes: benchKey.length, sha256: toHex(sha(benchKey)), cid: digestToCidString(sha(benchKey)) },
    sets: fixtures,
  },
};

writeFileSync(new URL('../../tests/vectors/mceliece-pointer.json', import.meta.url), JSON.stringify(out, null, 2) + '\n');
console.error('wrote tests/vectors/mceliece-pointer.json');
