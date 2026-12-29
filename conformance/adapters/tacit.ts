import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { fromHex } from '../../src/bytes.ts';
import type { Erc8441Adapter, Hex } from '../adapter.ts';

/**
 * Tacit's scheme 3 exits, dapp/stealth-pq.js in z0r0z/tacit, wrapped for the conformance suite.
 *
 *   git clone https://github.com/z0r0z/tacit && TACIT_DIR=./tacit npm run conformance:tacit
 *
 * Tacit derives its wallet keys from a PQ ID root (dapp/stealth-receive-pq.js), not from the ERC's 128-byte seed, so
 * `keygen` here is Section 2.1 written against Tacit's own primitives: the seed split, the scalar and equality checks,
 * ML-KEM-768 keygen from d || z, and Tacit's parsePqMeta for the meta-address. Every other call is Tacit's code as is.
 */
const dir = process.env.TACIT_DIR;

if (dir === undefined) throw new Error('set TACIT_DIR to a checkout of github.com/z0r0z/tacit');
const at = (p: string): string => pathToFileURL(resolve(dir, p)).href;

type Tacit = {
  parsePqMeta(meta: string): { meta: Hex };
  deriveStealthPq(meta: string, test: { esk: string; m: string }): { stealthAddress: Hex; ephemeralPublicKey: Hex; viewTag: Hex };
  pqScanner(trackingKey: string, spendingPk: string): unknown;
  openPq(sc: unknown, a: { stealthAddress: string; ephemeralPublicKey: string; metadata: string }): { ss: Hex } | null;
  pqStealthKey(spendingSk: string, ss: string): Hex;
};
const PQ = (await import(at('dapp/stealth-pq.js'))) as Tacit;
const { secp } = (await import(at('dapp/vendor/tacit-deps.min.js'))) as { secp: { CURVE: { n: bigint }; getPublicKey(sk: string, compressed: boolean): Uint8Array } };
const { ml_kem768: kem } = (await import(at('dapp/vendor/tacit-pq.min.js'))) as { ml_kem768: { keygen(seed: Uint8Array): { publicKey: Uint8Array } } };

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const strip = (h: string): string => h.replace(/^0x/, '');

export const adapter: Erc8441Adapter = {
  name: 'Tacit dapp/stealth-pq.js (z0r0z/tacit)',
  keygen(seed) {
    const s = strip(seed);

    if (s.length !== 256) throw new Error('the keygen seed is 128 bytes');
    fromHex(s);
    const [spending, viewing, d, z] = [s.slice(0, 64), s.slice(64, 128), s.slice(128, 192), s.slice(192)];

    for (const k of [spending, viewing]) {
      const x = BigInt(`0x${k}`);

      if (x === 0n || x >= secp.CURVE.n) throw new Error('not a valid secp256k1 scalar');
    }
    if (spending === viewing || spending === d || spending === z) throw new Error('spending_seed must differ from viewing_ec_seed, d and z');
    const ek = kem.keygen(Uint8Array.from(fromHex(d + z))).publicKey;
    const meta = PQ.parsePqMeta(`0x${hex(secp.getPublicKey(spending, true))}${hex(secp.getPublicKey(viewing, true))}${hex(ek)}`).meta;

    return { metaAddress: meta, trackingKey: `0x${viewing}${d}${z}`, spendingKey: `0x${spending}` };
  },
  send(metaAddress, { esk, m }) {
    const r = PQ.deriveStealthPq(metaAddress, { esk, m });

    return { stealthAddress: r.stealthAddress, ephemeralPubKey: r.ephemeralPublicKey, viewTag: parseInt(r.viewTag, 16) };
  },
  scan(keys, a) {
    try {
      const sc = PQ.pqScanner(keys.trackingKey, keys.spendingPublicKey);

      return PQ.openPq(sc, { stealthAddress: a.stealthAddress, ephemeralPublicKey: a.ephemeralPubKey, metadata: a.metadata }) !== null;
    } catch {
      return false;
    }
  },
  stealthKey(keys, a) {
    const sc = PQ.pqScanner(keys.trackingKey, `0x${hex(secp.getPublicKey(strip(keys.spendingKey), true))}`);

    // stealthKey gets no metadata, and openPq checks the view tag before the address: try each tag, the address decides.
    for (let t = 0; t < 256; t++) {
      const match = PQ.openPq(sc, { stealthAddress: a.stealthAddress, ephemeralPublicKey: a.ephemeralPubKey, metadata: `0x${t.toString(16).padStart(2, '0')}` });

      if (match) return PQ.pqStealthKey(keys.spendingKey, match.ss);
    }
    throw new Error('not a payment to these keys');
  },
};

export default adapter;
