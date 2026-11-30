/**
 * ERC-5564 schemeId 1 (secp256k1, the classical scheme) for the benchmark baseline only. Built on the
 * same @noble/curves and @noble/hashes as erc8441-ts so the comparison is library-neutral.
 *
 *   sender : s = r*P_view, s_h = keccak256(compressed(s)), view_tag = s_h[0],
 *            P_stealth = P_spend + s_h*G, ephemeralPubKey = compressed(r*G) (33 B)
 *   scanner: s = p_view*R, s_h, compare view_tag, only then derive P_stealth and its address
 *
 * The shared-secret serialisation (compressed point into keccak256) follows the ScopeLift SDK.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

import { bytesToBigInt, concatBytes } from '../src/bytes.ts';
import { addressOfPoint } from '../src/curve.ts';

const N = secp256k1.Point.CURVE().n;
const G = secp256k1.Point.BASE;

export type ClassicKeys = { spendingKey: Uint8Array; viewingKey: Uint8Array; metaAddress: Uint8Array };

export function classicKeys(): ClassicKeys {
  const spendingKey = secp256k1.utils.randomSecretKey();
  const viewingKey = secp256k1.utils.randomSecretKey();

  return {
    spendingKey,
    viewingKey,
    metaAddress: concatBytes(secp256k1.getPublicKey(spendingKey, true), secp256k1.getPublicKey(viewingKey, true)),
  };
}

export type ClassicAnnouncement = { stealthAddress: string; ephemeralPubKey: Uint8Array; metadata: Uint8Array };

export function classicGenerate(metaAddress: Uint8Array): { stealthAddress: string; ephemeralPubKey: Uint8Array; viewTag: number } {
  const spend = secp256k1.Point.fromBytes(metaAddress.slice(0, 33));
  const view = metaAddress.slice(33, 66);
  secp256k1.Point.fromBytes(view);

  for (;;) {
    const r = secp256k1.utils.randomSecretKey();
    const sh = keccak_256(secp256k1.getSharedSecret(r, view, true));
    const k = bytesToBigInt(sh);

    if (k === 0n || k >= N) {
      continue;
    }

    return {
      stealthAddress: addressOfPoint(spend.add(G.multiply(k))),
      ephemeralPubKey: secp256k1.getPublicKey(r, true),
      viewTag: sh[0]!,
    };
  }
}

export type ClassicScanner = { viewingKey: Uint8Array; spend: InstanceType<typeof secp256k1.Point> };

export function classicScanner(keys: ClassicKeys): ClassicScanner {
  return { viewingKey: keys.viewingKey, spend: secp256k1.Point.fromBytes(keys.metaAddress.slice(0, 33)) };
}

export function classicScan(scanner: ClassicScanner, a: ClassicAnnouncement): string | null {
  if (a.ephemeralPubKey.length !== 33 || a.metadata.length === 0) {
    return null;
  }

  let sh: Uint8Array;

  try {
    sh = keccak_256(secp256k1.getSharedSecret(scanner.viewingKey, a.ephemeralPubKey, true));
  } catch {
    return null;
  }

  if (sh[0] !== a.metadata[0]) {
    return null; // view tag filter: 255 of 256 foreign announcements stop here
  }

  const k = bytesToBigInt(sh);

  if (k === 0n || k >= N) {
    return null;
  }

  const derived = addressOfPoint(scanner.spend.add(G.multiply(k)));

  return derived.toLowerCase() === a.stealthAddress.toLowerCase() ? derived : null;
}
