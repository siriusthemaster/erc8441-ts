import { StealthError } from './errors.ts';
import { selectSuite } from './selection.ts';
import { SCHEME_3 } from './suite.ts';

/** The scheme new code should use by default: ERC-8441 scheme 3 (hybrid ML-KEM-768 + secp256k1). */
export const DEFAULT_SCHEME_ID = 3;

/** ERC-5564 scheme 1 (secp256k1 with view tags). */
export const SCHEME_1_ID = 1;

/** Length of an ERC-5564 scheme 1 meta-address: compressed spending key then viewing key. */
export const SCHEME_1_META_ADDRESS_LENGTH = 66;

/** Note shown or returned whenever scheme 1 is used. */
export const CLASSICAL_ONLY_NOTE = 'classical-only discovery privacy';

export type DiscoveryPrivacy = {
  schemeId: number;
  /**
   * What protects payment discovery (linking a payment to the recipient). `hybrid` means an
   * attacker has to break both ML-KEM-768 and secp256k1 ECDH. `classical-only` means secp256k1 only.
   */
  discovery: 'hybrid' | 'classical-only';
  /**
   * Always `false`. The one-time address is a secp256k1 key under every scheme, so spending is
   * classical. Never present spending as post-quantum.
   */
  spendingPostQuantum: false;
  /** {@link CLASSICAL_ONLY_NOTE} for scheme 1, `null` for scheme 3. */
  note: string | null;
};

/** Discovery privacy of a scheme. Throws for schemes this package does not describe. */
export function discoveryPrivacy(schemeId: number | bigint): DiscoveryPrivacy {
  const id = Number(schemeId);

  if (id === DEFAULT_SCHEME_ID) {
    return { schemeId: id, discovery: 'hybrid', spendingPostQuantum: false, note: null };
  }

  if (id === SCHEME_1_ID) {
    return { schemeId: id, discovery: 'classical-only', spendingPostQuantum: false, note: CLASSICAL_ONLY_NOTE };
  }

  throw new StealthError('invalid-suite', `no privacy description for schemeId ${id}`);
}

export type SchemeChoice = DiscoveryPrivacy & { metaAddress: Uint8Array };

/**
 * Sender-side choice with scheme 3 as the default. Takes fresh ERC-6538 entries keyed by
 * `schemeId`, returns scheme 3 when the recipient has a valid scheme 3 entry, falls back to a valid
 * scheme 1 entry with {@link CLASSICAL_ONLY_NOTE} when scheme 3 is not registered, or `null` when
 * there is no valid scheme 1 entry either.
 *
 * A non-empty scheme 3 entry that does not decode (for example an ML-KEM-768 one from before 0.4.0)
 * still counts as registered, as in {@link selectSuite}: this throws `downgrade-refused` when there
 * is a valid scheme 1 entry, else `invalid-meta-address`, and never quietly pays under scheme 1.
 */
export function chooseScheme(entries: ReadonlyMap<number, Uint8Array | null>): SchemeChoice | null {
  const hybrid = selectSuite(entries, [SCHEME_3]);

  if (hybrid !== null) {
    return { ...discoveryPrivacy(DEFAULT_SCHEME_ID), metaAddress: hybrid.metaAddress };
  }

  // The call above threw for a broken scheme 3 entry, so here scheme 3 is not registered at all.
  const classical = selectSuite(entries, [SCHEME_3], { allowClassicalFallback: true });

  return classical === null ? null : { ...discoveryPrivacy(SCHEME_1_ID), metaAddress: classical.metaAddress };
}
