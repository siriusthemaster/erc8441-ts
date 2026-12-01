import { assertLength } from './bytes.ts';
import { StealthError } from './errors.ts';
import type { Kem } from './kem.ts';
import { defineSuite, type HybridSuite } from './suite.ts';

/** Classic McEliece parameter sets of the NIST Round 4 submission (non `f`, non `pc` variants). */
export type McElieceParameterSet = 'mceliece348864' | 'mceliece460896' | 'mceliece6688128' | 'mceliece6960119' | 'mceliece8192128';

export type McElieceParameters = {
  readonly name: McElieceParameterSet;
  /** Field exponent `m`. */
  readonly m: number;
  /** Code length `n`. */
  readonly n: number;
  /** Error weight `t`. */
  readonly t: number;
  readonly publicKeyLength: number;
  readonly secretKeyLength: number;
  readonly ciphertextLength: number;
  /** NIST category claimed in the Round 4 submission (realistic memory cost model). */
  readonly category: 1 | 3 | 5;
};

/**
 * Derived sizes, Round 4 layout:
 * `pk = mt * ceil((n - mt) / 8)` (systematic matrix T, row by row),
 * `sk = 40 + 2t + (2m - 1) * 2^(m - 4) + n / 8` (delta, pivots, Goppa polynomial, Benes control bits, s),
 * `ct = ceil(mt / 8)` (Round 4 dropped the confirmation hash).
 */
function params(name: McElieceParameterSet, m: number, n: number, t: number, category: 1 | 3 | 5): McElieceParameters {
  const rows = m * t;

  return Object.freeze({
    name,
    m,
    n,
    t,
    publicKeyLength: rows * Math.ceil((n - rows) / 8),
    secretKeyLength: 40 + 2 * t + (2 * m - 1) * 2 ** (m - 4) + n / 8,
    ciphertextLength: Math.ceil(rows / 8),
    category,
  });
}

export const MCELIECE_PARAMETERS: Readonly<Record<McElieceParameterSet, McElieceParameters>> = Object.freeze({
  mceliece348864: params('mceliece348864', 12, 3488, 64, 1),
  mceliece460896: params('mceliece460896', 13, 4608, 96, 3),
  mceliece6688128: params('mceliece6688128', 13, 6688, 128, 5),
  mceliece6960119: params('mceliece6960119', 13, 6960, 119, 5),
  mceliece8192128: params('mceliece8192128', 13, 8192, 128, 5),
});

/** Length of `delta`, the SeededKeyGen input. It is also the KEM part of the tracking key. */
export const MCELIECE_SEED_LENGTH = 32;
export const MCELIECE_SHARED_SECRET_LENGTH = 32;

/**
 * A Classic McEliece implementation. This package does not ship one: there is no audited pure
 * JavaScript Classic McEliece, and a 1.36 MB key makes WASM or native code the realistic choice.
 * The backend must implement the Round 4 algorithms exactly:
 *
 * - `keypair(delta)`: SeededKeyGen from the 32-byte `delta` (deterministic, retries internally).
 * - `encapsulate(pk, randomness?)`: Encap. `randomness` is only for vectors; its meaning is
 *   backend defined (the test shim seeds a SHAKE256 stream with it).
 * - `decapsulate(ct, sk)`: Decap with implicit rejection (never throws on a well-formed `ct`).
 */
export interface McElieceBackend {
  keypair(seed: Uint8Array): { pk: Uint8Array; sk: Uint8Array };
  encapsulate(pk: Uint8Array, randomness?: Uint8Array): { ct: Uint8Array; ss: Uint8Array };
  decapsulate(ct: Uint8Array, sk: Uint8Array): Uint8Array;
}

/**
 * Public key input check. The key is the systematic part `T` of the parity check matrix, `mt` rows of
 * `ceil((n - mt) / 8)` bytes, bits little endian in each byte. Any bit string of that length is a
 * well-formed `T` except that, when `(n - mt) mod 8` is not 0 (only mceliece6960119), the unused high
 * bits of the last byte of every row must be zero. This is a length and encoding check only: it
 * cannot detect a key that is not a real Goppa code.
 */
export function isValidMcEliecePublicKey(pk: Uint8Array, set: McElieceParameters): boolean {
  if (!(pk instanceof Uint8Array) || pk.length !== set.publicKeyLength) {
    return false;
  }

  const rows = set.m * set.t;
  const columns = set.n - rows;
  const usedBits = columns % 8;

  if (usedBits === 0) {
    return true;
  }

  const rowBytes = Math.ceil(columns / 8);
  const padMask = (0xff << usedBits) & 0xff;

  for (let row = 0; row < rows; row++) {
    if ((pk[row * rowBytes + rowBytes - 1]! & padMask) !== 0) {
      return false;
    }
  }

  return true;
}

/** Wrap a backend as a {@link Kem} for one parameter set, with length checks on every input and output. */
export function classicMcEliece(name: McElieceParameterSet, backend: McElieceBackend): Kem {
  const set = MCELIECE_PARAMETERS[name];

  if (set === undefined) {
    throw new StealthError('invalid-suite', `unknown Classic McEliece parameter set ${String(name)}`);
  }

  const kem: Kem = {
    name: set.name,
    // No IANA HPKE KEM identifier is assigned to Classic McEliece. Informational field only.
    hpkeKemId: 0,
    seedLength: MCELIECE_SEED_LENGTH,
    encapsulationKeyLength: set.publicKeyLength,
    decapsulationKeyLength: set.secretKeyLength,
    ciphertextLength: set.ciphertextLength,
    sharedSecretLength: MCELIECE_SHARED_SECRET_LENGTH,
    encapsulationRandomnessLength: 32,
    isValidEncapsulationKey: (pk) => isValidMcEliecePublicKey(pk, set),
    keygen(seed) {
      assertLength(seed, MCELIECE_SEED_LENGTH, `${set.name} seed (delta)`);

      const { pk, sk } = backend.keypair(seed);

      assertLength(pk, set.publicKeyLength, `${set.name} public key`);
      assertLength(sk, set.secretKeyLength, `${set.name} secret key`);

      return { ek: pk, dk: sk };
    },
    encapsulate(pk, randomness) {
      if (!isValidMcEliecePublicKey(pk, set)) {
        throw new StealthError('invalid-encapsulation-key', `${set.name} public key fails the length and padding check`);
      }

      if (randomness !== undefined) {
        assertLength(randomness, 32, `${set.name} encapsulation randomness`);
      }

      const { ct, ss } = backend.encapsulate(pk, randomness);

      assertLength(ct, set.ciphertextLength, `${set.name} ciphertext`);
      assertLength(ss, MCELIECE_SHARED_SECRET_LENGTH, `${set.name} shared secret`);

      return { ct, ss };
    },
    decapsulate(ct, sk) {
      assertLength(ct, set.ciphertextLength, `${set.name} ciphertext`);
      assertLength(sk, set.secretKeyLength, `${set.name} secret key`);

      const ss = backend.decapsulate(ct, sk);

      assertLength(ss, MCELIECE_SHARED_SECRET_LENGTH, `${set.name} shared secret`);

      return ss;
    },
  };

  return Object.freeze(kem);
}

/**
 * Hybrid suite: secp256k1 ECDH and Classic McEliece, same combiner, offset and view tag rules as
 * ERC-8441 schemeId 3. The ERC-6538 entry for this suite is a content-addressed key pointer
 * (`encodePointerMetaAddress`), never the full meta-address.
 *
 * No schemeId is assigned. Pass an unassigned experimental value and do not use it on mainnet.
 * The suite is not registered: call `registerSuite` yourself if `suiteFor` should know it.
 */
export function defineMcElieceSuite(schemeId: number, name: McElieceParameterSet, backend: McElieceBackend): HybridSuite {
  return defineSuite({
    schemeId,
    name: `experimental (direct KEM, hybrid, ${name}, key by content-addressed pointer)`,
    kem: classicMcEliece(name, backend),
    combinerDomain: `pq-stealth/hybrid-payment/v1/${name}`,
  });
}
