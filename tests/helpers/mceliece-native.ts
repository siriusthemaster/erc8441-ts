import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';

import { MCELIECE_PARAMETERS, type McElieceBackend, type McElieceParameterSet } from '../../src/index.ts';

/**
 * Test-only native backend: the PQClean clean Classic McEliece code behind tools/mceliece-shim.
 * Build it with `PQCLEAN=/path/to/PQClean sh tools/mceliece-shim/build.sh`. Without the binaries the
 * native tests are skipped and every other test still runs.
 */
const DIR = process.env.MCELIECE_SHIM_DIR ?? fileURLToPath(new URL('../../tools/mceliece-shim/bin', import.meta.url));

export function shimPath(set: McElieceParameterSet): string {
  return `${DIR}/${set}`;
}

export function hasShim(set: McElieceParameterSet): boolean {
  return existsSync(shimPath(set));
}

function run(set: McElieceParameterSet, mode: string, input: Uint8Array): Uint8Array {
  return new Uint8Array(execFileSync(shimPath(set), [mode], { input, maxBuffer: 8 * 1024 * 1024 }));
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;

  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }

  return out;
}

/** Keygen takes seconds for the large sets, so key pairs are memoized per seed (keygen is deterministic). */
const keypairs = new Map<string, { pk: Uint8Array; sk: Uint8Array }>();

export function nativeBackend(set: McElieceParameterSet): McElieceBackend & { calls: { keypair: number; encapsulate: number; decapsulate: number } } {
  const p = MCELIECE_PARAMETERS[set];
  const calls = { keypair: 0, encapsulate: 0, decapsulate: 0 };

  return {
    calls,
    keypair(seed) {
      calls.keypair++;
      const memo = `${set}:${Buffer.from(seed).toString('hex')}`;
      let pair = keypairs.get(memo);

      if (pair === undefined) {
        const out = run(set, 'keypair', seed);

        pair = { pk: out.slice(0, p.publicKeyLength), sk: out.slice(p.publicKeyLength) };
        keypairs.set(memo, pair);
      }

      return { pk: pair.pk.slice(), sk: pair.sk.slice() };
    },
    encapsulate(pk, randomness) {
      calls.encapsulate++;
      const out = run(set, 'enc', concat(pk, randomness ?? new Uint8Array(randomBytes(32))));

      return { ct: out.slice(0, p.ciphertextLength), ss: out.slice(p.ciphertextLength) };
    },
    decapsulate(ct, sk) {
      calls.decapsulate++;

      return run(set, 'dec', concat(ct, sk));
    },
  };
}

/** A backend that must never be called: for tests of the pure parts (lengths, pointers, CIDs). */
export const unusedBackend: McElieceBackend = {
  keypair: () => {
    throw new Error('backend not available in this test');
  },
  encapsulate: () => {
    throw new Error('backend not available in this test');
  },
  decapsulate: () => {
    throw new Error('backend not available in this test');
  },
};
