import { keccak_256 } from '@noble/hashes/sha3.js';

import { bytesToBigInt, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.ts';
import { checksumAddress } from './curve.ts';
import { StealthError } from './errors.ts';
import type { Eip1193Like } from './poisoning.ts';

/**
 * Reader side of the Post-Quantum Account Facts ERC (ethereum/ERCs PR 2327, draft by soli0x): does
 * an account really need a post-quantum signature to move its funds? Runs the ERC's tracker
 * procedure over `eth_getCode` and `eth_call` at one block. Reads only, never signs or sends.
 */

const sel = (signature: string): Uint8Array => keccak_256(utf8ToBytes(signature)).slice(0, 4);

export const PQ_ACCOUNT_FUNCTIONS: readonly string[] = Object.freeze([
  'pqScheme()',
  'pqKeyCommitment()',
  'pqKeyIndex()',
  'classicalAuthorities()',
  'classicalCosigners()',
  'upgradeAuthorities()',
]);

/** ERC-165 id of `IPostQuantumAccount`: the XOR of its six selectors. */
export const PQ_ACCOUNT_INTERFACE_ID: Hex = toHex(
  PQ_ACCOUNT_FUNCTIONS.map(sel).reduce((acc, s) => acc.map((b, i) => b ^ s[i]!), new Uint8Array(4)),
);
const ERC165_ID = '0x01ffc9a7';

/** The ERC's labels, in the order of its tracker procedure. */
export type PqAccountLabel = 'classical' | 'not-stated' | 'upgradeable-by-others' | 'hybrid' | 'post-quantum-only';

export type PqAccountFacts = {
  pqScheme: string;
  pqKeyCommitment: Hex;
  pqKeyIndex: bigint;
  classicalAuthorities: Hex[];
  classicalCosigners: Hex[];
  upgradeAuthorities: Hex[];
};

export type PqAccountReport = {
  account: Hex;
  block: string;
  label: PqAccountLabel;
  /** The tracker step that decided the label (1 to 6). */
  step: 1 | 2 | 3 | 4 | 5 | 6;
  /** One line a wallet or explorer can show. */
  reason: string;
  /** The delegate from `0xef0100 || delegate` (EIP-7702) or `0xef0101 || delegate` (EIP-7851), or null. */
  delegate: Hex | null;
  /** The 3-byte delegation prefix in the raw code: `0xef0100` (ECDSA enabled), `0xef0101` (ECDSA disabled), or null. */
  delegationPrefix: '0xef0100' | '0xef0101' | null;
  /** EIP-7851: the raw code is `0xef0101 || delegate`, so the EOA key can no longer send transactions or sign 7702 authorizations. */
  ecdsaDisabled: boolean;
  /**
   * ECDSA is disabled at the protocol level but `ecRecover` still returns the address, so contracts that check
   * signatures themselves (ERC-2612 `permit`, ERC-1271 code that recovers against the account) still accept the old
   * key. False once EIP-8151 is active (pass `ecrecoverRestricted`).
   */
  residualEcrecover: boolean;
  /** The account has no code at all: a plain EOA. */
  plainEoa: boolean;
  /** keccak256 of the runtime code (of the delegate for a 7702 account). */
  codeHash: Hex | null;
  /** The code hash is on the caller's list of reviewed implementations. The ERC requires saying so when it is not. */
  reviewed: boolean;
  /** What the account (or its delegate) states, when it answers. Claims made by code, not verified facts. */
  facts: PqAccountFacts | null;
  /** Addresses named by step 3 or 4, the keys that break a post-quantum label. */
  breakingAddresses: Hex[];
  /** True only for `post-quantum-only` on reviewed code: spending needs a post-quantum signature. */
  spendingPostQuantum: boolean;
};

export type ReadPqAccountOptions = {
  /** Block tag or number. Default `latest`. The ERC labels an account at a stated block. */
  block?: string;
  /** keccak256 code hashes of implementations the caller has reviewed. */
  reviewedCodeHashes?: readonly string[];
  /** EIP-8151 is active at `block`: `ecRecover` returns nothing for an address whose code is not empty or `0xef0100 || delegate`. */
  ecrecoverRestricted?: boolean;
};

const ECDSA_ENABLED_PREFIX = '0xef0100';
const ECDSA_DISABLED_PREFIX = '0xef0101';

/**
 * Reads a 23-byte delegation indicator from raw code: `0xef0100 || delegate` (EIP-7702, ECDSA enabled) or
 * `0xef0101 || delegate` (EIP-7851, ECDSA disabled). Anything else, including empty code, is not a delegation.
 */
export function parseDelegationIndicator(code: string | null | undefined): { prefix: '0xef0100' | '0xef0101'; delegate: Hex } | null {
  if (typeof code !== 'string') {
    return null;
  }

  const hex = code.toLowerCase();

  if (hex.length !== 2 + 46 || !/^0x[0-9a-f]+$/u.test(hex)) {
    return null;
  }

  const prefix = hex.slice(0, 8);

  if (prefix !== ECDSA_ENABLED_PREFIX && prefix !== ECDSA_DISABLED_PREFIX) {
    return null;
  }

  return { prefix, delegate: `0x${hex.slice(8)}` as Hex };
}

// ------------------------------------------------------------------ ABI decoding

function word(data: Uint8Array, at: number): bigint {
  if (at + 32 > data.length) {
    throw new StealthError('invalid-abi', 'return data too short');
  }

  return bytesToBigInt(data.slice(at, at + 32));
}

function decodeAddressArray(data: Uint8Array): Hex[] {
  const offset = Number(word(data, 0));
  const length = Number(word(data, offset));

  if (length > 256) {
    throw new StealthError('invalid-abi', 'address list longer than 256');
  }

  const out: Hex[] = [];

  for (let i = 0; i < length; i++) {
    const value = word(data, offset + 32 + i * 32);

    if (value >> 160n !== 0n) {
      throw new StealthError('invalid-abi', 'address word has dirty high bits');
    }

    out.push(checksumAddress(data.slice(offset + 32 + i * 32 + 12, offset + 64 + i * 32)));
  }

  return out;
}

function decodeString(data: Uint8Array): string {
  const offset = Number(word(data, 0));
  const length = Number(word(data, offset));

  if (offset + 32 + length > data.length || length > 255) {
    throw new StealthError('invalid-abi', 'string runs past the return data or is longer than 255 bytes');
  }

  return new TextDecoder('utf-8', { fatal: true }).decode(data.slice(offset + 32, offset + 32 + length));
}

function decodeBool(data: Uint8Array): boolean {
  if (data.length < 32) {
    return false;
  }

  return word(data, 0) === 1n;
}

// ------------------------------------------------------------------ the procedure

/** The tracker procedure over code and facts already read. Pure, no RPC. */
export function labelPqAccount(
  account: string,
  code: string,
  facts: PqAccountFacts | null,
  options: { block?: string; codeHash?: Hex | null; reviewed?: boolean; ecrecoverRestricted?: boolean } = {},
): PqAccountReport {
  const accountHex = checksumAddress(fromHex(account));
  const indicator = parseDelegationIndicator(code);
  const ecdsaDisabled = indicator?.prefix === ECDSA_DISABLED_PREFIX;
  const residualEcrecover = ecdsaDisabled && !(options.ecrecoverRestricted ?? false);
  const plainEoa = code === '0x' || code === '';
  const base = {
    account: accountHex,
    block: options.block ?? 'latest',
    delegate: indicator === null ? null : checksumAddress(fromHex(indicator.delegate)),
    delegationPrefix: indicator?.prefix ?? null,
    ecdsaDisabled,
    residualEcrecover,
    plainEoa,
    codeHash: options.codeHash ?? null,
    reviewed: options.reviewed ?? false,
    facts,
  };
  const done = (label: PqAccountLabel, step: PqAccountReport['step'], reason: string, breaking: Hex[] = []): PqAccountReport => {
    let shown = label === 'post-quantum-only' && !base.reviewed ? `${reason} (claims of unreviewed code, not verified)` : reason;

    if (label === 'post-quantum-only' && residualEcrecover) {
      shown += '; the old key still passes ecRecover in contracts that check signatures themselves (permit) until EIP-8151';
    }

    return {
      ...base,
      label,
      step,
      reason: shown,
      breakingAddresses: breaking,
      spendingPostQuantum: label === 'post-quantum-only' && base.reviewed && !residualEcrecover,
    };
  };

  // Step 1 reads the raw code, never the delegate's answers. 0xef0100: the EOA key can still send or re-delegate.
  // 0xef0101 (EIP-7851): that key is disabled for transactions and authorizations, so the label comes from the
  // facts the delegate states for the account, like any other code.
  if (indicator !== null && !ecdsaDisabled) {
    return done('classical', 1, 'EIP-7702 delegated EOA: its secp256k1 key can always send directly or re-delegate', [accountHex]);
  }

  if (facts === null) {
    return done(
      'not-stated',
      2,
      plainEoa ? 'plain EOA: controlled by its secp256k1 key, states no post-quantum facts' : 'account does not implement IPostQuantumAccount',
    );
  }

  if (facts.classicalAuthorities.length > 0) {
    return done('classical', 3, 'an ECDSA key alone can move the funds', facts.classicalAuthorities);
  }

  const others = facts.upgradeAuthorities.filter((a) => a.toLowerCase() !== accountHex.toLowerCase());

  if (others.length > 0) {
    return done('upgradeable-by-others', 4, `code or validation can be changed by ${others.join(', ')}`, others);
  }

  if (facts.classicalCosigners.length > 0) {
    return done('hybrid', 5, 'needs an ECDSA and a post-quantum signature together; ECDSA footprint stays on chain');
  }

  return done('post-quantum-only', 6, `post-quantum only (${facts.pqScheme || 'scheme not named'})`);
}

/**
 * Reads code, ERC-165 and the six facts at one block over an EIP-1193 provider, then labels the
 * account. For a 7702 account (`0xef0100`) the facts are read from the account (they run as its delegate) and
 * reported, but step 1 decides the label from the code alone, as the ERC requires. For an EIP-7851 account
 * (`0xef0101`, ECDSA disabled) the same facts decide the label.
 */
export async function readPqAccountFacts(provider: Eip1193Like, account: string, options: ReadPqAccountOptions = {}): Promise<PqAccountReport> {
  const block = options.block ?? 'latest';
  const code = String((await provider.request({ method: 'eth_getCode', params: [account, block] })) ?? '0x').toLowerCase();
  const indicator = parseDelegationIndicator(code);
  let implCode = code;

  if (indicator !== null) {
    implCode = String((await provider.request({ method: 'eth_getCode', params: [indicator.delegate, block] })) ?? '0x').toLowerCase();
  }

  const codeHash = implCode === '0x' ? null : toHex(keccak_256(fromHex(implCode)));
  const reviewed = codeHash !== null && (options.reviewedCodeHashes ?? []).some((h) => h.toLowerCase() === codeHash.toLowerCase());
  const call = async (data: Uint8Array): Promise<Uint8Array | null> => {
    try {
      const out = await provider.request({ method: 'eth_call', params: [{ to: account, data: toHex(data) }, block] });

      return typeof out === 'string' ? fromHex(out) : null;
    } catch {
      return null;
    }
  };
  const supports = async (id: string): Promise<boolean> => {
    const out = await call(new Uint8Array([...sel('supportsInterface(bytes4)'), ...fromHex(id), ...new Uint8Array(28)]));

    return out !== null && decodeBool(out);
  };

  let facts: PqAccountFacts | null = null;

  if (code !== '0x' && (await supports(ERC165_ID)) && !(await supports('0xffffffff')) && (await supports(PQ_ACCOUNT_INTERFACE_ID))) {
    const [scheme, commitment, index, authorities, cosigners, upgraders] = await Promise.all(PQ_ACCOUNT_FUNCTIONS.map((f) => call(sel(f))));

    if (scheme && commitment && index && authorities && cosigners && upgraders) {
      try {
        facts = {
          pqScheme: decodeString(scheme),
          pqKeyCommitment: toHex(commitment.slice(0, 32)),
          pqKeyIndex: word(index, 0),
          classicalAuthorities: decodeAddressArray(authorities),
          classicalCosigners: decodeAddressArray(cosigners),
          upgradeAuthorities: decodeAddressArray(upgraders),
        };
      } catch {
        facts = null; // malformed answers count as not stated
      }
    }
  }

  return labelPqAccount(account, code, facts, { block, codeHash, reviewed, ecrecoverRestricted: options.ecrecoverRestricted ?? false });
}
