import { expand, extract } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { mnemonicToSeedSync, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

import { concatBytes, utf8ToBytes } from './bytes.ts';
import { StealthError } from './errors.ts';

/**
 * ERC-8499 (Hash-Based Key Derivation from BIP-39), the parts this package needs: the root secret `R`
 * of a phrase and application secrets under it. Hash functions only: no BIP-32 and no elliptic
 * curve, so a quantum break of the phrase's ECDSA keys reveals nothing derived here.
 *
 * Only the English wordlist is supported, which ERC-8499 allows.
 */

export const ERC8499_SALT = 'HBKD/v1';
export const ERC8499_ROOT_LENGTH = 64;
export const ERC8499_PURPOSE_STATELESS = 0x01;
export const ERC8499_PURPOSE_STATEFUL = 0x02;
export const ERC8499_PURPOSE_APP_SECRET = 0x03;
const MAX_ACCOUNT = 0xffff_ffff;
const MIN_LENGTH = 32;
const MAX_LENGTH = 16_320;

/**
 * Brings what a user typed into the form ERC-8499 hashes: NFKD, lower case, single spaces. Throws on a
 * word outside the English list or a failed BIP-39 checksum (ERC-8499 MUST reject both).
 */
export function normalizePhrase(phrase: string): string {
  const normalized = phrase.normalize('NFKD').trim().toLowerCase().split(/\s+/).join(' ');

  if (!validateMnemonic(normalized, wordlist)) {
    throw new StealthError('invalid-key', 'not a valid BIP-39 phrase (English list) with a correct checksum');
  }

  return normalized;
}

/** `R = HKDF-Extract(salt = "HBKD/v1", IKM = BIP39-Seed(M, P))`, 64 bytes. Secret. */
export function erc8499Root(phrase: string, passphrase = ''): Uint8Array {
  const seed = mnemonicToSeedSync(normalizePhrase(phrase), passphrase);

  return hkdfExtract(seed);
}

/** `R` from at least 32 bytes of CSPRNG input, for a key holder without a phrase. */
export function erc8499RandomRoot(ikm: Uint8Array): Uint8Array {
  if (ikm.length < 32) {
    throw new StealthError('invalid-length', 'ERC-8499 random input must be at least 32 bytes');
  }

  return hkdfExtract(ikm);
}

/** `info = purpose || be32(account) || be16(L) || len8(name) || name || tail`. */
export function erc8499Info(purpose: number, account: number, length: number, name: Uint8Array, tail: Uint8Array = new Uint8Array()): Uint8Array {
  if (!Number.isInteger(account) || account < 0 || account > MAX_ACCOUNT) {
    throw new StealthError('invalid-length', 'ERC-8499 account must be an integer in [0, 2^32 - 1]');
  }

  if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
    throw new StealthError('invalid-length', `ERC-8499 length must be in [${MIN_LENGTH}, ${MAX_LENGTH}]`);
  }

  if (name.length < 1 || name.length > 255) {
    throw new StealthError('invalid-length', 'ERC-8499 name or label must be 1 to 255 bytes');
  }

  const head = new Uint8Array(8);
  const view = new DataView(head.buffer);

  view.setUint8(0, purpose);
  view.setUint32(1, account, false);
  view.setUint16(5, length, false);
  view.setUint8(7, name.length);

  return concatBytes(head, name, tail);
}

/** `secret = HKDF-Expand(R, 0x03 || be32(account) || be16(L) || len8(label) || label, L)`. Secret. */
export function erc8499AppSecret(root: Uint8Array, label: string, account = 0, length = 32): Uint8Array {
  assertRoot(root);

  const info = erc8499Info(ERC8499_PURPOSE_APP_SECRET, account, length, utf8ToBytes(label));

  return expand(sha512, root, info, length);
}

function hkdfExtract(ikm: Uint8Array): Uint8Array {
  return extract(sha512, ikm, utf8ToBytes(ERC8499_SALT));
}

function assertRoot(root: Uint8Array): void {
  if (root.length !== ERC8499_ROOT_LENGTH) {
    throw new StealthError('invalid-length', 'ERC-8499 root must be 64 bytes');
  }
}
