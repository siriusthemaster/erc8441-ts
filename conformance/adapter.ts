/**
 * The interface an ERC-8441 scheme 3 implementation exposes to the conformance suite.
 * Every byte string is `0x`-prefixed hex. Methods may be sync or async.
 *
 * - `keygen` and `send` MUST throw on input the ERC says is an error.
 * - `scan` MUST return `false` (and MUST NOT throw) for anything the ERC says is a skip, including
 *   malformed announcements. It returns `true` only for a payment to these keys.
 */
export type Hex = `0x${string}`;

export type Announcement = { stealthAddress: Hex; ephemeralPubKey: Hex; metadata: Hex };

export type Erc8441Adapter = {
  /** Shown in the report. */
  name: string;
  /** Section 2 keygen from the 128-byte seed. `spendingKey` is spending_sk, `trackingKey` is viewing_ec || d || z (96 B). */
  keygen(seed: Hex): Awaitable<{ metaAddress: Hex; trackingKey: Hex; spendingKey: Hex }>;
  /** generateStealthAddress with fixed randomness: `esk` (32 B secp256k1 scalar) and `m` (32 B ML-KEM encapsulation randomness). */
  send(metaAddress: Hex, randomness: { esk: Hex; m: Hex }): Awaitable<{ stealthAddress: Hex; ephemeralPubKey: Hex; viewTag: number }>;
  /** checkStealthAddress: is this announcement a payment to these keys? */
  scan(keys: { trackingKey: Hex; spendingPublicKey: Hex }, announcement: Announcement): Awaitable<boolean>;
  /** computeStealthKey: the one-time private key for a payment to these keys. */
  stealthKey(keys: { trackingKey: Hex; spendingKey: Hex }, announcement: Omit<Announcement, 'metadata'>): Awaitable<Hex>;
  /** Optional cleanup (the stdio adapter closes its child process). */
  close?(): Awaitable<void>;
};

type Awaitable<T> = T | Promise<T>;
