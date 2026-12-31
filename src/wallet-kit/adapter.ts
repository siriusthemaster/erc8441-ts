import { sha256 } from '@noble/hashes/sha2.js';

import { toHex, type Hex } from '../bytes.ts';
import { StealthError } from '../errors.ts';
import { deriveKeys } from '../derive.ts';
import { metaAddressToUri, decodeMetaAddress } from '../meta.ts';
import { createReceiver, type Receiver } from '../receiver.ts';
import type { AnnouncementFields, Match } from '../scanner.ts';

/** Static facts a wallet profile contributes. Nothing here is read from a network or a disk. */
export type WalletProfile = {
  /** Stable lowercase id, for example `keystone`. */
  id: string;
  displayName: string;
  /** Chain label used in the `st:<chain>:0x...` text form. */
  chain: string;
};

/** What a wallet screen shows for "receive". Pure data, built from the meta-address only. */
export type ReceiveDisplay = {
  /** `st:<chain>:0x` plus the hex of the meta-address. This is the string to share or encode as a QR. */
  uri: string;
  hex: Hex;
  chain: string;
  /** Short form for a small screen: prefix, first 8 and last 8 hex digits. Not a payable address. */
  short: string;
  /** First 4 bytes of SHA-256 of the meta-address, as `xxxx xxxx`, for out-of-band comparison. */
  fingerprint: string;
  byteLength: number;
};

export type ExportedMetaAddress = {
  bytes: Uint8Array;
  hex: Hex;
  uri: string;
};

/**
 * The four calls a wallet needs. Derivation, export and display never touch the network or any
 * storage; the wallet decides where announcements come from and where state is persisted.
 */
export type StealthWalletAdapter = {
  readonly profile: WalletProfile;
  /** Derive schemeId 3 keys from a 32-byte master the wallet already holds. Returns the keygen index to persist. */
  deriveKeys(master: Uint8Array, startIndex?: number): { keygenIndex: number };
  exportMetaAddress(): ExportedMetaAddress;
  scanAnnouncements(announcements: Iterable<AnnouncementFields>): Match[];
  receiveAddressDisplay(): ReceiveDisplay;
  /** One-time private key for a match, checked against its stealth address. Spending stays with the wallet signer. */
  spendKeyFor(match: Match): Uint8Array;
  /** Zero-fills every secret the adapter holds. Calls after it throw. */
  close(): void;
};

/** Pure: build the receive screen data from a meta-address. */
export function buildReceiveDisplay(metaAddress: Uint8Array, chain: string): ReceiveDisplay {
  const meta = decodeMetaAddress(metaAddress);
  const uri = metaAddressToUri(meta, chain);
  const hex = toHex(metaAddress);
  const digest = toHex(sha256(metaAddress)).slice(2, 10);
  const body = hex.slice(2);

  return {
    uri,
    hex,
    chain,
    short: `st:${chain}:0x${body.slice(0, 8)}...${body.slice(-8)}`,
    fingerprint: `${digest.slice(0, 4)} ${digest.slice(4, 8)}`,
    byteLength: metaAddress.length,
  };
}

/** Shared implementation behind every wallet skeleton. */
export function createStealthWalletAdapter(profile: WalletProfile): StealthWalletAdapter {
  let receiver: Receiver | null = null;

  const live = (): Receiver => {
    if (receiver === null || receiver.closed) {
      throw new StealthError('invalid-key', `${profile.id} adapter has no keys: call deriveKeys first, or it was closed`);
    }

    return receiver;
  };

  return Object.freeze({
    profile,
    deriveKeys(master: Uint8Array, startIndex: number = 0): { keygenIndex: number } {
      receiver?.close();

      const derived = deriveKeys(master, startIndex);

      try {
        receiver = createReceiver({ spendingKey: derived.masterKey, trackingKey: derived.trackingKey });
      } finally {
        derived.masterKey.fill(0);
        derived.trackingKey.fill(0);
      }

      return { keygenIndex: derived.keygenIndex };
    },
    exportMetaAddress(): ExportedMetaAddress {
      const current = live();
      const bytes = current.publicMetaAddress;

      return { bytes, hex: current.publicMetaAddressHex, uri: buildReceiveDisplay(bytes, profile.chain).uri };
    },
    scanAnnouncements(announcements: Iterable<AnnouncementFields>): Match[] {
      return live().scan(announcements);
    },
    receiveAddressDisplay(): ReceiveDisplay {
      return buildReceiveDisplay(live().publicMetaAddress, profile.chain);
    },
    spendKeyFor(match: Match): Uint8Array {
      return live().deriveStealthKey(match);
    },
    close(): void {
      receiver?.close();
    },
  });
}
