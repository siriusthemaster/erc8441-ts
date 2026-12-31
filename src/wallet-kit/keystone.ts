import { createStealthWalletAdapter, type StealthWalletAdapter, type WalletProfile } from './adapter.ts';

/** Keystone profile. Integration notes: docs/wallet-kit/keystone.md */
export const KEYSTONE_PROFILE: WalletProfile = {
  id: 'keystone',
  displayName: 'Keystone',
  chain: 'eth',
};

/**
 * What Keystone has to supply. Both calls stay inside the wallet: the adapter never fetches
 * announcements and never persists anything.
 */
export type KeystoneHost = {
  /** A 32-byte master from the wallet keystore. Do not log it. */
  masterSecret(): Uint8Array;
  /** The last persisted keygen index, 0 for a new wallet. */
  loadKeygenIndex(): number;
  /** Persist the index returned by deriveKeys. Called once per derivation, outside the meta-address path. */
  saveKeygenIndex(index: number): void;
};

/** Skeleton adapter for Keystone. See the notes file for what is still the wallet team's work. */
export function createKeystoneAdapter(host: KeystoneHost): StealthWalletAdapter {
  const adapter = createStealthWalletAdapter(KEYSTONE_PROFILE);
  const inner = adapter.deriveKeys;

  return Object.freeze({
    ...adapter,
    deriveKeys(master: Uint8Array = host.masterSecret(), startIndex: number = host.loadKeygenIndex()): { keygenIndex: number } {
      const result = inner(master, startIndex);

      host.saveKeygenIndex(result.keygenIndex);

      return result;
    },
  });
}
