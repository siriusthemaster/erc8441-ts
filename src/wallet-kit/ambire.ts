import { createStealthWalletAdapter, type StealthWalletAdapter, type WalletProfile } from './adapter.ts';

/** Ambire profile. Integration notes: docs/wallet-kit/ambire.md */
export const AMBIRE_PROFILE: WalletProfile = {
  id: 'ambire',
  displayName: 'Ambire',
  chain: 'eth',
};

/**
 * What Ambire has to supply. Both calls stay inside the wallet: the adapter never fetches
 * announcements and never persists anything.
 */
export type AmbireHost = {
  /** A 32-byte master from the wallet keystore. Do not log it. */
  masterSecret(): Uint8Array;
  /** The last persisted keygen index, 0 for a new wallet. */
  loadKeygenIndex(): number;
  /** Persist the index returned by deriveKeys. Called once per derivation, outside the meta-address path. */
  saveKeygenIndex(index: number): void;
};

/** Skeleton adapter for Ambire. See the notes file for what is still the wallet team's work. */
export function createAmbireAdapter(host: AmbireHost): StealthWalletAdapter {
  const adapter = createStealthWalletAdapter(AMBIRE_PROFILE);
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
