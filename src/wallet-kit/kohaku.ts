import { createStealthWalletAdapter, type StealthWalletAdapter, type WalletProfile } from './adapter.ts';

/** Kohaku profile. Integration notes: docs/wallet-kit/kohaku.md */
export const KOHAKU_PROFILE: WalletProfile = {
  id: 'kohaku',
  displayName: 'Kohaku',
  chain: 'eth',
};

/**
 * What Kohaku has to supply. Both calls stay inside the wallet: the adapter never fetches
 * announcements and never persists anything.
 */
export type KohakuHost = {
  /** A 32-byte master from the wallet keystore. Do not log it. */
  masterSecret(): Uint8Array;
  /** The last persisted keygen index, 0 for a new wallet. */
  loadKeygenIndex(): number;
  /** Persist the index returned by deriveKeys. Called once per derivation, outside the meta-address path. */
  saveKeygenIndex(index: number): void;
};

/** Skeleton adapter for Kohaku. See the notes file for what is still the wallet team's work. */
export function createKohakuAdapter(host: KohakuHost): StealthWalletAdapter {
  const adapter = createStealthWalletAdapter(KOHAKU_PROFILE);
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
