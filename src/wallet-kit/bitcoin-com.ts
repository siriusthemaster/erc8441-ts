import { createStealthWalletAdapter, type StealthWalletAdapter, type WalletProfile } from './adapter.ts';

/** Bitcoin.com wallet profile. Integration notes: docs/wallet-kit/bitcoin-com.md */
export const BITCOIN_COM_PROFILE: WalletProfile = {
  id: 'bitcoin-com',
  displayName: 'Bitcoin.com wallet',
  chain: 'eth',
};

/**
 * What Bitcoin.com wallet has to supply. Both calls stay inside the wallet: the adapter never fetches
 * announcements and never persists anything.
 */
export type BitcoinComHost = {
  /** A 32-byte master from the wallet keystore. Do not log it. */
  masterSecret(): Uint8Array;
  /** The last persisted keygen index, 0 for a new wallet. */
  loadKeygenIndex(): number;
  /** Persist the index returned by deriveKeys. Called once per derivation, outside the meta-address path. */
  saveKeygenIndex(index: number): void;
};

/** Skeleton adapter for Bitcoin.com wallet. See the notes file for what is still the wallet team's work. */
export function createBitcoinComAdapter(host: BitcoinComHost): StealthWalletAdapter {
  const adapter = createStealthWalletAdapter(BITCOIN_COM_PROFILE);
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
