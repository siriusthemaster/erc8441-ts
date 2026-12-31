# Ambire integration notes

Author: Sirius (@siriusthemaster)

Skeleton: `src/wallet-kit/ambire.ts` (`createAmbireAdapter`). Shared core: `src/wallet-kit/adapter.ts`.

Status: skeleton only. The points below are assumptions about Ambire that its team has to confirm. Nothing here was checked with them.

## Mapping

| adapter call | what Ambire provides |
|---|---|
| `deriveKeys` | A master from the wallet keystore through `masterSecret()`. |
| `exportMetaAddress`, `receiveAddressDisplay` | A "stealth receive" view next to the normal receive address, with `uri` and `fingerprint`. |
| `scanAnnouncements` | Announcer logs fetched by the wallet and passed in. |
| `spendKeyFor` | The one-time key is a plain EOA key. Moving funds from it to a smart account is the wallet's flow. |

## Not done

- Smart-account specifics: how swept funds reach the Ambire account and who pays gas from a fresh stealth address.
- Account versus signer key separation for the stealth master.
- Accounts that exist on several chains: use `scanAnnouncementsByChain` from `src/receiver.ts` for per-chain deduplication.
