# Bitcoin.com wallet integration notes

Author: Sirius (@siriusthemaster)

Skeleton: `src/wallet-kit/bitcoin-com.ts` (`createBitcoinComAdapter`). Shared core: `src/wallet-kit/adapter.ts`.

Status: skeleton only. The points below are assumptions about Bitcoin.com wallet that its team has to confirm. Nothing here was checked with them.

## Mapping

| adapter call | what Bitcoin.com wallet provides |
|---|---|
| `deriveKeys` | A 32-byte master from the wallet keystore through `masterSecret()`. Use a dedicated derivation path or label so the stealth master is separate from account keys. |
| `exportMetaAddress`, `receiveAddressDisplay` | A receive screen that shows the `st:eth:0x...` text and a QR of `uri`. `short` and `fingerprint` fit a small label. |
| `scanAnnouncements` | Announcer logs fetched by the wallet backend and passed in. The kit does no fetching. |
| `spendKeyFor` | One-time key handed to the existing EVM signer. |

## Not done

- The meta-address is long, so a QR needs a high capacity version or a chunked or file share. Decide the display format with the wallet UI team.
- Where the keygen index is stored (cloud backup or local only).
- Any Bitcoin side flow is out of scope: this package is ERC-8441 on EVM only.
