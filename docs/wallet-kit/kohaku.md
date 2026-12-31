# Kohaku integration notes

Author: Sirius (@siriusthemaster)

Skeleton: `src/wallet-kit/kohaku.ts` (`createKohakuAdapter`). Shared core: `src/wallet-kit/adapter.ts`.

Status: skeleton only. The points below are assumptions about Kohaku that its team has to confirm. Nothing here was checked with them.

## Mapping

| adapter call | what Kohaku provides |
|---|---|
| `deriveKeys` | `deriveKeys` in `src/derive.ts` uses the same HKDF derivation as `kohaku-stealth`, so one master gives the same keys in both. |
| `exportMetaAddress`, `receiveAddressDisplay` | Same meta-address bytes as `kohaku-stealth` for the same master. |
| `scanAnnouncements` | Logs from the host's provider layer, passed in. |
| `spendKeyFor` | One-time key for the host signer. |

## Not done

- A cross-check against `kohaku-stealth` output for the same master on current upstream code. The README lists a conformance row for the Kohaku package; this kit adds no new claim about it.
- Where the adapter sits in the Kohaku plugin interface.
