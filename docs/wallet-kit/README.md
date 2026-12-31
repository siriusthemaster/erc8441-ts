# Wallet integration adapter kit

Author: Sirius (@siriusthemaster)

A small interface a wallet implements to offer ERC-8441 scheme 3 receive addresses, plus one skeleton and one notes file per target wallet. Import path: `erc8441-ts/wallet-kit` (source in `src/wallet-kit/`).

Status: skeletons. No wallet team has reviewed them and no contact was made. The notes list assumptions about each wallet that the wallet team has to confirm.

## The interface

`StealthWalletAdapter` in `src/wallet-kit/adapter.ts`:

| call | job | I/O |
|---|---|---|
| `deriveKeys(master, startIndex?)` | schemeId 3 keys from a 32-byte master, returns the keygen index to persist | none |
| `exportMetaAddress()` | meta-address as bytes, hex and `st:<chain>:0x...` | none |
| `receiveAddressDisplay()` | data for the receive screen: uri, short form, 8-digit fingerprint | none |
| `scanAnnouncements(list)` | matches for announcements the wallet fetched itself | none |
| `spendKeyFor(match)` | one-time private key, checked against the stealth address | none |
| `close()` | zero-fills every secret held | none |

Each skeleton (`createKeystoneAdapter`, `createAmbireAdapter`, `createBitcoinComAdapter`, `createKohakuAdapter`) wraps this core and asks the wallet for three things through a `Host`: `masterSecret()`, `loadKeygenIndex()`, `saveKeygenIndex(i)`. Fetching logs and persisting matches stay in the wallet.

## Zero outbound calls and zero writes

`tests/wallet-kit.test.ts` follows the z0r0z/tacit PR 494 rule. While meta-address derivation and receive address display run, `fetch`, `WebSocket`, `XMLHttpRequest`, `EventSource`, `localStorage`, `sessionStorage`, `indexedDB`, `navigator.sendBeacon` and the clipboard are replaced with traps that count and throw. The test asserts the count is 0 for all four skeletons. A second test fails if any file in `src/wallet-kit/` mentions a network, fs, storage or clipboard API. The only write path in the kit is the host's `saveKeygenIndex`, called inside `deriveKeys` and nowhere else.

## Wallet notes

- [Bitcoin.com wallet](bitcoin-com.md)
- [Keystone](keystone.md)
- [Ambire](ambire.md)
- [Kohaku](kohaku.md)

## Start

[QUICKSTART.md](QUICKSTART.md)
