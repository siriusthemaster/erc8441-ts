# Keystone integration notes

Author: Sirius (@siriusthemaster)

Skeleton: `src/wallet-kit/keystone.ts` (`createKeystoneAdapter`). Shared core: `src/wallet-kit/adapter.ts`.

Status: skeleton only. The points below are assumptions about Keystone that its team has to confirm. Nothing here was checked with them.

## Mapping

| adapter call | what Keystone provides |
|---|---|
| `deriveKeys` | A hardware signer keeps its seed on the device. The skeleton takes a 32-byte master. For a device that never exports one, use the split in the next section. |
| `exportMetaAddress`, `receiveAddressDisplay` | The device screen can show `fingerprint` (8 hex digits) so the user compares it with the companion app. The full meta-address travels as animated QR. |
| `scanAnnouncements` | Runs in the companion app with the tracking key only. |
| `spendKeyFor` | Would have to run on the device. The skeleton returns the key to the host, which a hardware wallet may not accept. |

## Not done

- Split custody: `createReceiver({ spendingKey, trackingKey })` in `src/receiver.ts` already takes the tracking key separately, so a companion app can scan without the spend key. The skeleton does not wire this yet.
- Whether the device can derive the HKDF master and ML-KEM keys, and the QR frame budget for a 1634-byte meta-address.
- Signing a spend from a derived one-time key on a device that expects account paths.
