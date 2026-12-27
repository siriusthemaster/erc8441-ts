// Offline demo of the wallet adapter kit. Throwaway master, no network, no files written.
import { generateStealthAddress } from '../src/index.ts';
import { createKeystoneAdapter } from '../src/wallet-kit/index.ts';

const master = new Uint8Array(32).fill(7); // test-only value, never a real key
const adapter = createKeystoneAdapter({
  masterSecret: () => master.slice(),
  loadKeygenIndex: () => 0,
  saveKeygenIndex: () => undefined,
});

const { keygenIndex } = adapter.deriveKeys();
const display = adapter.receiveAddressDisplay();
const payment = generateStealthAddress(adapter.exportMetaAddress().bytes);
const matches = adapter.scanAnnouncements([
  {
    stealthAddress: payment.stealthAddress,
    ephemeralPubKey: payment.ephemeralPubKey,
    metadata: new Uint8Array([payment.viewTag]),
  },
]);

console.log(`keygen index   ${keygenIndex}`);
console.log(`receive (short) ${display.short}`);
console.log(`fingerprint    ${display.fingerprint}`);
console.log(`meta-address   ${display.byteLength} bytes`);
console.log(`scan matches   ${matches.length} of 1`);
adapter.close();

if (matches.length !== 1) {
  process.exit(1);
}
