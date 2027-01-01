/**
 * Local, offline example of the ERC-8441 wallet adapter and the ERC-5564 migration.
 *
 *   npm run example:adapter
 *
 * No network, no storage, no clipboard. The "node" here is simulated: the deployment observation
 * is the mock Announcer and Registry code from tests/fixtures/erc5564-mocks.json, as a local anvil
 * chain (chain id 31337, not a fork) would return it, and the logs are built from the calls a
 * sender would send. Every key is a disposable example constant: never use these keys for funds.
 *
 * Author: Sirius (@siriusthemaster)
 */
import process from 'node:process';

import { encodeArguments, bytes as abiBytes, decodeBytesAt } from '../src/abi.ts';
import { bytesToBigInt, fromHex, toHex, type Hex } from '../src/bytes.ts';
import {
  ANNOUNCEMENT_TOPIC,
  ANNOUNCER,
  codeHash,
  createWalletAdapter,
  EXPORT_CONFIRMATIONS,
  REGISTRY,
  type CallRequest,
  type DeploymentPin,
  type RpcLog,
  type WalletAdapter,
} from '../src/index.ts';
import mocks from '../tests/fixtures/erc5564-mocks.json' with { type: 'json' };

const tty = process.stdout.isTTY === true;

/** The one status line. On a terminal it is rewritten in place; otherwise each step is logged once. */
function showStatus(adapter: WalletAdapter): void {
  const { stage, text } = adapter.status();
  const line = `status [${stage}] ${text}`;

  if (tty) process.stdout.write(`\r\u001b[2K${line}`);
  else process.stdout.write(`${line}\n`);
}

function print(text: string): void {
  process.stdout.write(`${tty ? '\n' : ''}${text}\n`);
}

function showActions(adapter: WalletAdapter): void {
  for (const [name, state] of Object.entries(adapter.actions())) {
    print(`  action ${name}: ${state.enabled ? 'enabled' : `disabled (${state.reason})`}`);
  }
}

/** The `Announcement` log an ERC-5564 Announcer emits for `call`, sent by `caller`. */
function simulatedLog(call: CallRequest, caller: string, blockNumber: number): RpcLog {
  const args = fromHex(call.data).slice(4);
  const word = (value: bigint): Hex => `0x${value.toString(16).padStart(64, '0')}`;

  return {
    address: call.to,
    topics: [ANNOUNCEMENT_TOPIC, word(bytesToBigInt(args.slice(0, 32))), word(bytesToBigInt(args.slice(32, 64))), word(BigInt(caller))],
    data: toHex(encodeArguments([abiBytes(decodeBytesAt(args, 64)), abiBytes(decodeBytesAt(args, 96))])),
    blockNumber: `0x${blockNumber.toString(16)}`,
    logIndex: '0x0',
  };
}

const example = (label: string): Uint8Array => new TextEncoder().encode(label.padEnd(32, '.').slice(0, 32));

const pin: DeploymentPin = {
  label: 'local anvil 31337 (not a fork)',
  chainId: 31337,
  announcer: ANNOUNCER,
  registry: REGISTRY,
  announcerCodeHash: codeHash(mocks.contracts.ERC5564Announcer.runtimeBytecode),
  registryCodeHash: codeHash(mocks.contracts.ERC6538Registry.runtimeBytecode),
};
const observation = { chainId: '0x7a69', announcerCode: mocks.contracts.ERC5564Announcer.runtimeBytecode, registryCode: mocks.contracts.ERC6538Registry.runtimeBytecode };

// 1. An existing ERC-5564 wallet migrates. The KEM secret is new randomness in a real wallet.
const wallet = createWalletAdapter({
  erc5564: { spendingKey: example('example legacy spending key'), viewingKey: example('example legacy viewing key'), kemSecret: example('example kem secret') },
});

showStatus(wallet);
print(`  ${wallet.kem}, schemeId ${wallet.schemeId}, migrated from ERC-5564: ${wallet.migrated}`);
print('  before deployment verification:');
showActions(wallet);

// 2. Verify the chain and the deployment before anything is displayed.
wallet.useDeployment(pin, observation);
showStatus(wallet);

const uri = wallet.displayMetaAddress();

print(`  meta-address ${uri.slice(0, 24)}...${uri.slice(-8)} (${(uri.length - 9) / 2} bytes)`);
print(`  register: registerKeys at ${wallet.registerRequest().to}, then clear schemeId 1 at ${wallet.clearLegacyRequest().to}`);

// 3. A sender pays: once from a stale schemeId 1 copy, once from fresh registry entries.
const sender = createWalletAdapter({ master: example('example sender master') });

sender.useDeployment(pin, observation);

const old = sender.preparePayment({ entries: new Map([[1, wallet.legacyMetaAddress()]]) }, { value: 10n ** 15n, allowClassicalFallback: true });
const fresh = sender.preparePayment({ entries: new Map([[1, wallet.legacyMetaAddress()], [3, wallet.metaAddress()]]) }, { value: 2n * 10n ** 15n });
const caller = '0x000000000000000000000000000000000000a11c';
const logs = [simulatedLog(old.announce, caller, 100), simulatedLog(fresh.announce, caller, 2200)];

// 4. Scan what the node returned for the adapter's filters.
const matches = wallet.scan(logs);

showStatus(wallet);

for (const match of matches) {
  const { stealthAddress } = wallet.export('stealth-key', { confirm: EXPORT_CONFIRMATIONS['stealth-key'], match });

  print(`  found schemeId ${match.schemeId} (${match.discovery}) at block ${match.blockNumber}: ${stealthAddress}`);
}

print('  after scan:');
showActions(wallet);

// 5. Restore from the recovery kit alone, from an empty state, and find the same payments.
const restored = createWalletAdapter(wallet.export('recovery-kit', { confirm: EXPORT_CONFIRMATIONS['recovery-kit'] }).keys);

restored.useDeployment(pin, observation);

const again = restored.scan(logs).map((m) => m.stealthAddress);
const ok = matches.length === 2 && again.join() === matches.map((m) => m.stealthAddress).join() && sender.scan(logs).length === 0;

print(`  restore from the kit finds ${again.length} payments; sender keys find ${sender.scan(logs).length}`);

for (const adapter of [restored, sender, wallet]) adapter.close();

showStatus(wallet);
print(ok ? 'example: OK' : 'example: FAILED');
process.exitCode = ok ? 0 : 1;
