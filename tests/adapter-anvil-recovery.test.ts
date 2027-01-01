import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

import { privateKeyToAccount } from 'viem/accounts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { decodeBytesAt } from '../src/abi.ts';
import { fromHex, toHex, type Hex } from '../src/bytes.ts';
import {
  ANNOUNCER,
  createWalletAdapter,
  deploymentProbe,
  encodeRegisterKeys,
  encodeStealthMetaAddressOf,
  EXPORT_CONFIRMATIONS,
  generateStealthAddress,
  migrateErc5564Keys,
  MLKEM768_LEGACY_SUITE,
  REGISTRY,
  rpcQuantity,
  type AdapterKeySource,
  type AdapterOptions,
  type DeploymentObservation,
  type LogFilter,
  type RpcLog,
  type WalletAdapter,
} from '../src/index.ts';
import { ANNOUNCER_CODE, legacyAnnounce, LOCAL_CHAIN_ID, LOCAL_PIN, REGISTRY_CODE } from './adapter-fixtures.ts';

/**
 * E-169 anvil recovery. Chain: a fresh local anvil chain, chain id 31337, NOT a fork of any public
 * network (no mainnet fork is available offline). The canonical Announcer and Registry addresses
 * get the mock runtime code from tests/fixtures/erc5564-mocks.json through anvil_setCode.
 *
 * Story: an ERC-5564 schemeId 1 wallet is paid, migrates to ERC-8441 (ML-KEM-1024), is paid again,
 * clears its schemeId 1 entry, and a sender with a stale cached schemeId 1 meta-address pays once
 * more. After more than 2000 blocks a new adapter built from the keys alone and an empty state
 * finds every payment and controls every address. Foreign keys find nothing. All accounts are the
 * well-known unlocked anvil dev accounts; the recipient keys are disposable test constants.
 */

const ANVIL = [join(homedir(), '.foundry', 'bin', 'anvil'), '/opt/homebrew/bin/anvil', '/usr/local/bin/anvil'].find((path) => existsSync(path));
const CHUNK = 500n;

let anvil: ChildProcess | undefined;
let url = '';
let rpcId = 0;

async function rpc<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
  const response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method, params }) });
  const body = (await response.json()) as { result?: T; error?: { message: string } };

  if (body.error !== undefined) throw new Error(`${method}: ${body.error.message}`);

  return body.result as T;
}

async function send(from: string, tx: { to: string; data?: string; value?: string }): Promise<void> {
  const hash = await rpc<string>('eth_sendTransaction', [{ from, ...tx }]);
  const receipt = await rpc<{ status: string }>('eth_getTransactionReceipt', [hash]);

  expect(receipt.status, `${tx.to} ${tx.data?.slice(0, 10) ?? 'transfer'}`).toBe('0x1');
}

async function readEntry(registrant: string, schemeId: number): Promise<Uint8Array | null> {
  const result = await rpc<string>('eth_call', [{ to: REGISTRY, data: encodeStealthMetaAddressOf(registrant, schemeId) }, 'latest']);
  const value = decodeBytesAt(fromHex(result), 0);

  return value.length === 0 ? null : value;
}

async function observe(): Promise<DeploymentObservation> {
  const probe = deploymentProbe(LOCAL_PIN);

  return {
    chainId: await rpc<string>(probe.chainId.method, probe.chainId.params),
    announcerCode: await rpc<string>(probe.announcerCode.method, probe.announcerCode.params),
    registryCode: await rpc<string>(probe.registryCode.method, probe.registryCode.params),
  };
}

async function fetchLogs(filters: LogFilter[], head: bigint): Promise<RpcLog[]> {
  const logs: RpcLog[] = [];

  for (const filter of filters) {
    for (let from = 0n; from <= head; from += CHUNK) {
      const to = from + CHUNK - 1n < head ? from + CHUNK - 1n : head;

      logs.push(...await rpc<RpcLog[]>('eth_getLogs', [{ ...filter, fromBlock: rpcQuantity(from), toBlock: rpcQuantity(to) }]));
    }
  }

  return logs;
}

/** A restore from an empty state: new adapter from keys alone, fresh deployment check, full log fetch, scan. */
async function restore(source: AdapterKeySource, options?: AdapterOptions): Promise<{ adapter: WalletAdapter; addresses: string[] }> {
  const adapter = createWalletAdapter(source, options);

  adapter.useDeployment(LOCAL_PIN, await observe());

  const head = BigInt(await rpc<string>('eth_blockNumber'));
  const matches = adapter.scan(await fetchLogs(adapter.logFilters({ fromBlock: 0 }), head));

  return { adapter, addresses: matches.map((m) => m.stealthAddress) };
}

const label = (s: string): Uint8Array => fromHex(toHex(new TextEncoder().encode(s.padEnd(32, '.').slice(0, 32))));
const legacyKeys = { spendingKey: label('e169 legacy spending key'), viewingKey: label('e169 legacy viewing key') };
const kemSecret = label('e169 migration kem secret');
const foreignKeys = { spendingKey: label('e169 foreign spending key'), viewingKey: label('e169 foreign viewing key'), kemSecret: label('e169 foreign kem secret') };
const master768 = label('e169 ml-kem-768 wallet master');

type Paid = { schemeId: number; stealthAddress: Hex; value: bigint };

const paidToWallet: Paid[] = [];
const paidElsewhere: Paid[] = [];
let paid768: Paid | undefined;
let headAtRestore = 0n;
let observed: DeploymentObservation;

describe.skipIf(ANVIL === undefined)('anvil restore from empty state after 2000+ blocks (local anvil 31337, not a fork)', () => {
  beforeAll(async () => {
    anvil = spawn(ANVIL!, ['--port', '0', '--chain-id', String(LOCAL_CHAIN_ID)], { stdio: ['ignore', 'pipe', 'pipe'] });
    url = await new Promise<string>((resolve, reject) => {
      let out = '';

      anvil!.stdout!.on('data', (chunk: Buffer) => {
        out += chunk.toString();

        const found = /Listening on (127\.0\.0\.1:\d+)/u.exec(out);

        if (found !== null) resolve(`http://${found[1]}`);
      });
      anvil!.on('exit', (code) => reject(new Error(`anvil exited with ${code}`)));
      setTimeout(() => reject(new Error('anvil did not start')), 20_000);
    });

    expect(BigInt(await rpc<string>('eth_chainId'))).toBe(31337n);
    await rpc('anvil_setCode', [ANNOUNCER, ANNOUNCER_CODE]);
    await rpc('anvil_setCode', [REGISTRY, REGISTRY_CODE]);

    const [senderAccount, walletAccount, foreignAccount] = await rpc<string[]>('eth_accounts');
    const sender = createWalletAdapter({ master: label('e169 sender master') });

    sender.useDeployment(LOCAL_PIN, await observe());

    async function pay(entries: Map<number, Uint8Array | null>, value: bigint, allowClassicalFallback = false): Promise<Paid> {
      const prepared = sender.preparePayment({ entries }, { value, allowClassicalFallback });

      await send(senderAccount!, prepared.announce);
      await send(senderAccount!, { to: prepared.transfer!.to, value: prepared.transfer!.value });

      return { schemeId: prepared.schemeId, stealthAddress: prepared.stealthAddress, value };
    }

    // Phase 1: the wallet is a plain ERC-5564 schemeId 1 wallet, registered and paid twice.
    const legacy = createWalletAdapter({ erc5564: { ...legacyKeys, kemSecret } });
    const legacyMeta = legacy.legacyMetaAddress()!;

    await send(walletAccount!, { to: REGISTRY, data: encodeRegisterKeys(legacyMeta, 1) });
    await send(foreignAccount!, { to: REGISTRY, data: encodeRegisterKeys(createWalletAdapter({ erc5564: foreignKeys }).legacyMetaAddress()!, 1) });

    for (const value of [1_000_000_000_000_001n, 1_000_000_000_000_002n]) {
      paidToWallet.push(await pay(new Map([[1, await readEntry(walletAccount!, 1)], [3, await readEntry(walletAccount!, 3)]]), value, true));
    }

    paidElsewhere.push(await pay(new Map([[1, await readEntry(foreignAccount!, 1)]]), 7n, true));
    await rpc('anvil_mine', ['0x400']);

    // Phase 2: migrate, register schemeId 3, get paid under ML-KEM-1024 with no fallback allowed.
    const migrated = createWalletAdapter({ erc5564: { ...legacyKeys, kemSecret } });

    migrated.useDeployment(LOCAL_PIN, await observe());
    await send(walletAccount!, migrated.registerRequest());

    for (const value of [2_000_000_000_000_001n, 2_000_000_000_000_002n, 2_000_000_000_000_003n]) {
      paidToWallet.push(await pay(new Map([[1, await readEntry(walletAccount!, 1)], [3, await readEntry(walletAccount!, 3)]]), value));
    }

    // Phase 3: clear the schemeId 1 entry; a sender with a stale cached copy still pays schemeId 1.
    await send(walletAccount!, migrated.clearLegacyRequest());
    expect(await readEntry(walletAccount!, 1)).toBeNull();
    paidToWallet.push(await pay(new Map([[1, legacyMeta]]), 3_000_000_000_000_001n, true));

    // An old sender pays an ML-KEM-768 schemeId 3 wallet in the legacy wire format.
    const a768 = createWalletAdapter({ master: master768 }, { kem: 'ML-KEM-768' });
    const legacyPayment = generateStealthAddress(a768.metaAddress(), undefined, MLKEM768_LEGACY_SUITE);

    await send(senderAccount!, legacyAnnounce(legacyPayment));
    await send(senderAccount!, { to: legacyPayment.stealthAddress, value: rpcQuantity(4_000_000_000_000_001n) });
    paid768 = { schemeId: 3, stealthAddress: legacyPayment.stealthAddress, value: 4_000_000_000_000_001n };

    await rpc('anvil_mine', ['0x420']);
    headAtRestore = BigInt(await rpc<string>('eth_blockNumber'));
    observed = await observe();
    for (const adapter of [legacy, migrated, sender, a768]) adapter.close();
  }, 120_000);

  afterAll(() => {
    anvil?.kill('SIGKILL');
  });

  it('the chain is past 2000 blocks and the payments are where the story put them', () => {
    expect(headAtRestore).toBeGreaterThan(2000n);
    console.info(`anvil 31337 (not a fork): head ${headAtRestore}, ${paidToWallet.length} payments to the migrated wallet, ${paidElsewhere.length} to a foreign wallet, 1 ML-KEM-768 legacy payment`);
    expect(paidToWallet.map((p) => p.schemeId)).toEqual([1, 1, 3, 3, 3, 1]);
    expect(paidElsewhere.map((p) => p.schemeId)).toEqual([1]);
  });

  it('keys alone restore every migrated payment, and each stealth key controls and can sweep its address', async () => {
    const { adapter, addresses } = await restore({ erc5564: { ...legacyKeys, kemSecret } });

    expect(new Set(addresses)).toEqual(new Set(paidToWallet.map((p) => p.stealthAddress)));
    expect(addresses).toHaveLength(paidToWallet.length);

    const head = BigInt(await rpc<string>('eth_blockNumber'));
    const matches = adapter.scan(await fetchLogs(adapter.logFilters({ fromBlock: 0 }), head));
    const [receiver] = await rpc<string[]>('eth_accounts');

    for (const match of matches) {
      const { stealthKey } = adapter.export('stealth-key', { confirm: EXPORT_CONFIRMATIONS['stealth-key'], match });
      const account = privateKeyToAccount(toHex(stealthKey));
      const expected = paidToWallet.find((p) => p.stealthAddress === match.stealthAddress)!;

      expect(account.address).toBe(match.stealthAddress);
      expect(BigInt(await rpc<string>('eth_getBalance', [match.stealthAddress, 'latest']))).toBe(expected.value);
      expect(match.discovery).toBe(expected.schemeId === 1 ? 'classical-only' : 'hybrid');
    }

    // Sweep one hybrid and one classical payment with the exported keys.
    for (const match of [matches.find((m) => m.schemeId === 3)!, matches.find((m) => m.schemeId === 1)!]) {
      const { stealthKey } = adapter.export('stealth-key', { confirm: EXPORT_CONFIRMATIONS['stealth-key'], match });
      const account = privateKeyToAccount(toHex(stealthKey));
      const balance = BigInt(await rpc<string>('eth_getBalance', [account.address, 'latest']));
      const gasPrice = BigInt(await rpc<string>('eth_gasPrice')) * 2n;
      const nonce = Number(BigInt(await rpc<string>('eth_getTransactionCount', [account.address, 'latest'])));
      const raw = await account.signTransaction({ chainId: LOCAL_CHAIN_ID, type: 'legacy', to: receiver as Hex, value: balance - 21_000n * gasPrice, gas: 21_000n, gasPrice, nonce });
      const hash = await rpc<string>('eth_sendRawTransaction', [raw]);

      expect((await rpc<{ status: string }>('eth_getTransactionReceipt', [hash])).status).toBe('0x1');
      expect(BigInt(await rpc<string>('eth_getBalance', [account.address, 'latest']))).toBe(0n);
    }

    adapter.close();
  });

  it('the restore also works with the public descriptor, and refuses a wrong KEM secret against it', async () => {
    const descriptor = migrateErc5564Keys({ ...legacyKeys, kemSecret }).descriptor;
    const { addresses } = await restore({ erc5564: { ...legacyKeys, kemSecret }, descriptor });

    expect(addresses).toHaveLength(paidToWallet.length);
    await expect(restore({ erc5564: { ...legacyKeys, kemSecret: label('e169 wrong kem secret') }, descriptor })).rejects.toThrow(/kem secret/);
  });

  it('foreign keys recover none of the wallet payments', async () => {
    const foreign = await restore({ erc5564: foreignKeys });
    const stranger = await restore({ master: label('e169 stranger master') });
    const wallet = new Set(paidToWallet.map((p) => p.stealthAddress));

    expect(foreign.addresses.filter((a) => wallet.has(a as Hex))).toEqual([]);
    expect(foreign.addresses).toEqual(paidElsewhere.map((p) => p.stealthAddress));
    expect(stranger.addresses).toEqual([]);
  });

  it('the right secp256k1 keys with a wrong KEM secret recover only the classical payments', async () => {
    const { addresses } = await restore({ erc5564: { ...legacyKeys, kemSecret: label('e169 wrong kem secret') } });

    expect(new Set(addresses)).toEqual(new Set(paidToWallet.filter((p) => p.schemeId === 1).map((p) => p.stealthAddress)));
  });

  it('an ML-KEM-768 wallet restores its legacy payment, and no ML-KEM-1024 adapter matches it', async () => {
    const a768 = await restore({ master: master768 }, { kem: 'ML-KEM-768' });
    const a1024 = await restore({ master: master768 });
    const migrated = await restore({ erc5564: { ...legacyKeys, kemSecret } });

    expect(a768.addresses).toEqual([paid768!.stealthAddress]);
    expect(a1024.addresses).toEqual([]);
    expect(migrated.addresses).not.toContain(paid768!.stealthAddress);
    expect(BigInt(await rpc<string>('eth_getBalance', [paid768!.stealthAddress, 'latest']))).toBe(paid768!.value);
  });

  it('a deployment check against the anvil node refuses other code at the canonical address', async () => {
    const adapter = createWalletAdapter({ master: master768 });

    await rpc('anvil_setCode', [ANNOUNCER, '0x00']);
    expect(() => adapter.useDeployment(LOCAL_PIN, observed)).not.toThrow();
    await expect(observe().then((now) => adapter.useDeployment(LOCAL_PIN, now))).rejects.toThrow(/Announcer code does not match the pin/);
    await rpc('anvil_setCode', [ANNOUNCER, ANNOUNCER_CODE]);
    await expect(observe().then((now) => adapter.useDeployment(LOCAL_PIN, now))).resolves.toMatchObject({ chainId: 31337n });
    adapter.close();
  });
});