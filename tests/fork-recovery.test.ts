/**
 * Mainnet-fork recovery test (D-111). Opt-in: `npm run test:fork` (sets ERC8441_FORK=1).
 *
 * Starts a local anvil that forks Ethereum mainnet read-only, announces ERC-8441 scheme 3 payments
 * through the canonical ERC-5564 announcer on the fork, mines past 2000 blocks, then recovers every
 * payment from empty state with keys alone (no stored matches, no cursor, no index): a fresh receiver
 * opened from the seed scans `eth_getLogs` in chunks. A receiver with foreign keys must find 0.
 *
 * Nothing is sent to mainnet: every transaction goes to the local fork with anvil's well-known dev
 * account. `ERC8441_FORK_RPC` overrides the upstream read-only RPC.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { ANNOUNCER } from '../src/constants.ts';
import { ANNOUNCEMENT_TOPIC, decodeAnnouncementLog, encodeAnnounceFor, type AnnouncementLog } from '../src/contracts.ts';
import { addressOfPoint, parseCompressedPoint, publicKeyOf } from '../src/curve.ts';
import { createReceiver, type Receiver } from '../src/receiver.ts';
import { generateStealthAddress } from '../src/sender.ts';

const enabled = process.env.ERC8441_FORK === '1';
const UPSTREAM = process.env.ERC8441_FORK_RPC ?? 'https://ethereum-rpc.publicnode.com';
const PORT = 18_545 + Math.floor(Math.random() * 1000);
const RPC = `http://127.0.0.1:${PORT}`;
const MIN_BLOCKS = 2000;
const OWN_PAYMENTS = 6;
const FOREIGN_PAYMENTS = 6;
const CHUNK = 500;
const MINE_BATCH = 40;

/** Fixed throwaway test seeds. They guard nothing. */
function seedOf(label: number): Uint8Array {
  return Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + label * 31 + 1) % 256);
}

let id = 0;
async function rpc<T>(method: string, params: unknown[] = []): Promise<T> {
  const res = await fetch(RPC, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
  });
  const body = (await res.json()) as { result?: T; error?: { message: string } };

  if (body.error !== undefined) throw new Error(`${method}: ${body.error.message}`);

  return body.result as T;
}

type RpcLog = { topics: string[]; data: string; address: string };

/** Chunked `eth_getLogs` over the whole range: the receiver keeps no cursor between runs. */
async function getLogs(from: number, to: number): Promise<RpcLog[]> {
  const logs: RpcLog[] = [];

  for (let start = from; start <= to; start += CHUNK) {
    const end = Math.min(start + CHUNK - 1, to);

    logs.push(
      ...(await rpc<RpcLog[]>('eth_getLogs', [
        { fromBlock: `0x${start.toString(16)}`, toBlock: `0x${end.toString(16)}`, address: ANNOUNCER, topics: [ANNOUNCEMENT_TOPIC] },
      ])),
    );
  }

  return logs;
}

async function announcements(from: number, to: number): Promise<AnnouncementLog[]> {
  return (await getLogs(from, to)).map((l) => {
    const decoded = decodeAnnouncementLog(l, { announcer: ANNOUNCER });

    if (decoded === null) throw new Error('log did not decode as an announcement');

    return decoded;
  });
}

describe.skipIf(!enabled)('mainnet fork recovery from keys alone (D-111)', () => {
  let anvil: ChildProcess | undefined;
  let forkBlock = 0;
  let head = 0;
  const expected = new Set<string>();

  beforeAll(async () => {
    anvil = spawn('anvil', ['--fork-url', UPSTREAM, '--port', String(PORT), '--no-rate-limit', '--silent'], { stdio: ['ignore', 'ignore', 'inherit'] });
    anvil.on('exit', (code, signal) => console.error(`anvil exited code=${code} signal=${signal}`));

    for (let attempt = 0; attempt < 120 && forkBlock === 0; attempt++) {
      try {
        forkBlock = Number(BigInt(await rpc<string>('eth_blockNumber')));
      } catch {
        await new Promise((r) => setTimeout(r, 500));
      }
    }

    expect(forkBlock).toBeGreaterThan(0);
    expect(await rpc<string>('eth_chainId')).toBe('0x1');
    expect((await rpc<string>('eth_getCode', [ANNOUNCER, 'latest'])).length).toBeGreaterThan(100);

    const [sender] = await rpc<string[]>('eth_accounts');
    const own = createReceiver({ seed: seedOf(1) });
    const foreign = createReceiver({ seed: seedOf(2) });
    const plan: Receiver[] = [];

    // Interleave own and foreign payments across the whole span.
    for (let i = 0; i < Math.max(OWN_PAYMENTS, FOREIGN_PAYMENTS); i++) {
      if (i < OWN_PAYMENTS) plan.push(own);
      if (i < FOREIGN_PAYMENTS) plan.push(foreign);
    }

    const gap = Math.ceil(MIN_BLOCKS / plan.length) + 5;

    for (const receiver of plan) {
      // Mining on a fork is slow (about 0.2 s a block), so mine in small batches.
      for (let left = gap; left > 0; left -= MINE_BATCH) {
        await rpc('anvil_mine', [`0x${Math.min(left, MINE_BATCH).toString(16)}`]);
      }

      const generated = generateStealthAddress(receiver.publicMetaAddress);

      const hash = await rpc<string>('eth_sendTransaction', [{ from: sender, to: ANNOUNCER, data: encodeAnnounceFor(generated), gas: '0x7a1200' }]);
      let receipt = await rpc<{ status: string; logs: unknown[] } | null>('eth_getTransactionReceipt', [hash]);

      if (receipt === null) {
        // Not auto-mined yet on this fork: mine one block to include it.
        await rpc('anvil_mine', ['0x1']);
        receipt = await rpc<{ status: string; logs: unknown[] } | null>('eth_getTransactionReceipt', [hash]);
      }

      expect(receipt?.status).toBe('0x1');
      expect(receipt?.logs).toHaveLength(1);

      if (receiver === own) expected.add(generated.stealthAddress.toLowerCase());
    }

    head = Number(BigInt(await rpc<string>('eth_blockNumber')));
    own.close();
    foreign.close();
  }, 1_800_000);

  afterAll(() => {
    anvil?.kill();
  });

  it('spans more than 2000 blocks and holds every announcement', async () => {
    expect(head - forkBlock).toBeGreaterThanOrEqual(MIN_BLOCKS);
    expect(await getLogs(forkBlock + 1, head)).toHaveLength(OWN_PAYMENTS + FOREIGN_PAYMENTS);
  }, 120_000);

  it('recovers every own payment from empty state with the seed alone, and each key controls its address', async () => {
    const receiver = createReceiver({ seed: seedOf(1) });
    const all = await announcements(forkBlock + 1, head);

    expect(all.every((a) => a.schemeId === 3n)).toBe(true);

    const matches = receiver.scan(all);

    expect(matches).toHaveLength(OWN_PAYMENTS);
    expect(new Set(matches.map((m) => m.stealthAddress.toLowerCase()))).toEqual(expected);

    for (const m of matches) {
      const sk = receiver.deriveStealthKey(m);

      expect(addressOfPoint(parseCompressedPoint(publicKeyOf(sk))!).toLowerCase()).toBe(m.stealthAddress.toLowerCase());
    }

    receiver.close();
  }, 120_000);

  it('a receiver with foreign keys recovers 0 payments from the same logs', async () => {
    const stranger = createReceiver({ seed: seedOf(3) });
    const all = await announcements(forkBlock + 1, head);

    expect(all).toHaveLength(OWN_PAYMENTS + FOREIGN_PAYMENTS);
    expect(stranger.scan(all)).toHaveLength(0);
    stranger.close();
  }, 120_000);
});
