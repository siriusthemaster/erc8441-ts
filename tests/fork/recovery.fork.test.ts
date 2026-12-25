// A-438, rule adopted from z0r0z/tacit PR 495: wallet recovery from empty local state.
//
// On a local anvil mainnet fork, a sender pays a receiver and a decoy under schemeId 3 over 2000+ blocks,
// through the canonical Announcer that already exists on mainnet. Then, with no cache, no cursor and no stored
// stealth keys, the receiver restores its scheme 3 keys from its wallet keys alone (the 24-word ERC-8810 backup
// and its account, through deriveBackup) and scans every Announcer log from the fork block on. It must recover
// every payment it was sent and nothing else. A foreign wallet (other words, other account) must recover 0.
//
// Opt in: npm run test:fork  (sets RUN_FORK=1; needs anvil; FORK_URL overrides the public mainnet RPC).
// Plain `npm test` skips it, so the default suite stays offline.
import { spawnSync } from 'node:child_process';

import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { describe, expect, it } from 'vitest';

import {
  ANNOUNCER,
  ANNOUNCEMENT_TOPIC,
  backupSeedToWords,
  createScanner,
  decodeAnnouncementLog,
  decodeMetaAddress,
  deriveBackup,
  encodeAnnounce,
  generateStealthAddress,
  nativeTransferMetadata,
  scanAnnouncements,
  stealthKeyFor,
  wordsToBackupSeed,
} from '../../src/index.ts';
import { DEV, getLogsPaged, mine, prng, send, startFork } from './anvil.ts';

const MIN_BLOCKS = 2000;
const enabled = process.env.RUN_FORK === '1' && process.env.SKIP_LIVE !== '1' && spawnSync('anvil', ['--version']).status === 0;

const [SENDER, RECEIVER, FOREIGN, DECOY] = DEV;
const hex = (b: Uint8Array) => '0x' + Buffer.from(b).toString('hex');
/** The wallet keys: a 24-word backup per wallet (fixed test seeds, never funded anywhere real) and its account. */
const WALLET_WORDS: Record<string, string> = Object.fromEntries(
  [RECEIVER, FOREIGN, DECOY].map((a) => [a, backupSeedToWords(sha256(new TextEncoder().encode(`A-438 test wallet ${a}`)))]),
);

/** Restore scheme 3 keys from the wallet keys alone. Nothing else is read. */
function walletKeys(account: string) {
  return deriveBackup(wordsToBackupSeed(WALLET_WORDS[account]!), account).stealth;
}

const addrOfPriv = (k: Uint8Array) => hex(keccak_256(secp256k1.getPublicKey(k, false).slice(1)).slice(12));
const amountOf = (metadata: Uint8Array) => BigInt(hex(metadata.slice(25, 57)));

describe.skipIf(!enabled)('A-438 recovery from empty state on an anvil mainnet fork', () => {
  it('recovers every scheme 3 payment after 2000+ blocks; a foreign wallet recovers 0', { timeout: 600_000 }, async () => {
    const fork = await startFork();
    try {
      const { rpc, forkBlock, chainId } = fork;
      expect(chainId).toBe(1);
      expect(await rpc('eth_getCode', [ANNOUNCER, 'latest'])).not.toBe('0x');

      // Sender side: only the public meta-addresses.
      const meta = { receiver: walletKeys(RECEIVER).metaAddress, decoy: walletKeys(DECOY).metaAddress };
      const plan: Array<'receiver' | 'decoy'> = [...Array(8).fill('receiver'), ...Array(6).fill('decoy')];
      const rand = prng(8441);
      plan.sort(() => rand() - 0.5);

      const expected = new Map<string, { amount: bigint; block: number }>();
      for (const [i, who] of plan.entries()) {
        await mine(rpc, 120 + Math.floor(rand() * 60));
        const amount = 10n ** 15n * BigInt(i + 1);
        const g = generateStealthAddress(meta[who]);
        const metadata = nativeTransferMetadata(g.viewTag, amount);
        await send(rpc, { from: SENDER, to: g.stealthAddress, value: '0x' + amount.toString(16) });
        const r = await send(rpc, { from: SENDER, to: ANNOUNCER, data: encodeAnnounce({ stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata }) });
        if (who === 'receiver') expected.set(g.stealthAddress.toLowerCase(), { amount, block: Number(r.blockNumber) });
      }
      const head0 = Number(await rpc('eth_blockNumber'));
      await mine(rpc, Math.max(0, forkBlock + MIN_BLOCKS + 1 - head0) + 50);
      const head = Number(await rpc('eth_blockNumber'));
      const from = forkBlock + 1;
      expect(head - from + 1).toBeGreaterThanOrEqual(MIN_BLOCKS);

      // Receiver side, empty local state.
      const filter = { address: ANNOUNCER, topics: [ANNOUNCEMENT_TOPIC, '0x' + (3).toString(16).padStart(64, '0')] };
      async function recover(account: string) {
        const keys = walletKeys(account);
        const scanner = createScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress).spendingPublicKey);
        const read = await getLogsPaged(rpc, filter, from, head);
        const decoded = read.logs.map((l) => decodeAnnouncementLog(l)).filter((a) => a !== null);
        const byAddr = new Map(decoded.map((a) => [a.stealthAddress.toLowerCase(), a]));
        const matches = scanAnnouncements(scanner, decoded);
        return { keys, read, decoded, byAddr, matches };
      }

      const own = await recover(RECEIVER);
      expect(own.decoded.length).toBe(plan.length);
      expect(own.matches.length).toBe(expected.size);
      for (const m of own.matches) {
        const addr = m.stealthAddress.toLowerCase();
        const e = expected.get(addr);
        expect(e, `unexpected match ${addr}`).toBeDefined();
        expect(amountOf(own.byAddr.get(addr)!.metadata)).toBe(e!.amount);
        expect(BigInt((await rpc('eth_getBalance', [addr, 'latest'])) as string)).toBe(e!.amount);
        expect(addrOfPriv(stealthKeyFor(own.keys.masterKey, m.stealthAddress, m.sharedSecret))).toBe(addr);
      }

      const foreign = await recover(FOREIGN);
      expect(foreign.matches.length).toBe(0);

      const blocks = [...expected.values()].map((e) => e.block);
      console.log(
        'A-438 RESULT ' +
          JSON.stringify({
            repo: 'erc8441-ts',
            chainId,
            forkBlock,
            scanRange: [from, head],
            blocksScanned: head - from + 1,
            announcements: own.decoded.length,
            getLogsPages: own.read.pages,
            sentToReceiver: expected.size,
            recovered: own.matches.length,
            receiverPaymentBlocks: [Math.min(...blocks), Math.max(...blocks)],
            foreignRecovered: foreign.matches.length,
          }),
      );
    } finally {
      fork.stop();
    }
  });
});
