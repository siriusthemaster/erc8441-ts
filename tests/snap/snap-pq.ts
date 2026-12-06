/**
 * The scheme 3 receive path of the MetaMask Snap, for differential tests only.
 *
 * Copied from github.com/siriusthemaster/eph-private-receive-snap at
 * 3c3fbcd19b837739152066062efc976a2f57e725 (branch feat/pq-stealth-e2e), MIT-0 OR Apache-2.0:
 * - src/stealth.ts: ANNOUNCEMENT_TOPIC, ETH_SELECTOR, checksumAddress, decodeAnnouncementLog
 * - src/pq.ts: PQ_SCHEME_TOPIC, pqKeysFromMaster, scanPq
 * - src/registry.ts: decodeScheme3Full
 * Function bodies are unchanged. Only the imports differ. The crypto runs in the Snap's exact SDK
 * pin (@ephmoney/stealth-receive 0.2.0, which resolves its own @noble/* 1.x, as in the Snap
 * bundle). The three byte helpers here (keccak_256, bytesToHex, hexToBytes) come from this
 * package's @noble/hashes 2.x, because the 1.x copy cannot be imported next to it.
 *
 * `snapCheckCached` is not in the Snap. It is the stale-cache check the Snap would do with its own
 * registry decoder (compare the cached `st:eth:` URI with a fresh decodeScheme3Full answer).
 */
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  createPqScanner,
  decodeStealthMetaAddressResult,
  generatePqKeys,
  metaAddressToUri,
  scanPqLogs,
} from '@ephmoney/stealth-receive/pq';
import type { PqKeys, PqLog } from '@ephmoney/stealth-receive/pq';

// ---------------------------------------------------------------- src/stealth.ts
export const ANNOUNCEMENT_TOPIC =
  '0x5f0eab8057630ba7676c49b4f21a0231414e79474595be8e4c432fbf6bf0f4e7';
export const ETH_SELECTOR = 'eeeeeeee';
const strip0x = (h: string) => String(h).replace(/^0x/iu, '');

export function checksumAddress(addr: string) {
  const hex = strip0x(addr).toLowerCase();
  const hash = bytesToHex(keccak_256(utf8ToBytes(hex)));
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(hash[i] as string, 16) >= 8 ? (hex[i] as string).toUpperCase() : hex[i];
  return out;
}

export type Announcement = {
  stealthAddress: string;
  caller: string;
  ephemeralPublicKey: string;
  metadata: string;
  viewTag: number;
  token: string | null;
  blockNumber: number;
  txHash: string;
};

/** Decode an Announcement(uint256 indexed,address indexed,address indexed,bytes,bytes) log. */
export function decodeAnnouncementLog(log: { topics: string[]; data: string; blockNumber: string; transactionHash: string }): Announcement | null {
  if (!log?.topics || log.topics.length < 4) return null;
  if (String(log.topics[0]).toLowerCase() !== ANNOUNCEMENT_TOPIC) return null;
  const d = strip0x(log.data);
  const word = (i: number) => d.slice(i * 64, i * 64 + 64);
  const readBytes = (offsetBytes: number) => {
    const at = offsetBytes * 2;
    const len = parseInt(d.slice(at, at + 64), 16);
    return d.slice(at + 64, at + 64 + len * 2);
  };
  try {
    const e = readBytes(parseInt(word(0), 16));
    const m = readBytes(parseInt(word(1), 16));
    if (m.length < 2) return null;
    let token: string | null = null;
    if (m.length >= 50 && m.slice(2, 10).toLowerCase() !== ETH_SELECTOR) token = checksumAddress(m.slice(10, 50));
    return {
      stealthAddress: checksumAddress(String(log.topics[2]).slice(-40)),
      caller: checksumAddress(String(log.topics[3]).slice(-40)),
      ephemeralPublicKey: `0x${e}`,
      metadata: `0x${m}`,
      viewTag: parseInt(m.slice(0, 2), 16),
      token,
      blockNumber: parseInt(log.blockNumber, 16),
      txHash: log.transactionHash,
    };
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- src/pq.ts
export const PQ_SCHEME_ID = 3;
export const PQ_SCHEME_TOPIC = `0x${PQ_SCHEME_ID.toString(16).padStart(64, '0')}`;

export type SnapPqKeys = PqKeys & { master: string };

/** Full scheme 3 key set from the stored master (ML-KEM-768 keygen, a few ms). */
export function pqKeysFromMaster(masterHex: string): SnapPqKeys {
  const master = hexToBytes(strip0x(masterHex));
  if (master.length !== 32) throw new Error('scheme 3 master must be 32 bytes');
  return { ...generatePqKeys({ master }), master: `0x${bytesToHex(master)}` };
}

export type RawLog = { topics: string[]; data: string; blockNumber: string; transactionHash: string; logIndex?: string };
export type PqFound = {
  stealthAddress: string;
  token: string | null;
  blockNumber: number;
  txHash: string;
  caller: string;
  amountWei: string | null;
  pqLog: { topics: string[]; data: string };
};

/** Scheme 3 announcements that belong to these keys. Uses only the tracking key: no spend key is touched while scanning. */
export function scanPq(k: SnapPqKeys, logs: RawLog[]): { checked: number; found: PqFound[] } {
  const ours = logs.filter((l) => String(l?.topics?.[1] ?? '').toLowerCase() === PQ_SCHEME_TOPIC);
  if (ours.length === 0) return { checked: 0, found: [] };
  const scanner = createPqScanner({ trackingKey: k.trackingKey, metaAddress: k.metaAddress });
  const found: PqFound[] = [];
  for (const log of ours) {
    const hits = scanPqLogs([log as PqLog], scanner);
    const hit = hits[0];
    if (!hit) continue;
    const a = decodeAnnouncementLog(log);
    if (!a || a.stealthAddress.toLowerCase() !== hit.stealthAddress.toLowerCase()) continue;
    found.push({
      stealthAddress: a.stealthAddress,
      token: a.token,
      blockNumber: a.blockNumber,
      txHash: a.txHash,
      caller: a.caller,
      amountWei: hit.amountWei === null ? null : hit.amountWei.toString(),
      pqLog: { topics: [...log.topics], data: log.data },
    });
  }
  return { checked: ours.length, found };
}

// ---------------------------------------------------------------- src/registry.ts
export type Scheme3Full = { status: 'none' } | { status: 'ok'; uri: string } | { status: 'invalid' };
/** Scheme 3 bytes written in full with registerKeys(3, 1250 bytes). Validated by the SDK (length, points, ML-KEM key). */
export function decodeScheme3Full(ret: string): Scheme3Full {
  try {
    const m = decodeStealthMetaAddressResult(ret);
    return m ? { status: 'ok', uri: metaAddressToUri(m) } : { status: 'none' };
  } catch {
    return { status: 'invalid' };
  }
}

// ---------------------------------------------------------------- not in the Snap
/** Stale-cache check built only from the Snap's own decoder. */
export function snapCheckCached(cachedUri: string, registryReturn: string): 'current' | 'stale' | 'cleared' | 'invalid' {
  const fresh = decodeScheme3Full(registryReturn);
  if (fresh.status === 'none') return 'cleared';
  if (fresh.status === 'invalid') return 'invalid';
  return fresh.uri.toLowerCase() === cachedUri.toLowerCase() ? 'current' : 'stale';
}
