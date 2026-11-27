/**
 * ERC-8441 schemeId 3 (hybrid secp256k1 + ML-KEM-768) vs ERC-5564 schemeId 1 (secp256k1).
 * Usage: node bench/run.ts [runs=7] [out.json]
 * Every timing is measured wall clock (process.hrtime.bigint) on one thread; we report the median
 * over runs, plus min and max. Sizes are exact byte counts of real generated announcements.
 */
import { cpus, totalmem, release, arch, loadavg } from 'node:os';
const loadStart = loadavg();
import { readFileSync, writeFileSync } from 'node:fs';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';

import {
  bindScanner,
  decodeMetaAddress,
  encodeAnnounce,
  generateRandomKeys,
  generateStealthAddress,
  hybridCombine,
  ML_KEM_768,
  scanAnnouncements,
  type AnnouncementFields,
} from '../src/index.ts';
import { encodeArguments, bytes } from '../src/abi.ts';
import { concatBytes, fromHex, utf8ToBytes } from '../src/bytes.ts';
import { ecdhX, publicKeyOf } from '../src/curve.ts';
import { classicGenerate, classicKeys, classicScan, classicScanner, type ClassicAnnouncement } from './classic.ts';

const RUNS = Number(process.argv[2] ?? 7);
const OUT = process.argv[3];
const N_ANN = 10_000;
const N_MINE = 10; // 0.1% of the log is addressed to the scanning recipient
const N_OTHERS = 50; // distinct foreign recipients
const SENDER_OPS = { classic: 1000, hybrid: 300 };
const MICRO_OPS = 300;

const now = (): bigint => process.hrtime.bigint();
const ms = (a: bigint, b: bigint): number => Number(b - a) / 1e6;
const median = (xs: number[]): number => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
};
const stat = (xs: number[]) => ({ median: median(xs), min: Math.min(...xs), max: Math.max(...xs), runs: xs.length });

function shuffle<T>(xs: T[]): T[] {
  for (let i = xs.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [xs[i], xs[j]] = [xs[j]!, xs[i]!];
  }
  return xs;
}

// ---------- datasets ----------
console.error('building datasets...');
const me3 = generateRandomKeys();
const meta3 = decodeMetaAddress(me3.metaAddress);
const others3 = Array.from({ length: N_OTHERS }, () => generateRandomKeys().metaAddress);
const meC = classicKeys();
const othersC = Array.from({ length: N_OTHERS }, () => classicKeys().metaAddress);

const hybridLog: AnnouncementFields[] = [];
const classicLog: ClassicAnnouncement[] = [];
for (let i = 0; i < N_ANN; i++) {
  const mine = i < N_MINE;
  const h = generateStealthAddress(mine ? me3.metaAddress : others3[i % N_OTHERS]!);
  hybridLog.push({ schemeId: 3, stealthAddress: h.stealthAddress, ephemeralPubKey: h.ephemeralPubKey, metadata: Uint8Array.of(h.viewTag) });
  const c = classicGenerate(mine ? meC.metaAddress : othersC[i % N_OTHERS]!);
  classicLog.push({ stealthAddress: c.stealthAddress, ephemeralPubKey: c.ephemeralPubKey, metadata: Uint8Array.of(c.viewTag) });
}
shuffle(hybridLog);
shuffle(classicLog);

// Non-spec variant, cost reference only: view tag from ss_ec, so the KEM runs for ~1/256 of the log.
// ERC-8441 rejects this (Rationale: a quantum adversary can compute ss_ec and use the tag to rule
// out ~255/256 candidate recipients). Same 10k payloads, tag recomputed from ss_ec by the sender.
const DS_EC_TAG = utf8ToBytes('bench/ec-view-tag');
const ecTag = (ssEc: Uint8Array): number => sha256(concatBytes(DS_EC_TAG, ssEc))[0]!;
// Regenerated so the sender knows esk and can compute the ss_ec tag.
type EcAnn = { stealthAddress: string; ephemeralPubKey: Uint8Array; tag: number };
const ecLog: EcAnn[] = [];
{
  const mk = (metaBytes: Uint8Array): EcAnn => {
    const m = decodeMetaAddress(metaBytes);
    const esk = secp256k1.utils.randomSecretKey();
    const h = generateStealthAddress(metaBytes, { ephemeralSecretKey: esk, encapsulationRandomness: crypto.getRandomValues(new Uint8Array(32)) });
    return { stealthAddress: h.stealthAddress, ephemeralPubKey: h.ephemeralPubKey, tag: ecTag(ecdhX(esk, m.viewingPublicKey)) };
  };
  for (let i = 0; i < N_ANN; i++) ecLog.push(mk(i < N_MINE ? me3.metaAddress : others3[i % N_OTHERS]!));
  shuffle(ecLog);
}

// ---------- sizes (exact) ----------
const oneH = hybridLog[0]!;
const oneC = classicLog[0]!;
const sizes = {
  classic: {
    metaAddress: meC.metaAddress.length,
    ephemeralPubKey: oneC.ephemeralPubKey.length,
    metadataViewTagOnly: oneC.metadata.length,
    announcedBytes: oneC.ephemeralPubKey.length + oneC.metadata.length,
    announceCalldata: fromHex(encodeAnnounce({ schemeId: 1, stealthAddress: oneC.stealthAddress, ephemeralPubKey: oneC.ephemeralPubKey, metadata: oneC.metadata })).length,
    logData: encodeArguments([bytes(oneC.ephemeralPubKey), bytes(oneC.metadata)]).length,
    viewingKeyForScanner: 32,
  },
  hybrid: {
    metaAddress: me3.metaAddress.length,
    ephemeralPubKey: oneH.ephemeralPubKey.length,
    metadataViewTagOnly: oneH.metadata.length,
    announcedBytes: oneH.ephemeralPubKey.length + oneH.metadata.length,
    announceCalldata: fromHex(encodeAnnounce({ stealthAddress: oneH.stealthAddress, ephemeralPubKey: oneH.ephemeralPubKey, metadata: oneH.metadata })).length,
    logData: encodeArguments([bytes(oneH.ephemeralPubKey), bytes(oneH.metadata)]).length,
    viewingKeyForScanner: me3.trackingKey.length,
  },
};

// ---------- timings ----------
const scanner3 = bindScanner(me3.trackingKey, meta3);
const scannerC = classicScanner(meC);

function senderClassic(): number {
  const t = now();
  for (let i = 0; i < SENDER_OPS.classic; i++) classicGenerate(othersC[i % N_OTHERS]!);
  return (ms(t, now()) * 1000) / SENDER_OPS.classic;
}
function senderHybrid(): number {
  const t = now();
  for (let i = 0; i < SENDER_OPS.hybrid; i++) generateStealthAddress(others3[i % N_OTHERS]!);
  return (ms(t, now()) * 1000) / SENDER_OPS.hybrid;
}
function scanClassic(): { totalMs: number; found: number } {
  const t = now();
  let found = 0;
  for (const a of classicLog) if (classicScan(scannerC, a) !== null) found++;
  return { totalMs: ms(t, now()), found };
}
function scanHybrid(): { totalMs: number; found: number } {
  const t = now();
  const found = scanAnnouncements(scanner3, hybridLog).length;
  return { totalMs: ms(t, now()), found };
}
// Variant: prefilter on ss_ec tag, then the full spec path (decaps + combine + spec view tag + address).
function scanHybridEcPrefilter(): { totalMs: number; found: number; kemRuns: number } {
  const t = now();
  let found = 0;
  let kemRuns = 0;
  for (const a of ecLog) {
    const epk = a.ephemeralPubKey.subarray(0, 33);
    if (ecTag(ecdhX(scanner3.viewingKey, epk)) !== a.tag) continue;
    kemRuns++;
    const ct = a.ephemeralPubKey.subarray(33);
    const ss = hybridCombine({
      ssEc: ecdhX(scanner3.viewingKey, epk),
      ssPq: ML_KEM_768.decapsulate(ct, scanner3.decapsulationKey),
      epk, ct,
      viewingPublicKey: scanner3.viewingPublicKey,
      encapsulationKey: scanner3.encapsulationKey,
    });
    const m = scanAnnouncements(scanner3, [{ stealthAddress: a.stealthAddress, ephemeralPubKey: a.ephemeralPubKey, metadata: Uint8Array.of(sha256(concatBytes(utf8ToBytes('pq-stealth/view-tag/v1'), ss))[0]!) }]);
    if (m.length) found++;
  }
  return { totalMs: ms(t, now()), found, kemRuns };
}
function micro(): Record<string, number> {
  const a = hybridLog[1]!;
  const epk = a.ephemeralPubKey.slice(0, 33);
  const ct = a.ephemeralPubKey.slice(33);
  const out: Record<string, number> = {};
  const time = (name: string, f: () => unknown) => {
    const t = now();
    for (let i = 0; i < MICRO_OPS; i++) f();
    out[name] = (ms(t, now()) * 1000) / MICRO_OPS;
  };
  const ssEc = ecdhX(scanner3.viewingKey, epk);
  const ssPq = ML_KEM_768.decapsulate(ct, scanner3.decapsulationKey);
  time('ecdh_us', () => ecdhX(scanner3.viewingKey, epk));
  time('mlkem768_decaps_us', () => ML_KEM_768.decapsulate(ct, scanner3.decapsulationKey));
  time('mlkem768_encaps_us', () => ML_KEM_768.encapsulate(meta3.encapsulationKey));
  time('combiner_sha3_2.4kB_us', () => hybridCombine({ ssEc, ssPq, epk, ct, viewingPublicKey: scanner3.viewingPublicKey, encapsulationKey: scanner3.encapsulationKey }));
  time('ek_check_us', () => ML_KEM_768.isValidEncapsulationKey(meta3.encapsulationKey));
  time('scanner_setup_bindScanner_us', () => bindScanner(me3.trackingKey, meta3));
  time('pubkey_from_scalar_us', () => publicKeyOf(scanner3.viewingKey));
  return out;
}

// warmup (JIT, noble precomputes)
console.error('warmup...');
senderClassic(); senderHybrid(); scanClassic(); scanHybrid(); scanHybridEcPrefilter(); micro();

const res = { senderClassic: [] as number[], senderHybrid: [] as number[], scanClassic: [] as number[], scanHybrid: [] as number[], scanEc: [] as number[], micro: [] as Record<string, number>[] };
let foundC = 0, foundH = 0, foundE = 0, kemRuns = 0;
for (let r = 0; r < RUNS; r++) {
  console.error(`run ${r + 1}/${RUNS}`);
  res.senderClassic.push(senderClassic());
  res.senderHybrid.push(senderHybrid());
  const c = scanClassic(); res.scanClassic.push(c.totalMs); foundC = c.found;
  const h = scanHybrid(); res.scanHybrid.push(h.totalMs); foundH = h.found;
  const e = scanHybridEcPrefilter(); res.scanEc.push(e.totalMs); foundE = e.found; kemRuns = e.kemRuns;
  res.micro.push(micro());
  console.error(JSON.stringify({ run: r + 1, senderClassicUs: res.senderClassic.at(-1), senderHybridUs: res.senderHybrid.at(-1), scanClassicMs: c.totalMs, scanHybridMs: h.totalMs, scanEcMs: e.totalMs }));
}

const microKeys = Object.keys(res.micro[0]!);
const result = {
  date: new Date().toISOString(),
  machine: {
    cpu: cpus()[0]?.model, logicalCpus: cpus().length, ramGiB: +(totalmem() / 2 ** 30).toFixed(1),
    os: `${process.platform} ${release()} ${arch()}`, node: process.version, threadsUsed: 1,
    loadavg1mStart: +loadStart[0]!.toFixed(2), loadavg1mEnd: +loadavg()[0]!.toFixed(2),
  },
  libs: Object.fromEntries(
    ['@noble/curves', '@noble/post-quantum', '@noble/hashes'].map((name) => [
      name,
      JSON.parse(readFileSync(new URL(`../node_modules/${name}/package.json`, import.meta.url), 'utf8')).version as string,
    ]),
  ),
  params: { runs: RUNS, announcements: N_ANN, mine: N_MINE, foreignRecipients: N_OTHERS, senderOps: SENDER_OPS, microOps: MICRO_OPS },
  sizes,
  sender_us_per_payment: { classic: stat(res.senderClassic), hybrid: stat(res.senderHybrid) },
  scan_10k_ms: { classic: stat(res.scanClassic), hybrid: stat(res.scanHybrid), hybrid_ec_prefilter_NOT_SPEC: stat(res.scanEc) },
  scan_us_per_announcement: {
    classic: median(res.scanClassic) * 1000 / N_ANN,
    hybrid: median(res.scanHybrid) * 1000 / N_ANN,
    hybrid_ec_prefilter_NOT_SPEC: median(res.scanEc) * 1000 / N_ANN,
  },
  matches_found: { classic: foundC, hybrid: foundH, hybrid_ec_prefilter_NOT_SPEC: foundE, expected: N_MINE, ecPrefilterKemRuns: kemRuns },
  micro_us: Object.fromEntries(microKeys.map((k) => [k, stat(res.micro.map((m) => m[k]!))])),
};
console.log(JSON.stringify(result, null, 2));
if (OUT) writeFileSync(OUT, JSON.stringify(result, null, 2));
