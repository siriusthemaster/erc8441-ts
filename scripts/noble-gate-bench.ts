/**
 * Small benchmark for the noble ML-KEM upgrade gate (`npm run gate:noble`).
 *
 * Usage: node scripts/noble-gate-bench.ts            check against bench/noble-gate-baseline.json
 *        node scripts/noble-gate-bench.ts --update   write a new baseline (only after a reviewed bump)
 *
 * Absolute times differ between machines, so each ML-KEM-768 operation is measured relative to a
 * fixed dependency-free JavaScript workload (32-bit mixing over a buffer) on the same machine in the same process. The gate fails when an operation's
 * ratio is more than NOBLE_GATE_FACTOR (default 2.5) times its baseline ratio: a large regression,
 * not noise. Medians of 9 rounds. The reference uses no noble code, so a slowdown in
 * @noble/hashes (which ML-KEM uses for SHA3) shows up too.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const BASELINE = new URL('../bench/noble-gate-baseline.json', import.meta.url);
const FACTOR = Number(process.env.NOBLE_GATE_FACTOR ?? 2.5);
const ROUNDS = 9;
const OPS = 60;

const median = (xs: number[]): number => [...xs].sort((a, b) => a - b)[xs.length >> 1]!;
const time = (fn: () => void): number => {
  const t = process.hrtime.bigint();

  for (let i = 0; i < OPS; i++) fn();

  return Number(process.hrtime.bigint() - t) / 1e6 / OPS;
};

const seed = new Uint8Array(64).fill(7);
const { publicKey, secretKey } = ml_kem768.keygen(seed);
const { cipherText } = ml_kem768.encapsulate(publicKey, new Uint8Array(32).fill(9));
const words = new Uint32Array(16_384).map((_, i) => i * 2_654_435_761);
let sink = 0;
const workloads: Record<string, () => void> = {
  reference: () => {
    let a = 0x9e3779b9;

    for (let round = 0; round < 4; round++) {
      for (let i = 0; i < words.length; i++) {
        a = Math.imul(a ^ words[i]!, 0x85ebca6b) >>> 0;
        a = (a ^ (a >>> 13)) >>> 0;
      }
    }

    sink ^= a;
  },
  keygen: () => void ml_kem768.keygen(seed),
  encapsulate: () => void ml_kem768.encapsulate(publicKey),
  decapsulate: () => void ml_kem768.decapsulate(cipherText, secretKey),
};

for (const fn of Object.values(workloads)) time(fn); // warm up the JIT

const samples: Record<string, number[]> = Object.fromEntries(Object.keys(workloads).map((k) => [k, []]));

for (let r = 0; r < ROUNDS; r++) {
  for (const [name, fn] of Object.entries(workloads)) samples[name]!.push(time(fn));
}

const ms = Object.fromEntries(Object.entries(samples).map(([k, v]) => [k, median(v)]));
const ratios = Object.fromEntries(Object.keys(workloads).filter((k) => k !== 'reference').map((k) => [k, ms[k]! / ms.reference!]));
const version = JSON.parse(readFileSync(new URL('../node_modules/@noble/post-quantum/package.json', import.meta.url), 'utf8')).version;

if (process.argv.includes('--update')) {
  writeFileSync(BASELINE, JSON.stringify({ noblePostQuantum: version, measuredMs: ms, ratios }, null, 2) + '\n');
  console.log(`baseline written for @noble/post-quantum ${version}`);
  process.exit(0);
}

const base = JSON.parse(readFileSync(BASELINE, 'utf8')) as { noblePostQuantum: string; ratios: Record<string, number> };
let ok = true;

console.log(`@noble/post-quantum ${version} vs baseline ${base.noblePostQuantum}, fail above ${FACTOR}x`);

for (const [name, ratio] of Object.entries(ratios)) {
  const slowdown = ratio / base.ratios[name]!;
  const pass = slowdown <= FACTOR;

  ok &&= pass;
  console.log(`${pass ? 'ok  ' : 'FAIL'} ${name.padEnd(12)} ${ms[name]!.toFixed(3)} ms  ${slowdown.toFixed(2)}x baseline`);
}

if (sink === -1) console.log(sink); // keep the reference loop live

process.exit(ok ? 0 : 1);
