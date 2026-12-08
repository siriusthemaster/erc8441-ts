/**
 * ERC-8441 scheme 3 conformance runner.
 *
 *   node conformance/run.ts                              # this package
 *   node conformance/run.ts ./path/to/my-adapter.ts      # a module whose default export is an Erc8441Adapter
 *   node conformance/run.ts --cmd "cargo run -q --bin erc8441-adapter"   # any language, JSON lines on stdio
 *   add --name "My wallet 1.2" to label a stdio implementation in the report
 *   add --json report.json to write a machine-readable report
 *
 * Exit code 0 when every case passes, 1 otherwise.
 */
import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

import type { Erc8441Adapter } from './adapter.ts';
import { CASES, runCases } from './cases.ts';
import { stdioAdapter } from './adapters/stdio.ts';

const args = process.argv.slice(2);
const flag = (name: string): string | undefined => {
  const i = args.indexOf(name);

  return i >= 0 ? args.splice(i, 2)[1] : undefined;
};
const jsonOut = flag('--json');
const cmd = flag('--cmd');
const name = flag('--name');
const target = args[0];

let adapter: Erc8441Adapter;

if (cmd !== undefined) {
  adapter = stdioAdapter(cmd, name ?? cmd);
} else {
  const mod = await import(target === undefined ? './adapters/erc8441-ts.ts' : pathToFileURL(resolve(target)).href);
  adapter = (mod.default ?? mod.adapter) as Erc8441Adapter;
}

const results = await runCases(adapter);
await adapter.close?.();

const passed = results.filter((r) => r.pass).length;
console.log(`ERC-8441 scheme 3 conformance: ${adapter.name}`);
for (const r of results) {
  console.log(`${r.pass ? 'PASS' : 'FAIL'}  ${r.id}  [${r.ref}]  ${r.title}${r.pass ? '' : `\n      ${r.detail}`}`);
}
console.log(`${passed}/${CASES.length} cases pass`);

if (jsonOut !== undefined) {
  writeFileSync(jsonOut, JSON.stringify({ implementation: adapter.name, suite: 'erc8441-ts conformance v1', passed, total: CASES.length, results }, null, 2) + '\n');
}

process.exit(passed === CASES.length ? 0 : 1);
