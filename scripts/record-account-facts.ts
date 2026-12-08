/**
 * Records the JSON-RPC answers the Account Facts reader gets from a local anvil (prague) where
 * 7702-receive's PrivateReceive7702 delegate and MockPqAccount variants are deployed, into
 * tests/vectors/account-facts-anvil.json, so the unit tests replay real EVM return data.
 * Usage: RPC=http://127.0.0.1:18545 MAIN=.. DEL=.. PQ=.. HY=.. UP=.. CL=.. node scripts/record-account-facts.ts
 * Local anvil only; reads with eth_getCode and eth_call.
 */
import { writeFileSync } from 'node:fs';

import { readPqAccountFacts } from '../src/account-facts.ts';

const rpc = process.env.RPC ?? 'http://127.0.0.1:18545';
const log: { method: string; params: unknown[]; result: unknown }[] = [];
const provider = {
  async request({ method, params = [] }: { method: string; params?: unknown[] }): Promise<unknown> {
    const res = await fetch(rpc, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
    const json = (await res.json()) as { result?: unknown; error?: { message: string } };
    const result = json.error ? { error: json.error.message } : json.result;

    log.push({ method, params, result });

    if (json.error) throw new Error(json.error.message);

    return json.result;
  },
};
const accounts = {
  delegated7702: process.env.MAIN!,
  delegateItself: process.env.DEL!,
  pqOnly: process.env.PQ!,
  hybrid: process.env.HY!,
  upgradeable: process.env.UP!,
  classicalAuthority: process.env.CL!,
  plainEoa: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
};
const labels: Record<string, string> = {};

for (const [name, address] of Object.entries(accounts)) {
  labels[name] = (await readPqAccountFacts(provider, address)).label;
}

writeFileSync(
  new URL('../tests/vectors/account-facts-anvil.json', import.meta.url),
  JSON.stringify({ description: 'eth_getCode / eth_call answers recorded from anvil --hardfork prague (7702-receive PrivateReceive7702 and MockPqAccount, branch feat/pq-account-facts-7702)', accounts, labels, log }, null, 2) + '\n',
);
console.log(labels);
