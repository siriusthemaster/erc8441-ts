/**
 * Read-only cross-check of the ERC-8810 test vectors against the deployed registry.
 * Only eth_getCode and eth_call: nothing is signed or sent. Not part of `npm test` (needs network).
 *
 *   node scripts/check-erc8810-mainnet.ts [rpcUrl]
 */
import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';

import { encodeArguments, bytes, uint256, address, selector } from '../src/abi.ts';
import { concatBytes, fromHex, toHex } from '../src/bytes.ts';
import { ERC8810_CODE_HASH, ERC8810_REGISTRY } from '../src/backup.ts';

const rpc = process.argv[2] ?? 'https://ethereum-rpc.publicnode.com';
const v = JSON.parse(readFileSync(new URL('../tests/vectors/erc8810-backup.json', import.meta.url), 'utf8'));

async function call(method: string, params: unknown[]): Promise<string> {
  const res = await fetch(rpc, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const body = (await res.json()) as { result?: string; error?: unknown };

  if (!body.result) throw new Error(`${method}: ${JSON.stringify(body.error)}`);

  return body.result;
}

const ethCall = (data: Uint8Array) => call('eth_call', [{ to: ERC8810_REGISTRY, data: toHex(data) }, 'latest']);
const word = (h: string) => uint256(BigInt(h));

const chainId = BigInt(await call('eth_chainId', []));
const code = fromHex(await call('eth_getCode', [ERC8810_REGISTRY, 'latest']));
const seed = v.seed;
const checks: [string, string, string][] = [
  ['chainId', `0x${chainId.toString(16)}`, '0x1'],
  ['extcodehash', toHex(keccak_256(code)), ERC8810_CODE_HASH],
  [
    'commitmentOf(0xD1, pk)',
    await ethCall(concatBytes(selector('commitmentOf(uint8,bytes)'), encodeArguments([uint256(0xd1n), bytes(fromHex(seed.publicKey))]))),
    seed.commitment,
  ],
  [
    'rotationHashOf(account, secret)',
    await ethCall(concatBytes(selector('rotationHashOf(address,bytes32)'), encodeArguments([address(seed.account), word(seed.secret)]))),
    seed.rotationHash,
  ],
  ['domainSeparator()', await ethCall(selector('domainSeparator()')), v.eip712.domainSeparator],
  [
    'sealOf(...)',
    await ethCall(
      concatBytes(
        selector('sealOf(address,uint8,bytes32,bytes32,bytes32)'),
        encodeArguments([address(v.hashes.account), uint256(2n), word(v.hashes.commitment), word(v.hashes.nextRotationHash), word(v.hashes.secret)]),
      ),
    ),
    v.hashes.seal,
  ],
];

let ok = true;

for (const [name, got, want] of checks) {
  const pass = got.toLowerCase() === want.toLowerCase();

  ok &&= pass;
  console.log(`${pass ? 'ok  ' : 'FAIL'} ${name} ${got}`);
}

process.exit(ok ? 0 : 1);
