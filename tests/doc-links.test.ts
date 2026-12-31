/**
 * scripts/check-doc-links.mjs: the README section "What proofs and tests do not cover" and the paired
 * Etherscan and Sourcify links of every verified contract. Passes on the real docs, fails on fixtures.
 */
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const script = fileURLToPath(new URL('../scripts/check-doc-links.mjs', import.meta.url));
const fixture = (name: string) => fileURLToPath(new URL(`./fixtures/doc-links/${name}.md`, import.meta.url));

function run(...args: string[]) {
  const r = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8' });
  return { status: r.status, out: `${r.stdout}${r.stderr}` };
}

describe('check-doc-links', () => {
  it('passes on README.md and docs/*.md', () => {
    const r = run();
    expect(r.out).toMatch(/doc-links: OK, section present, \d+ verified contract row/);
    expect(r.status).toBe(0);
  });

  it('passes on a minimal fixture and on one that deploys no contracts', () => {
    expect(run(fixture('ok')).status).toBe(0);
    expect(run(fixture('no-deployments')).status).toBe(0);
  });

  const failing: [string, RegExp][] = [
    ['missing-section', /needs exactly one "## What proofs and tests do not cover" section, found 0/],
    ['missing-etherscan', /needs exactly one Etherscan link, found 0/],
    ['missing-sourcify', /needs exactly one Sourcify link, found 0/],
    ['address-mismatch', /Sourcify link address 0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538 is not the row address/],
    ['wrong-explorer-host', /Etherscan link host basescan\.org is not etherscan\.io for Ethereum/],
    ['wrong-chain-id', /Sourcify chain id 8453 is not 1 for Ethereum/],
    ['bad-url-format', /is not https:\/\/<explorer>\/address\/<40 hex address>\[#code\]/],
    ['missing-block', /needs exactly one <!-- verified-contracts:start -->/],
  ];
  for (const [name, message] of failing) {
    it(`fails on fixture ${name}`, () => {
      const r = run(fixture(name));
      expect(r.status).toBe(1);
      expect(r.out).toMatch(message);
    });
  }

  it('fails on a malformed Sourcify link in a doc file', () => {
    const r = run(fixture('ok'), fixture('bad-link-in-doc'));
    expect(r.status).toBe(1);
    expect(r.out).toMatch(/Sourcify link https:\/\/repo\.sourcify\.dev\/1\/0x1234 is not/);
  });
});
