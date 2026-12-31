/**
 * Checks the README and docs for two things. Run: node scripts/check-doc-links.mjs [readme] [doc ...]
 *
 * 1. The README has a section titled "What proofs and tests do not cover".
 * 2. The README has one verified contracts block between
 *    <!-- verified-contracts:start --> and <!-- verified-contracts:end -->. Each table row in it names
 *    a network, a contract and an address, and carries exactly one Etherscan family link
 *    (https://<explorer for that network>/address/<address>#code) and exactly one Sourcify link
 *    (https://repo.sourcify.dev/<chain id>/<address>), both for the same address as the row.
 *    A block with no rows must say "deploys no contracts".
 *
 * Every other Etherscan family /address/ link and every repo.sourcify.dev link in the scanned files
 * must also match the expected URL format. With no arguments it scans README.md and docs/*.md.
 * Exits 1 and prints every problem when a check fails. No network access.
 */
import console from 'node:console';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import process from 'node:process';
import { URL, fileURLToPath, pathToFileURL } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');

export const SECTION_TITLE = 'What proofs and tests do not cover';
export const BLOCK_START = '<!-- verified-contracts:start -->';
export const BLOCK_END = '<!-- verified-contracts:end -->';

/** Network name in the table to its Etherscan family explorer host and chain id. */
export const NETWORKS = {
  Ethereum: { host: 'etherscan.io', chainId: 1 },
  Sepolia: { host: 'sepolia.etherscan.io', chainId: 11155111 },
  Base: { host: 'basescan.org', chainId: 8453 },
  'Arbitrum One': { host: 'arbiscan.io', chainId: 42161 },
  'OP Mainnet': { host: 'optimistic.etherscan.io', chainId: 10 },
};

const HOSTS = new Set(Object.values(NETWORKS).map((n) => n.host));
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const URL_IN_TEXT = /https?:\/\/[^\s)<>\]"'`|]+/g;
const EXPLORER_URL = /^https:\/\/([a-z.]+)\/address\/(0x[0-9a-fA-F]{40})#code$/;
const SOURCIFY_URL = /^https:\/\/repo\.sourcify\.dev\/(\d+)\/(0x[0-9a-fA-F]{40})$/;

function urlsIn(text) {
  return text.match(URL_IN_TEXT) ?? [];
}

/** Problems with link formats anywhere in one file. */
export function checkLinkFormats(name, text) {
  const problems = [];
  for (const url of urlsIn(text)) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if (HOSTS.has(parsed.host) && parsed.pathname.startsWith('/address/')) {
      if (!/^https:\/\/[a-z.]+\/address\/0x[0-9a-fA-F]{40}(#code)?$/.test(url)) {
        problems.push(`${name}: explorer link ${url} is not https://<explorer>/address/<40 hex address>[#code]`);
      }
    }
    if (parsed.host === 'repo.sourcify.dev' && !SOURCIFY_URL.test(url)) {
      problems.push(`${name}: Sourcify link ${url} is not https://repo.sourcify.dev/<chain id>/<40 hex address>`);
    }
  }
  return problems;
}

/** Problems with the section and the verified contracts block of the README. */
export function checkReadme(name, text) {
  const problems = [];
  const headings = text.split('\n').filter((line) => /^#{2,3} /.test(line) && line.replace(/^#+ /, '').trim() === SECTION_TITLE);
  if (headings.length !== 1) {
    problems.push(`${name}: needs exactly one "## ${SECTION_TITLE}" section, found ${headings.length}`);
  }

  const starts = text.split(BLOCK_START).length - 1;
  const ends = text.split(BLOCK_END).length - 1;
  if (starts !== 1 || ends !== 1) {
    problems.push(`${name}: needs exactly one ${BLOCK_START} ... ${BLOCK_END} block, found ${starts} start and ${ends} end markers`);
    return { problems, rows: 0 };
  }
  const block = text.slice(text.indexOf(BLOCK_START) + BLOCK_START.length, text.indexOf(BLOCK_END));
  if (text.indexOf(BLOCK_END) < text.indexOf(BLOCK_START)) {
    problems.push(`${name}: the end marker comes before the start marker`);
    return { problems, rows: 0 };
  }

  const tableLines = block.split('\n').map((l) => l.trim()).filter((l) => l.startsWith('|'));
  const rows = tableLines.slice(2); // header and separator
  if (tableLines.length > 0 && (tableLines.length < 2 || !/^\|[\s:|-]+\|$/.test(tableLines[1]))) {
    problems.push(`${name}: the verified contracts table needs a header row and a separator row`);
  }
  if (rows.length === 0 && !/deploys no contracts/i.test(block)) {
    problems.push(`${name}: the verified contracts block has no rows and does not say "deploys no contracts"`);
  }

  for (const row of rows) {
    const cells = row.replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
    const label = `${name}: row "${cells.slice(0, 2).join(', ')}"`;
    if (cells.length !== 5) {
      problems.push(`${label} has ${cells.length} cells, expected 5 (Network | Contract | Address | Etherscan | Sourcify)`);
      continue;
    }
    const [network, , addressCell, explorerCell, sourcifyCell] = cells;
    const net = NETWORKS[network];
    if (!net) {
      problems.push(`${label}: unknown network "${network}", expected one of ${Object.keys(NETWORKS).join(', ')}`);
      continue;
    }
    const address = addressCell.replace(/`/g, '');
    if (!ADDRESS.test(address)) {
      problems.push(`${label}: address cell "${addressCell}" is not a 40 hex address`);
      continue;
    }

    const explorerLinks = urlsIn(explorerCell);
    if (explorerLinks.length !== 1) {
      problems.push(`${label}: needs exactly one Etherscan link, found ${explorerLinks.length}`);
    } else {
      const m = EXPLORER_URL.exec(explorerLinks[0]);
      if (!m) {
        problems.push(`${label}: Etherscan link ${explorerLinks[0]} is not https://${net.host}/address/<address>#code`);
      } else {
        if (m[1] !== net.host) problems.push(`${label}: Etherscan link host ${m[1]} is not ${net.host} for ${network}`);
        if (m[2] !== address) problems.push(`${label}: Etherscan link address ${m[2]} is not the row address ${address}`);
      }
    }

    const sourcifyLinks = urlsIn(sourcifyCell);
    if (sourcifyLinks.length !== 1) {
      problems.push(`${label}: needs exactly one Sourcify link, found ${sourcifyLinks.length}`);
    } else {
      const m = SOURCIFY_URL.exec(sourcifyLinks[0]);
      if (!m) {
        problems.push(`${label}: Sourcify link ${sourcifyLinks[0]} is not https://repo.sourcify.dev/${net.chainId}/<address>`);
      } else {
        if (Number(m[1]) !== net.chainId) problems.push(`${label}: Sourcify chain id ${m[1]} is not ${net.chainId} for ${network}`);
        if (m[2] !== address) problems.push(`${label}: Sourcify link address ${m[2]} is not the row address ${address}`);
      }
    }
  }
  return { problems, rows: rows.length };
}

/** Runs every check. `readme` is the file that must hold the section and the block. */
export function checkFiles(readme, docs) {
  const problems = [];
  if (!existsSync(readme)) return { problems: [`${readme}: missing`], rows: 0 };
  const readmeText = readFileSync(readme, 'utf8');
  const name = relative(root, readme) || readme;
  const result = checkReadme(name, readmeText);
  problems.push(...result.problems, ...checkLinkFormats(name, readmeText));
  for (const doc of docs) {
    problems.push(...checkLinkFormats(relative(root, doc) || doc, readFileSync(doc, 'utf8')));
  }
  return { problems, rows: result.rows };
}

function defaultDocs() {
  const dir = join(root, 'docs');
  if (!existsSync(dir)) return [];
  return readdirSync(dir).filter((f) => f.endsWith('.md')).sort().map((f) => join(dir, f));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = process.argv.slice(2).map((a) => resolve(a));
  const readme = args[0] ?? join(root, 'README.md');
  const docs = args.length > 0 ? args.slice(1) : defaultDocs();
  const { problems, rows } = checkFiles(readme, docs);
  if (problems.length > 0) {
    for (const p of problems) console.error(`doc-links: ${p}`);
    console.error(`doc-links: FAIL, ${problems.length} problem(s)`);
    process.exit(1);
  }
  console.log(`doc-links: OK, section present, ${rows} verified contract row(s) with paired Etherscan and Sourcify links, ${docs.length + 1} file(s) scanned`);
}
