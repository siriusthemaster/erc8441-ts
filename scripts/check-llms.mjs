/**
 * Checks that llms.txt and the wallet kit quickstart only name commands and paths that exist.
 * Run: node scripts/check-llms.mjs
 *
 * Every backticked `npm run <script>` must be a script in package.json, every `node <file>` and every
 * backticked or linked repo path must exist, and the quickstart must hold exactly 4 steps. Fails on
 * an em or en dash.
 */
import console from 'node:console';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const pkg = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));
const FILES = ['llms.txt', 'docs/wallet-kit/QUICKSTART.md'];
const PATH = /^(?:\.\/)?[\w.@-]+(?:\/[\w.@-]+)+\/?$|^[\w-]+\.(?:md|txt|json|mjs|ts)$/;
const failures = [];

function checkCommand(command, where) {
  const run = command.match(/^npm run ([\w:.-]+)/);

  if (run) {
    if (!(run[1] in pkg.scripts)) failures.push(`${where}: npm script not found: ${run[1]}`);
    return;
  }

  const node = command.match(/^node (\S+)/);

  if (node) {
    if (!existsSync(resolve(root, node[1]))) failures.push(`${where}: file not found: ${node[1]}`);
    return;
  }

  if (!/^npm (ci|test)$/.test(command)) failures.push(`${where}: unrecognised command: ${command}`);
}

for (const file of FILES) {
  const path = resolve(root, file);

  if (!existsSync(path)) {
    failures.push(`${file}: missing`);
    continue;
  }

  const text = readFileSync(path, 'utf8');

  if (/[\u2013\u2014]/.test(text)) failures.push(`${file}: contains an em or en dash`);

  for (const [, span] of text.matchAll(/`([^`\n]+)`/g)) {
    if (/^(npm|node) /.test(span)) checkCommand(span, file);
    else if (PATH.test(span) && !existsSync(resolve(root, span))) failures.push(`${file}: path not found: ${span}`);
  }

  for (const [, target] of text.matchAll(/\]\(([^)#\s]+)\)/g)) {
    if (!/^https?:/.test(target) && !existsSync(resolve(root, target))) failures.push(`${file}: link not found: ${target}`);
  }

  if (file.endsWith('QUICKSTART.md')) {
    const block = text.match(/```sh\n([\s\S]*?)```/);
    const commands = block ? block[1].split('\n').filter((line) => line.trim() && !line.startsWith('#')) : [];

    if (commands.length !== 4) failures.push(`${file}: expected 4 commands in the sh block, found ${commands.length}`);
    commands.forEach((command) => checkCommand(command.trim(), `${file} step`));
  }
}

if (failures.length > 0) {
  console.error(failures.join('\n'));
  process.exit(1);
}

console.log(`llms check ok: ${FILES.join(', ')}`);
