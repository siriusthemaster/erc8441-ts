// Test the distributable tarball through a normal browser bundle, not src/ aliases.
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import process from 'node:process';
import { fileURLToPath, URL } from 'node:url';

import { build } from 'esbuild';

const root = fileURLToPath(new URL('../', import.meta.url));
const work = resolve(root, '.browser');
rmSync(work, { recursive: true, force: true });
mkdirSync(resolve(work, 'public'), { recursive: true });
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const [pack] = JSON.parse(execFileSync(npm, ['pack', '--json', '--pack-destination', work], {
  cwd: root, encoding: 'utf8',
}));
// Outside the repository so missing runtime imports cannot fall back to its
// development node_modules. Always remove the temporary consumer, even on failure.
const consumer = mkdtempSync(join(tmpdir(), 'erc8441-browser-'));
try {
  writeFileSync(resolve(consumer, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
  execFileSync(npm, ['install', '--ignore-scripts', '--no-audit', '--no-fund', resolve(work, pack.filename)], {
    cwd: consumer, stdio: 'inherit',
  });
  writeFileSync(resolve(consumer, 'entry.js'), "export * from 'erc8441-ts';\n");
  await build({
    entryPoints: [resolve(consumer, 'entry.js')],
    outfile: resolve(work, 'public/sdk.js'),
    bundle: true, format: 'esm', platform: 'browser', target: 'es2022',
  });
} finally {
  rmSync(consumer, { recursive: true, force: true });
}
copyFileSync(resolve(root, 'browser/worker.mjs'), resolve(work, 'public/worker.mjs'));
writeFileSync(resolve(work, 'public/index.html'), '<!doctype html><title>ERC-8441 browser tests</title>');
