import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';
import { build } from 'esbuild';
import { beforeAll, describe, expect, it } from 'vitest';

const root = new URL('../', import.meta.url).pathname;
const pkg = JSON.parse(readFileSync(`${root}package.json`, 'utf8')) as {
  name: string;
  exports: Record<string, Record<string, string>>;
};

// Bundle budgets for the browser build (esbuild, minified, ESM, platform browser).
// Measured 2026-12-22 at 175373 B raw / 64443 B gzip; budgets leave about 15 percent headroom.
// Raise them only on purpose, with a CHANGELOG note.
const MAX_MIN_BYTES = 200_000;
const MAX_GZIP_BYTES = 75_000;

function run(args: string[]): string {
  return execFileSync(process.execPath, args, { cwd: root, encoding: 'utf8' }).trim();
}

beforeAll(() => {
  execFileSync('npx', ['tsc'], { cwd: root, stdio: 'pipe' });
}, 120_000);

describe('dual-package export map', () => {
  it('exposes types, import and default conditions that point at built files', () => {
    const entry = pkg.exports['.']!;
    expect(Object.keys(entry)).toEqual(['types', 'import', 'default']);
    expect(entry.import).toBe(entry.default);
    for (const target of Object.values(entry)) {
      expect(() => readFileSync(`${root}${target}`)).not.toThrow();
    }
  });

  it('ESM import and CJS require see the same public API', () => {
    const esm = run(['--input-type=module', '-e', `const m = await import('${pkg.name}'); console.log(JSON.stringify(Object.keys(m).sort()))`]);
    const cjs = run(['-e', `const m = require('${pkg.name}'); console.log(JSON.stringify(Object.keys(m).sort()))`]);
    const names = JSON.parse(esm) as string[];
    expect(names.length).toBeGreaterThan(100);
    expect(JSON.parse(cjs)).toEqual(names);
  });

  it('ESM and CJS entry points return the same number of callable exports', () => {
    const probe = (mod: string) => `const m = ${mod}; const k = Object.keys(m).filter((n) => typeof m[n] === 'function').length; console.log(k)`;
    const esmCount = run(['--input-type=module', '-e', probe(`await import('${pkg.name}')`)]);
    const cjsCount = run(['-e', probe(`require('${pkg.name}')`)]);
    expect(cjsCount).toBe(esmCount);
  });
});

describe('browser bundle', () => {
  let min: Uint8Array;
  let text: string;

  beforeAll(async () => {
    const result = await build({
      entryPoints: [`${root}dist/index.js`],
      bundle: true,
      minify: true,
      format: 'esm',
      platform: 'browser',
      write: false,
      logLevel: 'silent',
    });
    min = result.outputFiles[0]!.contents;
    text = new TextDecoder().decode(min);
  }, 60_000);

  it('bundles for the browser with no Node built-ins', () => {
    expect(text).not.toMatch(/\bnode:[a-z_/]+/);
    expect(text).not.toMatch(/\brequire\(["'](fs|path|crypto|child_process|os|zlib)["']\)/);
  });

  it('stays within the size budget', () => {
    const gz = gzipSync(min).length;
    expect(min.length).toBeLessThanOrEqual(MAX_MIN_BYTES);
    expect(gz).toBeLessThanOrEqual(MAX_GZIP_BYTES);
  });
});
