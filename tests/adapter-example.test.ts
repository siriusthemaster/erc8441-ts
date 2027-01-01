import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { ADAPTER_STAGES } from '../src/index.ts';

/** E-169: the local example runs offline, exits 0 and keeps one forward-only status line. */

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

describe('examples/wallet-adapter.ts', () => {
  it('exits 0, finds both migrated payments, and its status line only moves forward', () => {
    const run = spawnSync(process.execPath, ['examples/wallet-adapter.ts'], { cwd: root, encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });

    expect(run.status, run.stderr).toBe(0);

    const lines = run.stdout.split('\n');
    const stages = lines.filter((l) => l.startsWith('status [')).map((l) => /^status \[([a-z-]+)\]/u.exec(l)![1]!);

    expect(stages).toEqual(['keys-ready', 'deployment-verified', 'scanned', 'closed']);
    expect(stages.map((s) => ADAPTER_STAGES.indexOf(s as never))).toEqual([0, 1, 2, 3]);
    expect(run.stdout).toContain('found schemeId 1 (classical-only)');
    expect(run.stdout).toContain('found schemeId 3 (hybrid)');
    expect(run.stdout).toContain('restore from the kit finds 2 payments; sender keys find 0');
    expect(lines.at(-2)).toBe('example: OK');

    // Every disabled action names its reason; nothing is displayed before verification.
    for (const line of lines.filter((l) => l.includes('disabled'))) expect(line).toMatch(/disabled \(.+\)$/u);
    expect(lines.findIndex((l) => l.includes('meta-address st:'))).toBeGreaterThan(lines.findIndex((l) => l.startsWith('status [deployment-verified]')));
  }, 30_000);
});
