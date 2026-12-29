import { readFileSync } from 'node:fs';

import { expect, test, type Page } from '@playwright/test';

import type { KnownAnswerFile } from '../conformance/known-answers.ts';

const { vectors } = JSON.parse(readFileSync(new URL('../tests/vectors/scheme3-known-answers.json', import.meta.url), 'utf8')) as KnownAnswerFile;
type Reply = { ok: boolean; result?: Record<string, unknown>; error?: { name: string; code: string }; detached?: boolean; typedOutput?: boolean };

async function call(page: Page, operation: string, payload: Record<string, unknown> = {}, transfer = false): Promise<Reply> {
  return page.evaluate(({ operation, payload, transfer }) => new Promise<Reply>((resolve, reject) => {
    const worker = new Worker('/worker.mjs', { type: 'module' });
    const seed = typeof payload.seed === 'string'
      ? Uint8Array.from(payload.seed.slice(2).match(/../g) ?? [], (h) => parseInt(h, 16)) : undefined;
    const timer = setTimeout(() => { worker.terminate(); reject(new Error('Worker response timed out')); }, 20_000);
    worker.onerror = () => { clearTimeout(timer); worker.terminate(); reject(new Error('Worker failed to load or execute')); };
    worker.onmessageerror = () => { clearTimeout(timer); worker.terminate(); reject(new Error('Worker message could not be decoded')); };
    worker.onmessage = ({ data }: MessageEvent<Reply>) => {
      clearTimeout(timer);
      const bytes = data.result?.metaAddress;
      const typedOutput = bytes instanceof Uint8Array;
      if (typedOutput) data.result!.metaAddress = `0x${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
      worker.terminate();
      resolve({ ...data, typedOutput, detached: transfer && seed?.byteLength === 0 });
    };
    worker.postMessage({ operation, payload: { ...payload, seed } }, transfer && seed ? [seed.buffer] : []);
  }), { operation, payload, transfer });
}

test.beforeEach(async ({ page, context }) => {
  // This suite must work without a CDN, RPC, or any other external service.
  const origin = `http://127.0.0.1:${process.env.BROWSER_TEST_PORT ?? 18441}`;
  await context.route('**/*', (route) => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
  await page.goto('/');
});

for (const vector of vectors) {
  test(`${vector.id}: packed package agrees with known answers in a module Worker`, async ({ page }) => {
    const reply = await call(page, 'vector', { seed: vector.seed, vector });
    expect(reply.ok, JSON.stringify(reply.error)).toBe(true);
    expect(reply.result).toEqual({ metaAddress: vector.metaAddress, stealthAddress: vector.stealthAddress,
      ephemeralPubKey: vector.ephemeralPubKey, viewTag: vector.viewTag, scannedAddress: vector.stealthAddress,
      trackingKeyMatches: true, spendingKeyMatches: true, stealthKeyMatches: true });
  });
}

test('typed arrays survive structured clone and explicit bidirectional transfer', async ({ page }) => {
  const vector = vectors[0];
  for (const transfer of [false, true]) {
    const reply = await call(page, 'transfer', { seed: vector.seed }, transfer);
    expect(reply).toMatchObject({ ok: true, typedOutput: true, detached: transfer,
      result: { metaAddress: vector.metaAddress, seedLength: 128 } });
  }
});

test('malformed announcements skip without breaking later valid scans', async ({ page }) => {
  const vector = vectors[0];
  const reply = await call(page, 'malformed', { seed: vector.seed, vector });
  expect(reply).toMatchObject({ ok: true, result: { skipped: Array(9).fill(true), goodStillMatches: true } });
});

test('key and binding errors retain stable error codes across the Worker boundary', async ({ page }) => {
  const reply = await call(page, 'errors', { seed: vectors[0].seed, otherSeed: vectors.find((v) => v.recipient !== vectors[0].recipient)!.seed });
  expect(reply).toMatchObject({ ok: true, result: { errors: ['invalid-length', 'invalid-length', 'invalid-meta-address', 'invalid-length', 'key-mismatch'].map((code) => ({ name: 'StealthError', code })) } });
});

test('browser CSPRNG supports fresh keys and an unseeded payment round trip', async ({ page }) => {
  expect(await call(page, 'random')).toMatchObject({ ok: true, result: { secureContext: true, csprng: true,
    seedLength: 128, metaLength: (vectors[0].metaAddress.length - 2) / 2, distinct: true, matched: true } });
});
