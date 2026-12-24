import { describe, expect, it } from 'vitest';

import {
  ANNOUNCER,
  CLASSICAL_SCHEME_ID,
  REGISTRY,
  SCHEME_3,
  SCHEME_ID,
  decodeMetaAddress,
  deriveKeys,
  gateAddressDisplay,
  generateStealthAddress,
  metaAddressToUri,
  selectSuite,
  type DeploymentConfig,
} from '../src/index.ts';
import { toHex } from '../src/bytes.ts';
import { publicKeyOf } from '../src/curve.ts';
import { INJECTIONS, withIoSentinel } from './support/io-sentinel.ts';

/**
 * A-437 (rule adopted from z0r0z/tacit PR 494): deriving or showing a stealth meta-address or a receive
 * address makes 0 outbound calls and 0 writes (fetch, XMLHttpRequest, sendBeacon, WebSocket,
 * localStorage, sessionStorage, IndexedDB, clipboard), and the address is shown only when the chain id
 * and the deployment config (announcer, registry, scheme ids) are verified. Scheme 3 and the classical
 * scheme 1 fallback.
 */

const ETH: DeploymentConfig = { chainId: 1, announcer: ANNOUNCER, registry: REGISTRY, schemeIds: [1, 3] };
const ZERO_IO = { fetch: 0, xhr: 0, beacon: 0, websocket: 0, storageWrites: 0, indexedDB: 0, clipboard: 0 };
const scalar = (b: number) => new Uint8Array(32).fill(b);
const CLASSICAL = new Uint8Array([...publicKeyOf(scalar(5)), ...publicKeyOf(scalar(6))]);

describe('no-IO display gate (A-437)', () => {
  it('sentinel self-test: every injected call or write is counted, so the zero assertions can fail', async () => {
    for (const [name, inject] of INJECTIONS) {
      const run = await withIoSentinel(() =>
        gateAddressDisplay({ observedChainId: 1, config: ETH, schemeId: 3, derive: () => (inject(), '0xabc') }),
      );
      expect(run.total, `${name} not detected`).toBe(1);
    }
  });

  it('scheme 3: keys, meta-address URI and one-time address make 0 calls and 0 writes and are shown on a verified config', async () => {
    const run = await withIoSentinel(() => {
      const keys = deriveKeys(scalar(0x31), 0, SCHEME_3);
      const uri = metaAddressToUri(decodeMetaAddress(keys.metaAddress, SCHEME_3), 'eth', SCHEME_3);
      const pay = generateStealthAddress(keys.metaAddress, undefined, SCHEME_3);
      const shownMeta = gateAddressDisplay({ observedChainId: '0x1', config: ETH, schemeId: SCHEME_ID, derive: () => uri });
      const shownPay = gateAddressDisplay({ observedChainId: 1n, config: ETH, schemeId: SCHEME_ID, derive: () => pay.stealthAddress });
      return { uri, pay, shownMeta, shownPay };
    });
    expect(run.counts).toEqual(ZERO_IO);
    expect(run.result.shownMeta).toMatchObject({ status: 'verified', chainId: 1, address: run.result.uri, error: null });
    expect(run.result.shownPay.address).toBe(run.result.pay.stealthAddress);
    expect(run.result.uri.startsWith('st:eth:0x')).toBe(true);
  });

  it('scheme 1: the classical fallback meta-address is selected and shown with 0 calls and 0 writes', async () => {
    const run = await withIoSentinel(() => {
      const choice = selectSuite(new Map([[CLASSICAL_SCHEME_ID, CLASSICAL]]), [SCHEME_3], { allowClassicalFallback: true });
      const shown = gateAddressDisplay({
        observedChainId: 8453,
        config: { ...ETH, chainId: 8453 },
        schemeId: CLASSICAL_SCHEME_ID,
        derive: () => `st:eth:${toHex(choice!.metaAddress)}`,
      });
      return { choice, shown };
    });
    expect(run.counts).toEqual(ZERO_IO);
    expect(run.result.choice?.schemeId).toBe(CLASSICAL_SCHEME_ID);
    expect(run.result.shown).toMatchObject({ status: 'verified', chainId: 8453, address: `st:eth:${toHex(CLASSICAL)}` });
  });

  const UNVERIFIED: ReadonlyArray<readonly [string, unknown, unknown, number, RegExp]> = [
    ['no chain id from the wallet', null, ETH, 3, /Chain id not verified/],
    ['garbage chain id', 'mainnet', ETH, 1, /Chain id not verified/],
    ['wallet on another chain', 8453, ETH, 3, /Chain id mismatch/],
    ['chain without a verified deployment', 705632405, { ...ETH, chainId: 705632405 }, 3, /No verified deployment/],
    ['swapped announcer', 1, { ...ETH, announcer: '0x' + '12'.repeat(20) }, 3, /Announcer/],
    ['swapped registry', 1, { ...ETH, registry: '0x' + '34'.repeat(20) }, 1, /Registry/],
    ['scheme 3 not in config', 1, { ...ETH, schemeIds: [1] }, 3, /Scheme id 3/],
    ['scheme 1 not in config', 1, { ...ETH, schemeIds: [3] }, 1, /Scheme id 1/],
    ['unknown extra scheme id', 1, { ...ETH, schemeIds: [1, 3, 4] }, 3, /Scheme id 4/],
    ['config missing', 1, undefined, 3, /config missing/],
    ['malformed registry', 1, { ...ETH, registry: 'registry' }, 3, /registry/],
    ['no scheme ids', 1, { ...ETH, schemeIds: 'all' }, 1, /scheme ids/],
  ];

  it.each(UNVERIFIED)('unverified (%s) hides the address, shows an error, never derives, 0 calls and 0 writes', async (_name, observedChainId, config, schemeId, error) => {
    let derived = 0;
    const run = await withIoSentinel(() =>
      gateAddressDisplay({ observedChainId, config, schemeId, derive: () => (derived++, 'st:eth:0xshould-not-show') }),
    );
    expect(run.counts).toEqual(ZERO_IO);
    expect(derived).toBe(0);
    expect(run.result.status).toBe('unverified');
    expect(run.result.address).toBeNull();
    expect(run.result.error).toMatch(error);
    expect(JSON.stringify(run.result)).not.toContain('should-not-show');
  });

  it('a derive that throws (malformed meta-address) hides the address and shows an error', async () => {
    const run = await withIoSentinel(() =>
      gateAddressDisplay({ observedChainId: 1, config: ETH, schemeId: 3, derive: () => generateStealthAddress(new Uint8Array(10)).stealthAddress }),
    );
    expect(run.counts).toEqual(ZERO_IO);
    expect(run.result.address).toBeNull();
    expect(run.result.error).toMatch(/Address not derived/);
  });
});
