import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import {
  ADAPTER_STAGES,
  adapterSuite,
  createStatusLine,
  createWalletAdapter,
  DEFAULT_ADAPTER_KEM,
  deploymentProbe,
  encodeAnnounceFor,
  encodeRegisterKeys,
  erc5564MetaAddress,
  generateStealthAddress,
  EXPORT_CONFIRMATIONS,
  isVerifiedDeployment,
  metaAddressId,
  MLKEM768_LEGACY_SUITE,
  nativeTransferMetadata,
  restoreWalletAdapter,
  SCHEME_3,
  StealthError,
  verifyDeployment,
  type AdapterMatch,
  type MigrationDescriptor,
  type VerifiedDeployment,
} from '../src/index.ts';
import { legacyAnnounce, LOCAL_OBSERVATION, LOCAL_PIN, logOfAnnounce, REGISTRY_CODE } from './adapter-fixtures.ts';
import generated from '../conformance/generated.json' with { type: 'json' };
import derivation from './vectors/derivation-v1.json' with { type: 'json' };
import scopelift from './vectors/erc5564-scheme1-scopelift.json' with { type: 'json' };

/** E-169: the wallet adapter. Every key below is a disposable test constant. */

const SENDER = '0x00000000000000000000000000000000000a11ce';
const confirm = EXPORT_CONFIRMATIONS;

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof StealthError) return error.code;
    throw error;
  }

  return 'no-throw';
}

function attachedAdapter(...args: Parameters<typeof createWalletAdapter>): ReturnType<typeof createWalletAdapter> {
  const adapter = createWalletAdapter(...args);

  adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);

  return adapter;
}

describe('canonical vectors, byte for byte', () => {
  it.each(['A', 'B'] as const)('conformance/generated.json recipient %s: seed to meta-address, tracking key and spending key', (label) => {
    const r = generated.recipients[label];
    const adapter = createWalletAdapter({ seed: fromHex(r.seed) });

    expect(adapter.kem).toBe('ML-KEM-1024');
    expect(toHex(adapter.metaAddress())).toBe(r.metaAddress);
    expect(toHex(adapter.export('tracking-key', { confirm: confirm['tracking-key'] }).trackingKey)).toBe(r.trackingKey);
    expect(toHex(adapter.export('spending-key', { confirm: confirm['spending-key'] }).spendingKey)).toBe(r.spendingKey);
  });

  it('conformance/generated.json paymentsA: prepared payments, announce calldata, scan and stealth keys', () => {
    const recipient = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const sender = attachedAdapter({ seed: fromHex(generated.recipients.B.seed) });
    const logs = generated.paymentsA.map((p, i) => {
      const prepared = sender.preparePayment(
        { metaAddress: fromHex(generated.recipients.A.metaAddress) },
        { testing: { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) } },
      );

      expect(prepared.stealthAddress).toBe(p.stealthAddress);
      expect(prepared.viewTag).toBe(p.viewTag);
      expect(prepared.announce.data).toBe(encodeAnnounceFor({ stealthAddress: p.stealthAddress as `0x${string}`, ephemeralPubKey: fromHex(p.ephemeralPubKey), viewTag: p.viewTag, schemeId: 3 }));
      expect(prepared.announce.to).toBe(LOCAL_PIN.announcer);
      expect(prepared.transfer).toBeNull();

      return logOfAnnounce(prepared.announce, SENDER, { blockNumber: `0x${(i + 1).toString(16)}`, logIndex: '0x0' });
    });
    const matches = recipient.scan(logs);

    expect(matches.map((m) => m.stealthAddress)).toEqual(generated.paymentsA.map((p) => p.stealthAddress));
    matches.forEach((match, i) => {
      expect(match.schemeId).toBe(3);
      expect(match.discovery).toBe('hybrid');
      expect(match.chainId).toBe(31337n);
      expect(match.blockNumber).toBe(BigInt(i + 1));
      expect(toHex(recipient.export('stealth-key', { confirm: confirm['stealth-key'], match }).stealthKey)).toBe(generated.paymentsA[i]!.stealthKey);
    });
    expect(sender.scan(logs)).toEqual([]);
  });

  it.each([
    ['scheme3-mlkem1024', 'ML-KEM-1024'],
    ['scheme3-mlkem768-legacy', 'ML-KEM-768'],
  ] as const)('derivation-v1.json %s: master to keys and payment (%s)', (suiteKey, kem) => {
    for (const v of derivation.suites[suiteKey].vectors) {
      const adapter = attachedAdapter({ master: fromHex(v.master), startIndex: v.startIndex }, { kem });

      expect(adapter.schemeId).toBe(3);
      expect(toHex(adapter.metaAddress())).toBe(v.metaAddress);
      expect(toHex(adapter.export('tracking-key', { confirm: confirm['tracking-key'] }).trackingKey)).toBe(v.trackingKey);
      expect(toHex(adapter.export('spending-key', { confirm: confirm['spending-key'] }).spendingKey)).toBe(v.spendingKey);

      const kit = adapter.export('recovery-kit', { confirm: confirm['recovery-kit'] });

      expect(kit).toMatchObject({ version: 1, kem, keys: { startIndex: v.keygenIndex } });

      const testing = { ephemeralSecretKey: fromHex(v.esk), encapsulationRandomness: fromHex(v.m) };
      const paid = generateStealthAddress(fromHex(v.metaAddress), testing, adapterSuite(kem));

      expect(paid.stealthAddress).toBe(v.stealthAddress);
      expect(toHex(paid.ephemeralPubKey)).toBe(v.ephemeralPubKey);
      expect(paid.viewTag).toBe(v.viewTag);

      let announce = legacyAnnounce(paid);

      if (kem === 'ML-KEM-1024') {
        const prepared = adapter.preparePayment({ metaAddress: fromHex(v.metaAddress) }, { testing });

        expect(prepared.stealthAddress).toBe(v.stealthAddress);
        expect(prepared.announce.data).toBe(announce.data);
        announce = prepared.announce;
      } else {
        expect(codeOf(() => adapter.preparePayment({ metaAddress: fromHex(v.metaAddress) }, { testing }))).toBe('invalid-meta-address');
      }

      const [match] = adapter.scan([logOfAnnounce(announce, SENDER)]);

      expect(toHex(adapter.export('stealth-key', { confirm: confirm['stealth-key'], match: match! }).stealthKey)).toBe(v.stealthKey);
    }
  });

  it('ERC-5564 vectors: a migrated adapter finds schemeId 1 payments made by the independent SDK', () => {
    const v = scopelift.vectors[0]!;
    const adapter = attachedAdapter({ erc5564: { spendingKey: fromHex(v.spendingKey), viewingKey: fromHex(v.viewingKey), kemSecret: new Uint8Array(32).fill(9) } });

    expect(adapter.migrated).toBe(true);
    expect(toHex(adapter.legacyMetaAddress()!)).toBe(v.metaAddress);

    const logs = scopelift.vectors.slice(0, 3).map((p) => logOfAnnounce({
      to: LOCAL_PIN.announcer as `0x${string}`,
      data: encodeAnnounceFor({ stealthAddress: p.stealthAddress as `0x${string}`, ephemeralPubKey: fromHex(p.ephemeralPubKey), viewTag: p.viewTag, schemeId: 1 }, undefined, 1),
    }, SENDER));
    const matches = adapter.scan(logs);

    expect(matches.map((m) => [m.schemeId, m.discovery, m.stealthAddress])).toEqual(scopelift.vectors.slice(0, 3).map((p) => [1, 'classical-only', p.stealthAddress]));
    matches.forEach((match, i) => {
      expect(toHex(adapter.export('stealth-key', { confirm: confirm['stealth-key'], match }).stealthKey)).toBe(scopelift.vectors[i]!.stealthKey);
    });
  });
});

describe('deployment gate: nothing is shown before chain and deployment verification', () => {
  it('refuses display, scan, register, filters and payments until a deployment is verified', () => {
    const adapter = createWalletAdapter({ seed: fromHex(generated.recipients.A.seed) });

    expect(codeOf(() => adapter.displayMetaAddress())).toBe('unverified-deployment');
    expect(codeOf(() => adapter.scan([]))).toBe('unverified-deployment');
    expect(codeOf(() => adapter.registerRequest())).toBe('unverified-deployment');
    expect(codeOf(() => adapter.logFilters({ fromBlock: 0 }))).toBe('unverified-deployment');
    expect(codeOf(() => adapter.preparePayment({ metaAddress: adapter.metaAddress() }))).toBe('unverified-deployment');
    expect(adapter.metaAddress().length).toBe(1634);

    adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);

    expect(adapter.displayMetaAddress()).toBe(`st:eth:${generated.recipients.A.metaAddress}`);
    expect(adapter.registerRequest()).toEqual({ to: LOCAL_PIN.registry, data: encodeRegisterKeys(fromHex(generated.recipients.A.metaAddress), 3) });
  });

  it.each([
    ['another chain', { ...LOCAL_OBSERVATION, chainId: 1 }],
    ['a chain id that is not a number', { ...LOCAL_OBSERVATION, chainId: 'mainnet' }],
    ['no Announcer code', { ...LOCAL_OBSERVATION, announcerCode: '0x' }],
    ['other Announcer code', { ...LOCAL_OBSERVATION, announcerCode: REGISTRY_CODE }],
    ['other Registry code', { ...LOCAL_OBSERVATION, registryCode: '0x6000' }],
    ['code that is not hex', { ...LOCAL_OBSERVATION, registryCode: '0xzz' }],
  ])('refuses %s', (_label, observation) => {
    const adapter = createWalletAdapter({ seed: fromHex(generated.recipients.A.seed) });

    expect(codeOf(() => adapter.useDeployment(LOCAL_PIN, observation))).toBe('unverified-deployment');
    expect(codeOf(() => adapter.displayMetaAddress())).toBe('unverified-deployment');
    expect(adapter.status().stage).toBe('keys-ready');
  });

  it('refuses a malformed pin and only trusts objects made by verifyDeployment', () => {
    expect(codeOf(() => verifyDeployment({ ...LOCAL_PIN, announcer: '0x1234' }, LOCAL_OBSERVATION))).toBe('unverified-deployment');
    expect(codeOf(() => verifyDeployment({ ...LOCAL_PIN, chainId: 0 }, { ...LOCAL_OBSERVATION, chainId: 0 }))).toBe('unverified-deployment');

    const real = verifyDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    const forged: VerifiedDeployment = { ...real };

    expect(isVerifiedDeployment(real)).toBe(true);
    expect(isVerifiedDeployment(forged)).toBe(false);
    expect(Object.isFrozen(real)).toBe(true);
  });

  it('builds the probe requests the caller sends, without sending them', () => {
    expect(deploymentProbe(LOCAL_PIN)).toEqual({
      chainId: { method: 'eth_chainId', params: [] },
      announcerCode: { method: 'eth_getCode', params: [LOCAL_PIN.announcer, 'latest'] },
      registryCode: { method: 'eth_getCode', params: [LOCAL_PIN.registry, 'latest'] },
    });
  });

  it('scans only logs emitted by the verified Announcer', () => {
    const recipient = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const p = generated.paymentsA[0]!;
    const prepared = recipient.preparePayment({ metaAddress: fromHex(generated.recipients.A.metaAddress) }, { testing: { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) } });
    const log = logOfAnnounce(prepared.announce, SENDER);

    expect(recipient.scan([{ ...log, address: '0x000000000000000000000000000000000000dEaD' }])).toEqual([]);
    expect(recipient.scan([{ ...log, address: undefined }])).toEqual([]);
    expect(recipient.scan([log, log])).toHaveLength(1);
  });
});

describe('regressions found in self-review (E-169)', () => {
  it('a failed re-verification detaches the deployment that was verified before', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });

    expect(adapter.displayMetaAddress()).toMatch(/^st:eth:0x/u);
    expect(codeOf(() => adapter.useDeployment(LOCAL_PIN, { ...LOCAL_OBSERVATION, announcerCode: '0x00' }))).toBe('unverified-deployment');
    expect(codeOf(() => adapter.displayMetaAddress())).toBe('unverified-deployment');
    expect(codeOf(() => adapter.scan([]))).toBe('unverified-deployment');
    expect(adapter.actions().scan).toEqual({ enabled: false, reason: 'verify the chain id and the Announcer and Registry code first' });
    adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    expect(adapter.displayMetaAddress()).toMatch(/^st:eth:0x/u);
  });

  it('verifying another deployment after a scan names it in the status line without moving back', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });

    adapter.scan([]);
    adapter.useDeployment({ ...LOCAL_PIN, label: 'second local node' }, LOCAL_OBSERVATION);

    expect(adapter.status()).toEqual({ stage: 'scanned', text: 'deployment verified: second local node (chain 31337)' });
  });

  it('rescanning the same logs does not inflate the distinct payment count', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const p = generated.paymentsA[0]!;
    const prepared = adapter.preparePayment({ metaAddress: adapter.metaAddress() }, { testing: { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) } });
    const logs = [logOfAnnounce(prepared.announce, SENDER)];

    expect(adapter.scan(logs)).toHaveLength(1);
    expect(adapter.scan(logs)).toHaveLength(1);
    expect(adapter.status().text).toBe(`scanned 1 logs on ${LOCAL_PIN.label}: 1 matches, 1 distinct payments so far`);
  });
});

describe('explicit export and key custody', () => {
  it('needs the exact confirmation phrase for every secret export', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });

    const exportAny = adapter.export as (kind: string, options: { confirm: string }) => unknown;

    for (const kind of ['tracking-key', 'spending-key', 'recovery-kit'] as const) {
      expect(codeOf(() => exportAny(kind, { confirm: 'yes' }))).toBe('export-refused');
      expect(codeOf(() => exportAny(kind, { confirm: confirm[kind].toUpperCase() }))).toBe('export-refused');
    }

    expect(codeOf(() => adapter.export('stealth-key', { confirm: confirm['stealth-key'], match: {} as AdapterMatch }))).toBe('export-refused');
    expect(codeOf(() => (adapter.export as (kind: string) => unknown)('everything'))).toBe('export-refused');
    expect(adapter.export('meta-address')).toEqual({ metaAddress: fromHex(generated.recipients.A.metaAddress), legacyMetaAddress: null });
  });

  it('refuses a stealth key for a match it did not produce, even an exact copy', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const p = generated.paymentsA[0]!;
    const prepared = adapter.preparePayment({ metaAddress: adapter.metaAddress() }, { testing: { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) } });
    const [match] = adapter.scan([logOfAnnounce(prepared.announce, SENDER)]);
    const other = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });

    expect(codeOf(() => adapter.export('stealth-key', { confirm: confirm['stealth-key'], match: { ...match! } }))).toBe('export-refused');
    expect(codeOf(() => other.export('stealth-key', { confirm: confirm['stealth-key'], match: match! }))).toBe('export-refused');
  });

  it('holds no secret in any visible field or in a match', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const p = generated.paymentsA[0]!;
    const prepared = adapter.preparePayment({ metaAddress: adapter.metaAddress() }, { testing: { ephemeralSecretKey: fromHex(p.esk), encapsulationRandomness: fromHex(p.m) } });
    const [match] = adapter.scan([logOfAnnounce(prepared.announce, SENDER)]);
    const visible = JSON.stringify({ adapter, match }, (_k, value: unknown) => (typeof value === 'bigint' ? value.toString() : value instanceof Uint8Array ? toHex(value) : value));
    const secrets = [generated.recipients.A.seed, generated.recipients.A.trackingKey, generated.recipients.A.spendingKey, p.stealthKey].map((h) => h.slice(2));

    for (const secret of secrets) expect(visible).not.toContain(secret);
    expect(Object.keys(adapter).sort()).toEqual(['actions', 'clearLegacyRequest', 'close', 'displayMetaAddress', 'export', 'kem', 'legacyMetaAddress', 'logFilters', 'metaAddress', 'migrated', 'preparePayment', 'registerRequest', 'scan', 'schemeId', 'status', 'useDeployment']);
    expect(Object.isFrozen(adapter)).toBe(true);
    expect(Object.isFrozen(match)).toBe(true);
  });

  it('does not share buffers with the caller: changing the input or an export changes nothing', () => {
    const seed = fromHex(generated.recipients.A.seed);
    const adapter = attachedAdapter({ seed });

    seed.fill(0);
    adapter.export('spending-key', { confirm: confirm['spending-key'] }).spendingKey.fill(0);
    adapter.metaAddress().fill(0);

    expect(toHex(adapter.metaAddress())).toBe(generated.recipients.A.metaAddress);
    expect(toHex(adapter.export('spending-key', { confirm: confirm['spending-key'] }).spendingKey)).toBe(generated.recipients.A.spendingKey);
  });

  it('close() wipes the keys, ends the status line and makes every call throw', () => {
    const adapter = attachedAdapter({ seed: fromHex(generated.recipients.A.seed) });

    adapter.close();
    adapter.close();

    expect(adapter.status()).toEqual({ stage: 'closed', text: 'closed: keys wiped' });
    expect(codeOf(() => adapter.metaAddress())).toBe('adapter-closed');
    expect(codeOf(() => adapter.scan([]))).toBe('adapter-closed');
    expect(codeOf(() => adapter.export('meta-address'))).toBe('adapter-closed');
    expect(codeOf(() => adapter.export('recovery-kit', { confirm: confirm['recovery-kit'] }))).toBe('adapter-closed');
    expect(codeOf(() => adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION))).toBe('adapter-closed');
    expect(Object.values(adapter.actions()).every((a) => !a.enabled && a.reason.length > 0)).toBe(true);
  });

  it('a recovery kit rebuilds the same wallet from an empty state', () => {
    const v = derivation.suites['scheme3-mlkem768-legacy'].vectors[1]!;
    const adapter = createWalletAdapter({ master: fromHex(v.master), startIndex: v.startIndex }, { kem: 'ML-KEM-768' });
    const kit = adapter.export('recovery-kit', { confirm: confirm['recovery-kit'] });

    adapter.close();

    const restored = restoreWalletAdapter(kit);

    expect(restored.kem).toBe('ML-KEM-768');
    expect(toHex(restored.metaAddress())).toBe(v.metaAddress);
    expect(codeOf(() => restoreWalletAdapter({ ...kit, version: 2 as 1 }))).toBe('unsupported-backup');
  });
});

describe('ML-KEM-1024 default, ML-KEM-768 only by name, no downgrade', () => {
  it('defaults to ML-KEM-1024 and refuses unknown KEM names', () => {
    expect(DEFAULT_ADAPTER_KEM).toBe('ML-KEM-1024');
    expect(adapterSuite('ML-KEM-1024')).toBe(SCHEME_3);
    expect(adapterSuite('ML-KEM-768')).toBe(MLKEM768_LEGACY_SUITE);
    expect(codeOf(() => adapterSuite('ML-KEM-512' as 'ML-KEM-768'))).toBe('invalid-suite');
    expect(codeOf(() => createWalletAdapter({ master: new Uint8Array(32).fill(7) }, { kem: 'Kyber' as 'ML-KEM-768' }))).toBe('invalid-suite');
  });

  it('new payments always use ML-KEM-1024, also from an ML-KEM-768 adapter', () => {
    const master = new Uint8Array(32).fill(7);
    const a1024 = attachedAdapter({ master });
    const a768 = attachedAdapter({ master }, { kem: 'ML-KEM-768' });

    expect(a1024.metaAddress().length).toBe(1634);
    expect(a768.metaAddress().length).toBe(1250);
    expect(metaAddressId(a1024.metaAddress())).not.toBe(metaAddressId(a768.metaAddress()));
    expect(codeOf(() => a1024.preparePayment({ metaAddress: a768.metaAddress() }))).toBe('invalid-meta-address');
    expect(codeOf(() => a768.preparePayment({ metaAddress: a768.metaAddress() }))).toBe('invalid-meta-address');

    const paidBy768 = a768.preparePayment({ metaAddress: a1024.metaAddress() });

    expect(paidBy768.announce.data.length).toBe(a1024.preparePayment({ metaAddress: a1024.metaAddress() }).announce.data.length);
    expect(a1024.scan([logOfAnnounce(paidBy768.announce, SENDER)]).map((m) => m.stealthAddress)).toEqual([paidBy768.stealthAddress]);
    expect(a768.scan([logOfAnnounce(paidBy768.announce, SENDER)])).toEqual([]);
  });

  it('a registry entry of the other KEM is refused, not paid with the other KEM', () => {
    const master = new Uint8Array(32).fill(7);
    const a1024 = attachedAdapter({ master });
    const a768 = attachedAdapter({ master }, { kem: 'ML-KEM-768' });
    const classical = erc5564MetaAddress({ spendingKey: fromHex(scopelift.vectors[0]!.spendingKey), viewingKey: fromHex(scopelift.vectors[0]!.viewingKey) });

    expect(codeOf(() => a1024.preparePayment({ entries: new Map([[3, a768.metaAddress()]]) }))).toBe('invalid-meta-address');
    expect(codeOf(() => a1024.preparePayment({ entries: new Map([[3, a768.metaAddress()], [1, classical]]) }))).toBe('downgrade-refused');
    expect(a1024.preparePayment({ entries: new Map([[3, a768.metaAddress()], [1, classical]]) }, { allowClassicalFallback: true }).schemeId).toBe(1);
    expect(codeOf(() => a1024.preparePayment({ entries: new Map([[1, classical]]) }))).toBe('invalid-meta-address');
  });

  it('cross-KEM announcements are skipped by the scan', () => {
    const master = new Uint8Array(32).fill(7);
    const a1024 = attachedAdapter({ master });
    const a768 = attachedAdapter({ master }, { kem: 'ML-KEM-768' });
    const pay1024 = a1024.preparePayment({ metaAddress: a1024.metaAddress() });
    const pay768 = generateStealthAddress(a768.metaAddress(), undefined, MLKEM768_LEGACY_SUITE);
    const logs = [logOfAnnounce(pay1024.announce, SENDER), logOfAnnounce(legacyAnnounce(pay768), SENDER)];

    expect(a1024.scan(logs).map((m) => m.stealthAddress)).toEqual([pay1024.stealthAddress]);
    expect(a768.scan(logs).map((m) => m.stealthAddress)).toEqual([pay768.stealthAddress]);
  });

  it('an ML-KEM-768 adapter does not register, and says why', () => {
    const a768 = attachedAdapter({ master: new Uint8Array(32).fill(7) }, { kem: 'ML-KEM-768' });

    expect(codeOf(() => a768.registerRequest())).toBe('invalid-suite');
    expect(a768.actions().register).toEqual({ enabled: false, reason: 'the schemeId 3 registry entry is ML-KEM-1024; an ML-KEM-768 adapter does not register' });
  });
});

describe('migration through the adapter', () => {
  const v = scopelift.vectors[0]!;
  const input = { spendingKey: fromHex(v.spendingKey), viewingKey: fromHex(v.viewingKey), kemSecret: new Uint8Array(32).fill(9) };

  it('finds old schemeId 1 and new schemeId 3 payments, filters both, clears the old entry on request', () => {
    const wallet = attachedAdapter({ erc5564: input });
    const sender = attachedAdapter({ master: new Uint8Array(32).fill(5) });
    const old = sender.preparePayment({ entries: new Map([[1, wallet.legacyMetaAddress()!]]) }, { allowClassicalFallback: true, value: 10n ** 15n });
    const fresh = sender.preparePayment({ entries: new Map([[1, wallet.legacyMetaAddress()!], [3, wallet.metaAddress()]]) }, { value: 2n * 10n ** 15n });
    const matches = wallet.scan([logOfAnnounce(old.announce, SENDER), logOfAnnounce(fresh.announce, SENDER)]);

    expect(old.discovery).toBe('classical-only');
    expect(fresh.discovery).toBe('hybrid');
    expect(old.transfer).toEqual({ to: old.stealthAddress, value: '0x38d7ea4c68000' });
    expect(toHex(matches[0]!.metadata)).toBe(toHex(nativeTransferMetadata(old.viewTag, 10n ** 15n)));
    expect(matches.map((m) => [m.schemeId, m.stealthAddress])).toEqual([[1, old.stealthAddress], [3, fresh.stealthAddress]]);
    expect(wallet.logFilters({ fromBlock: 0 }).map((f) => f.topics[1])).toEqual([
      '0x0000000000000000000000000000000000000000000000000000000000000003',
      '0x0000000000000000000000000000000000000000000000000000000000000001',
    ]);
    expect(wallet.clearLegacyRequest()).toEqual({ to: LOCAL_PIN.registry, data: encodeRegisterKeys(new Uint8Array(0), 1) });
    expect(codeOf(() => sender.clearLegacyRequest())).toBe('invalid-suite');
    expect(sender.logFilters({ fromBlock: 0, toBlock: 99n })).toEqual([{ address: LOCAL_PIN.announcer, topics: [expect.any(String), '0x0000000000000000000000000000000000000000000000000000000000000003'], fromBlock: '0x0', toBlock: '0x63' }]);
  });

  it('a non-migrated adapter ignores schemeId 1 announcements, even with the same secp256k1 keys', () => {
    const migrated = attachedAdapter({ erc5564: input });
    const sender = attachedAdapter({ master: new Uint8Array(32).fill(5) });
    const old = sender.preparePayment({ entries: new Map([[1, migrated.legacyMetaAddress()!]]) }, { allowClassicalFallback: true });
    const plain = attachedAdapter({ seed: new Uint8Array([...input.spendingKey, ...input.viewingKey, ...new Uint8Array(64).fill(3)]) });

    expect(plain.scan([logOfAnnounce(old.announce, SENDER)])).toEqual([]);
    expect(migrated.scan([logOfAnnounce(old.announce, SENDER)])).toHaveLength(1);
  });

  it('a descriptor that the keys do not reproduce stops the adapter before any scan', () => {
    const { descriptor } = attachedAdapter({ erc5564: input }).export('recovery-kit', { confirm: confirm['recovery-kit'] }).keys as unknown as { descriptor: MigrationDescriptor };

    expect(() => createWalletAdapter({ erc5564: input, descriptor })).not.toThrow();
    expect(codeOf(() => createWalletAdapter({ erc5564: { ...input, kemSecret: new Uint8Array(32).fill(8) }, descriptor }))).toBe('key-mismatch');
  });
});

describe('UI state: one forward-only status line, every disabled action says why', () => {
  it('moves keys-ready, deployment-verified, scanned, closed and never back', () => {
    const adapter = createWalletAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const seen = [adapter.status().stage];

    adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    seen.push(adapter.status().stage);
    adapter.scan([]);
    seen.push(adapter.status().stage);
    adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);
    seen.push(adapter.status().stage);
    adapter.close();
    seen.push(adapter.status().stage);

    expect(seen).toEqual(['keys-ready', 'deployment-verified', 'scanned', 'scanned', 'closed']);
    expect(seen.map((s) => ADAPTER_STAGES.indexOf(s))).toEqual([...seen.map((s) => ADAPTER_STAGES.indexOf(s))].sort((x, y) => x - y));
  });

  it('createStatusLine refuses to move back or to an unknown stage', () => {
    const line = createStatusLine(['a', 'b', 'c'] as const, 'a', 'start');

    line.advance('c', 'end');

    expect(codeOf(() => line.advance('b', 'back'))).toBe('invalid-length');
    expect(codeOf(() => line.advance('x' as 'a', 'x'))).toBe('invalid-length');
    expect(codeOf(() => createStatusLine(['a'] as const, 'z' as 'a', 'x'))).toBe('invalid-length');
    expect(line.current()).toEqual({ stage: 'c', text: 'end' });
  });

  it('before verification every gated action is disabled with a reason; after it they enable', () => {
    const adapter = createWalletAdapter({ seed: fromHex(generated.recipients.A.seed) });
    const before = adapter.actions();

    for (const [name, state] of Object.entries(before)) {
      if (name === 'exportRecoveryKit') expect(state.enabled).toBe(true);
      else expect(state).toEqual({ enabled: false, reason: 'verify the chain id and the Announcer and Registry code first' });
    }

    adapter.useDeployment(LOCAL_PIN, LOCAL_OBSERVATION);

    expect(adapter.actions()).toMatchObject({ displayMetaAddress: { enabled: true }, register: { enabled: true }, scan: { enabled: true }, preparePayment: { enabled: true } });
    expect(adapter.actions().exportStealthKey).toEqual({ enabled: false, reason: 'no payment found yet: scan first' });
  });
});
