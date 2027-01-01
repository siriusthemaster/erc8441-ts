/**
 * One interface for the receive side of ERC-8441: offline meta-address creation, announcement
 * scanning, payment preparation and explicit export. ML-KEM-1024 (schemeId 3) is the default;
 * ML-KEM-768 is used only when asked for by name, to receive, scan, export and restore keys of the
 * schemeId 3 wire format before ERC-8441 PR 2410. New payments always use ML-KEM-1024. See
 * docs/WALLET-ADAPTER.md.
 *
 * Nothing here touches the network, storage or the clipboard. The caller runs the JSON-RPC
 * requests this module builds (`deploymentProbe`, `logFilters`, `registerRequest`, the payment
 * calls) and hands the results back. No address is shown and no scan result is returned until the
 * chain id and the Announcer and Registry code are verified against a pin.
 *
 * Author: Sirius (@siriusthemaster)
 */
import { keccak_256 } from '@noble/hashes/sha3.js';

import { bigIntToBytes, fromHex, toHex, type Hex } from './bytes.ts';
import { DS_COMBINER, SCHEME_ID } from './constants.ts';
import { ANNOUNCEMENT_TOPIC, decodeAnnouncementLog, encodeAnnounceFor, encodeRegisterKeys, nativeTransferMetadata } from './contracts.ts';
import { checksumAddress } from './curve.ts';
import { deriveKeys } from './derive.ts';
import {
  createErc5564Scanner,
  ERC5564_SCHEME_ID,
  erc5564MetaAddress,
  erc5564StealthKey,
  generateErc5564StealthAddress,
  migrateErc5564Keys,
  scanErc5564Announcement,
  verifyMigrationDescriptor,
  type Erc5564Scanner,
  type MigrationDescriptor,
  type MigrationInput,
} from './erc5564.ts';
import { StealthError } from './errors.ts';
import { ML_KEM_768 } from './kem.ts';
import { generateKeys, type KeyGenOutput } from './keys.ts';
import { decodeMetaAddress, metaAddressToUri } from './meta.ts';
import { stealthKeyFor } from './methods.ts';
import { createScanner, scanAnnouncement, type Scanner } from './scanner.ts';
import { selectSuite, type RegistryEntries } from './selection.ts';
import { generateStealthAddress, type GeneratedStealthAddress, type TestRandomness } from './sender.ts';
import { defineSuite, SCHEME_3, SCHEME_NAME, type HybridSuite } from './suite.ts';

/** The `to` and `data` of a contract call, as hex strings any EIP-1193 provider accepts. */
export type CallRequest = { to: Hex; data: Hex };

/** A block number, or a block tag. */
export type BlockRef = bigint | number | 'latest' | 'earliest' | 'pending' | 'safe' | 'finalized';

/** An `eth_getLogs` filter, JSON-RPC encoded. */
export type LogFilter = { address: Hex; topics: [Hex, Hex]; fromBlock: string; toBlock: string };

/** A log as an EIP-1193 provider returns it. Only `topics` and `data` are required. */
export type RpcLog = {
  address?: string;
  topics: readonly string[];
  data: string;
  blockNumber?: string | null;
  transactionHash?: string | null;
  logIndex?: string | null;
};

/** A non-negative integer as a JSON-RPC quantity. */
export function rpcQuantity(value: bigint | number): Hex {
  const n = BigInt(value);

  if (n < 0n) throw new StealthError('invalid-length', 'a JSON-RPC quantity must not be negative');

  return `0x${n.toString(16)}`;
}

function blockRef(value: BlockRef): string {
  return typeof value === 'string' ? value : rpcQuantity(value);
}

function announcementFilter(range: { fromBlock: BlockRef; toBlock?: BlockRef }, schemeId: number, announcer: Hex): LogFilter {
  return {
    address: announcer,
    topics: [ANNOUNCEMENT_TOPIC, toHex(bigIntToBytes(BigInt(schemeId), 32))],
    fromBlock: blockRef(range.fromBlock),
    toBlock: blockRef(range.toBlock ?? 'latest'),
  };
}

/** The KEM an adapter uses. Chosen by name only, never guessed from a length. */
export type AdapterKem = 'ML-KEM-1024' | 'ML-KEM-768';

/** The default KEM of a new adapter. */
export const DEFAULT_ADAPTER_KEM: AdapterKem = 'ML-KEM-1024';

/**
 * schemeId 3 with ML-KEM-768: the wire format before ERC-8441 PR 2410 (1250-byte meta-address,
 * 1121-byte `epk || ct`). Not registered, so no registry lookup or length check ever picks it.
 */
export const MLKEM768_LEGACY_SUITE: HybridSuite = defineSuite({ schemeId: SCHEME_ID, name: SCHEME_NAME, kem: ML_KEM_768, combinerDomain: DS_COMBINER });

/** The suite of an adapter KEM. Throws `invalid-suite` for any other name. */
export function adapterSuite(kem: AdapterKem): HybridSuite {
  if (kem === 'ML-KEM-1024') return SCHEME_3;
  if (kem === 'ML-KEM-768') return MLKEM768_LEGACY_SUITE;

  throw new StealthError('invalid-suite', `unknown adapter KEM ${String(kem)}`);
}

/** Where the adapter keys come from. */
export type AdapterKeySource =
  /** A 32-byte master, expanded with `deriveKeys` from `startIndex` (0 by default). */
  | { master: Uint8Array; startIndex?: number }
  /** A keygen seed (128 bytes for ML-KEM), used as is with `generateKeys`. */
  | { seed: Uint8Array }
  /** An existing ERC-5564 schemeId 1 wallet plus its separate KEM secret. */
  | { erc5564: MigrationInput; descriptor?: MigrationDescriptor };

export type AdapterOptions = { kem?: AdapterKem };

/** What a deployment must look like before the adapter shows anything. The caller supplies the pin. */
export type DeploymentPin = {
  /** Human label, shown in the status line, for example `local anvil 31337`. */
  label: string;
  chainId: number | bigint;
  announcer: string;
  registry: string;
  /** `keccak256` of the Announcer runtime code. */
  announcerCodeHash: string;
  /** `keccak256` of the Registry runtime code. */
  registryCodeHash: string;
};

/** What the caller read from its node: `eth_chainId` and `eth_getCode` of the two contracts. */
export type DeploymentObservation = { chainId: number | bigint | string; announcerCode: string; registryCode: string };

/** A deployment that passed {@link verifyDeployment}. Only that function makes one. */
export type VerifiedDeployment = Readonly<{ label: string; chainId: bigint; announcer: Hex; registry: Hex }>;

const verifiedDeployments = new WeakSet<object>();

/** `keccak256` of runtime code given as hex. */
export function codeHash(code: string): Hex {
  return toHex(keccak_256(fromHex(code)));
}

function pinAddress(value: string, label: string): Hex {
  if (!/^0x[0-9a-fA-F]{40}$/u.test(value)) {
    throw new StealthError('unverified-deployment', `${label} must be a 20-byte hex address`);
  }

  return checksumAddress(value);
}

function chainIdOf(value: number | bigint | string, label: string): bigint {
  try {
    const n = typeof value === 'string' ? BigInt(/^0x[0-9a-fA-F]+$/u.test(value) || /^[0-9]+$/u.test(value) ? value : 'x') : BigInt(value);

    if (n <= 0n || n >= 1n << 256n) throw new RangeError('out of range');

    return n;
  } catch {
    throw new StealthError('unverified-deployment', `${label} is not a valid chain id`);
  }
}

/** The JSON-RPC requests whose results make a {@link DeploymentObservation}. The caller sends them. */
export function deploymentProbe(pin: DeploymentPin): { chainId: { method: 'eth_chainId'; params: [] }; announcerCode: { method: 'eth_getCode'; params: [Hex, 'latest'] }; registryCode: { method: 'eth_getCode'; params: [Hex, 'latest'] } } {
  return {
    chainId: { method: 'eth_chainId', params: [] },
    announcerCode: { method: 'eth_getCode', params: [pinAddress(pin.announcer, 'announcer'), 'latest'] },
    registryCode: { method: 'eth_getCode', params: [pinAddress(pin.registry, 'registry'), 'latest'] },
  };
}

/**
 * Compare an observation with a pin. Throws `unverified-deployment` on another chain id, a
 * contract with no code, or code whose hash differs from the pin. Returns the only kind of object
 * the adapter accepts as a deployment.
 */
export function verifyDeployment(pin: DeploymentPin, observation: DeploymentObservation): VerifiedDeployment {
  const chainId = chainIdOf(pin.chainId, 'the pinned chain id');
  const announcer = pinAddress(pin.announcer, 'announcer');
  const registry = pinAddress(pin.registry, 'registry');

  if (chainIdOf(observation.chainId, 'the observed chain id') !== chainId) {
    throw new StealthError('unverified-deployment', `the node is on chain ${chainIdOf(observation.chainId, 'chain id')}, the pin is for chain ${chainId}`);
  }

  for (const [label, code, pinned] of [
    ['Announcer', observation.announcerCode, pin.announcerCodeHash],
    ['Registry', observation.registryCode, pin.registryCodeHash],
  ] as const) {
    let bytes: Uint8Array;

    try {
      bytes = fromHex(code);
    } catch {
      throw new StealthError('unverified-deployment', `the ${label} code is not hex`);
    }

    if (bytes.length === 0) {
      throw new StealthError('unverified-deployment', `there is no ${label} code at the pinned address`);
    }

    if (toHex(keccak_256(bytes)) !== pinned.toLowerCase()) {
      throw new StealthError('unverified-deployment', `the ${label} code does not match the pin`);
    }
  }

  const deployment: VerifiedDeployment = Object.freeze({ label: pin.label, chainId, announcer, registry });

  verifiedDeployments.add(deployment);

  return deployment;
}

/** True only for an object returned by {@link verifyDeployment}. */
export function isVerifiedDeployment(value: unknown): value is VerifiedDeployment {
  return typeof value === 'object' && value !== null && verifiedDeployments.has(value);
}

/** The status line stages, in order. The line never moves back. */
export const ADAPTER_STAGES: readonly ['keys-ready', 'deployment-verified', 'scanned', 'closed'] = ['keys-ready', 'deployment-verified', 'scanned', 'closed'];

export type AdapterStage = (typeof ADAPTER_STAGES)[number];

export type StatusLine<S extends string> = {
  current(): { stage: S; text: string };
  /** Move to `stage`, the same stage or a later one. An earlier stage throws. */
  advance(stage: S, text: string): void;
};

/** A forward-only status line over `stages`. */
export function createStatusLine<S extends string>(stages: readonly S[], first: S, text: string): StatusLine<S> {
  let index = stages.indexOf(first);
  let line = text;

  if (index < 0) throw new StealthError('invalid-length', `unknown stage ${first}`);

  return {
    current: () => ({ stage: stages[index]!, text: line }),
    advance(stage: S, next: string): void {
      const to = stages.indexOf(stage);

      if (to < 0) throw new StealthError('invalid-length', `unknown stage ${stage}`);
      if (to < index) throw new StealthError('invalid-length', `the status line does not move back from ${stages[index]} to ${stage}`);

      index = to;
      line = next;
    },
  };
}

/** Whether a UI may enable an action. A disabled action always says why. */
export type ActionState = { enabled: true } | { enabled: false; reason: string };

export type AdapterAction = 'displayMetaAddress' | 'register' | 'scan' | 'preparePayment' | 'exportStealthKey' | 'exportRecoveryKit';

/** One payment found by {@link WalletAdapter.scan}. Holds no secret. */
export type AdapterMatch = Readonly<{
  /** `chainId:schemeId:address`, the deduplication key. */
  id: string;
  schemeId: number;
  discovery: 'hybrid' | 'classical-only';
  chainId: bigint;
  stealthAddress: Hex;
  caller: Hex;
  /** Unauthenticated: anyone can replay an announcement with other metadata. Never show an amount from it as a fact. */
  metadata: Uint8Array;
  blockNumber: bigint | null;
  transactionHash: string | null;
  logIndex: bigint | null;
}>;

export type PreparedPayment = {
  schemeId: number;
  discovery: 'hybrid' | 'classical-only';
  stealthAddress: Hex;
  viewTag: number;
  /** The `announce` call, to the verified Announcer. */
  announce: CallRequest;
  /** The funding transfer when `value` was given. */
  transfer: { to: Hex; value: Hex } | null;
};

export type PaymentOptions = {
  /** Native value in wei. Adds ERC-5564 native transfer metadata and a `transfer`. */
  value?: bigint;
  /** Allow paying a schemeId 1 entry when no usable ML-KEM-1024 entry exists. Default false. */
  allowClassicalFallback?: boolean;
  /** Fixed randomness for tests only. */
  testing?: TestRandomness;
  /** Fixed schemeId 1 sender key for tests only. */
  testingSenderKey?: Uint8Array;
};

/** The confirmation phrase each secret export needs, typed by the user or passed by the caller. */
export const EXPORT_CONFIRMATIONS: Readonly<{ 'tracking-key': 'export tracking key'; 'spending-key': 'export spending key'; 'stealth-key': 'export stealth key'; 'recovery-kit': 'export recovery kit' }> = Object.freeze({
  'tracking-key': 'export tracking key',
  'spending-key': 'export spending key',
  'stealth-key': 'export stealth key',
  'recovery-kit': 'export recovery kit',
});

/** Everything needed to rebuild the adapter from an empty state. Secret: store it offline. */
export type RecoveryKit = { version: 1; kem: AdapterKem; keys: AdapterKeySource };

export type WalletAdapter = {
  readonly schemeId: number;
  readonly kem: AdapterKem;
  /** True when the adapter also scans ERC-5564 schemeId 1 (a migrated wallet). */
  readonly migrated: boolean;
  /** The meta-address bytes, created offline. Use `displayMetaAddress` to show it. */
  metaAddress(): Uint8Array;
  /** The schemeId 1 meta-address of a migrated wallet, else `null`. */
  legacyMetaAddress(): Uint8Array | null;
  /** Verify the deployment and attach it. Every call below that shows or scans needs it. */
  useDeployment(pin: DeploymentPin, observation: DeploymentObservation): VerifiedDeployment;
  /** `st:<chain>:0x...` of the meta-address, only after the deployment is verified. */
  displayMetaAddress(chain?: string): string;
  /** The `registerKeys` call at the verified Registry. ML-KEM-768 adapters cannot register. */
  registerRequest(): CallRequest;
  /**
   * The `registerKeys(1, "")` call that clears the schemeId 1 entry of a migrated wallet, as
   * ERC-8441 section 2.3 recommends. Senders with a cached copy may still pay schemeId 1, so the
   * adapter keeps scanning it after the clear.
   */
  clearLegacyRequest(): CallRequest;
  /** The `eth_getLogs` filters to run: the adapter scheme, and schemeId 1 for a migrated wallet. */
  logFilters(range: { fromBlock: BlockRef; toBlock?: BlockRef }): LogFilter[];
  /** Scan logs the caller fetched. Only logs of the verified Announcer are read. Deduplicated by `id`. */
  scan(logs: Iterable<RpcLog>): AdapterMatch[];
  /**
   * Sender side: a payment to a schemeId 3 meta-address, or to fresh registry entries (no downgrade:
   * schemeId 1 only with `allowClassicalFallback`). New payments always use ML-KEM-1024, whatever
   * KEM the adapter holds keys for: the ML-KEM-768 wire format is receive only.
   */
  preparePayment(recipient: { metaAddress: Uint8Array } | { entries: RegistryEntries }, options?: PaymentOptions): PreparedPayment;
  export(kind: 'meta-address'): { metaAddress: Uint8Array; legacyMetaAddress: Uint8Array | null };
  export(kind: 'tracking-key', options: { confirm: string }): { trackingKey: Uint8Array; spendingPublicKey: Uint8Array };
  export(kind: 'spending-key', options: { confirm: string }): { spendingKey: Uint8Array };
  export(kind: 'stealth-key', options: { confirm: string; match: AdapterMatch }): { stealthAddress: Hex; stealthKey: Uint8Array };
  export(kind: 'recovery-kit', options: { confirm: string }): RecoveryKit;
  /** The one status line, forward only. */
  status(): { stage: AdapterStage; text: string };
  /** Which actions a UI may enable now, each disabled one with its reason. */
  actions(): Record<AdapterAction, ActionState>;
  /** Wipe the held keys. Every later call throws `adapter-closed`. */
  close(): void;
};

type HeldSecret = { kind: 'hybrid'; sharedSecret: Uint8Array } | { kind: 'classical'; hashedSecret: Uint8Array };

function copySource(source: AdapterKeySource): AdapterKeySource {
  if ('master' in source) return { master: source.master.slice(), startIndex: source.startIndex ?? 0 };
  if ('seed' in source) return { seed: source.seed.slice() };

  const { spendingKey, viewingKey, kemSecret } = source.erc5564;

  return {
    erc5564: { spendingKey: spendingKey.slice(), viewingKey: viewingKey.slice(), kemSecret: kemSecret.slice() },
    ...(source.descriptor === undefined ? {} : { descriptor: { ...source.descriptor } }),
  };
}

function secretsOf(source: AdapterKeySource): Uint8Array[] {
  if ('master' in source) return [source.master];
  if ('seed' in source) return [source.seed];

  return [source.erc5564.spendingKey, source.erc5564.viewingKey, source.erc5564.kemSecret];
}

function quantityOf(value: string | null | undefined): bigint | null {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]+$/u.test(value)) return null;

  return BigInt(value);
}

/**
 * Build an adapter from keys alone. Deterministic: the same source and KEM give the same
 * meta-address and the same matches. Throws `StealthError` on malformed keys, and `key-mismatch`
 * when an ERC-5564 source comes with a descriptor it does not reproduce.
 */
export function createWalletAdapter(source: AdapterKeySource, options: AdapterOptions = {}): WalletAdapter {
  const kem = options.kem ?? DEFAULT_ADAPTER_KEM;
  const suite = adapterSuite(kem);
  const held = copySource(source);
  let keys: KeyGenOutput;
  let legacy: Erc5564Scanner | null = null;
  let legacySpendingKey: Uint8Array | null = null;

  if ('master' in held) {
    const derived = deriveKeys(held.master, held.startIndex ?? 0, suite);

    held.startIndex = derived.keygenIndex;
    keys = derived;
  } else if ('seed' in held) {
    keys = generateKeys(held.seed, suite);
  } else {
    if (held.descriptor !== undefined) verifyMigrationDescriptor(held.descriptor, held.erc5564, suite);

    const migrated = migrateErc5564Keys(held.erc5564, suite);

    held.descriptor ??= migrated.descriptor;
    keys = migrated;
    legacySpendingKey = held.erc5564.spendingKey;
    legacy = createErc5564Scanner(held.erc5564.viewingKey, erc5564MetaAddress(held.erc5564).slice(0, 33));
  }

  const meta = decodeMetaAddress(keys.metaAddress, suite);
  const scanner: Scanner = createScanner(keys.trackingKey, meta.spendingPublicKey, suite);
  const matchSecrets = new WeakMap<AdapterMatch, HeldSecret>();
  const owned: Uint8Array[] = [...secretsOf(held), keys.masterKey, keys.trackingKey, scanner.viewingKey, scanner.decapsulationKey, ...(legacy === null ? [] : [legacy.viewingKey])];
  const line = createStatusLine(ADAPTER_STAGES, 'keys-ready', `keys ready: schemeId ${suite.schemeId} with ${kem}${legacy === null ? '' : ', ERC-5564 schemeId 1 keys kept'}`);
  let deployment: VerifiedDeployment | null = null;
  const distinctMatches = new Set<string>();
  let closed = false;

  function open(): void {
    if (closed) throw new StealthError('adapter-closed', 'the adapter is closed and its keys are wiped');
  }

  function attached(): VerifiedDeployment {
    open();

    if (deployment === null) throw new StealthError('unverified-deployment', 'verify the chain and deployment before showing or scanning anything');

    return deployment;
  }

  function confirmed(kind: keyof typeof EXPORT_CONFIRMATIONS, given: string | undefined): void {
    if (given !== EXPORT_CONFIRMATIONS[kind]) {
      throw new StealthError('export-refused', `exporting the ${kind} needs the confirmation "${EXPORT_CONFIRMATIONS[kind]}"`);
    }
  }

  function payment(generated: GeneratedStealthAddress, schemeId: number, value: bigint | undefined, at: VerifiedDeployment): PreparedPayment {
    const tail = value === undefined ? undefined : nativeTransferMetadata(generated.viewTag, value).slice(1);

    return {
      schemeId,
      discovery: schemeId === ERC5564_SCHEME_ID ? 'classical-only' : 'hybrid',
      stealthAddress: generated.stealthAddress,
      viewTag: generated.viewTag,
      announce: { to: at.announcer, data: encodeAnnounceFor(generated, tail, schemeId) },
      transfer: value === undefined ? null : { to: generated.stealthAddress, value: rpcQuantity(value) },
    };
  }

  function exportKeys(kind: string, options: { confirm?: string; match?: AdapterMatch } = {}): unknown {
    open();

    switch (kind) {
      case 'meta-address':
        return { metaAddress: keys.metaAddress.slice(), legacyMetaAddress: legacy === null ? null : erc5564MetaAddress((held as { erc5564: MigrationInput }).erc5564) };
      case 'tracking-key':
        confirmed(kind, options.confirm);

        return { trackingKey: keys.trackingKey.slice(), spendingPublicKey: meta.spendingPublicKey.slice() };
      case 'spending-key':
        confirmed(kind, options.confirm);

        return { spendingKey: keys.masterKey.slice() };
      case 'stealth-key': {
        confirmed(kind, options.confirm);

        const match = options.match;
        const secret = match === undefined ? undefined : matchSecrets.get(match);

        if (match === undefined || secret === undefined) {
          throw new StealthError('export-refused', 'pass a match returned by this adapter\'s scan');
        }

        const stealthKey = secret.kind === 'hybrid'
          ? stealthKeyFor(keys.masterKey, match.stealthAddress, secret.sharedSecret)
          : erc5564StealthKey(legacySpendingKey!, { stealthAddress: match.stealthAddress, hashedSecret: secret.hashedSecret });

        return { stealthAddress: match.stealthAddress, stealthKey };
      }
      case 'recovery-kit':
        confirmed(kind, options.confirm);

        return { version: 1, kem, keys: copySource(held) } satisfies RecoveryKit;
      default:
        throw new StealthError('export-refused', `unknown export ${kind}`);
    }
  }

  const adapter: WalletAdapter = {
    schemeId: suite.schemeId,
    kem,
    migrated: legacy !== null,
    metaAddress(): Uint8Array {
      open();

      return keys.metaAddress.slice();
    },
    legacyMetaAddress(): Uint8Array | null {
      open();

      return legacy === null ? null : erc5564MetaAddress((held as { erc5564: MigrationInput }).erc5564);
    },
    useDeployment(pin: DeploymentPin, observation: DeploymentObservation): VerifiedDeployment {
      open();

      let verified: VerifiedDeployment;

      try {
        verified = verifyDeployment(pin, observation);
      } catch (error) {
        // A failed check detaches the previous deployment: the node no longer shows what was pinned.
        deployment = null;
        throw error;
      }

      deployment = verified;

      const stage = line.current().stage === 'keys-ready' ? 'deployment-verified' : line.current().stage;

      line.advance(stage, `deployment verified: ${verified.label} (chain ${verified.chainId})`);

      return verified;
    },
    displayMetaAddress(chain: string = 'eth'): string {
      attached();

      return metaAddressToUri(meta, chain, suite);
    },
    registerRequest(): CallRequest {
      const at = attached();

      if (suite !== SCHEME_3) {
        throw new StealthError('invalid-suite', 'the schemeId 3 registry entry is ML-KEM-1024; an ML-KEM-768 adapter does not register');
      }

      return { to: at.registry, data: encodeRegisterKeys(keys.metaAddress, suite.schemeId) };
    },
    clearLegacyRequest(): CallRequest {
      const at = attached();

      if (legacy === null) throw new StealthError('invalid-suite', 'only a migrated ERC-5564 wallet has a schemeId 1 entry to clear');

      return { to: at.registry, data: encodeRegisterKeys(new Uint8Array(0), ERC5564_SCHEME_ID) };
    },
    logFilters(range: { fromBlock: BlockRef; toBlock?: BlockRef }): LogFilter[] {
      const at = attached();
      const filters = [announcementFilter(range, suite.schemeId, at.announcer)];

      if (legacy !== null) filters.push(announcementFilter(range, ERC5564_SCHEME_ID, at.announcer));

      return filters;
    },
    scan(logs: Iterable<RpcLog>): AdapterMatch[] {
      const at = attached();
      const seen = new Set<string>();
      const found: AdapterMatch[] = [];
      let read = 0;

      for (const log of logs) {
        read++;

        const announcement = decodeAnnouncementLog(log, { announcer: at.announcer });

        if (announcement === null) continue;

        const fields = { ...announcement, chainId: at.chainId };
        let schemeId: number;
        let secret: HeldSecret;
        let stealthAddress: Hex;

        if (announcement.schemeId === BigInt(suite.schemeId)) {
          const match = scanAnnouncement(scanner, fields);

          if (match === null) continue;

          schemeId = suite.schemeId;
          secret = { kind: 'hybrid', sharedSecret: match.sharedSecret };
          stealthAddress = match.stealthAddress;
        } else if (legacy !== null && announcement.schemeId === BigInt(ERC5564_SCHEME_ID)) {
          const match = scanErc5564Announcement(legacy, fields);

          if (match === null) continue;

          schemeId = ERC5564_SCHEME_ID;
          secret = { kind: 'classical', hashedSecret: match.hashedSecret };
          stealthAddress = match.stealthAddress;
        } else {
          continue;
        }

        const id = `${at.chainId}:${schemeId}:${stealthAddress.toLowerCase()}`;

        if (seen.has(id)) continue;

        seen.add(id);

        const result: AdapterMatch = Object.freeze({
          id,
          schemeId,
          discovery: schemeId === ERC5564_SCHEME_ID ? 'classical-only' : 'hybrid',
          chainId: at.chainId,
          stealthAddress,
          caller: announcement.caller,
          metadata: announcement.metadata.slice(),
          blockNumber: quantityOf(log.blockNumber),
          transactionHash: log.transactionHash ?? null,
          logIndex: quantityOf(log.logIndex),
        });

        matchSecrets.set(result, secret);
        owned.push(secret.kind === 'hybrid' ? secret.sharedSecret : secret.hashedSecret);
        found.push(result);
      }

      for (const match of found) distinctMatches.add(match.id);

      line.advance('scanned', `scanned ${read} logs on ${at.label}: ${found.length} matches, ${distinctMatches.size} distinct payments so far`);

      return found;
    },
    preparePayment(recipient: { metaAddress: Uint8Array } | { entries: RegistryEntries }, options: PaymentOptions = {}): PreparedPayment {
      const at = attached();

      if ('metaAddress' in recipient) {
        return payment(generateStealthAddress(recipient.metaAddress, options.testing, SCHEME_3), SCHEME_3.schemeId, options.value, at);
      }

      const choice = selectSuite(recipient.entries, [SCHEME_3], { allowClassicalFallback: options.allowClassicalFallback === true });

      if (choice === null) throw new StealthError('invalid-meta-address', 'the recipient has no usable entry');

      if (choice.suite === null) {
        const senderKey = options.testingSenderKey;

        return payment(generateErc5564StealthAddress(choice.metaAddress, senderKey === undefined ? undefined : { senderKey }), ERC5564_SCHEME_ID, options.value, at);
      }

      return payment(generateStealthAddress(choice.metaAddress, options.testing, SCHEME_3), SCHEME_3.schemeId, options.value, at);
    },
    export: exportKeys as WalletAdapter['export'],
    status(): { stage: AdapterStage; text: string } {
      return line.current();
    },
    actions(): Record<AdapterAction, ActionState> {
      const closedReason = { enabled: false, reason: 'the adapter is closed and its keys are wiped' } as const;

      if (closed) {
        return { displayMetaAddress: closedReason, register: closedReason, scan: closedReason, preparePayment: closedReason, exportStealthKey: closedReason, exportRecoveryKit: closedReason };
      }

      const unverified = { enabled: false, reason: 'verify the chain id and the Announcer and Registry code first' } as const;
      const gated = (state: ActionState): ActionState => (deployment === null ? unverified : state);

      return {
        displayMetaAddress: gated({ enabled: true }),
        register: gated(suite === SCHEME_3 ? { enabled: true } : { enabled: false, reason: 'the schemeId 3 registry entry is ML-KEM-1024; an ML-KEM-768 adapter does not register' }),
        scan: gated({ enabled: true }),
        preparePayment: gated({ enabled: true }),
        exportStealthKey: gated(distinctMatches.size > 0 ? { enabled: true } : { enabled: false, reason: 'no payment found yet: scan first' }),
        exportRecoveryKit: { enabled: true },
      };
    },
    close(): void {
      if (closed) return;

      for (const buffer of owned) buffer.fill(0);

      closed = true;
      deployment = null;
      line.advance('closed', 'closed: keys wiped');
    },
  };

  return Object.freeze(adapter);
}

/** Rebuild an adapter from a {@link RecoveryKit}, from an empty state. */
export function restoreWalletAdapter(kit: RecoveryKit): WalletAdapter {
  if (kit.version !== 1) throw new StealthError('unsupported-backup', `unknown recovery kit version ${String(kit.version)}`);

  return createWalletAdapter(kit.keys, { kem: kit.kem });
}

/** `keccak256(metaAddress)`, for comparing two adapters without printing a meta-address. */
export function metaAddressId(metaAddress: Uint8Array): Hex {
  return toHex(keccak_256(metaAddress));
}
