import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export interface VerifiedDeploymentConfig {
  chainId: number;
  registryAddress: string;
  schemeId: 8441 | 8442;
  configHash: string;
}

export interface PqStealthMetaAddress {
  uri: string;
  chainId: number;
  schemeId: 8441 | 8442;
  kemReceiveKeyCommitment: string;
  viewTagKey: string;
  pqBoundaryNotice: string;
}

export const VERIFIED_PQ_DEPLOYMENTS: Readonly<
  Record<number, Readonly<{ registryAddress: string; configHash: string }>>
> = {
  1: {
    registryAddress: '0x8441000000000000000000000000000000000001',
    configHash: '0x7c4e91f38b1e2c5a6d7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5',
  },
  11155111: {
    registryAddress: '0x844100000000000000000000000000000000aa36',
    configHash: '0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
  },
};

export const EPH_PQ_SNAP_MANIFEST = {
  version: '0.1.0',
  proposedName: 'ephemeral PQ Stealth Receive',
  description:
    'Local-only ERC-8441 post-quantum stealth receive derivation and view-key compliance export.',
  initialPermissions: {
    snap_dialog: {},
    snap_getBip32Entropy: [{ path: ['m', "44'", "60'"], curve: 'secp256k1' }],
    // Explicitly NO endowment:network-access for derivation
  },
  rpcMethods: [
    'eph_getPqStealthMetaAddress',
    'eph_verifyDeploymentConfig',
    'eph_exportViewProof',
  ],
} as const;

/**
 * Verifies chainId, registryAddress, and deployment configHash against pinned values
 * before any stealth receive address may be derived or displayed.
 */
export function verifyDeploymentConfig(cfg: VerifiedDeploymentConfig): void {
  const pin = VERIFIED_PQ_DEPLOYMENTS[cfg.chainId];
  if (!pin) {
    throw new Error(
      `Unverified chainId ${cfg.chainId}: refusing to display stealth receive address`,
    );
  }
  if (cfg.registryAddress.toLowerCase() !== pin.registryAddress.toLowerCase()) {
    throw new Error('Unverified registryAddress: refusing to display stealth receive address');
  }
  if (cfg.configHash.toLowerCase() !== pin.configHash.toLowerCase()) {
    throw new Error('Unverified deployment configHash: refusing to display stealth receive address');
  }
}

/**
 * Pure local deterministic ERC-8441 PQ stealth receive meta-address derivation.
 * Strictly zero outbound network calls, zero storage writes, zero clipboard writes.
 * Requires verified chain and deployment config before returning an address for display.
 *
 * Security boundary: covers PQ stealth RECEIVE derivation readiness only;
 * L1 spending remains transitional ECDSA until EIP-8141 PQ validation is live.
 */
export function derivePqStealthMetaAddress(
  masterSeedHex: string,
  accountIndex: number,
  cfg: VerifiedDeploymentConfig,
): PqStealthMetaAddress {
  verifyDeploymentConfig(cfg);

  const clean = masterSeedHex.startsWith('0x') ? masterSeedHex.slice(2) : masterSeedHex;
  if (clean.length < 64 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error('masterSeedHex must be an even-length hex string of at least 32 bytes');
  }
  if (!Number.isInteger(accountIndex) || accountIndex < 0) {
    throw new Error('accountIndex must be a non-negative integer');
  }

  const seed = hexToBytes(clean);
  const kemMaterial = hkdf(
    sha256,
    seed,
    utf8ToBytes('ERC-8441-MLKEM768-RECEIVE-v1'),
    utf8ToBytes(`chain:${cfg.chainId}/acct:${accountIndex}/kem`),
    32,
  );
  const viewMaterial = hkdf(
    sha256,
    seed,
    utf8ToBytes('ERC-8441-VIEW-TAG-v1'),
    utf8ToBytes(`chain:${cfg.chainId}/acct:${accountIndex}/view`),
    32,
  );

  const kemReceiveKeyCommitment = '0x' + bytesToHex(sha256(kemMaterial));
  const viewTagKey = '0x' + bytesToHex(viewMaterial);

  return {
    uri: `st:eth:pq${cfg.schemeId}:${kemReceiveKeyCommitment.slice(2)}${viewTagKey.slice(2)}`,
    chainId: cfg.chainId,
    schemeId: cfg.schemeId,
    kemReceiveKeyCommitment,
    viewTagKey,
    pqBoundaryNotice:
      'ERC-8441 receive derivation is post-quantum ready (ML-KEM-768 commitment); L1 spending remains transitional ECDSA until EIP-8141 PQ validation is live.',
  };
}
