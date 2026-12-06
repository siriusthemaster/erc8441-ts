import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

import { addressBytes20 } from './abi.ts';
import { assertLength, bigIntToBytes, bytesEqual, concatBytes, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.ts';
import { checksumAddress } from './curve.ts';
import { deriveKeys } from './derive.ts';
import { StealthError } from './errors.ts';
import type { KeyGenOutput } from './keys.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

/**
 * One backup for two things: a 32-byte seed `E` (24 BIP-39 words) that restores both
 *
 * 1. the ERC-8810 post-quantum recovery entry (ML-DSA-44 key, commitment, rotation secrets), derived
 *    exactly as ERC-8810 recommends, so any other ERC-8810 wallet gets the same key from the same
 *    words, and
 * 2. the ERC-8441 scheme 3 stealth keys (ML-KEM-768 + secp256k1), through a separate,
 *    domain-separated master fed to {@link deriveKeys}.
 *
 * The two never share key material: every value is keccak256 over an ABI-encoded tuple whose first
 * word is a different tag hash. Part 2 is this package's convention, not part of either ERC.
 */

/** ERC-8810 registry, the same address on Ethereum, Base, Arbitrum One and OP Mainnet. */
export const ERC8810_REGISTRY = '0x0000000000002128fD14004c9f5EA831e93f2022';
/** Runtime code hash ERC-8810 gives for every chain. Check it before trusting the registry on a chain. */
export const ERC8810_CODE_HASH = '0x7f1f76240688d5064125d2a3601cd0e23e1296ca2703394140729d6929bbc59d';
/** EIP-7932 algorithm type of ML-DSA-44 (FIPS 204), assigned by EIP-8051 and listed in ERC-8810. */
export const ALG_ML_DSA_44 = 0xd1;
/** ML-DSA-44 public key length (FIPS 204 encoding, not the expanded verifier form). */
export const ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
export const BACKUP_SEED_LENGTH = 32;
export const ROTATION_DELAY = 604_800;
export const MAX_SIGNATURE_LIFETIME = 604_800;

const tag = (label: string): Uint8Array => keccak_256(utf8ToBytes(label));

/** `keccak256("PQRecoveryRegistry/ml-dsa-44/v1")` */
export const ML_DSA_44_KEY_TAG: Hex = toHex(tag('PQRecoveryRegistry/ml-dsa-44/v1'));
/** `keccak256("PQRecoveryRegistry/secret/v1")` */
export const SECRET_TAG: Hex = toHex(tag('PQRecoveryRegistry/secret/v1'));
/** `keccak256("PQRecoveryRegistry/rotation/v1")` */
export const ROTATION_TAG: Hex = toHex(tag('PQRecoveryRegistry/rotation/v1'));
/** `keccak256("PQRecoveryRegistry/seal/v1")` */
export const SEAL_TAG: Hex = toHex(tag('PQRecoveryRegistry/seal/v1'));
/** Not from ERC-8810. Tag of the ERC-8441 scheme 3 master derived from the same seed. */
export const STEALTH_MASTER_LABEL = 'erc8441-ts/erc-8810-backup/erc-8441-scheme-3-master/v1';
export const STEALTH_MASTER_TAG: Hex = toHex(tag(STEALTH_MASTER_LABEL));

const REGISTER_TYPE = 'Register(address account,uint8 alg,bytes32 commitment,bytes32 rotationHash,uint256 deadline)';
const DOMAIN_TYPE = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
/** EIP-712 `REGISTER_TYPEHASH` of ERC-8810. */
export const REGISTER_TYPEHASH: Hex = toHex(tag(REGISTER_TYPE));

type Bytes32Like = Uint8Array | Hex;
type AddressLike = string | Uint8Array;

function fromHexOrBytes(value: Bytes32Like): Uint8Array {
  return typeof value === 'string' ? fromHex(value) : value;
}

function word32(value: Bytes32Like, label: string): Uint8Array {
  const bytes = fromHexOrBytes(value);

  assertLength(bytes, 32, label);

  return bytes;
}

const uintWord = (value: bigint | number): Uint8Array => bigIntToBytes(BigInt(value), 32);
const addressWord = (value: AddressLike): Uint8Array => concatBytes(new Uint8Array(12), addressBytes20(value));

function assertAlg(alg: number): void {
  if (!Number.isInteger(alg) || alg < 1 || alg > 255) {
    throw new StealthError('invalid-key', 'alg must be a non-zero EIP-7932 algorithm type (1 to 255)');
  }
}

function assertSeed(seed: Uint8Array): void {
  assertLength(seed, BACKUP_SEED_LENGTH, 'backup seed E');

  if (seed.every((byte) => byte === 0)) {
    throw new StealthError('invalid-key', 'backup seed E must not be zero');
  }
}

// ------------------------------------------------------------------ the 24 words

/** 32 fresh bytes from the platform CSPRNG. Never derive `E` from the account's secp256k1 key. */
export function generateBackupSeed(): Uint8Array {
  return randomBytes(BACKUP_SEED_LENGTH);
}

/** `E` as 24 BIP-39 words (English list): its 256 bits and an 8-bit SHA-256 checksum. */
export function backupSeedToWords(seed: Uint8Array): string {
  assertSeed(seed);

  return entropyToMnemonic(seed, wordlist);
}

/**
 * The 32 bytes the 24 words encode. This is BIP-39 entropy, not the PBKDF2 BIP-39 seed. Throws on
 * any other word count, an unknown word or a bad checksum.
 */
export function wordsToBackupSeed(words: string): Uint8Array {
  const normalized = words.normalize('NFKD').trim().toLowerCase().split(/\s+/).join(' ');

  if (normalized.split(' ').length !== 24 || !validateMnemonic(normalized, wordlist)) {
    throw new StealthError('invalid-key', 'expected 24 valid BIP-39 words (English list) with a correct checksum');
  }

  const seed = mnemonicToEntropy(normalized, wordlist);

  assertSeed(seed);

  return seed;
}

// ------------------------------------------------------------------ ERC-8810 values

/** `keccak256(abi.encodePacked(uint8 alg, pk))`. Same as the registry's `commitmentOf(alg, pk)`. */
export function recoveryCommitment(alg: number, publicKey: Uint8Array): Hex {
  assertAlg(alg);

  if (alg === ALG_ML_DSA_44) {
    assertLength(publicKey, ML_DSA_44_PUBLIC_KEY_LENGTH, 'ML-DSA-44 public key');
  }

  return toHex(keccak_256(concatBytes(Uint8Array.of(alg), publicKey)));
}

/**
 * Last 20 bytes of the commitment: the EIP-7932 `keccak(alg || pk)[12:]` address ERC-8810 says the
 * key would control natively. EIP-8051 text currently describes `keccak256(pubkey)[12:]` instead, so
 * treat this as ERC-8810's reading, not settled protocol.
 */
export function recoveryNativeAddress(commitment: Bytes32Like): Hex {
  return checksumAddress(word32(commitment, 'commitment').slice(12));
}

/** ML-DSA-44 seed `xi = keccak256(abi.encode(ML_DSA_44_KEY_TAG, E, account))`. */
export function deriveRecoveryKeySeed(seed: Uint8Array, account: AddressLike): Uint8Array {
  assertSeed(seed);

  return keccak_256(concatBytes(fromHexOrBytes(ML_DSA_44_KEY_TAG), seed, addressWord(account)));
}

export type RecoveryKey = {
  /** `xi`, 32 bytes. Secret. */
  keySeed: Uint8Array;
  /** FIPS 204 ML-DSA-44 public key, 1312 bytes. Stays off chain; only the commitment is published. */
  publicKey: Uint8Array;
  /** FIPS 204 ML-DSA-44 secret key, 2560 bytes. Secret. */
  secretKey: Uint8Array;
  alg: number;
  commitment: Hex;
};

/** `ML-DSA-44.KeyGen_internal(xi)` (FIPS 204 Algorithm 6) and its ERC-8810 commitment under `0xD1`. */
export function deriveRecoveryKey(seed: Uint8Array, account: AddressLike): RecoveryKey {
  const keySeed = deriveRecoveryKeySeed(seed, account);
  const { publicKey, secretKey } = ml_dsa44.keygen(keySeed);

  return { keySeed, publicKey, secretKey, alg: ALG_ML_DSA_44, commitment: recoveryCommitment(ALG_ML_DSA_44, publicKey) };
}

/** `keccak256(abi.encode(SECRET_TAG, E, chainid, account, nonce))`, `nonce` = the entry's rotation count. */
export function deriveRotationSecret(seed: Uint8Array, chainId: bigint | number, account: AddressLike, nonce: number): Uint8Array {
  assertSeed(seed);

  if (!Number.isInteger(nonce) || nonce < 0 || nonce > 0xffffffff) {
    throw new StealthError('invalid-length', 'nonce is a uint32 rotation count');
  }

  const secret = keccak_256(
    concatBytes(fromHexOrBytes(SECRET_TAG), seed, uintWord(chainId), addressWord(account), uintWord(nonce)),
  );

  if (secret.every((byte) => byte === 0)) {
    throw new StealthError('invalid-key', 'zero secret');
  }

  return secret;
}

/** `keccak256(abi.encode(ROTATION_TAG, chainid, registry, account, secret))`, as `rotationHashOf`. */
export function rotationHash(chainId: bigint | number, registry: AddressLike, account: AddressLike, secret: Bytes32Like): Hex {
  return toHex(
    keccak_256(
      concatBytes(
        fromHexOrBytes(ROTATION_TAG),
        uintWord(chainId),
        addressWord(registry),
        addressWord(account),
        word32(secret, 'secret'),
      ),
    ),
  );
}

/** `keccak256(abi.encode(SEAL_TAG, chainid, registry, account, alg, commitment, nextRotationHash, secret))`, as `sealOf`. */
export function sealHash(
  chainId: bigint | number,
  registry: AddressLike,
  account: AddressLike,
  alg: number,
  commitment: Bytes32Like,
  nextRotationHash: Bytes32Like,
  secret: Bytes32Like,
): Hex {
  assertAlg(alg);

  return toHex(
    keccak_256(
      concatBytes(
        fromHexOrBytes(SEAL_TAG),
        uintWord(chainId),
        addressWord(registry),
        addressWord(account),
        uintWord(alg),
        word32(commitment, 'commitment'),
        word32(nextRotationHash, 'nextRotationHash'),
        word32(secret, 'secret'),
      ),
    ),
  );
}

export type RegisterMessage = {
  chainId: bigint | number;
  registry?: AddressLike;
  account: AddressLike;
  alg: number;
  commitment: Bytes32Like;
  rotationHash: Bytes32Like;
  deadline: bigint | number;
};

/** EIP-712 values for `registerFor`: the struct hash, the domain separator and the digest to sign. */
export function registerDigest(message: RegisterMessage): { structHash: Hex; domainSeparator: Hex; digest: Hex } {
  assertAlg(message.alg);

  const registry = message.registry ?? ERC8810_REGISTRY;
  const structHash = keccak_256(
    concatBytes(
      fromHexOrBytes(REGISTER_TYPEHASH),
      addressWord(message.account),
      uintWord(message.alg),
      word32(message.commitment, 'commitment'),
      word32(message.rotationHash, 'rotationHash'),
      uintWord(message.deadline),
    ),
  );
  const domainSeparator = keccak_256(
    concatBytes(
      tag(DOMAIN_TYPE),
      tag('PQRecoveryRegistry'),
      tag('1'),
      uintWord(message.chainId),
      addressWord(registry),
    ),
  );
  const digest = keccak_256(concatBytes(Uint8Array.of(0x19, 0x01), domainSeparator, structHash));

  return { structHash: toHex(structHash), domainSeparator: toHex(domainSeparator), digest: toHex(digest) };
}

/** Calldata for `register(uint8 alg, bytes32 commitment, bytes32 rotationHash)`. Building it sends nothing. */
export function encodeRecoveryRegister(alg: number, commitment: Bytes32Like, rotationHashValue: Bytes32Like): Hex {
  assertAlg(alg);

  const selector = tag('register(uint8,bytes32,bytes32)').slice(0, 4);

  return toHex(
    concatBytes(selector, uintWord(alg), word32(commitment, 'commitment'), word32(rotationHashValue, 'rotationHash')),
  );
}

// ------------------------------------------------------------------ the second use of the same seed

/**
 * ERC-8441 scheme 3 keygen master from the same seed:
 * `keccak256(abi.encode(STEALTH_MASTER_TAG, E, account))`. Not from ERC-8810 or ERC-8441. Its tag
 * differs from every ERC-8810 tag, so the master never equals, and reveals nothing about, the
 * ML-DSA-44 seed or any rotation secret.
 */
export function deriveStealthMaster(seed: Uint8Array, account: AddressLike): Uint8Array {
  assertSeed(seed);

  return keccak_256(concatBytes(fromHexOrBytes(STEALTH_MASTER_TAG), seed, addressWord(account)));
}

export type BackupOptions = {
  /** Chain of the rotation secret. Default 1 (Ethereum mainnet). */
  chainId?: bigint | number;
  /** Entry rotation count the secret is for. Default 0 (first registration). */
  nonce?: number;
  registry?: AddressLike;
  /** First keygen index for {@link deriveKeys}. Default 0. */
  keygenIndex?: number;
  suite?: HybridSuite;
};

export type Backup = {
  account: Hex;
  recovery: RecoveryKey & { chainId: bigint; nonce: number; secret: Uint8Array; rotationHash: Hex };
  stealth: KeyGenOutput & { keygenIndex: number; master: Uint8Array };
};

/**
 * Everything one 24-word backup restores for `account`: the ERC-8810 entry values and the scheme 3
 * key set. Throws if any two derived secrets coincide (a domain-separation failure, never expected).
 */
export function deriveBackup(seed: Uint8Array, account: AddressLike, options: BackupOptions = {}): Backup {
  const chainId = BigInt(options.chainId ?? 1);
  const nonce = options.nonce ?? 0;
  const registry = options.registry ?? ERC8810_REGISTRY;
  const recoveryKey = deriveRecoveryKey(seed, account);
  const secret = deriveRotationSecret(seed, chainId, account, nonce);
  const master = deriveStealthMaster(seed, account);
  const stealth = deriveKeys(master, options.keygenIndex ?? 0, options.suite ?? SCHEME_3);

  const secrets = [
    seed,
    recoveryKey.keySeed,
    secret,
    master,
    stealth.masterKey,
    ...chunks32(stealth.trackingKey),
  ];

  for (let i = 0; i < secrets.length; i++) {
    for (let j = i + 1; j < secrets.length; j++) {
      if (bytesEqual(secrets[i]!, secrets[j]!)) {
        throw new StealthError('key-mismatch', 'two derived secrets coincide: domain separation failed');
      }
    }
  }

  return {
    account: checksumAddress(addressBytes20(account)),
    recovery: { ...recoveryKey, chainId, nonce, secret, rotationHash: rotationHash(chainId, registry, account, secret) },
    stealth: { ...stealth, master },
  };
}

function chunks32(bytes: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];

  for (let at = 0; at < bytes.length; at += 32) {
    out.push(bytes.slice(at, at + 32));
  }

  return out;
}
