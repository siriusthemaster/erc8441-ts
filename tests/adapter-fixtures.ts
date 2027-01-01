/** Shared fixtures for the E-169 wallet adapter tests. Disposable test values only. */
import { address as abiAddress, bytes as abiBytes, decodeBytesAt, encodeArguments, encodeCall, uint256 } from '../src/abi.ts';
import { bytesToBigInt, concatBytes, fromHex, toHex, type Hex } from '../src/bytes.ts';
import { ANNOUNCEMENT_TOPIC, ANNOUNCER, codeHash, type GeneratedStealthAddress, REGISTRY, type CallRequest, type DeploymentObservation, type DeploymentPin, type RpcLog } from '../src/index.ts';
import mocks from './fixtures/erc5564-mocks.json' with { type: 'json' };

export const ANNOUNCER_CODE: Hex = mocks.contracts.ERC5564Announcer.runtimeBytecode as Hex;
export const REGISTRY_CODE: Hex = mocks.contracts.ERC6538Registry.runtimeBytecode as Hex;

/** The local anvil chain the tests use. Not a fork of any public network. */
export const LOCAL_CHAIN_ID = 31337;

export const LOCAL_PIN: DeploymentPin = {
  label: 'local anvil 31337 (not a fork)',
  chainId: LOCAL_CHAIN_ID,
  announcer: ANNOUNCER,
  registry: REGISTRY,
  announcerCodeHash: codeHash(ANNOUNCER_CODE),
  registryCodeHash: codeHash(REGISTRY_CODE),
};

export const LOCAL_OBSERVATION: DeploymentObservation = {
  chainId: `0x${LOCAL_CHAIN_ID.toString(16)}`,
  announcerCode: ANNOUNCER_CODE,
  registryCode: REGISTRY_CODE,
};

function word(value: bigint): Hex {
  return `0x${value.toString(16).padStart(64, '0')}`;
}

/** The `Announcement` log the mock Announcer emits for an `announce` call sent by `caller`. */
export function logOfAnnounce(call: CallRequest, caller: string, extra: Partial<RpcLog> = {}): RpcLog {
  const args = fromHex(call.data).slice(4);
  const schemeId = bytesToBigInt(args.slice(0, 32));
  const stealthAddress = bytesToBigInt(args.slice(32, 64));
  const data = encodeArguments([abiBytes(decodeBytesAt(args, 64)), abiBytes(decodeBytesAt(args, 96))]);

  return {
    address: call.to,
    topics: [ANNOUNCEMENT_TOPIC, word(schemeId), word(stealthAddress), word(BigInt(caller))],
    data: toHex(data),
    ...extra,
  };
}

/**
 * The `announce` call an old sender made for a payment in the ML-KEM-768 schemeId 3 wire format
 * (1121-byte `epk || ct`). `encodeAnnounceFor` refuses it on purpose, so it is encoded raw here.
 */
export function legacyAnnounce(generated: GeneratedStealthAddress, announcer: string = ANNOUNCER): CallRequest {
  return {
    to: announcer as Hex,
    data: toHex(encodeCall('announce(uint256,address,bytes,bytes)', [
      uint256(3n),
      abiAddress(generated.stealthAddress),
      abiBytes(generated.ephemeralPubKey),
      abiBytes(concatBytes(Uint8Array.of(generated.viewTag))),
    ])),
  };
}
