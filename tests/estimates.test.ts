import { describe, expect, it } from 'vitest';

import {
  cycleTotal,
  eip7976SignatureFloorGas,
  EIP7976_GAS_PER_CALLDATA_BYTE,
  LEANSPHINCS_F_CALLDATA_FLOOR_GAS,
  LEANSPHINCS_F_SIGNATURE_BYTES,
  LEANSPHINCS_GAS_SOURCE,
  LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS,
  LEANSPHINCS_LAYERED_SIGNATURE_BYTES,
  MEASURED_GLAMSTERDAM,
  MEASURED_PRAGUE,
  paymentTotal,
  TX_INTRINSIC_GAS,
} from '../src/estimates.ts';

describe('leanSPHINCS spend gas estimates (qu0b, ethereum/pm#2328)', () => {
  it('pins the source comment and the two sizes and floors it states', () => {
    expect(LEANSPHINCS_GAS_SOURCE).toBe(
      'https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327',
    );
    expect(LEANSPHINCS_F_SIGNATURE_BYTES).toBe(4660);
    expect(LEANSPHINCS_LAYERED_SIGNATURE_BYTES).toBe(7740);
    expect(LEANSPHINCS_F_CALLDATA_FLOOR_GAS).toBe(322_000);
    expect(LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS).toBe(520_000);
  });

  it('the EIP-7976 intrinsic-plus-rate check sits next to the rounded citations', () => {
    expect(eip7976SignatureFloorGas(LEANSPHINCS_F_SIGNATURE_BYTES)).toBe(
      TX_INTRINSIC_GAS + EIP7976_GAS_PER_CALLDATA_BYTE * 4660,
    );
    expect(eip7976SignatureFloorGas(LEANSPHINCS_F_SIGNATURE_BYTES)).toBe(319_240);
    expect(eip7976SignatureFloorGas(LEANSPHINCS_LAYERED_SIGNATURE_BYTES)).toBe(516_360);
    expect(LEANSPHINCS_F_CALLDATA_FLOOR_GAS - 319_240).toBe(2_760);
    expect(LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS - 516_360).toBe(3_640);
  });

  it('does not treat 5.7 kB or 144-bit as the source numbers', () => {
    expect(LEANSPHINCS_F_SIGNATURE_BYTES).not.toBe(5684);
    expect(LEANSPHINCS_LAYERED_SIGNATURE_BYTES).not.toBe(5684);
  });

  it('keeps measured Glamsterdam receipts unchanged and shows the published ECDSA total', () => {
    const { announceScheme3WithMetadata, firstFundFresh, ecdsaSweepExisting, perPaymentEcdsa } =
      MEASURED_GLAMSTERDAM;
    expect(
      paymentTotal(announceScheme3WithMetadata, firstFundFresh, ecdsaSweepExisting),
    ).toBe(perPaymentEcdsa);
    expect(perPaymentEcdsa).toBe(330_968);
    expect(MEASURED_PRAGUE.perPayment).toBe(
      paymentTotal(
        MEASURED_PRAGUE.announceScheme3ViewTagOnly,
        MEASURED_PRAGUE.fundOrSweep,
        MEASURED_PRAGUE.fundOrSweep,
      ),
    );
  });

  it('recomputes the Glamsterdam per-payment and four-step totals with the cited floors', () => {
    const m = MEASURED_GLAMSTERDAM;
    expect(paymentTotal(m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_F_CALLDATA_FLOOR_GAS)).toBe(
      631_968,
    );
    expect(
      paymentTotal(m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS),
    ).toBe(829_968);
    expect(paymentTotal(m.announceScheme3ViewTagOnly, m.firstFundFresh, LEANSPHINCS_F_CALLDATA_FLOOR_GAS)).toBe(
      629_920,
    );
    expect(cycleTotal(m.registerScheme3, m.announceScheme3WithMetadata, m.firstFundFresh, m.ecdsaSweepExisting)).toBe(
      4_894_537,
    );
    expect(
      cycleTotal(m.registerScheme3, m.announceScheme3WithMetadata, m.firstFundFresh, LEANSPHINCS_F_CALLDATA_FLOOR_GAS),
    ).toBe(5_195_537);
    expect(
      cycleTotal(
        m.registerScheme3,
        m.announceScheme3WithMetadata,
        m.firstFundFresh,
        LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS,
      ),
    ).toBe(5_393_537);
  });

  it('the cited spend floor already exceeds the measured 204,600 new-account cost', () => {
    expect(LEANSPHINCS_F_CALLDATA_FLOOR_GAS).toBeGreaterThan(MEASURED_GLAMSTERDAM.firstFundFresh);
    expect(LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS).toBeGreaterThan(MEASURED_GLAMSTERDAM.firstFundFresh);
  });
});
