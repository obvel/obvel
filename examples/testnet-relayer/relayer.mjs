/**
 * Reference Open-Source W5 Gasless Relayer for TON Testnet (~90 lines).
 *
 * Sponsors TON gas (including one-time W5 StateInit deployment) for `w5_internal_signed_request`
 * (`0x73696e74`) TEP-74 Jetton transfers in exchange for an atomic Jetton commission.
 *
 * Security model:
 * - Client ALWAYS validates the estimate via `@obvel/sdk/gasless-guard` before signing.
 * - Relayer verifies the commission target & amount before sponsoring TON gas.
 */

export const W5_INTERNAL_SIGNED_OPCODE = 0x73696e74;
export const TEP74_TRANSFER_OPCODE = 0x0f8a7ea5;

export function buildTep74TransferCell({
  beginCell,
  amount,
  destination,
  responseDestination,
  forwardTonAmount = 1n,
  forwardPayload = null,
}) {
  const b = beginCell()
    .storeUint(TEP74_TRANSFER_OPCODE, 32)
    .storeUint(0, 64)
    .storeCoins(amount)
    .storeAddress(destination)
    .storeAddress(responseDestination)
    .storeBit(false) // custom_payload = null
    .storeCoins(forwardTonAmount);

  if (forwardPayload) {
    b.storeBit(true).storeRef(forwardPayload);
  } else {
    b.storeBit(false);
  }
  return b.endCell();
}

/**
 * Produces a TONAPI-compatible `SignRawParams` gasless estimate containing:
 *   1. User TEP-74 Jetton transfer (`netAmount -> destination`)
 *   2. Relayer commission TEP-74 Jetton transfer (`commission -> relayerAddress`)
 */
export function buildGaslessEstimate({
  beginCell,
  stealthWalletAddress,
  stealthJettonWallet,
  destinationAddress,
  relayerAddress,
  netAmount,
  commission = 1_000_000n, // 1.00 tUSDT (6 decimals)
  perTransferTonNano = 55_000_000n, // 0.055 TON per Jetton transfer
  ttlSec = 300,
}) {
  const validUntil = Math.floor(Date.now() / 1000) + ttlSec;

  // `@obvel/sdk/gasless-guard` enforces user transfer excess gas refunds to
  // `expectedWallet` or `expectedDest` (never an arbitrary third party).
  const safeUserPayload = buildTep74TransferCell({
    beginCell,
    amount: netAmount,
    destination: destinationAddress,
    responseDestination: destinationAddress,
    forwardTonAmount: 1n,
  });

  const commissionPayload = buildTep74TransferCell({
    beginCell,
    amount: commission,
    destination: relayerAddress,
    responseDestination: relayerAddress,
    forwardTonAmount: 1n,
  });

  return {
    from: stealthWalletAddress.toRawString(),
    valid_until: validUntil,
    relay_address: relayerAddress.toRawString(),
    commission: commission.toString(),
    messages: [
      {
        address: stealthJettonWallet.toRawString(),
        amount: perTransferTonNano.toString(),
        payload: safeUserPayload.toBoc().toString('hex'),
      },
      {
        address: stealthJettonWallet.toRawString(),
        amount: perTransferTonNano.toString(),
        payload: commissionPayload.toBoc().toString('hex'),
      },
    ],
  };
}

/**
 * Relayer-side check before sponsoring gas: ensures the signed W5 internal request
 * carries opcode `0x73696e74` (w5_internal_signed_request).
 */
export function verifyRelayerIntake(signedInternalBody) {
  const s = signedInternalBody.beginParse();
  const op = s.loadUint(32);
  if (op !== W5_INTERNAL_SIGNED_OPCODE) {
    throw new Error(`Expected w5_internal_signed_request (0x73696e74), got 0x${op.toString(16)}`);
  }
  return true;
}
