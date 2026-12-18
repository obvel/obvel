/**
 * Strict Pre-Sign Relayer Verification Guard for TON W5 Gasless TEP-74 Transfers.
 *
 * Defends against a malicious or compromised gasless relayer attempting:
 *  - Attached TON balance drain (`m.amount` cap <= 0.15 TON)
 *  - `response_destination` hijack inside TEP-74 transfer body
 *  - `forward_ton_amount` drain or `custom_payload` / `forward_payload` injection
 *  - Unauthorized `m.stateInit` injection
 *  - `estimate.from` substitution or excessive/expired `valid_until` replay window
 *  - Commission inflation or Pass 1 -> Pass 2 commission shift causing overdraw
 */

export const TEP74_TRANSFER_OPCODE = 0x0f8a7ea5;
export const MAX_GASLESS_COMMISSION_MICRO_USDT = 2_000_000n; // 2.00 USDT
export const MAX_ATTACHED_TON_NANO = 150_000_000n; // 0.15 TON per internal message
export const MAX_FORWARD_TON_NANO = 10_000_000n; // 0.01 TON max forward_ton_amount
export const MAX_VALID_UNTIL_HORIZON_SEC = 600; // 10 minutes max replay horizon

/**
 * Validates every field of TONAPI's `SignRawParams` and fully decodes every TEP-74 payload cell
 * BEFORE allowing the WASM signer to sign `w5_internal_signed_request`.
 */
export function verifyRelayerMessagesBeforeSign({
  Address,
  Cell,
  estimate,
  expectedWallet,
  expectedJettonWallet,
  expectedDest,
  expectedNetAmount,
  walletUsdtBalance,
  maxCommission = MAX_GASLESS_COMMISSION_MICRO_USDT,
  maxAttachedTonNano = MAX_ATTACHED_TON_NANO,
  maxForwardTonNano = MAX_FORWARD_TON_NANO,
  nowSec = Math.floor(Date.now() / 1000),
}) {
  if (!estimate || typeof estimate !== 'object') {
    throw new Error('Relayer returned empty estimate object; refusing to sign.');
  }

  // 1. Validate `from` matches our exact stealth wallet
  if (!estimate.from) {
    throw new Error('Relayer estimate missing `from` address; refusing to sign.');
  }
  const estFrom = Address.parse(estimate.from);
  if (!estFrom.equals(expectedWallet)) {
    throw new Error(
      `Relayer returned mismatched from address (${estFrom.toRawString()}); refusing to sign.`
    );
  }

  // 2. Validate `valid_until` is bounded (not expired and not far-future replayable)
  const validUntil = Number(estimate.valid_until);
  if (
    !Number.isSafeInteger(validUntil) ||
    validUntil <= nowSec + 5 ||
    validUntil > nowSec + MAX_VALID_UNTIL_HORIZON_SEC
  ) {
    throw new Error(
      `Relayer valid_until (${estimate.valid_until}) outside safe window [${nowSec + 5}, ${nowSec + MAX_VALID_UNTIL_HORIZON_SEC}]; refusing to sign.`
    );
  }

  // 3. Validate message count (1 user transfer + optional 1 commission transfer)
  const msgs = estimate.messages;
  if (!Array.isArray(msgs) || msgs.length === 0 || msgs.length > 2) {
    throw new Error(`Relayer returned unexpected message count (${msgs?.length ?? 0}); refusing to sign.`);
  }

  // 4. Validate declared commission & total balance invariant (Pass 1 -> Pass 2 shift defense)
  if (!estimate.relay_address) {
    throw new Error('Relayer estimate missing `relay_address`; refusing to sign.');
  }
  const relayAddr = Address.parse(estimate.relay_address);
  if (typeof estimate.commission !== 'string' || !/^\d+$/.test(estimate.commission)) {
    throw new Error('Relayer returned malformed commission value; refusing to sign.');
  }
  const declaredCommission = BigInt(estimate.commission);
  if (declaredCommission <= 0n || declaredCommission > maxCommission) {
    throw new Error(
      `Relayer commission (${declaredCommission}) outside (0, ${maxCommission}]; refusing to sign.`
    );
  }
  if (expectedNetAmount <= 0n || expectedNetAmount + declaredCommission > walletUsdtBalance) {
    throw new Error(
      `Commission shift detected: net (${expectedNetAmount}) + commission (${declaredCommission}) exceeds wallet balance (${walletUsdtBalance}); refusing to sign.`
    );
  }

  let sawUserTransfer = false;
  let sawCommissionTransfer = false;
  let totalCommissionInMsgs = 0n;

  for (const m of msgs) {
    // Forbid injected stateInit
    if (m.stateInit) {
      throw new Error('Relayer injected unexpected stateInit on jetton message; refusing to sign.');
    }

    // Strict attached TON cap
    if (typeof m.amount !== 'string' || !/^\d+$/.test(m.amount)) {
      throw new Error('Relayer returned malformed attached TON amount; refusing to sign.');
    }
    const attachedTon = BigInt(m.amount);
    if (attachedTon <= 0n || attachedTon > maxAttachedTonNano) {
      throw new Error(
        `Relayer attached TON (${attachedTon} nano) exceeds safety cap (${maxAttachedTonNano}); refusing to sign.`
      );
    }

    // Target MUST be exclusively the sender's own USDT Jetton Wallet
    const target = Address.parse(m.address);
    if (!target.equals(expectedJettonWallet)) {
      throw new Error(
        `Relayer injected unauthorized target contract ${target.toRawString()}; refusing to sign.`
      );
    }

    if (!m.payload || typeof m.payload !== 'string') {
      throw new Error('Relayer returned jetton message without TEP-74 payload; refusing to sign.');
    }

    // Full TEP-74 transfer cell decode:
    // transfer#0f8a7ea5 query_id:uint64 amount:(VarUInteger 16) destination:MsgAddress
    //   response_destination:MsgAddress custom_payload:(Maybe ^Cell)
    //   forward_ton_amount:(VarUInteger 16) forward_payload:(Either Cell ^Cell)
    const slice = Cell.fromHex(m.payload).beginParse();
    const opcode = slice.loadUint(32);
    if (opcode !== TEP74_TRANSFER_OPCODE) {
      throw new Error(`Relayer injected non-TEP-74 opcode 0x${opcode.toString(16)}; refusing to sign.`);
    }
    slice.loadUintBig(64); // query_id
    const jettonAmount = slice.loadCoins();
    const recipient = slice.loadAddress();
    const responseDest = slice.loadMaybeAddress();
    const hasCustomPayload = slice.loadBit();
    if (hasCustomPayload) {
      throw new Error('Relayer injected unexpected TEP-74 custom_payload; refusing to sign.');
    }
    const forwardTonAmount = slice.loadCoins();
    if (forwardTonAmount > maxForwardTonNano) {
      throw new Error(
        `Relayer set excessive forward_ton_amount (${forwardTonAmount} > ${maxForwardTonNano}); refusing to sign.`
      );
    }
    const forwardPayloadInRef = slice.loadBit();
    if (forwardPayloadInRef || slice.remainingBits > 0 || slice.remainingRefs > 0) {
      throw new Error('Relayer injected unexpected TEP-74 forward_payload; refusing to sign.');
    }

    if (recipient.equals(expectedDest) && jettonAmount === expectedNetAmount && !sawUserTransfer) {
      // User transfer excess gas refund MUST go to expectedWallet or expectedDest (never an attacker!)
      if (!responseDest || (!responseDest.equals(expectedDest) && !responseDest.equals(expectedWallet))) {
        throw new Error(
          `Relayer hijacked user transfer response_destination (${responseDest?.toRawString() ?? 'null'}); refusing to sign.`
        );
      }
      sawUserTransfer = true;
    } else if (
      recipient.equals(relayAddr) &&
      jettonAmount > 0n &&
      jettonAmount <= declaredCommission &&
      jettonAmount <= maxCommission &&
      !sawCommissionTransfer
    ) {
      // Commission transfer excess gas refund may return to relayAddr or expectedWallet only
      if (!responseDest || (!responseDest.equals(relayAddr) && !responseDest.equals(expectedWallet))) {
        throw new Error(
          `Relayer hijacked commission response_destination (${responseDest?.toRawString() ?? 'null'}); refusing to sign.`
        );
      }
      sawCommissionTransfer = true;
      totalCommissionInMsgs = jettonAmount;
    } else {
      throw new Error(
        `Relayer altered recipient (${recipient.toRawString()}) or amount (${jettonAmount}); refusing to sign.`
      );
    }
  }

  if (!sawUserTransfer) {
    throw new Error('Relayer omitted expected user USDT transfer; refusing to sign.');
  }
  if (expectedNetAmount + totalCommissionInMsgs > walletUsdtBalance) {
    throw new Error('Total outgoing jettons exceed wallet balance; refusing to sign.');
  }

  return {
    netAmount: expectedNetAmount,
    commission: totalCommissionInMsgs,
    validUntil,
  };
}
