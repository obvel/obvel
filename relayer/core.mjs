/**
 * Pure runtime-agnostic Obvel W5 Gasless Relayer core (`relayer/core.mjs`).
 *
 * Shared by BOTH:
 *   - Node.js / Docker relayer (`relayer/server.mjs`)
 *   - Cloudflare Workers edge relayer (`workers/src/index.mjs`)
 *
 * Zero Node-only imports (`node:http`, `node:fs`, etc.) so it bundles cleanly into
 * Cloudflare Workers (`nodejs_compat`) and any ESM runtime.
 */

export const W5_INTERNAL_SIGNED_OPCODE = 0x73696e74;
export const ACTION_SEND_MSG_TAG = 0x0ec3c86d;
export const TEP74_TRANSFER_OPCODE = 0x0f8a7ea5;
export const MAX_CLIENT_GUARD_COMMISSION_MICRO = 2_000_000n; // $2.00 USDT ceiling matching gasless-guard
export const MAX_ATTACHED_PER_MSG_NANO = 80_000_000n; // 0.08 TON
export const MAX_TOTAL_ATTACHED_NANO = 130_000_000n; // 0.13 TON (fits safely in 0.14 TON sponsor)
export const SPONSOR_TX_VALUE_NANO = 140_000_000n; // 0.14 TON
export const W5_MAINNET_WALLET_ID = 0x7fffff11; // networkGlobalId = -239
export const W5_TESTNET_WALLET_ID = 0x7ffffffd; // networkGlobalId = -3

export const USDT_MASTER_MAINNET_RAW =
  '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
export const USDT_MASTER_TESTNET_RAW =
  '0:f4bdd480fcd79d47dbaf6e037d1229115feb2e7ac0f119e160ebd5d031abdf2e';

/**
 * Computes tiered relayer commission: `max(minCommissionMicro, userAmount * feeBps / 10_000)`
 * clamped to `<= maxCommissionMicro` (`$2.00` for USDT compatibility with `@obvel/sdk/gasless-guard`).
 */
export function computeCommissionMicro(
  userAmount,
  {
    minCommissionMicro = 350_000n, // $0.35
    feeBps = 15n, // 0.15%
    maxCommissionMicro = MAX_CLIENT_GUARD_COMMISSION_MICRO, // $2.00
  } = {}
) {
  const pct = (BigInt(userAmount) * BigInt(feeBps)) / 10_000n;
  let fee = pct > BigInt(minCommissionMicro) ? pct : BigInt(minCommissionMicro);
  if (fee > BigInt(maxCommissionMicro)) fee = BigInt(maxCommissionMicro);
  return fee;
}

/**
 * Instantiates the shared gasless estimate, W5 OutList verifier, and TONAPI pre-flight checker
 * using the caller's `@ton/core` and `@ton/crypto` bindings.
 */
export function createRelayerCore({ Address, Cell, beginCell, loadMessageRelaxed, signVerify }) {
  function buildTep74TransferCell({ amount, destination, responseDestination }) {
    return beginCell()
      .storeUint(TEP74_TRANSFER_OPCODE, 32)
      .storeUint(0, 64)
      .storeCoins(amount)
      .storeAddress(destination)
      .storeAddress(responseDestination)
      .storeBit(false) // custom_payload = null
      .storeCoins(1n) // 1 nanoTON forward_ton_amount
      .storeBit(false) // forward_payload = empty
      .endCell();
  }

  function estimateGaslessRequest({
    masterId,
    body,
    relayAddress,
    supportedMasters,
    minCommissionMicro = 350_000n,
    feeBps = 15n,
    maxCommissionMicro = MAX_CLIENT_GUARD_COMMISSION_MICRO,
    perTransferTonNano = 55_000_000n,
    ttlSec = 300,
  }) {
    const normMaster = Address.parse(masterId).toRawString().toLowerCase();
    if (!supportedMasters.has(normMaster)) {
      throw new Error(`Unsupported gasless jetton master: ${masterId}`);
    }
    if (!body?.wallet_address || !Array.isArray(body.messages) || body.messages.length !== 1) {
      throw new Error('Expected wallet_address and exactly 1 relaxed TEP-74 message');
    }
    const fromWallet = Address.parse(body.wallet_address);
    const relaxedCell = Cell.fromHex(String(body.messages[0].boc ?? ''));
    const relaxedMsg = loadMessageRelaxed(relaxedCell.beginParse());
    if (relaxedMsg.info.type !== 'internal') {
      throw new Error('Only internal TEP-74 transfer messages are supported');
    }
    const jettonWalletAddr = relaxedMsg.info.dest;
    const s = relaxedMsg.body.beginParse();
    if (s.loadUint(32) !== TEP74_TRANSFER_OPCODE) {
      throw new Error('Message body must be a TEP-74 transfer (0x0f8a7ea5)');
    }
    s.loadUintBig(64); // query_id
    const userAmount = s.loadCoins();
    const userDest = s.loadAddress();
    if (userAmount <= 0n) throw new Error('Transfer amount must be > 0');

    const commissionMicro = computeCommissionMicro(userAmount, {
      minCommissionMicro,
      feeBps,
      maxCommissionMicro,
    });
    const validUntil = Math.floor(Date.now() / 1000) + ttlSec;

    const userPayload = buildTep74TransferCell({
      amount: userAmount,
      destination: userDest,
      responseDestination: userDest,
    });
    const commissionPayload = buildTep74TransferCell({
      amount: commissionMicro,
      destination: relayAddress,
      responseDestination: relayAddress,
    });

    return {
      protocol_name: 'gasless',
      relay_address: relayAddress.toRawString(),
      commission: commissionMicro.toString(),
      from: fromWallet.toRawString(),
      valid_until: validUntil,
      messages: [
        {
          address: jettonWalletAddr.toRawString(),
          amount: perTransferTonNano.toString(),
          payload: userPayload.toBoc().toString('hex'),
        },
        {
          address: jettonWalletAddr.toRawString(),
          amount: perTransferTonNano.toString(),
          payload: commissionPayload.toBoc().toString('hex'),
        },
      ],
    };
  }

  function verifySignedW5InternalRequest({
    walletPubkeyHex,
    signedBodyHex,
    relayAddress,
    isTestnet,
    minCommissionMicro = 350_000n,
    feeBps = 15n,
    maxCommissionMicro = MAX_CLIENT_GUARD_COMMISSION_MICRO,
    nowSec = Math.floor(Date.now() / 1000),
  }) {
    if (!/^[0-9a-fA-F]{64}$/.test(walletPubkeyHex)) {
      throw new Error('wallet_public_key must be 32 bytes hex');
    }
    const pubkey = Buffer.from(walletPubkeyHex, 'hex');
    const bodyCell = Cell.fromHex(signedBodyHex);
    const s = bodyCell.beginParse();

    if (s.remainingBits < 32 + 32 + 32 + 32 + 2 + 512) {
      throw new Error('Signed W5 internal body is too short');
    }
    const op = s.preloadUint(32);
    if (op !== W5_INTERNAL_SIGNED_OPCODE) {
      throw new Error(`Expected w5_internal_signed_request (0x73696e74), got 0x${op.toString(16)}`);
    }

    const payloadBitLen = s.remainingBits - 512;
    const payloadBuilder = beginCell().storeBits(s.loadBits(payloadBitLen));
    while (s.remainingRefs > 0) {
      payloadBuilder.storeRef(s.loadRef());
    }
    const signature = s.loadBuffer(64);
    const payloadCell = payloadBuilder.endCell();
    const signingHash = payloadCell.hash();

    if (!signVerify(signingHash, signature, pubkey)) {
      throw new Error('Invalid Ed25519 signature on w5_internal_signed_request');
    }

    const p = payloadCell.beginParse();
    p.loadUint(32); // opcode (0x73696e74)
    const walletId = p.loadUint(32);
    const expectedWalletId = isTestnet ? W5_TESTNET_WALLET_ID : W5_MAINNET_WALLET_ID;
    if (walletId !== expectedWalletId) {
      throw new Error(
        `Mismatched W5 wallet_id 0x${walletId.toString(16)} (expected 0x${expectedWalletId.toString(16)})`
      );
    }
    const validUntil = p.loadUint(32);
    if (validUntil <= nowSec + 5 || validUntil > nowSec + 600) {
      throw new Error(`valid_until (${validUntil}) outside safe window`);
    }
    const seqno = p.loadUint(32);
    const hasOutActions = p.loadBit();
    const hasOtherActions = p.loadBit();
    if (!hasOutActions) {
      throw new Error('Signed W5 request contains no outgoing actions');
    }
    if (hasOtherActions) {
      throw new Error('Extended W5 actions (extensions / auth changes) are forbidden in gasless relay');
    }

    const outMessages = [];
    let cur = p.loadRef();
    let steps = 0;
    while (cur.bits.length > 0 || cur.refs.length > 0) {
      steps++;
      if (steps > 4) throw new Error('Too many outgoing W5 actions');
      const a = cur.beginParse();
      if (a.remainingBits === 0 && a.remainingRefs === 0) break;
      const prev = a.loadRef();
      const tag = a.loadUint(32);
      if (tag !== ACTION_SEND_MSG_TAG) {
        throw new Error(`Unsupported W5 action tag 0x${tag.toString(16)}`);
      }
      a.loadUint(8); // sendMode
      const msgCell = a.loadRef();
      outMessages.push(loadMessageRelaxed(msgCell.beginParse()));
      cur = prev;
    }

    if (outMessages.length === 0 || outMessages.length > 2) {
      throw new Error(`Expected 1..2 outgoing TEP-74 messages, got ${outMessages.length}`);
    }

    let jettonWalletAddr = null;
    let totalAttachedTon = 0n;
    let totalJettonOut = 0n;
    let relayerCommissionPaid = 0n;
    let userTransferAmount = 0n;

    for (const m of outMessages) {
      if (m.info.type !== 'internal') {
        throw new Error('All gasless W5 outgoing messages must be internal');
      }
      const attached = m.info.value.coins;
      if (attached <= 0n || attached > MAX_ATTACHED_PER_MSG_NANO) {
        throw new Error(`Attached TON (${attached}) exceeds per-message cap`);
      }
      totalAttachedTon += attached;

      const target = m.info.dest;
      if (!jettonWalletAddr) {
        jettonWalletAddr = target;
      } else if (!jettonWalletAddr.equals(target)) {
        throw new Error('All outgoing messages must target the same Jetton wallet');
      }

      const ms = m.body.beginParse();
      if (ms.loadUint(32) !== TEP74_TRANSFER_OPCODE) {
        throw new Error('Only TEP-74 transfer (0x0f8a7ea5) messages are allowed in gasless relay');
      }
      ms.loadUintBig(64); // query_id
      const jettonAmount = ms.loadCoins();
      const recipient = ms.loadAddress();
      if (jettonAmount <= 0n) {
        throw new Error('Jetton transfer amount must be > 0');
      }
      totalJettonOut += jettonAmount;
      if (recipient.equals(relayAddress)) {
        relayerCommissionPaid += jettonAmount;
      } else {
        userTransferAmount += jettonAmount;
      }
    }

    if (totalAttachedTon > MAX_TOTAL_ATTACHED_NANO) {
      throw new Error(`Total attached TON (${totalAttachedTon}) exceeds sponsor cap`);
    }

    const requiredCommission = computeCommissionMicro(userTransferAmount, {
      minCommissionMicro,
      feeBps,
      maxCommissionMicro,
    });
    if (relayerCommissionPaid < requiredCommission) {
      throw new Error(
        `Insufficient relayer commission: paid ${relayerCommissionPaid}, required >= ${requiredCommission}`
      );
    }

    return {
      pubkey,
      bodyCell,
      signingHash,
      seqno,
      validUntil,
      jettonWalletAddr,
      totalJettonOut,
      relayerCommissionPaid,
      userTransferAmount,
    };
  }

  async function verifyOnChainStateTonapi({
    tonapiBase,
    tonapiKey,
    targetW5Address,
    jettonWalletAddr,
    supportedMasters,
    requiredJettonBalance,
    expectedSeqno,
    fetchImpl = fetch,
  }) {
    const headers = tonapiKey ? { Authorization: `Bearer ${tonapiKey}` } : {};
    const acctStr = targetW5Address.toRawString();
    const [accRes, jetRes] = await Promise.all([
      fetchImpl(`${tonapiBase}/v2/accounts/${encodeURIComponent(acctStr)}`, { headers }),
      fetchImpl(`${tonapiBase}/v2/accounts/${encodeURIComponent(acctStr)}/jettons`, { headers }),
    ]);

    let currentSeqno = 0;
    let needsInit = true;
    if (accRes.ok) {
      const acc = await accRes.json();
      if (acc.status === 'active') {
        needsInit = false;
        const seqRes = await fetchImpl(`${tonapiBase}/v2/wallet/${encodeURIComponent(acctStr)}/seqno`, {
          headers,
        });
        if (seqRes.ok) currentSeqno = Number((await seqRes.json()).seqno ?? 0);
      }
    }
    if (currentSeqno !== expectedSeqno) {
      throw new Error(`Stale seqno: signed ${expectedSeqno}, on-chain ${currentSeqno}`);
    }

    if (!jetRes.ok) {
      throw new Error('Could not verify on-chain Jetton balance; refusing to sponsor gas');
    }
    const jetData = await jetRes.json();
    const hit = (jetData.balances ?? []).find((b) => {
      try {
        return (
          b.wallet_address?.address &&
          Address.parse(b.wallet_address.address).equals(jettonWalletAddr)
        );
      } catch {
        return false;
      }
    });
    if (!hit) {
      throw new Error('Target Jetton wallet not owned by stealth W5 account');
    }
    const masterRaw = String(hit.jetton?.address ?? '').toLowerCase();
    if (!supportedMasters.has(masterRaw)) {
      throw new Error(`Jetton master ${masterRaw} is not allowlisted for gasless relay`);
    }
    const onChainBal = BigInt(hit.balance ?? '0');
    if (onChainBal < requiredJettonBalance) {
      throw new Error(`Insufficient on-chain Jetton balance (${onChainBal} < ${requiredJettonBalance})`);
    }

    return { needsInit, onChainBal, currentSeqno };
  }

  return {
    estimateGaslessRequest,
    verifySignedW5InternalRequest,
    verifyOnChainStateTonapi,
  };
}
