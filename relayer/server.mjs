#!/usr/bin/env node
/**
 * Obvel Production-Hardened Self-Hostable HTTP W5 Gasless Relayer (TONAPI-Compatible API).
 *
 * Exposes the exact TONAPI `/v2/gasless/*` endpoints:
 *   - GET  /health
 *   - GET  /v2/gasless/config
 *   - POST /v2/gasless/estimate/:master_id
 *   - POST /v2/gasless/send
 *
 * Anti-Drain Security Invariants:
 *   1. Full W5 signed-internal (`0x73696e74`) decoding: verifies Ed25519 signature, `wallet_id`
 *      (blocks cross-network replay), bounded `valid_until`, `has_other_actions == 0`, <= 2 actions,
 *      attached TON ceilings, and exact TEP-74 commission output to `relayAddress`.
 *   2. On-chain pre-flight check BEFORE sponsoring gas: verifies the target Jetton wallet actually
 *      belongs to `targetW5` + an allowlisted `master_id` (blocks fake-Jetton spoofing), verifies
 *      `onChainBalance >= totalJettonOut` (blocks empty-wallet gas drain), and verifies `seqno`.
 *   3. Replay cache on `(wallet_public_key, seqno)`, per-IP rate limiting, and a hard 24h gas cap.
 *   4. Tiered commission: `max(minCommissionMicro, userAmount * feeBps / 10_000)` capped at `$2.00`
 *      so every quote strictly passes `@obvel/sdk/gasless-guard`.
 */

import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireTon = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const {
  Address,
  Cell,
  SendMode,
  beginCell,
  external,
  internal,
  loadMessageRelaxed,
  storeMessage,
  toNano,
} = requireTon('@ton/core');
const { WalletContractV5R1 } = requireTon('@ton/ton');
const { keyPairFromSeed, signVerify } = requireTon('@ton/crypto');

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

/**
 * Parses a relaxed internal TEP-74 transfer BoC from `/v2/gasless/estimate` and returns
 * TONAPI-compatible `SignRawParams` passing `@obvel/sdk/gasless-guard`.
 */
export function estimateGaslessRequest({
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

/**
 * Decodes and strictly validates a signed `w5_internal_signed_request` (`0x73696e74`):
 *  - Verifies Ed25519 signature against `wallet_public_key`
 *  - Verifies `wallet_id` matches network (`mainnet` vs `testnet`)
 *  - Verifies `valid_until` is neither expired nor excessive
 *  - Walks `OutList` actions and enforces:
 *      * `has_other_actions == 0`
 *      * 1..2 `action_send_msg` entries, all targeting the same TEP-74 Jetton wallet
 *      * Attached TON per message <= 0.08 TON, sum <= 0.13 TON
 *      * Exact TEP-74 commission transfer `>= expectedCommission` to `relayAddress`
 */
export function verifySignedW5InternalRequest({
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

  // Reconstruct signed payload cell (all bits except trailing 512-bit signature, plus all refs)
  const payloadBitLen = s.remainingBits - 512;
  const payloadBuilder = beginCell().storeBits(s.loadBits(payloadBitLen));
  const refs = [];
  while (s.remainingRefs > 0) {
    const r = s.loadRef();
    refs.push(r);
    payloadBuilder.storeRef(r);
  }
  const signature = s.loadBuffer(64);
  const payloadCell = payloadBuilder.endCell();
  const signingHash = payloadCell.hash();

  if (!signVerify(signingHash, signature, pubkey)) {
    throw new Error('Invalid Ed25519 signature on w5_internal_signed_request');
  }

  // Parse signed W5 header fields
  const p = payloadCell.beginParse();
  p.loadUint(32); // opcode (0x73696e74)
  const walletId = p.loadUint(32);
  const expectedWalletId = isTestnet ? W5_TESTNET_WALLET_ID : W5_MAINNET_WALLET_ID;
  if (walletId !== expectedWalletId) {
    throw new Error(`Mismatched W5 wallet_id 0x${walletId.toString(16)} (expected 0x${expectedWalletId.toString(16)})`);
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

  // Walk OutList linked list (each cell: prev:^OutList, action_send_msg#0ec3c86d, mode:uint8, msg:^MessageRelaxed)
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

/**
 * Default live TONAPI pre-flight check: confirms the stealth wallet owns `jettonWalletAddr`,
 * its master is allowlisted, `onChainBalance >= requiredAmount`, and `onChainSeqno === expectedSeqno`.
 */
export async function verifyOnChainStateTonapi({
  tonapiBase,
  targetW5Address,
  jettonWalletAddr,
  supportedMasters,
  requiredJettonBalance,
  expectedSeqno,
}) {
  const acctStr = targetW5Address.toRawString();
  const [accRes, jetRes] = await Promise.all([
    fetch(`${tonapiBase}/v2/accounts/${encodeURIComponent(acctStr)}`),
    fetch(`${tonapiBase}/v2/accounts/${encodeURIComponent(acctStr)}/jettons`),
  ]);

  let currentSeqno = 0;
  let needsInit = true;
  if (accRes.ok) {
    const acc = await accRes.json();
    if (acc.status === 'active') {
      needsInit = false;
      const seqRes = await fetch(`${tonapiBase}/v2/wallet/${encodeURIComponent(acctStr)}/seqno`);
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
      return b.wallet_address?.address && Address.parse(b.wallet_address.address).equals(jettonWalletAddr);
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

class SlidingWindowLimiter {
  #hits = new Map();
  constructor(maxHits, windowMs) {
    this.maxHits = maxHits;
    this.windowMs = windowMs;
  }
  allow(key) {
    const now = Date.now();
    const list = (this.#hits.get(key) ?? []).filter((t) => now - t < this.windowMs);
    if (list.length >= this.maxHits) {
      this.#hits.set(key, list);
      return false;
    }
    list.push(now);
    this.#hits.set(key, list);
    return true;
  }
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(obj));
}

async function readJsonBody(req, maxBytes = 65536) {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > maxBytes) throw new Error('Request body too large');
  }
  return raw ? JSON.parse(raw) : {};
}

export function createRelayerServer({
  isTestnet = true,
  relayAddress,
  supportedMasters,
  minCommissionMicro = 350_000n,
  feeBps = 15n,
  maxCommissionMicro = MAX_CLIENT_GUARD_COMMISSION_MICRO,
  maxDailySponsorNano = toNano('10'),
  maxRequestsPerMin = 15,
  maxWalletRequestsPerMin = 3,
  verifyOnChainState,
  sponsorTx,
}) {
  const masters =
    supportedMasters ??
    new Set([isTestnet ? USDT_MASTER_TESTNET_RAW : USDT_MASTER_MAINNET_RAW]);
  const ipLimiter = new SlidingWindowLimiter(maxRequestsPerMin, 60_000);
  const walletLimiter = new SlidingWindowLimiter(maxWalletRequestsPerMin, 60_000);
  const replayedSeqnos = new Map(); // `${pubkey}:${seqno}` -> expiresAtMs
  let dailyWindowStart = Date.now();
  let dailySpentNano = 0n;

  function checkAndRecordDailyGas(costNano) {
    const now = Date.now();
    if (now - dailyWindowStart > 86_400_000) {
      dailyWindowStart = now;
      dailySpentNano = 0n;
    }
    if (dailySpentNano + costNano > maxDailySponsorNano) {
      return false;
    }
    dailySpentNano += costNano;
    return true;
  }

  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    const clientIp =
      String(req.headers['x-forwarded-for'] ?? '').split(',')[0].trim() ||
      req.socket?.remoteAddress ||
      'unknown';
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/health') {
      sendJson(res, 200, {
        ok: true,
        network: isTestnet ? 'testnet' : 'mainnet',
        relayAddress: relayAddress.toString({ testOnly: isTestnet, bounceable: false }),
        minCommissionMicro: minCommissionMicro.toString(),
        feeBps: feeBps.toString(),
        dailySpentTon: (Number(dailySpentNano) / 1e9).toFixed(4),
        maxDailySponsorTon: (Number(maxDailySponsorNano) / 1e9).toFixed(2),
        supportedMasters: [...masters],
      });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/v2/gasless/config') {
      sendJson(res, 200, {
        relay_address: relayAddress.toRawString(),
        gas_jettons: [...masters].map((m) => ({ master_id: m })),
      });
      return;
    }

    if (!ipLimiter.allow(clientIp)) {
      sendJson(res, 429, { error: 'Rate limit exceeded; retry in a moment.' });
      return;
    }

    if (req.method === 'POST' && url.pathname.startsWith('/v2/gasless/estimate/')) {
      try {
        const masterId = decodeURIComponent(url.pathname.slice('/v2/gasless/estimate/'.length));
        const body = await readJsonBody(req);
        const estimate = estimateGaslessRequest({
          masterId,
          body,
          relayAddress,
          supportedMasters: masters,
          minCommissionMicro,
          feeBps,
          maxCommissionMicro,
        });
        sendJson(res, 200, estimate);
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    if (req.method === 'POST' && url.pathname === '/v2/gasless/send') {
      try {
        const body = await readJsonBody(req);
        const pubkeyHex = String(body.wallet_public_key ?? '').toLowerCase();
        if (!walletLimiter.allow(pubkeyHex)) {
          sendJson(res, 429, { error: 'Too many relay requests for this wallet.' });
          return;
        }

        const verified = verifySignedW5InternalRequest({
          walletPubkeyHex: pubkeyHex,
          signedBodyHex: String(body.boc ?? ''),
          relayAddress,
          isTestnet,
          minCommissionMicro,
          feeBps,
          maxCommissionMicro,
        });

        const replayKey = `${pubkeyHex}:${verified.seqno}`;
        const nowMs = Date.now();
        if ((replayedSeqnos.get(replayKey) ?? 0) > nowMs) {
          throw new Error(`Duplicate relay attempt for seqno ${verified.seqno}`);
        }

        const targetW5 = WalletContractV5R1.create({
          workchain: 0,
          publicKey: verified.pubkey,
          walletId: { networkGlobalId: isTestnet ? -3 : -239 },
        });

        // Pre-flight on-chain Jetton balance, master allowlist & seqno verification (anti-drain!)
        let needsInit = true;
        if (verifyOnChainState) {
          const state = await verifyOnChainState({
            targetW5Address: targetW5.address,
            jettonWalletAddr: verified.jettonWalletAddr,
            supportedMasters: masters,
            requiredJettonBalance: verified.totalJettonOut,
            expectedSeqno: verified.seqno,
          });
          needsInit = state.needsInit;
        }

        if (!checkAndRecordDailyGas(SPONSOR_TX_VALUE_NANO)) {
          sendJson(res, 429, { error: 'Daily relayer gas budget reached; try again later.' });
          return;
        }

        replayedSeqnos.set(replayKey, verified.validUntil * 1000);
        const txResult = await sponsorTx({ targetW5, bodyCell: verified.bodyCell, needsInit });
        sendJson(res, 200, { ok: true, ...txResult });
      } catch (err) {
        sendJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });
}

// Standalone daemon entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const isTestnet = (process.env.OBVEL_NETWORK ?? 'testnet').toLowerCase() !== 'mainnet';
  const seedHex = process.env.RELAYER_SEED_HEX;
  if (!seedHex || !/^[0-9a-fA-F]{64}$/.test(seedHex)) {
    console.error('Set RELAYER_SEED_HEX (64 hex chars) to run the Obvel W5 Gasless Relayer.');
    process.exit(1);
  }
  const kp = keyPairFromSeed(Buffer.from(seedHex, 'hex'));
  const sponsorWallet = WalletContractV5R1.create({
    workchain: 0,
    publicKey: kp.publicKey,
    walletId: { networkGlobalId: isTestnet ? -3 : -239 },
  });
  const tonapiBase =
    process.env.TONAPI_URL ?? (isTestnet ? 'https://testnet.tonapi.io' : 'https://tonapi.io');
  const minCommissionMicro = BigInt(process.env.RELAYER_MIN_COMMISSION_MICRO ?? '350000');
  const feeBps = BigInt(process.env.RELAYER_FEE_BPS ?? '15');
  const maxDailySponsorNano = toNano(process.env.MAX_DAILY_SPONSOR_TON ?? '10');

  const sponsorTx = async ({ targetW5, bodyCell, needsInit }) => {
    const sponsorAddr = sponsorWallet.address.toString({ testOnly: isTestnet, bounceable: false });
    const seqRes = await fetch(`${tonapiBase}/v2/wallet/${encodeURIComponent(sponsorAddr)}/seqno`);
    const seqno = seqRes.ok ? Number((await seqRes.json()).seqno ?? 0) : 0;

    const transfer = sponsorWallet.createTransfer({
      seqno,
      secretKey: kp.secretKey,
      sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
      messages: [
        internal({
          to: targetW5.address,
          value: SPONSOR_TX_VALUE_NANO,
          init: needsInit ? targetW5.init : undefined,
          bounce: false,
          body: bodyCell,
        }),
      ],
    });
    const boc = beginCell()
      .store(storeMessage(external({ to: sponsorWallet.address, body: transfer })))
      .endCell()
      .toBoc()
      .toString('base64');

    const broadcast = await fetch(`${tonapiBase}/v2/blockchain/message`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ boc }),
    });
    if (!broadcast.ok) {
      throw new Error(`Broadcast failed (${broadcast.status}): ${await broadcast.text()}`);
    }
    return { sponsoredWallet: targetW5.address.toString({ testOnly: isTestnet, bounceable: false }) };
  };

  const port = Number(process.env.PORT ?? '8788');
  const server = createRelayerServer({
    isTestnet,
    relayAddress: sponsorWallet.address,
    minCommissionMicro,
    feeBps,
    maxDailySponsorNano,
    verifyOnChainState: (args) => verifyOnChainStateTonapi({ tonapiBase, ...args }),
    sponsorTx,
  });
  server.listen(port, () => {
    console.log(
      `Obvel W5 Gasless Relayer (${isTestnet ? 'testnet' : 'mainnet'}) listening on http://127.0.0.1:${port}`
    );
    console.log(
      `  Sponsor wallet: ${sponsorWallet.address.toString({ testOnly: isTestnet, bounceable: false })}`
    );
    console.log(
      `  Commission    : max($${(Number(minCommissionMicro) / 1e6).toFixed(2)}, ${Number(feeBps) / 100}%) | Daily gas cap: ${process.env.MAX_DAILY_SPONSOR_TON ?? '10'} TON`
    );
  });
}
