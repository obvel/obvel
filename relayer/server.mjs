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
 * Anti-Drain Security Invariants (shared with Cloudflare Worker in `relayer/core.mjs`):
 *   1. Full W5 signed-internal (`0x73696e74`) decoding: verifies Ed25519 signature, `wallet_id`
 *      (blocks cross-network replay), bounded `valid_until`, `has_other_actions == 0`, <= 2 actions,
 *      attached TON ceilings, and exact TEP-74 commission output to `relayAddress`.
 *   2. On-chain pre-flight check BEFORE sponsoring gas: verifies the target Jetton wallet actually
 *      belongs to `targetW5` + an allowlisted `master_id`, verifies `onChainBalance >= totalJettonOut`,
 *      and verifies `seqno`.
 *   3. Replay cache on `(wallet_public_key, seqno)`, per-IP rate limiting, and a hard 24h gas cap.
 *   4. Tiered commission: `max(minCommissionMicro, userAmount * feeBps / 10_000)` capped at `$2.00`
 *      so every quote strictly passes `@obvel/sdk/gasless-guard`.
 */

import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  ACTION_SEND_MSG_TAG,
  MAX_ATTACHED_PER_MSG_NANO,
  MAX_CLIENT_GUARD_COMMISSION_MICRO,
  MAX_TOTAL_ATTACHED_NANO,
  SPONSOR_TX_VALUE_NANO,
  TEP74_TRANSFER_OPCODE,
  USDT_MASTER_MAINNET_RAW,
  USDT_MASTER_TESTNET_RAW,
  W5_INTERNAL_SIGNED_OPCODE,
  W5_MAINNET_WALLET_ID,
  W5_TESTNET_WALLET_ID,
  computeCommissionMicro,
  createRelayerCore,
} from './core.mjs';

export {
  ACTION_SEND_MSG_TAG,
  MAX_ATTACHED_PER_MSG_NANO,
  MAX_CLIENT_GUARD_COMMISSION_MICRO,
  MAX_TOTAL_ATTACHED_NANO,
  SPONSOR_TX_VALUE_NANO,
  TEP74_TRANSFER_OPCODE,
  USDT_MASTER_MAINNET_RAW,
  USDT_MASTER_TESTNET_RAW,
  W5_INTERNAL_SIGNED_OPCODE,
  W5_MAINNET_WALLET_ID,
  W5_TESTNET_WALLET_ID,
  computeCommissionMicro,
};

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

const core = createRelayerCore({ Address, Cell, beginCell, loadMessageRelaxed, signVerify });
export const estimateGaslessRequest = core.estimateGaslessRequest;
export const verifySignedW5InternalRequest = core.verifySignedW5InternalRequest;
export const verifyOnChainStateTonapi = core.verifyOnChainStateTonapi;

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
  const tonapiKey = process.env.TONAPI_KEY ?? '';
  const minCommissionMicro = BigInt(process.env.RELAYER_MIN_COMMISSION_MICRO ?? '350000');
  const feeBps = BigInt(process.env.RELAYER_FEE_BPS ?? '15');
  const maxDailySponsorNano = toNano(process.env.MAX_DAILY_SPONSOR_TON ?? '10');

  const sponsorTx = async ({ targetW5, bodyCell, needsInit }) => {
    const authHeaders = tonapiKey ? { Authorization: `Bearer ${tonapiKey}` } : {};
    const sponsorAddr = sponsorWallet.address.toString({ testOnly: isTestnet, bounceable: false });
    const seqRes = await fetch(`${tonapiBase}/v2/wallet/${encodeURIComponent(sponsorAddr)}/seqno`, {
      headers: authHeaders,
    });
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
      headers: { 'Content-Type': 'application/json', ...authHeaders },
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
    verifyOnChainState: (args) => verifyOnChainStateTonapi({ tonapiBase, tonapiKey, ...args }),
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
