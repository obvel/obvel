#!/usr/bin/env node
/**
 * End-to-end verification of the Cloudflare Worker (`workers/src/handler.mjs` + `ObvelState` SQLite DO).
 *
 * Tests BOTH:
 *   1. Hardened W5 Gasless Relayer (`/health`, `/v2/gasless/config`, `/estimate`, `/send`,
 *      separate cold `RELAYER_FEE_RECIPIENT`, anti-drain blocks, atomic SQLite replay guard,
 *      UTC 24h gas cap, and rollback on broadcast failure).
 *   2. Zero-Custody Telegram Inline Bot Webhook (`POST /telegram/webhook`: secret-token auth,
 *      `/start`, `/link st:ton:...`, inline `$50 USDT` stealth invoice via Rust/WASM, inline scam check).
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { ObvelSDK } from '../sdk/typescript/src/index.mjs';
import { createWorkerHandler } from './src/handler.mjs';
import { ObvelState } from './src/state.mjs';
import { USDT_MASTER_MAINNET_RAW } from '../relayer/core.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireTon = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const tonCore = requireTon('@ton/core');
const tonWallet = requireTon('@ton/ton');
const tonCrypto = requireTon('@ton/crypto');

const { Address, Cell, SendMode, beginCell, internal, storeMessageRelaxed, toNano } = tonCore;
const { WalletContractV5R1 } = tonWallet;
const { keyPairFromSeed } = tonCrypto;

/** Wraps Node 22 built-in SQLite (`node:sqlite`) to match Cloudflare's `ctx.storage.sql` API. */
function createMockDurableObjectNamespace() {
  const db = new DatabaseSync(':memory:');
  const sqlAdapter = {
    exec(query, ...params) {
      const trimmed = query.trim();
      const isSelect = /^SELECT\b/i.test(trimmed);
      if (isSelect) {
        const rows = db.prepare(trimmed).all(...params);
        return {
          [Symbol.iterator]: () => rows[Symbol.iterator](),
          one: () => rows[0],
        };
      }
      if (params.length === 0 && trimmed.includes(';')) {
        db.exec(trimmed);
      } else {
        db.prepare(trimmed).run(...params);
      }
      return {
        [Symbol.iterator]: () => [][Symbol.iterator](),
        one: () => undefined,
      };
    },
  };
  const instance = new ObvelState({ storage: { sql: sqlAdapter } }, {});
  return {
    idFromName: (name) => name,
    get: () => instance,
  };
}

function buildRelaxedTep74({ jettonWallet, amount, destination, responseDestination }) {
  const body = beginCell()
    .storeUint(0x0f8a7ea5, 32)
    .storeUint(0, 64)
    .storeCoins(amount)
    .storeAddress(destination)
    .storeAddress(responseDestination)
    .storeBit(false)
    .storeCoins(1n)
    .storeBit(false)
    .endCell();
  return beginCell()
    .store(
      storeMessageRelaxed(
        internal({
          to: jettonWallet,
          value: toNano('0.055'),
          bounce: true,
          body,
        })
      )
    )
    .endCell()
    .toBoc()
    .toString('hex');
}

function buildSignedW5Body({ w5, kp, seqno, validUntil, messages }) {
  return w5.createTransfer({
    seqno,
    secretKey: kp.secretKey,
    authType: 'internal',
    timeout: validUntil,
    sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
    messages: messages.map((m) =>
      internal({
        to: Address.parse(m.address),
        value: BigInt(m.amount),
        bounce: true,
        body: Cell.fromHex(m.payload),
      })
    ),
  });
}

async function run() {
  const sdk = await ObvelSDK.loadNode();
  const sponsorSeedHex = crypto.randomBytes(32).toString('hex');
  const coldFeeKp = keyPairFromSeed(crypto.randomBytes(32));
  const coldFeeAddress = WalletContractV5R1.create({
    workchain: 0,
    publicKey: coldFeeKp.publicKey,
    walletId: { networkGlobalId: -239 },
  }).address;

  const stealthKp = keyPairFromSeed(crypto.randomBytes(32));
  const stealthW5 = WalletContractV5R1.create({
    workchain: 0,
    publicKey: stealthKp.publicKey,
    walletId: { networkGlobalId: -239 },
  });
  const jettonWallet = Address.parse('0:1111111111111111111111111111111111111111111111111111111111111111');
  const userDest = Address.parse('0:2222222222222222222222222222222222222222222222222222222222222222');

  let sponsorCalls = 0;
  let failNextBroadcast = false;
  let mockOnChainBalance = 5_000_000_000n; // $5,000 USDT
  const mockWatchedTonBal = new Map();
  const mockWatchedUsdtBal = new Map();
  const tgCalls = [];

  const mockFetch = async (url, init) => {
    const u = String(url);
    if (u.startsWith('https://api.telegram.org/bot')) {
      const method = u.split('/').pop();
      tgCalls.push({ method, payload: JSON.parse(init.body) });
      return Response.json({ ok: true, result: true });
    }
    if (u.endsWith('/v2/accounts/_bulk')) {
      const { account_ids = [] } = JSON.parse(init.body);
      return Response.json({
        accounts: account_ids.map((id) => ({
          address: id,
          balance: (mockWatchedTonBal.get(id.toLowerCase()) ?? 0n).toString(),
        })),
      });
    }
    if (u.includes('/v2/accounts/') && u.endsWith('/jettons')) {
      const raw = decodeURIComponent(u.split('/v2/accounts/')[1].replace(/\/jettons$/, '')).toLowerCase();
      const bal = mockWatchedUsdtBal.get(raw) ?? 0n;
      return Response.json({
        balances:
          bal > 0n
            ? [{ jetton: { address: USDT_MASTER_MAINNET_RAW }, balance: bal.toString() }]
            : [],
      });
    }
    if (u.startsWith('https://tonapi.io/v2/accounts/')) {
      const isScam = u.includes('EQBadScam');
      return Response.json({ is_scam: isScam, name: isScam ? 'Known Drainer' : 'Clean Wallet' });
    }
    throw new Error(`Unexpected fetch in test: ${u}`);
  };

  /** Signs a realistic Telegram WebApp initData string using official WebAppData HMAC-SHA256. */
  function signInitData(userObj, botToken, authDate = Math.floor(Date.now() / 1000)) {
    const params = new URLSearchParams();
    params.set('auth_date', String(authDate));
    params.set('query_id', 'AAHdF6IQAAAAAN0XohDhrOrc');
    params.set('user', JSON.stringify(userObj));
    const pairs = [...params.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1));
    const dcs = pairs.map(([k, v]) => `${k}=${v}`).join('\n');
    const secretKey = crypto.createHmac('sha256', 'WebAppData').update(botToken).digest();
    const hash = crypto.createHmac('sha256', secretKey).update(dcs).digest('hex');
    params.set('hash', hash);
    return params.toString();
  }

  const worker = createWorkerHandler({
    tonCore,
    tonWallet,
    tonCrypto,
    getWasmSdk: () => sdk,
    fetchImpl: mockFetch,
    verifyOnChainStateOverride: async ({ requiredJettonBalance }) => {
      if (mockOnChainBalance < requiredJettonBalance) {
        throw new Error('Insufficient on-chain Jetton balance');
      }
      return { needsInit: true, onChainBal: mockOnChainBalance, currentSeqno: 0 };
    },
    sponsorTxOverride: async ({ targetW5 }) => {
      if (failNextBroadcast) {
        failNextBroadcast = false;
        throw new Error('Simulated TONAPI 502 error');
      }
      sponsorCalls++;
      return { sponsoredWallet: targetW5.address.toString({ testOnly: false, bounceable: false }) };
    },
  });

  const env = {
    OBVEL_STATE: createMockDurableObjectNamespace(),
    OBVEL_NETWORK: 'mainnet',
    OBVEL_APP_URL: 'https://obvel.xyz',
    TELEGRAM_BOT_USERNAME: 'obvelxyz_bot',
    RELAYER_SEED_HEX: sponsorSeedHex,
    RELAYER_FEE_RECIPIENT: coldFeeAddress.toString({ testOnly: false, bounceable: false }),
    RELAYER_MIN_COMMISSION_MICRO: '350000',
    RELAYER_FEE_BPS: '15',
    MAX_DAILY_SPONSOR_TON: '0.2', // Allows 1 tx (0.14 TON), blocks 2nd tx (0.28 > 0.20)
    MAX_WALLET_REQUESTS_PER_MIN: '20',
    MAX_REQUESTS_PER_MIN: '50',
    TELEGRAM_BOT_TOKEN: '123456:TEST_TOKEN',
    TELEGRAM_WEBHOOK_SECRET: 'super-secret-webhook-token-32bytes',
  };

  const callWorker = (pathname, { method = 'GET', body, headers = {} } = {}) =>
    worker.fetch(
      new Request(`https://api.obvel.xyz${pathname}`, {
        method,
        headers: {
          'cf-connecting-ip': '203.0.113.10',
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...headers,
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      }),
      env
    );

  // 1. Health + Config (separate cold fee recipient!)
  const health = await (await callWorker('/health')).json();
  assert.equal(health.ok, true);
  assert.equal(health.network, 'mainnet');
  assert.equal(health.relayerEnabled, true);
  assert.equal(health.botEnabled, true);
  assert.notEqual(health.relayAddress, health.sponsorAddress, 'Fee recipient should route to cold wallet');

  const cfg = await (await callWorker('/v2/gasless/config')).json();
  assert.equal(cfg.relay_address, coldFeeAddress.toRawString());
  assert.equal(cfg.gas_jettons[0].master_id, USDT_MASTER_MAINNET_RAW);

  // 2. Estimate tiered commission on $1,000 USDT -> $1.50 (15 bps)
  const estRes = await callWorker(`/v2/gasless/estimate/${encodeURIComponent(USDT_MASTER_MAINNET_RAW)}`, {
    method: 'POST',
    body: {
      wallet_address: stealthW5.address.toRawString(),
      messages: [
        {
          boc: buildRelaxedTep74({
            jettonWallet,
            amount: 1_000_000_000n,
            destination: userDest,
            responseDestination: userDest,
          }),
        },
      ],
    },
  });
  assert.equal(estRes.status, 200);
  const est = await estRes.json();
  assert.equal(est.commission, '1500000');

  // 3. Anti-drain: stolen/zero commission blocked
  const zeroFeeSigned = buildSignedW5Body({
    w5: stealthW5,
    kp: stealthKp,
    seqno: 0,
    validUntil: est.valid_until,
    messages: [est.messages[0]],
  });
  const badFeeRes = await callWorker('/v2/gasless/send', {
    method: 'POST',
    body: {
      wallet_public_key: stealthKp.publicKey.toString('hex'),
      boc: zeroFeeSigned.toBoc().toString('hex'),
    },
  });
  assert.equal(badFeeRes.status, 400);
  assert.equal(sponsorCalls, 0);

  // 4. Anti-drain: empty Jetton balance blocked before sponsoring
  const validSigned = buildSignedW5Body({
    w5: stealthW5,
    kp: stealthKp,
    seqno: 0,
    validUntil: est.valid_until,
    messages: est.messages,
  });
  mockOnChainBalance = 0n;
  const emptyBalRes = await callWorker('/v2/gasless/send', {
    method: 'POST',
    body: {
      wallet_public_key: stealthKp.publicKey.toString('hex'),
      boc: validSigned.toBoc().toString('hex'),
    },
  });
  assert.equal(emptyBalRes.status, 400);
  assert.equal(sponsorCalls, 0);
  mockOnChainBalance = 5_000_000_000n;

  // 5. Broadcast error rolls back atomic reservation cleanly so retry succeeds
  failNextBroadcast = true;
  const failRes = await callWorker('/v2/gasless/send', {
    method: 'POST',
    body: {
      wallet_public_key: stealthKp.publicKey.toString('hex'),
      boc: validSigned.toBoc().toString('hex'),
    },
  });
  assert.equal(failRes.status, 400);
  assert.equal(sponsorCalls, 0);

  // Retry same signed payload succeeds after rollback!
  const okSendRes = await callWorker('/v2/gasless/send', {
    method: 'POST',
    body: {
      wallet_public_key: stealthKp.publicKey.toString('hex'),
      boc: validSigned.toBoc().toString('hex'),
    },
  });
  assert.equal(okSendRes.status, 200);
  assert.equal(sponsorCalls, 1);

  // 6. Replay of same seqno is blocked atomically in SQLite Durable Object
  const replayRes = await callWorker('/v2/gasless/send', {
    method: 'POST',
    body: {
      wallet_public_key: stealthKp.publicKey.toString('hex'),
      boc: validSigned.toBoc().toString('hex'),
    },
  });
  assert.equal(replayRes.status, 400);
  assert.match((await replayRes.json()).error, /Duplicate relay attempt/);
  assert.equal(sponsorCalls, 1);

  // 7. Daily gas budget cap (0.20 TON) blocks 2nd wallet after 0.14 TON spent
  const stealthKp2 = keyPairFromSeed(crypto.randomBytes(32));
  const stealthW5_2 = WalletContractV5R1.create({
    workchain: 0,
    publicKey: stealthKp2.publicKey,
    walletId: { networkGlobalId: -239 },
  });
  const signed2 = buildSignedW5Body({
    w5: stealthW5_2,
    kp: stealthKp2,
    seqno: 0,
    validUntil: est.valid_until,
    messages: est.messages,
  });
  const capRes = await callWorker('/v2/gasless/send', {
    method: 'POST',
    body: {
      wallet_public_key: stealthKp2.publicKey.toString('hex'),
      boc: signed2.toBoc().toString('hex'),
    },
  });
  assert.equal(capRes.status, 429);
  assert.match((await capRes.json()).error, /Daily relayer gas budget/);
  assert.equal(sponsorCalls, 1);

  // 8. Telegram Webhook: rejects missing / wrong secret token (403)
  const unauthWh = await callWorker('/telegram/webhook', {
    method: 'POST',
    body: { message: { chat: { id: 1 }, from: { id: 1 }, text: '/start' } },
  });
  assert.equal(unauthWh.status, 403);

  const authHeaders = { 'x-telegram-bot-api-secret-token': env.TELEGRAM_WEBHOOK_SECRET };

  // 9. Telegram Webhook: /start opens https://obvel.xyz
  const startRes = await callWorker('/telegram/webhook', {
    method: 'POST',
    headers: authHeaders,
    body: { message: { chat: { id: 100 }, from: { id: 42 }, text: '/start' } },
  });
  assert.equal(startRes.status, 200);
  assert.equal(tgCalls.at(-1).method, 'sendMessage');
  assert.equal(
    tgCalls.at(-1).payload.reply_markup.inline_keyboard[0][0].web_app.url,
    'https://obvel.xyz'
  );

  // 10. Telegram Webhook: /link st:ton:... persists public ID in SQLite DO
  const session = sdk.createSession();
  const meta = session.metaAddress;
  session.dispose();

  const linkRes = await callWorker('/telegram/webhook', {
    method: 'POST',
    headers: authHeaders,
    body: { message: { chat: { id: 100 }, from: { id: 42 }, text: `/link ${meta}` } },
  });
  assert.equal(linkRes.status, 200);
  assert.match(tgCalls.at(-1).payload.text, /Public Private ID linked/);

  // 11. Telegram Webhook: inline_query ("50 coffee") derives fresh stealth W5 invoice via WASM
  const iqRes = await callWorker('/telegram/webhook', {
    method: 'POST',
    headers: authHeaders,
    body: { inline_query: { id: 'iq-1', from: { id: 42 }, query: '50 coffee' } },
  });
  assert.equal(iqRes.status, 200);
  const iqCall = tgCalls.at(-1);
  assert.equal(iqCall.method, 'answerInlineQuery');
  assert.match(iqCall.payload.results[0].title, /\$50 USDT.*coffee/);
  assert.match(iqCall.payload.results[0].reply_markup.inline_keyboard[1][0].url, /amount=50000000/);

  // 12. Telegram Webhook: inline_query scam check on explorer link
  const scamAddr = 'EQBadScam000000000000000000000000000000000000000';
  const scamRes = await callWorker('/telegram/webhook', {
    method: 'POST',
    headers: authHeaders,
    body: {
      inline_query: {
        id: 'iq-2',
        from: { id: 42 },
        query: `https://tonviewer.com/${scamAddr}`,
      },
    },
  });
  assert.equal(scamRes.status, 200);
  assert.match(tgCalls.at(-1).payload.title ?? tgCalls.at(-1).payload.results[0].title, /DO NOT SEND/);

  // 13. Zero-Custody Payment Alerts + Telegram initData HMAC auth
  const badAlertRes = await callWorker('/v1/alerts/watch', {
    method: 'POST',
    headers: { 'x-telegram-init-data': 'auth_date=1700000000&hash=0000' },
    body: { addresses: [stealthW5.address.toString({ bounceable: false })] },
  });
  assert.equal(badAlertRes.status, 401, 'Tampered initData must be rejected');

  const initData42 = signInitData({ id: 42, username: 'alice_ton' }, env.TELEGRAM_BOT_TOKEN);
  const watchAddr = stealthW5.address.toString({ testOnly: false, bounceable: false });
  const watchRes = await callWorker('/v1/alerts/watch', {
    method: 'POST',
    headers: { 'x-telegram-init-data': initData42 },
    body: { addresses: [{ address: watchAddr, label: 'Client invoice' }] },
  });
  assert.equal(watchRes.status, 200);
  assert.equal((await watchRes.json()).ok, true);

  // Simulate $50 USDT arriving (1 nanoGRAM TEP-74 dust + 50_000_000 micro-USDT)
  const rawWatch = stealthW5.address.toRawString().toLowerCase();
  mockWatchedTonBal.set(rawWatch, 1n);
  mockWatchedUsdtBal.set(rawWatch, 50_000_000n);

  const sweep1 = await worker.runAlertSweep(env);
  assert.equal(sweep1.notified, 1);
  assert.equal(tgCalls.at(-1).method, 'sendMessage');
  assert.equal(tgCalls.at(-1).payload.chat_id, '42');
  assert.match(tgCalls.at(-1).payload.text, /\+\$50 USDT/);
  assert.match(tgCalls.at(-1).payload.text, /Client invoice/);

  // 2nd sweep with unchanged balances must NOT double-notify
  const sweep2 = await worker.runAlertSweep(env);
  assert.equal(sweep2.notified, 0);

  // Disable alerts cleanly
  const clearRes = await callWorker('/v1/alerts/watch', {
    method: 'DELETE',
    headers: { 'x-telegram-init-data': initData42 },
  });
  assert.equal(clearRes.status, 200);

  // 14. Public @handle claim & anti-hijack protection
  const claimRes = await callWorker('/v1/handle/claim', {
    method: 'POST',
    headers: { 'x-telegram-init-data': initData42 },
    body: { handle: 'alice_ton', meta_address: meta },
  });
  assert.equal(claimRes.status, 200);
  const resolved = await (await callWorker('/v1/handle/alice_ton')).json();
  assert.equal(resolved.meta_address, meta);

  const initData99 = signInitData({ id: 99, username: 'mallory' }, env.TELEGRAM_BOT_TOKEN);
  const hijackRes = await callWorker('/v1/handle/claim', {
    method: 'POST',
    headers: { 'x-telegram-init-data': initData99 },
    body: { handle: 'alice_ton', meta_address: meta },
  });
  assert.equal(hijackRes.status, 400, 'Another user must not hijack an existing handle');

  console.log('PASSED: Cloudflare Worker E2E (Hardened Relayer + SQLite DO + Alerts Cron + Handles + Telegram Webhook)');
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
