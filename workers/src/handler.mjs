/**
 * Runtime-agnostic Cloudflare Worker request handler (`workers/src/handler.mjs`).
 *
 * Combines:
 *   1. Hardened TONAPI-compatible W5 Gasless Relayer (`/v2/gasless/*`)
 *   2. Zero-Custody Telegram Inline Bot Webhook (`POST /telegram/webhook`)
 *
 * Shares 100% of anti-drain validation with `relayer/core.mjs` and inline bot logic with `bot/core.mjs`.
 */

import {
  MAX_CLIENT_GUARD_COMMISSION_MICRO,
  SPONSOR_TX_VALUE_NANO,
  USDT_MASTER_MAINNET_RAW,
  USDT_MASTER_TESTNET_RAW,
  createRelayerCore,
} from '../../relayer/core.mjs';
import { buildInlineResults } from '../../bot/core.mjs';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Cache-Control': 'no-store',
};

function jsonResponse(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
  });
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const enc = new TextEncoder();
  const ba = enc.encode(a);
  const bb = enc.encode(b);
  if (ba.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

async function readJsonLimited(request, maxBytes = 65536) {
  const text = await request.text();
  if (text.length > maxBytes) throw new Error('Request body too large');
  return text ? JSON.parse(text) : {};
}

function parseTonToNano(raw) {
  const s = String(raw ?? '2').trim();
  if (!/^\d+(\.\d+)?$/.test(s)) throw new Error(`Invalid TON amount: ${s}`);
  const [whole, frac = ''] = s.split('.');
  return BigInt(whole) * 1_000_000_000n + BigInt(frac.slice(0, 9).padEnd(9, '0'));
}

export function createWorkerHandler({
  tonCore,
  tonWallet,
  tonCrypto,
  getWasmSdk,
  fetchImpl = fetch,
  verifyOnChainStateOverride,
  sponsorTxOverride,
}) {
  const { Address, Cell, SendMode, beginCell, external, internal, loadMessageRelaxed, storeMessage } =
    tonCore;
  const { WalletContractV5R1 } = tonWallet;
  const { keyPairFromSeed, signVerify } = tonCrypto;

  const core = createRelayerCore({ Address, Cell, beginCell, loadMessageRelaxed, signVerify });

  function getStateStub(env) {
    const id = env.OBVEL_STATE.idFromName('global');
    return env.OBVEL_STATE.get(id);
  }

  async function doCall(stub, pathname, body) {
    const init =
      body === undefined
        ? { method: 'GET' }
        : {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
          };
    const req = new Request(`https://obvel-state.internal${pathname}`, init);
    const res = await stub.fetch(req);
    return res.json();
  }

  function resolveRelayerConfig(env) {
    const isTestnet = String(env.OBVEL_NETWORK ?? 'mainnet').toLowerCase() === 'testnet';
    const seedHex = String(env.RELAYER_SEED_HEX ?? '').trim();
    const tonapiBase = (
      env.TONAPI_URL || (isTestnet ? 'https://testnet.tonapi.io' : 'https://tonapi.io')
    ).replace(/\/+$/, '');
    const tonapiKey = String(env.TONAPI_KEY ?? '').trim();
    const minCommissionMicro = BigInt(env.RELAYER_MIN_COMMISSION_MICRO ?? '350000');
    const feeBps = BigInt(env.RELAYER_FEE_BPS ?? '15');
    const maxDailySponsorNano = parseTonToNano(env.MAX_DAILY_SPONSOR_TON ?? '2');
    const maxRequestsPerMin = Number(env.MAX_REQUESTS_PER_MIN ?? '15');
    const maxWalletRequestsPerMin = Number(env.MAX_WALLET_REQUESTS_PER_MIN ?? '3');
    const supportedMasters = new Set([
      isTestnet ? USDT_MASTER_TESTNET_RAW : USDT_MASTER_MAINNET_RAW,
    ]);

    let kp = null;
    let sponsorWallet = null;
    let relayAddress = null;
    if (/^[0-9a-fA-F]{64}$/.test(seedHex)) {
      kp = keyPairFromSeed(Buffer.from(seedHex, 'hex'));
      sponsorWallet = WalletContractV5R1.create({
        workchain: 0,
        publicKey: kp.publicKey,
        walletId: { networkGlobalId: isTestnet ? -3 : -239 },
      });
      relayAddress = env.RELAYER_FEE_RECIPIENT
        ? Address.parse(String(env.RELAYER_FEE_RECIPIENT).trim())
        : sponsorWallet.address;
    }

    return {
      isTestnet,
      tonapiBase,
      tonapiKey,
      minCommissionMicro,
      feeBps,
      maxDailySponsorNano,
      maxRequestsPerMin,
      maxWalletRequestsPerMin,
      supportedMasters,
      kp,
      sponsorWallet,
      relayAddress,
    };
  }

  async function defaultSponsorTx({ cfg, targetW5, bodyCell, needsInit }) {
    const authHeaders = cfg.tonapiKey ? { Authorization: `Bearer ${cfg.tonapiKey}` } : {};
    const sponsorAddr = cfg.sponsorWallet.address.toString({
      testOnly: cfg.isTestnet,
      bounceable: false,
    });
    const seqRes = await fetchImpl(
      `${cfg.tonapiBase}/v2/wallet/${encodeURIComponent(sponsorAddr)}/seqno`,
      { headers: authHeaders }
    );
    const seqno = seqRes.ok ? Number((await seqRes.json()).seqno ?? 0) : 0;

    const transfer = cfg.sponsorWallet.createTransfer({
      seqno,
      secretKey: cfg.kp.secretKey,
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
      .store(storeMessage(external({ to: cfg.sponsorWallet.address, body: transfer })))
      .endCell()
      .toBoc()
      .toString('base64');

    const broadcast = await fetchImpl(`${cfg.tonapiBase}/v2/blockchain/message`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders },
      body: JSON.stringify({ boc }),
    });
    if (!broadcast.ok) {
      throw new Error(`Broadcast failed (${broadcast.status}): ${await broadcast.text()}`);
    }
    return {
      sponsoredWallet: targetW5.address.toString({ testOnly: cfg.isTestnet, bounceable: false }),
    };
  }

  async function handleTelegramWebhook(request, env, stub) {
    const expectedSecret = String(env.TELEGRAM_WEBHOOK_SECRET ?? '').trim();
    const token = String(env.TELEGRAM_BOT_TOKEN ?? '').trim();
    if (!expectedSecret || !token) {
      return jsonResponse({ error: 'Telegram bot is not configured on this worker.' }, 503);
    }

    const headerSecret = request.headers.get('x-telegram-bot-api-secret-token') ?? '';
    if (!timingSafeEqualStr(headerSecret, expectedSecret)) {
      return jsonResponse({ error: 'Invalid webhook secret token' }, 403);
    }

    const update = await readJsonLimited(request);
    const appUrl = String(env.OBVEL_APP_URL ?? 'https://obvel.xyz').replace(/\/+$/, '');
    const botUsername = String(env.TELEGRAM_BOT_USERNAME ?? 'obvelxyz_bot').replace(/^@/, '');
    const tonapiKey = String(env.TONAPI_KEY ?? '').trim();

    const tgApi = async (method, payload) => {
      const res = await fetchImpl(`https://api.telegram.org/bot${token}/${method}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      return res.json();
    };

    const fetchLiveScamFn = async (addr) => {
      try {
        const headers = tonapiKey ? { Authorization: `Bearer ${tonapiKey}` } : {};
        const r = await fetchImpl(`https://tonapi.io/v2/accounts/${encodeURIComponent(addr)}`, {
          headers,
        });
        if (!r.ok) return null;
        const d = await r.json();
        return { isScam: Boolean(d.is_scam), name: d.name };
      } catch {
        return null;
      }
    };

    const sdk = getWasmSdk();

    if (update.message?.text) {
      const chatId = update.message.chat.id;
      const userId = String(update.message.from?.id ?? '');
      const text = update.message.text.trim();

      if (text.startsWith('/link ')) {
        const meta = text.slice(6).trim();
        try {
          sdk.deriveStealthPayment(meta, 'mainnet');
          await doCall(stub, '/bot/set-user', { userId, metaAddress: meta });
          await tgApi('sendMessage', {
            chat_id: chatId,
            text: `✅ Public Private ID linked.\nNow type \`@${botUsername} 50\` in any chat to send a fresh one-time stealth invoice.`,
            parse_mode: 'Markdown',
          });
        } catch {
          await tgApi('sendMessage', {
            chat_id: chatId,
            text: 'Invalid st:ton: Private ID. Copy it from Obvel -> Receive -> Private ID.',
          });
        }
      } else {
        await tgApi('sendMessage', {
          chat_id: chatId,
          text:
            '*Obvel — Private payments on TON*\n\n' +
            '• Open the app to receive or send privately\n' +
            '• Send `/link st:ton:...` to enable inline invoices in any chat\n' +
            `• Type \`@${botUsername} <TON address>\` in any chat for instant scam checks`,
          parse_mode: 'Markdown',
          reply_markup: {
            inline_keyboard: [[{ text: 'Open Obvel', web_app: { url: appUrl } }]],
          },
        });
      }
    }

    if (update.inline_query) {
      const iq = update.inline_query;
      const stored = await doCall(
        stub,
        `/bot/get-user?userId=${encodeURIComponent(String(iq.from?.id ?? ''))}`
      );
      const results = await buildInlineResults({
        query: iq.query,
        userMetaAddress: stored.metaAddress,
        sdk,
        fetchLiveScamFn,
        appUrl,
        botUsername,
      });
      await tgApi('answerInlineQuery', {
        inline_query_id: iq.id,
        results,
        cache_time: 0,
        is_personal: true,
      });
    }

    return jsonResponse({ ok: true });
  }

  return {
    async fetch(request, env) {
      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: CORS_HEADERS });
      }

      const url = new URL(request.url);
      const stub = getStateStub(env);

      // Telegram Inline Bot Webhook
      if (request.method === 'POST' && url.pathname === '/telegram/webhook') {
        try {
          return await handleTelegramWebhook(request, env, stub);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 400);
        }
      }

      const cfg = resolveRelayerConfig(env);

      // Health check
      if (request.method === 'GET' && (url.pathname === '/' || url.pathname === '/health')) {
        const stats = await doCall(stub, '/stats');
        return jsonResponse({
          ok: true,
          runtime: 'cloudflare-workers',
          network: cfg.isTestnet ? 'testnet' : 'mainnet',
          relayerEnabled: Boolean(cfg.relayAddress),
          botEnabled: Boolean(env.TELEGRAM_BOT_TOKEN && env.TELEGRAM_WEBHOOK_SECRET),
          relayAddress: cfg.relayAddress
            ? cfg.relayAddress.toString({ testOnly: cfg.isTestnet, bounceable: false })
            : null,
          sponsorAddress: cfg.sponsorWallet
            ? cfg.sponsorWallet.address.toString({ testOnly: cfg.isTestnet, bounceable: false })
            : null,
          minCommissionMicro: cfg.minCommissionMicro.toString(),
          feeBps: cfg.feeBps.toString(),
          dailySpentTon: (Number(BigInt(stats.spentNano ?? '0')) / 1e9).toFixed(4),
          maxDailySponsorTon: (Number(cfg.maxDailySponsorNano) / 1e9).toFixed(2),
          supportedMasters: [...cfg.supportedMasters],
        });
      }

      if (!cfg.relayAddress || !cfg.sponsorWallet) {
        if (url.pathname.startsWith('/v2/gasless/')) {
          return jsonResponse({ error: 'Relayer not configured (set RELAYER_SEED_HEX secret).' }, 503);
        }
        return jsonResponse({ error: 'Not found' }, 404);
      }

      if (request.method === 'GET' && url.pathname === '/v2/gasless/config') {
        return jsonResponse({
          relay_address: cfg.relayAddress.toRawString(),
          gas_jettons: [...cfg.supportedMasters].map((m) => ({ master_id: m })),
        });
      }

      const clientIp =
        request.headers.get('cf-connecting-ip') ||
        String(request.headers.get('x-forwarded-for') ?? '').split(',')[0].trim() ||
        'unknown';

      if (url.pathname.startsWith('/v2/gasless/')) {
        const rl = await doCall(stub, '/rate-limit', {
          bucketKey: `ip:${clientIp}`,
          maxHits: cfg.maxRequestsPerMin,
          windowMs: 60_000,
        });
        if (!rl.allowed) {
          return jsonResponse({ error: 'Rate limit exceeded; retry in a moment.' }, 429);
        }
      }

      if (request.method === 'POST' && url.pathname.startsWith('/v2/gasless/estimate/')) {
        try {
          const masterId = decodeURIComponent(url.pathname.slice('/v2/gasless/estimate/'.length));
          const body = await readJsonLimited(request);
          const estimate = core.estimateGaslessRequest({
            masterId,
            body,
            relayAddress: cfg.relayAddress,
            supportedMasters: cfg.supportedMasters,
            minCommissionMicro: cfg.minCommissionMicro,
            feeBps: cfg.feeBps,
            maxCommissionMicro: MAX_CLIENT_GUARD_COMMISSION_MICRO,
          });
          return jsonResponse(estimate);
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 400);
        }
      }

      if (request.method === 'POST' && url.pathname === '/v2/gasless/send') {
        try {
          const body = await readJsonLimited(request);
          const pubkeyHex = String(body.wallet_public_key ?? '').toLowerCase();

          const wrl = await doCall(stub, '/rate-limit', {
            bucketKey: `w:${pubkeyHex}`,
            maxHits: cfg.maxWalletRequestsPerMin,
            windowMs: 60_000,
          });
          if (!wrl.allowed) {
            return jsonResponse({ error: 'Too many relay requests for this wallet.' }, 429);
          }

          const verified = core.verifySignedW5InternalRequest({
            walletPubkeyHex: pubkeyHex,
            signedBodyHex: String(body.boc ?? ''),
            relayAddress: cfg.relayAddress,
            isTestnet: cfg.isTestnet,
            minCommissionMicro: cfg.minCommissionMicro,
            feeBps: cfg.feeBps,
            maxCommissionMicro: MAX_CLIENT_GUARD_COMMISSION_MICRO,
          });

          const targetW5 = WalletContractV5R1.create({
            workchain: 0,
            publicKey: verified.pubkey,
            walletId: { networkGlobalId: cfg.isTestnet ? -3 : -239 },
          });

          // Pre-flight on-chain Jetton balance, master allowlist & seqno check BEFORE sponsoring gas
          const verifyFn =
            verifyOnChainStateOverride ??
            ((args) =>
              core.verifyOnChainStateTonapi({
                tonapiBase: cfg.tonapiBase,
                tonapiKey: cfg.tonapiKey,
                fetchImpl,
                ...args,
              }));
          const state = await verifyFn({
            targetW5Address: targetW5.address,
            jettonWalletAddr: verified.jettonWalletAddr,
            supportedMasters: cfg.supportedMasters,
            requiredJettonBalance: verified.totalJettonOut,
            expectedSeqno: verified.seqno,
          });

          // Atomic Durable Object reservation: blocks concurrent replay + enforces UTC 24h gas cap
          const replayKey = `${pubkeyHex}:${verified.seqno}`;
          const reservation = await doCall(stub, '/reserve-relay', {
            replayKey,
            validUntilMs: verified.validUntil * 1000,
            gasNano: SPONSOR_TX_VALUE_NANO.toString(),
            maxDailyNano: cfg.maxDailySponsorNano.toString(),
          });
          if (!reservation.ok) {
            const status = reservation.code === 'DAILY_CAP' ? 429 : 400;
            return jsonResponse({ error: reservation.error }, status);
          }

          try {
            const sponsorFn = sponsorTxOverride ?? defaultSponsorTx;
            const txResult = await sponsorFn({
              cfg,
              targetW5,
              bodyCell: verified.bodyCell,
              needsInit: state.needsInit,
            });
            return jsonResponse({ ok: true, ...txResult });
          } catch (broadcastErr) {
            await doCall(stub, '/rollback-relay', {
              replayKey,
              gasNano: SPONSOR_TX_VALUE_NANO.toString(),
              dayKey: reservation.dayKey,
            });
            throw broadcastErr;
          }
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 400);
        }
      }

      return jsonResponse({ error: 'Not found' }, 404);
    },
  };
}
