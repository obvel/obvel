/**
 * Runtime-agnostic Cloudflare Worker request + cron handler (`workers/src/handler.mjs`).
 *
 * Combines:
 *   1. Hardened TONAPI-compatible W5 Gasless Relayer (`/v2/gasless/*`)
 *   2. Zero-Custody Telegram Inline Bot Webhook (`POST /telegram/webhook`)
 *   3. Zero-Custody Public Handle Directory (`GET /v1/handle/:name`, `POST /v1/handle/claim`)
 *   4. Zero-Custody Payment Alerts (`POST /v1/alerts/watch`, `DELETE /v1/alerts/watch`, `scheduled()`)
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
  'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Telegram-Init-Data',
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

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function shortAddr(addr) {
  return addr.length <= 16 ? addr : `${addr.slice(0, 7)}…${addr.slice(-5)}`;
}

function formatUnits(amount, decimals, maxFrac = 2) {
  const neg = amount < 0n;
  const abs = neg ? -amount : amount;
  const div = 10n ** BigInt(decimals);
  const whole = abs / div;
  const frac = (abs % div).toString().padStart(decimals, '0').slice(0, maxFrac);
  const trimmed = frac.replace(/0+$/, '');
  return `${neg ? '-' : ''}${whole}${trimmed ? `.${trimmed}` : ''}`;
}

/**
 * Verifies official Telegram Mini App `initData` using HMAC-SHA256:
 *   secret_key = HMAC_SHA256("WebAppData", bot_token)
 *   check_hash = HMAC_SHA256(secret_key, sorted_data_check_string)
 * Returns `{ userId, username }` or throws if invalid / expired (> 24h).
 */
export async function verifyTelegramInitData(initData, botToken, nowSec = Math.floor(Date.now() / 1000)) {
  if (!initData || !botToken) {
    throw new Error('Missing Telegram initData authentication');
  }
  const params = new URLSearchParams(initData);
  const hash = params.get('hash') ?? '';
  if (!/^[0-9a-f]{64}$/i.test(hash)) {
    throw new Error('Malformed Telegram initData hash');
  }
  const authDate = Number(params.get('auth_date') ?? '0');
  if (!Number.isFinite(authDate) || nowSec - authDate > 86_400 || authDate > nowSec + 300) {
    throw new Error('Telegram initData expired; reopen the Mini App');
  }

  const pairs = [];
  for (const [k, v] of params.entries()) {
    if (k !== 'hash') pairs.push([k, v]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const dataCheckString = pairs.map(([k, v]) => `${k}=${v}`).join('\n');

  const enc = new TextEncoder();
  const webAppKey = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode('WebAppData'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const secretBytes = new Uint8Array(
    await globalThis.crypto.subtle.sign('HMAC', webAppKey, enc.encode(botToken))
  );
  const dataKey = await globalThis.crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const computedHex = bytesToHex(
    new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', dataKey, enc.encode(dataCheckString)))
  );

  if (!timingSafeEqualStr(computedHex.toLowerCase(), hash.toLowerCase())) {
    throw new Error('Invalid Telegram initData signature');
  }

  const userJson = params.get('user');
  if (!userJson) throw new Error('Missing user payload in Telegram initData');
  const user = JSON.parse(userJson);
  if (!user?.id) throw new Error('Missing user.id in Telegram initData');
  return {
    userId: String(user.id),
    username: typeof user.username === 'string' ? user.username : '',
  };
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

  async function tgSend(token, method, payload) {
    const res = await fetchImpl(`https://api.telegram.org/bot${token}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return res.json();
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
      const username = String(update.message.from?.username ?? '');
      const text = update.message.text.trim();

      if (text.startsWith('/link ')) {
        const meta = text.slice(6).trim();
        try {
          sdk.deriveStealthPayment(meta, 'mainnet');
          await doCall(stub, '/bot/set-user', { userId, metaAddress: meta, username });
          const handleHint = username
            ? `\nShort link active: \`${appUrl}/?to=${username.toLowerCase()}\``
            : '';
          await tgSend(token, 'sendMessage', {
            chat_id: chatId,
            text:
              `✅ Public Private ID linked.${handleHint}\n` +
              `Type \`@${botUsername} 50\` in any chat to send a fresh one-time stealth invoice — you'll get a ping here automatically when paid.`,
            parse_mode: 'Markdown',
          });
        } catch {
          await tgSend(token, 'sendMessage', {
            chat_id: chatId,
            text: 'Invalid st:ton: Private ID. Copy it from Obvel -> Receive -> Private ID.',
          });
        }
      } else {
        await tgSend(token, 'sendMessage', {
          chat_id: chatId,
          text:
            '*Obvel — Private payments on TON*\n\n' +
            '• Open the app to receive or send privately\n' +
            '• Send `/link st:ton:...` to enable inline invoices & payment alerts\n' +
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
      const uid = String(iq.from?.id ?? '');
      const stored = await doCall(stub, `/bot/get-user?userId=${encodeURIComponent(uid)}`);
      const results = await buildInlineResults({
        query: iq.query,
        userMetaAddress: stored.metaAddress,
        sdk,
        fetchLiveScamFn,
        appUrl,
        botUsername,
      });

      // Auto-watch freshly derived inline invoice addresses for payment alerts (zero custody)
      const firstUrl = results?.[0]?.reply_markup?.inline_keyboard?.[1]?.[0]?.url ?? '';
      if (stored.metaAddress && firstUrl.startsWith('ton://transfer/')) {
        const derivedAddr = firstUrl.slice('ton://transfer/'.length).split('?')[0];
        if (derivedAddr) {
          await doCall(stub, '/alerts/watch', {
            userId: uid,
            entries: [{ address: derivedAddr, label: String(iq.query ?? '').trim().slice(0, 32) }],
          });
        }
      }

      await tgSend(token, 'answerInlineQuery', {
        inline_query_id: iq.id,
        results,
        cache_time: 0,
        is_personal: true,
      });
    }

    return jsonResponse({ ok: true });
  }

  /**
   * Periodic zero-custody balance sweep (Cloudflare Cron Trigger).
   * Uses a single `POST /v2/accounts/_bulk` request to check all watched public stealth addresses,
   * and queries `/jettons` ONLY for addresses whose balance changed — keeping Free Plan subrequests tiny.
   */
  async function runAlertSweep(env) {
    const token = String(env.TELEGRAM_BOT_TOKEN ?? '').trim();
    if (!token) return { checked: 0, notified: 0 };

    const cfg = resolveRelayerConfig(env);
    const stub = getStateStub(env);
    const appUrl = String(env.OBVEL_APP_URL ?? 'https://obvel.xyz').replace(/\/+$/, '');
    const usdtMasterRaw = cfg.isTestnet ? USDT_MASTER_TESTNET_RAW : USDT_MASTER_MAINNET_RAW;
    const authHeaders = cfg.tonapiKey ? { Authorization: `Bearer ${cfg.tonapiKey}` } : {};

    const { items = [] } = await doCall(stub, '/alerts/list?limit=35');
    if (items.length === 0) return { checked: 0, notified: 0 };

    // Normalize addresses to raw format for bulk lookup
    const parsed = [];
    for (const item of items) {
      try {
        const a = Address.parse(item.address);
        parsed.push({ item, raw: a.toRawString().toLowerCase(), friendly: item.address });
      } catch {
        // skip malformed
      }
    }
    if (parsed.length === 0) return { checked: 0, notified: 0 };

    const uniqueRaw = [...new Set(parsed.map((p) => p.raw))];
    const bulkRes = await fetchImpl(`${cfg.tonapiBase}/v2/accounts/_bulk`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders },
      body: JSON.stringify({ account_ids: uniqueRaw }),
    });
    if (!bulkRes.ok) return { checked: parsed.length, notified: 0, error: `bulk ${bulkRes.status}` };
    const bulkJson = await bulkRes.json();
    const balByRaw = new Map();
    for (const acc of bulkJson.accounts ?? []) {
      const r = String(acc.address ?? '').toLowerCase();
      balByRaw.set(r, BigInt(acc.balance ?? '0'));
    }

    let notified = 0;
    let jettonFetches = 0;

    for (const entry of parsed) {
      const prevTon = BigInt(entry.item.last_ton_nano ?? '0');
      const prevUsdt = BigInt(entry.item.last_usdt_micro ?? '0');
      const curTon = balByRaw.get(entry.raw) ?? 0n;

      // Both GRAM deposits AND TEP-74 USDT transfer_notifications (>=1 nanoGRAM) increase curTon
      if (curTon <= prevTon) continue;

      let curUsdt = prevUsdt;
      if (jettonFetches < 20) {
        jettonFetches++;
        try {
          const jRes = await fetchImpl(
            `${cfg.tonapiBase}/v2/accounts/${encodeURIComponent(entry.raw)}/jettons`,
            { headers: authHeaders }
          );
          if (jRes.ok) {
            const jData = await jRes.json();
            const usdtHit = (jData.balances ?? []).find(
              (b) => String(b.jetton?.address ?? '').toLowerCase() === usdtMasterRaw
            );
            if (usdtHit) curUsdt = BigInt(usdtHit.balance ?? '0');
          }
        } catch {
          // ignore transient jetton lookup error
        }
      }

      const deltaUsdt = curUsdt > prevUsdt ? curUsdt - prevUsdt : 0n;
      const deltaTon = curTon > prevTon ? curTon - prevTon : 0n;

      // Record updated balances FIRST in SQLite so retries never double-notify
      await doCall(stub, '/alerts/update-balance', {
        userId: entry.item.user_id,
        address: entry.item.address,
        lastTonNano: curTon.toString(),
        lastUsdtMicro: curUsdt.toString(),
      });

      const lines = [];
      if (deltaUsdt > 0n) lines.push(`+$${formatUnits(deltaUsdt, 6, 2)} USDT`);
      // Ignore 1-nanoGRAM TEP-74 notification dust when USDT arrived
      if (deltaTon >= 1_000_000n) lines.push(`+${formatUnits(deltaTon, 9, 3)} GRAM`);
      if (lines.length === 0) continue;

      const labelPart = entry.item.label ? `\nNote: ${entry.item.label}` : '';
      await tgSend(token, 'sendMessage', {
        chat_id: entry.item.user_id,
        text:
          `*Payment received privately*\n` +
          `${lines.join(' · ')} → \`${shortAddr(entry.friendly)}\`${labelPart}`,
        parse_mode: 'Markdown',
        reply_markup: {
          inline_keyboard: [[{ text: 'Open Obvel to withdraw', web_app: { url: appUrl } }]],
        },
      });
      notified++;
    }

    return { checked: parsed.length, notified };
  }

  return {
    runAlertSweep,
    async scheduled(_event, env) {
      await runAlertSweep(env);
    },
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

      // Public Handle Resolution (`GET /v1/handle/:handle`)
      if (request.method === 'GET' && url.pathname.startsWith('/v1/handle/')) {
        const handle = decodeURIComponent(url.pathname.slice('/v1/handle/'.length)).trim();
        const found = await doCall(stub, `/handles/get?handle=${encodeURIComponent(handle)}`);
        if (!found.found) {
          return jsonResponse({ error: 'Handle not found' }, 404);
        }
        return jsonResponse({ handle: found.handle, meta_address: found.metaAddress });
      }

      // Claim Handle (`POST /v1/handle/claim`, authenticated via Telegram initData HMAC)
      if (request.method === 'POST' && url.pathname === '/v1/handle/claim') {
        try {
          const token = String(env.TELEGRAM_BOT_TOKEN ?? '').trim();
          const body = await readJsonLimited(request);
          const initData = request.headers.get('x-telegram-init-data') || String(body.initData ?? '');
          const auth = await verifyTelegramInitData(initData, token);
          const metaAddress = String(body.meta_address ?? '').trim();
          getWasmSdk().deriveStealthPayment(metaAddress, 'mainnet');
          const res = await doCall(stub, '/handles/claim', {
            userId: auth.userId,
            handle: body.handle || auth.username,
            metaAddress,
          });
          if (!res.ok) return jsonResponse({ error: res.error }, 400);
          return jsonResponse({ ok: true, handle: res.handle });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 401);
        }
      }

      // Zero-Custody Payment Alerts Watch (`POST /v1/alerts/watch`, authenticated via Telegram initData HMAC)
      if (request.method === 'POST' && url.pathname === '/v1/alerts/watch') {
        try {
          const token = String(env.TELEGRAM_BOT_TOKEN ?? '').trim();
          const body = await readJsonLimited(request);
          const initData = request.headers.get('x-telegram-init-data') || String(body.initData ?? '');
          const auth = await verifyTelegramInitData(initData, token);
          const rawList = Array.isArray(body.addresses) ? body.addresses : [];
          const entries = [];
          for (const item of rawList.slice(0, 16)) {
            const addrStr = typeof item === 'string' ? item : String(item?.address ?? '');
            Address.parse(addrStr); // validate TON address format
            entries.push({
              address: addrStr.trim(),
              label: typeof item === 'object' && item?.label ? String(item.label) : '',
              lastTonNano: typeof item === 'object' && item?.lastTonNano ? String(item.lastTonNano) : '0',
              lastUsdtMicro:
                typeof item === 'object' && item?.lastUsdtMicro ? String(item.lastUsdtMicro) : '0',
            });
          }
          const res = await doCall(stub, '/alerts/watch', { userId: auth.userId, entries });
          return jsonResponse({ ok: true, watched: res.count ?? entries.length });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 401);
        }
      }

      // Disable Payment Alerts (`DELETE /v1/alerts/watch`, authenticated via Telegram initData HMAC)
      if (request.method === 'DELETE' && url.pathname === '/v1/alerts/watch') {
        try {
          const token = String(env.TELEGRAM_BOT_TOKEN ?? '').trim();
          const initData = request.headers.get('x-telegram-init-data') ?? '';
          const auth = await verifyTelegramInitData(initData, token);
          await doCall(stub, '/alerts/clear', { userId: auth.userId });
          return jsonResponse({ ok: true, watched: 0 });
        } catch (err) {
          return jsonResponse({ error: err instanceof Error ? err.message : String(err) }, 401);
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
          alertsEnabled: Boolean(env.TELEGRAM_BOT_TOKEN),
          watchedAddresses: stats.watchedCount ?? 0,
          registeredHandles: stats.handleCount ?? 0,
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
