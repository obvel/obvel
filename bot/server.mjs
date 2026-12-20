#!/usr/bin/env node
/**
 * Obvel Zero-Custody Telegram Inline Bot (`bot/server.mjs`).
 *
 * Holds ZERO private keys and ZERO custody — stores only each user's PUBLIC `st:ton:` meta-address:
 *   - `/start`            -> Opens Obvel Mini App (`https://obvel.xyz`)
 *   - `/link <st:ton:...>` -> Links your public `st:ton:` ID for inline private invoices
 *   - Inline `@bot 50`    -> Derives a fresh one-time W5 stealth address & sends a `$50 USDT` invoice card in ANY chat
 *   - Inline `@bot 2 ton` -> Same for TON
 *   - Inline `@bot UQ...` -> Instant scam check (local Bloom filter + live TONAPI) in ANY chat
 *
 * Run standalone:
 *   TELEGRAM_BOT_TOKEN=<token-from-BotFather> OBVEL_APP_URL=https://obvel.xyz node bot/server.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { ObvelSDK } from '../sdk/typescript/src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const USDT_MASTER_MAINNET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';

function isValidTonAddress(addr) {
  const s = addr.trim();
  return /^-?\d:[0-9a-fA-F]{64}$/.test(s) || /^[A-Za-z0-9_-]{48}$/.test(s);
}

function shortAddr(addr) {
  return addr.length <= 16 ? addr : `${addr.slice(0, 7)}…${addr.slice(-5)}`;
}

function parseDecimalUnits(raw, decimals) {
  const s = raw.trim().replace(',', '.');
  if (!/^\d+(\.\d+)?$/.test(s)) return null;
  const [whole, frac = ''] = s.split('.');
  const padded = frac.slice(0, decimals).padEnd(decimals, '0');
  const val = BigInt(whole) * 10n ** BigInt(decimals) + BigInt(padded || '0');
  return val > 0n ? val : null;
}

export function extractTonAddress(raw) {
  const s = raw.trim();
  if (isValidTonAddress(s)) return s;
  if (s.startsWith('ton://transfer/')) {
    const candidate = s.slice('ton://transfer/'.length).split('?')[0].trim();
    if (isValidTonAddress(candidate)) return candidate;
  }
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      for (const seg of u.pathname.split('/').filter(Boolean)) {
        if (isValidTonAddress(seg)) return seg;
      }
    } catch {
      // ignore
    }
  }
  return null;
}

/**
 * Pure inline query handler returning Telegram `InlineQueryResultArticle[]`.
 * Testable offline without hitting Telegram Bot API.
 */
export async function buildInlineResults({
  query,
  userMetaAddress,
  sdk,
  bloomBytes,
  checkBloomFn,
  fetchLiveScamFn,
  appUrl = 'https://obvel.xyz',
}) {
  const q = (query ?? '').trim();

  // 1. Address / explorer link scam check (`@bot UQ...` or `@bot https://tonviewer.com/UQ...`)
  const maybeAddr = extractTonAddress(q);
  if (maybeAddr) {
    let isScam = Boolean(bloomBytes && checkBloomFn && checkBloomFn(bloomBytes, maybeAddr));
    let statusLabel = 'Checked locally on Obvel';
    if (!isScam && fetchLiveScamFn) {
      const live = await fetchLiveScamFn(maybeAddr);
      if (live?.isScam) isScam = true;
      if (live?.name) statusLabel = live.name;
    }

    const title = isScam
      ? `DO NOT SEND — Flagged scam (${shortAddr(maybeAddr)})`
      : `Looks safe · ${shortAddr(maybeAddr)}`;
    const desc = isScam
      ? 'Matched known TON scam/drainer database. Sending may freeze custodial wallets.'
      : `No scam flags found (${statusLabel}). Tap to share verdict.`;
    const text = isScam
      ? `⚠️ *Do not send* to \`${maybeAddr}\`\nFlagged as a known TON scam/drainer address.\nChecked via Obvel`
      : `✅ *Looks safe:* \`${shortAddr(maybeAddr)}\`\nNo scam flags found on TON.`;

    return [
      {
        type: 'article',
        id: crypto.randomUUID(),
        title,
        description: desc,
        input_message_content: { message_text: text, parse_mode: 'Markdown' },
        reply_markup: {
          inline_keyboard: [[{ text: 'Check in Obvel', url: `${appUrl}/?tab=check&check=${encodeURIComponent(maybeAddr)}` }]],
        },
      },
    ];
  }

  // 2. Private invoice generation (`@bot 50`, `@bot 50 logo`, `@bot 2 ton coffee`)
  if (!userMetaAddress) {
    return [
      {
        type: 'article',
        id: crypto.randomUUID(),
        title: 'Link your Obvel Private ID first',
        description: 'Open @obvel_bot and send /link st:ton:... (public ID only — zero custody)',
        input_message_content: {
          message_text: `Receive private USDT & TON payments without exposing your main wallet: ${appUrl}`,
        },
        reply_markup: {
          inline_keyboard: [[{ text: 'Open Obvel', url: appUrl }]],
        },
      },
    ];
  }

  const m = q.match(/^(\d+(?:[.,]\d+)?)(?:\s+(usdt|ton))?(?:\s+(.+))?$/i);
  const amountStr = m ? m[1].replace(',', '.') : '';
  const asset = m && m[2]?.toLowerCase() === 'ton' ? 'ton' : 'usdt';
  const note = m && m[3] ? m[3].trim().slice(0, 48) : '';

  const pay = sdk.deriveStealthPayment(userMetaAddress, 'mainnet');
  const params = new URLSearchParams();
  if (amountStr) {
    if (asset === 'usdt') {
      const micro = parseDecimalUnits(amountStr, 6);
      if (micro) {
        params.set('jetton', USDT_MASTER_MAINNET);
        params.set('amount', micro.toString());
      }
    } else {
      const nano = parseDecimalUnits(amountStr, 9);
      if (nano) params.set('amount', nano.toString());
    }
  }
  if (note) params.set('text', note);

  const qStr = params.toString();
  const transferUri = `ton://transfer/${pay.non_bounceable}${qStr ? `?${qStr}` : ''}`;
  const amountLabel = amountStr
    ? asset === 'usdt'
      ? `$${amountStr} USDT`
      : `${amountStr} TON`
    : 'USDT / TON';
  const obvelPayUrl = `${appUrl}/?pay=${encodeURIComponent(userMetaAddress)}${
    amountStr ? `&amount=${encodeURIComponent(amountStr)}` : ''
  }&asset=${asset}&net=mainnet`;

  return [
    {
      type: 'article',
      id: crypto.randomUUID(),
      title: `Request ${amountLabel} privately${note ? ` — ${note}` : ''}`,
      description: `Fresh one-time W5 address ${shortAddr(pay.non_bounceable)}`,
      input_message_content: {
        message_text:
          `*Private payment request — ${amountLabel}*` +
          `${note ? `\nNote: ${note}` : ''}` +
          `\n\nOne-time TON address:\n\`${pay.non_bounceable}\``,
        parse_mode: 'Markdown',
      },
      reply_markup: {
        inline_keyboard: [
          [{ text: `Pay ${amountLabel}`, url: obvelPayUrl }],
          [{ text: 'Direct wallet link', url: transferUri }],
        ],
      },
    },
  ];
}

// Standalone long-polling Telegram Bot daemon
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) {
    console.error('Set TELEGRAM_BOT_TOKEN (from @BotFather) to start the Obvel Telegram bot.');
    process.exit(1);
  }
  const appUrl = (process.env.OBVEL_APP_URL ?? 'https://obvel.xyz').replace(/\/+$/, '');
  const dataFile = process.env.OBVEL_BOT_USERS_FILE ?? path.join(__dirname, 'users.json');

  const sdk = await ObvelSDK.loadNode();
  const wasm = await import(path.resolve(__dirname, '../verify-ton/wasm-pkg/stealth_wasm.js'));
  const bloomPath = path.resolve(__dirname, '../miniapp/public/shield.tsbf');
  const bloomBytes = fs.existsSync(bloomPath) ? new Uint8Array(fs.readFileSync(bloomPath)) : null;

  const users = fs.existsSync(dataFile) ? JSON.parse(fs.readFileSync(dataFile, 'utf8')) : {};
  const saveUsers = () => fs.writeFileSync(dataFile, JSON.stringify(users, null, 2));

  const tgApi = async (method, payload) => {
    const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    return res.json();
  };

  const fetchLiveScamFn = async (addr) => {
    try {
      const r = await fetch(`https://tonapi.io/v2/accounts/${encodeURIComponent(addr)}`);
      if (!r.ok) return null;
      const d = await r.json();
      return { isScam: Boolean(d.is_scam), name: d.name };
    } catch {
      return null;
    }
  };

  console.log(`Obvel Inline Bot started (app: ${appUrl})`);
  let offset = 0;
  while (true) {
    try {
      const upd = await tgApi('getUpdates', { offset, timeout: 25 });
      for (const item of upd.result ?? []) {
        offset = item.update_id + 1;

        if (item.message?.text) {
          const chatId = item.message.chat.id;
          const userId = String(item.message.from?.id ?? '');
          const text = item.message.text.trim();

          if (text.startsWith('/link ')) {
            const meta = text.slice(6).trim();
            try {
              sdk.deriveStealthPayment(meta, 'mainnet');
              users[userId] = meta;
              saveUsers();
              await tgApi('sendMessage', {
                chat_id: chatId,
                text: '✅ Public Private ID linked.\nNow type `@your_bot 50` in any chat to send a fresh one-time stealth invoice.',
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
                '• Type `@your_bot <TON address>` in any chat for instant scam checks',
              parse_mode: 'Markdown',
              reply_markup: {
                inline_keyboard: [[{ text: 'Open Obvel', web_app: { url: appUrl } }]],
              },
            });
          }
        }

        if (item.inline_query) {
          const iq = item.inline_query;
          const results = await buildInlineResults({
            query: iq.query,
            userMetaAddress: users[String(iq.from.id)],
            sdk,
            bloomBytes,
            checkBloomFn: wasm.check_scam_bloom,
            fetchLiveScamFn,
            appUrl,
          });
          await tgApi('answerInlineQuery', {
            inline_query_id: iq.id,
            results,
            cache_time: 0,
            is_personal: true,
          });
        }
      }
    } catch {
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
}
