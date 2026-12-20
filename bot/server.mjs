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
import { fileURLToPath } from 'node:url';
import { ObvelSDK } from '../sdk/typescript/src/index.mjs';
import { buildInlineResults, extractTonAddress } from './core.mjs';

export { buildInlineResults, extractTonAddress };

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Standalone long-polling Telegram Bot daemon
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const token = process.env.TELEGRAM_BOT_TOKEN;
  if (!token) {
    console.error('Set TELEGRAM_BOT_TOKEN (from @BotFather) to start the Obvel Telegram bot.');
    process.exit(1);
  }
  const appUrl = (process.env.OBVEL_APP_URL ?? 'https://obvel.xyz').replace(/\/+$/, '');
  const botUsername = (process.env.TELEGRAM_BOT_USERNAME ?? 'obvelxyz_bot').replace(/^@/, '');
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
            botUsername,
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
