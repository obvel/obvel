#!/usr/bin/env node
/**
 * Registers the Cloudflare Worker URL as the Telegram Bot webhook with a secret token.
 *
 * Usage:
 *   TELEGRAM_BOT_TOKEN=<token> \
 *   TELEGRAM_WEBHOOK_SECRET=<secret> \
 *   WORKER_URL=https://obvel-edge.<your-subdomain>.workers.dev \
 *   npm --prefix workers run set-webhook
 */

const token = process.env.TELEGRAM_BOT_TOKEN?.trim();
const secret = process.env.TELEGRAM_WEBHOOK_SECRET?.trim();
const workerUrl = process.env.WORKER_URL?.trim().replace(/\/+$/, '');

if (!token || !secret || !workerUrl) {
  console.error(
    'Usage: TELEGRAM_BOT_TOKEN=... TELEGRAM_WEBHOOK_SECRET=... WORKER_URL=https://... node scripts/set-webhook.mjs'
  );
  process.exit(1);
}

const webhookUrl = `${workerUrl}/telegram/webhook`;
const res = await fetch(`https://api.telegram.org/bot${token}/setWebhook`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({
    url: webhookUrl,
    secret_token: secret,
    allowed_updates: ['message', 'inline_query'],
  }),
});
const data = await res.json();
if (!data.ok) {
  console.error('setWebhook failed:', data);
  process.exit(1);
}
console.log(`Webhook active -> ${webhookUrl}`);
