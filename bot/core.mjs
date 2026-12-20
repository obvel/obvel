/**
 * Pure runtime-agnostic Obvel Zero-Custody Telegram Inline Bot logic (`bot/core.mjs`).
 *
 * Shared by BOTH:
 *   - Standalone Node.js polling daemon (`bot/server.mjs`)
 *   - Cloudflare Workers webhook edge bot (`workers/src/index.mjs`)
 */

export const USDT_MASTER_MAINNET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';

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
 * Uses standard Web `crypto.randomUUID()` so it runs identically on Node 22 & Cloudflare Workers.
 */
export async function buildInlineResults({
  query,
  userMetaAddress,
  sdk,
  bloomBytes,
  checkBloomFn,
  fetchLiveScamFn,
  appUrl = 'https://obvel.xyz',
  botUsername = 'obvelxyz_bot',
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

    const checkUrl = /^[A-Za-z0-9_-]{48}$/.test(maybeAddr)
      ? `https://t.me/${botUsername}/app?startapp=chk_${maybeAddr}`
      : `${appUrl}/?tab=check&check=${encodeURIComponent(maybeAddr)}`;

    return [
      {
        type: 'article',
        id: globalThis.crypto.randomUUID(),
        title,
        description: desc,
        input_message_content: { message_text: text, parse_mode: 'Markdown' },
        reply_markup: {
          inline_keyboard: [[{ text: 'Check in Obvel', url: checkUrl }]],
        },
      },
    ];
  }

  // 2. Private invoice generation (`@bot 50`, `@bot 50 logo`, `@bot 2 ton coffee`)
  if (!userMetaAddress) {
    return [
      {
        type: 'article',
        id: globalThis.crypto.randomUUID(),
        title: 'Link your Obvel Private ID first',
        description: `Open @${botUsername} and send /link st:ton:... (public ID only — zero custody)`,
        input_message_content: {
          message_text: `Receive private USDT & TON payments without exposing your main wallet: https://t.me/${botUsername}/app`,
        },
        reply_markup: {
          inline_keyboard: [[{ text: 'Open Obvel', url: `https://t.me/${botUsername}/app` }]],
        },
      },
    ];
  }

  const m = q.match(/^(\d+(?:[.,]\d+)?)(?:\s+(usdt|gram|ton))?(?:\s+(.+))?$/i);
  const amountStr = m ? m[1].replace(',', '.') : '';
  const unitRaw = m?.[2]?.toLowerCase();
  const asset = unitRaw === 'gram' || unitRaw === 'ton' ? 'gram' : 'usdt';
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
      : `${amountStr} GRAM`
    : 'USDT / GRAM';
  const obvelPayUrl = `${appUrl}/?pay=${encodeURIComponent(userMetaAddress)}${
    amountStr ? `&amount=${encodeURIComponent(amountStr)}` : ''
  }&asset=${asset}&net=mainnet`;

  return [
    {
      type: 'article',
      id: globalThis.crypto.randomUUID(),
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
