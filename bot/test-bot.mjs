#!/usr/bin/env node
/**
 * Unit tests for Obvel Zero-Custody Telegram Inline Bot (`bot/server.mjs`).
 * Verifies inline USDT/TON stealth invoice derivation, Tonviewer link extraction,
 * local scam Bloom screening, and unlinked user handling.
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildInlineResults, extractTonAddress } from './server.mjs';
import { ObvelSDK } from '../sdk/typescript/src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const wasm = await import(path.resolve(__dirname, '../verify-ton/wasm-pkg/stealth_wasm.js'));
const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession();

// 1. Inline USDT invoice (`50 logo design`) derives fresh W5 stealth address + exact 50_000_000 micro-USDT
const usdtRes = await buildInlineResults({
  query: '50 logo design',
  userMetaAddress: recipient.metaAddress,
  sdk,
});
assert.equal(usdtRes.length, 1);
assert.match(usdtRes[0].title, /\$50 USDT/);
assert.match(usdtRes[0].title, /logo design/);
const directBtnUrl = usdtRes[0].reply_markup.inline_keyboard[1][0].url;
assert.ok(directBtnUrl.startsWith('ton://transfer/UQ'));
assert.ok(directBtnUrl.includes('amount=50000000'));
console.log('[1/4] Inline USDT invoice derived fresh stealth W5 + exact micro-USDT URI');

// 2. Inline GRAM invoice (`2.5 gram coffee` and legacy `2.5 ton coffee` alias)
const gramRes = await buildInlineResults({
  query: '2.5 gram coffee',
  userMetaAddress: recipient.metaAddress,
  sdk,
});
assert.match(gramRes[0].title, /2\.5 GRAM/);
assert.ok(gramRes[0].reply_markup.inline_keyboard[1][0].url.includes('amount=2500000000'));
const tonAliasRes = await buildInlineResults({
  query: '2.5 ton coffee',
  userMetaAddress: recipient.metaAddress,
  sdk,
});
assert.match(tonAliasRes[0].title, /2\.5 GRAM/);
console.log('[2/4] Inline GRAM invoice (and ton alias) derived fresh stealth W5 + exact nanoGRAM URI');

// 3. Inline scam screening (including Tonviewer URL extraction)
const scamAddr = 'EQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM9c';
const bloom = wasm.build_scam_bloom([scamAddr], 0.001);
assert.equal(extractTonAddress(`https://tonviewer.com/${scamAddr}`), scamAddr);

const scamRes = await buildInlineResults({
  query: `https://tonviewer.com/${scamAddr}`,
  userMetaAddress: recipient.metaAddress,
  sdk,
  bloomBytes: bloom,
  checkBloomFn: wasm.check_scam_bloom,
});
assert.match(scamRes[0].title, /DO NOT SEND/);
console.log('[3/4] Inline Tonviewer link extraction & local scam Bloom alert passed');

// 4. Unlinked user receives clean onboarding prompt
const unlinked = await buildInlineResults({ query: '25', userMetaAddress: null, sdk });
assert.match(unlinked[0].title, /Link your Obvel Private ID/);
console.log('[4/4] Unlinked user onboarding prompt passed');

recipient.dispose();
console.log('\nALL OBVEL INLINE BOT TESTS PASSED!');
