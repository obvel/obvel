#!/usr/bin/env node
/**
 * Unit & HTTP Integration Tests for Obvel Zero-Custody Mode A + Mode B Compact Indexer.
 * Verifies:
 *  1. Mode A TEP-74 `transfer_notification` (`0x7362d09c` -> `0x53544549`) extraction.
 *  2. Mode A native TON body (`0x53544549` + UTF-8 note) extraction.
 *  3. Mode B Registry `StealthAnnouncementEvent` (`0x53544542`) extraction.
 *  4. Deduplication, ascending `lt` ordering, and incremental `since_lt` pagination.
 *  5. Bit-exact 65-byte compact record scanning with `@obvel/sdk` (`ObvelSession.scanCompact`).
 *  6. Live HTTP endpoints (`/health`, `/v1/announcements` JSON & binary, invalid `POST /v1/ingest/tx`).
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  AnnouncementStore,
  MODE_A_INLINE_OPCODE,
  MODE_B_EVENT_OPCODE,
  TEP74_NOTIFY_OPCODE,
  createIndexerServer,
  extractStealthFromTx,
} from './server.mjs';
import { ObvelSDK, encodeInlineStealthPayload } from '../sdk/typescript/src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireTon = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const { Address, beginCell } = requireTon('@ton/core');

const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession();

const payA1 = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
const payA2 = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
const payB1 = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');

// 1. Mode A via TEP-74 transfer_notification (0x7362d09c -> ref(0x53544549))
const inlineA1 = encodeInlineStealthPayload(payA1.ephemeral_pubkey_hex, payA1.view_tag);
const notifyBody = beginCell()
  .storeUint(TEP74_NOTIFY_OPCODE, 32)
  .storeUint(0, 64)
  .storeCoins(50_000_000n) // 50 USDT
  .storeAddress(Address.parse(payA1.raw_address))
  .storeBit(true)
  .storeRef(beginCell().storeBuffer(Buffer.from(inlineA1)).endCell())
  .endCell();

const txA1 = {
  hash: 'aa'.repeat(32),
  lt: '1001',
  utime: 1700000100,
  in_msg: {
    destination: { address: payA1.raw_address },
    raw_body: notifyBody.toBoc().toString('hex'),
  },
  out_msgs: [],
};

// 2. Mode A via native TON transfer body (0x53544549 + UTF-8 note)
const tonBody = beginCell()
  .storeUint(MODE_A_INLINE_OPCODE, 32)
  .storeUint(1, 8)
  .storeUint(payA2.view_tag, 8)
  .storeUint(BigInt('0x' + payA2.ephemeral_pubkey_hex), 256)
  .storeBuffer(Buffer.from('coffee', 'utf8'))
  .endCell();

const txA2 = {
  hash: 'bb'.repeat(32),
  lt: '1002',
  utime: 1700000200,
  in_msg: {
    destination: { address: payA2.raw_address },
    raw_body: tonBody.toBoc().toString('hex'),
  },
  out_msgs: [],
};

// 3. Mode B via Registry external-out StealthAnnouncementEvent (0x53544542)
const regEventBody = beginCell()
  .storeUint(MODE_B_EVENT_OPCODE, 32)
  .storeUint(1, 8)
  .storeUint(payB1.view_tag, 8)
  .storeUint(BigInt('0x' + payB1.ephemeral_pubkey_hex), 256)
  .storeUint(BigInt('0x' + payB1.raw_address.split(':')[1]), 256)
  .storeUint(1700000300, 32)
  .storeBuffer(Buffer.from('invoice-3', 'utf8'))
  .endCell();

const txB1 = {
  hash: 'cc'.repeat(32),
  lt: '1003',
  utime: 1700000300,
  in_msg: {},
  out_msgs: [{ msg_type: 'ext_out_msg', raw_body: regEventBody.toBoc().toString('hex') }],
};

const store = new AnnouncementStore();
for (const tx of [txB1, txA1, txA2, txA1]) {
  // Deliberately out-of-order + duplicate txA1
  for (const rec of extractStealthFromTx(tx)) {
    store.add('mainnet', rec);
  }
}

assert.equal(store.counts().mainnet, 3, 'Must deduplicate and store all 3 announcements');
console.log('[1/4] Extracted Mode A (TEP-74 + TON) and Mode B (Registry) events cleanly & deduplicated');

// 4. Test incremental since_lt cursor + exact WASM scan compatibility
const full = store.query('mainnet', { sinceLt: '0' });
assert.equal(full.count, 3);
assert.equal(full.latestLt, '1003');
assert.equal(full.events[1].note, 'coffee');
assert.equal(full.events[2].note, 'invoice-3');

const matches = recipient.scanCompact(new Uint8Array(full.packed), 'mainnet');
assert.equal(matches.length, 3, 'WASM scanner must match all 3 indexed announcements');
assert.equal(matches[0].non_bounceable, payA1.non_bounceable);
assert.equal(matches[1].non_bounceable, payA2.non_bounceable);
assert.equal(matches[2].non_bounceable, payB1.non_bounceable);
console.log('[2/4] All 3 compact 65B indexed records matched bit-for-bit in WASM ObvelSession');

const incremental = store.query('mainnet', { sinceLt: '1001' });
assert.equal(incremental.count, 2, 'since_lt=1001 must return only lt 1002 & 1003');
assert.equal(incremental.events[0].lt, '1002');
assert.equal(incremental.events[1].lt, '1003');
console.log('[3/4] Incremental since_lt cursor pagination verified');

// 5. HTTP Server end-to-end check
const server = createIndexerServer({ store });
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

try {
  const health = await (await fetch(`${base}/health`)).json();
  assert.equal(health.ok, true);
  assert.equal(health.counts.mainnet, 3);

  const jsonRes = await (await fetch(`${base}/v1/announcements?net=mainnet&since_lt=1002`)).json();
  assert.equal(jsonRes.count, 1);
  assert.equal(jsonRes.latestLt, '1003');
  assert.equal(Buffer.from(jsonRes.packedBase64, 'base64').length, 65);

  const binRes = await fetch(`${base}/v1/announcements?net=mainnet&since_lt=0&format=bin`);
  assert.equal(binRes.headers.get('x-obvel-count'), '3');
  assert.equal(binRes.headers.get('x-obvel-latest-lt'), '1003');
  const binBuf = new Uint8Array(await binRes.arrayBuffer());
  assert.equal(binBuf.length, 195);

  const badIngest = await fetch(`${base}/v1/ingest/tx`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ net: 'mainnet', txHash: 'not-a-valid-hash' }),
  });
  assert.equal(badIngest.status, 400);
  console.log('[4/4] HTTP API (/health, JSON, binary 65B stream, invalid ingest guard) passed');
} finally {
  server.close();
  recipient.dispose();
}

console.log('\nALL OBVEL INDEXER TESTS PASSED!');
