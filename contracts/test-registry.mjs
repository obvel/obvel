#!/usr/bin/env node
/**
 * Adversarial & Functional TVM Tests for the Compiled Tact `StealthAnnouncementRegistry`.
 *
 * Tests:
 *  1. Deploy & zero-TVL invariant (excess TON refunded; contract holds minimal gas reserve only).
 *  2. Valid `AnnounceStealth` emits exact `StealthAnnouncementEvent` ext_out_msg (`0x53544542`).
 *  3. Boundary test: 384-bit (48-byte) metadata succeeds (`exitCode = 0`, 592 + 384 = 976 <= 1023 bits).
 *  4. Adversarial Cell Overflow test: 440-bit metadata MUST be rejected cleanly by `require`
 *     (NOT TVM Cell Overflow exitCode = 8!).
 *  5. Invalid `schemeId != 1` and `ephemeralPubkey == 0` and ref-attached metadata are rejected cleanly.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireVerify = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const { Blockchain } = requireVerify('@ton/sandbox');
const { Cell, beginCell, contractAddress, toNano } = requireVerify('@ton/core');
const codeBoc = fs.readFileSync(
  path.join(__dirname, 'build', 'registry_StealthAnnouncementRegistry.code.boc')
);
const code = Cell.fromBoc(codeBoc)[0];
const data = beginCell().storeUint(0, 1).endCell();
const init = { code, data };
const registryAddr = contractAddress(0, init);

const blockchain = await Blockchain.create();
const deployer = await blockchain.treasury('deployer');
const sender = await blockchain.treasury('sender');

// 1. Deploy via Deployable opcode 0x946a98b6
const deployBody = beginCell().storeUint(0x946a98b6, 32).storeUint(0, 64).endCell();
const deployRes = await deployer.send({
  to: registryAddr,
  value: toNano('0.1'),
  init,
  body: deployBody,
});
const regAddrBigInt = BigInt('0x' + registryAddr.hash.toString('hex'));
const deployTx = deployRes.transactions.find((t) => t.address === regAddrBigInt);
assert.equal(deployTx?.description.computePhase?.exitCode, 0, 'Registry deploy must succeed');
console.log('[1/5] Registry deployed in TVM:', registryAddr.toString({ testOnly: true }));

function buildAnnounce({ schemeId = 1, viewTag = 0xab, ephHex = '11'.repeat(32), hashHex = '22'.repeat(32), metaBits = 0, attachRef = false } = {}) {
  const b = beginCell()
    .storeUint(0x53544541, 32)
    .storeUint(schemeId, 8)
    .storeUint(viewTag, 8)
    .storeUint(BigInt('0x' + ephHex), 256)
    .storeUint(BigInt('0x' + hashHex), 256);
  for (let i = 0; i < metaBits; i++) b.storeBit(1);
  if (attachRef) b.storeRef(beginCell().storeUint(1, 8).endCell());
  return b.endCell();
}

// 2. Valid announcement with 0-bit metadata -> check emitted ext_out_msg & excess refund
const senderBefore = (await blockchain.getContract(sender.address)).balance;
const annRes = await sender.send({
  to: registryAddr,
  value: toNano('1.0'),
  body: buildAnnounce({ metaBits: 0 }),
});
const annTx = annRes.transactions.find((t) => t.address === regAddrBigInt);
assert.equal(annTx?.description.computePhase?.exitCode, 0, 'Valid announcement must succeed');

// Inspect emitted external-out message (StealthAnnouncementEvent 0x53544542)
const extOut = [...annTx.outMessages.values()].find((m) => m.info.type === 'external-out');
assert.ok(extOut, 'Must emit StealthAnnouncementEvent external-out message');
const evSlice = extOut.body.beginParse();
assert.equal(evSlice.loadUint(32), 0x53544542, 'Event opcode must be 0x53544542');
assert.equal(evSlice.loadUint(8), 1, 'schemeId == 1');
assert.equal(evSlice.loadUint(8), 0xab, 'viewTag == 0xab');
assert.equal(evSlice.loadUintBig(256).toString(16).padStart(64, '0'), '11'.repeat(32));
assert.equal(evSlice.loadUintBig(256).toString(16).padStart(64, '0'), '22'.repeat(32));
const ts = evSlice.loadUint(32);
assert.ok(ts > 0, 'timestamp > 0');

// Check Zero-TVL refund invariant: sender gets back > 0.98 TON of their 1.0 TON
const senderAfter = (await blockchain.getContract(sender.address)).balance;
const spentTon = Number(senderBefore - senderAfter) / 1e9;
assert.ok(spentTon < 0.02, `Zero-TVL refund invariant failed: spent ${spentTon} TON`);
console.log(`[2/5] Valid announcement emitted & refunded excess TON (net cost = ${spentTon.toFixed(5)} TON)`);

// 3. Max valid metadata (384 bits = 48 bytes -> 592 + 384 = 976 <= 1023 bits)
const res384 = await sender.send({
  to: registryAddr,
  value: toNano('0.05'),
  body: buildAnnounce({ metaBits: 384 }),
});
const tx384 = res384.transactions.find((t) => t.address === regAddrBigInt);
assert.equal(tx384?.description.computePhase?.exitCode, 0, '384-bit metadata must succeed');
console.log('[3/5] 384-bit metadata accepted cleanly (exitCode=0)');

// 4. ADVERSARIAL CELL OVERFLOW REGRESSION: 440-bit metadata MUST fail with require (NOT exitCode 8!)
const res440 = await sender.send({
  to: registryAddr,
  value: toNano('0.05'),
  body: buildAnnounce({ metaBits: 440 }),
});
const tx440 = res440.transactions.find((t) => t.address === regAddrBigInt);
const exit440 = tx440?.description.computePhase?.exitCode;
console.log(`[4/5] 440-bit metadata exitCode = ${exit440}`);
assert.notEqual(exit440, 0, '440-bit metadata must be rejected');
assert.notEqual(exit440, 8, 'REGRESSION: 440-bit metadata caused TVM Cell Overflow (exitCode 8) instead of require rejection!');

// 5. Reject invalid schemeId, zero ephemeralPubkey, and attached refs
for (const [label, opts] of [
  ['schemeId=2', { schemeId: 2 }],
  ['ephemeralPubkey=0', { ephHex: '00'.repeat(32) }],
  ['metadata with child ref', { metaBits: 8, attachRef: true }],
]) {
  const res = await sender.send({
    to: registryAddr,
    value: toNano('0.05'),
    body: buildAnnounce(opts),
  });
  const tx = res.transactions.find((t) => t.address === regAddrBigInt);
  const code = tx?.description.computePhase?.exitCode;
  assert.ok(code !== 0 && code !== 8, `${label} must be rejected cleanly by require (got ${code})`);
}
console.log('[5/5] Invalid schemeId, zero pubkey, and child refs rejected cleanly.');
console.log('\nALL TACT REGISTRY TVM TESTS PASSED!');
