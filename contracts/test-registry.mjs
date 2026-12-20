#!/usr/bin/env node
/**
 * Adversarial & Functional TVM Tests + Gas Benchmark for BOTH:
 *   - Tolk 1.5 `StealthAnnouncementRegistry` (`contracts/build/registry_tolk.code.boc`)
 *   - Tact `StealthAnnouncementRegistry` (`contracts/build/registry_StealthAnnouncementRegistry.code.boc`)
 *
 * Verifies identical wire format, zero-TVL refund invariant, 384-bit / 0-ref overflow guard,
 * and measures exact BoC size + TVM gas usage side-by-side.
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

function buildAnnounce({
  schemeId = 1,
  viewTag = 0xab,
  ephHex = '11'.repeat(32),
  hashHex = '22'.repeat(32),
  metaBits = 0,
  attachRef = false,
} = {}) {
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

async function runSuite({ name, bocFile, initialData, deployBody }) {
  const codeBoc = fs.readFileSync(path.join(__dirname, 'build', bocFile));
  const code = Cell.fromBoc(codeBoc)[0];
  const init = { code, data: initialData };
  const registryAddr = contractAddress(0, init);

  const blockchain = await Blockchain.create();
  const deployer = await blockchain.treasury('deployer');
  const sender = await blockchain.treasury('sender');

  // 1. Deploy
  const deployRes = await deployer.send({
    to: registryAddr,
    value: toNano('0.1'),
    init,
    body: deployBody,
  });
  const regAddrBigInt = BigInt('0x' + registryAddr.hash.toString('hex'));
  const deployTx = deployRes.transactions.find((t) => t.address === regAddrBigInt);
  assert.equal(deployTx?.description.computePhase?.exitCode, 0, `${name}: deploy must succeed`);

  // 2. Valid announcement -> check emitted ext_out_msg, gas used, & excess TON refund
  const senderBefore = (await blockchain.getContract(sender.address)).balance;
  const annRes = await sender.send({
    to: registryAddr,
    value: toNano('1.0'),
    body: buildAnnounce({ metaBits: 0 }),
  });
  const annTx = annRes.transactions.find((t) => t.address === regAddrBigInt);
  assert.equal(annTx?.description.computePhase?.exitCode, 0, `${name}: valid announcement must succeed`);

  const extOut = [...annTx.outMessages.values()].find((m) => m.info.type === 'external-out');
  assert.ok(extOut, `${name}: must emit StealthAnnouncementEvent external-out message`);
  const evSlice = extOut.body.beginParse();
  assert.equal(evSlice.loadUint(32), 0x53544542, `${name}: event opcode must be 0x53544542`);
  assert.equal(evSlice.loadUint(8), 1, `${name}: schemeId == 1`);
  assert.equal(evSlice.loadUint(8), 0xab, `${name}: viewTag == 0xab`);
  assert.equal(evSlice.loadUintBig(256).toString(16).padStart(64, '0'), '11'.repeat(32));
  assert.equal(evSlice.loadUintBig(256).toString(16).padStart(64, '0'), '22'.repeat(32));
  assert.ok(evSlice.loadUint(32) > 0, `${name}: timestamp > 0`);

  const gasUsed = Number(annTx.description.computePhase?.gasUsed ?? 0n);
  const senderAfter = (await blockchain.getContract(sender.address)).balance;
  const spentTon = Number(senderBefore - senderAfter) / 1e9;
  assert.ok(spentTon < 0.02, `${name}: zero-TVL refund invariant failed (spent ${spentTon} TON)`);

  // Check getter `getTotalAnnouncements()`
  const getRes = await blockchain.runGetMethod(registryAddr, 'getTotalAnnouncements');
  assert.equal(getRes.exitCode, 0, `${name}: getter exitCode == 0`);
  assert.equal(getRes.stackReader.readBigNumber(), 1n, `${name}: totalAnnouncements == 1`);

  // 3. Max valid metadata (384 bits = 48 bytes -> 592 + 384 = 976 <= 1023 bits)
  const res384 = await sender.send({
    to: registryAddr,
    value: toNano('0.05'),
    body: buildAnnounce({ metaBits: 384 }),
  });
  const tx384 = res384.transactions.find((t) => t.address === regAddrBigInt);
  assert.equal(tx384?.description.computePhase?.exitCode, 0, `${name}: 384-bit metadata must succeed`);

  // 4. Adversarial Cell Overflow regression: 440-bit metadata MUST NOT hit exitCode 8
  const res440 = await sender.send({
    to: registryAddr,
    value: toNano('0.05'),
    body: buildAnnounce({ metaBits: 440 }),
  });
  const tx440 = res440.transactions.find((t) => t.address === regAddrBigInt);
  const exit440 = tx440?.description.computePhase?.exitCode;
  assert.notEqual(exit440, 0, `${name}: 440-bit metadata must be rejected`);
  assert.notEqual(exit440, 8, `${name}: REGRESSION — 440-bit metadata caused TVM Cell Overflow (exitCode 8)!`);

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
    assert.ok(code !== 0 && code !== 8, `${name}: ${label} must be rejected cleanly (got ${code})`);
  }

  return { name, bocBytes: codeBoc.length, gasUsed, spentTon };
}

const tolkStats = await runSuite({
  name: 'Tolk 1.5',
  bocFile: 'registry_tolk.code.boc',
  initialData: beginCell().storeUint(0, 64).endCell(),
  deployBody: beginCell().endCell(),
});

const tactStats = await runSuite({
  name: 'Tact',
  bocFile: 'registry_StealthAnnouncementRegistry.code.boc',
  initialData: beginCell().storeUint(0, 1).endCell(),
  deployBody: beginCell().storeUint(0x946a98b6, 32).storeUint(0, 64).endCell(),
});

console.log('StealthAnnouncementRegistry TVM Comparison (Tolk 1.5 vs Tact):');
for (const s of [tolkStats, tactStats]) {
  console.log(
    `  ${s.name.padEnd(9)} | BoC: ${String(s.bocBytes).padStart(3)} B | Compute Gas: ${String(s.gasUsed).padStart(5)} | Net Cost: ${s.spentTon.toFixed(5)} TON`
  );
}
const bocSavings = (((tactStats.bocBytes - tolkStats.bocBytes) / tactStats.bocBytes) * 100).toFixed(1);
const gasSavings = (((tactStats.gasUsed - tolkStats.gasUsed) / tactStats.gasUsed) * 100).toFixed(1);
console.log(`  Savings   | BoC: -${bocSavings}% | Compute Gas: -${gasSavings}%`);
console.log('\nALL TOLK + TACT REGISTRY TVM TESTS PASSED!');
