#!/usr/bin/env node
/**
 * Real Live TON Testnet 7-Step Two-Client Lifecycle Runner for Obvel v0.1.0-alpha.
 *
 * Strictly uses LIVE TON Testnet (NEVER Mainnet, NEVER sandbox).
 * Executes ALL 7 steps between two independent clients (Client A: Recipient, Client B: Sender):
 *   0. Deploys compiled Tact `StealthAnnouncementRegistry` (`contracts/build/registry_StealthAnnouncementRegistry.code.boc`)
 *      to live TON Testnet (or reuses existing deployed registry).
 *   1. Client A (Recipient) generates Stealth Keypair + `st:ton:...` meta-address + 2-of-3 Shamir shares.
 *   2. Client B (Sender) derives one-time Testnet `WalletContractV5R1` stealth address (`0Q...`).
 *   3. Client B (Sender) sends real Testnet TON (0.15 TON) to the stealth address AND publishes an on-chain
 *      `AnnounceStealth` (`0x53544541`) message to the live Testnet `StealthAnnouncementRegistry`.
 *   4. Client A (Recipient) queries the LIVE Testnet `StealthAnnouncementRegistry` transactions on `testnet.tonapi.io`,
 *      parses `StealthAnnouncementEvent` (`0x53544542`) external-out messages, and discovers the payment watch-only.
 *   5. Client A confirms live Testnet balance on the discovered stealth address.
 *   6. Client A performs a COMPLETE CLIENT RESET (wipes memory), restores keys from 2-of-3 Shamir shares
 *      (Share 1 + Share 3), and re-discovers the payment from the live Testnet registry.
 *   7. Client A signs a real `WalletContractV5R1` deploy+spend in Rust/WASM (`CHKSIGNU` raw-scalar Ed25519)
 *      and broadcasts it to live TON Testnet, recording all confirmed public transaction hashes.
 *
 * Usage:
 *   node scripts/testnet-full-lifecycle.mjs
 *
 * If the temporary Testnet deployer/sender wallet has < 0.40 Testnet TON, this script prints
 * the exact Testnet address to fund via @testgiver_ton_bot and exits cleanly with code 2.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const requireVerify = createRequire(path.join(rootDir, 'verify-ton', 'package.json'));
const { Address, Cell, SendMode, beginCell, contractAddress, external, internal, storeMessage, toNano } =
  requireVerify('@ton/core');
const { WalletContractV5R1 } = requireVerify('@ton/ton');
const { keyPairFromSeed } = requireVerify('@ton/crypto');
const wasm = await import(path.join(rootDir, 'verify-ton', 'wasm-pkg', 'stealth_wasm.js'));

const TONAPI = 'https://testnet.tonapi.io';
const FUNDER_STATE_FILE = '/tmp/obvel-testnet-funder-v1.json';

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function fetchJson(url, opts = {}) {
  for (let attempt = 0; attempt < 6; attempt++) {
    const res = await fetch(url, opts);
    const text = await res.text();
    if (res.status === 429 || res.status >= 502) {
      await sleep(2000 * (attempt + 1));
      continue;
    }
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { ok: res.ok, status: res.status, json, text };
  }
  return { ok: false, status: 429, json: {}, text: 'rate limited after retries' };
}

async function getAccount(addrStr) {
  const r = await fetchJson(`${TONAPI}/v2/accounts/${encodeURIComponent(addrStr)}`);
  if (!r.ok) return { balance: 0n, status: 'nonexist' };
  return { balance: BigInt(r.json.balance ?? 0), status: r.json.status ?? 'nonexist' };
}

async function getSeqno(addrStr) {
  const r = await fetchJson(`${TONAPI}/v2/wallet/${encodeURIComponent(addrStr)}/seqno`);
  return r.ok ? Number(r.json.seqno ?? 0) : 0;
}

async function broadcastExternal(wallet, seqno, secretKey, messages, needsInit) {
  const body = wallet.createTransfer({
    seqno,
    secretKey,
    sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
    messages,
  });
  const ext = external({ to: wallet.address, init: needsInit ? wallet.init : undefined, body });
  const boc = beginCell().store(storeMessage(ext)).endCell().toBoc().toString('base64');
  const res = await fetchJson(`${TONAPI}/v2/blockchain/message`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ boc }),
  });
  if (!res.ok) {
    throw new Error(`Broadcast failed (${res.status}): ${res.text}`);
  }
}

async function waitForSeqnoAdvance(addrStr, prevSeqno, timeoutSec = 90) {
  const deadline = Date.now() + timeoutSec * 1000;
  while (Date.now() < deadline) {
    await sleep(4000);
    const acc = await getAccount(addrStr);
    if (acc.status === 'active') {
      const cur = await getSeqno(addrStr);
      if (cur > prevSeqno) return cur;
    }
  }
  throw new Error(`Timed out waiting for seqno > ${prevSeqno} on ${addrStr}`);
}

async function getLatestTx(addrRaw, filterFn, timeoutSec = 90) {
  const deadline = Date.now() + timeoutSec * 1000;
  while (Date.now() < deadline) {
    const r = await fetchJson(
      `${TONAPI}/v2/blockchain/accounts/${encodeURIComponent(addrRaw)}/transactions?limit=15`
    );
    if (r.ok && Array.isArray(r.json.transactions)) {
      const hit = r.json.transactions.find(filterFn);
      if (hit) return hit;
    }
    await sleep(4000);
  }
  throw new Error(`Timed out waiting for matching transaction on ${addrRaw}`);
}

// Load or create temporary Testnet funder/sender wallet (stored in /tmp, NEVER in repo)
let funderSeedHex = process.env.TESTNET_FUNDER_SEED_HEX;
if (!funderSeedHex) {
  if (fs.existsSync(FUNDER_STATE_FILE)) {
    funderSeedHex = JSON.parse(fs.readFileSync(FUNDER_STATE_FILE, 'utf8')).seedHex;
  } else {
    funderSeedHex = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(FUNDER_STATE_FILE, JSON.stringify({ seedHex: funderSeedHex }, null, 2), { mode: 0o600 });
  }
}

const funderKey = keyPairFromSeed(Buffer.from(funderSeedHex, 'hex'));
const funderWallet = WalletContractV5R1.create({
  workchain: 0,
  publicKey: funderKey.publicKey,
  walletId: { networkGlobalId: -3 },
});
const funderAddrStr = funderWallet.address.toString({ bounceable: false, testOnly: true });
const funderAcc = await getAccount(funderAddrStr);

// Load compiled Tact StealthAnnouncementRegistry bytecode
const regCode = Cell.fromBoc(
  fs.readFileSync(path.join(rootDir, 'contracts', 'build', 'registry_StealthAnnouncementRegistry.code.boc'))
)[0];
const regInit = { code: regCode, data: beginCell().storeUint(0, 1).endCell() };
const registryAddr = contractAddress(0, regInit);
const registryAddrStr = registryAddr.toString({ bounceable: true, testOnly: true });
const registryAcc = await getAccount(registryAddrStr);

console.log('=== Obvel Real Live TON Testnet 7-Step Lifecycle ===');
console.log('Testnet Sender/Deployer W5 :', funderAddrStr);
console.log('Sender Balance             :', `${(Number(funderAcc.balance) / 1e9).toFixed(4)} TON (status=${funderAcc.status})`);
console.log('Compiled Registry Address  :', registryAddrStr, `(status=${registryAcc.status})`);

const minRequired = toNano('0.40');
if (funderAcc.balance < minRequired) {
  console.log('\n[FUNDING REQUIRED]');
  console.log(`Please send >= 0.50 Testnet TON (e.g. via @testgiver_ton_bot) to:`);
  console.log(`  ${funderAddrStr}`);
  console.log('\nThen re-run: node scripts/testnet-full-lifecycle.mjs');
  process.exit(2);
}

const proof = {
  network: 'TON Testnet',
  timestamp: new Date().toISOString(),
  registryAddress: registryAddrStr,
  registryRaw: registryAddr.toRawString(),
  senderAddress: funderAddrStr,
  steps: {},
};

let funderSeqno = funderAcc.status === 'active' ? await getSeqno(funderAddrStr) : 0;
let funderNeedsInit = funderAcc.status !== 'active';

// Step 0: Deploy compiled Tact StealthAnnouncementRegistry on Testnet if not yet active
if (registryAcc.status !== 'active') {
  console.log('\n[Step 0] Deploying compiled Tact StealthAnnouncementRegistry to live TON Testnet...');
  const deployBody = beginCell().storeUint(0x946a98b6, 32).storeUint(0, 64).endCell();
  await broadcastExternal(
    funderWallet,
    funderSeqno,
    funderKey.secretKey,
    [internal({ to: registryAddr, value: toNano('0.08'), init: regInit, body: deployBody, bounce: false })],
    funderNeedsInit
  );
  funderSeqno = await waitForSeqnoAdvance(funderAddrStr, funderSeqno);
  funderNeedsInit = false;
  const regDeployTx = await getLatestTx(registryAddr.toRawString(), (t) => t.success);
  proof.steps.registryDeploy = {
    txHash: regDeployTx.hash,
    explorer: `https://testnet.tonviewer.com/transaction/${regDeployTx.hash}`,
  };
  console.log('  Deployed! Tx:', proof.steps.registryDeploy.explorer);
} else {
  console.log('\n[Step 0] Registry already active on Testnet:', registryAddrStr);
  const existingTx = await getLatestTx(registryAddr.toRawString(), (t) => t.success);
  proof.steps.registryDeploy = {
    txHash: existingTx.hash,
    explorer: `https://testnet.tonviewer.com/transaction/${existingTx.hash}`,
    note: 'Previously deployed active contract',
  };
}

// Step 1: Client A (Recipient) generates meta-address & 2-of-3 Shamir shares
console.log('\n[Step 1] Client A (Recipient) generates meta-address & 2-of-3 Shamir backup...');
const clientAInitial = wasm.generate_keypair();
const shamirShares = wasm.split_recovery_shares(clientAInitial.spend_scalar_hex, clientAInitial.view_scalar_hex);
const recipientMetaAddress = clientAInitial.meta_address;
proof.steps.recipientMetaAddress = recipientMetaAddress;
console.log('  Meta-Address:', recipientMetaAddress);

// Step 2 & 3: Client B (Sender) derives one-time stealth W5, funds it (0.15 TON), and publishes AnnounceStealth
console.log('\n[Step 2-3] Client B (Sender) derives stealth W5, transfers 0.15 TON & publishes AnnounceStealth...');
const payment = wasm.create_stealth_payment(recipientMetaAddress, true);
const stealthAddr = Address.parse(payment.non_bounceable);
const stealthHashHex = payment.raw_address.split(':')[1];
const announceBody = beginCell()
  .storeUint(0x53544541, 32) // AnnounceStealth
  .storeUint(1, 8) // schemeId = 1
  .storeUint(payment.view_tag, 8)
  .storeUint(BigInt('0x' + payment.ephemeral_pubkey_hex), 256)
  .storeUint(BigInt('0x' + stealthHashHex), 256)
  .endCell();

await broadcastExternal(
  funderWallet,
  funderSeqno,
  funderKey.secretKey,
  [
    internal({ to: stealthAddr, value: toNano('0.15'), bounce: false, body: 'Obvel Testnet Stealth Payment' }),
    internal({ to: registryAddr, value: toNano('0.06'), bounce: true, body: announceBody }),
  ],
  funderNeedsInit
);
funderSeqno = await waitForSeqnoAdvance(funderAddrStr, funderSeqno);
funderNeedsInit = false;

const stealthFundTx = await getLatestTx(payment.raw_address, (t) => t.success && t.in_msg?.value);
const announceTx = await getLatestTx(
  registryAddr.toRawString(),
  (t) =>
    t.success &&
    Array.isArray(t.out_msgs) &&
    t.out_msgs.some((m) => m.msg_type === 'ext_out_msg' && m.raw_body)
);
proof.steps.senderPayment = {
  stealthAddress: payment.non_bounceable,
  stealthRaw: payment.raw_address,
  paymentTxHash: stealthFundTx.hash,
  paymentExplorer: `https://testnet.tonviewer.com/transaction/${stealthFundTx.hash}`,
  announcementTxHash: announceTx.hash,
  announcementExplorer: `https://testnet.tonviewer.com/transaction/${announceTx.hash}`,
};
console.log('  Payment Tx     :', proof.steps.senderPayment.paymentExplorer);
console.log('  Announcement Tx:', proof.steps.senderPayment.announcementExplorer);

// Step 4 & 5: Client A discovers payment by querying ACTUAL live Testnet registry ext_out_msgs
async function discoverFromLiveRegistry(metaAddr, viewScalarHex) {
  const r = await fetchJson(
    `${TONAPI}/v2/blockchain/accounts/${encodeURIComponent(registryAddr.toRawString())}/transactions?limit=25`
  );
  assert.ok(r.ok, 'Failed to query live Testnet registry transactions');
  const announcements = [];
  for (const tx of r.json.transactions ?? []) {
    for (const m of tx.out_msgs ?? []) {
      if (m.msg_type !== 'ext_out_msg' || !m.raw_body) continue;
      try {
        const sc = Cell.fromHex(m.raw_body).beginParse();
        if (sc.remainingBits < 592) continue;
        const op = sc.loadUint(32);
        if (op !== 0x53544542) continue;
        const schemeId = sc.loadUint(8);
        if (schemeId !== 1) continue;
        const viewTag = sc.loadUint(8);
        const ephHex = sc.loadUintBig(256).toString(16).padStart(64, '0');
        const hashHex = sc.loadUintBig(256).toString(16).padStart(64, '0');
        announcements.push({
          ephemeral_pubkey_hex: ephHex,
          view_tag: viewTag,
          stealth_address_hash_hex: hashHex,
          txHash: tx.hash,
        });
      } catch {
        // skip non-matching ext_out_msg
      }
    }
  }
  const matches = wasm.scan_announcements_batch(metaAddr, viewScalarHex, announcements, true);
  return { totalParsedFromChain: announcements.length, matches, announcements };
}

console.log('\n[Step 4-5] Client A queries LIVE Testnet StealthAnnouncementRegistry (watch-only)...');
const scan1 = await discoverFromLiveRegistry(clientAInitial.meta_address, clientAInitial.view_scalar_hex);
assert.ok(scan1.matches.length >= 1, 'Recipient MUST discover payment from live Testnet registry');
const found1 = scan1.matches.find((m) => m.non_bounceable === payment.non_bounceable);
assert.ok(found1, 'Discovered address must match live funded stealth address');
let stealthBalBefore = { balance: 0n, status: 'nonexist' };
for (let i = 0; i < 15; i++) {
  stealthBalBefore = await getAccount(found1.non_bounceable);
  if (stealthBalBefore.balance >= toNano('0.10')) break;
  await sleep(3000);
}
assert.ok(stealthBalBefore.balance >= toNano('0.10'), 'Live stealth wallet must hold received Testnet TON');
console.log(
  `  Parsed ${scan1.totalParsedFromChain} live registry events -> matched ${found1.non_bounceable} (${(Number(stealthBalBefore.balance) / 1e9).toFixed(4)} TON)`
);

// Step 6: COMPLETE CLIENT RESET & Recovery from 2-of-3 Shamir shares (Share 1 + Share 3)
console.log('\n[Step 6] Simulating COMPLETE CLIENT RESET & restoring from 2-of-3 Shamir shares (Share 1 + Share 3)...');
const restored = wasm.combine_recovery_shares([shamirShares[0], shamirShares[2]]);
assert.equal(restored.meta_address, recipientMetaAddress, 'Restored meta-address must match');
const scanAfterReset = await discoverFromLiveRegistry(restored.meta_address, restored.view_scalar_hex);
const foundAfterReset = scanAfterReset.matches.find((m) => m.non_bounceable === payment.non_bounceable);
assert.ok(foundAfterReset, 'Must re-discover payment from live registry after complete client reset');
console.log('  Recovered & re-discovered stealth wallet from live registry:', foundAfterReset.non_bounceable);

// Step 7: Spend received Testnet TON back to funder wallet via WASM raw-scalar Ed25519 + W5 deploy+sweep
console.log('\n[Step 7] Client A signs WalletContractV5R1 deploy+spend in WASM & broadcasts to LIVE Testnet...');
const stealthW5 = WalletContractV5R1.create({
  workchain: 0,
  publicKey: Buffer.from(foundAfterReset.stealth_pubkey_hex, 'hex'),
  walletId: { networkGlobalId: -3 },
});
const signedBody = await stealthW5.createTransfer({
  seqno: 0,
  authType: 'external',
  signer: async (cell) => {
    const sigHex = wasm.sign_stealth_ton_hash(
      restored.spend_scalar_hex,
      foundAfterReset.tweak_hex,
      cell.hash().toString('hex')
    );
    return Buffer.from(sigHex, 'hex');
  },
  sendMode: SendMode.CARRY_ALL_REMAINING_BALANCE + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: funderWallet.address,
      value: 0n,
      bounce: false,
      body: 'Obvel Testnet Stealth W5 Spend after Reset',
    }),
  ],
});
const extSpend = external({ to: stealthW5.address, init: stealthW5.init, body: signedBody });
const spendBoc = beginCell().store(storeMessage(extSpend)).endCell().toBoc().toString('base64');
const spendSendRes = await fetchJson(`${TONAPI}/v2/blockchain/message`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ boc: spendBoc }),
});
if (!spendSendRes.ok) {
  throw new Error(`Stealth spend broadcast failed (${spendSendRes.status}): ${spendSendRes.text}`);
}

const spendTx = await getLatestTx(
  foundAfterReset.raw_address,
  (t) => t.success && Array.isArray(t.out_msgs) && t.out_msgs.length > 0,
  120
);
proof.steps.recipientDiscoveryAndSpend = {
  liveRegistryEventsScanned: scanAfterReset.totalParsedFromChain,
  recoveredFromShares: ['share_1', 'share_3'],
  spendTxHash: spendTx.hash,
  spendExplorer: `https://testnet.tonviewer.com/transaction/${spendTx.hash}`,
};

const outPath = path.join(rootDir, 'scripts', 'testnet-lifecycle-proof.json');
fs.writeFileSync(outPath, JSON.stringify(proof, null, 2) + '\n');

console.log('\n🎉 ALL 7 LIVE TON TESTNET STEPS SUCCEEDED!');
console.log('  Registry Deploy Tx :', proof.steps.registryDeploy.explorer);
console.log('  Stealth Payment Tx :', proof.steps.senderPayment.paymentExplorer);
console.log('  Announcement Tx    :', proof.steps.senderPayment.announcementExplorer);
console.log('  Stealth Spend Tx   :', proof.steps.recipientDiscoveryAndSpend.spendExplorer);
console.log(`\nSaved live proof artifact -> ${outPath}`);
