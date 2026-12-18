#!/usr/bin/env node
/**
 * Reproducible Live TON Testnet End-to-End Demo for Obvel
 *
 * Proves on LIVE TON Testnet (NOT sandbox):
 *  1. Stealth meta-address generation & 2-of-3 Shamir recovery backup
 *  2. One-time Testnet WalletContractV5R1 stealth address derivation
 *  3. Real incoming Testnet TON funding detection (waits for deposit via @testgiver_ton_bot or any testnet wallet)
 *  4. Watch-only announcement scanning + simulated client wipe & 2-of-3 Shamir key recovery
 *  5. Live Testnet deployment + full-balance spend signed in Rust/WASM (raw-scalar Ed25519 -> TVM CHKSIGNU)
 *  6. Live on-chain confirmation with transaction hash & Tonviewer Testnet URL
 *
 * Usage:
 *   node scripts/testnet-e2e.mjs --dest <0Q..._or_kQ..._destination> [--seed <64_hex>] [--timeout-sec 300]
 *
 * Never uses Mainnet or real funds.
 */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const requireVerify = createRequire(path.join(rootDir, 'verify-ton', 'package.json'));
const { Address, SendMode, beginCell, external, internal, storeMessage, toNano } = requireVerify('@ton/core');
const { WalletContractV5R1 } = requireVerify('@ton/ton');
const wasm = await import(path.join(rootDir, 'verify-ton', 'wasm-pkg', 'stealth_wasm.js'));

const args = process.argv.slice(2);
function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : fallback;
}

const destStr = getArg('--dest');
const seedHex = getArg('--seed');
const timeoutSec = Number(getArg('--timeout-sec', '300'));

if (!destStr) {
  console.log('Usage: node scripts/testnet-e2e.mjs --dest <testnet_destination_address> [--seed <64-hex>] [--timeout-sec 300]');
  console.log('Example: node scripts/testnet-e2e.mjs --dest 0Q... --timeout-sec 300');
  process.exit(0);
}

const destAddr = Address.parse(destStr);
const kp = seedHex ? wasm.keypair_from_seed(seedHex) : wasm.generate_keypair();
const shares = wasm.split_recovery_shares(kp.spend_scalar_hex, kp.view_scalar_hex);
const payment = wasm.create_stealth_payment(kp.meta_address, true);

console.log('=== Obvel Live TON Testnet E2E Validation ===');
console.log('Meta-Address          :', kp.meta_address);
console.log('Derived Testnet W5    :', payment.non_bounceable);
console.log('Raw Address           :', payment.raw_address);
console.log('Ephemeral Pubkey      :', payment.ephemeral_pubkey_hex);
console.log('View Tag              :', `0x${payment.view_tag.toString(16).padStart(2, '0')}`);
console.log('Destination           :', destAddr.toString({ bounceable: false, testOnly: true }));
console.log('\n[ACTION REQUIRED] Send >= 0.1 Testnet TON (e.g. via @testgiver_ton_bot) to:');
console.log(`  ${payment.non_bounceable}\n`);
console.log(`Polling testnet.tonapi.io every 4s (timeout: ${timeoutSec}s)...`);

const deadline = Date.now() + timeoutSec * 1000;
let balanceNano = 0n;
let status = 'nonexist';
let seqno = 0;

while (Date.now() < deadline) {
  const res = await fetch(`https://testnet.tonapi.io/v2/accounts/${encodeURIComponent(payment.non_bounceable)}`);
  if (res.ok) {
    const acc = await res.json();
    balanceNano = BigInt(acc.balance ?? 0);
    status = acc.status ?? 'nonexist';
    if (balanceNano >= toNano('0.05')) {
      console.log(`\n[1/4] Funding detected! Balance = ${(Number(balanceNano) / 1e9).toFixed(4)} TON (status=${status})`);
      break;
    }
  }
  await new Promise((r) => setTimeout(r, 4000));
}

if (balanceNano < toNano('0.05')) {
  console.error('Timed out waiting for >= 0.05 Testnet TON.');
  process.exit(1);
}

// Simulate full client wipe & 2-of-3 Shamir recovery using shares [0] and [2]
const recovered = wasm.combine_recovery_shares([shares[0], shares[2]]);
if (recovered.meta_address !== kp.meta_address) {
  throw new Error('Shamir 2-of-3 recovery mismatch!');
}
console.log('[2/4] Simulated client reinstall: recovered keys from 2-of-3 Shamir shares (Share 1 + Share 3).');

// Watch-only scan using recovered view key
const [match] = wasm.scan_announcements_batch(
  recovered.meta_address,
  recovered.view_scalar_hex,
  [
    {
      ephemeral_pubkey_hex: payment.ephemeral_pubkey_hex,
      view_tag: payment.view_tag,
      stealth_address_hash_hex: payment.raw_address.split(':')[1],
    },
  ],
  true
);
if (!match || match.non_bounceable !== payment.non_bounceable) {
  throw new Error('Watch-only announcement scan failed after recovery!');
}
console.log('[3/4] Watch-only scan matched incoming stealth payment after recovery.');

if (status === 'active') {
  const seqRes = await fetch(`https://testnet.tonapi.io/v2/wallet/${encodeURIComponent(payment.non_bounceable)}/seqno`);
  if (seqRes.ok) {
    seqno = Number((await seqRes.json()).seqno ?? 0);
  }
}

const wallet = WalletContractV5R1.create({
  workchain: 0,
  publicKey: Buffer.from(match.stealth_pubkey_hex, 'hex'),
  walletId: { networkGlobalId: -3 },
});

const signedBody = await wallet.createTransfer({
  seqno,
  authType: 'external',
  signer: async (cell) => {
    const sigHex = wasm.sign_stealth_ton_hash(
      recovered.spend_scalar_hex,
      match.tweak_hex,
      cell.hash().toString('hex')
    );
    return Buffer.from(sigHex, 'hex');
  },
  sendMode: SendMode.CARRY_ALL_REMAINING_BALANCE + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: destAddr,
      value: 0n,
      bounce: false,
      body: 'Obvel Testnet Stealth W5 E2E',
    }),
  ],
});

const extMsg = external({
  to: wallet.address,
  init: status !== 'active' ? wallet.init : undefined,
  body: signedBody,
});
const bocBase64 = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString('base64');

const sendRes = await fetch('https://testnet.tonapi.io/v2/blockchain/message', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ boc: bocBase64 }),
});
if (!sendRes.ok) {
  throw new Error(`Testnet broadcast failed (${sendRes.status}): ${await sendRes.text()}`);
}
console.log('[4/4] Broadcasted WASM-signed W5 deploy+spend to LIVE TON Testnet! Waiting for confirmation...');

for (let i = 0; i < 20; i++) {
  await new Promise((r) => setTimeout(r, 4000));
  const txRes = await fetch(
    `https://testnet.tonapi.io/v2/blockchain/accounts/${encodeURIComponent(payment.raw_address)}/transactions?limit=5`
  );
  if (txRes.ok) {
    const { transactions } = await txRes.json();
    const spendTx = (transactions ?? []).find((t) => t.out_msgs?.length > 0 && t.success);
    if (spendTx) {
      console.log('\nCONFIRMED ON LIVE TON TESTNET!');
      console.log('Transaction Hash :', spendTx.hash);
      console.log('Explorer URL     :', `https://testnet.tonviewer.com/transaction/${spendTx.hash}`);
      process.exit(0);
    }
  }
}

console.log('Broadcast succeeded; check explorer manually:', `https://testnet.tonviewer.com/${payment.non_bounceable}`);
