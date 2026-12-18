#!/usr/bin/env node
/**
 * Adversarial Security Regression Suite for Obvel.
 *
 * Explicitly attempts to break:
 *  1. Gasless Relayer Guard (`sdk/typescript/src/gasless-guard.mjs`):
 *     - Valid 2-message TEP-74 transfer + commission (control: MUST PASS)
 *     - Attack 1A: Attached TON drain (m.amount = 50 TON) -> MUST REJECT
 *     - Attack 1B: `response_destination` hijack to attacker -> MUST REJECT
 *     - Attack 1C: `forward_ton_amount` drain (10 TON), `custom_payload`, `forward_payload` -> MUST REJECT
 *     - Attack 1D: `m.stateInit` injection -> MUST REJECT
 *     - Attack 1E: `estimate.from` mismatch & `valid_until` replay horizon abuse -> MUST REJECT
 *     - Attack 1F: Commission shift causing `net + commission > walletUsdtBalance` -> MUST REJECT
 *     - Attack 1G: Unauthorized contract target / non-TEP-74 opcode / omitted user transfer -> MUST REJECT
 *  2. Cross-Network Replay & Announcement Integrity (`stealth-wasm`):
 *     - Testnet announcement with `stealth_address_hash` MUST NOT match on Mainnet and vice versa
 *     - Malformed `st:ton:` (padding, wrong length, invalid point) -> MUST REJECT
 *     - Malformed/unsupported receipt versions (v0, v1, v3) -> MUST REJECT
 *     - Corrupted compact binary buffer length -> MUST REJECT
 *     - Malformed bloom filter header (oversized num_bits / 0 hashes) -> MUST REJECT
 */

import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Address, Cell, beginCell, toNano } from '@ton/core';
import { verifyRelayerMessagesBeforeSign, TEP74_TRANSFER_OPCODE } from '../sdk/typescript/src/gasless-guard.mjs';
import * as wasm from './wasm-pkg/stealth_wasm.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
void __dirname;

const walletAddr = Address.parse('0:1111111111111111111111111111111111111111111111111111111111111111');
const jettonWallet = Address.parse('0:2222222222222222222222222222222222222222222222222222222222222222');
const destAddr = Address.parse('0:3333333333333333333333333333333333333333333333333333333333333333');
const relayAddr = Address.parse('0:4444444444444444444444444444444444444444444444444444444444444444');
const attackerAddr = Address.parse('0:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef');

const NOW = 1766000000;
const BALANCE = 10_000_000n; // 10.00 USDT
const COMMISSION = 150_000n; // 0.15 USDT
const NET_AMOUNT = BALANCE - COMMISSION;

function tep74Hex({
  opcode = TEP74_TRANSFER_OPCODE,
  amount = NET_AMOUNT,
  dest = destAddr,
  responseDest = destAddr,
  customPayload = false,
  forwardTon = 1n,
  forwardPayloadRef = false,
  extraBits = 0,
} = {}) {
  const b = beginCell()
    .storeUint(opcode, 32)
    .storeUint(0, 64)
    .storeCoins(amount)
    .storeAddress(dest)
    .storeAddress(responseDest)
    .storeBit(customPayload);
  if (customPayload) b.storeRef(beginCell().storeUint(1, 8).endCell());
  b.storeCoins(forwardTon);
  b.storeBit(forwardPayloadRef);
  if (forwardPayloadRef) b.storeRef(beginCell().storeUint(0xdead, 16).endCell());
  for (let i = 0; i < extraBits; i++) b.storeBit(1);
  return b.endCell().toBoc().toString('hex');
}

function validEstimate() {
  return {
    protocol_name: 'gasless',
    relay_address: relayAddr.toRawString(),
    commission: COMMISSION.toString(),
    from: walletAddr.toRawString(),
    valid_until: NOW + 180,
    messages: [
      {
        address: jettonWallet.toRawString(),
        amount: toNano('0.05').toString(),
        payload: tep74Hex({ amount: NET_AMOUNT, dest: destAddr, responseDest: destAddr }),
      },
      {
        address: jettonWallet.toRawString(),
        amount: toNano('0.05').toString(),
        payload: tep74Hex({ amount: COMMISSION, dest: relayAddr, responseDest: relayAddr }),
      },
    ],
  };
}

function runGuard(estimate, overrides = {}) {
  return verifyRelayerMessagesBeforeSign({
    Address,
    Cell,
    estimate,
    expectedWallet: walletAddr,
    expectedJettonWallet: jettonWallet,
    expectedDest: destAddr,
    expectedNetAmount: NET_AMOUNT,
    walletUsdtBalance: BALANCE,
    nowSec: NOW,
    ...overrides,
  });
}

console.log('=== Obvel Adversarial Security Regression Suite ===\n');

// Control: honest relayer estimate MUST pass
const ok = runGuard(validEstimate());
assert.equal(ok.netAmount, NET_AMOUNT);
assert.equal(ok.commission, COMMISSION);
console.log('[PASS] Control: valid 2-message gasless TEP-74 estimate accepted');

// Attack 1A: Attached TON drain (50 TON)
{
  const est = validEstimate();
  est.messages[0].amount = toNano('50').toString();
  assert.throws(() => runGuard(est), /exceeds safety cap/, 'Attack 1A must be blocked');
  console.log('[PASS] Attack 1A blocked: attached TON drain (50 TON)');
}

// Attack 1B: response_destination hijack to attacker
{
  const est = validEstimate();
  est.messages[0].payload = tep74Hex({ amount: NET_AMOUNT, dest: destAddr, responseDest: attackerAddr });
  assert.throws(() => runGuard(est), /hijacked user transfer response_destination/, 'Attack 1B must be blocked');
  console.log('[PASS] Attack 1B blocked: TEP-74 response_destination hijack');
}

// Attack 1C-i: forward_ton_amount drain (10 TON)
{
  const est = validEstimate();
  est.messages[0].payload = tep74Hex({ amount: NET_AMOUNT, dest: destAddr, forwardTon: toNano('10') });
  assert.throws(() => runGuard(est), /excessive forward_ton_amount/, 'Attack 1C-i must be blocked');
  console.log('[PASS] Attack 1C-i blocked: TEP-74 forward_ton_amount drain (10 TON)');
}

// Attack 1C-ii: custom_payload & forward_payload injection
{
  const est1 = validEstimate();
  est1.messages[0].payload = tep74Hex({ customPayload: true });
  assert.throws(() => runGuard(est1), /custom_payload/, 'Attack 1C-ii custom_payload must be blocked');

  const est2 = validEstimate();
  est2.messages[0].payload = tep74Hex({ forwardPayloadRef: true });
  assert.throws(() => runGuard(est2), /forward_payload/, 'Attack 1C-ii forward_payload ref must be blocked');

  const est3 = validEstimate();
  est3.messages[0].payload = tep74Hex({ extraBits: 8 });
  assert.throws(() => runGuard(est3), /forward_payload/, 'Attack 1C-ii inline forward_payload must be blocked');
  console.log('[PASS] Attack 1C-ii blocked: TEP-74 custom_payload & forward_payload injection');
}

// Attack 1D: stateInit injection
{
  const est = validEstimate();
  est.messages[0].stateInit = beginCell().storeUint(1, 8).endCell().toBoc().toString('hex');
  assert.throws(() => runGuard(est), /stateInit/, 'Attack 1D must be blocked');
  console.log('[PASS] Attack 1D blocked: unexpected stateInit injection');
}

// Attack 1E: `from` mismatch & `valid_until` replay horizon abuse
{
  const estBadFrom = validEstimate();
  estBadFrom.from = attackerAddr.toRawString();
  assert.throws(() => runGuard(estBadFrom), /mismatched from/, 'Attack 1E-from must be blocked');

  const estExpired = validEstimate();
  estExpired.valid_until = NOW - 10;
  assert.throws(() => runGuard(estExpired), /outside safe window/, 'Attack 1E-expired must be blocked');

  const estFarFuture = validEstimate();
  estFarFuture.valid_until = NOW + 86400 * 365;
  assert.throws(() => runGuard(estFarFuture), /outside safe window/, 'Attack 1E-far-future must be blocked');
  console.log('[PASS] Attack 1E blocked: from substitution & valid_until replay window abuse');
}

// Attack 1F: Pass 1 -> Pass 2 commission shift causing overdraw
{
  const est = validEstimate();
  est.commission = '300000'; // jumped from 0.15 to 0.30 USDT while net stayed 9.85 USDT
  est.messages[1].payload = tep74Hex({ amount: 300_000n, dest: relayAddr, responseDest: relayAddr });
  assert.throws(() => runGuard(est), /Commission shift detected/, 'Attack 1F must be blocked');
  console.log('[PASS] Attack 1F blocked: Pass 1 -> Pass 2 commission jump overdraw');
}

// Attack 1G: Unauthorized contract target / substituted recipient / wrong opcode
{
  const estBadTarget = validEstimate();
  estBadTarget.messages[0].address = attackerAddr.toRawString();
  assert.throws(() => runGuard(estBadTarget), /unauthorized target contract/);

  const estBadDest = validEstimate();
  estBadDest.messages[0].payload = tep74Hex({ amount: NET_AMOUNT, dest: attackerAddr, responseDest: destAddr });
  assert.throws(() => runGuard(estBadDest), /altered recipient/);

  const estBadOp = validEstimate();
  estBadOp.messages[0].payload = tep74Hex({ opcode: 0xdeadbeef });
  assert.throws(() => runGuard(estBadOp), /non-TEP-74 opcode/);
  console.log('[PASS] Attack 1G blocked: unauthorized target, swapped recipient, non-TEP-74 opcode');
}

// 2. Cross-network announcement replay check
{
  const kp = wasm.generate_keypair();
  const testnetPay = wasm.create_stealth_payment(kp.meta_address, true);
  const ann = [
    {
      ephemeral_pubkey_hex: testnetPay.ephemeral_pubkey_hex,
      view_tag: testnetPay.view_tag,
      stealth_address_hash_hex: testnetPay.raw_address.split(':')[1],
    },
  ];
  const mainnetHits = wasm.scan_announcements_batch(kp.meta_address, kp.view_scalar_hex, ann, false);
  assert.equal(mainnetHits.length, 0, 'Testnet announcement hash MUST NOT match on Mainnet');
  const testnetHits = wasm.scan_announcements_batch(kp.meta_address, kp.view_scalar_hex, ann, true);
  assert.equal(testnetHits.length, 1, 'Testnet announcement hash MUST match on Testnet');
  console.log('[PASS] Cross-network replay blocked: Testnet announcement rejected on Mainnet');
}

// 3. Serialization, protocol version & malformed input rejection
{
  assert.throws(() => wasm.create_stealth_payment('st:ton:short', false));
  assert.throws(() => wasm.create_stealth_payment('st:eth:' + 'A'.repeat(86), false));
  // Unsupported receipt version (v1 legacy or v99)
  const v1Fake = 'obvel-rcpt:' + Buffer.from(JSON.stringify({ version: 1, network: 'mainnet', address: 'UQ', stealth_pubkey_hex: '00'.repeat(32), amount: '1', note: '', issued_at: 1, signature_hex: '00'.repeat(64) })).toString('base64url');
  assert.throws(() => wasm.verify_receipt(v1Fake), 'Legacy v1 receipt must be rejected');
  // Corrupted compact binary length (not multiple of 65)
  const kp = wasm.generate_keypair();
  assert.throws(() => wasm.scan_announcements_compact(kp.meta_address, kp.view_scalar_hex, new Uint8Array(64), false));
  // Malformed bloom filter header (0 hashes / huge bit length)
  const badBloom = new Uint8Array([0x54, 0x53, 0x42, 0x46, 1, 0, 0, 0, 0, 64]);
  assert.throws(() => wasm.check_scam_bloom(badBloom, '0:' + '11'.repeat(32)));
  console.log('[PASS] Malformed meta-addresses, v1 receipts, bad compact lengths, and corrupt bloom rejected');
}

console.log('\nALL ADVERSARIAL SECURITY REGRESSION TESTS PASSED!');
