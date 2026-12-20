#!/usr/bin/env node
/**
 * Adversarial & TVM End-to-End Test Suite for Obvel Production-Hardened HTTP W5 Gasless Relayer.
 *
 * Verifies:
 *  1. Tiered commission (`max($0.35, 0.15%)`, capped at `$2.00`): `$50 -> $0.35`, `$1,000 -> $1.50`, `$5,000 -> $2.00`.
 *  2. GET /v2/gasless/config & POST /v2/gasless/estimate pass `@obvel/sdk/gasless-guard`.
 *  3. Attack 1 (forged Ed25519 signature) -> HTTP 400, 0 TON sponsored.
 *  4. Attack 2 (stripped / underpaid relayer commission) -> HTTP 400, 0 TON sponsored.
 *  5. Attack 3 (empty stealth wallet with 0 USDT on-chain) -> HTTP 400, 0 TON sponsored.
 *  6. Attack 4 (spoofed/unallowlisted Jetton wallet) -> HTTP 400, 0 TON sponsored.
 *  7. Valid `$1,000 USDT` withdrawal -> relayed & settled in real TVM (`$998.50` user + `$1.50` relayer, 0 user TON).
 *  8. Attack 5 (duplicate seqno replay) -> HTTP 400, 0 TON sponsored.
 *  9. Attack 6 (daily gas budget exceeded) -> HTTP 429, 0 TON sponsored.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  TEP74_TRANSFER_OPCODE,
  USDT_MASTER_TESTNET_RAW,
  computeCommissionMicro,
  createRelayerServer,
} from './server.mjs';
import { ObvelSDK, packAnnouncementsCompact } from '../sdk/typescript/src/index.mjs';
import { verifyRelayerMessagesBeforeSign } from '../sdk/typescript/src/gasless-guard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireTon = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const { Blockchain } = requireTon('@ton/sandbox');
const {
  Address,
  Cell,
  SendMode,
  beginCell,
  contractAddress,
  internal,
  storeMessageRelaxed,
  toNano,
} = requireTon('@ton/core');
const { WalletContractV5R1 } = requireTon('@ton/ton');

// 1. Verify tiered commission math
assert.equal(computeCommissionMicro(50_000_000n), 350_000n, '$50 -> $0.35 floor');
assert.equal(computeCommissionMicro(1_000_000_000n), 1_500_000n, '$1,000 -> $1.50 (0.15%)');
assert.equal(computeCommissionMicro(5_000_000_000n), 2_000_000n, '$5,000 -> $2.00 cap');

const blockchain = await Blockchain.create();
const sponsorTreasury = await blockchain.treasury('relayer_sponsor');
const destTreasury = await blockchain.treasury('recipient_dest');

const jwCode = Cell.fromBoc(
  fs.readFileSync(path.resolve(__dirname, '../examples/testnet-relayer/test-jetton-wallet.code.boc'))
)[0];

function calcJW(owner) {
  const data = beginCell()
    .storeCoins(0n)
    .storeAddress(owner)
    .storeAddress(sponsorTreasury.address)
    .storeRef(jwCode)
    .endCell();
  const init = { code: jwCode, data };
  return { init, address: contractAddress(0, init) };
}

const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession();

function deriveScannedStealth() {
  const pay = sdk.deriveStealthPayment(recipient.metaAddress, 'testnet');
  const packed = packAnnouncementsCompact([
    {
      ephemeral_pubkey_hex: pay.ephemeral_pubkey_hex,
      view_tag: pay.view_tag,
      stealth_address_hash_hex: pay.raw_address.split(':')[1],
    },
  ]);
  const [match] = recipient.scanCompact(packed, 'testnet');
  assert.ok(match);
  const w5 = WalletContractV5R1.create({
    workchain: 0,
    publicKey: Buffer.from(match.stealth_pubkey_hex, 'hex'),
    walletId: { networkGlobalId: -3 },
  });
  return { pay, match, w5, jw: calcJW(w5.address) };
}

const funded = deriveScannedStealth();
const emptyWallet = deriveScannedStealth();
const budgetVictim = deriveScannedStealth();

const destJW = calcJW(destTreasury.address);
const relayerJW = calcJW(sponsorTreasury.address);

const MINT_AMOUNT = 1_000_000_000n; // $1,000.00 USDT
const EXPECTED_FEE = 1_497_753n; // computed on net amount (~$1.50 USDT); let's use exact 2-pass below

await sponsorTreasury.send({
  to: funded.jw.address,
  value: toNano('0.1'),
  init: funded.jw.init,
  body: beginCell()
    .storeUint(0x178d4519, 32)
    .storeUint(0, 64)
    .storeCoins(MINT_AMOUNT)
    .storeAddress(sponsorTreasury.address)
    .storeAddress(sponsorTreasury.address)
    .storeCoins(0n)
    .storeBit(false)
    .endCell(),
});
void EXPECTED_FEE;

let sponsorCalls = 0;

// Start hardened HTTP Gasless Relayer with TVM-backed on-chain balance verification
// Daily budget = 0.20 TON (enough for 1 relay of 0.14 TON; 2nd relay MUST hit 429 daily cap!)
const server = createRelayerServer({
  isTestnet: true,
  relayAddress: sponsorTreasury.address,
  minCommissionMicro: 350_000n,
  feeBps: 15n,
  maxDailySponsorNano: toNano('0.20'),
  maxRequestsPerMin: 50,
  maxWalletRequestsPerMin: 10,
  verifyOnChainState: async ({ targetW5Address, jettonWalletAddr, requiredJettonBalance }) => {
    const expectedJW = calcJW(targetW5Address);
    if (!expectedJW.address.equals(jettonWalletAddr)) {
      throw new Error('Spoofed Jetton wallet does not match allowlisted master');
    }
    const contract = await blockchain.getContract(jettonWalletAddr);
    if (contract.accountState?.type !== 'active') {
      throw new Error('Empty stealth wallet (JettonWallet uninitialized)');
    }
    const bal = (await blockchain.runGetMethod(jettonWalletAddr, 'get_wallet_data')).stackReader.readBigNumber();
    if (bal < requiredJettonBalance) {
      throw new Error(`Insufficient on-chain balance (${bal} < ${requiredJettonBalance})`);
    }
    return { needsInit: true, onChainBal: bal, currentSeqno: 0 };
  },
  sponsorTx: async ({ targetW5, bodyCell, needsInit }) => {
    sponsorCalls++;
    const res = await sponsorTreasury.send({
      to: targetW5.address,
      value: toNano('0.14'),
      init: needsInit ? targetW5.init : undefined,
      bounce: false,
      body: bodyCell,
    });
    const addrBigInt = BigInt('0x' + targetW5.address.hash.toString('hex'));
    const w5Tx = res.transactions.find((t) => t.address === addrBigInt);
    assert.equal(w5Tx?.description.computePhase?.exitCode, 0, 'TVM W5 CHKSIGNU must exit 0');
    return { exitCode: 0 };
  },
});

await new Promise((r) => server.listen(0, '127.0.0.1', r));
const { port } = server.address();
const base = `http://127.0.0.1:${port}`;

function makeRelaxedTep74Hex(jwAddr, amount, dest) {
  const msg = internal({
    to: jwAddr,
    value: toNano('0.05'),
    bounce: true,
    body: beginCell()
      .storeUint(TEP74_TRANSFER_OPCODE, 32)
      .storeUint(0, 64)
      .storeCoins(amount)
      .storeAddress(dest)
      .storeAddress(dest)
      .storeBit(false)
      .storeCoins(1n)
      .storeBit(false)
      .endCell(),
  });
  return beginCell().store(storeMessageRelaxed(msg)).endCell().toBoc().toString('hex');
}

async function fetchEstimate(stealth, amount) {
  const res = await fetch(`${base}/v2/gasless/estimate/${encodeURIComponent(USDT_MASTER_TESTNET_RAW)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_address: stealth.w5.address.toRawString(),
      wallet_public_key: stealth.match.stealth_pubkey_hex,
      messages: [{ boc: makeRelaxedTep74Hex(stealth.jw.address, amount, destTreasury.address) }],
    }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

async function signEstimate(stealth, estimate) {
  const signed = await stealth.w5.createTransfer({
    seqno: 0,
    authType: 'internal',
    timeout: estimate.valid_until,
    signer: recipient.createTonW5Signer(stealth.match.tweak_hex),
    sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
    messages: estimate.messages.map((m) =>
      internal({
        to: Address.parse(m.address),
        value: BigInt(m.amount),
        bounce: true,
        body: Cell.fromHex(m.payload),
      })
    ),
  });
  return signed.toBoc().toString('hex');
}

try {
  // 1. Config & Estimate ($1,000 withdrawal -> tiered 0.15% commission ~$1.50)
  const cfg = await (await fetch(`${base}/v2/gasless/config`)).json();
  assert.equal(cfg.relay_address, sponsorTreasury.address.toRawString());

  const netAmount = 998_500_000n; // $998.50 net -> 0.15% = $1.49775 -> total <= $1,000
  const estimate = await fetchEstimate(funded, netAmount);
  const fee = BigInt(estimate.commission);
  assert.ok(fee > 1_490_000n && fee <= 1_500_000n, `Expected ~$1.50 tiered fee, got ${fee}`);

  verifyRelayerMessagesBeforeSign({
    Address,
    Cell,
    estimate,
    expectedWallet: funded.w5.address,
    expectedJettonWallet: funded.jw.address,
    expectedDest: destTreasury.address,
    expectedNetAmount: netAmount,
    walletUsdtBalance: MINT_AMOUNT,
  });
  console.log(`[1/6] Tiered estimate ($${(Number(fee) / 1e6).toFixed(4)} on $998.50) passed gasless-guard`);

  const validSignedHex = await signEstimate(funded, estimate);

  // 2. Attack 1: Forged signature -> HTTP 400
  const rForged = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: '11'.repeat(32), boc: validSignedHex }),
  });
  assert.equal(rForged.status, 400);

  // 3. Attack 2: Stripped commission (client removed relayer's fee message) -> HTTP 400
  const noFeeSigned = await signEstimate(funded, {
    ...estimate,
    messages: [estimate.messages[0]], // omitted commission message!
  });
  const rNoFee = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: funded.match.stealth_pubkey_hex, boc: noFeeSigned }),
  });
  assert.equal(rNoFee.status, 400, 'Missing relayer commission MUST be rejected');

  // 4. Attack 3: Empty stealth wallet (0 USDT on-chain) -> HTTP 400 (0 TON spent!)
  const emptyEst = await fetchEstimate(emptyWallet, 10_000_000n);
  const emptySigned = await signEstimate(emptyWallet, emptyEst);
  const rEmpty = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: emptyWallet.match.stealth_pubkey_hex, boc: emptySigned }),
  });
  assert.equal(rEmpty.status, 400, 'Empty wallet MUST be rejected before sponsoring gas');

  // 5. Attack 4: Spoofed Jetton wallet address -> HTTP 400 (0 TON spent!)
  const spoofedEst = {
    ...estimate,
    messages: estimate.messages.map((m) => ({ ...m, address: destTreasury.address.toRawString() })),
  };
  const spoofedSigned = await signEstimate(funded, spoofedEst);
  const rSpoof = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: funded.match.stealth_pubkey_hex, boc: spoofedSigned }),
  });
  assert.equal(rSpoof.status, 400, 'Spoofed Jetton wallet MUST be rejected');
  assert.equal(sponsorCalls, 0, 'ZERO TON gas may be spent on rejected attacks!');
  console.log('[2/6] Attacks 1–4 blocked (forged sig, stripped fee, empty wallet, spoofed Jetton) with 0 TON spent');

  // 6. Valid $1,000 gasless withdrawal -> settles cleanly in TVM!
  const rOk = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: funded.match.stealth_pubkey_hex, boc: validSignedHex }),
  });
  assert.equal(rOk.status, 200);
  assert.equal(sponsorCalls, 1);

  const destBal = (await blockchain.runGetMethod(destJW.address, 'get_wallet_data')).stackReader.readBigNumber();
  const relayerBal = (await blockchain.runGetMethod(relayerJW.address, 'get_wallet_data')).stackReader.readBigNumber();
  assert.equal(destBal, netAmount);
  assert.equal(relayerBal, fee);
  console.log(`[3/6] Valid $1,000 gasless relay settled in TVM (user: $${Number(destBal) / 1e6}, relayer: $${(Number(relayerBal) / 1e6).toFixed(4)})`);

  // 7. Attack 5: Duplicate seqno replay -> HTTP 400
  const rReplay = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: funded.match.stealth_pubkey_hex, boc: validSignedHex }),
  });
  assert.equal(rReplay.status, 400, 'Duplicate seqno replay MUST be rejected');
  console.log('[4/6] Attack 5 blocked: duplicate seqno replay rejected');

  // 8. Attack 6: Daily gas cap exceeded (0.14 spent of 0.20 cap -> next 0.14 MUST hit 429!)
  await sponsorTreasury.send({
    to: budgetVictim.jw.address,
    value: toNano('0.1'),
    init: budgetVictim.jw.init,
    body: beginCell()
      .storeUint(0x178d4519, 32)
      .storeUint(0, 64)
      .storeCoins(50_000_000n)
      .storeAddress(sponsorTreasury.address)
      .storeAddress(sponsorTreasury.address)
      .storeCoins(0n)
      .storeBit(false)
      .endCell(),
  });
  const capEst = await fetchEstimate(budgetVictim, 49_000_000n);
  const capSigned = await signEstimate(budgetVictim, capEst);
  const rCap = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ wallet_public_key: budgetVictim.match.stealth_pubkey_hex, boc: capSigned }),
  });
  assert.equal(rCap.status, 429, 'Daily gas cap MUST return HTTP 429');
  assert.equal(sponsorCalls, 1, 'Daily gas cap prevented any overspend');
  console.log('[5/6] Attack 6 blocked: 24h gas spend cap enforced (HTTP 429)');
  console.log('[6/6] Total sponsor calls across 6 attacks + 1 legit relay: 1');
} finally {
  server.close();
  recipient.dispose();
}

console.log('\nALL PRODUCTION RELAYER ANTI-DRAIN & TVM TESTS PASSED!');
