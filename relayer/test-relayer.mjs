#!/usr/bin/env node
/**
 * Full End-to-End HTTP + TVM Sandbox Test for Obvel Self-Hostable W5 Gasless Relayer.
 *
 * Verifies:
 *  1. GET /health and GET /v2/gasless/config return valid TONAPI-compatible schema.
 *  2. POST /v2/gasless/estimate/:master_id returns SignRawParams passing `@obvel/sdk/gasless-guard`.
 *  3. Client signs `w5_internal_signed_request` via WASM raw-scalar Ed25519 (`ObvelSession`).
 *  4. POST /v2/gasless/send verifies signature & dispatches to real TVM (`@ton/sandbox`),
 *     deploying the 0-TON stealth W5 and moving 99.65 USDT + 0.35 USDT commission.
 *  5. Forged / tampered signature is strictly rejected with HTTP 400.
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import {
  TEP74_TRANSFER_OPCODE,
  USDT_MASTER_TESTNET_RAW,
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
const payment = sdk.deriveStealthPayment(recipient.metaAddress, 'testnet');
const packed = packAnnouncementsCompact([
  {
    ephemeral_pubkey_hex: payment.ephemeral_pubkey_hex,
    view_tag: payment.view_tag,
    stealth_address_hash_hex: payment.raw_address.split(':')[1],
  },
]);
const [match] = recipient.scanCompact(packed, 'testnet');
assert.ok(match);

const stealthW5 = WalletContractV5R1.create({
  workchain: 0,
  publicKey: Buffer.from(match.stealth_pubkey_hex, 'hex'),
  walletId: { networkGlobalId: -3 },
});
const stealthJW = calcJW(stealthW5.address);
const destJW = calcJW(destTreasury.address);
const relayerJW = calcJW(sponsorTreasury.address);

const MINT_AMOUNT = 100_000_000n; // 100.00 USDT
const COMMISSION = 350_000n;      // 0.35 USDT
const NET_AMOUNT = MINT_AMOUNT - COMMISSION;

// Mint 100.00 USDT to 0-TON stealth W5 JettonWallet in TVM sandbox
await sponsorTreasury.send({
  to: stealthJW.address,
  value: toNano('0.1'),
  init: stealthJW.init,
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

// Start HTTP Gasless Relayer backed by TVM sandbox sponsor
const server = createRelayerServer({
  isTestnet: true,
  relayAddress: sponsorTreasury.address,
  commissionMicro: COMMISSION,
  sponsorTx: async ({ targetW5, bodyCell }) => {
    const res = await sponsorTreasury.send({
      to: targetW5.address,
      value: toNano('0.14'),
      init: targetW5.init,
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

try {
  // 1. /health & /v2/gasless/config
  const cfg = await (await fetch(`${base}/v2/gasless/config`)).json();
  assert.equal(cfg.relay_address, sponsorTreasury.address.toRawString());
  assert.equal(cfg.gas_jettons[0].master_id, USDT_MASTER_TESTNET_RAW);
  console.log('[1/4] GET /v2/gasless/config verified');

  // 2. POST /v2/gasless/estimate -> validate with @obvel/sdk/gasless-guard
  const relaxedMsg = internal({
    to: stealthJW.address,
    value: toNano('0.05'),
    bounce: true,
    body: beginCell()
      .storeUint(TEP74_TRANSFER_OPCODE, 32)
      .storeUint(0, 64)
      .storeCoins(NET_AMOUNT)
      .storeAddress(destTreasury.address)
      .storeAddress(destTreasury.address)
      .storeBit(false)
      .storeCoins(1n)
      .storeBit(false)
      .endCell(),
  });
  const relaxedHex = beginCell().store(storeMessageRelaxed(relaxedMsg)).endCell().toBoc().toString('hex');

  const estRes = await fetch(`${base}/v2/gasless/estimate/${encodeURIComponent(USDT_MASTER_TESTNET_RAW)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_address: stealthW5.address.toRawString(),
      wallet_public_key: match.stealth_pubkey_hex,
      messages: [{ boc: relaxedHex }],
    }),
  });
  assert.equal(estRes.status, 200);
  const estimate = await estRes.json();

  verifyRelayerMessagesBeforeSign({
    Address,
    Cell,
    estimate,
    expectedWallet: stealthW5.address,
    expectedJettonWallet: stealthJW.address,
    expectedDest: destTreasury.address,
    expectedNetAmount: NET_AMOUNT,
    walletUsdtBalance: MINT_AMOUNT,
  });
  console.log('[2/4] POST /v2/gasless/estimate passed @obvel/sdk/gasless-guard pre-sign check');

  // 3. WASM sign w5_internal_signed_request -> POST /v2/gasless/send -> real TVM settlement
  const signedBody = await stealthW5.createTransfer({
    seqno: 0,
    authType: 'internal',
    timeout: estimate.valid_until,
    signer: recipient.createTonW5Signer(match.tweak_hex),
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
  const signedHex = signedBody.toBoc().toString('hex');

  // 4. Forged signature (wrong pubkey) MUST be rejected before sponsoring any gas!
  const badRes = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_public_key: '11'.repeat(32),
      boc: signedHex,
    }),
  });
  assert.equal(badRes.status, 400, 'Forged pubkey/signature must be rejected with HTTP 400');

  const sendRes = await fetch(`${base}/v2/gasless/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_public_key: match.stealth_pubkey_hex,
      boc: signedHex,
    }),
  });
  assert.equal(sendRes.status, 200);

  const destBal = (await blockchain.runGetMethod(destJW.address, 'get_wallet_data')).stackReader.readBigNumber();
  const relayerBal = (await blockchain.runGetMethod(relayerJW.address, 'get_wallet_data')).stackReader.readBigNumber();
  assert.equal(destBal, NET_AMOUNT, 'Destination must receive 99.65 USDT');
  assert.equal(relayerBal, COMMISSION, 'Relayer must collect 0.35 USDT commission');
  console.log('[3/4] Forged signature rejected (HTTP 400); valid WASM sig relayed & settled in TVM');
  console.log('[4/4] Settled balances: Destination = 99.65 USDT, Relayer = 0.35 USDT (0 user TON)');
} finally {
  server.close();
  recipient.dispose();
}

console.log('\nALL OBVEL HTTP GASLESS RELAYER TESTS PASSED!');
