#!/usr/bin/env node
/**
 * Complete End-to-End TEP-74 Jetton Stealth Lifecycle:
 *   Mode A Inline `forward_payload` (`0x53544549`) + Zero-TON Gasless W5 Withdrawal
 *
 * Modes:
 *   node scripts/testnet-jetton-e2e.mjs --sandbox   (local TVM @ton/sandbox verification, default)
 *   node scripts/testnet-jetton-e2e.mjs --live      (real TON Testnet execution with public tx hashes)
 *
 * Proves:
 *  1. Mint/transfer 100.00 tUSDT to an undeployed Stealth W5 address with Mode A 38-byte inline
 *     `forward_payload` (`0x53544549 || 0x01 || view_tag || R_eph`) — ZERO extra registry tx!
 *  2. Recipient discovers the payment strictly by parsing `transfer_notification` `forward_payload`
 *     via `@obvel/sdk` (`decodeInlineStealthPayload` + `ObvelSession.scanCompact`).
 *  3. Stealth W5 wallet holds ~0 user TON (never funded with native TON by recipient).
 *  4. Open-source Reference W5 Gasless Relayer (`examples/testnet-relayer/relayer.mjs`) generates a
 *     2-message TEP-74 gasless estimate (99.00 tUSDT net + 1.00 tUSDT commission).
 *  5. Client verifies every cell pre-sign using `@obvel/sdk/gasless-guard`, signs
 *     `w5_internal_signed_request` (`0x73696e74`) with WASM raw-scalar Ed25519, and relayer
 *     sponsors deployment + gas on TVM/Testnet!
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import {
  ObvelSDK,
  encodeInlineStealthPayload,
  decodeInlineStealthPayload,
  packAnnouncementsCompact,
} from '../sdk/typescript/src/index.mjs';
import { verifyRelayerMessagesBeforeSign } from '../sdk/typescript/src/gasless-guard.mjs';
import {
  buildGaslessEstimate,
  verifyRelayerIntake,
} from '../examples/testnet-relayer/relayer.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireVerify = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const { Blockchain } = requireVerify('@ton/sandbox');
const {
  Address,
  Cell,
  SendMode,
  beginCell,
  contractAddress,
  external,
  internal,
  storeMessage,
  toNano,
} = requireVerify('@ton/core');
const { WalletContractV5R1 } = requireVerify('@ton/ton');
const { keyPairFromSeed } = requireVerify('@ton/crypto');

const LIVE = process.argv.includes('--live');
const TONAPI_TESTNET = 'https://testnet.tonapi.io';

// Load precompiled Tolk 1.5 TEP-74 TestJettonWallet BoC (398 B, built from examples/testnet-relayer/test-jetton-wallet.tolk)
const jettonWalletBoc = fs.readFileSync(
  path.resolve(__dirname, '../examples/testnet-relayer/test-jetton-wallet.code.boc')
);
const jettonWalletCode = Cell.fromBoc(jettonWalletBoc)[0];
const jettonWalletCodeHash = jettonWalletCode.hash().toString('hex');

function calcJettonWallet(owner, minter) {
  const data = beginCell()
    .storeCoins(0n)
    .storeAddress(owner)
    .storeAddress(minter)
    .storeRef(jettonWalletCode)
    .endCell();
  const init = { code: jettonWalletCode, data };
  return { init, address: contractAddress(0, init) };
}

function buildMintInternalTransfer({ amount, minter, responseDest, forwardTonAmount, inlinePayloadBytes }) {
  const payloadCell = beginCell().storeBuffer(Buffer.from(inlinePayloadBytes)).endCell();
  return beginCell()
    .storeUint(0x178d4519, 32) // TEP-74 internal_transfer
    .storeUint(0, 64)
    .storeCoins(amount)
    .storeAddress(minter)
    .storeAddress(responseDest)
    .storeCoins(forwardTonAmount)
    .storeBit(true) // forward_payload in ref
    .storeRef(payloadCell)
    .endCell();
}

const sdk = await ObvelSDK.loadNode();
const recipientSession = sdk.createSession();
const payment = sdk.deriveStealthPayment(recipientSession.metaAddress, 'testnet');
const inlineBytes = encodeInlineStealthPayload(payment.ephemeral_pubkey_hex, payment.view_tag);

const stealthPubkey = Buffer.from(payment.stealth_pubkey_hex, 'hex');
const stealthW5 = WalletContractV5R1.create({
  workchain: 0,
  publicKey: stealthPubkey,
  walletId: { networkGlobalId: -3 }, // TON Testnet
});
assert.equal(stealthW5.address.toRawString(), payment.raw_address, 'SDK W5 address matches @ton/ton Testnet W5');

const MINT_AMOUNT = 100_000_000n; // 100.00 tUSDT (6 decimals)
const COMMISSION = 1_000_000n;    // 1.00 tUSDT
const NET_AMOUNT = MINT_AMOUNT - COMMISSION; // 99.00 tUSDT

if (!LIVE) {
  // =========================================================================
  // SANDBOX MODE (local TVM verification)
  // =========================================================================
  console.log('=== [SANDBOX] Mode A Inline TEP-74 Stealth + Gasless W5 Relayer E2E ===');
  const blockchain = await Blockchain.create();
  const minterRelayer = await blockchain.treasury('minter_and_relayer');
  const finalDest = await blockchain.treasury('recipient_final_dest');

  const stealthJW = calcJettonWallet(stealthW5.address, minterRelayer.address);
  const destJW = calcJettonWallet(finalDest.address, minterRelayer.address);
  const relayerJW = calcJettonWallet(minterRelayer.address, minterRelayer.address);

  // 1. Mint 100.00 tUSDT to Stealth W5 with Mode A inline forward_payload (0x53544549)
  const mintRes = await minterRelayer.send({
    to: stealthJW.address,
    value: toNano('0.1'),
    init: stealthJW.init,
    body: buildMintInternalTransfer({
      amount: MINT_AMOUNT,
      minter: minterRelayer.address,
      responseDest: minterRelayer.address,
      forwardTonAmount: 1n, // 1 nanoTON triggers TEP-74 transfer_notification to stealth W5!
      inlinePayloadBytes: inlineBytes,
    }),
  });

  // 2. Discover stealth payment ONLY from the emitted TEP-74 transfer_notification (0x7362d09c)
  const stealthAddrBigInt = BigInt('0x' + stealthW5.address.hash.toString('hex'));
  const notifyTx = mintRes.transactions.find((t) => t.address === stealthAddrBigInt);
  assert.ok(notifyTx, 'Stealth W5 must receive TEP-74 transfer_notification');
  const inSlice = notifyTx.inMessage.body.beginParse();
  assert.equal(inSlice.loadUint(32), 0x7362d09c, 'Notification opcode must be TEP-74 0x7362d09c');
  inSlice.loadUintBig(64); // query_id
  assert.equal(inSlice.loadCoins(), MINT_AMOUNT, 'Notification amount == 100.00 tUSDT');
  inSlice.loadAddress(); // sender
  const fwdRef = inSlice.loadBit() ? inSlice.loadRef().beginParse() : inSlice;
  const fwdBytes = fwdRef.loadBuffer(38);

  const decodedInline = decodeInlineStealthPayload(fwdBytes);
  assert.ok(decodedInline, 'Must decode Mode A inline payload (0x53544549)');
  const packed = packAnnouncementsCompact([
    {
      ephemeral_pubkey_hex: decodedInline.ephemeral_pubkey_hex,
      view_tag: decodedInline.view_tag,
      stealth_address_hash_hex: stealthW5.address.hash.toString('hex'),
    },
  ]);
  const [match] = recipientSession.scanCompact(packed, 'testnet');
  assert.ok(match, 'Recipient must discover Mode A inline TEP-74 stealth payment');
  assert.equal(match.raw_address, payment.raw_address);
  console.log('[1/4] Mode A inline TEP-74 forward_payload discovered via transfer_notification (0 extra registry tx)');

  // Verify stealth W5 has ~0 TON (only the 1 nanoTON notification dust) and is NOT deployed
  const preState = await blockchain.getContract(stealthW5.address);
  assert.equal(preState.accountState?.type ?? 'uninit', 'uninit', 'Stealth W5 must still be uninitialized');
  assert.ok(preState.balance <= 10n, 'Stealth W5 must hold <= 10 nanoTON before gasless spend');

  // 3. Relayer builds gasless estimate -> Client enforces @obvel/sdk/gasless-guard -> WASM signs
  const estimate = buildGaslessEstimate({
    beginCell,
    stealthWalletAddress: stealthW5.address,
    stealthJettonWallet: stealthJW.address,
    destinationAddress: finalDest.address,
    relayerAddress: minterRelayer.address,
    netAmount: NET_AMOUNT,
    commission: COMMISSION,
  });

  verifyRelayerMessagesBeforeSign({
    Address,
    Cell,
    estimate,
    expectedWallet: stealthW5.address,
    expectedJettonWallet: stealthJW.address,
    expectedDest: finalDest.address,
    expectedNetAmount: NET_AMOUNT,
    walletUsdtBalance: MINT_AMOUNT,
  });
  console.log('[2/4] @obvel/sdk/gasless-guard verified every TEP-74 transfer cell pre-sign');

  const signedBody = await stealthW5.createTransfer({
    seqno: 0,
    authType: 'internal',
    timeout: estimate.valid_until,
    signer: recipientSession.createTonW5Signer(match.tweak_hex),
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
  verifyRelayerIntake(signedBody);

  // 4. Relayer sponsors deploy + gas for the 0-TON stealth W5 wallet!
  const relayRes = await minterRelayer.send({
    to: stealthW5.address,
    value: toNano('0.14'),
    init: stealthW5.init,
    body: signedBody,
  });
  const w5Tx = relayRes.transactions.find((t) => t.address === stealthAddrBigInt);
  assert.equal(w5Tx?.description.computePhase?.exitCode, 0, 'Gasless W5 deploy + CHKSIGNU exitCode == 0');

  const destData = await blockchain.runGetMethod(destJW.address, 'get_wallet_data');
  const relayerData = await blockchain.runGetMethod(relayerJW.address, 'get_wallet_data');
  const stealthData = await blockchain.runGetMethod(stealthJW.address, 'get_wallet_data');
  assert.equal(destData.stackReader.readBigNumber(), NET_AMOUNT, 'Destination must receive 99.00 tUSDT');
  assert.equal(relayerData.stackReader.readBigNumber(), COMMISSION, 'Relayer must receive 1.00 tUSDT commission');
  assert.equal(stealthData.stackReader.readBigNumber(), 0n, 'Stealth JettonWallet drained to 0');

  console.log('[3/4] Gasless Relayer deployed 0-TON Stealth W5 + executed CHKSIGNU (exitCode=0)');
  console.log('[4/4] Final balances: Destination = 99.00 tUSDT, Relayer = 1.00 tUSDT, Stealth = 0.00 tUSDT');
  recipientSession.dispose();
  console.log('\nSANDBOX MODE A INLINE JETTON + GASLESS W5 RELAY E2E PASSED!');
  process.exit(0);
}

// =========================================================================
// LIVE TON TESTNET MODE
// =========================================================================
console.log('=== [LIVE TON TESTNET] Mode A Inline TEP-74 Stealth + Gasless W5 Relayer E2E ===\n');

async function tonapi(urlPath, opts = {}) {
  for (let attempt = 0; attempt < 6; attempt++) {
    const res = await fetch(`${TONAPI_TESTNET}${urlPath}`, {
      ...opts,
      headers: { 'Content-Type': 'application/json', ...(opts.headers ?? {}) },
    });
    if (res.status === 429) {
      await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
      continue;
    }
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(`TONAPI ${urlPath} HTTP ${res.status}: ${txt.slice(0, 240)}`);
    }
    const text = await res.text();
    return text ? JSON.parse(text) : {};
  }
  throw new Error(`TONAPI ${urlPath} rate limited after retries`);
}

async function getSeqno(addrStr) {
  try {
    const r = await tonapi(`/v2/wallet/${encodeURIComponent(addrStr)}/seqno`);
    return Number(r.seqno ?? 0);
  } catch {
    return 0;
  }
}

async function waitForSeqno(addrStr, target, timeoutMs = 90000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const s = await getSeqno(addrStr);
    if (s >= target) return s;
    await new Promise((r) => setTimeout(r, 2500));
  }
  throw new Error(`Timed out waiting for seqno >= ${target} on ${addrStr}`);
}

async function getJettonBalance(jwAddrStr) {
  try {
    const r = await tonapi(`/v2/blockchain/accounts/${encodeURIComponent(jwAddrStr)}/methods/get_wallet_data`);
    if (r.exit_code !== 0) return null;
    return BigInt(r.stack?.[0]?.num ?? '0x0');
  } catch {
    return null;
  }
}

async function waitForJettonBalance(jwAddrStr, expected, timeoutMs = 90000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const bal = await getJettonBalance(jwAddrStr);
    if (bal === expected) return bal;
    await new Promise((r) => setTimeout(r, 2500));
  }
  throw new Error(`Timed out waiting for Jetton balance ${expected} on ${jwAddrStr}`);
}

async function sendExternalBoc(extMsg) {
  const boc = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString('base64');
  await tonapi('/v2/blockchain/message', { method: 'POST', body: JSON.stringify({ boc }) });
}

const funderPath = process.env.OBVEL_TESTNET_FUNDER ?? '/tmp/obvel-testnet-funder-v1.json';
if (!fs.existsSync(funderPath)) {
  console.error(`Missing Testnet funder key file at ${funderPath}`);
  process.exit(1);
}
const funderJson = JSON.parse(fs.readFileSync(funderPath, 'utf8'));
const kpFunder = keyPairFromSeed(Buffer.from(funderJson.seedHex, 'hex'));
const sponsorWallet = WalletContractV5R1.create({
  workchain: 0,
  publicKey: kpFunder.publicKey,
  walletId: { networkGlobalId: -3 },
});
const sponsorAddrStr = sponsorWallet.address.toString({ testOnly: true, bounceable: false });

// Fresh destination wallet (arbitrary valid Testnet address: recipient's own second derived address)
const destPayment = sdk.deriveStealthPayment(recipientSession.metaAddress, 'testnet');
const finalDestAddr = Address.parse(destPayment.raw_address);

const stealthJW = calcJettonWallet(stealthW5.address, sponsorWallet.address);
const destJW = calcJettonWallet(finalDestAddr, sponsorWallet.address);
const relayerJW = calcJettonWallet(sponsorWallet.address, sponsorWallet.address);

console.log('Sponsor / Minter / Relayer:', sponsorAddrStr);
console.log('Stealth W5 (0 TON target) :', payment.non_bounceable);
console.log('Stealth JettonWallet      :', stealthJW.address.toString({ testOnly: true }));
console.log('Final Destination         :', destPayment.non_bounceable);

// Step 1: Mint 100.00 tUSDT to Stealth W5 with Mode A inline forward_payload (0x53544549)
let seqno = await getSeqno(sponsorAddrStr);
const mintTransfer = sponsorWallet.createTransfer({
  seqno,
  secretKey: kpFunder.secretKey,
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: stealthJW.address,
      value: toNano('0.08'),
      init: stealthJW.init,
      bounce: false,
      body: buildMintInternalTransfer({
        amount: MINT_AMOUNT,
        minter: sponsorWallet.address,
        responseDest: sponsorWallet.address,
        forwardTonAmount: 1n, // 1 nanoTON triggers TEP-74 transfer_notification!
        inlinePayloadBytes: inlineBytes,
      }),
    }),
  ],
});
await sendExternalBoc(external({ to: sponsorWallet.address, body: mintTransfer }));
console.log(`\n[1/4] Broadcasted TEP-74 mint with Mode A inline forward_payload (seqno ${seqno})...`);
await waitForSeqno(sponsorAddrStr, seqno + 1);
await waitForJettonBalance(stealthJW.address.toString({ testOnly: true }), MINT_AMOUNT);

// Fetch the live Testnet transfer_notification tx on stealthW5 from TONAPI!
await new Promise((r) => setTimeout(r, 3000));
const stealthTxs = await tonapi(
  `/v2/blockchain/accounts/${encodeURIComponent(payment.non_bounceable)}/transactions?limit=5`
);
let notifyTxHash = null;
let discoveredMatch = null;
for (const tx of stealthTxs.transactions ?? []) {
  const rawBodyHex = tx.in_msg?.raw_body;
  if (!rawBodyHex) continue;
  try {
    const s = Cell.fromHex(rawBodyHex).beginParse();
    if (s.loadUint(32) !== 0x7362d09c) continue; // TEP-74 transfer_notification
    s.loadUintBig(64);
    const amt = s.loadCoins();
    s.loadAddress();
    const fwdSlice = s.loadBit() ? s.loadRef().beginParse() : s;
    const fwdBytes = fwdSlice.loadBuffer(38);
    const decoded = decodeInlineStealthPayload(fwdBytes);
    if (!decoded) continue;
    const packed = packAnnouncementsCompact([
      {
        ephemeral_pubkey_hex: decoded.ephemeral_pubkey_hex,
        view_tag: decoded.view_tag,
        stealth_address_hash_hex: stealthW5.address.hash.toString('hex'),
      },
    ]);
    const [m] = recipientSession.scanCompact(packed, 'testnet');
    if (m && amt === MINT_AMOUNT) {
      notifyTxHash = tx.hash;
      discoveredMatch = m;
      break;
    }
  } catch {
    // skip non-matching messages
  }
}
assert.ok(discoveredMatch && notifyTxHash, 'Failed to discover Mode A inline TEP-74 notification on live Testnet');
console.log('[2/4] Discovered Mode A inline TEP-74 transfer_notification LIVE on Testnet!');
console.log('      Notification tx hash:', notifyTxHash);

// Verify stealth W5 is still uninitialized & holds ~0 TON
const preAcct = await tonapi(`/v2/accounts/${encodeURIComponent(payment.non_bounceable)}`);
console.log(`      Stealth W5 status before gasless spend: ${preAcct.status}, balance = ${preAcct.balance} nanoTON`);
assert.equal(preAcct.status, 'uninit', 'Stealth W5 must still be uninit before gasless relay');

// Step 3: Build gasless estimate -> enforce @obvel/sdk/gasless-guard -> WASM sign -> Relayer sponsors!
const estimate = buildGaslessEstimate({
  beginCell,
  stealthWalletAddress: stealthW5.address,
  stealthJettonWallet: stealthJW.address,
  destinationAddress: finalDestAddr,
  relayerAddress: sponsorWallet.address,
  netAmount: NET_AMOUNT,
  commission: COMMISSION,
});
verifyRelayerMessagesBeforeSign({
  Address,
  Cell,
  estimate,
  expectedWallet: stealthW5.address,
  expectedJettonWallet: stealthJW.address,
  expectedDest: finalDestAddr,
  expectedNetAmount: NET_AMOUNT,
  walletUsdtBalance: MINT_AMOUNT,
});

const signedBody = await stealthW5.createTransfer({
  seqno: 0,
  authType: 'internal',
  timeout: estimate.valid_until,
  signer: recipientSession.createTonW5Signer(discoveredMatch.tweak_hex),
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
verifyRelayerIntake(signedBody);

seqno = await getSeqno(sponsorAddrStr);
const relayTransfer = sponsorWallet.createTransfer({
  seqno,
  secretKey: kpFunder.secretKey,
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: stealthW5.address,
      value: toNano('0.15'), // Relayer sponsors W5 deploy + both TEP-74 transfers
      init: stealthW5.init,
      bounce: false,
      body: signedBody,
    }),
  ],
});
await sendExternalBoc(external({ to: sponsorWallet.address, body: relayTransfer }));
console.log(`\n[3/4] Relayer broadcasted gasless W5 deploy + TEP-74 withdrawal (seqno ${seqno})...`);
await waitForSeqno(sponsorAddrStr, seqno + 1);
await waitForJettonBalance(destJW.address.toString({ testOnly: true }), NET_AMOUNT);
await waitForJettonBalance(stealthJW.address.toString({ testOnly: true }), 0n);

await new Promise((r) => setTimeout(r, 3000));
const postTxs = await tonapi(
  `/v2/blockchain/accounts/${encodeURIComponent(payment.non_bounceable)}/transactions?limit=5`
);
const gaslessW5Tx = (postTxs.transactions ?? []).find(
  (tx) => tx.hash !== notifyTxHash && tx.compute_phase?.exit_code === 0
);
assert.ok(gaslessW5Tx, 'Expected confirmed gasless W5 transaction with exit_code=0');

const postAcct = await tonapi(`/v2/accounts/${encodeURIComponent(payment.non_bounceable)}`);
const destBal = await getJettonBalance(destJW.address.toString({ testOnly: true }));
const relayerBal = await getJettonBalance(relayerJW.address.toString({ testOnly: true }));

const proof = {
  network: 'TON Testnet',
  executedAt: new Date().toISOString(),
  mode: 'Mode A Inline TEP-74 forward_payload (0x53544549) + Gasless W5 Relayer (0x73696e74)',
  jettonWalletCodeHash,
  stealthW5Address: payment.non_bounceable,
  stealthJettonWallet: stealthJW.address.toString({ testOnly: true }),
  finalDestination: destPayment.non_bounceable,
  finalDestinationJettonWallet: destJW.address.toString({ testOnly: true }),
  relayerAddress: sponsorAddrStr,
  preGaslessW5Status: preAcct.status,
  preGaslessW5BalanceNano: String(preAcct.balance),
  postGaslessW5Status: postAcct.status,
  mintedMicroUnits: MINT_AMOUNT.toString(),
  receivedNetMicroUnits: destBal?.toString(),
  relayerCommissionMicroUnits: relayerBal?.toString(),
  transactions: {
    modeAInlineTransferNotification: notifyTxHash,
    gaslessW5DeployAndJettonSpend: gaslessW5Tx.hash,
  },
};

fs.writeFileSync(path.join(__dirname, 'testnet-jetton-proof.json'), JSON.stringify(proof, null, 2) + '\n');
console.log('[4/4] LIVE TON TESTNET JETTON + GASLESS W5 E2E CONFIRMED!');
console.log('      Gasless W5 tx hash   :', gaslessW5Tx.hash);
console.log('      Destination received :', Number(destBal) / 1e6, 'tUSDT');
console.log('      Relayer commission   :', Number(relayerBal) / 1e6, 'tUSDT');
console.log('      Proof saved to       : scripts/testnet-jetton-proof.json');
recipientSession.dispose();
