#!/usr/bin/env node
/**
 * Live TON Testnet & Mainnet Infrastructure Capability Probe for Obvel.
 *
 * Strictly read-only / non-spending live network checks (zero real funds spent, zero contracts deployed):
 *  1. Verifies Obvel WASM derived Testnet/Mainnet W5 addresses against live TONAPI & Toncenter.
 *  2. Inspects live `/v2/gasless/config` on both Testnet and Mainnet (exposing real Testnet jetton gaps).
 *  3. Probes live `/v2/gasless/estimate/{master}` with a derived stealth W5 pubkey & address to record
 *     exact relayer constraints (minimum balance, undeployed wallet handling, supported jettons).
 *  4. Probes live `/v2/traces/emulate` with a real WASM-signed WalletContractV5R1 external deploy BoC
 *     to confirm live TONAPI node parsing & signature verification pipeline.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const requireVerify = createRequire(path.join(rootDir, 'verify-ton', 'package.json'));
const { Address, Cell, SendMode, beginCell, external, internal, storeMessage, storeMessageRelaxed, toNano } =
  requireVerify('@ton/core');
const { WalletContractV5R1 } = requireVerify('@ton/ton');
const wasm = await import(path.join(rootDir, 'verify-ton', 'wasm-pkg', 'stealth_wasm.js'));

const USDT_MAINNET = '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';
const USDT_TESTNET = 'kQD0GKBM8ZbryVk2aESmzfU6b9b_8era_IkvBSELujFZPsyy';

// Deterministic test seed so anyone can reproduce the exact probe addresses
const seedHex = '42'.repeat(32);
const ephHex = '07' + '00'.repeat(31);
const kp = wasm.keypair_from_seed(seedHex);

const payTestnet = wasm.create_stealth_payment_deterministic(kp.meta_address, ephHex, true);
const payMainnet = wasm.create_stealth_payment_deterministic(kp.meta_address, ephHex, false);

const report = {
  timestamp: new Date().toISOString(),
  derivedAddresses: {
    testnet: {
      raw: payTestnet.raw_address,
      nonBounceable: payTestnet.non_bounceable,
      stealthPubkeyHex: payTestnet.stealth_pubkey_hex,
    },
    mainnet: {
      raw: payMainnet.raw_address,
      nonBounceable: payMainnet.non_bounceable,
      stealthPubkeyHex: payMainnet.stealth_pubkey_hex,
    },
  },
  probes: {},
};

// Probe 1: Live Testnet account resolution on TONAPI + Toncenter
console.log('1. Probing live Testnet account parsing (TONAPI + Toncenter)...');
const [tonapiAcc, toncenterAcc] = await Promise.all([
  fetch(`https://testnet.tonapi.io/v2/accounts/${encodeURIComponent(payTestnet.non_bounceable)}`).then(async (r) => ({
    status: r.status,
    body: await r.json(),
  })),
  fetch(
    `https://testnet.toncenter.com/api/v2/getAddressInformation?address=${encodeURIComponent(payTestnet.non_bounceable)}`
  ).then(async (r) => ({
    status: r.status,
    body: await r.json(),
  })),
]);
report.probes.testnetAccountLookup = {
  tonapiStatus: tonapiAcc.status,
  tonapiAddressRaw: tonapiAcc.body?.address,
  tonapiAccountStatus: tonapiAcc.body?.status,
  toncenterStatus: toncenterAcc.status,
  toncenterOk: toncenterAcc.body?.ok,
  toncenterState: toncenterAcc.body?.result?.state,
};
console.log('   TONAPI   :', tonapiAcc.status, tonapiAcc.body?.address, tonapiAcc.body?.status);
console.log('   Toncenter:', toncenterAcc.status, 'ok=', toncenterAcc.body?.ok, 'state=', toncenterAcc.body?.result?.state);

// Probe 2: Live Gasless Config on Testnet vs Mainnet
console.log('2. Probing live /v2/gasless/config (Testnet vs Mainnet)...');
const [glTestnet, glMainnet] = await Promise.all([
  fetch('https://testnet.tonapi.io/v2/gasless/config').then((r) => r.json()),
  fetch('https://tonapi.io/v2/gasless/config').then((r) => r.json()),
]);
const testnetUsdtRaw = Address.parse(USDT_TESTNET).toRawString();
report.probes.gaslessConfig = {
  testnetRelay: glTestnet.relay_address,
  testnetJettonCount: glTestnet.gas_jettons?.length ?? 0,
  testnetHasTestnetUsdt: (glTestnet.gas_jettons ?? []).some((j) => j.master_id === testnetUsdtRaw),
  testnetHasMainnetUsdt: (glTestnet.gas_jettons ?? []).some((j) => j.master_id === USDT_MAINNET),
  mainnetRelay: glMainnet.relay_address,
  mainnetJettonCount: glMainnet.gas_jettons?.length ?? 0,
  mainnetHasMainnetUsdt: (glMainnet.gas_jettons ?? []).some((j) => j.master_id === USDT_MAINNET),
};
console.log('   Testnet gasless has Testnet USDT:', report.probes.gaslessConfig.testnetHasTestnetUsdt);
console.log('   Testnet gasless has Mainnet USDT:', report.probes.gaslessConfig.testnetHasMainnetUsdt);
console.log('   Mainnet gasless has Mainnet USDT:', report.probes.gaslessConfig.mainnetHasMainnetUsdt);

// Probe 3: Live /v2/gasless/estimate against undeployed stealth W5 wallet with FULL TEP-74 transfer
console.log('3. Probing live /v2/gasless/estimate on Mainnet & Testnet with full TEP-74 Jetton transfer...');
const sampleDest = Address.parse('UQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJKZ');
const fullTep74Body = beginCell()
  .storeUint(0x0f8a7ea5, 32) // TEP-74 transfer
  .storeUint(0, 64) // query_id
  .storeCoins(1_000_000n) // 1.00 USDT
  .storeAddress(sampleDest) // destination
  .storeAddress(Address.parse(payMainnet.raw_address)) // response_destination
  .storeBit(false) // no custom_payload
  .storeCoins(1n) // 1 nanoton forward_ton_amount
  .storeBit(false) // no forward_payload
  .endCell();
const dummyMsg = internal({
  to: Address.parse(payMainnet.raw_address),
  value: toNano('0.05'),
  bounce: true,
  body: fullTep74Body,
});
const dummyBocHex = beginCell().store(storeMessageRelaxed(dummyMsg)).endCell().toBoc().toString('hex');

const [estMainnet, estTestnet] = await Promise.all([
  fetch(`https://tonapi.io/v2/gasless/estimate/${encodeURIComponent(USDT_MAINNET)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_address: payMainnet.raw_address,
      wallet_public_key: payMainnet.stealth_pubkey_hex,
      throw_error_if_not_enough_jettons: false,
      messages: [{ boc: dummyBocHex }],
    }),
  }).then(async (r) => ({ status: r.status, body: await r.text() })),
  fetch(`https://testnet.tonapi.io/v2/gasless/estimate/${encodeURIComponent(USDT_TESTNET)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_address: payTestnet.raw_address,
      wallet_public_key: payTestnet.stealth_pubkey_hex,
      throw_error_if_not_enough_jettons: false,
      messages: [{ boc: dummyBocHex }],
    }),
  }).then(async (r) => ({ status: r.status, body: await r.text() })),
]);
report.probes.gaslessEstimate = {
  mainnetUndeployed: { status: estMainnet.status, body: estMainnet.body.slice(0, 500) },
  testnetUsdtUndeployed: { status: estTestnet.status, body: estTestnet.body.slice(0, 500) },
};
console.log('   Mainnet estimate (undeployed stealth W5):', estMainnet.status, estMainnet.body.slice(0, 220));
console.log('   Testnet estimate (Testnet USDT)         :', estTestnet.status, estTestnet.body.slice(0, 220));

// Probe 4: Live TONAPI /v2/traces/emulate on Testnet with a real WASM-signed W5 external deploy BoC
console.log('4. Probing live testnet.tonapi.io/v2/traces/emulate with WASM-signed W5 external BoC...');
const [match] = wasm.scan_announcements_batch(
  kp.meta_address,
  kp.view_scalar_hex,
  [
    {
      ephemeral_pubkey_hex: payTestnet.ephemeral_pubkey_hex,
      view_tag: payTestnet.view_tag,
      stealth_address_hash_hex: payTestnet.raw_address.split(':')[1],
    },
  ],
  true
);
const w5 = WalletContractV5R1.create({
  workchain: 0,
  publicKey: Buffer.from(payTestnet.stealth_pubkey_hex, 'hex'),
  walletId: { networkGlobalId: -3 },
});
const signedBody = await w5.createTransfer({
  seqno: 0,
  authType: 'external',
  signer: async (cell) => {
    const sigHex = wasm.sign_stealth_ton_hash(kp.spend_scalar_hex, match.tweak_hex, cell.hash().toString('hex'));
    return Buffer.from(sigHex, 'hex');
  },
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [
    internal({
      to: w5.address,
      value: toNano('0.01'),
      bounce: false,
    }),
  ],
});
const extMsg = external({ to: w5.address, init: w5.init, body: signedBody });
const extBocBase64 = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString('base64');

const emuRes = await fetch('https://testnet.tonapi.io/v2/traces/emulate', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ boc: extBocBase64, ignore_signature_check: false }),
}).then(async (r) => ({ status: r.status, body: await r.text() }));

report.probes.testnetEmulate = {
  status: emuRes.status,
  body: emuRes.body.slice(0, 500),
};
console.log('   Testnet emulate:', emuRes.status, emuRes.body.slice(0, 260));

const outPath = path.join(rootDir, 'scripts', 'testnet-probe-results.json');
fs.writeFileSync(outPath, JSON.stringify(report, null, 2) + '\n');
console.log(`\nSaved live probe results -> ${outPath}`);
