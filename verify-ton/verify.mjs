import assert from 'node:assert/strict';
import { WalletContractV5R1 } from '@ton/ton';
import { beginCell } from '@ton/core';
import { signVerify } from '@ton/crypto';
import * as wasm from './wasm-pkg/stealth_wasm.js';

console.log('=== TON Stealth Protocol: WASM <-> Official @ton/ton Cross-Verification ===\n');

// 1. Keypair generation in WASM
const kp = wasm.generate_keypair();
console.log('Generated Stealth Meta-Address:', kp.meta_address);
assert.ok(kp.meta_address.startsWith('st:ton:'), 'meta address prefix');

// 2. Sender derives one-time Mainnet & Testnet stealth Wallet W5 addresses in WASM
for (const isTestnet of [false, true]) {
  const payment = wasm.create_stealth_payment(kp.meta_address, isTestnet);
  const stealthPkBuf = Buffer.from(payment.stealth_pubkey_hex, 'hex');

  const officialW5 = WalletContractV5R1.create({
    workchain: 0,
    publicKey: stealthPkBuf,
    walletId: { networkGlobalId: isTestnet ? -3 : -239 },
  });

  const expectedRaw = officialW5.address.toRawString();
  const expectedUQ = officialW5.address.toString({ bounceable: false, testOnly: isTestnet });
  const expectedEQ = officialW5.address.toString({ bounceable: true, testOnly: isTestnet });

  assert.equal(payment.raw_address, expectedRaw, 'raw address must match @ton/ton');
  assert.equal(payment.non_bounceable, expectedUQ, 'non-bounceable address must match @ton/ton');
  assert.equal(payment.bounceable, expectedEQ, 'bounceable address must match @ton/ton');

  console.log(
    `[${isTestnet ? 'TESTNET' : 'MAINNET'}] Exact WalletContractV5R1 match: ${payment.non_bounceable}`
  );

  // 3. Recipient scans a batch of 1,000 announcements (999 noise + 1 real) in WASM
  const announcements = [];
  const stranger = wasm.generate_keypair();
  for (let i = 0; i < 999; i++) {
    const noise = wasm.create_stealth_payment(stranger.meta_address, isTestnet);
    announcements.push({
      ephemeral_pubkey_hex: noise.ephemeral_pubkey_hex,
      view_tag: noise.view_tag,
      stealth_address_hash_hex: noise.raw_address.split(':')[1],
    });
  }
  announcements.push({
    ephemeral_pubkey_hex: payment.ephemeral_pubkey_hex,
    view_tag: payment.view_tag,
    stealth_address_hash_hex: payment.raw_address.split(':')[1],
  });

  const t0 = performance.now();
  const matches = wasm.scan_announcements_batch(
    kp.meta_address,
    kp.view_scalar_hex,
    announcements,
    isTestnet
  );
  const dt = (performance.now() - t0).toFixed(2);

  assert.equal(matches.length, 1, 'must find exactly 1 matching payment');
  assert.equal(matches[0].index, 999, 'must match index 999');
  assert.equal(matches[0].non_bounceable, expectedUQ);
  console.log(
    `[${isTestnet ? 'TESTNET' : 'MAINNET'}] Scanned 1,000 announcements in WASM in ${dt} ms (found 1/1)`
  );

  // 4. Build a realistic TON Wallet V5R1 signing message cell, hash it, sign in WASM,
  //    and verify using official @ton/crypto signVerify (identical to TVM CHKSIGNU)!
  const signingBody = beginCell()
    .storeUint(0x73696e74, 32) // w5 signed_internal opcode (gasless!)
    .storeUint(isTestnet ? 0x7ffffffd : 0x7fffff11, 32) // wallet_id
    .storeUint(Math.floor(Date.now() / 1000) + 300, 32) // valid_until
    .storeUint(0, 32) // seqno
    .storeBit(false) // empty actions for hash test
    .endCell();

  const cellHash = signingBody.hash();
  const sigHex = wasm.sign_stealth_ton_hash(
    kp.spend_scalar_hex,
    matches[0].tweak_hex,
    cellHash.toString('hex')
  );
  const sigBuf = Buffer.from(sigHex, 'hex');

  const tonCryptoValid = signVerify(cellHash, sigBuf, stealthPkBuf);
  assert.equal(tonCryptoValid, true, '@ton/crypto signVerify MUST accept raw-scalar stealth sig');

  const wasmStrictValid = wasm.verify_ton_signature(
    payment.stealth_pubkey_hex,
    cellHash.toString('hex'),
    sigHex
  );
  assert.equal(wasmStrictValid, true, 'WASM verify_strict MUST accept sig');

  console.log(
    `[${isTestnet ? 'TESTNET' : 'MAINNET'}] Raw-scalar Ed25519 signature VERIFIED by official @ton/crypto signVerify!\n`
  );
}

console.log('ALL CROSS-VERIFICATION CHECKS PASSED 100%!');
