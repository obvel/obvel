#!/usr/bin/env node
/**
 * Minimal Wallet / Payment Service Integration Example using `@obvel/sdk` + `@ton/ton`.
 * Demonstrates the entire stealth lifecycle in <30 lines of integration code.
 */
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { ObvelSDK, packAnnouncementsCompact } from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireVerify = createRequire(path.resolve(__dirname, '../../../verify-ton/package.json'));
const { WalletContractV5R1, internal, SendMode, toNano } = requireVerify('@ton/ton');

// 1. Initialize Obvel SDK & WASM-resident recipient session (keys never leave WASM memory)
const obvel = await ObvelSDK.loadNode();
const recipient = obvel.createSession();

try {
  // 2. Sender derives a one-time TON Wallet V5R1 stealth address from `st:ton:...`
  const payment = obvel.deriveStealthPayment(recipient.metaAddress, 'mainnet');

  // 3. Recipient scans compact 65-byte announcement stream (zero JSON overhead)
  const packed = packAnnouncementsCompact([
    {
      ephemeral_pubkey_hex: payment.ephemeral_pubkey_hex,
      view_tag: payment.view_tag,
      stealth_address_hash_hex: payment.raw_address.split(':')[1],
    },
  ]);
  const [match] = recipient.scanCompact(packed, 'mainnet');
  assert.equal(match.non_bounceable, payment.non_bounceable);

  // 4. Sign a standard WalletContractV5R1 transfer using the 1-line drop-in W5 signer
  const w5 = WalletContractV5R1.create({
    workchain: 0,
    publicKey: Buffer.from(match.stealth_pubkey_hex, 'hex'),
  });
  const signedTransfer = await w5.createTransfer({
    seqno: 0,
    authType: 'internal', // gasless-ready W5 signed_internal body
    signer: recipient.createTonW5Signer(match.tweak_hex),
    sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
    messages: [internal({ to: w5.address, value: toNano('1'), bounce: false })],
  });

  console.log('SDK Integration OK!');
  console.log('  Meta-Address     :', recipient.metaAddress);
  console.log('  Stealth W5 Addr  :', match.non_bounceable);
  console.log('  Signed W5 Body   :', signedTransfer.hash().toString('hex'));
} finally {
  // 5. Explicitly zeroize WASM key session memory
  recipient.dispose();
}
