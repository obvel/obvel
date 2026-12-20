#!/usr/bin/env node
/**
 * Obvel 20-line Wallet Integration Quickstart (Mode A Inline TEP-74 Stealth + W5 Signer).
 * Run: `node examples/quickstart/index.mjs`
 */

import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import {
  ObvelSDK,
  encodeInlineStealthPayload,
  decodeInlineStealthPayload,
  packAnnouncementsCompact,
} from '../../sdk/typescript/src/index.mjs';

const requireVerify = createRequire(new URL('../../verify-ton/package.json', import.meta.url));
const { WalletContractV5R1, SendMode, internal, toNano } = requireVerify('@ton/ton');

const sdk = await ObvelSDK.loadNode();

// 1. Recipient creates a WASM-resident session (keys zeroized on dispose())
const recipient = sdk.createSession();

// 2. Sender derives a one-time W5 stealth address + 38-byte Mode A inline forward_payload
const payment = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
const inlinePayload = encodeInlineStealthPayload(payment.ephemeral_pubkey_hex, payment.view_tag);

// 3. Recipient parses the 38-byte forward_payload from transfer_notification & scans watch-only
const parsed = decodeInlineStealthPayload(inlinePayload);
const packed = packAnnouncementsCompact([
  { ...parsed, stealth_address_hash_hex: payment.raw_address.split(':')[1] },
]);
const [match] = recipient.scanCompact(packed, 'mainnet');
assert.equal(match.non_bounceable, payment.non_bounceable);

// 4. Recipient signs a standard @ton/ton WalletContractV5R1 transfer with drop-in signer
const w5 = WalletContractV5R1.create({
  workchain: 0,
  publicKey: Buffer.from(match.stealth_pubkey_hex, 'hex'),
});
const signedTransfer = await w5.createTransfer({
  seqno: 0,
  signer: recipient.createTonW5Signer(match.tweak_hex),
  sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
  messages: [internal({ to: w5.address, value: toNano('0.05'), bounce: false })],
});

console.log('Recipient meta-address :', recipient.metaAddress);
console.log('Derived W5 stealth addr:', payment.non_bounceable);
console.log('Mode A inline payload  :', Buffer.from(inlinePayload).toString('hex'), `(${inlinePayload.length} bytes)`);
console.log('Signed W5 cell hash    :', signedTransfer.hash().toString('hex'));

recipient.dispose();
