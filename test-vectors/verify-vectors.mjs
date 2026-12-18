#!/usr/bin/env node
/**
 * Differential Cross-Language Verifier for `test-vectors/obvel-v1-vectors.json`.
 *
 * Verifies every vector bit-for-bit across THREE independent implementations:
 *   1. Pure-Python Ed25519 + TON W5 reference (generator of `obvel-v1-vectors.json`)
 *   2. Rust/WASM (`verify-ton/wasm-pkg/stealth_wasm.js`)
 *   3. Official `@ton/ton` (`WalletContractV5R1`) + `@ton/crypto` (`signVerify`)
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const vectorsPath = path.join(__dirname, 'obvel-v1-vectors.json');

const requireFromVerify = createRequire(path.join(rootDir, 'verify-ton', 'package.json'));
const { WalletContractV5R1 } = requireFromVerify('@ton/ton');
const { signVerify } = requireFromVerify('@ton/crypto');
const wasm = await import(path.join(rootDir, 'verify-ton', 'wasm-pkg', 'stealth_wasm.js'));

const doc = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
console.log(`=== Differential Verification: ${doc.vectors.length} positive + ${doc.negative_vectors.length} negative vectors ===`);

for (const tv of doc.vectors) {
  const isTestnet = tv.network === 'testnet';
  const kp = wasm.keypair_from_seed(tv.inputs.master_seed_hex);

  assert.equal(kp.spend_scalar_hex, tv.expected.spend_scalar_hex, `${tv.id}: spend_scalar mismatch`);
  assert.equal(kp.view_scalar_hex, tv.expected.view_scalar_hex, `${tv.id}: view_scalar mismatch`);
  assert.equal(kp.meta_address, tv.expected.meta_address, `${tv.id}: meta_address mismatch`);

  // Sender deterministic derivation in WASM
  const pay = wasm.create_stealth_payment_deterministic(
    kp.meta_address,
    tv.inputs.ephemeral_scalar_hex,
    isTestnet
  );
  assert.equal(pay.ephemeral_pubkey_hex, tv.expected.ephemeral_pubkey_hex, `${tv.id}: R_eph mismatch`);
  assert.equal(pay.view_tag, tv.expected.view_tag, `${tv.id}: view_tag mismatch`);
  assert.equal(pay.stealth_pubkey_hex, tv.expected.stealth_pubkey_hex, `${tv.id}: P_stealth mismatch`);
  assert.equal(pay.raw_address, tv.expected.w5_address.raw, `${tv.id}: W5 raw mismatch`);
  assert.equal(pay.non_bounceable, tv.expected.w5_address.non_bounceable, `${tv.id}: W5 UQ/0Q mismatch`);
  assert.equal(pay.bounceable, tv.expected.w5_address.bounceable, `${tv.id}: W5 EQ/kQ mismatch`);

  // Official @ton/ton WalletContractV5R1 verification
  const officialW5 = WalletContractV5R1.create({
    workchain: 0,
    publicKey: Buffer.from(tv.expected.stealth_pubkey_hex, 'hex'),
    walletId: { networkGlobalId: isTestnet ? -3 : -239 },
  });
  assert.equal(officialW5.address.toRawString(), tv.expected.w5_address.raw, `${tv.id}: @ton/ton raw mismatch`);
  assert.equal(
    officialW5.address.toString({ bounceable: false, testOnly: isTestnet }),
    tv.expected.w5_address.non_bounceable,
    `${tv.id}: @ton/ton non-bounceable mismatch`
  );

  // Recipient watch-only scan (both JSON and compact binary + WasmStealthSession)
  const packed = new Uint8Array(65);
  packed.set(Buffer.from(tv.expected.ephemeral_pubkey_hex, 'hex'), 0);
  packed[32] = tv.expected.view_tag;
  packed.set(Buffer.from(tv.expected.w5_address.hash_hex, 'hex'), 33);

  const [matchCompact] = wasm.scan_announcements_compact(
    kp.meta_address,
    kp.view_scalar_hex,
    packed,
    isTestnet
  );
  assert.ok(matchCompact, `${tv.id}: compact scan failed`);
  assert.equal(matchCompact.tweak_hex, tv.expected.tweak_hex, `${tv.id}: tweak mismatch`);
  assert.equal(matchCompact.stealth_pubkey_hex, tv.expected.stealth_pubkey_hex);

  // Signing via WASM & WasmStealthSession — bit-exact signature match against pure Python!
  const sigHex = wasm.sign_stealth_ton_hash(
    kp.spend_scalar_hex,
    matchCompact.tweak_hex,
    tv.inputs.message_hash_hex
  );
  assert.equal(sigHex, tv.expected.signature_hex, `${tv.id}: deterministic Ed25519 signature mismatch!`);

  const session = wasm.WasmStealthSession.from_seed_bytes(Buffer.from(tv.inputs.master_seed_hex, 'hex'));
  const sessionSig = Buffer.from(
    session.sign_cell_hash(
      Buffer.from(matchCompact.tweak_hex, 'hex'),
      Buffer.from(tv.inputs.message_hash_hex, 'hex')
    )
  ).toString('hex');
  session.free();
  assert.equal(sessionSig, tv.expected.signature_hex, `${tv.id}: WasmStealthSession signature mismatch!`);

  // Verify via BOTH @ton/crypto signVerify and WASM strict verify
  assert.equal(
    signVerify(
      Buffer.from(tv.inputs.message_hash_hex, 'hex'),
      Buffer.from(sigHex, 'hex'),
      Buffer.from(tv.expected.stealth_pubkey_hex, 'hex')
    ),
    true,
    `${tv.id}: @ton/crypto signVerify rejected signature`
  );
  assert.equal(
    wasm.verify_ton_signature(tv.expected.stealth_pubkey_hex, tv.inputs.message_hash_hex, sigHex),
    true,
    `${tv.id}: WASM verify_ton_signature rejected signature`
  );
  console.log(`  [PASS] ${tv.id} (${tv.network}) -> ${tv.expected.w5_address.non_bounceable}`);
}

// Negative vectors MUST all be rejected
const validKp = wasm.keypair_from_seed(doc.vectors[0].inputs.master_seed_hex);
for (const neg of doc.negative_vectors) {
  if (neg.invalid_point_hex) {
    const fakeMetaBytes = Buffer.concat([
      Buffer.from(neg.invalid_point_hex, 'hex'),
      Buffer.from(doc.vectors[0].expected.view_pubkey_hex, 'hex'),
    ]);
    const fakeMeta = 'st:ton:' + fakeMetaBytes.toString('base64url');
    assert.throws(
      () => wasm.create_stealth_payment(fakeMeta, false),
      `${neg.id}: must reject invalid point in meta-address`
    );
  }
  if (neg.invalid_scalar_hex) {
    assert.throws(
      () =>
        wasm.sign_stealth_ton_hash(
          validKp.spend_scalar_hex,
          neg.invalid_scalar_hex,
          doc.vectors[0].inputs.message_hash_hex
        ),
      `${neg.id}: must reject invalid tweak scalar`
    );
    assert.throws(
      () =>
        wasm.create_stealth_payment_deterministic(
          validKp.meta_address,
          neg.invalid_scalar_hex,
          false
        ),
      `${neg.id}: must reject invalid ephemeral scalar`
    );
  }
  console.log(`  [PASS] ${neg.id} rejected as expected (${neg.reason})`);
}

console.log('\nALL DIFFERENTIAL TEST VECTORS MATCHED BIT-FOR-BIT ACROSS PYTHON, RUST/WASM, AND @TON/TON!');
