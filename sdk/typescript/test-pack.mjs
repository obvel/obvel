#!/usr/bin/env node
/**
 * Clean-room tarball verification for `@obvel/sdk`.
 *
 * Packs `sdk/typescript` into a real `.tgz` archive, unpacks it into an isolated `/tmp` directory
 * completely outside the monorepo, and verifies that an external developer can import BOTH
 * `@obvel/sdk` and `@obvel/sdk/gasless-guard` with zero monorepo paths.
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../..');
const wasmNodeDir = path.join(__dirname, 'wasm/node');
const wasmWebDir = path.join(__dirname, 'wasm/web');

// Reuse existing built WASM artifacts if present (or require `npm run build:wasm`)
if (!fs.existsSync(path.join(wasmNodeDir, 'stealth_wasm.js'))) {
  const srcNode = path.join(repoRoot, 'verify-ton/wasm-pkg');
  const srcWeb = path.join(repoRoot, 'miniapp/src/wasm');
  assert.ok(
    fs.existsSync(path.join(srcNode, 'stealth_wasm.js')),
    'Build WASM first (`npm run build:wasm`)'
  );
  fs.mkdirSync(wasmNodeDir, { recursive: true });
  fs.mkdirSync(wasmWebDir, { recursive: true });
  for (const f of ['stealth_wasm.js', 'stealth_wasm_bg.wasm', 'stealth_wasm.d.ts']) {
    if (fs.existsSync(path.join(srcNode, f))) {
      fs.copyFileSync(path.join(srcNode, f), path.join(wasmNodeDir, f));
    }
    if (fs.existsSync(path.join(srcWeb, f))) {
      fs.copyFileSync(path.join(srcWeb, f), path.join(wasmWebDir, f));
    }
  }
}
fs.writeFileSync(path.join(wasmNodeDir, 'package.json'), JSON.stringify({ type: 'commonjs' }) + '\n');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'obvel-sdk-pack-'));
let tgzPath = null;
try {
  const packOut = execFileSync('npm', ['pack', '--pack-destination', tmpDir], {
    cwd: __dirname,
    encoding: 'utf8',
    env: { ...process.env, npm_config_cache: path.join(tmpDir, 'npm-cache') },
  }).trim();
  const tgzName = packOut.split('\n').pop().trim();
  tgzPath = path.join(tmpDir, tgzName);
  assert.ok(fs.existsSync(tgzPath), `Expected packed tarball at ${tgzPath}`);

  // Unpack into isolated consumer node_modules/@obvel/sdk
  const pkgRoot = path.join(tmpDir, 'consumer/node_modules/@obvel/sdk');
  fs.mkdirSync(pkgRoot, { recursive: true });
  execFileSync('tar', ['-xzf', tgzPath, '-C', pkgRoot, '--strip-components=1']);

  // Verify bundled files exist inside tarball
  assert.ok(fs.existsSync(path.join(pkgRoot, 'wasm/node/stealth_wasm_bg.wasm')));
  assert.ok(fs.existsSync(path.join(pkgRoot, 'wasm/web/stealth_wasm_bg.wasm')));
  assert.ok(fs.existsSync(path.join(pkgRoot, 'README.md')));

  // Run isolated consumer script (zero access to monorepo)
  const consumerScript = path.join(tmpDir, 'consumer/run.mjs');
  fs.writeFileSync(
    consumerScript,
    `
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  ObvelSDK,
  encodeInlineStealthPayload,
  decodeInlineStealthPayload,
  packAnnouncementsCompact,
} from '@obvel/sdk';
import { TEP74_TRANSFER_OPCODE, MAX_GASLESS_COMMISSION_MICRO_USDT } from '@obvel/sdk/gasless-guard';

assert.equal(TEP74_TRANSFER_OPCODE, 0x0f8a7ea5);
assert.equal(MAX_GASLESS_COMMISSION_MICRO_USDT, 2_000_000n);

const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession();
const pay = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
assert.ok(pay.non_bounceable.startsWith('UQ'));

const inline = encodeInlineStealthPayload(pay.ephemeral_pubkey_hex, pay.view_tag);
assert.equal(inline.length, 38);
const decoded = decodeInlineStealthPayload(inline);
assert.equal(decoded.ephemeral_pubkey_hex, pay.ephemeral_pubkey_hex);

const packed = packAnnouncementsCompact([
  { ...decoded, stealth_address_hash_hex: pay.raw_address.split(':')[1] },
]);
const matches = recipient.scanCompact(packed, 'mainnet');
assert.equal(matches.length, 1);
assert.equal(matches[0].non_bounceable, pay.non_bounceable);

const fakeHash = crypto.randomBytes(32);
const tweakBytes = Buffer.from(matches[0].tweak_hex, 'hex');
const sig = recipient.signCellHash(tweakBytes, fakeHash);
assert.equal(
  sdk.verifySignature(
    matches[0].stealth_pubkey_hex,
    fakeHash.toString('hex'),
    Buffer.from(sig).toString('hex')
  ),
  true
);
recipient.dispose();
console.log('PASSED: Clean-room @obvel/sdk tarball consumer verification');
`
  );

  const out = execFileSync(process.execPath, [consumerScript], {
    cwd: path.join(tmpDir, 'consumer'),
    encoding: 'utf8',
  });
  process.stdout.write(out);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
