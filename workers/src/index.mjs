/**
 * Cloudflare Worker entrypoint (`workers/src/index.mjs`).
 *
 * Hosts both:
 *   - Obvel W5 Gasless Relayer (`/v2/gasless/*`, `/health`)
 *   - Obvel Zero-Custody Telegram Inline Bot Webhook (`POST /telegram/webhook`)
 *
 * Deploy on Cloudflare Workers Free Plan ($0/mo, 0ms cold start):
 *   cd workers && npm install && npx wrangler deploy
 */

import * as tonCore from '@ton/core';
import * as tonWallet from '@ton/ton';
import * as tonCrypto from '@ton/crypto';
import { initSync, create_stealth_payment } from '../../miniapp/src/wasm/stealth_wasm.js';
import wasmModule from '../../miniapp/src/wasm/stealth_wasm_bg.wasm';
import { createWorkerHandler } from './handler.mjs';
import { ObvelState } from './state.mjs';

let wasmReady = false;
function getWasmSdk() {
  if (!wasmReady) {
    initSync({ module: wasmModule });
    wasmReady = true;
  }
  return {
    deriveStealthPayment(metaAddress, network = 'mainnet') {
      return create_stealth_payment(metaAddress, network === 'testnet');
    },
  };
}

const handler = createWorkerHandler({
  tonCore,
  tonWallet,
  tonCrypto,
  getWasmSdk,
});

export { ObvelState };
export default handler;
