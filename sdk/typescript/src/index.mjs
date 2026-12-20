/**
 * @obvel/sdk — Minimal, zero-dependency TypeScript/JS SDK for Obvel Stealth Addresses on TON.
 *
 * Works in Node.js (22+), browsers, Telegram Mini Apps, and Cloudflare Workers.
 * Uses zero static `node:*` imports so browser/edge bundlers (Vite, esbuild, Wrangler) bundle cleanly.
 *
 * Security design:
 *   - `ObvelSession` keeps secret scalars inside WASM linear memory (`WasmStealthSession`)
 *     and zeroes them on `dispose()`.
 *   - Scanning uses packed 65-byte binary records (`eph[32] || view_tag[1] || addr_hash[32]`)
 *     for ~14.4k ann/s single-thread (~43k ann/s across 4 workers) and 3.1x lower bandwidth.
 */

export const COMPACT_RECORD_BYTES = 65;
export const INLINE_STEALTH_OPCODE = 0x53544549; // "STEI" — Mode A inline TEP-74 / TON transfer payload
export const INLINE_STEALTH_BYTES = 38; // op(4) || scheme(1) || view_tag(1) || R_eph(32)
export const PROTOCOL_SCHEME_ID = 1;

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex) {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) throw new Error('Invalid hex length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Encodes a 38-byte Mode A inline stealth payload (`0x53544549 || 0x01 || view_tag || R_eph`)
 * for embedding directly inside a TEP-74 `forward_payload` or native GRAM transfer body
 * (zero extra registry transaction, zero shard bottleneck).
 */
export function encodeInlineStealthPayload(ephemeralPubkeyHex, viewTag) {
  const eph = hexToBytes(ephemeralPubkeyHex);
  if (eph.length !== 32) throw new Error('ephemeralPubkeyHex must be 32 bytes');
  const out = new Uint8Array(INLINE_STEALTH_BYTES);
  out[0] = (INLINE_STEALTH_OPCODE >>> 24) & 0xff;
  out[1] = (INLINE_STEALTH_OPCODE >>> 16) & 0xff;
  out[2] = (INLINE_STEALTH_OPCODE >>> 8) & 0xff;
  out[3] = INLINE_STEALTH_OPCODE & 0xff;
  out[4] = PROTOCOL_SCHEME_ID;
  out[5] = viewTag & 0xff;
  out.set(eph, 6);
  return out;
}

/**
 * Decodes a Mode A inline stealth payload (tolerating optional trailing memo bytes).
 * Returns `{ scheme_id, view_tag, ephemeral_pubkey_hex }` or `null` if not an Obvel inline payload.
 */
export function decodeInlineStealthPayload(bytes) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (buf.length < INLINE_STEALTH_BYTES) return null;
  const op = ((buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3]) >>> 0;
  if (op !== INLINE_STEALTH_OPCODE || buf[4] !== PROTOCOL_SCHEME_ID) return null;
  return {
    scheme_id: buf[4],
    view_tag: buf[5],
    ephemeral_pubkey_hex: bytesToHex(buf.subarray(6, 38)),
  };
}

/**
 * Packs announcement objects into the canonical 65-byte compact binary wire format:
 * `ephemeral_pubkey (32) || view_tag (1) || stealth_address_hash (32)`.
 */
export function packAnnouncementsCompact(items) {
  const buf = new Uint8Array(items.length * COMPACT_RECORD_BYTES);
  for (let i = 0; i < items.length; i++) {
    const off = i * COMPACT_RECORD_BYTES;
    const eph = hexToBytes(items[i].ephemeral_pubkey_hex);
    if (eph.length !== 32) throw new Error(`Announcement[${i}] ephemeral_pubkey must be 32 bytes`);
    buf.set(eph, off);
    buf[off + 32] = items[i].view_tag & 0xff;
    if (items[i].stealth_address_hash_hex) {
      const h = hexToBytes(items[i].stealth_address_hash_hex);
      if (h.length !== 32) throw new Error(`Announcement[${i}] stealth_address_hash must be 32 bytes`);
      buf.set(h, off + 33);
    }
  }
  return buf;
}

export class ObvelSession {
  #handle;
  #disposed = false;

  constructor(wasmSessionHandle) {
    this.#handle = wasmSessionHandle;
  }

  #ensureOpen() {
    if (this.#disposed) throw new Error('ObvelSession has been disposed');
  }

  get metaAddress() {
    this.#ensureOpen();
    return this.#handle.meta_address();
  }

  scanCompact(packed, network = 'mainnet') {
    this.#ensureOpen();
    return this.#handle.scan_compact(packed, network === 'testnet');
  }

  signCellHash(tweakBytes, cellHash) {
    this.#ensureOpen();
    return this.#handle.sign_cell_hash(tweakBytes, cellHash);
  }

  /**
   * Returns a drop-in `signer` callback for `@ton/ton`'s `WalletContractV5R1.createTransfer(...)`.
   */
  createTonW5Signer(tweakHex) {
    const tweakBytes = hexToBytes(tweakHex);
    return async (signingCell) => {
      this.#ensureOpen();
      const hashBytes = new Uint8Array(signingCell.hash());
      const sigBytes = this.#handle.sign_cell_hash(tweakBytes, hashBytes);
      return typeof Buffer !== 'undefined' ? Buffer.from(sigBytes) : new Uint8Array(sigBytes);
    };
  }

  dispose() {
    if (!this.#disposed) {
      this.#handle.free();
      this.#disposed = true;
    }
  }
}

export class ObvelSDK {
  #wasm;

  constructor(wasmModule) {
    this.#wasm = wasmModule;
  }

  /**
   * Loads the bundled Node.js WASM core (or an explicit custom WASM JS path).
   * Falls back to monorepo `verify-ton/wasm-pkg` during local development.
   */
  static async loadNode(wasmModulePath) {
    if (wasmModulePath) {
      const mod = await import(wasmModulePath);
      return new ObvelSDK(mod);
    }
    const candidates = [
      new URL('../wasm/node/stealth_wasm.js', import.meta.url).href,
      new URL('../../../verify-ton/wasm-pkg/stealth_wasm.js', import.meta.url).href,
    ];
    let lastErr;
    for (const url of candidates) {
      try {
        const mod = await import(url);
        return new ObvelSDK(mod);
      } catch (err) {
        lastErr = err;
      }
    }
    throw new Error(
      `Could not load Obvel Node WASM module. Run "npm run build:wasm" first. (${lastErr})`
    );
  }

  /**
   * Loads the bundled browser / edge WASM core (`@obvel/sdk/wasm/web`).
   * Pass a `WebAssembly.Module`, `URL`, or `ArrayBuffer` if overriding the default `.wasm` URL.
   */
  static async loadWeb(moduleOrUrl) {
    const mod = await import('../wasm/web/stealth_wasm.js');
    if (moduleOrUrl instanceof WebAssembly.Module) {
      mod.initSync({ module: moduleOrUrl });
    } else if (moduleOrUrl !== undefined) {
      await mod.default(moduleOrUrl);
    } else {
      await mod.default();
    }
    return new ObvelSDK(mod);
  }

  static fromWasm(wasmModule) {
    return new ObvelSDK(wasmModule);
  }

  createSession() {
    return new ObvelSession(new this.#wasm.WasmStealthSession());
  }

  restoreSessionFromSeed(seedBytes) {
    return new ObvelSession(this.#wasm.WasmStealthSession.from_seed_bytes(seedBytes));
  }

  restoreSessionFromScalars(spendBytes, viewBytes) {
    return new ObvelSession(this.#wasm.WasmStealthSession.from_scalars(spendBytes, viewBytes));
  }

  deriveStealthPayment(metaAddress, network = 'mainnet') {
    return this.#wasm.create_stealth_payment(metaAddress, network === 'testnet');
  }

  scanBatchWatchOnly(metaAddress, viewScalarHex, packed, network = 'mainnet') {
    return this.#wasm.scan_announcements_compact(
      metaAddress,
      viewScalarHex,
      packed,
      network === 'testnet'
    );
  }

  verifySignature(pubkeyHex, cellHashHex, signatureHex) {
    return this.#wasm.verify_ton_signature(pubkeyHex, cellHashHex, signatureHex);
  }

  verifyReceipt(encodedReceipt) {
    return this.#wasm.verify_receipt(encodedReceipt);
  }
}
