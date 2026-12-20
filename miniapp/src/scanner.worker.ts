/// <reference lib="webworker" />
// Dedicated off-main-thread Web Worker running Obvel's cofactor-cleared WASM compact binary scanner.
// Keeps UI frame pacing smooth while scanning live on-chain StealthAnnouncementRegistry streams.

import wasmUrl from './wasm/stealth_wasm_bg.wasm?url';
import initWasm, { scan_announcements_compact } from './wasm/stealth_wasm.js';

export interface WorkerScanRequest {
  id: number;
  metaAddress: string;
  viewScalarHex: string;
  packedBuffer: ArrayBuffer;
  isTestnet: boolean;
}

export interface WorkerScanMatch {
  index: number;
  stealth_pubkey_hex: string;
  tweak_hex: string;
  raw_address: string;
  non_bounceable: string;
  bounceable: string;
}

export interface WorkerScanResponse {
  id: number;
  ok: boolean;
  matches?: WorkerScanMatch[];
  scannedCount?: number;
  scanMs?: number;
  error?: string;
}

let wasmReady: Promise<unknown> | null = null;

async function ensureWasm(): Promise<void> {
  if (!wasmReady) {
    wasmReady = initWasm({ module_or_path: wasmUrl });
  }
  await wasmReady;
}

self.onmessage = async (event: MessageEvent<WorkerScanRequest>) => {
  const { id, metaAddress, viewScalarHex, packedBuffer, isTestnet } = event.data;
  try {
    await ensureWasm();
    const packed = new Uint8Array(packedBuffer);
    const t0 = performance.now();
    const matches = scan_announcements_compact(
      metaAddress,
      viewScalarHex,
      packed,
      isTestnet
    ) as WorkerScanMatch[];
    const scanMs = performance.now() - t0;

    const reply: WorkerScanResponse = {
      id,
      ok: true,
      matches,
      scannedCount: Math.floor(packed.byteLength / 65),
      scanMs,
    };
    self.postMessage(reply);
  } catch (err) {
    const reply: WorkerScanResponse = {
      id,
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
    self.postMessage(reply);
  }
};
