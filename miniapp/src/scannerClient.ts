// Off-main-thread Web Worker client for scanning packed 65-byte announcement streams.
// Uses zero-copy ArrayBuffer transfer; falls back gracefully only if ES module Workers are unsupported.

import { scan_announcements_compact } from './wasm/stealth_wasm.js';
import type { WorkerScanMatch, WorkerScanResponse } from './scanner.worker';

export interface ScanBatchResult {
  matches: WorkerScanMatch[];
  scannedCount: number;
  scanMs: number;
  usedWorker: boolean;
}

let sharedWorker: Worker | null = null;
let nextReqId = 1;
const pending = new Map<
  number,
  {
    resolve: (res: ScanBatchResult) => void;
    reject: (err: Error) => void;
  }
>();

function getWorker(): Worker | null {
  if (typeof Worker === 'undefined') return null;
  if (!sharedWorker) {
    try {
      sharedWorker = new Worker(new URL('./scanner.worker.ts', import.meta.url), {
        type: 'module',
      });
      sharedWorker.onmessage = (event: MessageEvent<WorkerScanResponse>) => {
        const msg = event.data;
        const entry = pending.get(msg.id);
        if (!entry) return;
        pending.delete(msg.id);
        if (msg.ok) {
          entry.resolve({
            matches: msg.matches ?? [],
            scannedCount: msg.scannedCount ?? 0,
            scanMs: msg.scanMs ?? 0,
            usedWorker: true,
          });
        } else {
          entry.reject(new Error(msg.error ?? 'Worker scan failed'));
        }
      };
      sharedWorker.onerror = (err) => {
        for (const [, entry] of pending) {
          entry.reject(new Error(err.message || 'Scanner worker error'));
        }
        pending.clear();
        sharedWorker?.terminate();
        sharedWorker = null;
      };
    } catch {
      return null;
    }
  }
  return sharedWorker;
}

export async function scanPackedInWorker(params: {
  metaAddress: string;
  viewScalarHex: string;
  packed: Uint8Array;
  isTestnet: boolean;
}): Promise<ScanBatchResult> {
  const { metaAddress, viewScalarHex, packed, isTestnet } = params;
  if (packed.byteLength === 0) {
    return { matches: [], scannedCount: 0, scanMs: 0, usedWorker: true };
  }

  const worker = getWorker();
  if (worker) {
    // Copy into an owned ArrayBuffer so we can transfer zero-copy without detaching caller views
    const copy = new Uint8Array(packed.byteLength);
    copy.set(packed);
    const id = nextReqId++;
    return new Promise<ScanBatchResult>((resolve, reject) => {
      pending.set(id, { resolve, reject });
      worker.postMessage(
        {
          id,
          metaAddress,
          viewScalarHex,
          packedBuffer: copy.buffer,
          isTestnet,
        },
        [copy.buffer]
      );
    });
  }

  // Fallback for environments without ES module Web Workers
  const t0 = performance.now();
  const matches = scan_announcements_compact(
    metaAddress,
    viewScalarHex,
    packed,
    isTestnet
  ) as WorkerScanMatch[];
  return {
    matches,
    scannedCount: Math.floor(packed.byteLength / 65),
    scanMs: performance.now() - t0,
    usedWorker: false,
  };
}
