#!/usr/bin/env node
/**
 * Parallel Web-Worker-Equivalent Scanning Benchmark (Node worker_threads).
 * Demonstrates non-blocking off-main-thread scanning throughput at 100k and 1M announcements.
 */
import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import path from 'node:path';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const wasmPath = path.join(__dirname, '..', 'verify-ton', 'wasm-pkg', 'stealth_wasm.js');

if (!isMainThread) {
  const wasm = await import(wasmPath);
  const { metaAddress, viewScalarHex, chunk, repeatCount } = workerData;
  const view = new Uint8Array(chunk);
  let totalFound = 0;
  for (let i = 0; i < repeatCount; i++) {
    const matches = wasm.scan_announcements_compact(metaAddress, viewScalarHex, view, false);
    totalFound += matches.length;
  }
  parentPort.postMessage({ totalFound });
} else {
  const wasm = await import(wasmPath);
  const recipient = wasm.generate_keypair();
  const stranger = wasm.generate_keypair();
  const RECORD_LEN = 65;
  const CHUNK_RECORDS = 10_000;

  const shared = new SharedArrayBuffer(CHUNK_RECORDS * RECORD_LEN);
  const view = new Uint8Array(shared);
  for (let i = 0; i < CHUNK_RECORDS; i++) {
    const p = wasm.create_stealth_payment(stranger.meta_address, false);
    const off = i * RECORD_LEN;
    view.set(Buffer.from(p.ephemeral_pubkey_hex, 'hex'), off);
    view[off + 32] = p.view_tag;
    view.set(Buffer.from(p.raw_address.split(':')[1], 'hex'), off + 33);
  }
  // Plant 1 real payment
  const real = wasm.create_stealth_payment(recipient.meta_address, false);
  view.set(Buffer.from(real.ephemeral_pubkey_hex, 'hex'), 0);
  view[32] = real.view_tag;
  view.set(Buffer.from(real.raw_address.split(':')[1], 'hex'), 33);

  const workerCount = Math.min(4, os.cpus().length);
  console.log(`=== Parallel Worker Scanning Benchmark (${workerCount} workers, 65B compact binary) ===`);

  for (const totalRecords of [100_000, 1_000_000]) {
    const totalChunks = totalRecords / CHUNK_RECORDS;
    const perWorker = Math.floor(totalChunks / workerCount);
    const rem = totalChunks % workerCount;
    const t0 = performance.now();

    const promises = [];
    for (let w = 0; w < workerCount; w++) {
      const repeatCount = perWorker + (w < rem ? 1 : 0);
      if (repeatCount === 0) continue;
      promises.push(
        new Promise((resolve, reject) => {
          const worker = new Worker(__filename, {
            workerData: {
              metaAddress: recipient.meta_address,
              viewScalarHex: recipient.view_scalar_hex,
              chunk: shared,
              repeatCount,
            },
          });
          worker.on('message', resolve);
          worker.on('error', reject);
        })
      );
    }
    const results = await Promise.all(promises);
    const dtMs = performance.now() - t0;
    const found = results.reduce((a, b) => a + b.totalFound, 0);
    console.log(
      `N=${String(totalRecords).padStart(9)} | ${workerCount} workers | ${dtMs.toFixed(2).padStart(8)} ms | ${Math.round((totalRecords / dtMs) * 1000).toString().padStart(7)} ann/s | matches=${found}`
    );
  }
}
