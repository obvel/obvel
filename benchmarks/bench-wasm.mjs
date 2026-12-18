#!/usr/bin/env node
/**
 * Obvel Reproducible WASM Performance & View-Tag Benchmark Suite
 *
 * Measures:
 *  - Cold-start module load & WASM binary size (raw + gzip)
 *  - Single-operation cryptographic throughput
 *  - Scanning latency, throughput, memory, and wire bandwidth at 1k, 10k, 100k, 1M announcements
 *  - Actual end-to-end view-tag speedup (normal ~1/256 tag hits vs forced 100% tag hits / no view-tag)
 *  - Compact binary batch scanning (if exported by the WASM module)
 *
 * Usage:
 *   node benchmarks/bench-wasm.mjs [--full-1m] [--label baseline|optimized]
 */

import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import os from 'node:os';
import { performance } from 'node:perf_hooks';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const wasmDir = path.join(rootDir, 'verify-ton', 'wasm-pkg');
const wasmBinPath = path.join(wasmDir, 'stealth_wasm_bg.wasm');

const args = new Set(process.argv.slice(2));
const runFull1M = args.has('--full-1m');
const labelArgIdx = process.argv.indexOf('--label');
const label = labelArgIdx !== -1 && process.argv[labelArgIdx + 1] ? process.argv[labelArgIdx + 1] : 'run';

// 1. Binary size & cold start
const wasmBytes = fs.readFileSync(wasmBinPath);
const wasmGzipBytes = zlib.gzipSync(wasmBytes, { level: 9 });

const tCold0 = performance.now();
const wasm = await import(path.join(wasmDir, 'stealth_wasm.js'));
const coldStartMs = performance.now() - tCold0;

console.log(`=== Obvel WASM Benchmark (${label}) ===`);
console.log(`Environment : Node ${process.version} | ${os.platform()}/${os.arch()} | ${os.cpus()[0]?.model ?? 'unknown CPU'}`);
console.log(`WASM Binary : ${wasmBytes.length} bytes (${(wasmBytes.length / 1024).toFixed(2)} KB raw, ${(wasmGzipBytes.length / 1024).toFixed(2)} KB gzip)`);
console.log(`Cold Start  : ${coldStartMs.toFixed(2)} ms\n`);

// 2. Micro-benchmarks of core primitives
const recipient = wasm.generate_keypair();
const stranger = wasm.generate_keypair();

function benchOp(name, iters, fn) {
  // Warmup
  for (let i = 0; i < Math.min(20, iters); i++) fn();
  const t0 = performance.now();
  for (let i = 0; i < iters; i++) fn();
  const totalMs = performance.now() - t0;
  const usPerOp = (totalMs * 1000) / iters;
  const opsPerSec = (iters / totalMs) * 1000;
  return { name, iters, totalMs: +totalMs.toFixed(2), usPerOp: +usPerOp.toFixed(1), opsPerSec: Math.round(opsPerSec) };
}

const samplePayment = wasm.create_stealth_payment(recipient.meta_address, false);
const [sampleMatch] = wasm.scan_announcements_batch(
  recipient.meta_address,
  recipient.view_scalar_hex,
  [
    {
      ephemeral_pubkey_hex: samplePayment.ephemeral_pubkey_hex,
      view_tag: samplePayment.view_tag,
      stealth_address_hash_hex: samplePayment.raw_address.split(':')[1],
    },
  ],
  false
);
const msgHashHex = 'ab'.repeat(32);
const sampleSig = wasm.sign_stealth_ton_hash(recipient.spend_scalar_hex, sampleMatch.tweak_hex, msgHashHex);
const bloomBytes = fs.readFileSync(path.join(rootDir, 'miniapp', 'public', 'shield.tsbf'));

const microResults = [
  benchOp('generate_keypair', 200, () => wasm.generate_keypair()),
  benchOp('create_stealth_payment', 500, () => wasm.create_stealth_payment(recipient.meta_address, false)),
  benchOp('sign_stealth_ton_hash', 500, () =>
    wasm.sign_stealth_ton_hash(recipient.spend_scalar_hex, sampleMatch.tweak_hex, msgHashHex)
  ),
  benchOp('verify_ton_signature', 500, () =>
    wasm.verify_ton_signature(samplePayment.stealth_pubkey_hex, msgHashHex, sampleSig)
  ),
  benchOp('check_scam_bloom', 2000, () =>
    wasm.check_scam_bloom(bloomBytes, '0:1111111111111111111111111111111111111111111111111111111111111111')
  ),
];

console.log('--- Primitive Throughput ---');
for (const r of microResults) {
  console.log(
    `${r.name.padEnd(26)} ${String(r.usPerOp).padStart(8)} us/op | ${String(r.opsPerSec).padStart(8)} ops/s`
  );
}
console.log('');

// 3. Generate reusable pool of 10,000 realistic noise announcements + 1 real payment
const POOL_SIZE = 10_000;
console.log(`Generating ${POOL_SIZE.toLocaleString()} realistic announcements (valid torsion-free Ed25519 points)...`);
const noisePool = new Array(POOL_SIZE);
for (let i = 0; i < POOL_SIZE; i++) {
  const p = wasm.create_stealth_payment(stranger.meta_address, false);
  noisePool[i] = {
    ephemeral_pubkey_hex: p.ephemeral_pubkey_hex,
    view_tag: p.view_tag,
    stealth_address_hash_hex: p.raw_address.split(':')[1],
  };
}
// Plant 1 real payment at index 999
const realAnn = {
  ephemeral_pubkey_hex: samplePayment.ephemeral_pubkey_hex,
  view_tag: samplePayment.view_tag,
  stealth_address_hash_hex: samplePayment.raw_address.split(':')[1],
};
noisePool[999] = realAnn;

// Measure wire bandwidth: JSON vs compact binary (65 bytes/record: 32 eph + 1 tag + 32 hash)
const jsonBytesPer1k = Buffer.byteLength(JSON.stringify(noisePool.slice(0, 1000)), 'utf8');
const compactBytesPerRecord = 65;

// Build compact Uint8Array pool if compact API is supported
function packCompact(list) {
  const buf = new Uint8Array(list.length * compactBytesPerRecord);
  for (let i = 0; i < list.length; i++) {
    const off = i * compactBytesPerRecord;
    const eph = Buffer.from(list[i].ephemeral_pubkey_hex, 'hex');
    buf.set(eph, off);
    buf[off + 32] = list[i].view_tag & 0xff;
    const h = Buffer.from(list[i].stealth_address_hash_hex, 'hex');
    buf.set(h, off + 33);
  }
  return buf;
}

const hasCompactApi = typeof wasm.scan_announcements_compact === 'function';
const compactPool = hasCompactApi ? packCompact(noisePool) : null;

// 4. Actual View-Tag Speedup Measurement (1,000 announcements)
//    Normal: random view tags (~1/256 hit full derivation)
//    No-view-tag equivalent: compute real recipient's view tag for every noise announcement so 100% pass view_tag
//    (or call without view_tag filter if available). We construct a 1,000-item batch where EVERY item matches recipient's view_tag
//    by generating 1,000 payments addressed to recipient (100% match -> executes full tweak + W5 derivation every time).
const allMatch1k = new Array(1000);
for (let i = 0; i < 1000; i++) {
  const p = wasm.create_stealth_payment(recipient.meta_address, false);
  allMatch1k[i] = {
    ephemeral_pubkey_hex: p.ephemeral_pubkey_hex,
    view_tag: p.view_tag,
    stealth_address_hash_hex: '00'.repeat(32), // force full W5 derivation, fail only at final hash check
  };
}
const allMatchCompact1k = hasCompactApi ? packCompact(allMatch1k) : null;

function benchScanJson(totalCount) {
  const chunkSize = Math.min(totalCount, POOL_SIZE);
  const chunks = totalCount / chunkSize;
  const slice = noisePool.slice(0, chunkSize);
  const memBefore = process.memoryUsage();
  let peakRss = memBefore.rss;
  let foundTotal = 0;

  const t0 = performance.now();
  for (let c = 0; c < chunks; c++) {
    const matches = wasm.scan_announcements_batch(recipient.meta_address, recipient.view_scalar_hex, slice, false);
    foundTotal += matches.length;
    const rss = process.memoryUsage().rss;
    if (rss > peakRss) peakRss = rss;
  }
  const dtMs = performance.now() - t0;
  return {
    count: totalCount,
    api: 'json_batch',
    latencyMs: +dtMs.toFixed(2),
    annPerSec: Math.round((totalCount / dtMs) * 1000),
    peakRssMB: +(peakRss / (1024 * 1024)).toFixed(1),
    jsonBandwidthMB: +((jsonBytesPer1k * (totalCount / 1000)) / (1024 * 1024)).toFixed(2),
    compactBandwidthMB: +((compactBytesPerRecord * totalCount) / (1024 * 1024)).toFixed(2),
    foundTotal,
  };
}

function benchScanCompact(totalCount) {
  const chunkSize = Math.min(totalCount, POOL_SIZE);
  const chunks = totalCount / chunkSize;
  const slice = compactPool.subarray(0, chunkSize * compactBytesPerRecord);
  const memBefore = process.memoryUsage();
  let peakRss = memBefore.rss;
  let foundTotal = 0;

  const t0 = performance.now();
  for (let c = 0; c < chunks; c++) {
    const matches = wasm.scan_announcements_compact(recipient.meta_address, recipient.view_scalar_hex, slice, false);
    foundTotal += matches.length;
    const rss = process.memoryUsage().rss;
    if (rss > peakRss) peakRss = rss;
  }
  const dtMs = performance.now() - t0;
  return {
    count: totalCount,
    api: 'compact_binary',
    latencyMs: +dtMs.toFixed(2),
    annPerSec: Math.round((totalCount / dtMs) * 1000),
    peakRssMB: +(peakRss / (1024 * 1024)).toFixed(1),
    compactBandwidthMB: +((compactBytesPerRecord * totalCount) / (1024 * 1024)).toFixed(2),
    foundTotal,
  };
}

// View tag ON vs OFF comparison (1k items)
const tTagOn0 = performance.now();
wasm.scan_announcements_batch(recipient.meta_address, recipient.view_scalar_hex, noisePool.slice(0, 1000), false);
const tagOnJsonMs = performance.now() - tTagOn0;

const tTagOff0 = performance.now();
wasm.scan_announcements_batch(recipient.meta_address, recipient.view_scalar_hex, allMatch1k, false);
const tagOffJsonMs = performance.now() - tTagOff0;

const viewTagComparison = {
  jsonBatch: {
    withViewTagMs: +tagOnJsonMs.toFixed(2),
    withoutViewTagMs: +tagOffJsonMs.toFixed(2),
    realSpeedup: +(tagOffJsonMs / tagOnJsonMs).toFixed(2),
  },
};

if (hasCompactApi) {
  const tCOn0 = performance.now();
  wasm.scan_announcements_compact(
    recipient.meta_address,
    recipient.view_scalar_hex,
    compactPool.subarray(0, 1000 * compactBytesPerRecord),
    false
  );
  const tagOnCompactMs = performance.now() - tCOn0;

  const tCOff0 = performance.now();
  wasm.scan_announcements_compact(recipient.meta_address, recipient.view_scalar_hex, allMatchCompact1k, false);
  const tagOffCompactMs = performance.now() - tCOff0;

  viewTagComparison.compactBinary = {
    withViewTagMs: +tagOnCompactMs.toFixed(2),
    withoutViewTagMs: +tagOffCompactMs.toFixed(2),
    realSpeedup: +(tagOffCompactMs / tagOnCompactMs).toFixed(2),
  };
}

console.log('--- View-Tag Real End-to-End Speedup (1,000 announcements) ---');
console.log(
  `JSON batch     : ON = ${viewTagComparison.jsonBatch.withViewTagMs} ms | OFF = ${viewTagComparison.jsonBatch.withoutViewTagMs} ms | REAL speedup = ${viewTagComparison.jsonBatch.realSpeedup}x`
);
if (viewTagComparison.compactBinary) {
  console.log(
    `Compact binary : ON = ${viewTagComparison.compactBinary.withViewTagMs} ms | OFF = ${viewTagComparison.compactBinary.withoutViewTagMs} ms | REAL speedup = ${viewTagComparison.compactBinary.realSpeedup}x`
  );
}
console.log('');

const scales = runFull1M ? [1_000, 10_000, 100_000, 1_000_000] : [1_000, 10_000, 100_000];
const scanResults = [];

console.log('--- End-to-End Scanning Latency (JSON batch API) ---');
for (const n of scales) {
  const r = benchScanJson(n);
  scanResults.push(r);
  console.log(
    `N=${String(n).padStart(9)} | ${String(r.latencyMs).padStart(9)} ms | ${String(r.annPerSec).padStart(7)} ann/s | RSS ${r.peakRssMB} MB | Wire(JSON/bin): ${r.jsonBandwidthMB}/${r.compactBandwidthMB} MB`
  );
}

if (hasCompactApi) {
  console.log('\n--- End-to-End Scanning Latency (Compact Binary 65 B/record API) ---');
  for (const n of scales) {
    const r = benchScanCompact(n);
    scanResults.push(r);
    console.log(
      `N=${String(n).padStart(9)} | ${String(r.latencyMs).padStart(9)} ms | ${String(r.annPerSec).padStart(7)} ann/s | RSS ${r.peakRssMB} MB | Wire(bin): ${r.compactBandwidthMB} MB`
    );
  }
}

const outPath = path.join(__dirname, `results-${label}.json`);
fs.writeFileSync(
  outPath,
  JSON.stringify(
    {
      label,
      timestamp: new Date().toISOString(),
      environment: {
        node: process.version,
        platform: os.platform(),
        arch: os.arch(),
        cpu: os.cpus()[0]?.model ?? 'unknown',
      },
      binary: {
        rawBytes: wasmBytes.length,
        gzipBytes: wasmGzipBytes.length,
        coldStartMs: +coldStartMs.toFixed(2),
      },
      microResults,
      viewTagComparison,
      scanResults,
    },
    null,
    2
  )
);
console.log(`\nSaved benchmark report to ${outPath}`);
