import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Address } from '../verify-ton/node_modules/@ton/core/dist/index.js';
import * as wasm from '../verify-ton/wasm-pkg/stealth_wasm.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const outDir = path.join(rootDir, 'miniapp', 'public');
fs.mkdirSync(outDir, { recursive: true });

const SOURCE_URL = 'https://raw.githubusercontent.com/ton-studio/ton-labels/build/assets.json';
console.log('Fetching live TON address labels from:', SOURCE_URL);

const res = await fetch(SOURCE_URL);
if (!res.ok) {
  throw new Error(`Failed to fetch ton-labels: HTTP ${res.status}`);
}
const text = await res.text();
const records = text
  .split('\n')
  .map((line) => line.trim())
  .filter(Boolean)
  .map((line) => JSON.parse(line));
console.log(`Loaded ${records.length} total labeled TON records.`);

const RISK_CATEGORIES = new Set(['scammer', 'scam', 'drainer', 'phishing', 'sanctioned', 'hacker']);
const RISK_TAGS = new Set(['scam', 'scammer', 'suspicious', 'drainer', 'phishing', 'sanctioned', 'exploit']);

const flaggedNormalized = new Set();
let sampleFlaggedUserFriendly = '';
let sampleFlaggedLabel = '';
let flaggedEntities = 0;

for (const item of records) {
  const cat = String(item.category ?? '').toLowerCase();
  const tags = Array.isArray(item.tags) ? item.tags.map((t) => String(t).toLowerCase()) : [];
  const sub = String(item.subcategory ?? '').toLowerCase();
  const isRisky =
    RISK_CATEGORIES.has(cat) ||
    RISK_CATEGORIES.has(sub) ||
    tags.some((t) => RISK_TAGS.has(t));

  if (!isRisky || !item.address) continue;

  try {
    const parsed = Address.parse(item.address);
    const raw = parsed.toRawString().toLowerCase();
    const eq = parsed.toString({ bounceable: true, testOnly: false });
    const uq = parsed.toString({ bounceable: false, testOnly: false });

    flaggedNormalized.add(raw);
    flaggedNormalized.add(eq);
    flaggedNormalized.add(uq);
    flaggedEntities += 1;

    if (!sampleFlaggedUserFriendly) {
      sampleFlaggedUserFriendly = uq;
      sampleFlaggedLabel = item.label || item.name || cat || 'Flagged address';
    }
  } catch {
    // skip unparseable entries
  }
}

const allEntries = Array.from(flaggedNormalized);
console.log(
  `Compiled ${flaggedEntities} real flagged TON addresses (${allEntries.length} address forms: raw + UQ + EQ).`
);

const bloomBytes = wasm.build_scam_bloom(allEntries, 0.0005);
const bloomPath = path.join(outDir, 'shield.tsbf');
fs.writeFileSync(bloomPath, Buffer.from(bloomBytes));

const metaPath = path.join(outDir, 'shield-meta.json');
fs.writeFileSync(
  metaPath,
  JSON.stringify(
    {
      updatedAt: new Date().toISOString(),
      source: 'ton-studio/ton-labels',
      flaggedCount: flaggedEntities,
      bloomBytes: bloomBytes.length,
    },
    null,
    2
  )
);

// Sanity verify sample flagged address hits the compiled Bloom filter
const hit = wasm.check_scam_bloom(bloomBytes, sampleFlaggedUserFriendly);
if (!hit) {
  throw new Error('Bloom filter self-check failed!');
}

console.log(`Wrote ${bloomPath} (${(bloomBytes.length / 1024).toFixed(1)} KB)`);
console.log(`Sample real flagged address: ${sampleFlaggedUserFriendly} (${sampleFlaggedLabel})`);
