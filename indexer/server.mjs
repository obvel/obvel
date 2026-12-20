#!/usr/bin/env node
/**
 * Obvel Zero-Custody Mode A + Mode B Compact Announcement Indexer.
 *
 * Indexes ONLY public on-chain announcements (zero private keys, zero custody):
 *   - Mode A: `0x53544549` inside TEP-74 `transfer_notification` (`0x7362d09c`) `forward_payload`
 *             or inside a native TON transfer message body.
 *   - Mode B: `0x53544542` `StealthAnnouncementEvent` external-out logs from `StealthAnnouncementRegistry`.
 *
 * Serves compact 65-byte binary streams (`R_eph[32] || view_tag[1] || stealth_addr_hash[32]`)
 * with incremental `since_lt` cursor pagination for O(new_events) client WASM scanning.
 *
 * Run standalone:
 *   PORT=8787 OBVEL_INDEXER_DATA=./data node indexer/server.mjs
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const requireTon = createRequire(path.resolve(__dirname, '../verify-ton/package.json'));
const { Address, Cell } = requireTon('@ton/core');

export const MODE_A_INLINE_OPCODE = 0x53544549; // "STEI"
export const MODE_B_EVENT_OPCODE = 0x53544542;  // "STEB"
export const TEP74_NOTIFY_OPCODE = 0x7362d09c;
export const COMPACT_RECORD_BYTES = 65;
export const MAX_NOTE_BYTES = 48;

export const DEFAULT_TESTNET_REGISTRY_RAW =
  '0:58e6fda02de18c59a136bf1ed74295cbacff4745fb233669cfeac7eb048ae622';

function decodeOptionalNote(slice) {
  if (slice.remainingBits >= 8 && slice.remainingBits % 8 === 0 && slice.remainingBits <= MAX_NOTE_BYTES * 8) {
    return slice
      .loadBuffer(slice.remainingBits / 8)
      .toString('utf8')
      .replace(/\0+$/, '');
  }
  return '';
}

function parseModeASlice(slice, stealthAddrHashHex, meta) {
  if (slice.remainingBits < 304) return null;
  const op = slice.loadUint(32);
  if (op !== MODE_A_INLINE_OPCODE) return null;
  const schemeId = slice.loadUint(8);
  if (schemeId !== 1) return null;
  const viewTag = slice.loadUint(8);
  const ephemeralPubkeyHex = slice.loadUintBig(256).toString(16).padStart(64, '0');
  const note = decodeOptionalNote(slice);
  return {
    mode: 'A',
    ephemeralPubkeyHex,
    viewTag,
    stealthAddrHashHex,
    lt: meta.lt,
    txHash: meta.txHash,
    timestamp: meta.timestamp,
    note,
  };
}

/**
 * Pure parser: extracts Mode A (inline TEP-74 / TON body) and Mode B (Registry ext_out_msg)
 * stealth announcements from a TONAPI-shaped transaction JSON object.
 */
export function extractStealthFromTx(tx) {
  const found = [];
  if (!tx || typeof tx !== 'object') return found;
  const lt = String(tx.lt ?? '0');
  const txHash = String(tx.hash ?? '');
  const timestamp = Number(tx.utime ?? 0);

  // 1. Mode A: inspect incoming message to the stealth W5 account
  const inMsg = tx.in_msg;
  const destRaw = inMsg?.destination?.address ?? tx.account?.address;
  if (inMsg?.raw_body && destRaw) {
    try {
      const destAddr = Address.parse(destRaw);
      if (destAddr.workChain === 0) {
        const stealthAddrHashHex = destAddr.hash.toString('hex');
        const s = Cell.fromHex(inMsg.raw_body).beginParse();
        if (s.remainingBits >= 32) {
          const op = s.preloadUint(32);
          if (op === MODE_A_INLINE_OPCODE) {
            const parsed = parseModeASlice(s, stealthAddrHashHex, { lt, txHash, timestamp });
            if (parsed) found.push(parsed);
          } else if (op === TEP74_NOTIFY_OPCODE) {
            s.loadUint(32); // op
            s.loadUintBig(64); // query_id
            s.loadCoins(); // amount
            s.loadAddress(); // sender
            const payloadSlice = s.loadBit() ? s.loadRef().beginParse() : s;
            const parsed = parseModeASlice(payloadSlice, stealthAddrHashHex, {
              lt,
              txHash,
              timestamp,
            });
            if (parsed) found.push(parsed);
          }
        }
      }
    } catch {
      // ignore unrelated or malformed incoming cells
    }
  }

  // 2. Mode B: inspect external-out messages from StealthAnnouncementRegistry
  for (const out of tx.out_msgs ?? []) {
    if (out.msg_type !== 'ext_out_msg' || !out.raw_body) continue;
    try {
      const s = Cell.fromHex(out.raw_body).beginParse();
      if (s.remainingBits < 592) continue;
      if (s.loadUint(32) !== MODE_B_EVENT_OPCODE) continue;
      if (s.loadUint(8) !== 1) continue; // scheme_id == 1
      const viewTag = s.loadUint(8);
      const ephemeralPubkeyHex = s.loadUintBig(256).toString(16).padStart(64, '0');
      const stealthAddrHashHex = s.loadUintBig(256).toString(16).padStart(64, '0');
      const evTs = s.loadUint(32);
      const note = decodeOptionalNote(s);
      found.push({
        mode: 'B',
        ephemeralPubkeyHex,
        viewTag,
        stealthAddrHashHex,
        lt,
        txHash,
        timestamp: evTs || timestamp,
        note,
      });
    } catch {
      // ignore non-stealth external logs
    }
  }

  return found;
}

export function packCompactRecords(records) {
  const buf = Buffer.alloc(records.length * COMPACT_RECORD_BYTES);
  for (let i = 0; i < records.length; i++) {
    const off = i * COMPACT_RECORD_BYTES;
    Buffer.from(records[i].ephemeralPubkeyHex, 'hex').copy(buf, off, 0, 32);
    buf[off + 32] = records[i].viewTag & 0xff;
    Buffer.from(records[i].stealthAddrHashHex, 'hex').copy(buf, off + 33, 0, 32);
  }
  return buf;
}

/**
 * Append-only in-memory + optional JSONL store partitioned by network (`mainnet` | `testnet`).
 */
export class AnnouncementStore {
  #byNet = { mainnet: [], testnet: [] };
  #seen = { mainnet: new Set(), testnet: new Set() };
  #dataDir;

  constructor(dataDir = null) {
    this.#dataDir = dataDir;
    if (dataDir) {
      fs.mkdirSync(dataDir, { recursive: true });
      for (const net of ['mainnet', 'testnet']) {
        const file = path.join(dataDir, `${net}.jsonl`);
        if (!fs.existsSync(file)) continue;
        for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
          if (!line.trim()) continue;
          try {
            this.add(net, JSON.parse(line), false);
          } catch {
            // skip malformed persisted line
          }
        }
      }
    }
  }

  add(net, rec, persist = true) {
    if (net !== 'mainnet' && net !== 'testnet') throw new Error(`Invalid network: ${net}`);
    const key = `${rec.txHash}:${rec.stealthAddrHashHex}:${rec.ephemeralPubkeyHex}`;
    if (this.#seen[net].has(key)) return false;
    this.#seen[net].add(key);
    this.#byNet[net].push(rec);
    this.#byNet[net].sort((a, b) => {
      const la = BigInt(a.lt || '0');
      const lb = BigInt(b.lt || '0');
      return la < lb ? -1 : la > lb ? 1 : 0;
    });
    if (persist && this.#dataDir) {
      fs.appendFileSync(path.join(this.#dataDir, `${net}.jsonl`), JSON.stringify(rec) + '\n');
    }
    return true;
  }

  query(net, { sinceLt = '0', limit = 1000 } = {}) {
    if (net !== 'mainnet' && net !== 'testnet') throw new Error(`Invalid network: ${net}`);
    const minLt = BigInt(/^\d+$/.test(sinceLt) ? sinceLt : '0');
    const capped = Math.min(Math.max(Number(limit) || 1000, 1), 5000);
    const matched = this.#byNet[net].filter((r) => BigInt(r.lt || '0') > minLt).slice(0, capped);
    const latestLt =
      matched.length > 0
        ? matched[matched.length - 1].lt
        : this.#byNet[net].length > 0
          ? this.#byNet[net][this.#byNet[net].length - 1].lt
          : sinceLt;
    return {
      network: net,
      latestLt,
      count: matched.length,
      events: matched,
      packed: packCompactRecords(matched),
    };
  }

  counts() {
    return { mainnet: this.#byNet.mainnet.length, testnet: this.#byNet.testnet.length };
  }
}

export async function pollRegistryAccount({ store, net, registryRaw, tonapiBase }) {
  const url = `${tonapiBase}/v2/blockchain/accounts/${encodeURIComponent(registryRaw)}/transactions?limit=100`;
  const res = await fetch(url);
  if (!res.ok) return 0;
  const data = await res.json();
  let added = 0;
  for (const tx of data.transactions ?? []) {
    for (const rec of extractStealthFromTx(tx)) {
      if (store.add(net, rec)) added++;
    }
  }
  return added;
}

export async function verifyAndIngestTx({ store, net, txHash, tonapiBase }) {
  if (!/^[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error('txHash must be 64 hex characters');
  }
  const url = `${tonapiBase}/v2/blockchain/transactions/${txHash}`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`Upstream TONAPI returned HTTP ${res.status} for tx ${txHash}`);
  }
  const tx = await res.json();
  const extracted = extractStealthFromTx(tx);
  let added = 0;
  for (const rec of extracted) {
    if (store.add(net, rec)) added++;
  }
  return { extracted: extracted.length, added };
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

export function createIndexerServer({
  store,
  tonapiMainnet = 'https://tonapi.io',
  tonapiTestnet = 'https://testnet.tonapi.io',
} = {}) {
  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
      });
      res.end();
      return;
    }

    const url = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (req.method === 'GET' && url.pathname === '/health') {
      sendJson(res, 200, { ok: true, counts: store.counts() });
      return;
    }

    if (req.method === 'GET' && url.pathname === '/v1/announcements') {
      const net = url.searchParams.get('net') === 'testnet' ? 'testnet' : 'mainnet';
      const sinceLt = url.searchParams.get('since_lt') ?? '0';
      const limit = Number(url.searchParams.get('limit') ?? '1000');
      const wantsBin =
        url.searchParams.get('format') === 'bin' ||
        (req.headers.accept ?? '').includes('application/octet-stream');

      const result = store.query(net, { sinceLt, limit });
      if (wantsBin) {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Expose-Headers': 'X-Obvel-Latest-Lt, X-Obvel-Count',
          'X-Obvel-Latest-Lt': result.latestLt,
          'X-Obvel-Count': String(result.count),
          'Cache-Control': 'no-store',
        });
        res.end(result.packed);
        return;
      }

      sendJson(res, 200, {
        network: result.network,
        latestLt: result.latestLt,
        count: result.count,
        packedBase64: result.packed.toString('base64'),
        events: result.events,
      });
      return;
    }

    if (req.method === 'POST' && url.pathname === '/v1/ingest/tx') {
      try {
        let raw = '';
        for await (const chunk of req) {
          raw += chunk;
          if (raw.length > 4096) throw new Error('Payload too large');
        }
        const body = JSON.parse(raw || '{}');
        const net = body.net === 'testnet' ? 'testnet' : 'mainnet';
        const tonapiBase = net === 'testnet' ? tonapiTestnet : tonapiMainnet;
        const out = await verifyAndIngestTx({
          store,
          net,
          txHash: String(body.txHash ?? ''),
          tonapiBase,
        });
        sendJson(res, 200, { ok: true, ...out });
      } catch (err) {
        sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : String(err) });
      }
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });
}

// Standalone daemon entrypoint
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const port = Number(process.env.PORT ?? '8787');
  const dataDir = process.env.OBVEL_INDEXER_DATA ?? null;
  const store = new AnnouncementStore(dataDir);
  const server = createIndexerServer({ store });

  const testnetReg = process.env.OBVEL_TESTNET_REGISTRY ?? DEFAULT_TESTNET_REGISTRY_RAW;
  const mainnetReg = process.env.OBVEL_MAINNET_REGISTRY ?? null;

  const poll = async () => {
    try {
      await pollRegistryAccount({
        store,
        net: 'testnet',
        registryRaw: testnetReg,
        tonapiBase: process.env.TONAPI_TESTNET_URL ?? 'https://testnet.tonapi.io',
      });
      if (mainnetReg) {
        await pollRegistryAccount({
          store,
          net: 'mainnet',
          registryRaw: mainnetReg,
          tonapiBase: process.env.TONAPI_MAINNET_URL ?? 'https://tonapi.io',
        });
      }
    } catch {
      // retry next tick
    }
  };

  server.listen(port, () => {
    console.log(`Obvel Compact Indexer listening on http://127.0.0.1:${port}`);
    poll();
    setInterval(poll, 15_000).unref();
  });
}
