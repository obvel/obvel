// Live TON StealthAnnouncementRegistry client & AnnounceStealth TL-B encoder.
// Connects directly to the deployed Tact StealthAnnouncementRegistry on TON Testnet
// and packs live `StealthAnnouncementEvent` (0x53544542) external-out messages into
// the canonical 65-byte compact binary format for off-main-thread WASM Web Worker scanning.

import { Address, Cell, beginCell } from '@ton/core';
import { resolveTonapiBase } from './tonapi';
import { USDT_MASTER_MAINNET, USDT_MASTER_TESTNET } from './gasless';

export const TESTNET_REGISTRY_ADDRESS = 'kQBY5v2gLeGMWaE2vx7XQpXLrP9HRfsjNmnP6sfrBIrmIm4q';
export const TESTNET_REGISTRY_RAW =
  '0:58e6fda02de18c59a136bf1ed74295cbacff4745fb233669cfeac7eb048ae622';

export const ANNOUNCE_STEALTH_OPCODE = 0x53544541;
export const STEALTH_EVENT_OPCODE = 0x53544542;
export const INLINE_STEALTH_OPCODE = 0x53544549; // Mode A inline TEP-74 / TON transfer payload
export const TEP74_TRANSFER_OPCODE = 0x0f8a7ea5;
export const COMPACT_RECORD_BYTES = 65;
export const MAX_METADATA_BYTES = 48; // 384 bits (enforced on-chain in contracts/registry.tolk & .tact)

const CURSOR_PREFIX = 'obvel_scan_cursor_v1_';
const INDEXER_URL_STORAGE = 'obvel_indexer_url';

export function getScanCursor(isTestnet: boolean): string {
  try {
    const v = localStorage.getItem(`${CURSOR_PREFIX}${isTestnet ? 'testnet' : 'mainnet'}`);
    return v && /^\d+$/.test(v) ? v : '0';
  } catch {
    return '0';
  }
}

export function setScanCursor(isTestnet: boolean, lt: string): void {
  if (!/^\d+$/.test(lt)) return;
  try {
    localStorage.setItem(`${CURSOR_PREFIX}${isTestnet ? 'testnet' : 'mainnet'}`, lt);
  } catch {
    // ignore storage quota errors
  }
}

export function resetScanCursor(isTestnet: boolean): void {
  try {
    localStorage.removeItem(`${CURSOR_PREFIX}${isTestnet ? 'testnet' : 'mainnet'}`);
  } catch {
    // ignore
  }
}

export function resolveIndexerUrl(): string {
  try {
    const custom = localStorage.getItem(INDEXER_URL_STORAGE)?.trim();
    if (custom && /^https?:\/\//i.test(custom)) return custom.replace(/\/+$/, '');
  } catch {
    // ignore
  }
  const envUrl = (import.meta as { env?: Record<string, string | undefined> }).env
    ?.VITE_OBVEL_INDEXER_URL?.trim();
  if (envUrl && /^https?:\/\//i.test(envUrl)) return envUrl.replace(/\/+$/, '');
  return '';
}

function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export interface ParsedRegistryEvent {
  ephemeralPubkeyHex: string;
  viewTag: number;
  stealthAddrHashHex: string;
  timestamp: number;
  txHash: string;
  lt: string;
  metadataText: string;
}

export interface RegistryFetchResult {
  supported: boolean;
  registryAddress: string | null;
  events: ParsedRegistryEvent[];
  packed: Uint8Array;
  latestLt: string | null;
  reason?: string;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Parses a positive decimal amount string into integer base units without float rounding.
 */
export function parseDecimalUnits(raw: string, decimals: number): bigint | null {
  const s = raw.trim().replace(',', '.');
  if (!/^\d+(\.\d+)?$/.test(s)) return null;
  const [whole, frac = ''] = s.split('.');
  const paddedFrac = frac.slice(0, decimals).padEnd(decimals, '0');
  const val = BigInt(whole) * 10n ** BigInt(decimals) + BigInt(paddedFrac || '0');
  return val > 0n ? val : null;
}

/**
 * Builds the canonical 38-byte Mode A inline stealth announcement cell
 * (`0x53544549 || scheme_id=1 || view_tag || R_eph || optional_memo<=48B`).
 */
export function buildInlineStealthCell(params: {
  ephemeralPubkeyHex: string;
  viewTag: number;
  note?: string;
}): Cell {
  const b = beginCell()
    .storeUint(INLINE_STEALTH_OPCODE, 32)
    .storeUint(1, 8)
    .storeUint(params.viewTag & 0xff, 8)
    .storeUint(BigInt('0x' + params.ephemeralPubkeyHex), 256);

  if (params.note && params.note.trim().length > 0) {
    const encoded = new TextEncoder().encode(params.note.trim()).slice(0, MAX_METADATA_BYTES);
    b.storeBuffer(Buffer.from(encoded));
  }
  return b.endCell();
}

/**
 * Encodes a Mode A inline TON transfer payload (base64 BoC) — works in 1 tx on Mainnet & Testnet.
 */
export function buildModeATonPayloadBase64(params: {
  ephemeralPubkeyHex: string;
  viewTag: number;
  note?: string;
}): string {
  return buildInlineStealthCell(params).toBoc().toString('base64');
}

/**
 * Encodes a TEP-74 `transfer` (`0x0f8a7ea5`) payload carrying the Mode A inline stealth cell
 * inside `forward_payload` (`forward_ton_amount = 1 nanoTON`), requiring 0 extra registry tx.
 */
export function buildModeAUsdtTransferPayloadBase64(params: {
  amountMicro: bigint;
  stealthDest: string;
  senderResponseAddr: string;
  ephemeralPubkeyHex: string;
  viewTag: number;
  note?: string;
}): string {
  const inlineCell = buildInlineStealthCell({
    ephemeralPubkeyHex: params.ephemeralPubkeyHex,
    viewTag: params.viewTag,
    note: params.note,
  });
  return beginCell()
    .storeUint(TEP74_TRANSFER_OPCODE, 32)
    .storeUint(0, 64)
    .storeCoins(params.amountMicro)
    .storeAddress(Address.parse(params.stealthDest))
    .storeAddress(Address.parse(params.senderResponseAddr))
    .storeBit(false) // custom_payload = null
    .storeCoins(1n) // 1 nanoTON triggers TEP-74 transfer_notification to stealth W5
    .storeBit(true) // forward_payload in ref
    .storeRef(inlineCell)
    .endCell()
    .toBoc()
    .toString('base64');
}

/**
 * Resolves the connected sender's USDT Jetton Wallet address & balance via TONAPI.
 */
export async function resolveSenderUsdtJettonWallet(
  senderAddr: string,
  isTestnet: boolean
): Promise<{ jettonWallet: string; balanceMicro: bigint }> {
  const master = isTestnet ? USDT_MASTER_TESTNET : USDT_MASTER_MAINNET;
  const url = `${resolveTonapiBase(isTestnet)}/v2/accounts/${encodeURIComponent(
    senderAddr
  )}/jettons/${encodeURIComponent(master)}`;
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error('Could not find a USDT balance on your connected wallet.');
  }
  const data = (await res.json()) as {
    balance?: string;
    wallet_address?: { address?: string };
  };
  const jw = data.wallet_address?.address;
  if (!jw) {
    throw new Error('Connected wallet has no USDT Jetton wallet yet.');
  }
  return {
    jettonWallet: Address.parse(jw).toString({ testOnly: isTestnet, bounceable: true }),
    balanceMicro: BigInt(data.balance ?? '0'),
  };
}

/**
 * Encodes an `AnnounceStealth` (0x53544541) internal message body as base64 BoC
 * for TON Connect batch transactions. Bounds optional UTF-8 note to <= 48 bytes (384 bits).
 */
export function buildAnnouncePayloadBase64(params: {
  ephemeralPubkeyHex: string;
  viewTag: number;
  stealthAddrHashHex: string;
  note?: string;
}): string {
  const b = beginCell()
    .storeUint(ANNOUNCE_STEALTH_OPCODE, 32)
    .storeUint(1, 8) // schemeId = 1 (Ed25519 + WalletContractV5R1)
    .storeUint(params.viewTag & 0xff, 8)
    .storeUint(BigInt('0x' + params.ephemeralPubkeyHex), 256)
    .storeUint(BigInt('0x' + params.stealthAddrHashHex), 256);

  if (params.note && params.note.trim().length > 0) {
    const encoded = new TextEncoder().encode(params.note.trim()).slice(0, MAX_METADATA_BYTES);
    b.storeBuffer(Buffer.from(encoded));
  }

  return b.endCell().toBoc().toString('base64');
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * Fetches incremental Mode A + Mode B stealth announcements:
 *  1. If an Obvel Compact Indexer URL is configured (`VITE_OBVEL_INDEXER_URL`), fetches
 *     `GET /v1/announcements?net=...&since_lt=...` (supports BOTH Mainnet & Testnet, Mode A & B).
 *  2. Otherwise falls back to direct TONAPI Testnet `StealthAnnouncementRegistry` polling
 *     filtered incrementally by `sinceLt`.
 */
export async function fetchLiveRegistryEvents(params: {
  isTestnet: boolean;
  limit?: number;
  sinceLt?: string;
}): Promise<RegistryFetchResult> {
  const sinceLt = params.sinceLt && /^\d+$/.test(params.sinceLt) ? params.sinceLt : '0';
  const minLt = BigInt(sinceLt);
  const indexerUrl = resolveIndexerUrl();

  // Path 1: Dedicated zero-custody Mode A + Mode B compact indexer (Mainnet & Testnet)
  if (indexerUrl) {
    const net = params.isTestnet ? 'testnet' : 'mainnet';
    const limit = Math.min(Math.max(params.limit ?? 1000, 1), 5000);
    const url = `${indexerUrl}/v1/announcements?net=${net}&since_lt=${sinceLt}&limit=${limit}`;
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`Indexer fetch failed (HTTP ${res.status})`);
    }
    const data = (await res.json()) as {
      latestLt?: string;
      packedBase64?: string;
      events?: Array<{
        ephemeralPubkeyHex: string;
        viewTag: number;
        stealthAddrHashHex: string;
        timestamp: number;
        txHash: string;
        lt: string;
        note?: string;
      }>;
    };
    const events: ParsedRegistryEvent[] = (data.events ?? []).map((ev) => ({
      ephemeralPubkeyHex: ev.ephemeralPubkeyHex,
      viewTag: ev.viewTag,
      stealthAddrHashHex: ev.stealthAddrHashHex,
      timestamp: ev.timestamp,
      txHash: ev.txHash,
      lt: ev.lt,
      metadataText: ev.note ?? '',
    }));
    return {
      supported: true,
      registryAddress: indexerUrl,
      events,
      packed: base64ToBytes(data.packedBase64 ?? ''),
      latestLt: data.latestLt ?? sinceLt,
    };
  }

  // Path 2: Direct TONAPI Testnet Registry fallback (zero backend required)
  if (!params.isTestnet) {
    return {
      supported: false,
      registryAddress: null,
      events: [],
      packed: new Uint8Array(0),
      latestLt: null,
      reason: 'Configure an Obvel indexer URL for Mainnet auto-discovery.',
    };
  }

  const limit = Math.min(Math.max(params.limit ?? 100, 1), 100);
  const url = `${resolveTonapiBase(true)}/v2/blockchain/accounts/${encodeURIComponent(
    TESTNET_REGISTRY_RAW
  )}/transactions?limit=${limit}`;

  let data: { transactions?: Array<{ hash?: string; lt?: number | string; out_msgs?: Array<{ msg_type?: string; raw_body?: string }> }> } | null = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetch(url);
    if (res.status === 429 || res.status >= 502) {
      await sleep(1200 * (attempt + 1));
      continue;
    }
    if (!res.ok) {
      throw new Error(`Testnet registry fetch failed (HTTP ${res.status})`);
    }
    data = await res.json();
    break;
  }

  if (!data) {
    throw new Error('Testnet registry rate-limited; try again in a moment.');
  }

  const events: ParsedRegistryEvent[] = [];
  let maxLt = minLt;

  for (const tx of data.transactions ?? []) {
    const txLtStr = tx.lt !== undefined ? String(tx.lt) : '0';
    const txLtBig = /^\d+$/.test(txLtStr) ? BigInt(txLtStr) : 0n;
    if (txLtBig <= minLt) continue;
    if (txLtBig > maxLt) maxLt = txLtBig;

    for (const msg of tx.out_msgs ?? []) {
      if (msg.msg_type !== 'ext_out_msg' || !msg.raw_body) continue;
      try {
        const sc = Cell.fromHex(msg.raw_body).beginParse();
        if (sc.remainingBits < 592) continue;
        const op = sc.loadUint(32);
        if (op !== STEALTH_EVENT_OPCODE) continue;
        const schemeId = sc.loadUint(8);
        if (schemeId !== 1) continue;
        const viewTag = sc.loadUint(8);
        const ephemeralPubkeyHex = sc.loadUintBig(256).toString(16).padStart(64, '0');
        const stealthAddrHashHex = sc.loadUintBig(256).toString(16).padStart(64, '0');
        const timestamp = sc.loadUint(32);

        let metadataText = '';
        if (sc.remainingBits >= 8 && sc.remainingBits % 8 === 0 && sc.remainingBits <= 384) {
          const buf = sc.loadBuffer(sc.remainingBits / 8);
          metadataText = new TextDecoder('utf-8', { fatal: false }).decode(buf).replace(/\0+$/, '');
        }

        events.push({
          ephemeralPubkeyHex,
          viewTag,
          stealthAddrHashHex,
          timestamp,
          txHash: tx.hash ?? '',
          lt: txLtStr,
          metadataText,
        });
      } catch {
        // Ignore non-conforming or unrelated external-out logs
      }
    }
  }

  // Pack into canonical 65-byte compact binary format (`R_eph[32] || viewTag[1] || stealthAddrHash[32]`)
  const packed = new Uint8Array(events.length * COMPACT_RECORD_BYTES);
  for (let i = 0; i < events.length; i++) {
    const off = i * COMPACT_RECORD_BYTES;
    packed.set(hexToBytes(events[i].ephemeralPubkeyHex), off);
    packed[off + 32] = events[i].viewTag & 0xff;
    packed.set(hexToBytes(events[i].stealthAddrHashHex), off + 33);
  }

  return {
    supported: true,
    registryAddress: TESTNET_REGISTRY_ADDRESS,
    events,
    packed,
    latestLt: maxLt.toString(),
  };
}
