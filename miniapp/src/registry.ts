// Live TON StealthAnnouncementRegistry client & AnnounceStealth TL-B encoder.
// Connects directly to the deployed Tact StealthAnnouncementRegistry on TON Testnet
// and packs live `StealthAnnouncementEvent` (0x53544542) external-out messages into
// the canonical 65-byte compact binary format for off-main-thread WASM Web Worker scanning.

import { Cell, beginCell } from '@ton/core';
import { resolveTonapiBase } from './tonapi';

export const TESTNET_REGISTRY_ADDRESS = 'kQBY5v2gLeGMWaE2vx7XQpXLrP9HRfsjNmnP6sfrBIrmIm4q';
export const TESTNET_REGISTRY_RAW =
  '0:58e6fda02de18c59a136bf1ed74295cbacff4745fb233669cfeac7eb048ae622';

export const ANNOUNCE_STEALTH_OPCODE = 0x53544541;
export const STEALTH_EVENT_OPCODE = 0x53544542;
export const COMPACT_RECORD_BYTES = 65;
export const MAX_METADATA_BYTES = 48; // 384 bits (enforced on-chain in contracts/registry.tact)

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
 * Fetches live `StealthAnnouncementEvent` (0x53544542) external-out messages from the
 * deployed Testnet StealthAnnouncementRegistry and packs them into 65-byte compact binary records.
 */
export async function fetchLiveRegistryEvents(params: {
  isTestnet: boolean;
  limit?: number;
}): Promise<RegistryFetchResult> {
  if (!params.isTestnet) {
    return {
      supported: false,
      registryAddress: null,
      events: [],
      packed: new Uint8Array(0),
      latestLt: null,
      reason: 'On-chain StealthAnnouncementRegistry is currently deployed on Testnet only (v0.1.0-alpha).',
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
  let latestLt: string | null = null;

  for (const tx of data.transactions ?? []) {
    const txLt = tx.lt !== undefined ? String(tx.lt) : '0';
    if (latestLt === null) latestLt = txLt;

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
          lt: txLt,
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
    latestLt,
  };
}
