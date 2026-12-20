// Client-side privacy & security UX guards:
//  1. Anti-consolidation destination tracking using salted SHA-256 hashes (never stores plaintext destinations)
//  2. Watch-only bundle export/import (`obvel-view:...`) containing ONLY `(meta_address, view_scalar)`
//  3. Shuffled, jittered sequential balance polling (replaces simultaneous Promise.all burst polling)

import { Address } from '@ton/core';

export const WATCH_ONLY_PREFIX = 'obvel-view:';
const DEST_SALT_STORAGE = 'obvel_dest_guard_salt';
const DEST_HASHES_STORAGE = 'obvel_dest_guard_hashes_v1';

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function getOrCreateGuardSalt(): string {
  try {
    const existing = localStorage.getItem(DEST_SALT_STORAGE);
    if (existing && existing.length >= 32) return existing;
    const rnd = new Uint8Array(16);
    crypto.getRandomValues(rnd);
    const salt = bytesToHex(rnd);
    localStorage.setItem(DEST_SALT_STORAGE, salt);
    return salt;
  } catch {
    return 'ephemeral-obvel-salt';
  }
}

export function normalizeTonAddressSafe(addr: string): string | null {
  try {
    return Address.parse(addr.trim()).toRawString().toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Computes a salted 16-hex-char fingerprint of a normalized TON address (`0:<64-hex>`),
 * so `UQ...`, `EQ...`, and raw forms of the same wallet always match without storing plaintext addresses.
 */
export async function hashDestinationAddress(addr: string): Promise<string | null> {
  const norm = normalizeTonAddressSafe(addr);
  if (!norm) return null;
  const salt = getOrCreateGuardSalt();
  const input = new TextEncoder().encode(`obvel-dest-v1|${salt}|${norm}`);
  const digest = await crypto.subtle.digest('SHA-256', input);
  return bytesToHex(new Uint8Array(digest).slice(0, 8));
}

function loadPastDestinationHashes(): Set<string> {
  try {
    const raw = localStorage.getItem(DEST_HASHES_STORAGE);
    if (!raw) return new Set();
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? new Set(parsed.filter((x) => typeof x === 'string')) : new Set();
  } catch {
    return new Set();
  }
}

export async function isRepeatWithdrawalDestination(addr: string): Promise<boolean> {
  const h = await hashDestinationAddress(addr);
  if (!h) return false;
  return loadPastDestinationHashes().has(h);
}

export async function recordWithdrawalDestination(addr: string): Promise<void> {
  const h = await hashDestinationAddress(addr);
  if (!h) return;
  try {
    const set = loadPastDestinationHashes();
    set.add(h);
    localStorage.setItem(DEST_HASHES_STORAGE, JSON.stringify([...set].slice(-100)));
  } catch {
    // ignore storage quota errors
  }
}

export interface WatchOnlyBundle {
  meta_address: string;
  view_scalar_hex: string;
}

function toBase64Url(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(b64u: string): string {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

/**
 * Exports a strictly watch-only key (`obvel-view:...`) for accountants, Telegram bots, or a 2nd device.
 * NEVER includes `spend_scalar_hex` — holders can scan incoming payments but CANNOT spend funds.
 */
export function encodeWatchOnlyBundle(metaAddress: string, viewScalarHex: string): string {
  const payload = JSON.stringify({
    v: 1,
    meta: metaAddress.trim(),
    view: viewScalarHex.trim().toLowerCase(),
  });
  return `${WATCH_ONLY_PREFIX}${toBase64Url(payload)}`;
}

export function decodeWatchOnlyBundle(encoded: string): WatchOnlyBundle {
  const trimmed = encoded.trim();
  if (!trimmed.startsWith(WATCH_ONLY_PREFIX)) {
    throw new Error('Watch-only key must start with obvel-view:');
  }
  const raw = fromBase64Url(trimmed.slice(WATCH_ONLY_PREFIX.length));
  const parsed = JSON.parse(raw) as { v?: number; meta?: string; view?: string };
  if (
    parsed.v !== 1 ||
    typeof parsed.meta !== 'string' ||
    !parsed.meta.startsWith('st:ton:') ||
    typeof parsed.view !== 'string' ||
    !/^[0-9a-f]{64}$/i.test(parsed.view) ||
    /^0{64}$/.test(parsed.view)
  ) {
    throw new Error('Invalid or corrupted obvel-view: watch-only key.');
  }
  return {
    meta_address: parsed.meta,
    view_scalar_hex: parsed.view.toLowerCase(),
  };
}

/**
 * Shuffles addresses and polls them sequentially with random jitter (350–900ms) instead of
 * simultaneous `Promise.all` burst polling. Note: while this breaks narrow burst-window
 * clustering, full RPC privacy still requires a user-controlled custom RPC/proxy or Tor.
 */
export async function pollAddressesSequentially<T>(
  addresses: string[],
  fetcher: (addr: string) => Promise<T>,
  onEach: (addr: string, value: T) => void,
  signal?: AbortSignal
): Promise<void> {
  const shuffled = [...addresses];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [shuffled[i], shuffled[j]] = [shuffled[j], shuffled[i]];
  }

  for (let i = 0; i < shuffled.length; i++) {
    if (signal?.aborted) return;
    if (i > 0) {
      const jitterMs = 350 + Math.floor(Math.random() * 550);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, jitterMs);
        signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true }
        );
      });
      if (signal?.aborted) return;
    }
    const addr = shuffled[i];
    const result = await fetcher(addr);
    if (!signal?.aborted) {
      onEach(addr, result);
    }
  }
}
