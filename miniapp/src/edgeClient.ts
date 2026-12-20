// Client for Obvel Edge Worker (https://obvel-edge.obvel.workers.dev):
//   - Zero-custody Telegram payment alerts (registers ONLY public one-time W5 addresses)
//   - Zero-custody @handle -> public st:ton: resolution
// All mutating calls authenticate via official Telegram WebApp initData HMAC-SHA256.

const DEFAULT_OBVEL_EDGE_URL = 'https://obvel-edge.obvel.workers.dev';
const ALERTS_FLAG_KEY = 'obvel_alerts_enabled_v1';

export function getObvelEdgeBase(): string {
  const envUrl = (import.meta as { env?: Record<string, string | undefined> }).env
    ?.VITE_OBVEL_EDGE_URL?.trim();
  if (envUrl && /^https?:\/\//i.test(envUrl)) {
    return envUrl.replace(/\/+$/, '');
  }
  return DEFAULT_OBVEL_EDGE_URL;
}

export function getTelegramInitData(): string {
  const wa = window.Telegram?.WebApp;
  return typeof wa?.initData === 'string' ? wa.initData : '';
}

export function getTelegramUsername(): string {
  const u = window.Telegram?.WebApp?.initDataUnsafe?.user?.username;
  return typeof u === 'string' ? u.trim().replace(/^@/, '').toLowerCase() : '';
}

export function loadAlertsEnabled(): boolean {
  try {
    return localStorage.getItem(ALERTS_FLAG_KEY) === '1';
  } catch {
    return false;
  }
}

export function saveAlertsEnabled(enabled: boolean): void {
  try {
    if (enabled) localStorage.setItem(ALERTS_FLAG_KEY, '1');
    else localStorage.removeItem(ALERTS_FLAG_KEY);
  } catch {
    // ignore storage errors
  }
}

export interface WatchAddressEntry {
  address: string;
  label?: string;
  lastTonNano?: string;
  lastUsdtMicro?: string;
}

export async function syncPaymentAlerts(
  addresses: WatchAddressEntry[]
): Promise<{ ok: boolean; watched?: number; error?: string }> {
  const initData = getTelegramInitData();
  if (!initData) return { ok: false, error: 'Open Obvel inside Telegram to enable alerts.' };
  const res = await fetch(`${getObvelEdgeBase()}/v1/alerts/watch`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Telegram-Init-Data': initData,
    },
    body: JSON.stringify({ addresses: addresses.slice(0, 16) }),
  });
  const data = (await res.json()) as { ok?: boolean; watched?: number; error?: string };
  return res.ok && data.ok
    ? { ok: true, watched: data.watched }
    : { ok: false, error: data.error || `HTTP ${res.status}` };
}

export async function disablePaymentAlerts(): Promise<boolean> {
  const initData = getTelegramInitData();
  if (!initData) return false;
  const res = await fetch(`${getObvelEdgeBase()}/v1/alerts/watch`, {
    method: 'DELETE',
    headers: { 'X-Telegram-Init-Data': initData },
  });
  return res.ok;
}

export async function resolveObvelHandle(handle: string): Promise<string | null> {
  const clean = handle.trim().replace(/^@/, '').toLowerCase();
  if (!/^[a-z0-9_]{3,24}$/.test(clean)) return null;
  try {
    const res = await fetch(`${getObvelEdgeBase()}/v1/handle/${encodeURIComponent(clean)}`);
    if (!res.ok) return null;
    const data = (await res.json()) as { meta_address?: string };
    return typeof data.meta_address === 'string' && data.meta_address.startsWith('st:ton:')
      ? data.meta_address
      : null;
  } catch {
    return null;
  }
}

export async function claimObvelHandle(
  handle: string,
  metaAddress: string
): Promise<{ ok: boolean; handle?: string; error?: string }> {
  const initData = getTelegramInitData();
  if (!initData) return { ok: false, error: 'Open inside Telegram to claim a handle.' };
  const res = await fetch(`${getObvelEdgeBase()}/v1/handle/claim`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Telegram-Init-Data': initData,
    },
    body: JSON.stringify({ handle, meta_address: metaAddress }),
  });
  const data = (await res.json()) as { ok?: boolean; handle?: string; error?: string };
  return res.ok && data.ok
    ? { ok: true, handle: data.handle }
    : { ok: false, error: data.error || `HTTP ${res.status}` };
}
