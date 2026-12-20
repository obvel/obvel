// Telegram Mini Apps 2.0 native adapter following tg-miniapp-ui guidelines.
// Security invariant:
//   - Inside Telegram (>= 9.0 with SecureStorage): secrets are stored EXCLUSIVELY in
//     hardware-backed Telegram SecureStorage. Any legacy plaintext localStorage copy is purged.
//   - Outside Telegram (or legacy Telegram < 9.0): secrets are encrypted with a non-extractable
//     Web Crypto AES-256-GCM CryptoKey and persisted in IndexedDB (`obvel_vault_v1`).
//     Zero plaintext secrets are ever written to localStorage.
//   - Ephemeral in-memory fallback is used only when both SecureStorage and IndexedDB are unavailable.

import {
  encryptedVaultGet,
  encryptedVaultSet,
  isEncryptedVaultAvailable,
} from './encryptedVault';

interface TgSecureStorage {
  setItem(key: string, value: string, cb?: (err: string | null, ok?: boolean) => void): void;
  getItem(key: string, cb: (err: string | null, val?: string) => void): void;
}

interface TgWebApp {
  initData?: string;
  initDataUnsafe?: {
    start_param?: string;
    user?: {
      id?: number;
      username?: string;
    };
  };
  platform?: string;
  version?: string;
  colorScheme?: 'light' | 'dark';
  isVersionAtLeast?: (version: string) => boolean;
  ready(): void;
  expand(): void;
  setHeaderColor?: (color: string) => void;
  setBackgroundColor?: (color: string) => void;
  onEvent?: (event: string, cb: () => void) => void;
  offEvent?: (event: string, cb: () => void) => void;
  showScanQrPopup?: (params: { text?: string }, cb?: (data: string) => boolean | void) => void;
  closeScanQrPopup?: () => void;
  HapticFeedback?: {
    impactOccurred(style: 'light' | 'medium' | 'heavy' | 'rigid' | 'soft'): void;
    notificationOccurred(type: 'error' | 'success' | 'warning'): void;
    selectionChanged(): void;
  };
  SecureStorage?: TgSecureStorage;
  openTelegramLink?: (url: string) => void;
  openLink?: (url: string) => void;
}

declare global {
  interface Window {
    Telegram?: {
      WebApp?: TgWebApp;
    };
  }
}

const ephemeralMemoryVault = new Map<string, string>();
let nativeSecureStorageUnsupported = false;

function isUnsupportedStorageError(err: unknown): boolean {
  const msg = String(err ?? '').toUpperCase();
  return msg.includes('UNSUPPORTED') || msg.includes('NOT_SUPPORTED');
}

export function isInsideTelegram(): boolean {
  const wa = window.Telegram?.WebApp;
  return Boolean(wa && typeof wa.initData === 'string' && wa.initData.length > 0);
}

export function canUseNativeSecureStorage(): boolean {
  if (nativeSecureStorageUnsupported) return false;
  const wa = window.Telegram?.WebApp;
  const platform = (wa?.platform ?? '').toLowerCase();
  // Telegram Desktop and Web clients expose the SecureStorage stub in Bot API >= 9.0
  // but return UNSUPPORTED at runtime; route them straight to the AES-256-GCM IndexedDB vault.
  if (platform === 'tdesktop' || platform === 'web' || platform === 'weba' || platform === 'webk') {
    return false;
  }
  return Boolean(isInsideTelegram() && wa?.isVersionAtLeast?.('9.0') && wa?.SecureStorage);
}

export function initTelegramEnv(): {
  inTelegram: boolean;
  storageMode: string;
  colorScheme: 'light' | 'dark';
  isLowEndAndroid: boolean;
} {
  const wa = window.Telegram?.WebApp;
  const inTelegram = isInsideTelegram();
  const isLowEndAndroid = /Telegram-Android\/.*;\s*LOW\)/.test(navigator.userAgent);

  if (wa) {
    try {
      wa.ready();
      wa.expand();
      const bgHex = wa.colorScheme === 'light' ? '#f4f5f8' : '#07080a';
      wa.setHeaderColor?.(bgHex);
      wa.setBackgroundColor?.(bgHex);
    } catch {
      // Safe fallback outside Telegram
    }
  }

  const colorScheme: 'light' | 'dark' = inTelegram && wa?.colorScheme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = colorScheme;
  if (isLowEndAndroid) {
    document.documentElement.dataset.reducedMotion = 'true';
  }

  const hasNativeSecureStorage = canUseNativeSecureStorage();
  const storageMode = hasNativeSecureStorage
    ? 'Device Keychain (Telegram SecureStorage)'
    : isEncryptedVaultAvailable()
      ? 'Encrypted browser vault (AES-256-GCM)'
      : 'Ephemeral session (export 2-of-3 backup)';

  return {
    inTelegram,
    storageMode,
    colorScheme,
    isLowEndAndroid,
  };
}

export function haptic(kind: 'light' | 'medium' | 'selection' | 'success' | 'warning' | 'error' = 'light') {
  if (!isInsideTelegram()) return;
  const hf = window.Telegram?.WebApp?.HapticFeedback;
  if (!hf) return;
  try {
    if (kind === 'selection') {
      hf.selectionChanged();
    } else if (kind === 'light' || kind === 'medium') {
      hf.impactOccurred(kind);
    } else {
      hf.notificationOccurred(kind);
    }
  } catch {
    // ignore unsupported client
  }
}

export type SecureReadResult =
  | { status: 'found'; value: string }
  | { status: 'not_found' }
  | { status: 'error'; reason: string };

/**
 * Reads a secret from hardware-backed Telegram SecureStorage.
 * CRITICAL SECURITY INVARIANT:
 *   Never collapses a SecureStorage timeout or error into `not_found` — callers MUST NOT
 *   generate/overwrite keys on `{ status: 'error' }` to prevent silent permanent key loss.
 */
export async function secureGet(key: string): Promise<SecureReadResult> {
  if (canUseNativeSecureStorage()) {
    const ss = window.Telegram!.WebApp!.SecureStorage!;
    const nativeResult = await new Promise<SecureReadResult | 'FALLBACK_UNSUPPORTED'>((resolve) => {
      const timer = setTimeout(
        () =>
          resolve({
            status: 'error',
            reason: 'Device Keychain timed out — tap Retry to unlock without overwriting keys.',
          }),
        4000
      );
      try {
        ss.getItem(key, (err, val) => {
          clearTimeout(timer);
          if (err) {
            if (isUnsupportedStorageError(err)) {
              nativeSecureStorageUnsupported = true;
              resolve('FALLBACK_UNSUPPORTED');
              return;
            }
            resolve({ status: 'error', reason: `Device Keychain error: ${String(err)}` });
            return;
          }
          if (val && val.length > 0) {
            try {
              localStorage.removeItem(key);
            } catch {
              // ignore
            }
            resolve({ status: 'found', value: val });
          } else {
            resolve({ status: 'not_found' });
          }
        });
      } catch (e) {
        clearTimeout(timer);
        if (isUnsupportedStorageError(e)) {
          nativeSecureStorageUnsupported = true;
          resolve('FALLBACK_UNSUPPORTED');
          return;
        }
        resolve({
          status: 'error',
          reason: `Device Keychain exception: ${e instanceof Error ? e.message : String(e)}`,
        });
      }
    });
    if (nativeResult !== 'FALLBACK_UNSUPPORTED') {
      return nativeResult;
    }
  }
  if (isEncryptedVaultAvailable()) {
    const idbRes = await encryptedVaultGet(key);
    if (idbRes.status === 'found' || idbRes.status === 'error') {
      try {
        localStorage.removeItem(key);
      } catch {
        // ignore
      }
      return idbRes;
    }
    // One-time transparent migration from any legacy plaintext localStorage entry
    try {
      const legacy = localStorage.getItem(key);
      if (legacy && legacy.length > 0) {
        await encryptedVaultSet(key, legacy);
        localStorage.removeItem(key);
        return { status: 'found', value: legacy };
      }
    } catch {
      // ignore storage access errors
    }
    return { status: 'not_found' };
  }
  const mem = ephemeralMemoryVault.get(key);
  return mem ? { status: 'found', value: mem } : { status: 'not_found' };
}

export async function secureSet(key: string, value: string): Promise<void> {
  ephemeralMemoryVault.set(key, value);
  try {
    localStorage.removeItem(key);
  } catch {
    // ignore
  }
  if (canUseNativeSecureStorage()) {
    const ss = window.Telegram!.WebApp!.SecureStorage!;
    const savedNatively = await new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => resolve(true), 600);
      try {
        ss.setItem(key, value, (err) => {
          clearTimeout(timer);
          if (err && isUnsupportedStorageError(err)) {
            nativeSecureStorageUnsupported = true;
            resolve(false);
            return;
          }
          resolve(true);
        });
      } catch (e) {
        clearTimeout(timer);
        if (isUnsupportedStorageError(e)) {
          nativeSecureStorageUnsupported = true;
          resolve(false);
          return;
        }
        resolve(true);
      }
    });
    if (savedNatively) return;
  }
  if (isEncryptedVaultAvailable()) {
    await encryptedVaultSet(key, value);
  }
}

export function shareInTelegram(text: string, url?: string) {
  const shareUrl = url
    ? `https://t.me/share/url?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`
    : `https://t.me/share/url?url=${encodeURIComponent(window.location.origin)}&text=${encodeURIComponent(text)}`;
  const wa = window.Telegram?.WebApp;
  if (isInsideTelegram() && wa?.openTelegramLink) {
    wa.openTelegramLink(shareUrl);
  } else {
    window.open(shareUrl, '_blank', 'noopener,noreferrer');
  }
}

export function canScanQr(): boolean {
  const wa = window.Telegram?.WebApp;
  const platform = (wa?.platform ?? '').toLowerCase();
  if (platform === 'tdesktop' || platform === 'macos' || platform === 'web' || platform === 'weba' || platform === 'webk') {
    return false;
  }
  return Boolean(isInsideTelegram() && typeof wa?.showScanQrPopup === 'function');
}

/**
 * Opens Telegram's native camera QR scanner and resolves with the scanned string (or null if closed).
 */
export function scanQrInTelegram(hint = 'Scan TON address or private ID'): Promise<string | null> {
  const wa = window.Telegram?.WebApp;
  const showScan = wa?.showScanQrPopup;
  if (!canScanQr() || !wa || !showScan) {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val: string | null) => {
      if (settled) return;
      settled = true;
      wa.offEvent?.('scanQrPopupClosed', onClosed);
      try {
        wa.closeScanQrPopup?.();
      } catch {
        // ignore
      }
      resolve(val);
    };
    const onClosed = () => finish(null);
    wa.onEvent?.('scanQrPopupClosed', onClosed);
    try {
      showScan.call(wa, { text: hint }, (data) => {
        if (typeof data === 'string' && data.trim().length > 0) {
          finish(data.trim());
          return true;
        }
        return false;
      });
    } catch {
      finish(null);
    }
  });
}

export function getTelegramStartParam(): string | null {
  const sp = window.Telegram?.WebApp?.initDataUnsafe?.start_param;
  if (typeof sp === 'string' && sp.trim().length > 0) return sp.trim();
  try {
    const qs = new URLSearchParams(window.location.search);
    const param = qs.get('tgWebAppStartParam')?.trim();
    return param || null;
  } catch {
    return null;
  }
}

/**
 * Extracts a TON address, `st:ton:` meta-address, or `obvel-rcpt:` from raw QR text or deep link.
 */
export function extractScannedTarget(raw: string): {
  value: string;
  amount?: string;
  asset?: 'usdt' | 'ton';
} {
  const s = raw.trim();
  if (s.startsWith('st:ton:') || s.startsWith('obvel-rcpt:')) {
    return { value: s };
  }
  if (s.startsWith('ton://transfer/')) {
    const withoutScheme = s.slice('ton://transfer/'.length);
    const [addrPart, queryPart] = withoutScheme.split('?');
    const qs = new URLSearchParams(queryPart ?? '');
    const jetton = qs.get('jetton');
    const amtRaw = qs.get('amount');
    let amount: string | undefined;
    if (amtRaw && /^\d+$/.test(amtRaw)) {
      const decimals = jetton ? 1e6 : 1e9;
      amount = String(Number(amtRaw) / decimals);
    }
    return { value: addrPart.trim(), amount, asset: jetton ? 'usdt' : 'ton' };
  }
  if (s.startsWith('http://') || s.startsWith('https://')) {
    try {
      const u = new URL(s);
      const pay = u.searchParams.get('pay')?.trim();
      const amount = u.searchParams.get('amount')?.trim() || undefined;
      const assetParam = u.searchParams.get('asset')?.toLowerCase();
      const asset = assetParam === 'ton' ? 'ton' : assetParam === 'usdt' ? 'usdt' : undefined;
      if (pay) return { value: pay, amount, asset };
    } catch {
      // fall through
    }
  }
  return { value: s };
}
