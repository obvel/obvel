// Telegram Mini Apps 2.0 native adapter following tg-miniapp-ui guidelines.
// Security invariant (P0-3 fix):
//   - Inside Telegram (>= 9.0 with SecureStorage): secrets are stored EXCLUSIVELY in
//     hardware-backed Telegram SecureStorage. Any legacy plaintext localStorage copy is purged.
//   - Outside Telegram in production builds: secrets remain strictly ephemeral in-memory
//     (never written to plaintext localStorage).
//   - Plaintext localStorage fallback is restricted strictly to local development (`import.meta.env.DEV`).

interface TgSecureStorage {
  setItem(key: string, value: string, cb?: (err: string | null, ok?: boolean) => void): void;
  getItem(key: string, cb: (err: string | null, val?: string) => void): void;
}

interface TgWebApp {
  initData?: string;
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
const IS_DEV = Boolean(import.meta.env?.DEV);

export function isInsideTelegram(): boolean {
  const wa = window.Telegram?.WebApp;
  return Boolean(wa && typeof wa.initData === 'string' && wa.initData.length > 0);
}

export function canUseNativeSecureStorage(): boolean {
  const wa = window.Telegram?.WebApp;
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
      wa.setHeaderColor?.('bg_color');
      wa.setBackgroundColor?.('bg_color');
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
    : IS_DEV
      ? 'Dev browser vault (localStorage)'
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

export async function secureGet(key: string): Promise<string | null> {
  if (canUseNativeSecureStorage()) {
    const ss = window.Telegram!.WebApp!.SecureStorage!;
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(ephemeralMemoryVault.get(key) ?? null), 600);
      try {
        ss.getItem(key, (err, val) => {
          clearTimeout(timer);
          if (!err && val) {
            // Purge any legacy plaintext mirror from localStorage
            try {
              localStorage.removeItem(key);
            } catch {
              // ignore
            }
            resolve(val);
          } else {
            resolve(ephemeralMemoryVault.get(key) ?? null);
          }
        });
      } catch {
        clearTimeout(timer);
        resolve(ephemeralMemoryVault.get(key) ?? null);
      }
    });
  }
  if (IS_DEV) {
    try {
      return localStorage.getItem(key) ?? ephemeralMemoryVault.get(key) ?? null;
    } catch {
      return ephemeralMemoryVault.get(key) ?? null;
    }
  }
  // Production non-Telegram browser: never persist plaintext secret keys to localStorage
  return ephemeralMemoryVault.get(key) ?? null;
}

export async function secureSet(key: string, value: string): Promise<void> {
  ephemeralMemoryVault.set(key, value);
  if (canUseNativeSecureStorage()) {
    // Never mirror secrets to localStorage when hardware SecureStorage is active
    try {
      localStorage.removeItem(key);
    } catch {
      // ignore
    }
    const ss = window.Telegram!.WebApp!.SecureStorage!;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => resolve(), 600);
      try {
        ss.setItem(key, value, () => {
          clearTimeout(timer);
          resolve();
        });
      } catch {
        clearTimeout(timer);
        resolve();
      }
    });
    return;
  }
  if (IS_DEV) {
    try {
      localStorage.setItem(key, value);
    } catch {
      // ignore storage quota errors in dev
    }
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
