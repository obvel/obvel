// Telegram Mini Apps 2.0 native adapter following tg-miniapp-ui guidelines.
// Safely detects real Telegram host vs regular browser so SecureStorage NEVER hangs outside Telegram.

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

export function isInsideTelegram(): boolean {
  const wa = window.Telegram?.WebApp;
  return Boolean(wa && typeof wa.initData === 'string' && wa.initData.length > 0);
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
      // Per tg-miniapp-ui: prefer keyword 'bg_color' over hex to avoid broken iOS glass buttons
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

  const hasNativeSecureStorage =
    inTelegram && Boolean(wa?.isVersionAtLeast?.('9.0')) && Boolean(wa?.SecureStorage);

  return {
    inTelegram,
    storageMode: hasNativeSecureStorage ? 'Device Keychain (Telegram)' : 'Browser local vault',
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

function canUseNativeSecureStorage(): boolean {
  const wa = window.Telegram?.WebApp;
  return Boolean(isInsideTelegram() && wa?.isVersionAtLeast?.('9.0') && wa?.SecureStorage);
}

export async function secureGet(key: string): Promise<string | null> {
  if (canUseNativeSecureStorage()) {
    const ss = window.Telegram!.WebApp!.SecureStorage!;
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(localStorage.getItem(key)), 400);
      try {
        ss.getItem(key, (err, val) => {
          clearTimeout(timer);
          if (err || !val) {
            resolve(localStorage.getItem(key));
          } else {
            resolve(val);
          }
        });
      } catch {
        clearTimeout(timer);
        resolve(localStorage.getItem(key));
      }
    });
  }
  return localStorage.getItem(key);
}

export async function secureSet(key: string, value: string): Promise<void> {
  localStorage.setItem(key, value);
  if (canUseNativeSecureStorage()) {
    const ss = window.Telegram!.WebApp!.SecureStorage!;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => resolve(), 400);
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
