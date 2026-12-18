// Live public TONAPI client (Mainnet & Testnet) for real on-chain verification and W5 gasless config.

export interface LiveAccountInfo {
  address: string;
  balanceTon: string;
  status: string;
  name?: string;
  isScam: boolean;
  isWallet: boolean;
  interfaces: string[];
  memoRequired: boolean;
}

export interface GaslessConfigInfo {
  relayAddress: string;
  gasJettonsCount: number;
  supportsUsdt: boolean;
}

const USDT_MAINNET_RAW = '0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe';

function apiBase(isTestnet: boolean): string {
  return isTestnet ? 'https://testnet.tonapi.io' : 'https://tonapi.io';
}

export async function fetchLiveAccount(
  address: string,
  isTestnet: boolean
): Promise<LiveAccountInfo | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(
      `${apiBase(isTestnet)}/v2/accounts/${encodeURIComponent(address.trim())}`,
      { signal: controller.signal }
    );
    if (!res.ok) return null;
    const data = await res.json();
    const nano = BigInt(data.balance ?? 0);
    const whole = nano / 1_000_000_000n;
    const frac = (nano % 1_000_000_000n).toString().padStart(9, '0').slice(0, 3);
    return {
      address: data.address ?? address,
      balanceTon: `${whole}.${frac}`,
      status: data.status ?? 'unknown',
      name: data.name,
      isScam: Boolean(data.is_scam),
      isWallet: Boolean(data.is_wallet),
      interfaces: Array.isArray(data.interfaces) ? data.interfaces : [],
      memoRequired: Boolean(data.memo_required),
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchGaslessConfig(isTestnet: boolean): Promise<GaslessConfigInfo | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  try {
    const res = await fetch(`${apiBase(isTestnet)}/v2/gasless/config`, {
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    const jettons: Array<{ master_id?: string }> = Array.isArray(data.gas_jettons)
      ? data.gas_jettons
      : [];
    const supportsUsdt = jettons.some(
      (j) => (j.master_id ?? '').toLowerCase() === USDT_MAINNET_RAW
    );
    return {
      relayAddress: data.relay_address ?? '',
      gasJettonsCount: jettons.length,
      supportsUsdt: isTestnet ? jettons.length > 0 : supportsUsdt,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
