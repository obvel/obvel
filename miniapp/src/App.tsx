import { useCallback, useEffect, useMemo, useState, type PointerEvent } from 'react';
import QRCode from 'qrcode';
import { useTonAddress, useTonConnectUI } from '@tonconnect/ui-react';
import {
  ShieldCheck,
  ShieldAlert,
  Copy,
  Check,
  Share2,
  RefreshCw,
  ArrowUpRight,
  Lock,
  Shield,
  QrCode,
  Wallet,
  Flame,
  FileCheck2,
  Users,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import wasmUrl from './wasm/stealth_wasm_bg.wasm?url';
import initWasm, {
  build_scam_bloom,
  check_scam_bloom,
  combine_recovery_shares,
  create_receipt,
  create_stealth_payment,
  generate_keypair,
  scan_announcements_batch,
  split_recovery_shares,
  verify_receipt,
} from './wasm/stealth_wasm.js';
import {
  haptic,
  initTelegramEnv,
  secureGet,
  secureSet,
  shareInTelegram,
} from './telegram';
import { fetchLiveAccount, type LiveAccountInfo } from './tonapi';
import {
  fetchStealthWalletBalances,
  withdrawStealthWallet,
  type StealthBalances,
} from './gasless';

type Tab = 'receive' | 'check' | 'balance';
type BalanceSubTab = 'payments' | 'burners';

interface KeyBundle {
  meta_address: string;
  spend_scalar_hex: string;
  view_scalar_hex: string;
}

interface StealthPayment {
  ephemeral_pubkey_hex: string;
  view_tag: number;
  stealth_pubkey_hex: string;
  raw_address: string;
  non_bounceable: string;
  bounceable: string;
}

interface SavedInvoice extends StealthPayment {
  id: string;
  amount: string;
  note: string;
  isTestnet: boolean;
  createdAt: number;
}

interface BurnerPocket extends StealthPayment {
  id: string;
  capUsdt: string;
  label: string;
  isTestnet: boolean;
  burned: boolean;
}

interface VerifiedReceiptPayload {
  address: string;
  amount: string;
  note: string;
  network: string;
  issued_at: number;
}

interface ShieldMeta {
  flaggedCount: number;
}

const KEYS_STORAGE = 'obvel_ton_stealth_v1_keys';
const INVOICES_STORAGE = 'obvel_ton_stealth_v1_invoices';
const BURNERS_STORAGE = 'obvel_ton_stealth_v1_burners';

function isValidTonAddress(addr: string): boolean {
  const s = addr.trim();
  return /^-?\d:[0-9a-fA-F]{64}$/.test(s) || /^[A-Za-z0-9_-]{48}$/.test(s);
}

function shortAddr(addr: string): string {
  if (addr.length <= 16) return addr;
  return `${addr.slice(0, 7)}…${addr.slice(-5)}`;
}

// Deterministic symmetric 5x5 geometric Obvel Seal derived from pubkey bytes
function buildSealCells(hex: string): boolean[] {
  const grid: boolean[] = [];
  for (let row = 0; row < 5; row++) {
    const byte = parseInt(hex.slice(row * 4, row * 4 + 2), 16) || 0;
    const c0 = (byte & 1) === 1;
    const c1 = ((byte >> 1) & 1) === 1;
    const c2 = ((byte >> 2) & 1) === 1;
    grid.push(c0, c1, c2, c1, c0);
  }
  return grid;
}

export default function App() {
  const [tonConnectUI] = useTonConnectUI();
  const connectedAddr = useTonAddress(true);

  const [tab, setTab] = useState<Tab>('receive');
  const [subTab, setSubTab] = useState<BalanceSubTab>('payments');
  const [ready, setReady] = useState(false);
  const [bootError, setBootError] = useState<string | null>(null);
  const [isTestnet, setIsTestnet] = useState(false);
  const [storageMode, setStorageMode] = useState('');
  const [toast, setToast] = useState<string | null>(null);

  const [keys, setKeys] = useState<KeyBundle | null>(null);
  const [bloomBytes, setBloomBytes] = useState<Uint8Array | null>(null);
  const [shieldMeta, setShieldMeta] = useState<ShieldMeta>({ flaggedCount: 0 });

  // Receive
  const [amount, setAmount] = useState('');
  const [note, setNote] = useState('');
  const [activeInvoice, setActiveInvoice] = useState<SavedInvoice | null>(null);
  const [savedInvoices, setSavedInvoices] = useState<SavedInvoice[]>([]);
  const [qrSvg, setQrSvg] = useState('');
  const [copied, setCopied] = useState<string | null>(null);
  const [sheen, setSheen] = useState({ mx: '50%', my: '0%' });

  // Check (TON addresses + Obvel receipts)
  const [checkInput, setCheckInput] = useState('');
  const [checking, setChecking] = useState(false);
  const [checkResult, setCheckResult] = useState<{
    verdict: 'ok' | 'risk' | 'warn';
    title: string;
    body: string;
    live?: LiveAccountInfo | null;
    receipt?: VerifiedReceiptPayload | null;
  } | null>(null);

  // Balance, Burners, Receipts & 2-of-3 Backup/Restore
  const [balances, setBalances] = useState<Record<string, StealthBalances>>({});
  const [refreshing, setRefreshing] = useState(false);
  const [withdrawTarget, setWithdrawTarget] = useState<StealthPayment | null>(null);
  const [withdrawDest, setWithdrawDest] = useState('');
  const [withdrawing, setWithdrawing] = useState(false);
  const [withdrawDone, setWithdrawDone] = useState<{
    amountFormatted: string;
    destination: string;
    gasless: boolean;
  } | null>(null);
  const [withdrawErr, setWithdrawErr] = useState<string | null>(null);

  const [burners, setBurners] = useState<BurnerPocket[]>([]);
  const [burnerCap, setBurnerCap] = useState('30');
  const [lastReceipt, setLastReceipt] = useState<string | null>(null);

  const [backupOpen, setBackupOpen] = useState(false);
  const [shares, setShares] = useState<string[] | null>(null);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreShareA, setRestoreShareA] = useState('');
  const [restoreShareB, setRestoreShareB] = useState('');
  const [restoreErr, setRestoreErr] = useState<string | null>(null);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2200);
  };

  useEffect(() => {
    if (connectedAddr && !withdrawDest) {
      setWithdrawDest(connectedAddr);
    }
  }, [connectedAddr, withdrawDest]);

  const persistInvoices = (list: SavedInvoice[]) => {
    setSavedInvoices(list);
    try {
      localStorage.setItem(INVOICES_STORAGE, JSON.stringify(list.slice(0, 25)));
    } catch {
      // ignore storage quota errors
    }
  };

  const persistBurners = (list: BurnerPocket[]) => {
    setBurners(list);
    try {
      localStorage.setItem(BURNERS_STORAGE, JSON.stringify(list.slice(0, 15)));
    } catch {
      // ignore storage quota errors
    }
  };

  // Boot core silently
  useEffect(() => {
    const env = initTelegramEnv();
    setStorageMode(env.storageMode);

    let cancelled = false;
    (async () => {
      try {
        await initWasm({ module_or_path: wasmUrl });
        if (cancelled) return;

        // Load real compiled ton-studio/ton-labels Bloom index
        try {
          const [bfRes, metaRes] = await Promise.all([
            fetch('./shield.tsbf'),
            fetch('./shield-meta.json'),
          ]);
          if (bfRes.ok) {
            setBloomBytes(new Uint8Array(await bfRes.arrayBuffer()));
          } else {
            setBloomBytes(build_scam_bloom([], 0.001));
          }
          if (metaRes.ok) {
            setShieldMeta((await metaRes.json()) as ShieldMeta);
          }
        } catch {
          setBloomBytes(build_scam_bloom([], 0.001));
        }

        let bundle: KeyBundle | null = null;
        const keyRead = await secureGet(KEYS_STORAGE);
        if (keyRead.status === 'error') {
          throw new Error(keyRead.reason);
        }
        if (keyRead.status === 'found') {
          try {
            const parsed = JSON.parse(keyRead.value) as KeyBundle;
            if (parsed.meta_address && parsed.spend_scalar_hex && parsed.view_scalar_hex) {
              bundle = parsed;
            } else {
              throw new Error('Stored key bundle is corrupted; refusing to overwrite existing keys.');
            }
          } catch {
            throw new Error('Stored key bundle could not be parsed; refusing to overwrite existing keys.');
          }
        }
        if (!bundle) {
          bundle = generate_keypair() as KeyBundle;
          await secureSet(KEYS_STORAGE, JSON.stringify(bundle));
        }
        if (cancelled) return;
        setKeys(bundle);

        let existingInv: SavedInvoice[] = [];
        try {
          const raw = localStorage.getItem(INVOICES_STORAGE);
          if (raw) existingInv = JSON.parse(raw) as SavedInvoice[];
        } catch {
          existingInv = [];
        }

        let existingBurners: BurnerPocket[] = [];
        try {
          const raw = localStorage.getItem(BURNERS_STORAGE);
          if (raw) existingBurners = JSON.parse(raw) as BurnerPocket[];
        } catch {
          existingBurners = [];
        }
        setBurners(existingBurners);

        const firstPay = create_stealth_payment(bundle.meta_address, false) as StealthPayment;
        const initial: SavedInvoice = {
          ...firstPay,
          id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
          amount: '',
          note: '',
          isTestnet: false,
          createdAt: Date.now(),
        };

        const list = existingInv.length > 0 ? existingInv : [initial];
        persistInvoices(list);
        setActiveInvoice(list[0]);
        setReady(true);
      } catch (err) {
        if (!cancelled) {
          setBootError(err instanceof Error ? err.message : String(err));
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, []);

  // Render QR code for active private address
  useEffect(() => {
    if (!activeInvoice) return;
    const uri = `ton://transfer/${activeInvoice.non_bounceable}`;
    QRCode.toString(uri, {
      type: 'svg',
      margin: 0,
      color: { dark: '#07080A', light: '#FFFFFF' },
    })
      .then(setQrSvg)
      .catch(() => setQrSvg(''));
  }, [activeInvoice]);

  const netInvoices = useMemo(
    () => savedInvoices.filter((i) => i.isTestnet === isTestnet),
    [savedInvoices, isTestnet]
  );

  const netBurners = useMemo(
    () => burners.filter((b) => b.isTestnet === isTestnet && !b.burned),
    [burners, isTestnet]
  );

  // Poll real on-chain TON + USDT balances for both private invoices and active burners
  const refreshLiveBalances = useCallback(async () => {
    const addrs = [
      ...netInvoices.slice(0, 6).map((i) => i.non_bounceable),
      ...netBurners.slice(0, 6).map((b) => b.non_bounceable),
    ];
    if (addrs.length === 0) return;

    setRefreshing(true);
    try {
      const entries = await Promise.all(
        addrs.map(async (addr) => [addr, await fetchStealthWalletBalances(addr, isTestnet)])
      );
      setBalances((prev) => ({ ...prev, ...Object.fromEntries(entries) }));
    } finally {
      setRefreshing(false);
    }
  }, [netInvoices, netBurners, isTestnet]);

  useEffect(() => {
    if (tab === 'balance' && ready) {
      refreshLiveBalances();
    }
  }, [tab, ready, refreshLiveBalances]);

  const handleCardPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * 100;
    const y = ((e.clientY - rect.top) / rect.height) * 100;
    setSheen({ mx: `${x.toFixed(1)}%`, my: `${y.toFixed(1)}%` });
  };

  const createNewAddress = (networkOverride?: boolean) => {
    if (!keys) return;
    const net = networkOverride ?? isTestnet;
    haptic('medium');
    const pay = create_stealth_payment(keys.meta_address, net) as StealthPayment;
    const next: SavedInvoice = {
      ...pay,
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      amount: amount.trim(),
      note: note.trim(),
      isTestnet: net,
      createdAt: Date.now(),
    };
    setActiveInvoice(next);
    persistInvoices([next, ...savedInvoices]);
  };

  const handleCreateBurner = () => {
    if (!keys) return;
    haptic('medium');
    const pay = create_stealth_payment(keys.meta_address, isTestnet) as StealthPayment;
    const pocket: BurnerPocket = {
      ...pay,
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      capUsdt: burnerCap || '30',
      label: `Burner #${netBurners.length + 1}`,
      isTestnet,
      burned: false,
    };
    persistBurners([pocket, ...burners]);
    showToast(`$${pocket.capUsdt} burner pocket ready`);
  };

  const handleBurnerAction = async (pocket: BurnerPocket) => {
    const b = balances[pocket.non_bounceable];
    const hasFunds = Boolean(b && (b.usdtMicro > 0n || b.tonNano > 15_000_000n));

    if (!hasFunds) {
      haptic('light');
      persistBurners(burners.map((item) => (item.id === pocket.id ? { ...item, burned: true } : item)));
      showToast('Empty pocket removed');
      return;
    }

    // Real on-chain sweep to a brand-new private stealth address before burning
    if (!keys) return;
    setWithdrawErr(null);
    setWithdrawing(true);
    haptic('medium');
    try {
      const freshSweepTarget = create_stealth_payment(keys.meta_address, isTestnet) as StealthPayment;
      const matches = scan_announcements_batch(
        keys.meta_address,
        keys.view_scalar_hex,
        [
          {
            ephemeral_pubkey_hex: pocket.ephemeral_pubkey_hex,
            view_tag: pocket.view_tag,
            stealth_address_hash_hex: pocket.raw_address.split(':')[1],
          },
        ],
        isTestnet
      ) as Array<{ tweak_hex: string; stealth_pubkey_hex: string }>;

      if (!matches.length) throw new Error('Unable to unlock burner wallet.');

      const res = await withdrawStealthWallet({
        stealthPubkeyHex: matches[0].stealth_pubkey_hex,
        spendScalarHex: keys.spend_scalar_hex,
        tweakHex: matches[0].tweak_hex,
        destination: freshSweepTarget.non_bounceable,
        balances: b,
        isTestnet,
      });

      const sweepInv: SavedInvoice = {
        ...freshSweepTarget,
        id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
        amount: '',
        note: `Swept from ${pocket.label}`,
        isTestnet,
        createdAt: Date.now(),
      };
      persistInvoices([sweepInv, ...savedInvoices]);
      persistBurners(burners.map((item) => (item.id === pocket.id ? { ...item, burned: true } : item)));
      setWithdrawDone(res);
      haptic('success');
      showToast(`Swept ${res.amountFormatted} & burned`);
    } catch (err) {
      setWithdrawErr(err instanceof Error ? err.message : 'Sweep failed.');
      haptic('error');
    } finally {
      setWithdrawing(false);
    }
  };

  const handleGenerateReceipt = async (inv: SavedInvoice) => {
    if (!keys) return;
    haptic('medium');
    const matches = scan_announcements_batch(
      keys.meta_address,
      keys.view_scalar_hex,
      [
        {
          ephemeral_pubkey_hex: inv.ephemeral_pubkey_hex,
          view_tag: inv.view_tag,
          stealth_address_hash_hex: inv.raw_address.split(':')[1],
        },
      ],
      inv.isTestnet
    ) as Array<{ tweak_hex: string }>;

    if (!matches.length) return;
    const b = balances[inv.non_bounceable];
    const resolvedAmount =
      b && b.usdtMicro > 0n
        ? b.usdtFormatted
        : b && b.tonNano > 0n
        ? `${b.tonFormatted} TON`
        : inv.amount || '0';

    const rcpt = create_receipt(
      keys.spend_scalar_hex,
      matches[0].tweak_hex,
      inv.isTestnet,
      resolvedAmount,
      inv.note || 'Private payment',
      Math.floor(Date.now() / 1000)
    );
    setLastReceipt(rcpt);
    try {
      await navigator.clipboard.writeText(rcpt);
    } catch {
      // ignore restricted clipboard
    }
    haptic('success');
    showToast('Payment receipt copied');
  };

  const handleSplitBackup = () => {
    if (!keys) return;
    haptic('medium');
    const generated = split_recovery_shares(
      keys.spend_scalar_hex,
      keys.view_scalar_hex
    ) as string[];
    setShares(generated);
    haptic('success');
  };

  const handleRestoreVault = async () => {
    const a = restoreShareA.trim();
    const b = restoreShareB.trim();
    if (!a || !b) {
      setRestoreErr('Paste any 2 recovery keys.');
      return;
    }
    setRestoreErr(null);
    try {
      const recovered = combine_recovery_shares([a, b]) as KeyBundle;
      await secureSet(KEYS_STORAGE, JSON.stringify(recovered));
      setKeys(recovered);
      setShares(null);
      setRestoreOpen(false);
      setRestoreShareA('');
      setRestoreShareB('');
      const fresh = create_stealth_payment(recovered.meta_address, isTestnet) as StealthPayment;
      const nextInv: SavedInvoice = {
        ...fresh,
        id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
        amount: '',
        note: '',
        isTestnet,
        createdAt: Date.now(),
      };
      setActiveInvoice(nextInv);
      persistInvoices([nextInv]);
      haptic('success');
      showToast('Vault restored');
    } catch {
      setRestoreErr('Could not restore — check that both keys are valid and distinct.');
      haptic('error');
    }
  };

  const copyText = async (tag: string, val: string, toastMsg?: string) => {
    try {
      await navigator.clipboard.writeText(val);
      haptic('light');
      setCopied(tag);
      if (toastMsg) showToast(toastMsg);
      setTimeout(() => setCopied(null), 1500);
    } catch {
      // ignore
    }
  };

  const runVerification = async (override?: string) => {
    const raw = (override ?? checkInput).trim();
    if (override !== undefined) setCheckInput(raw);
    if (!raw || !bloomBytes) return;

    if (raw.startsWith('obvel-rcpt:')) {
      try {
        const verified = verify_receipt(raw) as VerifiedReceiptPayload;
        haptic('success');
        setCheckResult({
          verdict: 'ok',
          title: 'Verified payment receipt',
          body: `Ownership of ${shortAddr(verified.address)} is cryptographically confirmed without revealing any other wallet or balance.`,
          receipt: verified,
        });
      } catch {
        haptic('error');
        setCheckResult({
          verdict: 'risk',
          title: 'Invalid or altered receipt',
          body: 'This proof does not match the claimed payment address.',
        });
      }
      return;
    }

    if (!isValidTonAddress(raw)) {
      haptic('warning');
      setCheckResult({
        verdict: 'warn',
        title: 'Unrecognized format',
        body: 'Paste a valid TON address (UQ, EQ, or 0:) or an Obvel payment receipt.',
      });
      return;
    }

    if (check_scam_bloom(bloomBytes, raw)) {
      haptic('error');
      setCheckResult({
        verdict: 'risk',
        title: 'Do not send',
        body: 'Flagged as a known scam address on TON. Sending from Telegram Wallet or an exchange may freeze your account.',
      });
      return;
    }

    setChecking(true);
    setCheckResult({
      verdict: 'ok',
      title: 'Checking on TON…',
      body: 'Passed local scam index. Verifying live on-chain status…',
    });

    const live = await fetchLiveAccount(raw, isTestnet);
    setChecking(false);

    if (live?.isScam) {
      haptic('error');
      setCheckResult({
        verdict: 'risk',
        title: 'Do not send',
        body: 'Marked as a scam contract on TON. Avoid sending from custodial wallets.',
        live,
      });
    } else if (live) {
      haptic('success');
      setCheckResult({
        verdict: 'ok',
        title: live.name ? `Looks safe · ${live.name}` : 'Looks safe',
        body: 'No scam or drainer flags found on TON.',
        live,
      });
    } else {
      haptic('success');
      setCheckResult({
        verdict: 'ok',
        title: 'No local scam flags',
        body: 'Passed local screening on your device. Live network status could not be reached.',
      });
    }
  };

  const totals = useMemo(() => {
    let usdtMicro = 0n;
    let tonNano = 0n;
    const seen = new Set<string>();
    for (const item of [...netInvoices, ...netBurners]) {
      if (seen.has(item.non_bounceable)) continue;
      seen.add(item.non_bounceable);
      const b = balances[item.non_bounceable];
      if (b) {
        usdtMicro += b.usdtMicro;
        tonNano += b.tonNano;
      }
    }
    return {
      usdt: Number(usdtMicro) / 1e6,
      ton: Number(tonNano) / 1e9,
    };
  }, [netInvoices, netBurners, balances]);

  const handleWithdrawSubmit = async () => {
    if (!keys || !withdrawTarget) return;
    const dest = withdrawDest.trim();
    if (!isValidTonAddress(dest)) {
      setWithdrawErr('Enter a valid destination TON address.');
      haptic('warning');
      return;
    }

    const bal = balances[withdrawTarget.non_bounceable];
    if (!bal || (bal.usdtMicro === 0n && bal.tonNano <= 15_000_000n)) {
      setWithdrawErr('No withdrawable funds found on this address yet.');
      haptic('warning');
      return;
    }

    setWithdrawErr(null);
    setWithdrawing(true);
    haptic('medium');
    try {
      const matches = scan_announcements_batch(
        keys.meta_address,
        keys.view_scalar_hex,
        [
          {
            ephemeral_pubkey_hex: withdrawTarget.ephemeral_pubkey_hex,
            view_tag: withdrawTarget.view_tag,
            stealth_address_hash_hex: withdrawTarget.raw_address.split(':')[1],
          },
        ],
        isTestnet
      ) as Array<{ tweak_hex: string; stealth_pubkey_hex: string }>;

      if (!matches.length) throw new Error('Unable to unlock this private address.');

      const res = await withdrawStealthWallet({
        stealthPubkeyHex: matches[0].stealth_pubkey_hex,
        spendScalarHex: keys.spend_scalar_hex,
        tweakHex: matches[0].tweak_hex,
        destination: dest,
        balances: bal,
        isTestnet,
      });

      setWithdrawDone(res);
      setWithdrawTarget(null);
      haptic('success');
      showToast(`Sent ${res.amountFormatted}`);
      setTimeout(refreshLiveBalances, 4000);
    } catch (err) {
      setWithdrawErr(err instanceof Error ? err.message : 'Withdrawal failed.');
      haptic('error');
    } finally {
      setWithdrawing(false);
    }
  };

  const sealCells = useMemo(
    () => (activeInvoice ? buildSealCells(activeInvoice.stealth_pubkey_hex) : []),
    [activeInvoice]
  );

  const dockIndex = tab === 'receive' ? 0 : tab === 'check' ? 1 : 2;

  return (
    <div className="app-frame">
      {toast && <div className="toast">{toast}</div>}

      <header className="header">
        <div className="brand">
          <svg
            width="22"
            height="22"
            viewBox="0 0 256 256"
            aria-hidden="true"
            style={{ display: 'block', flexShrink: 0 }}
          >
            <path
              fill={isTestnet ? 'var(--warn)' : 'var(--ink)'}
              fillRule="evenodd"
              d="M84,28 H172 A56,56 0 0 1 228,84 V172 A56,56 0 0 1 172,228 H84 A56,56 0 0 1 28,172 V84 A56,56 0 0 1 84,28 Z M128,66 A62,62 0 1 0 128,190 A62,62 0 1 0 128,66 Z"
            />
            <circle cx="140" cy="128" r="28" fill={isTestnet ? 'var(--warn)' : 'var(--ink)'} />
          </svg>
          <span>Obvel</span>
        </div>

        <button
          type="button"
          className="connect-pill"
          onClick={() => {
            haptic('light');
            if (connectedAddr) tonConnectUI.disconnect();
            else tonConnectUI.openModal();
          }}
        >
          {connectedAddr ? (
            <>
              <span className="live-dot" />
              <span>{shortAddr(connectedAddr)}</span>
            </>
          ) : (
            <>
              <Wallet size={13} />
              <span>Connect</span>
            </>
          )}
        </button>
      </header>

      {bootError ? (
        <div className="verdict risk">
          <div className="verdict-title">Could not start Obvel</div>
          <p className="verdict-text">{bootError}</p>
        </div>
      ) : !ready ? (
        <div style={{ padding: '72px 0', textAlign: 'center', color: 'var(--ink-dim)' }}>
          Unlocking private vault…
        </div>
      ) : (
        <main>
          {/* TAB 1: RECEIVE */}
          {tab === 'receive' && activeInvoice && (
            <section>
              <div className="amount-editor">
                <div className="amount-row">
                  <span className="amount-sign">$</span>
                  <input
                    className="amount-input"
                    type="number"
                    inputMode="decimal"
                    aria-label="Payment amount in USDT"
                    style={{ width: `${Math.max(1, (amount || '0').length) + 0.12}ch` }}
                    value={amount}
                    onChange={(e) => setAmount(e.target.value)}
                    placeholder="0"
                  />
                </div>

                <div className="preset-row">
                  {['25', '50', '100', '500'].map((v) => (
                    <button
                      key={v}
                      type="button"
                      className={`preset-pill ${amount === v ? 'active' : ''}`}
                      onClick={() => {
                        haptic('selection');
                        setAmount(v);
                      }}
                    >
                      ${v}
                    </button>
                  ))}
                </div>

                <input
                  className="note-input"
                  aria-label="Payment note"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="Add a note"
                />
              </div>

              <div
                className="private-card"
                onPointerMove={handleCardPointerMove}
                style={
                  {
                    '--mx': sheen.mx,
                    '--my': sheen.my,
                  } as React.CSSProperties
                }
              >
                <div className="card-head">
                  <span className="card-caption">
                    <Lock size={13} />
                    One-time private address
                  </span>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Generate new one-time address"
                    onClick={() => createNewAddress()}
                  >
                    <RefreshCw size={14} />
                  </button>
                </div>

                <div className="qr-stage">
                  <div
                    className="qr-frame"
                    aria-label="Private payment QR code"
                    dangerouslySetInnerHTML={{ __html: qrSvg }}
                  />

                  <div className="card-foot">
                    <div className="obvel-seal" aria-hidden="true">
                      {sealCells.map((on, i) => (
                        <span key={i} style={{ opacity: on ? 1 : 0.14 }} />
                      ))}
                    </div>

                    <button
                      type="button"
                      className="addr-copy"
                      onClick={() =>
                        copyText('addr', activeInvoice.non_bounceable, 'Private address copied')
                      }
                    >
                      <span>{shortAddr(activeInvoice.non_bounceable)}</span>
                      {copied === 'addr' ? (
                        <Check size={13} color="var(--ok)" />
                      ) : (
                        <Copy size={13} />
                      )}
                    </button>
                  </div>
                </div>
              </div>

              <div className="btn-grid">
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    haptic('light');
                    const label = amount ? `Pay $${amount} USDT` : 'Private TON payment';
                    shareInTelegram(
                      `${label}${note ? ` — ${note}` : ''}\n${activeInvoice.non_bounceable}`,
                      `ton://transfer/${activeInvoice.non_bounceable}`
                    );
                  }}
                >
                  <Share2 size={16} />
                  Share link
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() =>
                    copyText('copy', activeInvoice.non_bounceable, 'Private address copied')
                  }
                >
                  {copied === 'copy' ? <Check size={16} /> : <Copy size={16} />}
                  {copied === 'copy' ? 'Copied' : 'Copy'}
                </button>
              </div>

              <p
                style={{
                  textAlign: 'center',
                  fontSize: 12.5,
                  color: 'var(--ink-faint)',
                  marginTop: 14,
                }}
              >
                Senders never see your main wallet or balance.
              </p>
            </section>
          )}

          {/* TAB 2: CHECK (ADDRESSES & PAYMENT RECEIPTS) */}
          {tab === 'check' && (
            <section>
              <h1 className="title">Safe to send?</h1>
              <p className="subtitle">
                Verify any TON address or Obvel payment receipt privately on your device.
              </p>

              <input
                className="field"
                aria-label="TON address or Obvel receipt"
                placeholder="Paste a TON address or obvel-rcpt:…"
                value={checkInput}
                onChange={(e) => setCheckInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') runVerification();
                }}
              />

              {lastReceipt && (
                <div className="chips">
                  <button
                    type="button"
                    className="chip"
                    onClick={() => runVerification(lastReceipt)}
                  >
                    Verify copied receipt
                  </button>
                </div>
              )}

              <button
                type="button"
                className="btn btn-primary"
                style={{ marginTop: lastReceipt ? 0 : 14 }}
                disabled={checking || !checkInput.trim()}
                onClick={() => runVerification()}
              >
                <Shield size={16} />
                {checking ? 'Checking…' : 'Check now'}
              </button>

              {checkResult && (
                <div className={`verdict ${checkResult.verdict}`}>
                  <div className="verdict-title">
                    {checkResult.verdict === 'ok' ? (
                      <ShieldCheck size={19} color="var(--ok)" />
                    ) : (
                      <ShieldAlert
                        size={19}
                        color={checkResult.verdict === 'risk' ? 'var(--risk)' : 'var(--warn)'}
                      />
                    )}
                    <span>{checkResult.title}</span>
                  </div>
                  <p className="verdict-text">{checkResult.body}</p>

                  {checkResult.live && (
                    <div className="list" style={{ marginTop: 14 }}>
                      <div className="list-row">
                        <span className="list-muted">Balance</span>
                        <span className="list-val">{checkResult.live.balanceTon} TON</span>
                      </div>
                      <div className="list-row">
                        <span className="list-muted">Account</span>
                        <span className="list-val" style={{ textTransform: 'capitalize' }}>
                          {checkResult.live.status}
                        </span>
                      </div>
                    </div>
                  )}

                  {checkResult.receipt && (
                    <div className="list" style={{ marginTop: 14 }}>
                      <div className="list-row">
                        <span className="list-muted">Amount</span>
                        <span className="list-val">{checkResult.receipt.amount}</span>
                      </div>
                      <div className="list-row">
                        <span className="list-muted">Note</span>
                        <span className="list-val">{checkResult.receipt.note}</span>
                      </div>
                      <div className="list-row">
                        <span className="list-muted">Address</span>
                        <span className="list-val">{shortAddr(checkResult.receipt.address)}</span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <p style={{ fontSize: 12.5, color: 'var(--ink-faint)', marginTop: 18 }}>
                {shieldMeta.flaggedCount > 0
                  ? `${shieldMeta.flaggedCount} flagged TON scam addresses checked locally before any network request.`
                  : 'Checks addresses locally on your device before querying TON.'}
              </p>
            </section>
          )}

          {/* TAB 3: BALANCE (REAL ON-CHAIN BALANCES, BURNERS, RECEIPTS & 2-OF-3 BACKUP/RESTORE) */}
          {tab === 'balance' && keys && (
            <section>
              <div className="balance-hero">
                <div className="balance-number">${totals.usdt.toFixed(2)}</div>
                <div className="balance-sub">
                  <span>
                    {totals.ton > 0
                      ? `${totals.ton.toFixed(3)} TON · Private balance`
                      : isTestnet
                      ? 'Testnet balance'
                      : 'Private balance'}
                  </span>
                  <button
                    type="button"
                    className="addr-copy"
                    style={{ padding: 2 }}
                    aria-label="Refresh balances"
                    onClick={refreshLiveBalances}
                  >
                    <RefreshCw size={12} />
                  </button>
                </div>
              </div>

              {withdrawTarget && (
                <div className="sheet">
                  <div style={{ fontWeight: 600, marginBottom: 4 }}>Withdraw funds</div>
                  <div className="list-muted" style={{ marginBottom: 10 }}>
                    From {shortAddr(withdrawTarget.non_bounceable)}
                  </div>
                  <input
                    className="field"
                    placeholder="Destination TON address"
                    value={withdrawDest}
                    onChange={(e) => setWithdrawDest(e.target.value)}
                  />
                  <p style={{ fontSize: 12.5, color: 'var(--ink-dim)', margin: '10px 0 14px' }}>
                    {balances[withdrawTarget.non_bounceable]?.usdtMicro > 0n
                      ? 'No TON needed — network fee is covered automatically from USDT.'
                      : 'Sweeps the full TON balance to your destination wallet.'}
                  </p>
                  {withdrawErr && (
                    <div style={{ color: 'var(--risk)', fontSize: 13, marginBottom: 10 }}>
                      {withdrawErr}
                    </div>
                  )}
                  <div className="btn-grid">
                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={withdrawing}
                      onClick={handleWithdrawSubmit}
                    >
                      {withdrawing ? 'Sending…' : 'Send now'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => {
                        setWithdrawTarget(null);
                        setWithdrawErr(null);
                      }}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}

              {withdrawDone && (
                <div className="verdict ok" style={{ marginTop: 0, marginBottom: 16 }}>
                  <div className="verdict-title">
                    <ShieldCheck size={19} color="var(--ok)" />
                    <span>{`Sent ${withdrawDone.amountFormatted}`}</span>
                  </div>
                  <p className="verdict-text">
                    Broadcast to TON for {shortAddr(withdrawDone.destination)}
                    {withdrawDone.gasless ? ' with zero TON needed for gas.' : '.'}
                  </p>
                </div>
              )}

              {/* Sliding Segmented Control */}
              <div className="segmented" role="tablist">
                <div className={`segmented-thumb ${subTab === 'burners' ? 'right' : ''}`} />
                <button
                  type="button"
                  role="tab"
                  aria-selected={subTab === 'payments'}
                  className={`seg-btn ${subTab === 'payments' ? 'active' : ''}`}
                  onClick={() => {
                    haptic('selection');
                    setSubTab('payments');
                  }}
                >
                  Payments
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={subTab === 'burners'}
                  className={`seg-btn ${subTab === 'burners' ? 'active' : ''}`}
                  onClick={() => {
                    haptic('selection');
                    setSubTab('burners');
                  }}
                >
                  Burner pockets
                </button>
              </div>

              {subTab === 'payments' ? (
                <div className="list" style={{ marginTop: 4 }}>
                  {netInvoices.slice(0, 6).map((inv, idx) => {
                    const b = balances[inv.non_bounceable];
                    const canWithdraw = Boolean(b && (b.usdtMicro > 0n || b.tonNano > 15_000_000n));
                    return (
                      <div key={inv.id} className="list-row">
                        <div>
                          <div style={{ fontWeight: 500 }}>
                            {inv.note || `Private address #${netInvoices.length - idx}`}
                          </div>
                          <div className="list-muted">{shortAddr(inv.non_bounceable)}</div>
                        </div>

                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          {canWithdraw && (
                            <button
                              type="button"
                              className="btn btn-primary btn-compact"
                              onClick={() => {
                                haptic('light');
                                setWithdrawTarget(inv);
                                setWithdrawDone(null);
                                setWithdrawErr(null);
                              }}
                            >
                              <ArrowUpRight size={13} />
                              Send
                            </button>
                          )}
                          <button
                            type="button"
                            className="icon-btn"
                            title="Copy payment receipt"
                            aria-label="Copy payment receipt"
                            onClick={() => handleGenerateReceipt(inv)}
                          >
                            <FileCheck2 size={14} />
                          </button>
                          <div className="list-val" style={{ minWidth: 54 }}>
                            {refreshing && !b
                              ? '…'
                              : b && b.usdtMicro > 0n
                              ? `$${b.usdtFormatted}`
                              : b && b.tonNano > 0n
                              ? `${b.tonFormatted} TON`
                              : 'Waiting'}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div>
                  <p style={{ fontSize: 13.5, color: 'var(--ink-dim)', margin: '0 0 12px' }}>
                    Isolated one-time pockets for unfamiliar apps and mints. Even a drainer cannot
                    touch your main balance.
                  </p>

                  <div className="chips" style={{ marginTop: 0 }}>
                    {['15', '30', '50', '100'].map((c) => (
                      <button
                        key={c}
                        type="button"
                        className={`preset-pill ${burnerCap === c ? 'active' : ''}`}
                        onClick={() => {
                          haptic('selection');
                          setBurnerCap(c);
                        }}
                      >
                        ${c} cap
                      </button>
                    ))}
                  </div>

                  <button
                    type="button"
                    className="btn btn-secondary"
                    style={{ marginBottom: 14 }}
                    onClick={handleCreateBurner}
                  >
                    <Flame size={16} />
                    {`New $${burnerCap} burner pocket`}
                  </button>

                  {netBurners.map((p) => {
                    const b = balances[p.non_bounceable];
                    const hasFunds = Boolean(b && (b.usdtMicro > 0n || b.tonNano > 15_000_000n));
                    return (
                      <div key={p.id} className="burner-card">
                        <div className="burner-head">
                          <div>
                            <div className="burner-cap">${p.capUsdt} cap</div>
                            <div className="list-muted">{shortAddr(p.non_bounceable)}</div>
                          </div>
                          <span className="burner-status">
                            {b && b.usdtMicro > 0n
                              ? `$${b.usdtFormatted}`
                              : b && b.tonNano > 0n
                              ? `${b.tonFormatted} TON`
                              : 'Empty'}
                          </span>
                        </div>

                        <div className="btn-grid">
                          <button
                            type="button"
                            className="btn btn-secondary btn-compact"
                            style={{ width: '100%' }}
                            onClick={() => copyText(p.id, p.non_bounceable, 'Burner address copied')}
                          >
                            <Copy size={13} />
                            Copy address
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger-soft btn-compact"
                            style={{ width: '100%' }}
                            disabled={withdrawing}
                            onClick={() => handleBurnerAction(p)}
                          >
                            <Flame size={13} />
                            {hasFunds ? 'Sweep & burn' : 'Remove pocket'}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Trusted 2-of-3 Backup, Restore & Network */}
              <button
                type="button"
                className="disclosure-btn"
                onClick={() => {
                  haptic('light');
                  setBackupOpen((v) => !v);
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
                  <Users size={15} />
                  Trusted backup &amp; network
                </span>
                {backupOpen ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
              </button>

              {backupOpen && (
                <div style={{ paddingTop: 4 }}>
                  <p style={{ fontSize: 13, color: 'var(--ink-dim)', margin: '0 0 12px' }}>
                    Split your vault into 3 keys — any 2 restore everything, while 1 alone reveals
                    nothing.
                  </p>

                  {!shares ? (
                    <div className="btn-grid">
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={handleSplitBackup}
                      >
                        <Users size={15} />
                        Create backup
                      </button>
                      <button
                        type="button"
                        className="btn btn-secondary"
                        onClick={() => {
                          haptic('light');
                          setRestoreOpen((v) => !v);
                          setRestoreErr(null);
                        }}
                      >
                        Restore vault
                      </button>
                    </div>
                  ) : (
                    <div>
                      <div className="share-card">
                        <div>
                          <div style={{ fontWeight: 500, fontSize: 13.5 }}>Key 1 · This phone</div>
                          <div className="list-muted">{storageMode}</div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          onClick={() => copyText('share1', shares[0], 'Key 1 copied')}
                        >
                          Copy
                        </button>
                      </div>

                      <div className="share-card">
                        <div>
                          <div style={{ fontWeight: 500, fontSize: 13.5 }}>
                            Key 2 · Trusted contact
                          </div>
                          <div className="list-muted">Safe to send — useless alone</div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          onClick={() =>
                            shareInTelegram(
                              `Hold this Obvel recovery key for me (cannot access funds alone):\n${shares[1]}`
                            )
                          }
                        >
                          Send
                        </button>
                      </div>

                      <div className="share-card">
                        <div>
                          <div style={{ fontWeight: 500, fontSize: 13.5 }}>Key 3 · Backup copy</div>
                          <div className="list-muted">Save in notes or 2nd device</div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-secondary btn-compact"
                          onClick={() => copyText('share3', shares[2], 'Backup key 3 copied')}
                        >
                          Copy
                        </button>
                      </div>
                    </div>
                  )}

                  {restoreOpen && (
                    <div className="sheet">
                      <div style={{ fontWeight: 600, marginBottom: 10 }}>
                        Restore from any 2 keys
                      </div>
                      <input
                        className="field"
                        style={{ marginBottom: 8 }}
                        placeholder="Paste first key (obvel-key-…)"
                        value={restoreShareA}
                        onChange={(e) => setRestoreShareA(e.target.value)}
                      />
                      <input
                        className="field"
                        placeholder="Paste second key (obvel-key-…)"
                        value={restoreShareB}
                        onChange={(e) => setRestoreShareB(e.target.value)}
                      />
                      {restoreErr && (
                        <div style={{ color: 'var(--risk)', fontSize: 13, marginTop: 8 }}>
                          {restoreErr}
                        </div>
                      )}
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ marginTop: 12 }}
                        onClick={handleRestoreVault}
                      >
                        Restore vault
                      </button>
                    </div>
                  )}

                  <div className="list" style={{ marginTop: 14 }}>
                    <div className="list-row">
                      <span className="list-muted">Network</span>
                      <button
                        type="button"
                        className="preset-pill active"
                        onClick={() => {
                          const nextNet = !isTestnet;
                          setIsTestnet(nextNet);
                          haptic('selection');
                          const match = savedInvoices.find((i) => i.isTestnet === nextNet);
                          if (match) setActiveInvoice(match);
                          else createNewAddress(nextNet);
                        }}
                      >
                        {isTestnet ? 'Testnet' : 'Mainnet'}
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </section>
          )}
        </main>
      )}

      {/* Floating Glass Pill Dock */}
      <div className="dock-wrap">
        <nav className="dock" aria-label="Navigation">
          <div
            className="dock-indicator"
            style={{ transform: `translateX(${dockIndex * 100}%)` }}
          />
          <button
            type="button"
            className={`dock-btn ${tab === 'receive' ? 'active' : ''}`}
            onClick={() => {
              haptic('selection');
              setTab('receive');
            }}
          >
            <QrCode size={19} />
            <span>Receive</span>
          </button>
          <button
            type="button"
            className={`dock-btn ${tab === 'check' ? 'active' : ''}`}
            onClick={() => {
              haptic('selection');
              setTab('check');
            }}
          >
            <Shield size={19} />
            <span>Check</span>
          </button>
          <button
            type="button"
            className={`dock-btn ${tab === 'balance' ? 'active' : ''}`}
            onClick={() => {
              haptic('selection');
              setTab('balance');
            }}
          >
            <Wallet size={19} />
            <span>Balance</span>
          </button>
        </nav>
      </div>
    </div>
  );
}
