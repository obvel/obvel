import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent } from 'react';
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
  Send,
  Lock,
  Shield,
  QrCode,
  Wallet,
  Flame,
  FileCheck2,
  Users,
  ChevronDown,
  ChevronUp,
  Eye,
  ExternalLink,
  AlertTriangle,
  ScanLine,
  Bell,
  Trash2,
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
  canScanQr,
  extractScannedTarget,
  getTelegramStartParam,
  haptic,
  initTelegramEnv,
  scanQrInTelegram,
  secureGet,
  secureSet,
  shareInTelegram,
} from './telegram';
import { fetchLiveAccount, type LiveAccountInfo } from './tonapi';
import {
  claimObvelHandle,
  disablePaymentAlerts,
  getTelegramInitData,
  getTelegramUsername,
  loadAlertsEnabled,
  resolveObvelHandle,
  saveAlertsEnabled,
  syncPaymentAlerts,
} from './edgeClient';
import {
  USDT_MASTER_MAINNET,
  USDT_MASTER_TESTNET,
  fetchStealthWalletBalances,
  withdrawStealthWallet,
  type StealthBalances,
} from './gasless';
import {
  TESTNET_REGISTRY_ADDRESS,
  buildAnnouncePayloadBase64,
  buildModeATonPayloadBase64,
  buildModeAUsdtTransferPayloadBase64,
  fetchLiveRegistryEvents,
  getScanCursor,
  parseDecimalUnits,
  resetScanCursor,
  resolveSenderUsdtJettonWallet,
  setScanCursor,
} from './registry';
import { scanPackedInWorker } from './scannerClient';
import {
  WATCH_ONLY_PREFIX,
  decodeWatchOnlyBundle,
  encodeWatchOnlyBundle,
  isRepeatWithdrawalDestination,
  pollAddressesSequentially,
  recordWithdrawalDestination,
} from './privacyGuards';

type Tab = 'receive' | 'send' | 'check' | 'balance';
type BalanceSubTab = 'payments' | 'burners';
type Asset = 'usdt' | 'ton';

interface KeyBundle {
  meta_address: string;
  spend_scalar_hex: string;
  view_scalar_hex: string;
  watchOnly?: boolean;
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
  discoveredOnChain?: boolean;
  txHash?: string;
  shared?: boolean;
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

const KEYS_STORAGE = 'obvel_ton_stealth_v1_keys';
const INVOICES_STORAGE = 'obvel_ton_stealth_v1_invoices';
const BURNERS_STORAGE = 'obvel_ton_stealth_v1_burners';
const BACKUP_CONFIRMED_STORAGE = 'obvel_backup_confirmed_v1';

function isValidTonAddress(addr: string): boolean {
  const s = addr.trim();
  return /^-?\d:[0-9a-fA-F]{64}$/.test(s) || /^[A-Za-z0-9_-]{48}$/.test(s);
}

function shortAddr(addr: string): string {
  if (addr.length <= 16) return addr;
  return `${addr.slice(0, 7)}…${addr.slice(-5)}`;
}

/**
 * Extracts a TON address or `obvel-rcpt:` receipt from raw text, explorer URLs
 * (tonviewer.com, tonscan.org), ton:// URIs, or clickable Obvel `?verify=` proof links.
 */
function normalizeCheckInput(raw: string): string {
  const s = raw.trim();
  if (!s) return '';
  if (s.startsWith('obvel-rcpt:')) return s;
  if (s.startsWith('ton://transfer/')) {
    return s.slice('ton://transfer/'.length).split('?')[0].trim();
  }
  if (/^https?:\/\//i.test(s)) {
    try {
      const u = new URL(s);
      const verify = u.searchParams.get('verify')?.trim();
      if (verify) return verify;
      const check = u.searchParams.get('check')?.trim();
      if (check) return check;
      const segments = u.pathname.split('/').filter(Boolean);
      const addrSeg = segments.find((seg) => isValidTonAddress(seg));
      if (addrSeg) return addrSeg;
    } catch {
      // fall through
    }
  }
  return s;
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
  const [bootNonce, setBootNonce] = useState(0);
  const [isTestnet, setIsTestnet] = useState(false);
  const [toast, setToast] = useState<string | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);

  const [keys, setKeys] = useState<KeyBundle | null>(null);
  const [bloomBytes, setBloomBytes] = useState<Uint8Array | null>(null);

  // Receive
  const [receiveAsset, setReceiveAsset] = useState<Asset>('usdt');
  const [amount, setAmount] = useState('');
  const [note, setNote] = useState('');
  const [activeInvoice, setActiveInvoice] = useState<SavedInvoice | null>(null);
  const [savedInvoices, setSavedInvoices] = useState<SavedInvoice[]>([]);
  const [qrSvg, setQrSvg] = useState('');
  const [copied, setCopied] = useState<string | null>(null);
  const [sheen, setSheen] = useState({ mx: '50%', my: '50%' });

  // Send to st:ton:... (Mode A inline USDT/TON on Mainnet & Testnet)
  const [sendAsset, setSendAsset] = useState<Asset>('usdt');
  const [sendMeta, setSendMeta] = useState('');
  const [sendAmount, setSendAmount] = useState('10');
  const [sendNote, setSendNote] = useState('');
  const [sendDerived, setSendDerived] = useState<StealthPayment | null>(null);
  const [sendMetaErr, setSendMetaErr] = useState<string | null>(null);
  const [sendingPrivate, setSendingPrivate] = useState(false);
  const [sendDone, setSendDone] = useState<{
    stealthAddress: string;
    amountLabel: string;
    isTestnet: boolean;
  } | null>(null);
  const [qrScanSupported, setQrScanSupported] = useState(false);
  const [backupConfirmed, setBackupConfirmed] = useState(() => {
    try {
      return localStorage.getItem(BACKUP_CONFIRMED_STORAGE) === '1';
    } catch {
      return false;
    }
  });

  // Silent live registry Web Worker scanner
  const [scanningRegistry, setScanningRegistry] = useState(false);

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
  const [withdrawRepeatDest, setWithdrawRepeatDest] = useState(false);
  const [withdrawScamDest, setWithdrawScamDest] = useState(false);
  const [withdrawAckConsolidation, setWithdrawAckConsolidation] = useState(false);

  const [burners, setBurners] = useState<BurnerPocket[]>([]);
  const [burnerCap, setBurnerCap] = useState('30');
  const [lastReceipt, setLastReceipt] = useState<string | null>(null);

  const [backupOpen, setBackupOpen] = useState(false);
  const [shares, setShares] = useState<string[] | null>(null);
  const [restoreOpen, setRestoreOpen] = useState(false);
  const [restoreShareA, setRestoreShareA] = useState('');
  const [restoreShareB, setRestoreShareB] = useState('');
  const [restoreErr, setRestoreErr] = useState<string | null>(null);
  const [alertsEnabled, setAlertsEnabled] = useState(() => loadAlertsEnabled());
  const [alertsBusy, setAlertsBusy] = useState(false);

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
    initTelegramEnv();
    setBootError(null);

    let cancelled = false;
    (async () => {
      try {
        await initWasm({ module_or_path: wasmUrl });
        if (cancelled) return;

        // Load real compiled ton-studio/ton-labels Bloom index
        try {
          const bfRes = await fetch('./shield.tsbf');
          if (bfRes.ok) {
            setBloomBytes(new Uint8Array(await bfRes.arrayBuffer()));
          } else {
            setBloomBytes(build_scam_bloom([], 0.001));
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
            if (
              parsed.meta_address &&
              parsed.view_scalar_hex &&
              (parsed.watchOnly || parsed.spend_scalar_hex)
            ) {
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

        // Support shareable payment links (?pay=st:ton:...), proof verification (?verify=obvel-rcpt:...),
        // direct scam screening (?tab=check&check=UQ...), and Telegram startapp deep links
        setQrScanSupported(canScanQr());
        try {
          const qs = new URLSearchParams(window.location.search);
          let payMeta = qs.get('pay')?.trim() ?? '';
          const toHandle = qs.get('to')?.trim() ?? '';
          if (!payMeta && toHandle) {
            const resolved = await resolveObvelHandle(toHandle);
            if (resolved) payMeta = resolved;
          }
          let payAmt = qs.get('amount')?.trim() ?? '';
          let payAsset = qs.get('asset')?.trim().toLowerCase() ?? '';
          const payNet = qs.get('net')?.trim().toLowerCase();
          const verifyParam = qs.get('verify')?.trim() ?? '';
          let checkParam = qs.get('check')?.trim() ?? '';
          const tabParam = qs.get('tab')?.trim().toLowerCase() ?? '';

          const startParam = getTelegramStartParam();
          if (!payMeta && startParam && startParam.startsWith('pay_')) {
            const parts = startParam.slice(4).split('__');
            const rawMeta = parts[0] ?? '';
            payMeta = rawMeta.startsWith('st:ton:') ? rawMeta : `st:ton:${rawMeta}`;
            if (parts[1]) payAmt = parts[1];
            if (parts[2]) payAsset = parts[2].toLowerCase();
          } else if (!checkParam && startParam && startParam.startsWith('chk_')) {
            checkParam = startParam.slice(4).trim();
          }

          if (verifyParam && verifyParam.startsWith('obvel-rcpt:')) {
            setCheckInput(verifyParam);
            setTab('check');
            try {
              const verified = verify_receipt(verifyParam) as VerifiedReceiptPayload;
              setCheckResult({
                verdict: 'ok',
                title: 'Verified payment receipt',
                body: `Ownership of ${shortAddr(verified.address)} is cryptographically confirmed without revealing any other wallet or balance.`,
                receipt: verified,
              });
            } catch {
              setCheckResult({
                verdict: 'risk',
                title: 'Invalid or altered receipt',
                body: 'This proof does not match the claimed payment address.',
              });
            }
          } else if (payMeta && payMeta.startsWith('st:ton:')) {
            if (payNet === 'testnet') setIsTestnet(true);
            else if (payNet === 'mainnet') setIsTestnet(false);
            setSendMeta(payMeta);
            if (payAsset === 'ton' || payAsset === 'gram') setSendAsset('ton');
            else if (payAsset === 'usdt') setSendAsset('usdt');
            if (payAmt) setSendAmount(payAmt);
            setTab('send');
          } else if (tabParam === 'check' || checkParam) {
            if (checkParam) setCheckInput(normalizeCheckInput(checkParam));
            setTab('check');
          } else if (payNet === 'testnet') {
            setIsTestnet(true);
          }
        } catch {
          // ignore malformed query string
        }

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
  }, [bootNonce]);

  // Build standard TON transfer URI (including jetton master & exact integer amount when specified)
  const receiveTransferUri = useMemo(() => {
    if (!activeInvoice) return '';
    const params = new URLSearchParams();
    if (receiveAsset === 'usdt') {
      const micro = parseDecimalUnits(amount, 6);
      if (micro) {
        params.set('jetton', isTestnet ? USDT_MASTER_TESTNET : USDT_MASTER_MAINNET);
        params.set('amount', micro.toString());
      }
    } else {
      const nano = parseDecimalUnits(amount, 9);
      if (nano) {
        params.set('amount', nano.toString());
      }
    }
    if (note.trim()) {
      params.set('text', note.trim().slice(0, 48));
    }
    const q = params.toString();
    return `ton://transfer/${activeInvoice.non_bounceable}${q ? `?${q}` : ''}`;
  }, [activeInvoice, receiveAsset, amount, note, isTestnet]);

  // Render QR code for active private payment URI
  useEffect(() => {
    if (!receiveTransferUri) return;
    QRCode.toString(receiveTransferUri, {
      type: 'svg',
      margin: 0,
      color: { dark: '#07080A', light: '#FFFFFF' },
    })
      .then(setQrSvg)
      .catch(() => setQrSvg(''));
  }, [receiveTransferUri]);

  const netInvoices = useMemo(
    () => savedInvoices.filter((i) => i.isTestnet === isTestnet),
    [savedInvoices, isTestnet]
  );

  const netBurners = useMemo(
    () => burners.filter((b) => b.isTestnet === isTestnet && !b.burned),
    [burners, isTestnet]
  );

  // Poll real on-chain TON + USDT balances sequentially with shuffled random jitter
  // (eliminates simultaneous Promise.all burst correlation; cancels cleanly on unmount/tab switch)
  const refreshLiveBalances = useCallback(async () => {
    const addrs = Array.from(
      new Set([
        ...netInvoices.slice(0, 6).map((i) => i.non_bounceable),
        ...netBurners.slice(0, 6).map((b) => b.non_bounceable),
      ])
    );
    if (addrs.length === 0) return;

    pollAbortRef.current?.abort();
    const controller = new AbortController();
    pollAbortRef.current = controller;

    setRefreshing(true);
    try {
      await pollAddressesSequentially(
        addrs,
        (addr) => fetchStealthWalletBalances(addr, isTestnet),
        (addr, bal) => {
          setBalances((prev) => ({ ...prev, [addr]: bal }));
        },
        controller.signal
      );
    } finally {
      if (!controller.signal.aborted) {
        setRefreshing(false);
      }
    }
  }, [netInvoices, netBurners, isTestnet]);

  const refreshSingleBalance = useCallback(
    async (addr: string) => {
      haptic('light');
      const bal = await fetchStealthWalletBalances(addr, isTestnet);
      setBalances((prev) => ({ ...prev, [addr]: bal }));
      showToast('Balance updated');
    },
    [isTestnet]
  );

  // Check withdraw destination against local scam Bloom filter & salted anti-consolidation history
  useEffect(() => {
    let active = true;
    setWithdrawAckConsolidation(false);
    const dest = withdrawDest.trim();
    if (!withdrawTarget || !dest || !isValidTonAddress(dest)) {
      setWithdrawRepeatDest(false);
      setWithdrawScamDest(false);
      return;
    }
    const flagged = Boolean(bloomBytes && check_scam_bloom(bloomBytes, dest));
    setWithdrawScamDest(flagged);
    isRepeatWithdrawalDestination(dest).then((repeat) => {
      if (active) setWithdrawRepeatDest(repeat);
    });
    return () => {
      active = false;
    };
  }, [withdrawDest, withdrawTarget, bloomBytes]);

  // Live derive one-time stealth W5 address whenever sender pastes a valid `st:ton:...` meta-address
  const rerollSendDerivation = useCallback(
    (metaStr: string, testnetFlag: boolean) => {
      const trimmed = metaStr.trim();
      if (!trimmed) {
        setSendDerived(null);
        setSendMetaErr(null);
        return;
      }
      if (!ready) return;
      if (/^@[a-zA-Z0-9_]{3,24}$/.test(trimmed)) {
        setSendDerived(null);
        setSendMetaErr(null);
        return;
      }
      try {
        const pay = create_stealth_payment(trimmed, testnetFlag) as StealthPayment;
        setSendDerived(pay);
        setSendMetaErr(null);
      } catch {
        setSendDerived(null);
        if (isValidTonAddress(trimmed)) {
          setSendMetaErr(
            'That looks like a standard TON address. Paste a recipient st:ton: private ID or @handle to send privately.'
          );
        } else {
          setSendMetaErr('Invalid st:ton: private ID or @handle');
        }
      }
    },
    [ready]
  );

  useEffect(() => {
    rerollSendDerivation(sendMeta, isTestnet);
  }, [sendMeta, isTestnet, rerollSendDerivation]);

  // Auto-resolve `@handle` typed into Send input via zero-custody Obvel directory
  useEffect(() => {
    const trimmed = sendMeta.trim();
    if (!ready || !/^@[a-zA-Z0-9_]{3,24}$/.test(trimmed)) return;
    let cancelled = false;
    const timer = setTimeout(async () => {
      const resolved = await resolveObvelHandle(trimmed);
      if (cancelled) return;
      if (resolved) {
        setSendMeta(resolved);
        showToast(`Resolved ${trimmed}`);
      } else {
        setSendMetaErr(`Handle ${trimmed} not found on Obvel`);
      }
    }, 350);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [sendMeta, ready]);

  // Keep watched public invoice addresses synced for Telegram payment alerts when opted in
  useEffect(() => {
    if (!alertsEnabled || !ready || isTestnet) return;
    if (!getTelegramInitData()) return;
    const mainnetAddrs = savedInvoices
      .filter((inv) => !inv.isTestnet)
      .slice(0, 16)
      .map((inv) => {
        const b = balances[inv.non_bounceable];
        return {
          address: inv.non_bounceable,
          label: inv.note || '',
          lastTonNano: b ? b.tonNano.toString() : '0',
          lastUsdtMicro: b ? b.usdtMicro.toString() : '0',
        };
      });
    if (mainnetAddrs.length === 0) return;
    void syncPaymentAlerts(mainnetAddrs);
  }, [alertsEnabled, ready, isTestnet, savedInvoices]);

  // Scan live announcements incrementally (since_lt) in off-main-thread Web Worker
  const scanLiveRegistry = useCallback(
    async (keysOverride?: KeyBundle, testnetOverride?: boolean) => {
      const activeKeys = keysOverride ?? keys;
      const net = testnetOverride ?? isTestnet;
      if (!activeKeys || !ready) return;

      setScanningRegistry(true);
      try {
        const sinceLt = getScanCursor(net);
        const fetched = await fetchLiveRegistryEvents({ isTestnet: net, limit: 1000, sinceLt });
        if (!fetched.supported) return;
        if (fetched.latestLt && fetched.latestLt !== sinceLt) {
          setScanCursor(net, fetched.latestLt);
        }
        if (fetched.events.length === 0) return;

        const scanRes = await scanPackedInWorker({
          metaAddress: activeKeys.meta_address,
          viewScalarHex: activeKeys.view_scalar_hex,
          packed: fetched.packed,
          isTestnet: net,
        });

        let newlyDiscovered = 0;
        const discoveredList: SavedInvoice[] = [];
        for (const m of scanRes.matches) {
          const ev = fetched.events[m.index];
          if (!ev) continue;
          discoveredList.push({
            id: `reg-${ev.txHash || m.raw_address}`,
            ephemeral_pubkey_hex: ev.ephemeralPubkeyHex,
            view_tag: ev.viewTag,
            stealth_pubkey_hex: m.stealth_pubkey_hex,
            raw_address: m.raw_address,
            non_bounceable: m.non_bounceable,
            bounceable: m.bounceable,
            amount: '',
            note: ev.metadataText || 'Private payment',
            isTestnet: net,
            createdAt: ev.timestamp ? ev.timestamp * 1000 : Date.now(),
            discoveredOnChain: true,
            txHash: ev.txHash,
          });
        }

        if (discoveredList.length > 0) {
          setSavedInvoices((prev) => {
            const existing = new Set(prev.map((p) => p.non_bounceable));
            const additions = discoveredList.filter((d) => !existing.has(d.non_bounceable));
            newlyDiscovered = additions.length;
            if (additions.length === 0) return prev;
            const merged = [...additions, ...prev];
            try {
              localStorage.setItem(INVOICES_STORAGE, JSON.stringify(merged.slice(0, 30)));
            } catch {
              // ignore quota
            }
            return merged;
          });
          const entries = await Promise.all(
            discoveredList.map(async (d) => [
              d.non_bounceable,
              await fetchStealthWalletBalances(d.non_bounceable, net),
            ])
          );
          setBalances((prev) => ({ ...prev, ...Object.fromEntries(entries) }));
        }

        if (newlyDiscovered > 0) {
          haptic('success');
          showToast(`Found ${newlyDiscovered} new payment${newlyDiscovered > 1 ? 's' : ''}`);
        }
      } catch {
        // fail silently during background sync
      } finally {
        setScanningRegistry(false);
      }
    },
    [keys, isTestnet, ready]
  );

  // Send Mode A private transfer (USDT via TEP-74 forward_payload OR native TON) on Mainnet & Testnet
  const handleSendPrivately = async () => {
    if (!sendDerived) return;
    if (!connectedAddr) {
      tonConnectUI.openModal();
      return;
    }

    setSendMetaErr(null);
    setSendDone(null);

    if (sendAsset === 'usdt') {
      const micro = parseDecimalUnits(sendAmount, 6);
      if (!micro || micro < 10_000n) {
        setSendMetaErr('Enter at least 0.01 USDT.');
        haptic('warning');
        return;
      }

      setSendingPrivate(true);
      haptic('medium');
      try {
        const { jettonWallet, balanceMicro } = await resolveSenderUsdtJettonWallet(
          connectedAddr,
          isTestnet
        );
        if (balanceMicro < micro) {
          throw new Error(
            `Insufficient USDT balance (${(Number(balanceMicro) / 1e6).toFixed(2)} USDT available).`
          );
        }
        const payload = buildModeAUsdtTransferPayloadBase64({
          amountMicro: micro,
          stealthDest: sendDerived.non_bounceable,
          senderResponseAddr: connectedAddr,
          ephemeralPubkeyHex: sendDerived.ephemeral_pubkey_hex,
          viewTag: sendDerived.view_tag,
          note: sendNote,
        });

        await tonConnectUI.sendTransaction({
          validUntil: Math.floor(Date.now() / 1000) + 300,
          messages: [
            {
              address: jettonWallet,
              amount: '60000000', // 0.06 TON gas attached; excess refunded by TEP-74 JettonWallet
              payload,
            },
          ],
        });

        setSendDone({
          stealthAddress: sendDerived.non_bounceable,
          amountLabel: `$${sendAmount.trim()} USDT`,
          isTestnet,
        });
        haptic('success');
        showToast('Private USDT transfer sent');
        rerollSendDerivation(sendMeta, isTestnet);
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Transaction rejected or failed.';
        setSendMetaErr(msg);
        haptic('error');
      } finally {
        setSendingPrivate(false);
      }
      return;
    }

    const nano = parseDecimalUnits(sendAmount, 9);
    if (!nano || nano < 20_000_000n) {
      setSendMetaErr('Enter at least 0.02 GRAM.');
      haptic('warning');
      return;
    }

    setSendingPrivate(true);
    haptic('medium');
    try {
      const modeAPayload = buildModeATonPayloadBase64({
        ephemeralPubkeyHex: sendDerived.ephemeral_pubkey_hex,
        viewTag: sendDerived.view_tag,
        note: sendNote,
      });

      const messages: Array<{ address: string; amount: string; payload?: string }> = [
        {
          address: sendDerived.non_bounceable,
          amount: nano.toString(),
          payload: modeAPayload,
        },
      ];

      // On Testnet, also emit to the live Testnet Registry so Web Worker scanning picks it up immediately
      if (isTestnet) {
        const stealthHashHex = sendDerived.raw_address.split(':')[1];
        messages.push({
          address: TESTNET_REGISTRY_ADDRESS,
          amount: '60000000',
          payload: buildAnnouncePayloadBase64({
            ephemeralPubkeyHex: sendDerived.ephemeral_pubkey_hex,
            viewTag: sendDerived.view_tag,
            stealthAddrHashHex: stealthHashHex,
            note: sendNote,
          }),
        });
      }

      await tonConnectUI.sendTransaction({
        validUntil: Math.floor(Date.now() / 1000) + 300,
        messages,
      });

      setSendDone({
        stealthAddress: sendDerived.non_bounceable,
        amountLabel: `${sendAmount.trim()} GRAM`,
        isTestnet,
      });
      haptic('success');
      showToast('Private transfer sent');
      rerollSendDerivation(sendMeta, isTestnet);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Transaction rejected or failed.';
      setSendMetaErr(msg);
      haptic('error');
    } finally {
      setSendingPrivate(false);
    }
  };

  useEffect(() => {
    if (tab === 'balance' && ready) {
      refreshLiveBalances();
      scanLiveRegistry();
    }
  }, [tab, ready, isTestnet, refreshLiveBalances, scanLiveRegistry]);

  const handleCardPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = ((e.clientX - rect.left) / rect.width) * 100;
    const y = ((e.clientY - rect.top) / rect.height) * 100;
    setSheen({ mx: `${x.toFixed(1)}%`, my: `${y.toFixed(1)}%` });
  };

  const markActiveInvoiceShared = () => {
    if (!activeInvoice) return;
    const trimmedAmt = amount.trim();
    const trimmedNote = note.trim();
    if (
      activeInvoice.shared &&
      activeInvoice.amount === trimmedAmt &&
      activeInvoice.note === trimmedNote
    ) {
      return;
    }
    const updated: SavedInvoice = {
      ...activeInvoice,
      amount: trimmedAmt,
      note: trimmedNote,
      shared: true,
    };
    setActiveInvoice(updated);
    const exists = savedInvoices.some((i) => i.id === updated.id);
    persistInvoices(
      exists
        ? savedInvoices.map((i) => (i.id === updated.id ? updated : i))
        : [updated, ...savedInvoices]
    );
  };

  const hasInvoiceFunds = (inv: SavedInvoice): boolean => {
    const b = balances[inv.non_bounceable];
    return Boolean(b && (b.jettons.length > 0 || b.tonNano > 0n));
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
      shared: false,
    };
    // Replace previous unshared, unfunded address in-place so rolling addresses never litters Balance
    const shouldReplacePrev = Boolean(
      activeInvoice &&
        activeInvoice.isTestnet === net &&
        !activeInvoice.shared &&
        !activeInvoice.discoveredOnChain &&
        !hasInvoiceFunds(activeInvoice)
    );
    const baseList = shouldReplacePrev
      ? savedInvoices.filter((i) => i.id !== activeInvoice!.id)
      : savedInvoices;
    setActiveInvoice(next);
    persistInvoices([next, ...baseList]);
  };

  const handleDeleteInvoice = (inv: SavedInvoice) => {
    if (hasInvoiceFunds(inv)) {
      showToast('Cannot remove an address with funds');
      haptic('warning');
      return;
    }
    haptic('light');
    const remaining = savedInvoices.filter((i) => i.id !== inv.id);
    if (activeInvoice?.id === inv.id) {
      const nextForNet = remaining.find((i) => i.isTestnet === inv.isTestnet);
      if (nextForNet) {
        setActiveInvoice(nextForNet);
        persistInvoices(remaining);
      } else if (keys) {
        const pay = create_stealth_payment(keys.meta_address, inv.isTestnet) as StealthPayment;
        const fresh: SavedInvoice = {
          ...pay,
          id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
          amount: '',
          note: '',
          isTestnet: inv.isTestnet,
          createdAt: Date.now(),
          shared: false,
        };
        setActiveInvoice(fresh);
        persistInvoices([fresh, ...remaining]);
      } else {
        setActiveInvoice(null);
        persistInvoices(remaining);
      }
    } else {
      persistInvoices(remaining);
    }
    showToast('Removed unused address');
  };

  const handleClearUnusedInvoices = () => {
    haptic('medium');
    const kept = savedInvoices.filter(
      (inv) =>
        inv.isTestnet !== isTestnet ||
        hasInvoiceFunds(inv) ||
        inv.discoveredOnChain ||
        inv.id === activeInvoice?.id
    );
    const removedCount = savedInvoices.length - kept.length;
    if (removedCount <= 0) return;
    persistInvoices(kept);
    showToast(`Cleared ${removedCount} unused ${removedCount === 1 ? 'address' : 'addresses'}`);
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
    const hasFunds = Boolean(b && (b.jettons.length > 0 || b.tonNano > 15_000_000n));

    if (!hasFunds) {
      haptic('light');
      persistBurners(burners.map((item) => (item.id === pocket.id ? { ...item, burned: true } : item)));
      showToast('Empty pocket removed');
      return;
    }

    // Real on-chain sweep to a brand-new private stealth address before burning
    if (!keys) return;
    if (keys.watchOnly || !keys.spend_scalar_hex) {
      showToast('Watch-only mode — spend key not on this device');
      haptic('warning');
      return;
    }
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

  const handleFundBurner = async (pocket: BurnerPocket) => {
    if (!connectedAddr) {
      tonConnectUI.openModal();
      return;
    }
    const micro = parseDecimalUnits(pocket.capUsdt, 6);
    if (!micro) return;
    haptic('medium');
    try {
      const { jettonWallet, balanceMicro } = await resolveSenderUsdtJettonWallet(
        connectedAddr,
        pocket.isTestnet
      );
      if (balanceMicro < micro) {
        showToast(`Need $${pocket.capUsdt} USDT in connected wallet`);
        haptic('warning');
        return;
      }
      const payload = buildModeAUsdtTransferPayloadBase64({
        amountMicro: micro,
        stealthDest: pocket.non_bounceable,
        senderResponseAddr: connectedAddr,
        ephemeralPubkeyHex: pocket.ephemeral_pubkey_hex,
        viewTag: pocket.view_tag,
        note: pocket.label,
      });
      await tonConnectUI.sendTransaction({
        validUntil: Math.floor(Date.now() / 1000) + 300,
        messages: [{ address: jettonWallet, amount: '60000000', payload }],
      });
      haptic('success');
      showToast(`Funded burner with $${pocket.capUsdt} USDT`);
      setTimeout(() => refreshSingleBalance(pocket.non_bounceable), 4000);
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Funding cancelled');
      haptic('error');
    }
  };

  const handleGenerateReceipt = async (inv: SavedInvoice) => {
    if (!keys) return;
    if (keys.watchOnly || !keys.spend_scalar_hex) {
      showToast('Watch-only mode cannot sign payment receipts');
      haptic('warning');
      return;
    }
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
        ? `${b.tonFormatted} GRAM`
        : inv.amount || '0';

    const rcpt = create_receipt(
      keys.spend_scalar_hex,
      matches[0].tweak_hex,
      inv.isTestnet,
      resolvedAmount,
      inv.note || 'Private payment',
      Math.floor(Date.now() / 1000)
    );
    const proofUrl = `${window.location.origin}${window.location.pathname}?verify=${encodeURIComponent(rcpt)}`;
    setLastReceipt(rcpt);
    try {
      await navigator.clipboard.writeText(proofUrl);
    } catch {
      // ignore restricted clipboard
    }
    haptic('success');
    showToast('Clickable proof link copied');
  };

  const markBackupConfirmed = () => {
    setBackupConfirmed(true);
    try {
      localStorage.setItem(BACKUP_CONFIRMED_STORAGE, '1');
    } catch {
      // ignore
    }
  };

  const handleSplitBackup = () => {
    if (!keys || keys.watchOnly || !keys.spend_scalar_hex) {
      showToast('Watch-only vaults have no spend key to split');
      return;
    }
    haptic('medium');
    const generated = split_recovery_shares(
      keys.spend_scalar_hex,
      keys.view_scalar_hex
    ) as string[];
    setShares(generated);
    markBackupConfirmed();
    haptic('success');
  };

  const handleRestoreVault = async () => {
    const a = restoreShareA.trim();
    const b = restoreShareB.trim();
    if (!a) {
      setRestoreErr('Paste 2 recovery keys (obvel-key-…) or a watch-only key (obvel-view:…).');
      return;
    }
    setRestoreErr(null);
    try {
      let recovered: KeyBundle;
      if (a.startsWith(WATCH_ONLY_PREFIX)) {
        const wo = decodeWatchOnlyBundle(a);
        recovered = {
          meta_address: wo.meta_address,
          view_scalar_hex: wo.view_scalar_hex,
          spend_scalar_hex: '',
          watchOnly: true,
        };
      } else {
        if (!b) {
          setRestoreErr('Paste both recovery keys (any 2 of 3).');
          return;
        }
        recovered = combine_recovery_shares([a, b]) as KeyBundle;
      }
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
      resetScanCursor(false);
      resetScanCursor(true);
      markBackupConfirmed();
      haptic('success');
      showToast(recovered.watchOnly ? 'Watch-only vault imported' : 'Vault restored');
      scanLiveRegistry(recovered, isTestnet);
    } catch {
      setRestoreErr('Could not restore — check that keys are valid and distinct.');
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
    const raw = normalizeCheckInput(override ?? checkInput);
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
        body: 'Paste a TON address, explorer link (Tonviewer/Tonscan), or Obvel proof link.',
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
      const warnMemo = live.memoRequired;
      setCheckResult({
        verdict: warnMemo ? 'warn' : 'ok',
        title: live.name ? `Looks safe · ${live.name}` : 'Looks safe',
        body: warnMemo
          ? 'No scam flags found, but this looks like an exchange deposit address — include the required memo/tag.'
          : 'No scam or drainer flags found on TON.',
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
    let otherJettonLabel: string | null = null;
    const seen = new Set<string>();
    for (const item of [...netInvoices, ...netBurners]) {
      if (seen.has(item.non_bounceable)) continue;
      seen.add(item.non_bounceable);
      const b = balances[item.non_bounceable];
      if (b) {
        usdtMicro += b.usdtMicro;
        tonNano += b.tonNano;
        if (!otherJettonLabel) {
          const nonUsdt = b.jettons.find((j) => j.symbol !== 'USDT');
          if (nonUsdt) otherJettonLabel = `${nonUsdt.formatted} ${nonUsdt.symbol}`;
        }
      }
    }
    return {
      usdt: Number(usdtMicro) / 1e6,
      ton: Number(tonNano) / 1e9,
      otherJettonLabel,
    };
  }, [netInvoices, netBurners, balances]);

  const handleWithdrawSubmit = async () => {
    if (!keys || !withdrawTarget) return;
    if (keys.watchOnly || !keys.spend_scalar_hex) {
      setWithdrawErr('Watch-only mode: import your 2-of-3 recovery keys to spend funds.');
      haptic('warning');
      return;
    }
    const dest = withdrawDest.trim();
    if (!isValidTonAddress(dest)) {
      setWithdrawErr('Enter a valid destination TON address.');
      haptic('warning');
      return;
    }
    if (withdrawScamDest || (bloomBytes && check_scam_bloom(bloomBytes, dest))) {
      setWithdrawErr('Blocked: destination matches a flagged TON scam/drainer address.');
      haptic('error');
      return;
    }
    if (withdrawRepeatDest && !withdrawAckConsolidation) {
      setWithdrawErr(
        'Please confirm the anti-consolidation warning below or choose a fresh destination address.'
      );
      haptic('warning');
      return;
    }

    const bal = balances[withdrawTarget.non_bounceable];
    if (!bal || (bal.jettons.length === 0 && bal.tonNano <= 15_000_000n)) {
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

      await recordWithdrawalDestination(dest);
      setWithdrawDone(res);
      setWithdrawTarget(null);
      setWithdrawAckConsolidation(false);
      haptic('success');
      showToast(`Sent ${res.amountFormatted}`);
      setTimeout(() => refreshSingleBalance(withdrawTarget.non_bounceable), 4000);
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

  const dockIndex = tab === 'receive' ? 0 : tab === 'send' ? 1 : tab === 'check' ? 2 : 3;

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
          {isTestnet && (
            <button
              type="button"
              className="preset-pill active"
              style={{
                marginLeft: 4,
                padding: '2px 8px',
                fontSize: 11,
                color: 'var(--warn)',
              }}
              onClick={() => {
                setIsTestnet(false);
                haptic('selection');
                const match = savedInvoices.find((i) => !i.isTestnet);
                if (match) setActiveInvoice(match);
                else createNewAddress(false);
              }}
            >
              Testnet
            </button>
          )}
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
          <div className="verdict-title">Could not unlock private vault</div>
          <p className="verdict-text">{bootError}</p>
          <button
            type="button"
            className="btn btn-secondary btn-compact"
            style={{ marginTop: 12 }}
            onClick={() => {
              haptic('light');
              setBootNonce((n) => n + 1);
            }}
          >
            <RefreshCw size={13} />
            Retry unlock
          </button>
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
                <div className="asset-switch" role="group" aria-label="Asset">
                  <button
                    type="button"
                    className={`asset-pill ${receiveAsset === 'usdt' ? 'active' : ''}`}
                    onClick={() => {
                      haptic('selection');
                      setReceiveAsset('usdt');
                      setAmount('');
                    }}
                  >
                    USDT
                  </button>
                  <button
                    type="button"
                    className={`asset-pill ${receiveAsset === 'ton' ? 'active' : ''}`}
                    onClick={() => {
                      haptic('selection');
                      setReceiveAsset('ton');
                      setAmount('');
                    }}
                  >
                    GRAM
                  </button>
                </div>

                <div className="amount-row">
                  {receiveAsset === 'usdt' && <span className="amount-sign">$</span>}
                  <input
                    className="amount-input"
                    type="number"
                    inputMode="decimal"
                    aria-label={receiveAsset === 'usdt' ? 'Payment amount in USDT' : 'Payment amount in GRAM'}
                    style={{ width: `${Math.max(1, (amount || '0').length) + 0.12}ch` }}
                    value={amount}
                    onChange={(e) => setAmount(e.target.value)}
                    placeholder="0"
                  />
                  {receiveAsset === 'ton' && (
                    <span className="amount-sign" style={{ fontSize: 22, marginLeft: 4 }}>
                      GRAM
                    </span>
                  )}
                </div>

                <div className="preset-row">
                  {(receiveAsset === 'usdt' ? ['25', '50', '100', '500'] : ['1', '5', '10', '25']).map(
                    (v) => (
                      <button
                        key={v}
                        type="button"
                        className={`preset-pill ${amount === v ? 'active' : ''}`}
                        onClick={() => {
                          haptic('selection');
                          setAmount(v);
                        }}
                      >
                        {receiveAsset === 'usdt' ? `$${v}` : `${v} GRAM`}
                      </button>
                    )
                  )}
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
                      onClick={() => {
                        markActiveInvoiceShared();
                        copyText('addr', activeInvoice.non_bounceable, 'Private address copied');
                      }}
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
                    markActiveInvoiceShared();
                    const label = amount
                      ? receiveAsset === 'usdt'
                        ? `Pay $${amount} USDT`
                        : `Pay ${amount} GRAM`
                      : 'Private TON payment';
                    shareInTelegram(
                      `${label}${note ? ` — ${note}` : ''}\n${activeInvoice.non_bounceable}`,
                      receiveTransferUri
                    );
                  }}
                >
                  <Share2 size={16} />
                  Share invoice
                </button>
                {keys && (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() =>
                      copyText('meta', keys.meta_address, 'Private ID copied')
                    }
                  >
                    {copied === 'meta' ? <Check size={16} /> : <Copy size={16} />}
                    {copied === 'meta' ? 'Copied' : 'Private ID'}
                  </button>
                )}
              </div>

              <p
                style={{
                  textAlign: 'center',
                  fontSize: 12,
                  color: 'var(--ink-faint)',
                  marginTop: 14,
                  lineHeight: 1.45,
                }}
              >
                Non-custodial Wallet V5R1 addresses on the TON blockchain — accepts USDT, GRAM, and any TEP-74 Jetton via TON Connect.
              </p>
            </section>
          )}

          {/* TAB 2: SEND */}
          {tab === 'send' && (
            <section>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  marginBottom: 6,
                }}
              >
                <h1 className="title" style={{ margin: 0 }}>
                  Send privately
                </h1>
                <div className="asset-switch" style={{ marginBottom: 0 }} role="group" aria-label="Asset">
                  <button
                    type="button"
                    className={`asset-pill ${sendAsset === 'usdt' ? 'active' : ''}`}
                    onClick={() => {
                      haptic('selection');
                      setSendAsset('usdt');
                      setSendAmount('10');
                      setSendMetaErr(null);
                    }}
                  >
                    USDT
                  </button>
                  <button
                    type="button"
                    className={`asset-pill ${sendAsset === 'ton' ? 'active' : ''}`}
                    onClick={() => {
                      haptic('selection');
                      setSendAsset('ton');
                      setSendAmount('0.5');
                      setSendMetaErr(null);
                    }}
                  >
                    GRAM
                  </button>
                </div>
              </div>
              <p className="subtitle">
                Paste a recipient&apos;s private ID. Obvel sends to a fresh one-time address
                automatically.
              </p>

              <div className="field-wrap">
                <input
                  className={`field ${qrScanSupported ? 'with-scan' : ''}`}
                  aria-label="Recipient private ID or @handle"
                  placeholder="Paste st:ton:… or @handle"
                  value={sendMeta}
                  onChange={(e) => {
                    setSendMeta(e.target.value);
                    setSendDone(null);
                  }}
                />
                {qrScanSupported && (
                  <button
                    type="button"
                    className="field-scan-btn"
                    aria-label="Scan QR code"
                    onClick={async () => {
                      haptic('light');
                      const scanned = await scanQrInTelegram('Scan recipient st:ton: QR');
                      if (!scanned) return;
                      const parsed = extractScannedTarget(scanned);
                      setSendMeta(parsed.value);
                      if (parsed.asset) setSendAsset(parsed.asset);
                      if (parsed.amount) setSendAmount(parsed.amount);
                      setSendDone(null);
                    }}
                  >
                    <ScanLine size={15} />
                  </button>
                )}
              </div>

              <div className="preset-row" style={{ justifyContent: 'flex-start', marginTop: 12 }}>
                {(sendAsset === 'usdt' ? ['10', '25', '50', '100'] : ['0.2', '0.5', '1', '5']).map(
                  (v) => (
                    <button
                      key={v}
                      type="button"
                      className={`preset-pill ${sendAmount === v ? 'active' : ''}`}
                      onClick={() => {
                        haptic('selection');
                        setSendAmount(v);
                      }}
                    >
                      {sendAsset === 'usdt' ? `$${v}` : `${v} GRAM`}
                    </button>
                  )
                )}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.3fr', gap: 10, marginTop: 10 }}>
                <input
                  className="field"
                  type="number"
                  inputMode="decimal"
                  aria-label={sendAsset === 'usdt' ? 'Amount in USDT' : 'Amount in GRAM'}
                  placeholder={sendAsset === 'usdt' ? 'USDT amount' : 'GRAM amount'}
                  value={sendAmount}
                  onChange={(e) => setSendAmount(e.target.value)}
                />
                <input
                  className="field"
                  aria-label="Optional note"
                  placeholder="Optional note"
                  maxLength={48}
                  value={sendNote}
                  onChange={(e) => setSendNote(e.target.value)}
                />
              </div>

              {sendMetaErr && (
                <div style={{ color: 'var(--risk)', fontSize: 13, marginTop: 10 }}>
                  {sendMetaErr}
                </div>
              )}

              {sendDerived && (
                <div
                  className="list-row"
                  style={{ marginTop: 12, borderTop: '1px solid var(--hairline)' }}
                >
                  <div>
                    <div className="list-muted">One-time address</div>
                    <div
                      style={{
                        fontFamily: "'JetBrains Mono', ui-monospace, monospace",
                        fontSize: 12.5,
                        marginTop: 2,
                      }}
                    >
                      {shortAddr(sendDerived.non_bounceable)}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Generate new one-time address"
                    onClick={() => {
                      haptic('light');
                      rerollSendDerivation(sendMeta, isTestnet);
                    }}
                  >
                    <RefreshCw size={13} />
                  </button>
                </div>
              )}

              <button
                type="button"
                className="btn btn-primary"
                style={{ marginTop: 16 }}
                disabled={sendingPrivate || !sendDerived}
                onClick={handleSendPrivately}
              >
                <Send size={16} />
                {sendingPrivate
                  ? 'Confirm in wallet…'
                  : !connectedAddr
                  ? 'Connect wallet to send'
                  : sendAsset === 'usdt'
                  ? `Send $${sendAmount || '0'} USDT privately`
                  : `Send ${sendAmount || '0'} GRAM privately`}
              </button>

              {sendDone && (
                <div className="verdict ok" style={{ marginTop: 14 }}>
                  <div className="verdict-title">
                    <ShieldCheck size={19} color="var(--ok)" />
                    <span>Sent {sendDone.amountLabel} privately</span>
                  </div>
                  <p className="verdict-text">
                    Delivered to one-time address {shortAddr(sendDone.stealthAddress)}.
                  </p>
                  <a
                    href={`https://${sendDone.isTestnet ? 'testnet.' : ''}tonviewer.com/${sendDone.stealthAddress}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{
                      display: 'inline-block',
                      marginTop: 8,
                      fontSize: 12.5,
                      color: 'var(--ok)',
                      textDecoration: 'underline',
                    }}
                  >
                    View transaction →
                  </a>
                </div>
              )}
            </section>
          )}

          {/* TAB 2: CHECK (ADDRESSES & PAYMENT RECEIPTS) */}
          {tab === 'check' && (
            <section>
              <h1 className="title">Safe to send?</h1>
              <p className="subtitle">
                Verify any TON address or Obvel payment receipt privately on your device.
              </p>

              <div className="field-wrap">
                <input
                  className={`field ${qrScanSupported ? 'with-scan' : ''}`}
                  aria-label="TON address or Obvel receipt"
                  placeholder="Paste a TON address or obvel-rcpt:…"
                  value={checkInput}
                  onChange={(e) => setCheckInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') runVerification();
                  }}
                />
                {qrScanSupported && (
                  <button
                    type="button"
                    className="field-scan-btn"
                    aria-label="Scan QR code"
                    onClick={async () => {
                      haptic('light');
                      const scanned = await scanQrInTelegram('Scan TON address QR');
                      if (!scanned) return;
                      const parsed = extractScannedTarget(scanned);
                      runVerification(parsed.value);
                    }}
                  >
                    <ScanLine size={15} />
                  </button>
                )}
              </div>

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
                        <span className="list-muted">Type</span>
                        <span className="list-val">
                          {checkResult.live.isWallet
                            ? checkResult.live.interfaces[0]?.replace(/_/g, ' ') || 'Wallet'
                            : checkResult.live.status === 'uninit'
                            ? 'Unused wallet'
                            : 'Smart contract'}
                        </span>
                      </div>
                      <div className="list-row">
                        <span className="list-muted">Balance</span>
                        <span className="list-val">{checkResult.live.balanceTon} GRAM</span>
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
                Checked locally on your device before querying TON.
              </p>
            </section>
          )}

          {/* TAB 3: BALANCE (REAL ON-CHAIN BALANCES, BURNERS, RECEIPTS & 2-OF-3 BACKUP/RESTORE) */}
          {tab === 'balance' && keys && (
            <section>
              <div className="balance-hero">
                <div className="balance-number">
                  {totals.usdt > 0
                    ? `$${totals.usdt.toFixed(2)}`
                    : totals.otherJettonLabel
                    ? totals.otherJettonLabel
                    : totals.ton > 0
                    ? `${totals.ton.toFixed(3)} GRAM`
                    : '$0.00'}
                </div>
                <div className="balance-sub">
                  <span>
                    {keys.watchOnly && 'Watch-only · '}
                    {(totals.usdt > 0 || totals.otherJettonLabel) && totals.ton > 0
                      ? `${totals.ton.toFixed(3)} GRAM · `
                      : ''}
                    {isTestnet ? 'Testnet balance' : 'Private balance'}
                  </span>
                  <button
                    type="button"
                    className="addr-copy"
                    style={{ padding: 2 }}
                    aria-label="Refresh balances"
                    onClick={() => {
                      haptic('light');
                      refreshLiveBalances();
                      scanLiveRegistry();
                    }}
                  >
                    <RefreshCw
                      size={12}
                      className={refreshing || scanningRegistry ? 'spin' : undefined}
                    />
                  </button>
                </div>
              </div>

              {(totals.usdt > 0 || totals.ton > 0 || Boolean(totals.otherJettonLabel)) &&
                !keys.watchOnly &&
                !backupConfirmed && (
                <div
                  className="sheet"
                  style={{
                    marginTop: 0,
                    marginBottom: 14,
                    padding: '12px 14px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 12,
                  }}
                >
                  <div style={{ fontSize: 12.5, color: 'var(--ink-dim)', lineHeight: 1.4 }}>
                    <strong style={{ color: 'var(--ink)' }}>Back up your vault</strong> — save your
                    2-of-3 keys so you never lose funds on reinstall.
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-compact"
                    style={{ flexShrink: 0 }}
                    onClick={() => {
                      haptic('light');
                      setBackupOpen(true);
                      handleSplitBackup();
                    }}
                  >
                    Back up
                  </button>
                </div>
              )}

              {withdrawTarget && (
                <div className="sheet">
                  <div style={{ fontWeight: 600, marginBottom: 4 }}>Withdraw funds</div>
                  <div className="list-muted" style={{ marginBottom: 10 }}>
                    From {shortAddr(withdrawTarget.non_bounceable)}
                  </div>
                  <div className="field-wrap">
                    <input
                      className={`field ${qrScanSupported ? 'with-scan' : ''}`}
                      placeholder="Destination TON address"
                      value={withdrawDest}
                      onChange={(e) => setWithdrawDest(e.target.value)}
                    />
                    {qrScanSupported && (
                      <button
                        type="button"
                        className="field-scan-btn"
                        aria-label="Scan destination QR"
                        onClick={async () => {
                          haptic('light');
                          const scanned = await scanQrInTelegram('Scan destination TON address');
                          if (!scanned) return;
                          setWithdrawDest(extractScannedTarget(scanned).value);
                        }}
                      >
                        <ScanLine size={15} />
                      </button>
                    )}
                  </div>
                  {withdrawScamDest && (
                    <div className="verdict risk" style={{ marginTop: 10, padding: '10px 12px' }}>
                      <div className="verdict-title" style={{ fontSize: 13 }}>
                        <ShieldAlert size={15} color="var(--risk)" />
                        <span>Flagged scam destination</span>
                      </div>
                      <p className="verdict-text" style={{ fontSize: 12, marginTop: 4 }}>
                        This address is in the local TON scam index. Withdrawal is blocked to
                        protect your funds.
                      </p>
                    </div>
                  )}
                  {withdrawRepeatDest && !withdrawScamDest && (
                    <div className="verdict warn" style={{ marginTop: 10, padding: '10px 12px' }}>
                      <div className="verdict-title" style={{ fontSize: 13 }}>
                        <AlertTriangle size={15} color="var(--warn)" />
                        <span>Privacy warning: consolidation</span>
                      </div>
                      <p className="verdict-text" style={{ fontSize: 12, marginTop: 4 }}>
                        You previously withdrew another stealth payment to this destination.
                        Sweeping multiple stealth wallets to one address links them publicly
                        on-chain.
                      </p>
                      <label
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 8,
                          marginTop: 8,
                          fontSize: 12,
                          color: 'var(--ink)',
                          cursor: 'pointer',
                        }}
                      >
                        <input
                          type="checkbox"
                          checked={withdrawAckConsolidation}
                          onChange={(e) => setWithdrawAckConsolidation(e.target.checked)}
                        />
                        <span>I understand — send to this same address anyway</span>
                      </label>
                    </div>
                  )}
                  <p style={{ fontSize: 12.5, color: 'var(--ink-dim)', margin: '10px 0 14px' }}>
                    {(() => {
                      const topJ = balances[withdrawTarget.non_bounceable]?.jettons[0];
                      if (topJ) {
                        return topJ.gaslessSupported && !isTestnet
                          ? `No GRAM needed — network fee is covered automatically from ${topJ.symbol}.`
                          : `Transfers ${topJ.formatted} ${topJ.symbol} using GRAM gas on this address.`;
                      }
                      return 'Sweeps the full GRAM balance to your destination wallet.';
                    })()}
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
                      disabled={
                        withdrawing ||
                        withdrawScamDest ||
                        (withdrawRepeatDest && !withdrawAckConsolidation)
                      }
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
                    {withdrawDone.gasless ? ' with zero GRAM needed for gas.' : '.'}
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

              {subTab === 'payments' ? (() => {
                const sortedInvoices = [...netInvoices].sort((a, b) => {
                  const aFunded = hasInvoiceFunds(a) ? 1 : 0;
                  const bFunded = hasInvoiceFunds(b) ? 1 : 0;
                  if (aFunded !== bFunded) return bFunded - aFunded;
                  return b.createdAt - a.createdAt;
                });
                const clearableUnusedCount = sortedInvoices.filter(
                  (inv) => !hasInvoiceFunds(inv) && !inv.discoveredOnChain && inv.id !== activeInvoice?.id
                ).length;

                return (
                  <div>
                    {clearableUnusedCount > 0 && (
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          marginBottom: 6,
                        }}
                      >
                        <span className="list-muted" style={{ fontSize: 12 }}>
                          {sortedInvoices.length} {sortedInvoices.length === 1 ? 'address' : 'addresses'}
                        </span>
                        <button
                          type="button"
                          className="subtle-link"
                          onClick={handleClearUnusedInvoices}
                        >
                          <Trash2 size={12} />
                          Clear unused ({clearableUnusedCount})
                        </button>
                      </div>
                    )}
                    <div className="list payments-scroll" style={{ marginTop: 4 }}>
                      {sortedInvoices.map((inv, idx) => {
                        const b = balances[inv.non_bounceable];
                        const topJ = b?.jettons[0];
                        const hasFunds = hasInvoiceFunds(inv);
                        const canWithdraw = Boolean(b && (b.jettons.length > 0 || b.tonNano > 15_000_000n));
                        return (
                          <div key={inv.id} className="list-row">
                            <div style={{ minWidth: 0 }}>
                              <div style={{ fontWeight: 500, display: 'flex', alignItems: 'center', gap: 6 }}>
                                <span>
                                  {inv.note ||
                                    (inv.id === activeInvoice?.id && !hasFunds
                                      ? 'Active receive address'
                                      : `Private address #${sortedInvoices.length - idx}`)}
                                </span>
                                {inv.discoveredOnChain && (
                                  <span
                                    style={{
                                      fontSize: 10.5,
                                      padding: '2px 6px',
                                      borderRadius: 999,
                                      background: 'rgba(16, 185, 129, 0.14)',
                                      color: 'var(--ok)',
                                      fontWeight: 600,
                                    }}
                                  >
                                    On-chain
                                  </span>
                                )}
                              </div>
                              <div className="list-muted">{shortAddr(inv.non_bounceable)}</div>
                            </div>

                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                              {canWithdraw && !keys.watchOnly && (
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
                              {!keys.watchOnly && hasFunds && (
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="Copy payment receipt"
                                  aria-label="Copy payment receipt"
                                  onClick={() => handleGenerateReceipt(inv)}
                                >
                                  <FileCheck2 size={14} />
                                </button>
                              )}
                              {inv.txHash && (
                                <a
                                  className="icon-btn"
                                  title="View on Tonviewer"
                                  aria-label="View on Tonviewer"
                                  href={`https://${inv.isTestnet ? 'testnet.' : ''}tonviewer.com/transaction/${inv.txHash}`}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  <ExternalLink size={13} />
                                </a>
                              )}
                              <div className="list-val" style={{ minWidth: 50 }}>
                                {refreshing && !b
                                  ? '…'
                                  : topJ
                                  ? topJ.symbol === 'USDT'
                                    ? `$${topJ.formatted}`
                                    : `${topJ.formatted} ${topJ.symbol}`
                                  : b && b.tonNano > 0n
                                  ? `${b.tonFormatted} GRAM`
                                  : 'Waiting'}
                              </div>
                              {!hasFunds && (
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="Remove unused address"
                                  aria-label="Remove unused address"
                                  onClick={() => handleDeleteInvoice(inv)}
                                >
                                  <Trash2 size={13} />
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                );
              })() : (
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
                    const topJ = b?.jettons[0];
                    const hasFunds = Boolean(b && (b.jettons.length > 0 || b.tonNano > 15_000_000n));
                    return (
                      <div key={p.id} className="burner-card">
                        <div className="burner-head">
                          <div>
                            <div className="burner-cap">${p.capUsdt} cap</div>
                            <div className="list-muted">{shortAddr(p.non_bounceable)}</div>
                          </div>
                          <span className="burner-status">
                            {topJ
                              ? topJ.symbol === 'USDT'
                                ? `$${topJ.formatted}`
                                : `${topJ.formatted} ${topJ.symbol}`
                              : b && b.tonNano > 0n
                              ? `${b.tonFormatted} GRAM`
                              : 'Empty'}
                          </span>
                        </div>

                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1.2fr', gap: 8 }}>
                          <button
                            type="button"
                            className="btn btn-primary btn-compact"
                            style={{ width: '100%' }}
                            onClick={() => handleFundBurner(p)}
                          >
                            Fund
                          </button>
                          <button
                            type="button"
                            className="btn btn-secondary btn-compact"
                            style={{ width: '100%' }}
                            onClick={() => copyText(p.id, p.non_bounceable, 'Burner address copied')}
                          >
                            <Copy size={13} />
                            Copy
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger-soft btn-compact"
                            style={{ width: '100%' }}
                            disabled={withdrawing}
                            onClick={() => handleBurnerAction(p)}
                          >
                            <Flame size={13} />
                            {hasFunds ? 'Burn' : 'Remove'}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}

              {/* Backup & Security */}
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
                  Backup &amp; security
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
                          <div className="list-muted">Saved on this device</div>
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
                        Restore vault or import watch-only
                      </div>
                      <input
                        className="field"
                        style={{ marginBottom: 8 }}
                        placeholder="First key (obvel-key-…) or watch-only (obvel-view:…)"
                        value={restoreShareA}
                        onChange={(e) => setRestoreShareA(e.target.value)}
                      />
                      {!restoreShareA.trim().startsWith(WATCH_ONLY_PREFIX) && (
                        <input
                          className="field"
                          placeholder="Second key (obvel-key-…)"
                          value={restoreShareB}
                          onChange={(e) => setRestoreShareB(e.target.value)}
                        />
                      )}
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
                      <div>
                        <div style={{ fontSize: 13.5, fontWeight: 500 }}>Payment alerts</div>
                        <div className="list-muted" style={{ fontSize: 11.5 }}>
                          Telegram ping via @obvelxyz_bot — zero custody
                        </div>
                      </div>
                      <button
                        type="button"
                        className={`btn btn-compact ${alertsEnabled ? 'btn-primary' : 'btn-secondary'}`}
                        disabled={alertsBusy}
                        onClick={async () => {
                          haptic('selection');
                          if (!getTelegramInitData()) {
                            window.open('https://t.me/obvelxyz_bot/app', '_blank', 'noopener,noreferrer');
                            return;
                          }
                          setAlertsBusy(true);
                          try {
                            if (alertsEnabled) {
                              await disablePaymentAlerts();
                              saveAlertsEnabled(false);
                              setAlertsEnabled(false);
                              showToast('Payment alerts paused');
                            } else {
                              const entries = savedInvoices
                                .filter((inv) => !inv.isTestnet)
                                .slice(0, 16)
                                .map((inv) => {
                                  const b = balances[inv.non_bounceable];
                                  return {
                                    address: inv.non_bounceable,
                                    label: inv.note || '',
                                    lastTonNano: b ? b.tonNano.toString() : '0',
                                    lastUsdtMicro: b ? b.usdtMicro.toString() : '0',
                                  };
                                });
                              const res = await syncPaymentAlerts(entries);
                              if (!res.ok) {
                                showToast(res.error || 'Could not enable alerts');
                              } else {
                                saveAlertsEnabled(true);
                                setAlertsEnabled(true);
                                const tgUser = getTelegramUsername();
                                if (tgUser && keys?.meta_address) {
                                  void claimObvelHandle(tgUser, keys.meta_address);
                                }
                                showToast('Payment alerts enabled');
                              }
                            }
                          } finally {
                            setAlertsBusy(false);
                          }
                        }}
                      >
                        <Bell size={13} />
                        {alertsBusy ? '…' : alertsEnabled ? 'On' : 'Enable'}
                      </button>
                    </div>
                    <div className="list-row">
                      <div>
                        <div style={{ fontSize: 13.5, fontWeight: 500 }}>Watch-only key</div>
                        <div className="list-muted" style={{ fontSize: 11.5 }}>
                          Safe for bots/accountants — cannot spend funds
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-secondary btn-compact"
                        onClick={() => {
                          const wo = encodeWatchOnlyBundle(
                            keys.meta_address,
                            keys.view_scalar_hex
                          );
                          copyText('watchonly', wo, 'Watch-only key copied (cannot spend)');
                        }}
                      >
                        <Eye size={13} />
                        {copied === 'watchonly' ? 'Copied' : 'Export'}
                      </button>
                    </div>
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
            className={`dock-btn ${tab === 'send' ? 'active' : ''}`}
            onClick={() => {
              haptic('selection');
              setTab('send');
            }}
          >
            <Send size={18} />
            <span>Send</span>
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
