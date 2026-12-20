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
  Radar,
  Lock,
  Shield,
  QrCode,
  Wallet,
  Flame,
  FileCheck2,
  Users,
  ChevronDown,
  ChevronUp,
  Link2,
  Eye,
  ExternalLink,
  AlertTriangle,
} from 'lucide-react';
import { toNano } from '@ton/core';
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
import {
  fetchLiveAccount,
  getCustomRpcBase,
  setCustomRpcBase,
  type LiveAccountInfo,
} from './tonapi';
import {
  fetchStealthWalletBalances,
  withdrawStealthWallet,
  type StealthBalances,
} from './gasless';
import {
  TESTNET_REGISTRY_ADDRESS,
  buildAnnouncePayloadBase64,
  fetchLiveRegistryEvents,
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
  const [bootNonce, setBootNonce] = useState(0);
  const [isTestnet, setIsTestnet] = useState(false);
  const [inTelegram, setInTelegram] = useState(false);
  const [ephemeralNoticeDismissed, setEphemeralNoticeDismissed] = useState(false);
  const [storageMode, setStorageMode] = useState('');
  const [customRpcInput, setCustomRpcInput] = useState(() => getCustomRpcBase());
  const [toast, setToast] = useState<string | null>(null);
  const pollAbortRef = useRef<AbortController | null>(null);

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

  // Send to st:ton:... (2-way private transfer + live Testnet registry announcement)
  const [sendMeta, setSendMeta] = useState('');
  const [sendAmount, setSendAmount] = useState('0.2');
  const [sendNote, setSendNote] = useState('');
  const [sendDerived, setSendDerived] = useState<StealthPayment | null>(null);
  const [sendMetaErr, setSendMetaErr] = useState<string | null>(null);
  const [sendingPrivate, setSendingPrivate] = useState(false);
  const [sendDone, setSendDone] = useState<{
    stealthAddress: string;
    amountTon: string;
    viewTag: number;
  } | null>(null);

  // Live Registry Web Worker Scanner
  const [scanningRegistry, setScanningRegistry] = useState(false);
  const [registryStatus, setRegistryStatus] = useState<string | null>(null);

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
    setInTelegram(env.inTelegram);
    setStorageMode(env.storageMode);
    setBootError(null);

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

        // Support shareable payment links: ?pay=st:ton:...&amount=0.25&net=testnet
        try {
          const qs = new URLSearchParams(window.location.search);
          const payMeta = qs.get('pay')?.trim();
          const payAmt = qs.get('amount')?.trim();
          const payNet = qs.get('net')?.trim().toLowerCase();
          if (payMeta && payMeta.startsWith('st:ton:')) {
            const useTestnet = payNet !== 'mainnet';
            setIsTestnet(useTestnet);
            setSendMeta(payMeta);
            if (payAmt) setSendAmount(payAmt);
            setTab('send');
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
      try {
        const pay = create_stealth_payment(trimmed, testnetFlag) as StealthPayment;
        setSendDerived(pay);
        setSendMetaErr(null);
      } catch {
        setSendDerived(null);
        if (isValidTonAddress(trimmed)) {
          setSendMetaErr(
            'That looks like a standard TON address. Paste a recipient st:ton: private ID to send privately.'
          );
        } else {
          setSendMetaErr('Invalid st:ton: stealth meta-address');
        }
      }
    },
    [ready]
  );

  useEffect(() => {
    rerollSendDerivation(sendMeta, isTestnet);
  }, [sendMeta, isTestnet, rerollSendDerivation]);

  // Scan live Testnet StealthAnnouncementRegistry in off-main-thread Web Worker
  const scanLiveRegistry = useCallback(
    async (keysOverride?: KeyBundle, testnetOverride?: boolean) => {
      const activeKeys = keysOverride ?? keys;
      const net = testnetOverride ?? isTestnet;
      if (!activeKeys || !ready) return;
      if (!net) {
        setRegistryStatus('On-chain registry is live on Testnet (v0.1.0-alpha).');
        return;
      }

      setScanningRegistry(true);
      setRegistryStatus('Fetching live Testnet registry events…');
      try {
        const fetched = await fetchLiveRegistryEvents({ isTestnet: true, limit: 100 });
        if (!fetched.supported) {
          setRegistryStatus(fetched.reason ?? 'Registry unavailable on this network.');
          return;
        }
        if (fetched.events.length === 0) {
          setRegistryStatus('0 events found on Testnet registry.');
          return;
        }

        const scanRes = await scanPackedInWorker({
          metaAddress: activeKeys.meta_address,
          viewScalarHex: activeKeys.view_scalar_hex,
          packed: fetched.packed,
          isTestnet: true,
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
            note: ev.metadataText || 'Discovered on-chain',
            isTestnet: true,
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
          // Fetch live balances for all discovered addresses
          const entries = await Promise.all(
            discoveredList.map(async (d) => [
              d.non_bounceable,
              await fetchStealthWalletBalances(d.non_bounceable, true),
            ])
          );
          setBalances((prev) => ({ ...prev, ...Object.fromEntries(entries) }));
        }

        const engine = scanRes.usedWorker ? 'Web Worker' : 'WASM';
        setRegistryStatus(
          `Scanned ${scanRes.scannedCount} live events in ${scanRes.scanMs.toFixed(1)} ms (${engine}) · ${scanRes.matches.length} matched${newlyDiscovered > 0 ? ` (${newlyDiscovered} new)` : ''}`
        );
        if (newlyDiscovered > 0) {
          haptic('success');
          showToast(`Found ${newlyDiscovered} incoming stealth payment${newlyDiscovered > 1 ? 's' : ''}!`);
        }
      } catch (err) {
        setRegistryStatus(err instanceof Error ? err.message : 'Registry scan failed.');
      } finally {
        setScanningRegistry(false);
      }
    },
    [keys, isTestnet, ready]
  );

  // Send 2-message batch via TON Connect: [1] TON payment -> Stealth W5, [2] AnnounceStealth -> Live Testnet Registry
  const handleSendPrivately = async () => {
    if (!sendDerived) return;
    if (!isTestnet) {
      setSendMetaErr('Switch to Testnet to broadcast to the live v0.1.0-alpha registry.');
      haptic('warning');
      return;
    }
    const amtNum = Number(sendAmount);
    if (!Number.isFinite(amtNum) || amtNum < 0.02) {
      setSendMetaErr('Enter at least 0.02 TON.');
      haptic('warning');
      return;
    }
    if (!connectedAddr) {
      tonConnectUI.openModal();
      return;
    }

    setSendMetaErr(null);
    setSendDone(null);
    setSendingPrivate(true);
    haptic('medium');
    try {
      const stealthHashHex = sendDerived.raw_address.split(':')[1];
      const announcePayload = buildAnnouncePayloadBase64({
        ephemeralPubkeyHex: sendDerived.ephemeral_pubkey_hex,
        viewTag: sendDerived.view_tag,
        stealthAddrHashHex: stealthHashHex,
        note: sendNote,
      });

      await tonConnectUI.sendTransaction({
        validUntil: Math.floor(Date.now() / 1000) + 300,
        messages: [
          {
            address: sendDerived.non_bounceable,
            amount: toNano(sendAmount.trim()).toString(),
          },
          {
            address: TESTNET_REGISTRY_ADDRESS,
            amount: '60000000', // 0.06 TON attached; excess refunded by nativeReserve(0.01) + SendRemainingBalance
            payload: announcePayload,
          },
        ],
      });

      setSendDone({
        stealthAddress: sendDerived.non_bounceable,
        amountTon: sendAmount.trim(),
        viewTag: sendDerived.view_tag,
      });
      haptic('success');
      showToast('Private transfer & announcement sent!');
      // Re-roll a fresh ephemeral address so the next send never reuses this one-time wallet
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
      if (isTestnet) {
        scanLiveRegistry();
      }
    }
  }, [tab, ready, isTestnet, refreshLiveBalances, scanLiveRegistry]);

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
      haptic('success');
      showToast(recovered.watchOnly ? 'Watch-only vault imported' : 'Vault restored');
      if (isTestnet) {
        scanLiveRegistry(recovered, true);
      }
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
          <button
            type="button"
            className={`preset-pill ${isTestnet ? 'active' : ''}`}
            style={{
              marginLeft: 6,
              padding: '3px 8px',
              fontSize: 11,
              color: isTestnet ? 'var(--warn)' : 'var(--ink-dim)',
            }}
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
          {!inTelegram && !ephemeralNoticeDismissed && !keys?.watchOnly && (
            <div
              className="sheet"
              style={{
                marginBottom: 14,
                padding: '10px 12px',
                borderColor: 'rgba(245, 158, 11, 0.3)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 10,
              }}
            >
              <div style={{ fontSize: 12, color: 'var(--ink-dim)', lineHeight: 1.4 }}>
                <strong style={{ color: 'var(--warn)' }}>Browser RAM session</strong> — keys clear
                on reload. Export a 2-of-3 backup before receiving funds.
              </div>
              <div style={{ display: 'flex', gap: 6, flexShrink: 0 }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-compact"
                  style={{ fontSize: 11.5, padding: '5px 9px' }}
                  onClick={() => {
                    setTab('balance');
                    setBackupOpen(true);
                    setEphemeralNoticeDismissed(true);
                  }}
                >
                  Backup
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Dismiss notice"
                  onClick={() => setEphemeralNoticeDismissed(true)}
                >
                  ×
                </button>
              </div>
            </div>
          )}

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

              {keys && (
                <div className="sheet" style={{ marginTop: 16, padding: '12px 14px' }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      marginBottom: 8,
                    }}
                  >
                    <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--ink)' }}>
                      Permanent private ID
                    </span>
                    <span className="list-muted" style={{ fontSize: 11.5 }}>
                      {shortAddr(keys.meta_address)}
                    </span>
                  </div>
                  <div className="btn-grid">
                    <button
                      type="button"
                      className="btn btn-secondary btn-compact"
                      style={{ width: '100%' }}
                      onClick={() =>
                        copyText('meta', keys.meta_address, 'st:ton: address copied')
                      }
                    >
                      {copied === 'meta' ? <Check size={13} /> : <Copy size={13} />}
                      {copied === 'meta' ? 'Copied' : 'Copy st:ton:'}
                    </button>
                    <button
                      type="button"
                      className="btn btn-secondary btn-compact"
                      style={{ width: '100%' }}
                      onClick={() => {
                        const base = `${window.location.origin}${window.location.pathname}`;
                        const url = `${base}?pay=${encodeURIComponent(keys.meta_address)}${
                          amount ? `&amount=${encodeURIComponent(amount.trim())}` : ''
                        }&net=${isTestnet ? 'testnet' : 'mainnet'}`;
                        copyText('paylink', url, 'Payment link copied');
                      }}
                    >
                      {copied === 'paylink' ? <Check size={13} /> : <Link2 size={13} />}
                      {copied === 'paylink' ? 'Copied' : 'Pay link'}
                    </button>
                  </div>
                </div>
              )}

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

          {/* TAB 2: SEND (2-WAY STEALTH TRANSFER + LIVE TESTNET REGISTRY ANNOUNCEMENT) */}
          {tab === 'send' && (
            <section>
              <h1 className="title">Send privately</h1>
              <p className="subtitle">
                Paste a recipient&apos;s permanent <code>st:ton:</code> ID. Obvel derives a fresh
                one-time Wallet W5 and publishes the announcement in one batch.
              </p>

              {!isTestnet && (
                <div className="verdict warn" style={{ marginTop: 0, marginBottom: 14 }}>
                  <div className="verdict-title">
                    <ShieldAlert size={18} color="var(--warn)" />
                    <span>Testnet-only in v0.1.0-alpha</span>
                  </div>
                  <p className="verdict-text">
                    The on-chain announcement registry is currently deployed on TON Testnet. Switch
                    to Testnet to send a live 2-way stealth payment.
                  </p>
                  <button
                    type="button"
                    className="btn btn-secondary btn-compact"
                    style={{ marginTop: 10 }}
                    onClick={() => {
                      haptic('selection');
                      setIsTestnet(true);
                    }}
                  >
                    Switch to Testnet
                  </button>
                </div>
              )}

              <input
                className="field"
                aria-label="Recipient st:ton meta-address"
                placeholder="Paste recipient st:ton:…"
                value={sendMeta}
                onChange={(e) => {
                  setSendMeta(e.target.value);
                  setSendDone(null);
                }}
              />

              {keys && (
                <div className="chips">
                  <button
                    type="button"
                    className="chip"
                    onClick={() => {
                      haptic('selection');
                      setSendMeta(keys.meta_address);
                      setSendDone(null);
                    }}
                  >
                    Use my own ID (self-test)
                  </button>
                </div>
              )}

              <div className="preset-row" style={{ justifyContent: 'flex-start', marginTop: 10 }}>
                {['0.1', '0.2', '0.5', '1'].map((v) => (
                  <button
                    key={v}
                    type="button"
                    className={`preset-pill ${sendAmount === v ? 'active' : ''}`}
                    onClick={() => {
                      haptic('selection');
                      setSendAmount(v);
                    }}
                  >
                    {v} TON
                  </button>
                ))}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1.3fr', gap: 10, marginTop: 10 }}>
                <input
                  className="field"
                  type="number"
                  inputMode="decimal"
                  aria-label="Amount in TON"
                  placeholder="TON amount"
                  value={sendAmount}
                  onChange={(e) => setSendAmount(e.target.value)}
                />
                <input
                  className="field"
                  aria-label="Optional short note (max 48 bytes)"
                  placeholder="Optional note (<=48B)"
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
                <div className="sheet" style={{ marginTop: 14 }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      marginBottom: 8,
                    }}
                  >
                    <span style={{ fontSize: 12.5, fontWeight: 600 }}>
                      Derived one-time W5 wallet
                    </span>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Derive fresh ephemeral address"
                      onClick={() => {
                        haptic('light');
                        rerollSendDerivation(sendMeta, isTestnet);
                      }}
                    >
                      <RefreshCw size={13} />
                    </button>
                  </div>
                  <div className="list">
                    <div className="list-row">
                      <span className="list-muted">Stealth W5</span>
                      <span className="list-val">{shortAddr(sendDerived.non_bounceable)}</span>
                    </div>
                    <div className="list-row">
                      <span className="list-muted">View tag</span>
                      <span className="list-val">
                        0x{sendDerived.view_tag.toString(16).padStart(2, '0')}
                      </span>
                    </div>
                    <div className="list-row">
                      <span className="list-muted">Batch</span>
                      <span className="list-val" style={{ fontSize: 12 }}>
                        {sendAmount || '0'} TON + Registry announce
                      </span>
                    </div>
                  </div>
                </div>
              )}

              <button
                type="button"
                className="btn btn-primary"
                style={{ marginTop: 14 }}
                disabled={sendingPrivate || !sendDerived || !isTestnet}
                onClick={handleSendPrivately}
              >
                <Send size={16} />
                {sendingPrivate
                  ? 'Confirm in wallet…'
                  : !connectedAddr
                  ? 'Connect wallet to send'
                  : `Send ${sendAmount || '0'} TON privately`}
              </button>

              {sendDone && (
                <div className="verdict ok" style={{ marginTop: 14 }}>
                  <div className="verdict-title">
                    <ShieldCheck size={19} color="var(--ok)" />
                    <span>Sent {sendDone.amountTon} TON privately</span>
                  </div>
                  <p className="verdict-text">
                    Funded {shortAddr(sendDone.stealthAddress)} and published announcement (view tag
                    0x{sendDone.viewTag.toString(16).padStart(2, '0')}) to the live Testnet
                    registry.
                  </p>
                  <a
                    href={`https://testnet.tonviewer.com/${sendDone.stealthAddress}`}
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
                    View on Tonviewer Testnet →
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
                    {keys.watchOnly && 'Watch-only · '}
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
                    {withdrawDone.gasless ? ' with zero TON needed for gas.' : '.'}
                  </p>
                </div>
              )}

              {/* Live On-Chain Registry Scanner Bar (Web Worker) */}
              <div className="sheet" style={{ marginBottom: 14, padding: '12px 14px' }}>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 10,
                  }}
                >
                  <div>
                    <div
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 6,
                        fontSize: 13,
                        fontWeight: 600,
                      }}
                    >
                      <Radar size={14} color={isTestnet ? 'var(--ok)' : 'var(--ink-dim)'} />
                      <span>
                        {isTestnet ? 'Live Testnet Registry' : 'Registry (Testnet only)'}
                      </span>
                    </div>
                    <div className="list-muted" style={{ fontSize: 11.5, marginTop: 2 }}>
                      {registryStatus ||
                        (isTestnet
                          ? `Contract ${shortAddr(TESTNET_REGISTRY_ADDRESS)} · 65B WASM Worker`
                          : 'Switch to Testnet to scan live on-chain announcements')}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-secondary btn-compact"
                    disabled={scanningRegistry}
                    onClick={() => {
                      haptic('light');
                      if (!isTestnet) {
                        setIsTestnet(true);
                      } else {
                        scanLiveRegistry();
                      }
                    }}
                  >
                    <RefreshCw size={12} />
                    {scanningRegistry ? 'Scanning…' : isTestnet ? 'Scan' : 'Testnet'}
                  </button>
                </div>
              </div>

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
                          <div style={{ fontWeight: 500, display: 'flex', alignItems: 'center', gap: 6 }}>
                            <span>{inv.note || `Private address #${netInvoices.length - idx}`}</span>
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

                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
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
                          <button
                            type="button"
                            className="icon-btn"
                            title="Refresh this address only"
                            aria-label="Refresh this address only"
                            onClick={() => refreshSingleBalance(inv.non_bounceable)}
                          >
                            <RefreshCw size={13} />
                          </button>
                          {!keys.watchOnly && (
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

                  <div className="sheet" style={{ marginTop: 12, padding: '12px 14px' }}>
                    <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 4 }}>
                      Custom TONAPI / RPC endpoint (optional)
                    </div>
                    <p style={{ fontSize: 11.5, color: 'var(--ink-dim)', margin: '0 0 8px' }}>
                      Route balance &amp; registry calls through your own opentonapi proxy for
                      stronger RPC privacy.
                    </p>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <input
                        className="field"
                        style={{ flex: 1, fontSize: 12.5, padding: '8px 10px' }}
                        placeholder="https://your-opentonapi-proxy.example"
                        value={customRpcInput}
                        onChange={(e) => setCustomRpcInput(e.target.value)}
                      />
                      <button
                        type="button"
                        className="btn btn-secondary btn-compact"
                        onClick={() => {
                          setCustomRpcBase(customRpcInput);
                          haptic('success');
                          showToast(
                            customRpcInput.trim() ? 'Custom RPC saved' : 'Reset to default TONAPI'
                          );
                        }}
                      >
                        Save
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
