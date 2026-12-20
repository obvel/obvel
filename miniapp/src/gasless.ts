// Production TON WalletContractV5R1 on-chain balance fetcher and withdrawal engine.
// Supports:
//   1. Gasless TEP-74 USDT transfer via TONAPI `/v2/gasless/estimate/{master_id}` + `/v2/gasless/send`
//      with strict pre-sign relayer message verification and two-pass commission deduction.
//   2. Native TON full-balance sweep via Wallet V5R1 external deploy+transfer + `/v2/blockchain/message`.
// All signing runs locally inside Rust/WASM using raw-scalar Ed25519 (TVM CHKSIGNU compatible).

import {
  Address,
  Cell,
  SendMode,
  beginCell,
  external,
  internal,
  storeMessage,
  storeMessageRelaxed,
  toNano,
} from '@ton/core';
import { WalletContractV5R1 } from '@ton/ton';
import { sign_stealth_ton_hash, verify_ton_signature } from './wasm/stealth_wasm.js';
import {
  MAX_GASLESS_COMMISSION_MICRO_USDT,
  TEP74_TRANSFER_OPCODE,
  verifyRelayerMessagesBeforeSign,
} from '../../sdk/typescript/src/gasless-guard.mjs';
import { resolveTonapiBase } from './tonapi';

export const USDT_MASTER_MAINNET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
export const USDT_MASTER_TESTNET = 'kQD0GKBM8ZbryVk2aESmzfU6b9b_8era_IkvBSELujFZPsyy';

function apiBase(isTestnet: boolean): string {
  return resolveTonapiBase(isTestnet);
}

/**
 * Resolves the gasless relayer base URL:
 * Uses custom `VITE_OBVEL_RELAYER_URL` (or `localStorage.obvel_relayer_url`) when set,
 * otherwise falls back to TONAPI (`/v2/gasless/*`).
 */
export function resolveGaslessBase(isTestnet: boolean): { base: string; isCustomRelayer: boolean } {
  try {
    const custom = localStorage.getItem('obvel_relayer_url')?.trim();
    if (custom && /^https?:\/\//i.test(custom)) {
      return { base: custom.replace(/\/+$/, ''), isCustomRelayer: true };
    }
  } catch {
    // ignore
  }
  const envUrl = (import.meta as { env?: Record<string, string | undefined> }).env
    ?.VITE_OBVEL_RELAYER_URL?.trim();
  if (envUrl && /^https?:\/\//i.test(envUrl)) {
    return { base: envUrl.replace(/\/+$/, ''), isCustomRelayer: true };
  }
  return { base: apiBase(isTestnet), isCustomRelayer: false };
}

export interface JettonHolding {
  masterRaw: string;
  walletAddress: string;
  symbol: string;
  decimals: number;
  balance: bigint;
  formatted: string;
  gaslessSupported: boolean;
}

export interface StealthBalances {
  tonNano: bigint;
  usdtMicro: bigint;
  usdtJettonWallet: string | null;
  jettons: JettonHolding[];
  tonFormatted: string;
  usdtFormatted: string;
  status: string;
  seqno: number;
}

const gaslessMastersCache: { mainnet?: Set<string>; testnet?: Set<string> } = {};

async function getGaslessMasters(isTestnet: boolean): Promise<Set<string>> {
  const { base, isCustomRelayer } = resolveGaslessBase(isTestnet);
  if (isTestnet && !isCustomRelayer) return new Set();
  const key = isTestnet ? 'testnet' : 'mainnet';
  if (gaslessMastersCache[key]) return gaslessMastersCache[key]!;
  try {
    const res = await fetch(`${base}/v2/gasless/config`);
    if (res.ok) {
      const data = (await res.json()) as { gas_jettons?: Array<{ master_id?: string }> };
      const set = new Set<string>(
        (data.gas_jettons ?? [])
          .map((j) => (j.master_id ?? '').toLowerCase())
          .filter(Boolean)
      );
      gaslessMastersCache[key] = set;
      return set;
    }
  } catch {
    // fall back to known USDT master on Mainnet
  }
  return isTestnet
    ? new Set()
    : new Set([Address.parse(USDT_MASTER_MAINNET).toRawString().toLowerCase()]);
}

function formatJettonUnits(amount: bigint, decimals: number): string {
  const safeDec = Math.max(0, Math.min(decimals, 18));
  const val = Number(amount) / 10 ** safeDec;
  if (safeDec === 6) return val.toFixed(2);
  if (val >= 100) return val.toFixed(2);
  if (val >= 1) return val.toFixed(3);
  return val.toFixed(Math.min(safeDec, 5));
}

interface SignRawMessage {
  address: string;
  amount: string;
  payload?: string;
  stateInit?: string;
}

interface GaslessEstimateResponse {
  protocol_name: string;
  relay_address: string;
  commission: string;
  from: string;
  valid_until: number;
  messages: SignRawMessage[];
}

function buildTep74TransferCell(amountMicro: bigint, destAddr: Address, responseAddr: Address): Cell {
  return beginCell()
    .storeUint(TEP74_TRANSFER_OPCODE, 32)
    .storeUint(0, 64) // query_id
    .storeCoins(amountMicro)
    .storeAddress(destAddr)
    .storeAddress(responseAddr)
    .storeBit(false) // no custom_payload
    .storeCoins(1n) // 1 nanoton forward_ton_amount
    .storeBit(false) // no forward_payload
    .endCell();
}

function buildRelaxedJettonTransferBocHex(
  senderJettonWallet: Address,
  amountMicro: bigint,
  destAddr: Address
): string {
  const relaxedMsg = internal({
    to: senderJettonWallet,
    value: toNano('0.05'),
    bounce: true,
    body: buildTep74TransferCell(amountMicro, destAddr, destAddr),
  });
  return beginCell().store(storeMessageRelaxed(relaxedMsg)).endCell().toBoc().toString('hex');
}

export async function fetchStealthWalletBalances(
  address: string,
  isTestnet: boolean
): Promise<StealthBalances> {
  const base = apiBase(isTestnet);
  const usdtMasterRaw = Address.parse(
    isTestnet ? USDT_MASTER_TESTNET : USDT_MASTER_MAINNET
  ).toRawString();

  let tonNano = 0n;
  let usdtMicro = 0n;
  let usdtJettonWallet: string | null = null;
  const jettons: JettonHolding[] = [];
  let status = 'uninit';
  let seqno = 0;

  try {
    const [accRes, jetRes, gaslessMasters] = await Promise.all([
      fetch(`${base}/v2/accounts/${encodeURIComponent(address)}`),
      fetch(`${base}/v2/accounts/${encodeURIComponent(address)}/jettons`),
      getGaslessMasters(isTestnet),
    ]);

    if (accRes.ok) {
      const acc = await accRes.json();
      tonNano = BigInt(acc.balance ?? 0);
      status = acc.status ?? 'uninit';
    }

    if (status === 'active') {
      const seqRes = await fetch(`${base}/v2/wallet/${encodeURIComponent(address)}/seqno`);
      if (seqRes.ok) {
        const seqData = await seqRes.json();
        seqno = Number(seqData.seqno ?? 0);
      }
    }

    if (jetRes.ok) {
      const jet = await jetRes.json();
      const list: Array<{
        balance?: string;
        wallet_address?: { address?: string };
        jetton?: {
          address?: string;
          symbol?: string;
          decimals?: number;
          verification?: string;
        };
      }> = Array.isArray(jet.balances) ? jet.balances : [];

      for (const item of list) {
        if (!item.balance || !item.wallet_address?.address || !item.jetton?.address) continue;
        if (item.jetton.verification === 'blacklist') continue;
        const bal = BigInt(item.balance);
        if (bal <= 0n) continue;

        const masterRaw = item.jetton.address.toLowerCase();
        const decimals = Number.isFinite(Number(item.jetton.decimals))
          ? Number(item.jetton.decimals)
          : 9;
        const symbol = item.jetton.symbol || 'JETTON';
        const isUsdt = masterRaw === usdtMasterRaw.toLowerCase();

        if (isUsdt) {
          usdtMicro = bal;
          usdtJettonWallet = item.wallet_address.address;
        }

        jettons.push({
          masterRaw,
          walletAddress: item.wallet_address.address,
          symbol: isUsdt ? 'USDT' : symbol,
          decimals,
          balance: bal,
          formatted: formatJettonUnits(bal, decimals),
          gaslessSupported: gaslessMasters.has(masterRaw),
        });
      }
      // Put USDT first, then gasless-supported jettons
      jettons.sort((a, b) => {
        if (a.symbol === 'USDT') return -1;
        if (b.symbol === 'USDT') return 1;
        return Number(b.gaslessSupported) - Number(a.gaslessSupported);
      });
    }
  } catch {
    // Network unavailable or rate-limited; caller preserves last known state
  }

  return {
    tonNano,
    usdtMicro,
    usdtJettonWallet,
    jettons,
    tonFormatted: (Number(tonNano) / 1e9).toFixed(3),
    usdtFormatted: (Number(usdtMicro) / 1e6).toFixed(2),
    status,
    seqno,
  };
}

export interface WithdrawResult {
  asset: string;
  amountFormatted: string;
  destination: string;
  gasless: boolean;
}

async function requestGaslessEstimate(
  base: string,
  usdtMaster: string,
  walletAddressRaw: string,
  stealthPubkeyHex: string,
  msgBocHex: string
): Promise<GaslessEstimateResponse> {
  const res = await fetch(`${base}/v2/gasless/estimate/${encodeURIComponent(usdtMaster)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      wallet_address: walletAddressRaw,
      wallet_public_key: stealthPubkeyHex,
      throw_error_if_not_enough_jettons: true,
      messages: [{ boc: msgBocHex }],
    }),
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`Gasless estimate failed (${res.status}): ${errText.slice(0, 160)}`);
  }
  return (await res.json()) as GaslessEstimateResponse;
}

/**
 * Executes a real on-chain withdrawal from a one-time Stealth WalletContractV5R1:
 * - Path A (Mainnet USDT): Two-pass TONAPI Gasless W5 (`signed_internal`) with strict relayer message
 *   verification before signing and hex-encoded signed body submitted to `/v2/gasless/send`.
 * - Path B (Native TON): Standard external W5 deploy+sweep (`CARRY_ALL_REMAINING_BALANCE`).
 */
export async function withdrawStealthWallet(params: {
  stealthPubkeyHex: string;
  spendScalarHex: string;
  tweakHex: string;
  destination: string;
  balances: StealthBalances;
  isTestnet: boolean;
}): Promise<WithdrawResult> {
  const { stealthPubkeyHex, spendScalarHex, tweakHex, destination, balances, isTestnet } = params;

  const destAddr = Address.parse(destination.trim());
  const pubkeyBuf = Buffer.from(stealthPubkeyHex, 'hex');
  const wallet = WalletContractV5R1.create({
    workchain: 0,
    publicKey: pubkeyBuf,
    walletId: { networkGlobalId: isTestnet ? -3 : -239 },
  });

  const wasmSigner = async (signingCell: Cell): Promise<Buffer> => {
    const hashHex = signingCell.hash().toString('hex');
    const sigHex = sign_stealth_ton_hash(spendScalarHex, tweakHex, hashHex);
    if (!verify_ton_signature(stealthPubkeyHex, hashHex, sigHex)) {
      throw new Error('Local signature verification failed');
    }
    return Buffer.from(sigHex, 'hex');
  };

  const base = apiBase(isTestnet);
  const { base: gaslessBase, isCustomRelayer } = resolveGaslessBase(isTestnet);
  const needsInit = balances.status !== 'active';
  const usdtMasterRaw = Address.parse(
    isTestnet ? USDT_MASTER_TESTNET : USDT_MASTER_MAINNET
  ).toRawString().toLowerCase();

  // Path A: TEP-74 Jetton withdrawal (USDT, cbBTC, NOT, DOGS, CATI, or any TEP-74 token)
  const targetJetton = balances.jettons[0] ?? null;
  if (targetJetton) {
    const senderJettonWallet = Address.parse(targetJetton.walletAddress);
    const isUsdt = targetJetton.masterRaw === usdtMasterRaw;

    // Path A1: Gasless W5 relay (Mainnet TONAPI or custom Obvel HTTP Relayer on Mainnet/Testnet)
    if ((!isTestnet || isCustomRelayer) && targetJetton.gaslessSupported) {
      const maxCommission = isUsdt
        ? MAX_GASLESS_COMMISSION_MICRO_USDT
        : targetJetton.balance > 5n
          ? targetJetton.balance / 5n
          : targetJetton.balance;

      const probeBoc = buildRelaxedJettonTransferBocHex(senderJettonWallet, 1n, destAddr);
      const probeEstimate = await requestGaslessEstimate(
        gaslessBase,
        targetJetton.masterRaw,
        wallet.address.toRawString(),
        stealthPubkeyHex,
        probeBoc
      );
      const estimatedCommission = BigInt(probeEstimate.commission ?? '0');
      if (estimatedCommission <= 0n || estimatedCommission > maxCommission) {
        throw new Error(`Unexpected relayer commission for ${targetJetton.symbol}.`);
      }
      if (targetJetton.balance <= estimatedCommission) {
        throw new Error(
          `${targetJetton.symbol} balance (${targetJetton.formatted}) is too low to cover the gasless relayer fee.`
        );
      }

      let netAmount = targetJetton.balance - estimatedCommission;
      let estimate = await requestGaslessEstimate(
        gaslessBase,
        targetJetton.masterRaw,
        wallet.address.toRawString(),
        stealthPubkeyHex,
        buildRelaxedJettonTransferBocHex(senderJettonWallet, netAmount, destAddr)
      );

      const secondCommission = BigInt(estimate.commission ?? '0');
      if (secondCommission > estimatedCommission) {
        if (secondCommission > maxCommission || targetJetton.balance <= secondCommission) {
          throw new Error(`Relayer commission shifted (${estimatedCommission} -> ${secondCommission}); aborting.`);
        }
        netAmount = targetJetton.balance - secondCommission;
        estimate = await requestGaslessEstimate(
          gaslessBase,
          targetJetton.masterRaw,
          wallet.address.toRawString(),
          stealthPubkeyHex,
          buildRelaxedJettonTransferBocHex(senderJettonWallet, netAmount, destAddr)
        );
      }

      // Strict full-field TEP-74 + TON cap + valid_until + response_destination verification BEFORE WASM sign
      verifyRelayerMessagesBeforeSign({
        Address,
        Cell,
        estimate,
        expectedWallet: wallet.address,
        expectedJettonWallet: senderJettonWallet,
        expectedDest: destAddr,
        expectedNetAmount: netAmount,
        walletUsdtBalance: targetJetton.balance,
        maxCommission,
      });

      const relayerMessages = estimate.messages.map((m) =>
        internal({
          to: Address.parse(m.address),
          value: BigInt(m.amount),
          body: m.payload ? Cell.fromHex(m.payload) : undefined,
        })
      );

      const signedBody = await wallet.createTransfer({
        seqno: balances.seqno,
        authType: 'internal',
        timeout: estimate.valid_until,
        signer: wasmSigner,
        sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
        messages: relayerMessages,
      });

      const signedBodyHex = signedBody.toBoc().toString('hex');
      const sendRes = await fetch(`${gaslessBase}/v2/gasless/send`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          wallet_public_key: stealthPubkeyHex,
          boc: signedBodyHex,
        }),
      });

      if (!sendRes.ok) {
        const errText = await sendRes.text();
        throw new Error(`Gasless relay failed (${sendRes.status}): ${errText.slice(0, 160)}`);
      }

      const fmt = formatJettonUnits(netAmount, targetJetton.decimals);
      return {
        asset: targetJetton.symbol,
        amountFormatted: isUsdt ? `$${fmt}` : `${fmt} ${targetJetton.symbol}`,
        destination: destAddr.toString({ bounceable: false, testOnly: isTestnet }),
        gasless: true,
      };
    }

    // Path A2: Standard W5 external TEP-74 transfer for any other Jetton (requires >= 0.055 TON gas)
    if (balances.tonNano >= toNano('0.055')) {
      const signedBody = await wallet.createTransfer({
        seqno: balances.seqno,
        authType: 'external',
        signer: wasmSigner,
        sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
        messages: [
          internal({
            to: senderJettonWallet,
            value: toNano('0.05'),
            bounce: true,
            body: buildTep74TransferCell(targetJetton.balance, destAddr, destAddr),
          }),
        ],
      });

      const extMsg = external({
        to: wallet.address,
        init: needsInit ? wallet.init : undefined,
        body: signedBody,
      });
      const extBocBase64 = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString('base64');
      const sendRes = await fetch(`${base}/v2/blockchain/message`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ boc: extBocBase64 }),
      });
      if (!sendRes.ok) {
        const errText = await sendRes.text();
        throw new Error(`Jetton broadcast failed (${sendRes.status}): ${errText.slice(0, 160)}`);
      }
      return {
        asset: targetJetton.symbol,
        amountFormatted: `${targetJetton.formatted} ${targetJetton.symbol}`,
        destination: destAddr.toString({ bounceable: false, testOnly: isTestnet }),
        gasless: false,
      };
    }

    throw new Error(
      `${targetJetton.symbol} is not on the gasless relayer list — send >=0.06 TON to this stealth address to cover transfer gas.`
    );
  }

  // Path B: Native TON full-balance deploy + sweep via standard W5 external message
  if (balances.tonNano > toNano('0.015')) {
    const signedBody = await wallet.createTransfer({
      seqno: balances.seqno,
      authType: 'external',
      signer: wasmSigner,
      sendMode: SendMode.CARRY_ALL_REMAINING_BALANCE + SendMode.IGNORE_ERRORS,
      messages: [
        internal({
          to: destAddr,
          value: 0n,
          bounce: false,
        }),
      ],
    });

    const extMsg = external({
      to: wallet.address,
      init: needsInit ? wallet.init : undefined,
      body: signedBody,
    });
    const extBocBase64 = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString('base64');

    const sendRes = await fetch(`${base}/v2/blockchain/message`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ boc: extBocBase64 }),
    });

    if (!sendRes.ok) {
      const errText = await sendRes.text();
      throw new Error(`Broadcast failed (${sendRes.status}): ${errText.slice(0, 160)}`);
    }

    return {
      asset: 'TON',
      amountFormatted: `${balances.tonFormatted} TON`,
      destination: destAddr.toString({ bounceable: false, testOnly: isTestnet }),
      gasless: false,
    };
  }

  throw new Error('Balance is too low to cover network gas (needs >0.015 TON or Mainnet USDT).');
}
