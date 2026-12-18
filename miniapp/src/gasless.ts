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

export const USDT_MASTER_MAINNET = 'EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs';
export const USDT_MASTER_TESTNET = 'kQD0GKBM8ZbryVk2aESmzfU6b9b_8era_IkvBSELujFZPsyy';

const TEP74_TRANSFER_OPCODE = 0x0f8a7ea5;
// Hard safety ceiling: refuse to sign any relayer commission exceeding 2.00 USDT (2_000_000 micro-USDT)
const MAX_GASLESS_COMMISSION_MICRO_USDT = 2_000_000n;

function apiBase(isTestnet: boolean): string {
  return isTestnet ? 'https://testnet.tonapi.io' : 'https://tonapi.io';
}

export interface StealthBalances {
  tonNano: bigint;
  usdtMicro: bigint;
  usdtJettonWallet: string | null;
  tonFormatted: string;
  usdtFormatted: string;
  status: string;
  seqno: number;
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

/**
 * Cryptographically inspects every message returned by an untrusted gasless relayer BEFORE signing.
 * Prevents a compromised or MITM relayer from redirecting user USDT or inflating gas commission.
 */
function verifyRelayerMessagesBeforeSign(params: {
  estimate: GaslessEstimateResponse;
  expectedJettonWallet: Address;
  expectedDest: Address;
  expectedNetAmount: bigint;
  maxCommission: bigint;
}): void {
  const { estimate, expectedJettonWallet, expectedDest, expectedNetAmount, maxCommission } = params;
  const msgs = estimate.messages;
  if (!Array.isArray(msgs) || msgs.length === 0 || msgs.length > 2) {
    throw new Error(`Relayer returned unexpected message count (${msgs?.length ?? 0}); refusing to sign.`);
  }

  const relayAddr = Address.parse(estimate.relay_address);
  const declaredCommission = BigInt(estimate.commission ?? '0');
  if (declaredCommission <= 0n || declaredCommission > maxCommission) {
    throw new Error(
      `Relayer commission (${declaredCommission} micro-USDT) exceeds safety ceiling (${maxCommission}).`
    );
  }

  let sawUserTransfer = false;
  let sawCommissionTransfer = false;

  for (const m of msgs) {
    const target = Address.parse(m.address);
    if (!target.equals(expectedJettonWallet)) {
      throw new Error(
        `Relayer injected unauthorized target contract ${target.toRawString()}; refusing to sign.`
      );
    }
    if (!m.payload) {
      throw new Error('Relayer returned jetton message without TEP-74 payload; refusing to sign.');
    }
    const slice = Cell.fromHex(m.payload).beginParse();
    const opcode = slice.loadUint(32);
    if (opcode !== TEP74_TRANSFER_OPCODE) {
      throw new Error(`Relayer injected non-TEP-74 opcode 0x${opcode.toString(16)}; refusing to sign.`);
    }
    slice.loadUint(64); // query_id
    const jettonAmount = slice.loadCoins();
    const recipient = slice.loadAddress();

    if (recipient.equals(expectedDest) && jettonAmount === expectedNetAmount && !sawUserTransfer) {
      sawUserTransfer = true;
    } else if (
      recipient.equals(relayAddr) &&
      jettonAmount <= declaredCommission &&
      jettonAmount <= maxCommission &&
      !sawCommissionTransfer
    ) {
      sawCommissionTransfer = true;
    } else {
      throw new Error(
        `Relayer altered recipient (${recipient.toRawString()}) or amount (${jettonAmount}); refusing to sign.`
      );
    }
  }

  if (!sawUserTransfer) {
    throw new Error('Relayer omitted expected user USDT transfer; refusing to sign.');
  }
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
  let status = 'uninit';
  let seqno = 0;

  try {
    const [accRes, jetRes] = await Promise.all([
      fetch(`${base}/v2/accounts/${encodeURIComponent(address)}`),
      fetch(`${base}/v2/accounts/${encodeURIComponent(address)}/jettons`),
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
        jetton?: { address?: string };
      }> = Array.isArray(jet.balances) ? jet.balances : [];
      const usdtEntry = list.find(
        (b) => (b.jetton?.address ?? '').toLowerCase() === usdtMasterRaw.toLowerCase()
      );
      if (usdtEntry?.balance) {
        usdtMicro = BigInt(usdtEntry.balance);
        usdtJettonWallet = usdtEntry.wallet_address?.address ?? null;
      }
    }
  } catch {
    // Network unavailable or rate-limited; caller preserves last known state
  }

  return {
    tonNano,
    usdtMicro,
    usdtJettonWallet,
    tonFormatted: (Number(tonNano) / 1e9).toFixed(3),
    usdtFormatted: (Number(usdtMicro) / 1e6).toFixed(2),
    status,
    seqno,
  };
}

export interface WithdrawResult {
  asset: 'USDT' | 'TON';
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
  const needsInit = balances.status !== 'active';

  // Path A: Gasless TEP-74 USDT withdrawal via TONAPI W5 relayer
  if (balances.usdtMicro > 0n && balances.usdtJettonWallet) {
    if (isTestnet) {
      throw new Error(
        'TONAPI hosted gasless relayer currently lists Mainnet gas jettons only; fund with >=0.05 testnet TON for standard W5 jetton transfer.'
      );
    }

    const usdtMaster = USDT_MASTER_MAINNET;
    const senderJettonWallet = Address.parse(balances.usdtJettonWallet);

    // Pass 1: Probe commission with a small nominal transfer amount (1 micro-USDT)
    const probeBoc = buildRelaxedJettonTransferBocHex(senderJettonWallet, 1n, destAddr);
    const probeEstimate = await requestGaslessEstimate(
      base,
      usdtMaster,
      wallet.address.toRawString(),
      stealthPubkeyHex,
      probeBoc
    );
    const estimatedCommission = BigInt(probeEstimate.commission ?? '0');
    if (estimatedCommission <= 0n || estimatedCommission > MAX_GASLESS_COMMISSION_MICRO_USDT) {
      throw new Error(`Unexpected relayer commission (${estimatedCommission} micro-USDT).`);
    }
    if (balances.usdtMicro <= estimatedCommission) {
      throw new Error(
        `USDT balance ($${balances.usdtFormatted}) is too low to cover gasless relayer fee ($${(Number(estimatedCommission) / 1e6).toFixed(3)}).`
      );
    }

    // Pass 2: Request final SignRawParams for exact net amount = balance - commission
    const netUsdtMicro = balances.usdtMicro - estimatedCommission;
    const finalBoc = buildRelaxedJettonTransferBocHex(senderJettonWallet, netUsdtMicro, destAddr);
    const estimate = await requestGaslessEstimate(
      base,
      usdtMaster,
      wallet.address.toRawString(),
      stealthPubkeyHex,
      finalBoc
    );

    // Verify every relayer-returned message BEFORE signing inside WASM
    verifyRelayerMessagesBeforeSign({
      estimate,
      expectedJettonWallet: senderJettonWallet,
      expectedDest: destAddr,
      expectedNetAmount: netUsdtMicro,
      maxCommission: MAX_GASLESS_COMMISSION_MICRO_USDT,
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

    // Per TONAPI OpenAPI `GaslessSend`: `boc` is hex-encoded signed internal body cell
    const signedBodyHex = signedBody.toBoc().toString('hex');

    const sendRes = await fetch(`${base}/v2/gasless/send`, {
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

    return {
      asset: 'USDT',
      amountFormatted: `$${(Number(netUsdtMicro) / 1e6).toFixed(2)}`,
      destination: destAddr.toString({ bounceable: false, testOnly: isTestnet }),
      gasless: true,
    };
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
