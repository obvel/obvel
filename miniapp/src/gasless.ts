// Production TON WalletContractV5R1 on-chain balance fetcher and withdrawal engine.
// Supports:
//   1. Gasless TEP-74 USDT transfer via TONAPI `/v2/gasless/estimate` + `/v2/gasless/send`
//   2. Native TON full-balance sweep via Wallet V5R1 external deploy+transfer + `/v2/blockchain/message`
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

/**
 * Executes a real on-chain withdrawal from a one-time Stealth WalletContractV5R1:
 * - If the stealth wallet holds USDT, uses TONAPI Gasless W5 (`signed_internal`) so 0 TON is required.
 * - Otherwise, if it holds native TON, executes an external W5 deploy+sweep (`CARRY_ALL_REMAINING_BALANCE`).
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
    const usdtMaster = isTestnet ? USDT_MASTER_TESTNET : USDT_MASTER_MAINNET;
    const senderJettonWallet = Address.parse(balances.usdtJettonWallet);

    const jettonTransferBody = beginCell()
      .storeUint(0x0f8a7ea5, 32) // TEP-74 transfer opcode
      .storeUint(0, 64) // query_id
      .storeCoins(balances.usdtMicro) // full USDT balance
      .storeAddress(destAddr) // destination
      .storeAddress(destAddr) // response_destination
      .storeBit(false) // no custom_payload
      .storeCoins(1n) // 1 nanoton forward_ton_amount
      .storeBit(false) // no forward_payload
      .endCell();

    const relaxedMsg = internal({
      to: senderJettonWallet,
      value: toNano('0.05'),
      bounce: true,
      body: jettonTransferBody,
    });
    const msgBoc = beginCell().store(storeMessageRelaxed(relaxedMsg)).endCell().toBoc().toString('hex');

    const estimateRes = await fetch(
      `${base}/v2/gasless/estimate/${encodeURIComponent(usdtMaster)}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          wallet_address: wallet.address.toRawString(),
          wallet_public_key: stealthPubkeyHex,
          messages: [{ boc: msgBoc }],
        }),
      }
    );

    if (!estimateRes.ok) {
      const errText = await estimateRes.text();
      throw new Error(`Gasless estimate failed (${estimateRes.status}): ${errText.slice(0, 140)}`);
    }

    const estimate = await estimateRes.json();
    const relayerMessages = (estimate.messages ?? []).map(
      (m: { address: string; amount: string; payload?: string }) =>
        internal({
          to: Address.parse(m.address),
          value: BigInt(m.amount),
          body: m.payload ? Cell.fromHex(m.payload) : undefined,
        })
    );

    const signedBody = await wallet.createTransfer({
      seqno: balances.seqno,
      authType: 'internal',
      signer: wasmSigner,
      sendMode: SendMode.PAY_GAS_SEPARATELY + SendMode.IGNORE_ERRORS,
      messages: relayerMessages,
    });

    const extMsg = external({
      to: wallet.address,
      init: needsInit ? wallet.init : undefined,
      body: signedBody,
    });
    const extBocBase64 = beginCell().store(storeMessage(extMsg)).endCell().toBoc().toString('base64');

    const sendRes = await fetch(`${base}/v2/gasless/send`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        wallet_public_key: stealthPubkeyHex,
        boc: extBocBase64,
      }),
    });

    if (!sendRes.ok) {
      const errText = await sendRes.text();
      throw new Error(`Gasless relay failed (${sendRes.status}): ${errText.slice(0, 140)}`);
    }

    return {
      asset: 'USDT',
      amountFormatted: `$${balances.usdtFormatted}`,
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
      throw new Error(`Broadcast failed (${sendRes.status}): ${errText.slice(0, 140)}`);
    }

    return {
      asset: 'TON',
      amountFormatted: `${balances.tonFormatted} TON`,
      destination: destAddr.toString({ bounceable: false, testOnly: isTestnet }),
      gasless: false,
    };
  }

  throw new Error('Balance is too low to cover network gas (needs >0.015 TON or USDT).');
}
