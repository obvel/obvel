import type { Address, Cell } from '@ton/core';

export declare const TEP74_TRANSFER_OPCODE: 0x0f8a7ea5;
export declare const MAX_GASLESS_COMMISSION_MICRO_USDT: bigint;
export declare const MAX_ATTACHED_TON_NANO: bigint;
export declare const MAX_FORWARD_TON_NANO: bigint;
export declare const MAX_VALID_UNTIL_HORIZON_SEC: number;

export interface VerifyRelayerParams {
  Address: typeof Address;
  Cell: typeof Cell;
  estimate: {
    protocol_name?: string;
    relay_address: string;
    commission: string;
    from: string;
    valid_until: number;
    messages: Array<{
      address: string;
      amount: string;
      payload?: string;
      stateInit?: string;
    }>;
  };
  expectedWallet: Address;
  expectedJettonWallet: Address;
  expectedDest: Address;
  expectedNetAmount: bigint;
  walletUsdtBalance: bigint;
  maxCommission?: bigint;
  maxAttachedTonNano?: bigint;
  maxForwardTonNano?: bigint;
  nowSec?: number;
}

export declare function verifyRelayerMessagesBeforeSign(params: VerifyRelayerParams): {
  netAmount: bigint;
  commission: bigint;
  validUntil: number;
};
