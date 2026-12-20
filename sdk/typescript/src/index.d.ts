export type ObvelNetwork = 'mainnet' | 'testnet';

export interface StealthPaymentOutput {
  ephemeral_pubkey_hex: string;
  view_tag: number;
  stealth_pubkey_hex: string;
  raw_address: string;
  non_bounceable: string;
  bounceable: string;
}

export interface AnnouncementInput {
  ephemeral_pubkey_hex: string;
  view_tag: number;
  stealth_address_hash_hex?: string;
}

export interface ScanMatch {
  index: number;
  stealth_pubkey_hex: string;
  tweak_hex: string;
  raw_address: string;
  non_bounceable: string;
  bounceable: string;
}

export interface VerifiedReceipt {
  version: number;
  network: ObvelNetwork;
  address: string;
  stealth_pubkey_hex: string;
  amount: string;
  note: string;
  issued_at: number;
  signature_hex: string;
}

export declare const COMPACT_RECORD_BYTES: 65;
export declare const INLINE_STEALTH_OPCODE: 0x53544549;
export declare const INLINE_STEALTH_BYTES: 38;
export declare const PROTOCOL_SCHEME_ID: 1;

export interface InlineStealthAnnouncement {
  scheme_id: number;
  view_tag: number;
  ephemeral_pubkey_hex: string;
}

export declare function encodeInlineStealthPayload(
  ephemeralPubkeyHex: string,
  viewTag: number
): Uint8Array;
export declare function decodeInlineStealthPayload(
  bytes: Uint8Array | ArrayLike<number>
): InlineStealthAnnouncement | null;
export declare function packAnnouncementsCompact(items: AnnouncementInput[]): Uint8Array;

export declare class ObvelSession {
  readonly metaAddress: string;
  scanCompact(packed: Uint8Array, network?: ObvelNetwork): ScanMatch[];
  signCellHash(tweakBytes: Uint8Array, cellHash: Uint8Array): Uint8Array;
  createTonW5Signer(tweakHex: string): (signingCell: { hash(): Buffer }) => Promise<Buffer>;
  dispose(): void;
}

export declare class ObvelSDK {
  static loadNode(wasmModulePath?: string): Promise<ObvelSDK>;
  static loadWeb(
    moduleOrUrl?: WebAssembly.Module | URL | RequestInfo | BufferSource
  ): Promise<ObvelSDK>;
  static fromWasm(wasmModule: unknown): ObvelSDK;

  createSession(): ObvelSession;
  restoreSessionFromSeed(seedBytes: Uint8Array): ObvelSession;
  restoreSessionFromScalars(spendBytes: Uint8Array, viewBytes: Uint8Array): ObvelSession;
  deriveStealthPayment(metaAddress: string, network?: ObvelNetwork): StealthPaymentOutput;
  scanBatchWatchOnly(
    metaAddress: string,
    viewScalarHex: string,
    packed: Uint8Array,
    network?: ObvelNetwork
  ): ScanMatch[];
  verifySignature(pubkeyHex: string, cellHashHex: string, signatureHex: string): boolean;
  verifyReceipt(encodedReceipt: string): VerifiedReceipt;
}
