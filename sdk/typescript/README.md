# @obvel/sdk

Zero-TVL Ed25519 stealth-address SDK for **TON `WalletContractV5R1` (W5)** — Rust/WASM cryptographic core, Mode A inline TEP-74 `forward_payload` encoding, compact 65-byte scanning, and pre-sign gasless relayer guard.

- Live Mini App: **https://obvel.xyz** · Telegram: **[@obvelxyz_bot](https://t.me/obvelxyz_bot/app)**
- Protocol Spec & Formal Proofs: **[github.com/obvel/obvel](https://github.com/obvel/obvel)**

> `0.1.0-alpha.1` — pre-audit software. Testnet verified; review `SECURITY.md` before routing Mainnet funds.

## Install

```bash
npm install @obvel/sdk
```

## Quickstart (Node.js)

```js
import {
  ObvelSDK,
  encodeInlineStealthPayload,
  decodeInlineStealthPayload,
  packAnnouncementsCompact,
} from '@obvel/sdk';

const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession();

// 1. Sender derives a fresh one-time W5 stealth address + 38-byte Mode A TEP-74 forward_payload
const pay = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
const payload = encodeInlineStealthPayload(pay.ephemeral_pubkey_hex, pay.view_tag);

// 2. Recipient scans compact 65B announcements watch-only & gets a drop-in @ton/ton W5 signer
const parsed = decodeInlineStealthPayload(payload);
const [match] = recipient.scanCompact(
  packAnnouncementsCompact([{ ...parsed, stealth_address_hash_hex: pay.raw_address.split(':')[1] }]),
  'mainnet'
);

const signer = recipient.createTonW5Signer(match.tweak_hex);
recipient.dispose(); // zeroes secret scalars in WASM linear memory
```

## Browser / Telegram Mini App

```js
import { ObvelSDK } from '@obvel/sdk';

const sdk = await ObvelSDK.loadWeb();
const pay = sdk.deriveStealthPayment('st:ton:...', 'mainnet');
```

## Gasless Relayer Guard (`@obvel/sdk/gasless-guard`)

Always validate untrusted gasless relayer quotes before signing with a stealth W5 spending key:

```js
import { verifyRelayerMessagesBeforeSign } from '@obvel/sdk/gasless-guard';
```

Enforces strict TEP-74 opcode (`0x0f8a7ea5`), destination, net transfer amount, commission cap, attached TON limits, and `valid_until` bounds.

## License

MIT
