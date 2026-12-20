<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/obvel-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/obvel-banner-light.svg" />
  <img alt="Obvel — Private payments on TON" src="docs/assets/obvel-banner-dark.svg" width="100%" />
</picture>

<br />

[![CI](https://github.com/obvel/obvel/actions/workflows/ci.yml/badge.svg)](https://github.com/obvel/obvel/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40obvel%2Fsdk?label=%40obvel%2Fsdk&color=0098EA)](https://www.npmjs.com/package/@obvel/sdk)
[![MIT License](https://img.shields.io/badge/license-MIT-111318.svg)](LICENSE)

**Obvel** generates fresh one-time **TON `WalletContractV5R1` (W5)** stealth addresses for every incoming payment — non-custodial, zero pooled TVL, inline TEP-74 `forward_payload` announcements, and gasless Jetton withdrawals.

Live App: **https://obvel.xyz** · Telegram: **[@obvelxyz_bot](https://t.me/obvelxyz_bot/app)** · [TON App](https://ton.app/utilities/obvel?id=6488) · [Draft TEP](docs/TEP-stealth-addresses.md) · [Proofs & Testnet TXs](docs/EVIDENCE.md) · [Security](SECURITY.md)

> `v0.1.0-alpha` — pre-audit software. Testnet verified; do not route Mainnet funds you cannot afford to lose.

---

## Install & Verify

Requires Rust (`rust-toolchain.toml`), `wasm-pack`, Node 22 (`.nvmrc`), and Python 3.

```bash
git clone https://github.com/obvel/obvel.git && cd obvel
npm run setup        # install dependencies
npm run build:wasm   # build Rust -> Node & Web WASM (~92 KB gzip)
npm run verify       # Rust, TVM sandbox, Tolk/Tact, indexer, relayer, 3-way vectors, quickstart
```

Run the optional self-hostable services locally:

```bash
npm run indexer      # zero-custody Mode A/B compact announcement indexer (:8787)
npm run relayer      # TONAPI-compatible W5 gasless relayer (:8788, requires RELAYER_SEED_HEX)
npm run test:formal  # Lean 4 v4.16.0 (6 theorems) + Kani 0.68.0 (5 harnesses)
```

---

## SDK Quickstart

```bash
npm install @obvel/sdk
```

```js
import { ObvelSDK, encodeInlineStealthPayload, decodeInlineStealthPayload, packAnnouncementsCompact } from '@obvel/sdk';

const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession();

// 1. Sender derives one-time W5 address + 38-byte Mode A TEP-74 forward_payload
const pay = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
const payload = encodeInlineStealthPayload(pay.ephemeral_pubkey_hex, pay.view_tag);

// 2. Recipient scans watch-only & gets a drop-in signer for @ton/ton WalletContractV5R1
const parsed = decodeInlineStealthPayload(payload);
const [match] = recipient.scanCompact(
  packAnnouncementsCompact([{ ...parsed, stealth_address_hash_hex: pay.raw_address.split(':')[1] }]),
  'mainnet'
);
const signer = recipient.createTonW5Signer(match.tweak_hex);
```

Run it: `npm run example` ([`examples/quickstart/index.mjs`](examples/quickstart/index.mjs)).

---

## Structure

| Directory | Contents |
| :--- | :--- |
| [`crates/`](crates/) | Pure-Rust Ed25519 stealth core (`stealth-core`), WASM bindings (`stealth-wasm`), offline CLI (`stealth-cli`), Kani proofs |
| [`contracts/`](contracts/) | Zero-TVL `StealthAnnouncementRegistry` in **Tolk 1.5** (`215 B` BoC, `5,802` gas) and Tact (`400 B`) |
| [`sdk/typescript/`](sdk/typescript/) | `@obvel/sdk` + strict pre-sign TEP-74 `gasless-guard` |
| [`indexer/`](indexer/) | Zero-custody Mode A (`0x53544549`) & Mode B (`0x53544542`) compact 65B binary indexer |
| [`relayer/`](relayer/) · [`bot/`](bot/) · [`workers/`](workers/) | Self-hostable HTTP W5 gasless relayer, Telegram inline bot & free-tier Cloudflare Worker bundle |
| [`miniapp/`](miniapp/) | Telegram Mini App (Web Worker WASM scanner, AES-GCM IndexedDB vault, TON Connect) |
| [`formal/`](formal/) · [`test-vectors/`](test-vectors/) | Lean 4 algebraic proofs + 13 cross-language test vectors (Python / Rust / `@ton/ton`) |
