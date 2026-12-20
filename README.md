<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/obvel-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/obvel-banner-light.svg" />
  <img alt="Obvel — Non-custodial Ed25519 stealth payments &amp; gasless W5 on TON" src="docs/assets/obvel-banner-dark.svg" width="100%" />
</picture>

<br />

[![CI](https://github.com/obvel/obvel/actions/workflows/ci.yml/badge.svg)](https://github.com/obvel/obvel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-111318.svg)](LICENSE)
![Release](https://img.shields.io/badge/release-v0.1.0--alpha-f59e0b.svg)
![Tolk BoC](https://img.shields.io/badge/tolk%20registry-215%20B-10b981.svg)

**Obvel** is a non-custodial Ed25519 stealth-address protocol, SDK, and reference implementation for **TON `WalletContractV5R1` (W5)**. It provides native recipient unlinkability with **0 pooled TVL**, **zero L1/wallet contract changes**, **Mode A inline TEP-74 `forward_payload` announcements** (zero extra tx), and **gasless Jetton withdrawals**.

Live Demo (Testnet): **https://obvel.github.io/obvel/** · Draft Spec: **[`docs/TEP-stealth-addresses.md`](docs/TEP-stealth-addresses.md)** · Proofs & Testnet TXs: **[`docs/EVIDENCE.md`](docs/EVIDENCE.md)**

> **Status (`v0.1.0-alpha`):** Research-grade implementation — **not audited by a third party**. Do not deploy to Mainnet or use with real funds.

---

## Quick Setup & Verification

Requires Rust (`rust-toolchain.toml`), `wasm-pack`, Node 22 (`.nvmrc`), and Python 3.

```bash
git clone https://github.com/obvel/obvel.git && cd obvel
npm run setup        # install verify-ton & miniapp dependencies
npm run build:wasm   # compile Rust -> Node & Web WASM (~90 KB gzip)
npm run verify       # Rust tests, TVM sandbox, Tolk+Tact contracts, TEP-74 gasless E2E, 3-way vectors, SDK example
```

Optional formal verification & reproducible Docker WASM build:

```bash
npm run test:formal                                          # Lean 4 v4.16.0 (6 theorems) + Kani 0.68.0 (5 harnesses)
docker build -f Dockerfile.wasm --output type=local,dest=./dist-wasm .
```

---

## 15-Line Wallet Integration (`@obvel/sdk`)

```js
import { ObvelSDK, encodeInlineStealthPayload, decodeInlineStealthPayload, packAnnouncementsCompact } from './sdk/typescript/src/index.mjs';

const sdk = await ObvelSDK.loadNode();
const recipient = sdk.createSession(); // secret scalars stay inside WASM linear memory

// 1. Sender derives one-time W5 stealth address + 38-byte Mode A inline TEP-74 forward_payload
const pay = sdk.deriveStealthPayment(recipient.metaAddress, 'mainnet');
const forwardPayload = encodeInlineStealthPayload(pay.ephemeral_pubkey_hex, pay.view_tag);

// 2. Recipient parses transfer_notification forward_payload & scans watch-only
const parsed = decodeInlineStealthPayload(forwardPayload);
const [match] = recipient.scanCompact(
  packAnnouncementsCompact([{ ...parsed, stealth_address_hash_hex: pay.raw_address.split(':')[1] }]),
  'mainnet'
);

// 3. Drop-in signer for @ton/ton WalletContractV5R1.createTransfer({ signer })
const signer = recipient.createTonW5Signer(match.tweak_hex);
```

Run it directly: `npm run example` ([`examples/quickstart/index.mjs`](examples/quickstart/index.mjs)).

---

## Verified Highlights

| Component | Result | Reproducible Command / Proof |
| :--- | :--- | :--- |
| **Mode A Inline TEP-74 + 0-TON Gasless W5** | Live Testnet `99 tUSDT` + `1 tUSDT` relayer fee (`uninit`, `1 nanoTON` pre-spend) | [`scripts/testnet-jetton-proof.json`](scripts/testnet-jetton-proof.json) |
| **Live Testnet 7-Step Native TON Lifecycle** | Deploy -> Pay -> Announce -> Wipe -> 2-of-3 Recovery -> Spend (`CHKSIGNU`) | [`scripts/testnet-lifecycle-proof.json`](scripts/testnet-lifecycle-proof.json) |
| **Announcement Registry (Tolk 1.5 vs Tact)** | **`215 B`** BoC (`-46.3%`), **`5,802`** gas (`-17.9%`), `0.00097 TON` net cost | `npm run test:contracts` |
| **WASM Scanner Throughput** | `43.2k ann/s` (4 workers, `23.2 s` / 1M records), `3.82x` view-tag speedup | [`benchmarks/bench-workers.mjs`](benchmarks/bench-workers.mjs) |
| **Formal Verification (CI)** | Lean 4 `v4.16.0` (6 theorems, 0 `sorry`) + Kani `0.68.0` (5 production harnesses) | `npm run test:formal` |
| **3-Way Differential Vectors** | 13 vectors verified bit-for-bit across Pure Python, Rust/WASM, and `@ton/ton` | `npm run test:vectors` |

---

## Repository Map

- [`crates/stealth-core`](crates/stealth-core) & [`crates/stealth-wasm`](crates/stealth-wasm) — Pure-Rust Ed25519 stealth core, W5 address derivation, raw-scalar signing, Shamir 2-of-3, v2 receipts, Kani proofs, and WASM bindings.
- [`contracts/`](contracts/) — Zero-TVL `StealthAnnouncementRegistry` in **Tolk 1.5** (`registry.tolk`, `215 B`) and Tact (`registry.tact`, `400 B`) with TVM tests.
- [`sdk/typescript/`](sdk/typescript/) — `@obvel/sdk` + strict pre-sign TEP-74 `gasless-guard`.
- [`indexer/`](indexer/) — Zero-custody Mode A + Mode B compact 65B binary announcement indexer (`npm run indexer`).
- [`examples/`](examples/) — 20-line wallet [`quickstart`](examples/quickstart/index.mjs) and open-source Testnet [`testnet-relayer`](examples/testnet-relayer/relayer.mjs).
- [`formal/lean/ObvelProtocol.lean`](formal/lean/ObvelProtocol.lean) & [`test-vectors/`](test-vectors/) — Lean 4 algebraic proofs and cross-language test vectors.
- [`miniapp/`](miniapp/) — Reference Telegram Mini App (WASM Web Worker scanner + TON Connect).

## Documentation & Security

- **[Draft TEP: Ed25519 Stealth Addresses for TON W5](docs/TEP-stealth-addresses.md)** — Normative spec, Mode A inline TEP-74 (`0x53544549`) & Mode B Registry (`0x53544541`) wire formats, wallet compatibility.
- **[Verification & Evidence Sheet](docs/EVIDENCE.md)** — Claim classification matrix, benchmarks, privacy observer boundaries (O1–O5), and public Testnet transaction hashes.
- **[Security Policy & Threat Model](SECURITY.md)** — Cryptographic invariants, explicit non-goals, and vulnerability reporting.

## License

MIT — see [LICENSE](LICENSE).
