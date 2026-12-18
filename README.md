<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/obvel-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/obvel-banner-light.svg" />
  <img alt="Obvel — Non-custodial Ed25519 stealth payments &amp; gasless W5 on TON" src="docs/assets/obvel-banner-dark.svg" width="100%" />
</picture>

<br />

[![CI](https://github.com/obvel/obvel/actions/workflows/ci.yml/badge.svg)](https://github.com/obvel/obvel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-111318.svg)](LICENSE)
![WASM Core](https://img.shields.io/badge/wasm%20core-84%20KB%20gzip-10b981.svg)

**Obvel** is a non-custodial Ed25519 stealth-address protocol and Telegram Mini App for **TON `WalletContractV5R1` (W5)** — letting users receive USDT/TON on fresh one-time wallets without exposing their main balance, spend gaslessly via TONAPI W5, and screen addresses locally before sending.

**Status:** Phase 1 experimental release (pre-audit). Funds sit only in standard audited TON `WalletContractV5R1` contracts (`0` pooled TVL), while `stealth-core` Rust/WASM has not yet undergone a third-party audit.

---

## Why Obvel

| Approach | Sender sees main wallet? | Custodial freeze risk? | Pooled contract TVL risk? | Gasless USDT spend? |
| :--- | :---: | :---: | :---: | :---: |
| Custodial `@wallet` / bot checks | No | **Yes** | Custodial | Yes |
| Static public `Wallet W5` | **Yes** | No | None | Yes |
| Shared mixer / privacy pool | No | CEX AML flag risk | **High (shared TVL)** | No |
| **Obvel (Stealth + W5)** | **No** | **No** | **Zero** | **Yes** |

**What Obvel deliberately does not do (Phase 1):** Obvel is **not** a mixer and does not break on-chain links if you manually sweep multiple stealth wallets into the same public exchange deposit address. Spend or swap directly from stealth wallets, or follow Phase 2 (compliant ZK Privacy Pools on TVM `BLS12-381`).

---

## Verify in 60 Seconds

Prerequisites: Rust (`wasm32-unknown-unknown`), `wasm-pack`, Node.js `>=20`.

```bash
# 1. Lint & run Rust unit + 256-case property-based security tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 2. Build WASM and cross-verify against @ton/ton, @ton/crypto & real TVM (@ton/sandbox)
cd verify-ton && npm install && cd ..
make verify

# 3. Build & launch the Telegram Mini App locally
cd miniapp && npm install && cd ..
make build
cd miniapp && npm run dev
```

`make verify` compiles `stealth-wasm`, proves bit-exact `WalletContractV5R1` address derivation against `@ton/ton` (Mainnet `0x7FFFFF11` and Testnet `0x7FFFFFFD`), benchmarks scanning 1,000 announcements (~137 ms in single-threaded WASM), and executes **both** an external W5 deploy+spend and a gasless internal W5 relayer transfer inside real `@ton/sandbox` TVM (`exitCode = 0`).

---

## Architecture

```text
├── crates/
│   ├── stealth-core/     # Audited-dependency Rust core (curve25519-dalek, ed25519-dalek, zeroize):
│   │                     # torsion-free ECDH, 1-byte view tags, raw-scalar RFC 8032 signing,
│   │                     # WalletContractV5R1 hashing, GF(256) Shamir 2-of-3, receipts, Bloom filter
│   ├── stealth-wasm/     # wasm-bindgen WebAssembly package (~84 KB gzipped)
│   └── stealth-cli/      # Standalone offline recovery & verification CLI
├── contracts/
│   └── registry.tact     # Minimal zero-TVL StealthAnnouncementRegistry (refunds all gas)
├── scripts/
│   └── build-bloom.mjs   # Compiles live ton-studio/ton-labels scams into 0.9 KB shield.tsbf
├── verify-ton/
│   ├── verify.mjs        # Cross-verification against @ton/ton & @ton/crypto
│   └── tvm-sandbox.mjs   # Real TVM (@ton/sandbox) external & gasless internal W5 tests
└── miniapp/              # Telegram Mini App (React + Vite + TON Connect + TONAPI Gasless W5)
```

---

## Documentation

- **Formal Specification (TEP Draft):** [docs/TEP-stealth-addresses.md](docs/TEP-stealth-addresses.md)
- **Security Model & Threat Analysis:** [SECURITY.md](SECURITY.md)
- **TON / Gasless / Phase 2 ZK References:** [docs/RESOURCES.md](docs/RESOURCES.md)
- **License:** [MIT](LICENSE)
