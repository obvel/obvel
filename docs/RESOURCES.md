# Curated Resources for TON Stealth Protocol (WASM + Telegram + Web3)

All verified references, repositories, APIs, security datasets, and grant programs relevant to building and launching this protocol.

---

## 1. TON Core, Wallet W5 & Gasless Infrastructure
- **Official Wallet V5R1 Contract:** https://github.com/ton-blockchain/wallet-contract-v5
  - Canonical V5R1 Code Hash (hex): `20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f`
  - Canonical V5R1 Code Depth: `6`
  - Mainnet `wallet_id`: `0x7FFFFF11` (`2147483409`, `networkGlobalId = -239`)
  - Testnet `wallet_id`: `0x7FFFFFFD` (`2147483645`, `networkGlobalId = -3`)
- **TONAPI Gasless API (USDT W5 without holding TON):**
  - Docs: https://docs.tonconsole.com/tonapi/gasless-api
  - Endpoints:
    - `GET https://tonapi.io/v2/gasless/config`
    - `POST https://tonapi.io/v2/gasless/estimate/{master_id}`
    - `POST https://tonapi.io/v2/gasless/send`
  - Mainnet USDT Jetton Master: `EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs`
- **TON Smart Contract Dev Tooling:**
  - Blueprint (scaffold, compile, deploy, `@ton/sandbox` TVM tests): https://github.com/ton-org/blueprint
  - Tact Language (clean typed smart contracts for TON): https://tact-lang.org / https://github.com/tact-lang/tact
  - TON Enhancement Proposals (TEPs — submit your stealth standard draft here!): https://github.com/ton-blockchain/TEPs
  - Official TypeScript SDKs: `@ton/core`, `@ton/ton`, `@ton/crypto`, `@ton/sandbox`, `@ton-api/client`

---

## 2. Telegram Mini Apps 2.0 (Native Capabilities)
- **Official Telegram Mini Apps Docs:** https://core.telegram.org/bots/webapps
  - `SecureStorage` (Bot API 9.0+): OS-backed iOS Keychain / Android Keystore — store `spend_scalar` here!
  - `BiometricManager`: FaceID / TouchID gate before unlocking spending key.
  - `CloudStorage`: Sync non-sensitive settings / last scanned announcement cursor across devices.
  - `shareMessage`: Send interactive Stealth Invoices / Claim Cards directly into any Telegram chat.
  - `requestFullscreen`, `HapticFeedback`: Native mobile UX polish.
- **TypeScript SDK:** https://docs.telegram-mini-apps.com (`@telegram-apps/sdk`)
- **TON Connect (wallet connection inside Mini App):** https://github.com/ton-connect/sdk (`@tonconnect/ui-react`)
- **Zero-Outreach Discovery Catalogs (submit once ready!):**
  - Telegram Apps Center: https://t.me/tapps
  - Ton.app Catalog: https://ton.app
  - Tonkeeper dApp Browser listing: https://github.com/tonkeeper/dapps-list

---

## 3. Pre-Flight Scam / AML Screening Datasets & APIs
- **Tier 1 (Zero-cost, compiled into local WASM Bloom filter):**
  - `ton-studio/ton-labels` (community address labels, exchanges, contracts, scam tags): https://github.com/ton-studio/ton-labels
  - OFAC Sanctions SDN List (public official US Treasury XML/CSV feed — parse crypto addresses into Bloom filter): https://sanctionslist.ofac.treas.gov/
  - TonAPI Account / Jetton inspection (`is_scam`, `verification` fields): https://docs.tonconsole.com/tonapi/rest-api
- **Tier 2 (Paid on-demand deep AML report — monetizable at 2x markup via Telegram Stars / USDT):**
  - AMLBot API (supports TON & USDT-TON): https://amlbot.com
  - Crystal Intelligence / Elliptic APIs (enterprise KYT)

---

## 4. Rust Cryptography, WASM & Formal Verification / Security Testing
- **Audited Rust Crates Used in `stealth-core`:**
  - `curve25519-dalek` (v4, audited, constant-time scalar mult & torsion-free checks)
  - `ed25519-dalek` (v2, `verify_strict` RFC 8032 validation)
  - `zeroize` (automatic secret memory wiping on drop)
  - `wasm-bindgen` + `wasm-pack` (JS/TS + WebAssembly bundling)
- **Testing & Verification Stack:**
  - `proptest`: Property-based fuzzing over arbitrary seeds, ephemeral scalars, and message hashes (already included in `crates/stealth-core/tests/`)
  - `cargo-fuzz` (`libFuzzer`): Continuous fuzzing of decoder, Bloom filter, and point validation
  - `Kani` (Rust bounded model checker): https://github.com/model-checking/kani — prove absence of panics/overflows in `ton_w5.rs` bit packing and `bloom.rs`
  - Cross-verification against `@ton/ton` + `@ton/crypto` (already wired in `verify-ton/verify.mjs`!)
  - Reproducible WASM builds via pinned Docker/Nix toolchain so anyone can verify deployed `.wasm` SHA-256 matches GitHub source.

---

## 5. Phase 2: ZK Privacy Pools on TON (BLS12-381)
- **Research Paper (Vitalik Buterin et al. — Privacy Pools):** *Blockchain Privacy and Regulatory Compliance: Towards a Practical Equilibrium* (SSRN 4563364)
- **Reference EVM Implementations to Study:**
  - 0xbow / Privacy Pools (ASP model): https://0xbow.io
  - Fluidkey (UX & business model benchmark — $900M+ stealth volume): https://fluidkey.com
  - Railgun PPOI (`circuits-ppoi` WASM prover): https://railgun.org
- **TON TVM BLS12-381 ZK Tooling:**
  - `export-ton-verifier` (Circom / Arkworks / Gnark → TON Tact/FunC/Tolk Groth16 verifier using native TVM `BLS_PAIRING` opcodes)
  - TON TVM BLS12-381 opcodes docs: https://docs.ton.org/learn/tvm-instructions/instructions

---

## 6. Ecosystem Grants (Text-Only Application, No Cold Sales)
- **TON Foundation Grants & TON Society:** https://ton.org/grants
  - Infrastructure / Privacy / Open Standard (TEP) + Open-Source Rust/WASM SDK for Wallet W5 is a strong grant category.
- **Submission Strategy:** Ship clean open-source GitHub Org + TEP draft + live Testnet Mini App demo + reproducible WASM build before submitting the grant form.
