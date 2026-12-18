<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/obvel-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/obvel-banner-light.svg" />
  <img alt="Obvel — Non-custodial Ed25519 stealth payments &amp; gasless W5 on TON" src="docs/assets/obvel-banner-dark.svg" width="100%" />
</picture>

<br />

[![CI](https://github.com/obvel/obvel/actions/workflows/ci.yml/badge.svg)](https://github.com/obvel/obvel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-111318.svg)](LICENSE)
![Release](https://img.shields.io/badge/release-v0.1.0--alpha-f59e0b.svg)
![WASM Core](https://img.shields.io/badge/wasm%20core-88%20KB%20gzip-10b981.svg)

**Obvel (`v0.1.0-alpha`)** is a research-grade, non-custodial Ed25519 stealth-address protocol, SDK, and reference Telegram Mini App for **TON `WalletContractV5R1` (W5)** — providing native recipient unlinkability without shared liquidity pools, custody, or L1 changes.

> **Release Gate Notice (`v0.1.0-alpha`):** Research-grade implementation — **NOT production-ready** and **NOT audited by a third party**. Do **not** deploy to Mainnet or use with real funds. Every claim is classified in [`docs/EVIDENCE_MATRIX.md`](docs/EVIDENCE_MATRIX.md) (including earlier claims that were disproven and fixed during adversarial review).

---

## What Obvel Actually Guarantees (And What It Does Not)

- **Provides (under Ed25519 DDH/CDH + SHA-512 ROM):** Non-custodial one-time `WalletContractV5R1` stealth addresses (`0` pooled TVL), raw-scalar Ed25519 signing verified against TVM `CHKSIGNU`, and single-payment selective-disclosure receipts (`obvel-rcpt:` v2).
- **Does NOT provide:** Sender anonymity, amount confidentiality, or post-consolidation privacy. Sweeping multiple stealth wallets to one static exchange address links **100%** of swept wallets (`F1 = 1.0`).
- **Known Client-Layer Defect (`v0.1.0-alpha`):** The reference Mini App currently polls TONAPI per-address balances in bursts, allowing the RPC operator to cluster polled stealth addresses (`F1 = 1.0` in [`eval/privacy-eval.mjs`](eval/privacy-eval.mjs)) until global compact-stream syncing + independent/proxied balance queries are wired in.

---

## Independent Verification (Pinned Toolchains)

Pinned toolchains: [`rust-toolchain.toml`](rust-toolchain.toml) (`stable` + `wasm32-unknown-unknown`), [`.nvmrc`](.nvmrc) (`Node 22`), [`formal/lean/lean-toolchain`](formal/lean/lean-toolchain) (`leanprover/lean4:v4.16.0`), `kani-verifier 0.68.0`.

```bash
# 1. Rust clippy + unit + proptest + exhaustive GF(256)/Lagrange/W5 invariants
cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace

# 2. Build Node & Web WASM bundles (~88 KB gzip)
wasm-pack build crates/stealth-wasm --target nodejs --release --out-dir ../../verify-ton/wasm-pkg
wasm-pack build crates/stealth-wasm --target web --release --out-dir ../../miniapp/src/wasm

# 3. Cross-verify @ton/ton, @ton/crypto, real TVM (@ton/sandbox), Tact registry & 12 adversarial exploits
cd verify-ton && npm ci && node verify.mjs && node tvm-sandbox.mjs && node adversarial-security.mjs && cd ..
node contracts/test-registry.mjs

# 4. 3-way Differential Test Vectors (Zero-dep Pure Python <-> Rust/WASM <-> @ton/ton)
python3 test-vectors/generate_and_verify.py

# 5. Formal Verification (actual executed proofs)
lean formal/lean/ObvelProtocol.lean
cargo kani --package stealth-core

# 6. SDK integration example & empirical privacy evaluation
node sdk/typescript/examples/wallet-integration.mjs
node eval/privacy-eval.mjs
```

---

## Engineering Artifacts & Reports

- **[Adversarial Evidence Matrix (`v0.1.0-alpha`)](docs/EVIDENCE_MATRIX.md)** — Every claim classified (`Formally proven`, `Experimentally verified`, `Simulated`, `Assumed`, `Unverified`, `Disproven`) with source links.
- **[Draft TEP: Ed25519 Stealth Addresses for TON W5](docs/TEP-stealth-addresses.md)** — RFC-2119 spec, TL-B & 65B wire formats, test vectors, and wallet interoperability.
- **[Formal Verification Report](docs/FORMAL_VERIFICATION.md)** — Executed Lean 4 `v4.16.0` algebraic proofs + Kani `0.68.0` CBMC proofs directly on production Rust code.
- **[WASM Benchmarks & Browser Security](docs/BENCHMARKS.md)** — Measured baseline vs optimized vs 4-worker results up to `1,000,000` announcements (`23.16 s` / `43.2k ann/s`, `3.82x` real view-tag speedup).
- **[Privacy Science & Implemented-Client Evaluation](docs/PRIVACY_EVALUATION.md)** — Zero-hardcoded-metric empirical RPC trace + consolidation & timing/amount Precision/Recall/F1 + 6-protocol matrix.
- **[Live TON Infrastructure & Testnet Validation](docs/TESTNET_VALIDATION.md)** — Live TONAPI/Toncenter probes, real Testnet gasless upstream outage (`HTTP 500`), and live 7-step Testnet lifecycle runner (`scripts/testnet-full-lifecycle.mjs`).
- **[Repository Audit & Gap Analysis](docs/AUDIT_AND_GAP_ANALYSIS.md)** & **[Registry Scaling, Product & Roadmap](docs/ARCHITECTURE_AND_ROADMAP.md)**.
- **[Security Policy & Threat Model](SECURITY.md)**.

## License

MIT — see [LICENSE](LICENSE).
