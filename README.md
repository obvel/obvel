<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/obvel-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/obvel-banner-light.svg" />
  <img alt="Obvel — Non-custodial Ed25519 stealth payments &amp; gasless W5 on TON" src="docs/assets/obvel-banner-dark.svg" width="100%" />
</picture>

<br />

[![CI](https://github.com/obvel/obvel/actions/workflows/ci.yml/badge.svg)](https://github.com/obvel/obvel/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-111318.svg)](LICENSE)
![WASM Core](https://img.shields.io/badge/wasm%20core-88%20KB%20gzip-10b981.svg)

**Obvel** is a non-custodial, zero-TVL Ed25519 stealth-address protocol, SDK, and reference Telegram Mini App for **TON `WalletContractV5R1` (W5)** — giving recipients native payment unlinkability without pooled contracts, custody, or L1 changes.

**Status:** Phase 1 experimental release (`v0.1.0`, pre-audit). User funds reside exclusively in standard audited TON `WalletContractV5R1` accounts (`0` pooled TVL), while `stealth-core` has not yet undergone an external third-party audit.

---

## Why Obvel

| Approach | Sender sees main wallet? | Custodial freeze risk? | Pooled contract TVL risk? | Gasless USDT spend? |
| :--- | :---: | :---: | :---: | :---: |
| Custodial `@wallet` / bot checks | No | **Yes** | Custodial | Yes |
| Static public `Wallet W5` | **Yes** | No | None | Yes |
| Shared mixer / privacy pool | No | CEX flag risk | **High (shared TVL)** | No |
| **Obvel (Stealth + W5)** | **No** | **No** | **Zero** | **Yes (Mainnet W5)** |

**Honest Scope (Phase 1):** Obvel provides **recipient unlinkability against passive observers**, NOT full anonymity or amount confidentiality. Sweeping multiple stealth wallets to one static exchange address links 100% of swept wallets (quantified in [docs/PRIVACY_EVALUATION.md](docs/PRIVACY_EVALUATION.md)). Obvel is **not** a mixer or AML-evasion tool.

---

## Verify Everything Locally in 60 Seconds

```bash
# 1. Rust clippy + unit + proptest + exhaustive GF(256)/Lagrange/W5 invariants
cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace

# 2. Build Node & Web WASM bundles (~88 KB gzip)
wasm-pack build crates/stealth-wasm --target nodejs --release --out-dir ../../verify-ton/wasm-pkg
wasm-pack build crates/stealth-wasm --target web --release --out-dir ../../miniapp/src/wasm

# 3. Cross-verify against @ton/ton, @ton/crypto & real TVM (@ton/sandbox: external, gasless, 0-TON undeployed, recovery)
cd verify-ton && npm ci && node verify.mjs && node tvm-sandbox.mjs && cd ..

# 4. Run 3-way differential verification (Pure Python <-> Rust/WASM <-> @ton/ton) on 13 deterministic vectors
python3 test-vectors/generate_and_verify.py

# 5. Run @obvel/sdk wallet integration example & quantitative privacy evaluation
node sdk/typescript/examples/wallet-integration.mjs
node eval/privacy-eval.mjs
```

---

## Architecture & Engineering Artifacts

```text
obvel/
├── crates/
│   ├── stealth-core/     Pure-Rust audited-dep crypto core (cofactor-cleared scan, raw-scalar Ed25519, W5, ct-Shamir, v2 receipts)
│   ├── stealth-wasm/     WASM bindings + WASM-resident WasmStealthSession + 65B compact binary scanner
│   └── stealth-cli/      Standalone offline CLI (keygen, pay, scan, sign, split-backup, recover, verify-receipt)
├── sdk/typescript/       Framework-agnostic @obvel/sdk + <30-line @ton/ton W5 integration example
├── test-vectors/         13 deterministic cross-language vectors + zero-dep Python Ed25519 verifier
├── formal/lean/          Zero-dep Lean 4 algebraic proofs (ECDH, cofactor scan, raw-scalar soundness, framing injectivity)
├── benchmarks/           Reproducible 1k..1M WASM & 4-worker benchmarks (43.2k ann/s, 3.82x real view-tag speedup)
├── eval/                 Quantitative 5-observer privacy evaluation harness
├── scripts/              Live TON Testnet/Mainnet infrastructure probes + reproducible Testnet E2E demo
├── contracts/            Zero-TVL Tact StealthAnnouncementRegistry (bounded <=512-bit metadata)
├── verify-ton/           @ton/ton + @ton/crypto + @ton/sandbox TVM execution suite
└── miniapp/              Reference Telegram Mini App (CSP, SecureStorage-only in Telegram, pre-sign relayer validation)
```

---

## Engineering Reports & Specifications

- **[Draft TEP: Ed25519 Stealth Addresses for TON W5](docs/TEP-stealth-addresses.md)** — RFC-2119 normative spec, TL-B & 65B wire formats, test vectors, and wallet interoperability.
- **[Repository Audit & Gap Analysis](docs/AUDIT_AND_GAP_ANALYSIS.md)** — Independent P0–P3 audit with code references.
- **[WASM Benchmarks & Browser Security](docs/BENCHMARKS.md)** — Measured baseline vs optimized vs 4-worker results up to `1,000,000` announcements (`23.16 s` / `43.2k ann/s`) and honest view-tag reality check (`3.82x` real end-to-end speedup).
- **[Privacy Evaluation & Comparison Matrix](docs/PRIVACY_EVALUATION.md)** — Quantitative O1–O5 observer metrics + 6-protocol comparison matrix.
- **[Live TON Infrastructure & Testnet Validation](docs/TESTNET_VALIDATION.md)** — Empirical TONAPI/Toncenter probes, real Testnet gasless findings, TVM proof, and reproducible Testnet E2E runner.
- **[Formal Verification Architecture](docs/FORMAL_VERIFICATION.md)** — Lean 4 proofs, Kani harnesses, exhaustive CI invariants, and explicit TCB boundaries.
- **[Registry Scaling, Product Validation & Roadmap](docs/ARCHITECTURE_AND_ROADMAP.md)** — Sharding/DoS economics, ecosystem fit, research frontier, unresolved risks, and M1–M4 roadmap.
- **[Security Policy & Threat Model](SECURITY.md)** — Key lifecycle, relayer verification, and vulnerability reporting.

## License

MIT — see [LICENSE](LICENSE).
