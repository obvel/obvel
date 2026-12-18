# Security Policy & Threat Model

**Status:** Phase 1 experimental release (`v0.1.0`, pre-audit). `stealth-core` has internal exhaustive/property tests, Lean 4 algebraic proofs, and 3-way differential verification, but has **not yet undergone an external third-party cryptographic audit**. Do not route funds you cannot afford to lose through pre-audit software.

---

## 1. Architectural Security Invariants

1. **Zero Pooled TVL:**
   The on-chain `StealthAnnouncementRegistry` holds `0 TON` and `0 Jettons`. User funds reside exclusively in standard, audited TON `WalletContractV5R1` contracts (`code_hash = 20834b7b...2b72f`, `code_depth = 6`) controlled solely by the recipient's derived stealth key.
2. **Torsion-Free Ed25519 Key Validation & Cofactor-Cleared Scanning:**
   Every spend, view, ephemeral, and stealth public key is validated for canonical Ed25519 decompression, non-small-order (`!is_small_order()`, rejecting the identity point per TVM Global v14), and strict prime-order subgroup membership (`is_torsion_free()`). During high-throughput scanning, `PreparedScanner` computes $[s_{\text{view}} \cdot 8^{-1} \bmod L]([8]R_{\text{eph}})$, annihilating any $E[8]$ torsion component in 3 doublings (0 bits of $s_{\text{view}} \bmod 8$ leaked) and enforcing full `is_torsion_free()` on every view-tag match.
3. **Canonical Scalars & Raw-Scalar RFC 8032 Signing:**
   `StealthSigningKey::derive` strictly rejects zero scalars and non-canonical scalars $\ge L$ (`Scalar::from_canonical_bytes`) to prevent divergent nonce derivation. Because stealth derivation computes $`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$, signing bypasses RFC 8032 seed clamping while using a deterministic, domain-separated nonce prefix (`TON-STEALTH-V1-NONCE`). Ephemeral signing scalars and digests are zeroized on drop/exit.
4. **Hardened Browser/WASM Key Lifecycle:**
   - Inside Telegram (`>= 9.0` with `SecureStorage`), keys are stored **exclusively** in Telegram's hardware-backed `SecureStorage` (any legacy `localStorage` entry is purged).
   - Outside Telegram in production builds, keys remain strictly ephemeral in-memory (plaintext `localStorage` fallback is restricted to `DEV` builds).
   - `WasmStealthSession` keeps secret scalars inside WASM linear memory (`ZeroizeOnDrop`), and `miniapp/index.html` enforces a strict Content-Security-Policy (CSP).
   - **Important:** Browser WASM is **not** a hardware enclave. Any active XSS in the same origin can invoke exported signing APIs during an unlocked session.
5. **Pre-Sign Relayer Verification (Gasless W5):**
   Before signing any gasless USDT transfer returned by TONAPI `/v2/gasless/estimate`, `miniapp/src/gasless.ts` independently decodes every returned TEP-74 cell and verifies target jetton wallet, recipient address, exact net amount (after commission deduction), and a hard `2.00 USDT` commission cap.
6. **Constant-Time Shamir 2-of-3 Recovery & Length-Prefixed Receipts (`v2`):**
   - `crates/stealth-core/src/shamir.rs` uses branchless constant-time GF(256) arithmetic (exhaustively verified across all `65,536` pairs), verifies consistency across all extra shares beyond threshold, and binds a domain-separated 4-byte SHA-256 tag (`OBVEL-SHAMIR-V1`).
   - `crates/stealth-core/src/receipt.rs` (`v2`) uses unambiguous length-prefixed framing (`u32 BE len || bytes`) to prevent cross-field delimiter forgery.

---

## 2. Explicit Non-Goals & Privacy Boundaries

See [`docs/PRIVACY_EVALUATION.md`](docs/PRIVACY_EVALUATION.md) for quantitative observer-model measurements (O1–O5):
- Obvel is **NOT a mixer** and does **NOT** hide transaction amounts or sender addresses.
- Sweeping multiple stealth wallets to one static exchange or main wallet links **100%** of consolidated addresses on-chain.
- Direct per-address balance polling from a single IP leaks address clustering to RPC operators (mitigate via compact announcement stream sync + independent/proxied balance checks).
- Gasless relayers observe `wallet_public_key`, destination, commission, and network IP across requests.
- Obvel is **NOT** designed to evade AML/KYC obligations or sanctions enforcement.

---

## 3. Reporting a Vulnerability

Please report cryptographic flaws, key-leakage bugs, or TVM/W5 edge cases privately via **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability` on `obvel/obvel`) rather than opening a public issue.
