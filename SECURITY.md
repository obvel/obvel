# Security Policy & Threat Model

**Status:** Research-grade release (`v0.1.0-alpha`, pre-audit). `stealth-core` has exhaustive unit/property tests, Lean 4 algebraic proofs, Kani bounded model-checking proofs, and 3-way differential vectors, but has **not undergone an external third-party audit**. Do not route Mainnet funds through pre-audit software.

---

## 1. Architectural Security Invariants

1. **Zero Pooled TVL:**
   The optional `StealthAnnouncementRegistry` holds at most `0.01 TON` storage rent reserve (`nativeReserve` / `RESERVE_MODE_AT_MOST`) and `0 Jettons`. User funds reside exclusively in standard, audited TON `WalletContractV5R1` contracts (`code_hash = 20834b7b...2b72f`, `code_depth = 6`) controlled solely by the recipient's derived stealth key.
2. **Torsion-Free Ed25519 Validation & Cofactor-Cleared Scanning:**
   Every spend, view, ephemeral, and stealth public key is validated for canonical Ed25519 decompression, non-small-order (rejecting the identity point per TVM Global Version 14), and strict prime-order subgroup membership ($`[L]P = \mathcal{O}`$). During batch scanning, `PreparedScanner` computes $`[s_{\text{view}} \cdot 8^{-1} \bmod L]([8]R_{\text{eph}})`$, annihilating any $`E[8]`$ torsion component in 3 doublings (0 bits of $`s_{\text{view}} \bmod 8`$ leaked) and enforcing full subgroup validation on every view-tag hit.
3. **Canonical Scalars & Raw-Scalar RFC 8032 Signing:**
   `StealthSigningKey::derive` strictly rejects zero scalars and non-canonical scalars $`\ge L`$ (`Scalar::from_canonical_bytes`). Because additive stealth derivation computes $`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$, signing bypasses RFC 8032 seed clamping while deriving deterministic domain-separated nonces (`TON-STEALTH-V1-NONCE`) and zeroizing secret intermediates on drop.
4. **Pre-Sign Gasless Relayer Verification (`@obvel/sdk/gasless-guard`):**
   Before signing any gasless TEP-74 transfer (`w5_internal_signed_request`), clients independently decode every returned message cell and verify `from`, bounded `valid_until`, attached TON cap (`<= 0.15 TON`), target jetton wallet, `response_destination`, `forward_ton_amount <= 0.01 TON`, absence of injected `custom_payload` / `forward_payload` / `stateInit`, and net + commission balance invariants (12 adversarial exploit tests in [`verify-ton/adversarial-security.mjs`](verify-ton/adversarial-security.mjs)).
5. **Hardened Browser/WASM Key Lifecycle:**
   - Inside Telegram (`>= 9.0`), keys are persisted exclusively in Telegram `SecureStorage` with fail-closed read error handling (`found | not_found | error`) so storage timeouts never overwrite existing keys.
   - Outside Telegram in production builds, keys remain strictly ephemeral in RAM (`localStorage` fallback is restricted to `DEV`).
   - `WasmStealthSession` holds scalars inside WASM linear memory (`ZeroizeOnDrop`), and `miniapp/index.html` enforces strict CSP. Browser WASM is **not** a hardware enclave: same-origin XSS can invoke exported signing APIs while unlocked.
6. **Constant-Time Shamir 2-of-3 & Length-Prefixed Receipts (`v2`):**
   - `crates/stealth-core/src/shamir.rs` uses branchless constant-time GF(256) arithmetic (Kani-verified across all symbolic `u8` inputs), verifies polynomial consistency across extra shares, and checks a domain-separated `OBVEL-SHAMIR-V1` digest.
   - `crates/stealth-core/src/receipt.rs` (`v2`) uses unambiguous `u32_be` length-prefixed framing (`append_length_prefixed`, Kani-verified injective) to eliminate cross-field delimiter forgery.

---

## 2. Explicit Non-Goals & Privacy Boundaries

See [`docs/EVIDENCE.md`](docs/EVIDENCE.md) for observer-model measurements (O1–O5):

- Obvel is **not a mixer** and does **not** hide transaction amounts or sender addresses.
- Consolidating multiple stealth wallets into one static exchange or main wallet links **100%** of consolidated addresses on-chain (`F1 = 1.0`).
- Direct per-address balance polling from a single IP leaks address clustering to RPC operators; use compact stream syncing + independent/proxied RPC endpoints (`setCustomRpcBase`).
- Gasless relayers observe `wallet_public_key`, destination, commission, and client IP across requests.
- Obvel is **not** designed to bypass AML/KYC obligations or sanctions enforcement.

---

## 3. Reporting a Vulnerability

Report cryptographic flaws, key-leakage bugs, or TVM/W5 edge cases privately via **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability` on `obvel/obvel`) rather than opening a public issue.
