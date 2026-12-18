# Obvel Repository Audit & Engineering Gap Analysis

**Date:** 2026-12-18
**Audited Revision:** `9ef06de` (`main`)
**Scope:** Full independent audit of `crates/stealth-core`, `crates/stealth-wasm`, `crates/stealth-cli`, `contracts/registry.tact`, `miniapp/`, `verify-ton/`, `docs/`, `SECURITY.md`, `.github/workflows/ci.yml`, and dependency lockfiles.

---

## 1. Implementation Reality Matrix

Every claim in the repository was verified directly against source code and reproducible runs:

| Subsystem | Source Location | Reality Status | Independent Evidence |
| :--- | :--- | :--- | :--- |
| **Ed25519 Stealth Core** | `crates/stealth-core/src/{keys,stealth}.rs` | **Implemented (with P0/P1 defects)** | Works end-to-end; passes unit + 256-case `proptest`. Has non-canonical scalar acceptance in `StealthSigningKey::derive`, missing zero-scalar checks, unzeroized stack temps in `sign_message_hash`, and `is_torsion_free()` bottleneck before view-tag check. |
| **TON W5R1 Address Derivation** | `crates/stealth-core/src/ton_w5.rs` | **Implemented (verified vs `@ton/ton`)** | Matches `WalletContractV5R1` bit-for-bit on Mainnet (`0x7FFFFF11`) and Testnet (`0x7FFFFFFD`). Uses panicking `assert!` in `hash_with_refs` and unsafe shift for `bit_len >= 64` in `store_uint`. |
| **Raw-Scalar Ed25519 Signing** | `crates/stealth-core/src/stealth.rs:234` | **Implemented (verified in `@ton/sandbox`)** | Accepted by `ed25519-dalek::verify_strict`, `@ton/crypto::signVerify`, and TVM `CHKSIGNU` (`exitCode = 0`) in `@ton/sandbox`. Not yet verified on live TON Testnet prior to Stage 5. |
| **WASM Bindings** | `crates/stealth-wasm/src/lib.rs` | **Implemented (P0/P1 security & perf gaps)** | Builds cleanly (`189.7 KB` raw / `83.9 KB` gzip). Exports secrets as immutable JS strings, skips zeroization on WASM buffers, uses JSON/hex object marshaling on main UI thread (no binary batch API or Web Worker). |
| **Announcement Registry Contract** | `contracts/registry.tact` | **Source-only (uncompiled, untested, undeployed)** | 64-line Tact file. Not compiled in CI, no sandbox test, not deployed on Testnet/Mainnet, not integrated into `miniapp`. No metadata length cap or anti-spam fee model. |
| **Telegram Mini App** | `miniapp/src/{App,telegram,gasless,tonapi}.tsx` | **Partial (local invoices only; critical P0 bugs)** | UI works; live TONAPI balance checks work. **Gap 1:** Never scans an on-chain registry — only tracks invoices generated locally by the user in `localStorage`. **Gap 2:** `secureSet()` unconditionally writes plaintext `spend_scalar_hex` to `localStorage` even when Telegram `SecureStorage` exists. **Gap 3:** `gasless.ts` attempts to transfer 100% of USDT balance + relayer commission (guaranteed insufficient-balance failure), blindly signs relayer-returned messages without validation, and wraps `authType: 'internal'` body in an `external` message instead of verifying live TONAPI `/v2/gasless/send` format. |
| **Shamir 2-of-3 Recovery** | `crates/stealth-core/src/shamir.rs` | **Implemented (P1 side-channel & logic gaps)** | Reconstructs 64-byte secrets and detects tampered shares. Uses branching `gf_mul`/`gf_inv` (timing side-channel), ignores extra shares beyond threshold, skips zeroizing `shares_raw`/`parsed`/failed `secret`, and lacks domain separation on the 4-byte checksum. |
| **Selective-Disclosure Receipts** | `crates/stealth-core/src/receipt.rs` | **Implemented (P0 serialization forgery bug)** | Signs and verifies receipts offline. **P0 bug:** uses unescaped `"|"` delimiter across arbitrary user strings (`amount`, `note`), allowing cross-field hash collisions (`"10"|"a|b"` == `"10|a"|"b"`). |
| **Local Scam Bloom Filter** | `crates/stealth-core/src/bloom.rs`, `scripts/build-bloom.mjs` | **Implemented (small dataset: 153 addresses)** | Compiles `153` flagged addresses from `ton-studio/ton-labels` (`459` forms) into `0.9 KB` binary. Useful only as Tier-1 local hygiene, not compliance/AML. |
| **Offline CLI** | `crates/stealth-cli/src/main.rs` | **Minimal stub (`keygen`, `pay`, `demo`)** | Missing `scan`, `sign`, `recover`, `receipt`, and `verify-vectors` commands needed for real offline recovery or cross-language testing. |
| **Draft TEP** | `docs/TEP-stealth-addresses.md` | **Outline only (96 lines)** | Missing RFC-2119 normative language, exact TL-B wire formats, test vectors, interoperability requirements, error handling, and formal threat/privacy boundaries. |
| **Phase 2 ZK Privacy Pools** | `README.md`, `docs/TEP-stealth-addresses.md` | **Documentation only** | Explicitly marked Phase 2; zero code exists. |
| **Dependencies & CI** | `.github/workflows/ci.yml`, `package-lock.json` | **CI green; 2 High Dependabot alerts (fixed)** | CI runs Rust tests, `wasm-pack`, `verify.mjs`, `tvm-sandbox.mjs`, `miniapp` build. Both npm lockfiles had `zod@3.25.76` (CVE memory exhaustion); fixed via `zod@^4.6.7` override (`npm audit` = 0 vulnerabilities). |

---

## 2. Prioritized Gap Analysis (P0–P3)

### P0 — Critical Security & Correctness Defects (Must Fix Immediately)

| ID | Component & Line | Defect | Concrete Impact | Required Fix |
| :--- | :--- | :--- | :--- | :--- |
| **P0-1** | `crates/stealth-core/src/receipt.rs:32-54` | `receipt_signing_digest` joins variable-length fields (`network`, `address`, `amount`, `note`) with literal `"|"`. | **Cross-field signature forgery:** a valid signature on `(amount="10", note="USDT|paid")` is identically valid for `(amount="10|USDT", note="paid")`. | Replace delimiter concatenation with unambiguous length-prefixed framing (`u32 BE len \|\| bytes`), bump receipt format version (`v2`, keeping strict validation), and add regression test proving collision resistance. |
| **P0-2** | `crates/stealth-core/src/stealth.rs:57-86, 177-182, 234-279` | (a) `StealthSigningKey::derive` uses `Scalar::from_bytes_mod_order(*tweak_bytes)` while hashing raw unreduced `tweak_bytes` into `nonce_prefix`. (b) Missing `spend_scalar == 0` and `view_scalar == 0` checks. (c) Ephemeral signing scalars/digests (`a`, `r`, `r_wide`, `digest`) not zeroized. (d) `verify_signature_strict` skips `decompress_verified_point` canonical/torsion check. | Non-canonical tweak `t + L` yields identical signing key `a_stealth` with **divergent nonce prefix**, violating RFC 8032 determinism and risking nonce-correlation bugs; zero-scalar inputs produce degenerate ECDH/signing keys; secret material persists on stack/WASM linear memory. | Enforce `Scalar::from_canonical_bytes` (reject `>= L`), reject zero spend/view scalars, hash canonical `tweak.to_bytes()`, zeroize all signing temporaries, and call `decompress_verified_point` in `verify_signature_strict`. |
| **P0-3** | `miniapp/src/telegram.ts:105-145` & `miniapp/index.html` | `secureSet()` **unconditionally writes plaintext `spend_scalar_hex` to `localStorage`** even when Telegram `SecureStorage` is available. No CSP in `index.html`. | Any XSS or compromised CDN asset silently steals `spend_scalar_hex` from `localStorage` even on Telegram clients with hardware Keychain support. | Never write raw keys to `localStorage` when `SecureStorage` is active; restrict plaintext browser fallback strictly to explicit dev mode (`import.meta.env.DEV`) or ephemeral in-memory / WebCrypto non-extractable wrapping; add strict CSP meta header in `index.html`. |
| **P0-4** | `miniapp/src/gasless.ts:150-232` | (a) Sends 100% of `balances.usdtMicro` + relayer commission (guaranteed over-balance rejection). (b) Blindly signs `estimate.messages` from untrusted HTTP relayer without validating destination/amount or max commission cap. (c) Wraps `authType: 'internal'` gasless transfer in `external(...)` without verifying live TONAPI `/v2/gasless/send` wire spec. | Broken real-world gasless withdrawal + **full fund theft risk** if relayer/MITM substitutes destination inside `estimate.messages`. | Validate live TONAPI `/v2/gasless/estimate` & `/v2/gasless/send` specification on Testnet; deduct commission before constructing final transfer; strictly verify every returned relayer message (destination, jetton amount, max commission ceiling) before signing in WASM. |
| **P0-5** | `miniapp/package-lock.json`, `verify-ton/package-lock.json` | 2 High-severity Dependabot alerts on transitive `zod@3.25.76`. | Memory exhaustion DoS vulnerability flagged on default branch. | **Fixed in Stage 1:** pinned `overrides.zod = "^4.6.7"` and aligned `@ton/core` `^0.63.1` / `@ton/ton` `^16.3.0`; `npm audit` = 0 vulnerabilities. |

### P1 — High-Priority Cryptographic, Performance & Architecture Gaps

| ID | Component & Line | Defect | Concrete Impact | Required Fix |
| :--- | :--- | :--- | :--- | :--- |
| **P1-1** | `crates/stealth-core/src/stealth.rs:183-196` | `scan_announcement` executes `decompress_verified_point()` -> `point.is_torsion_free()` (full 253-bit scalar multiplication `L * R_eph`) on **100% of announcements BEFORE checking `view_tag`**. | Baseline scan rate is only **~7,350 ann/s** (`~136 ms / 1k`, `~136 s / 1M`). The claimed `256x` view-tag speedup is false in end-to-end scanning because 2 full scalar multiplications still execute per rejected announcement. | Measure baseline honestly first; then apply mathematically equivalent cofactor-cleared fast scan: precompute `s_view_inv8 = s_view * 8^{-1} mod L`, compute `shared = (R_eph.mul_by_cofactor()) * s_view_inv8` (3 point doublings eliminate all torsion without leaking `s_view mod 8`), check `view_tag`, and run full canonical + `is_torsion_free()` validation on the `1/256` hits. |
| **P1-2** | `crates/stealth-wasm/src/lib.rs` | (a) Secret buffers (`seed`, `spend_bytes`, `view_bytes`, `combined`, `secret`) not zeroized in WASM linear memory. (b) No compact binary batch-scanning API (`Uint8Array` of 65-byte records) — currently parses JS object arrays + hex strings via `serde_wasm_bindgen` on the main thread. (c) `WasmKeyBundle` returns raw secret hex strings directly to JS. | Unnecessary GC retention of secret strings in JS heap; massive serialization overhead when scanning `10k–1M` announcements; blocks browser main thread. | Zeroize all WASM secret buffers; add compact binary batch scanning (`scan_announcements_compact`) and `StealthSession` / `Uint8Array` zeroizable handles; benchmark Web Worker offloading. |
| **P1-3** | `crates/stealth-core/src/shamir.rs:22-52, 125-213` | Branching `gf_mul`/`gf_inv` leaks secret bytes via timing; `combine_shares` ignores shares beyond `threshold`; `shares_raw` & `parsed` not zeroized; un-domain-separated checksum. | Side-channel leakage on recovery key material; silent acceptance of corrupted extra shares. | Replace with branchless constant-time GF(256) ops; verify consistency of all supplied shares; zeroize all temporary share buffers; domain-separate checksum with explicit format version. |
| **P1-4** | `crates/stealth-core/src/ton_w5.rs:77-97` | `store_uint` panics on `bit_len >= 64`; `hash_with_refs` uses `assert!` (WASM abort trap). | Potential panic on invalid caller input; no parameterized `subwallet_id` for SDK consumers. | Make `store_uint` safe for `1..=64` bits; return `Result` or checked bounds; add `derive_w5_address_with_wallet_id`. |
| **P1-5** | `contracts/registry.tact` | Untested, uncompiled, undeployed; no `metadata` size cap; no anti-spam fee analysis; not connected to Mini App. | On-chain discovery flow exists only on paper and in local single-announcement tests; DoS/spam economics unanalyzed. | Analyze registry scaling/storage/spam economics quantitatively, add metadata bounds, and verify real on-chain announcement + discovery on TON Testnet. |

### P2 — Reproducibility, Interoperability & Verification Gaps

| ID | Area | Gap | Planned Deliverable |
| :--- | :--- | :--- | :--- |
| **P2-1** | Cross-language Cryptography | No standalone deterministic test vectors, no differential reference implementation (e.g., independent pure-Python/JS Ed25519), no fuzz targets. | `test-vectors/obvel-v1-vectors.json`, independent Python differential verifier, expanded `proptest` & edge-case tests. |
| **P2-2** | Performance Engineering | No reproducible benchmark suite across `1k / 10k / 100k / 1M` announcements, view-tag ON vs OFF, cold start, memory, and bandwidth. | `benchmarks/bench-wasm.mjs` + `docs/BENCHMARKS.md` with honest baseline vs optimized numbers. |
| **P2-3** | Live TON Testnet Proof | Only local `@ton/sandbox` tested; zero live testnet tx hashes. | Reproducible testnet script + real tx hashes (stealth receive, deploy, spend, recovery, live gasless capability test) in `docs/TESTNET_VALIDATION.md`. |
| **P2-4** | Privacy Evaluation | No quantitative observer-model analysis or comparison matrix. | `eval/privacy-eval.mjs` + `docs/PRIVACY_EVALUATION.md` + updated `SECURITY.md`. |
| **P2-5** | Formal Verification | Zero formal verification artifacts. | Machine-checked proofs (install/run Kani or Lean 4 if feasible, or exact executable algebraic/bounded model checks) + honest boundary analysis in `docs/FORMAL_VERIFICATION.md`. |
| **P2-6** | SDK & Standardization | Core crypto is coupled to Mini App internals; TEP draft is a 96-line outline. | Clean `@obvel/sdk` TypeScript wrapper + Rust SDK docs + complete RFC-2119-grade `docs/TEP-stealth-addresses.md` + `docs/PRODUCT_AND_RESEARCH.md`. |

### P3 — Developer Ergonomics

| ID | Area | Gap | Planned Deliverable |
| :--- | :--- | :--- | :--- |
| **P3-1** | `crates/stealth-cli` | Missing `scan`, `sign`, `recover`, `verify-vectors`, `receipt` commands. | Complete offline CLI supporting full recovery and test-vector verification. |
| **P3-2** | `crates/stealth-core/src/bloom.rs` | No explicit max `num_hashes`/`num_bits` sanity cap in `from_bytes`. | Add bounded deserialization caps (`num_hashes <= 32`, `num_bits <= 64_000_000`). |
