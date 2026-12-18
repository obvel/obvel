# Obvel v0.1.0-alpha — Adversarial Evidence Matrix

This document audits every security, cryptographic, privacy, and infrastructure claim in the repository. No claim is accepted without reproducible artifacts.

**Classification Key:**
- **Formally proven** — Machine-checked by Lean 4 (`v4.16.0`, 0 errors, 0 `sorry`) or Kani (`v0.68.0` / CBMC `6.11.0`) on actual code/model.
- **Experimentally verified** — Executed and verified via reproducible tests, differential reference runs, TVM execution, or live network calls.
- **Simulated** — Measured on synthetic datasets / controlled local environments; subject to explicit modeling assumptions.
- **Assumed** — Part of the Trusted Computing Base (TCB) or standard cryptographic hardness assumption; NOT proven here.
- **Unverified** — Not yet executed end-to-end on real target infrastructure.
- **Disproven** — Earlier claim in this repo that adversarial review proved **FALSE** (with root cause and fix).

---

## 1. Claims That Were DISPROVEN During Adversarial Review

| Earlier Claim | Verdict | How It Was Disproven | Remediation & Regression Test |
| :--- | :---: | :--- | :--- |
| *"1-byte view tags give ~256x faster scanning"* | **Disproven** | Baseline benchmark (`benchmarks/results-baseline.json`) measured **2.49x** real end-to-end speedup (ECDH still runs on 100% of records). | Corrected docs everywhere; cofactor-cleared `PreparedScanner` raised real end-to-end speedup to **3.82x** (`benchmarks/results-optimized.json`). |
| *"`StealthAnnouncementRegistry` holds 0 TVL via `SendRemainingValue \| SendIgnoreErrors`"* | **Disproven** | Compiling `registry.tact` with Tact and running in `@ton/sandbox` proved `emit()` consumed ~0.0005 TON, causing `SendRemainingValue` (`1.0 TON > 0.99946 TON`) to drop silently under `SendIgnoreErrors` — **permanently trapping 0.99946 TON** in the contract! | Fixed with `nativeReserve(ton("0.01"), ReserveAtMost)` + `SendRemainingBalance` (mode `128`). Verified in `contracts/test-registry.mjs` (0.98894 TON refunded; net 0.01106 TON). |
| *"`metadata <= 512 bits` prevents cell overflow in `registry.tact`"* | **Disproven** | `StealthAnnouncementEvent` header is `592` bits (`592 + 440 = 1032 > 1023`); sending 440-bit metadata crashed TVM with **`exitCode = 8` (Cell Overflow)**. | Tightened to `<= 384 bits && refs == 0` (`592 + 384 = 976 <= 1023`). Regression test in `contracts/test-registry.mjs` (`exitCode = 39795` clean require reject). |
| *"v1 `obvel-rcpt:` receipts prevent tampering"* | **Disproven** | Literal `"\|"` delimiter allowed cross-field forgery (`"10"\|"a\|b"` == `"10\|a"\|"b"`). | Replaced with v2 length-prefixed framing (`u32 BE len \|\| bytes`); proven injective in Lean 4 & Kani + regression test in `security_and_crypto.rs`. |
| *"`verifyRelayerMessagesBeforeSign` in `gasless.ts` blocks malicious relayers"* | **Disproven** | Initial guard failed to check `m.amount` (attached TON drain), `response_destination` hijack, `forward_ton_amount` drain, `custom_payload`/`forward_payload`, `stateInit`, `from`, `valid_until`, and Pass 1->2 commission jumps. | Replaced with full TEP-74 decoder & strict bounds in `sdk/typescript/src/gasless-guard.mjs`; verified by 12 exploit tests in `verify-ton/adversarial-security.mjs`. |
| *"`SecureStorage` fallback in `telegram.ts` safely handles timeouts"* | **Disproven** | A 600ms timeout or Keychain error resolved `null`, causing `App.tsx` to silently overwrite existing user keys with a new random keypair (**permanent fund loss**). | Changed `secureGet()` to discriminated `SecureReadResult` (`found \| not_found \| error`); `App.tsx` aborts boot without overwriting on `error` or corrupt JSON. |
| *"`ObvelProtocol.lean` and `kani_proofs.rs` verified the protocol"* | **Disproven** (in v0.1 draft) | Neither had been executed: `ObvelProtocol.lean` failed Lean 4 type-checking on line 142, and `kani_proofs.rs` failed CBMC unwinding on `memcmp` + duplicated `gf_mul` inline. | Installed & pinned Lean 4 `v4.16.0` and Kani `v0.68.0`; fixed proofs to target real production Rust functions; **all proofs now executed & passing**. |
| *"O4/O5 metrics in `eval/privacy-eval.mjs` were measured"* | **Disproven** | Lines 141–148 of the earlier script contained hardcoded constants `1.0` and `0.0`. | Rewrote `eval/privacy-eval.mjs` with zero hardcoded metrics, computing real Precision/Recall/F1 on the implemented Mini App's HTTP polling pattern. |

---

## 2. Current Verification Matrix (Obvel v0.1.0-alpha)

| Claim / Property | Status | Scope / Caveat | Reproducible Artifact |
| :--- | :---: | :--- | :--- |
| ECDH agreement, cofactor-cleared scan equivalence, $E[8]$ torsion annihilation, additive key equivalence, raw-scalar Ed25519 soundness, LP-framing injectivity | **Formally proven** | **Algebraic model only** (`Ed25519Model` axioms; does not verify `curve25519-dalek` Rust internals) | `lean formal/lean/ObvelProtocol.lean` (`Lean v4.16.0`, 0 errors, 0 `sorry`) |
| Production `shamir::gf_mul`/`gf_inv` field axioms, 2-of-3 `eval_poly`+`lagrange_eval` recovery, `ton_w5::BitBuilder` W5 packing & `crc16_xmodem` panic-freedom, `receipt::append_length_prefixed` injectivity | **Formally proven** | **Bounded/symbolic CBMC on real Rust code** (`receipt` bounded to lengths <=2; `shamir` verified for all 2-of-3 share pairs over all 65,536 byte/slope pairs) | `cargo kani --package stealth-core` (`Kani 0.68.0 / CBMC 6.11.0`, **4/4 harnesses SUCCESSFUL**) |
| Exhaustive `GF(256)` (65,536 pairs) & all 64,770 distinct Lagrange pairs | **Experimentally verified** | Exhaustive concrete Rust test executed in CI | `cargo test --test exhaustive_invariants` |
| Bit-exact cross-language compatibility (Pure Python <-> Rust/WASM <-> `@ton/ton` + `@ton/crypto`) across 8 positive + 5 negative vectors | **Experimentally verified** | Deterministic test vectors; 0 shared crypto code with Python reference | `python3 test-vectors/generate_and_verify.py` |
| TVM `CHKSIGNU` accepts raw-scalar Ed25519 sigs for external W5, gasless internal W5, and 0-TON undeployed deploy+spend after 2-of-3 recovery | **Experimentally verified** | Local real TVM binary (`@ton/sandbox`) | `node verify-ton/tvm-sandbox.mjs` |
| Compiled Tact `StealthAnnouncementRegistry` emits `0x53544542`, enforces `<=384` bits / `0` refs, and refunds excess TON (`<=0.01 TON` reserve) | **Experimentally verified** | Real compiled Tact TVM bytecode (`390 B`) in `@ton/sandbox` | `node contracts/test-registry.mjs` |
| Gasless relayer guard blocks attached TON drain, `response_destination` hijack, `forward_ton_amount`/payload injection, `stateInit`, `valid_until` abuse, and commission shifts | **Experimentally verified** | Unit & adversarial regression tests against production `gasless-guard.mjs` | `node verify-ton/adversarial-security.mjs` |
| WASM scanning throughput: `14.4k ann/s` (1T), `43.2k ann/s` (4 workers = `23.16 s` / `1M` records), `3.82x` real view-tag speedup, `62 MB / 1M` wire size | **Experimentally verified** | Measured on Apple M5 / Node v24 V8; mobile WebViews will be ~2.5x–4x slower | `node benchmarks/bench-wasm.mjs` & `benchmarks/bench-workers.mjs` |
| Implemented Mini App RPC polling (`App.tsx:325-338`) leaks 100% of polled stealth addresses to RPC operator (`Precision=1, Recall=1, F1=1`) | **Simulated** (Empirical client trace) | Evaluated directly against implemented client polling pattern (30 users × 6 addresses) | `node eval/privacy-eval.mjs` |
| Consolidation & timing/amount correlation privacy loss (`F1=1.0` at 100% consolidation; `F1=0.935` on 60s exact sweep) | **Simulated** | Synthetic 1,200-payment dataset (`mulberry32` deterministic PRNG) | `node eval/privacy-eval.mjs` |
| Live TONAPI/Toncenter address lookup & Mainnet `/v2/gasless/estimate` wire-format acceptance of stealth W5 pubkeys | **Experimentally verified** | Read-only live HTTP probes; also proved `testnet.tonapi.io/v2/gasless/estimate` is currently broken upstream (`HTTP 500`) | `node scripts/testnet-probe.mjs` |
| Passive on-chain recipient unlinkability | **Assumed** | Relies on DDH/CDH hardness in Ed25519 $E[L]$ and SHA-512 ROM — NOT proven by uniform `view_tag` or simulation | `docs/PRIVACY_EVALUATION.md` |
| Constant-time Ed25519 arithmetic, OS CSPRNG, TVM `WalletContractV5R1` bytecode & `CHKSIGNU` C++ | **Assumed** | Upstream TCB (`curve25519-dalek`, `ed25519-dalek`, WebCrypto `getrandom`, TON core) | `docs/FORMAL_VERIFICATION.md` |
| **Live TON Testnet 7-step lifecycle** (deploy registry -> send -> announce -> discover via live registry -> reset/recover -> spend) | **Unverified** (awaiting Testnet TON funding) | Requires `~0.5 Testnet TON` from `@testgiver_ton_bot`; sandbox is NOT a substitute | `node scripts/testnet-full-lifecycle.mjs` |
| Live Mainnet gasless USDT end-to-end settlement & third-party security audit | **Unverified** | Explicitly out of scope for `v0.1.0-alpha` (never deploy un-audited code to Mainnet) | `docs/ARCHITECTURE_AND_ROADMAP.md` |
| Real mobile iOS/Android Telegram WebView scanning latency & SecureStorage behavior | **Unverified** | Requires physical iOS/Android Telegram devices | `docs/BENCHMARKS.md` |
