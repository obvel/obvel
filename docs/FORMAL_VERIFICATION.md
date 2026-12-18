# Formal Verification Architecture & Boundaries

Obvel applies formal methods **selectively where they eliminate real cryptographic or serialization bugs**, while clearly separating mathematical proofs, implementation verification, and unproven cryptographic assumptions.

---

## 1. Three-Layer Assurance Model

### Layer A — Mathematical / Algebraic Proofs (`formal/lean/ObvelProtocol.lean`)
Zero-dependency Lean 4 formalization over the Ed25519 group decomposition $`E(\mathbb{F}_p) \cong E[L] \times E[8]`$ ($\gcd(8, L) = 1$, prime order $L$):

| Theorem | Formal Statement | Why It Matters (Non-Trivial) |
| :--- | :--- | :--- |
| `ecdh_key_agreement` | $`r \cdot (s_{\text{view}} \cdot G) = s_{\text{view}} \cdot (r \cdot G)`$ | Guarantees sender & recipient derive identical ECDH shared points. |
| `cofactor_cleared_scan_equivalence` | $`[s_{\text{view}} \cdot 8^{-1} \bmod L]([8] R_{\text{eph}}) = [s_{\text{view}}] R_{\text{eph}}`$ for $`R_{\text{eph}} \in E[L]`$ | Proves our ~2x faster `PreparedScanner` computes the **exact same** ECDH point as naive scanning on all valid announcements. |
| `cofactor_annihilates_torsion` | $`[8](R_{\text{eph}} + T) = [8] R_{\text{eph}}`$ for all $`T \in E[8]`$ | Proves **0 bits** of $`s_{\text{view}} \bmod 8`$ can leak when scanning adversarial mixed-order points before `view_tag` rejection. |
| `stealth_pubkey_spending_key_equivalence` | $`((s_{\text{spend}} + t) \bmod L) \cdot G = P_{\text{spend}} + t \cdot G`$ | Proves the one-time spending scalar controls the exact public key embedded in `WalletContractV5R1`. |
| `raw_scalar_ed25519_soundness` | $`S \cdot G = R + k \cdot P_{\text{stealth}}`$ for $`S = (r_{\text{sig}} + k \cdot a_{\text{stealth}}) \bmod L`$ | Proves unclamped raw-scalar Ed25519 signatures satisfy RFC 8032 & TVM `CHKSIGNU` verification unconditionally. |
| `length_prefixed_pair_injective` | `encodeLP(a1) ++ encodeLP(b1) == encodeLP(a2) ++ encodeLP(b2) => a1 == a2 ∧ b1 == b2` | Proves impossibility of cross-field receipt collisions (the exact P0-1 bug discovered in v1 receipts). |

Check locally with Lean 4:
```bash
lean formal/lean/ObvelProtocol.lean
```
*(Note: Lean 4 is not installed on the default GitHub Actions runner; `ObvelProtocol.lean` is checked whenever Lean 4 is present and can be added to a dedicated `lean-action` CI job.)*

### Layer B — Implementation-Level Verification (Rust / Kani / Exhaustive / Differential)

| Verification Artifact | Tool / Runner | Verified Property | Executed in CI? |
| :--- | :--- | :--- | :---: |
| [`crates/stealth-core/tests/exhaustive_invariants.rs`](../crates/stealth-core/tests/exhaustive_invariants.rs) | `cargo test` | **Exhaustive** check of all `65,536` branchless GF(256) multiplications, all `255` inverses, all `64,770` distinct Lagrange coordinate pairs, W5 network domain separation, and length-prefixed framing injectivity. | **Yes (every push)** |
| [`crates/stealth-core/src/kani_proofs.rs`](../crates/stealth-core/src/kani_proofs.rs) | `cargo kani` (`#[cfg(kani)]`) | Bounded model checking for panic-free `derive_w5_address_with_wallet_id` over arbitrary `([u8; 32], i8, u32, bool)`, symbolic GF(256) axioms, and bounded framing injectivity. | Optional (`cargo kani`) |
| [`crates/stealth-core/tests/security_and_crypto.rs`](../crates/stealth-core/tests/security_and_crypto.rs) | `proptest` (256+ cases) | Randomized end-to-end send -> scan -> sign -> strict verify; adversarial small-order, mixed-order, non-canonical scalar, zero scalar, tampered Shamir extra-share, and receipt forgery regression tests. | **Yes (every push)** |
| [`test-vectors/generate_and_verify.py`](../test-vectors/generate_and_verify.py) + [`verify-vectors.mjs`](../test-vectors/verify-vectors.mjs) | Pure Python + WASM + `@ton/ton` | Independent 3-way differential verification across 13 deterministic positive/negative vectors. | **Yes (every push)** |
| [`verify-ton/tvm-sandbox.mjs`](../verify-ton/tvm-sandbox.mjs) | `@ton/sandbox` (real TVM) | Real TVM execution of W5 external, gasless internal, and 0-TON undeployed deploy+spend (`exitCode = 0`). | **Yes (every push)** |

### Layer C — Unproven Cryptographic & Platform Assumptions (Explicit TCB)
Formal proofs in Layers A and B **do NOT prove** and explicitly assume:
1. Hardness of **ECDLP** and **CDH** in the prime-order subgroup $`E[L]`$ of Twisted Edwards Curve25519.
2. **SHA-512** and **SHA-256** behaving as collision-resistant random oracles (ROM) for tweak derivation, view-tag uniformity, and Ed25519 challenge hashing.
3. Soundness of `curve25519-dalek` and `ed25519-dalek` constant-time field/scalar arithmetic (audited upstream, formally verified separately via `dalek-lite`/hax efforts).
4. Entropy quality of OS / Web Crypto `getrandom` CSPRNG.
5. Correctness of TON's audited `WalletContractV5R1` FunC bytecode and TVM `CHKSIGNU` implementation.

---

## 2. What Is Deliberately NOT Formally Verified (And Why)

- **Full `curve25519-dalek` / `sha2` internals via `hax`:** Duplicating multi-person-year upstream formal verification of `curve25519-dalek` is economically unjustified for a protocol layer; instead, we treat `curve25519-dalek` as our audited cryptographic kernel and verify the **protocol composition layer** on top via Lean 4 + differential testing against a zero-dependency Python Ed25519 implementation.
- **Browser JS/WASM runtime (V8/JavaScriptCore) & Telegram WebView:** Out of reach of formal verification; mitigated by defense-in-depth (`WasmStealthSession`, strict CSP, hardware `SecureStorage`, and standalone offline `stealth-cli`).
- **TONAPI HTTP Relayer & Indexers:** Untrusted network intermediaries; mitigated by zero-custody design and client-side pre-sign TEP-74 message verification (`verifyRelayerMessagesBeforeSign`).
