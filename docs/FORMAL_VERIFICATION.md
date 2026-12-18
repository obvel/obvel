# Formal Verification Artifacts, Execution Outputs & Tool Boundaries

Every formal verification artifact in Obvel is **pinned, executed locally, and integrated into CI** (no unexecuted shadow files).

---

## 1. Pinned Toolchains & Executed Proof Outputs

| Tool | Pinned Version | Artifact | Scope | Actual Executed Result |
| :--- | :---: | :--- | :--- | :--- |
| **Lean 4** | `leanprover/lean4:v4.16.0` ([lean-toolchain](../formal/lean/lean-toolchain)) | [`formal/lean/ObvelProtocol.lean`](../formal/lean/ObvelProtocol.lean) | **Algebraic protocol correctness** over axiomatized $`E(\mathbb{F}_p) \cong E[L] \times E[8]`$ | **PASS** — `lean formal/lean/ObvelProtocol.lean` exits `0` with **0 errors, 0 warnings, 0 `sorry`s** (6 theorems). |
| **Kani Rust Verifier** | `kani-verifier 0.68.0` / `CBMC 6.11.0` | [`crates/stealth-core/src/kani_proofs.rs`](../crates/stealth-core/src/kani_proofs.rs) | **Implementation verification** directly calling **production Rust functions** in `stealth-core` | **PASS** — `cargo kani --package stealth-core`: **4 / 4 harnesses `VERIFICATION:- SUCCESSFUL`** in `38s`. |

### What Kani Directly Connects to Real Production Rust Code
Unlike disconnected mathematical models, all 4 Kani harnesses invoke actual production functions in `crates/stealth-core/src/`:
1. `verify_prod_gf256_field_laws` -> calls production `shamir::gf_mul` & `shamir::gf_inv` symbolically across all `u8` inputs (commutativity, distributivity, identity, zero, multiplicative inverse, zero arithmetic overflow).
2. `verify_prod_shamir_2of3_soundness` -> calls production `shamir::eval_poly` + `shamir::lagrange_eval` symbolically across all `(secret: u8, slope: u8)` and all 2-of-3 share pairs `x1, x2 in 1..=3`.
3. `verify_prod_w5_cell_packing_and_crc16` -> calls production `ton_w5::BitBuilder` (proving exact 322-bit ContractState <= 1023-bit TVM limit, panic-free) and `ton_w5::crc16_xmodem` across arbitrary symbolic 32-byte public keys.
4. `verify_prod_receipt_framing_injective` -> calls production `receipt::append_length_prefixed` proving bounded injectivity (preventing the P0-1 delimiter collision bug).

### Why Kani (CBMC) Over `hax` for Obvel `v0.1.0-alpha`
We evaluated `hax` (Rust -> F*/Coq/Lean extraction) vs Kani:
- `hax` is powerful when formally verifying low-level curve field limbs (e.g., `curve25519-dalek` upstream). However, `hax` requires a custom nightly `rustc` driver and manual proof obligations for `Vec`/slice/crypto traits; re-verifying `curve25519-dalek`'s field arithmetic inside Obvel would duplicate upstream verification work.
- **Kani** directly verifies our actual compiled Rust implementation (`shamir`, `ton_w5`, `receipt`) via CBMC bit-precise SAT solving with zero code duplication, while **Lean 4** verifies the algebraic group theorems (`ecdh_key_agreement`, `cofactor_cleared_scan_equivalence`, `cofactor_annihilates_torsion`, `stealth_pubkey_spending_key_equivalence`, `raw_scalar_ed25519_soundness`, `length_prefixed_pair_injective`) that sit above `curve25519-dalek`.

---

## 2. Explicit Distinction: Algebraic vs Implementation vs Cryptographic Security

1. **Algebraic Correctness (Lean 4 — Proven):** Assuming $E(\mathbb{F}_p) \cong E[L] \times E[8]$, Obvel's equations for ECDH, cofactor-cleared scanning, spending key derivation, and unclamped Ed25519 verification hold unconditionally.
2. **Implementation Safety & Functional Correctness (Kani + Exhaustive Tests + 3-Way Differential Tests — Verified):** `shamir`, `ton_w5` packing/CRC16, and `receipt` framing are verified on real Rust code via Kani + exhaustive Rust tests (`65,536` GF(256) pairs, `64,770` Lagrange pairs); full end-to-end Ed25519 + W5 byte output is cross-checked against a zero-dependency pure-Python implementation and `@ton/ton`.
3. **Cryptographic Security (ASSUMED — NOT Formally Proven Here):**
   - Hardness of DDH / CDH / ECDLP in Ed25519 subgroup $E[L]$.
   - SHA-512 / SHA-256 collision resistance and Random Oracle behavior.
   - Constant-time execution of `curve25519-dalek` / `ed25519-dalek` across compiler versions & WASM engines (CBMC verifies functional safety, NOT hardware/JIT timing side channels).
   - Quality of browser/OS `getrandom` entropy and soundness of TVM `CHKSIGNU` C++ bytecode.
