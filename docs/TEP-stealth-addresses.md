# TEP-Draft: Non-Custodial Ed25519 Stealth Addresses for TON Wallet V5R1

- **Status:** Draft v0.1
- **Target Contract:** Standard audited TON `WalletContractV5R1` (W5)
- **Curve:** Twisted Edwards Curve25519 (Ed25519, prime-order subgroup $L$)
- **Zero-TVL Invariant:** The on-chain Announcement Registry holds **0 TON / 0 Jettons**. All user funds reside directly in standard `WalletContractV5R1` accounts controlled solely by the recipient.

---

## 1. Motivation

On TON, sharing a static wallet address (`UQ...` / `EQ...`) exposes the recipient's entire balance, transaction history, and counterparties. Simultaneously, receiving transfers from unknown counterparties directly into a main wallet exposes users to AML/KYT contamination on custodial gateways.

This specification defines a **non-interactive, non-custodial Stealth Address protocol** natively compatible with:
1. Standard `WalletContractV5R1` (canonical code hash `20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f`, code depth `6`),
2. TVM `CHKSIGNU` Ed25519 verification (including Global Version 14 identity-key rejection),
3. **Gasless USDT / Jetton transfers** via `w5_internal_signed_request`, eliminating the historical UX flaw of stealth addresses (needing native gas on fresh one-time accounts).

---

## 2. The Ed25519 Clamping Trap & Raw-Scalar Solution

Standard RFC 8032 Ed25519 expands a 32-byte random seed via SHA-512 and applies bit-clamping to derive a scalar $a$. However, **additive key blinding** ($`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$) produces a uniform scalar modulo $L$ that is **not** bit-clamped and has no pre-image seed.

Crucially, RFC 8032 verification — and TON TVM's `CHKSIGNU` opcode — **never checks seed clamping**. It verifies only:

```math
S \cdot G = R + k \cdot A \qquad \text{where } k = \operatorname{SHA-512}(R \parallel A \parallel M) \bmod L, \quad S < L
```

Therefore, signing with the raw scalar $`a_{\text{stealth}}`$ directly:

1. Deterministic nonce prefix:

   ```math
   \text{prefix} = \operatorname{SHA-512}(\texttt{DOMAIN\_NONCE} \parallel s_{\text{spend}} \parallel t)[0..32]
   ```

2. Nonce scalar:

   ```math
   r_{\text{sig}} = \operatorname{SHA-512}(\text{prefix} \parallel M) \bmod L, \qquad R = r_{\text{sig}} \cdot G
   ```

3. Challenge & response:

   ```math
   k = \operatorname{SHA-512}(R \parallel P_{\text{stealth}} \parallel M) \bmod L, \qquad S = (r_{\text{sig}} + k \cdot a_{\text{stealth}}) \bmod L
   ```

produces a 64-byte signature $`(R \parallel S)`$ that passes **strict RFC 8032 verification**, `@ton/crypto` `signVerify`, and TVM `CHKSIGNU` with zero smart-contract modifications.

---

## 3. Cryptographic Specification

### 3.1 Domain Separators
- `DOMAIN_MASTER_SPEND = "TON-STEALTH-V1-MASTER-SPEND"`
- `DOMAIN_MASTER_VIEW  = "TON-STEALTH-V1-MASTER-VIEW"`
- `DOMAIN_ECDH         = "TON-STEALTH-V1-ECDH"`
- `DOMAIN_TWEAK        = "TON-STEALTH-V1-TWEAK"`
- `DOMAIN_NONCE        = "TON-STEALTH-V1-NONCE"`

### 3.2 Key Validation (Small-Subgroup & Identity Defense)
Every compressed 32-byte point $P$ (spend, view, ephemeral, or stealth) MUST satisfy:
1. Canonical Ed25519 decompression (`P.compress() == bytes`),
2. Non-small-order (`!P.is_small_order()`, rejecting the identity point as required by TVM Global v14),
3. Strictly torsion-free (`P.is_torsion_free()`, i.e. $`L \cdot P = \mathcal{O}`$), preventing small-subgroup key-recovery attacks on ECDH.

### 3.3 Stealth Meta-Address
Given a 32-byte master seed $\sigma$ (held solely in Telegram `SecureStorage` / hardware Keychain):

- Spend scalar: $`s_{\text{spend}} = \operatorname{SHA-512}(\texttt{DOMAIN\_MASTER\_SPEND} \parallel \sigma) \bmod L`$
- View scalar: $`s_{\text{view}} = \operatorname{SHA-512}(\texttt{DOMAIN\_MASTER\_VIEW} \parallel \sigma) \bmod L`$
- Public keys: $`P_{\text{spend}} = s_{\text{spend}} \cdot G`$, $`P_{\text{view}} = s_{\text{view}} \cdot G`$
- Encoded Meta-Address: `st:ton:` + `base64url_nopad(P_spend || P_view)` (64 bytes raw).

### 3.4 Sender Derivation
Given recipient meta-address $`(P_{\text{spend}}, P_{\text{view}})`$:
1. Validate $`P_{\text{spend}}, P_{\text{view}}`$ per §3.2.
2. Sample uniform non-zero scalar $`r \in [1, L-1]`$, compute $`R_{\text{eph}} = r \cdot G`$.
3. Compute shared point $`S = r \cdot P_{\text{view}}`$.
4. Compute domain-separated shared secret (binding all public keys):
   $`\text{ss} = \operatorname{SHA-512}(\texttt{DOMAIN\_ECDH} \parallel S \parallel R_{\text{eph}} \parallel P_{\text{spend}} \parallel P_{\text{view}})`$.

5. Extract 1-byte view tag: $`\text{view\_tag} = \text{ss}[0]`$.
6. Compute scalar tweak: $`t = \operatorname{SHA-512}(\texttt{DOMAIN\_TWEAK} \parallel \text{ss}) \bmod L`$ (abort/retry if $`t = 0`$).
7. Compute stealth public key: $`P_{\text{stealth}} = P_{\text{spend}} + t \cdot G`$ (validate per §3.2).
8. Derive TON `WalletContractV5R1` address with `public_key = P_stealth`, `is_signature_allowed = 1`, `seqno = 0`, `wallet_id = 0x7FFFFF11` (Mainnet) or `0x7FFFFFFD` (Testnet), `extensions_dict = empty`.
9. Send TON/USDT to the non-bounceable stealth address (`UQ...` / `0Q...`) and emit `(schemeId=1, viewTag, R_eph, stealthAddrHash)` to the Announcement Registry.

### 3.5 Watch-Only Recipient Scanning
Using **only** $`(P_{\text{spend}}, P_{\text{view}}, s_{\text{view}})`$ (cannot spend funds!):
1. Validate $`R_{\text{eph}}`$ per §3.2.
2. Compute $`S = s_{\text{view}} \cdot R_{\text{eph}}`$ and $`\text{ss}`$ as in §3.4.
3. **Fast-reject:** if $`\text{ss}[0] \neq \text{view\_tag}`$, skip (~99.6% rejection rate, ~256x speedup).
4. Compute $t$, $`P_{\text{stealth}} = P_{\text{spend}} + t \cdot G`$, derive `WalletContractV5R1` address, and verify `addr_hash == stealthAddrHash`.

### 3.6 Spending (Gasless via Wallet W5)
1. Recipient computes $`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$ inside WASM memory (zeroized on drop).
2. Builds a `WalletContractV5R1` `w5_internal_signed_request` containing:
   - Action 1: USDT/Jetton transfer to target recipient (or DEX swap),
   - Action 2: Gas reimbursement in USDT to TONAPI gas proxy / relayer (+ optional protocol fee).
3. Signs the 32-byte signing cell hash via §2 raw-scalar Ed25519 inside WASM and broadcasts via TONAPI `/v2/gasless/send`.

---

## 4. Phase 2 Extension Path (ZK Privacy Pools on TVM BLS12-381)

When pool liquidity and formal verification are ready, the same Stealth Meta-Address & WASM architecture extends cleanly to **Vitalik Buterin's Privacy Pools / Proof of Innocence**:
- Use TVM native **BLS12-381** pairing opcodes (`BLS_G1_*`, `BLS_G2_*`, `BLS_PAIRING`) for Groth16 verification (~128-byte proofs),
- Generate Groth16 proofs client-side in WASM (Arkworks / Circom + `export-ton-verifier`),
- Maintain an Association Set Provider (ASP) Merkle root excluding sanctioned/drainer deposits while preserving non-custodial ragequit back to original depositor.
