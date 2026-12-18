# Security Model & Architecture

## Core Security Invariants

1. **Zero-TVL Protocol Architecture**
   Obvel never custodies user funds in a shared smart contract. Every stealth payment settles directly into a standard, audited TON `WalletContractV5R1` (canonical code hash `20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f`, depth `6`) controlled solely by the recipient's locally derived key. The on-chain `StealthAnnouncementRegistry` refunds all unused gas and holds 0 TON.

2. **Ed25519 Small-Subgroup & Identity Defense**
   Every compressed Ed25519 point (`spend`, `view`, `ephemeral`, `stealth`) is strictly validated in `crates/stealth-core/src/keys.rs`:
   - Canonical compressed encoding (`point.compress() == input`),
   - Non-small-order (`!point.is_small_order()`, rejecting the identity point per TVM Global v14),
   - Prime-order subgroup membership (`point.is_torsion_free()`), eliminating small-subgroup ECDH key-recovery vectors.

3. **Raw-Scalar RFC 8032 Signing (`CHKSIGNU` Compatible)**
   Because stealth key derivation computes $`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$, signing bypasses RFC 8032 SHA-512 seed clamping while deriving a deterministic, domain-separated nonce prefix (`TON-STEALTH-V1-NONCE`). Signatures are verified strictly by `ed25519-dalek::verify_strict`, `@ton/crypto::signVerify`, and TVM `CHKSIGNU` inside `@ton/sandbox` for both external and gasless internal W5 transfers.

4. **Client-Side Secret Isolation**
   - All private scalars live strictly on the user's device (Telegram `SecureStorage` on Bot API 9.0+ or browser local storage fallback).
   - Secret structs (`StealthKeyPair`, `StealthSigningKey`) implement `ZeroizeOnDrop`.
   - 2-of-3 Social Recovery uses information-theoretically secure Shamir's Secret Sharing over $GF(2^8)$ (AES polynomial `0x11b`) with an embedded 4-byte SHA-256 integrity checksum. Any single share reveals zero bits of key material.
   - Single-payment receipts (`obvel-rcpt:...`) are signed exclusively by the one-time stealth key for that single address; `spend_scalar` and `view_scalar` are never embedded.

5. **Full Self-Custody Escape Hatch**
   Users never depend on hosted UI availability. The standalone `stealth-cli` crate compiles natively from the exact same `stealth-core` source to recover and sign offline.

## Scope & Honest Limitations (Phase 1)
- Stealth addresses prevent **public observers and counterparties** from linking payments to a user's main wallet, and isolate incoming counterparty AML risk per address.
- Consolidating multiple stealth wallets into a single public exchange deposit address will link those wallets on-chain; users should spend/swap directly from stealth wallets (or wait for Phase 2 ZK Privacy Pools on TVM `BLS12-381`).
- This codebase has not yet undergone a formal third-party audit. Test thoroughly on Testnet before handling large Mainnet balances.

## Reporting Vulnerabilities
Please open a private security advisory in the repository or contact the maintainers directly before public disclosure.
