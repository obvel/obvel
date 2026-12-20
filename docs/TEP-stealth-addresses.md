- **TEP**: [0](https://github.com/ton-blockchain/TEPs/pull/0)
- **title**: Non-Custodial Ed25519 Stealth Addresses for Wallet V5R1
- **status**: Draft
- **type**: Contract Interface
- **authors**: [Obvel Contributors](https://github.com/obvel)
- **created**: 20.12.2026
- **replaces**: -
- **replaced by**: -

# Summary

This proposal defines a non-interactive, non-custodial stealth-address standard natively compatible with standard audited TON `WalletContractV5R1` (W5) accounts. A recipient publishes a single static `st:ton:` stealth meta-address. Each sender independently derives a fresh one-time W5 address and publishes a compact 38-byte inline announcement inside a TEP-74 `forward_payload` or native transfer body (Mode A), with an optional zero-TVL announcement registry contract (Mode B) for legacy wallets. Recipients scan announcements watch-only using a 1-byte view tag and spend received Jettons gaslessly via W5 `w5_internal_signed_request` (`0x73696e74`) using raw-scalar Ed25519 signatures verified by TVM `CHKSIGNU` with zero wallet contract changes and zero pooled TVL.

# Motivation

On TON, sharing a static wallet address (`UQ...` / `EQ...`) to receive a single invoice or payment exposes the recipient's total balance, historical inflows, and counterparty graph to every sender. This creates a practical barrier for freelancers paid in USDT or GRAM, Telegram merchants, and B2B payouts.

Existing workarounds carry structural trade-offs:

- **Custodial bots / centralized wallets:** require trusting an intermediary with custody and account-freeze risk.
- **Pooled smart-contract mixers:** accumulate shared TVL (creating high-value exploit targets) and lack selective auditability for legitimate accounting.

TON already possesses two building blocks that eliminate the historical UX trap of stealth addresses (needing native gas on every fresh one-time address):

1. **Standard `WalletContractV5R1` (W5)** with `w5_internal_signed_request` (`0x73696e74`), enabling gasless TEP-74 Jetton withdrawals from undeployed one-time accounts with `0 GRAM` pre-funded.
2. **TVM `CHKSIGNU`**, which verifies standard RFC 8032 Ed25519 signatures over arbitrary canonical scalars without requiring seed clamping.

Standardizing the key derivation, announcement wire format, and compact scanner record allows any TON wallet, payment link, or indexer to interoperate without custom wallet contracts or shared liquidity pools.

# Guide

1. **Setup (Recipient):** Generate a master stealth key pair consisting of a spend key pair `(s_spend, P_spend)` and a view key pair `(s_view, P_view)`. Share the public 93-character meta-address `st:ton:<base64url(P_spend || P_view)>`.
2. **Payment (Sender):**
   - Decode `(P_spend, P_view)` from the recipient's `st:ton:` meta-address.
   - Sample a fresh ephemeral scalar `r`, compute `R_eph = r * G`, shared secret `ss`, 1-byte `view_tag = ss[0]`, and scalar tweak `t`.
   - Derive the one-time public key `P_stealth = P_spend + t * G` and compute the standard `WalletContractV5R1` non-bounceable address (`UQ...` on mainnet, `0Q...` on testnet).
   - Send GRAM or TEP-74 Jettons to that one-time address, attaching the 38-byte Mode A `stealth_inline_payload` (`0x53544549`) in `forward_payload` (or emitting a Mode B `announce_stealth` message if the sender's wallet cannot attach binary payloads).
3. **Discovery (Recipient, Watch-Only):** Using only `(P_spend, P_view, s_view)` (which cannot spend funds), scan incoming announcements. Reject ~99.61% of non-matching records in one scalar multiplication via the 1-byte `view_tag`. For matches, confirm full curve membership and verify the derived W5 address hash.
4. **Spending (Recipient):** Compute the one-time canonical spending scalar `a_stealth = (s_spend + t) mod L` and sign standard W5 internal/external transfer cells using raw-scalar Ed25519 signing (§3). For Jettons on a `0 GRAM` stealth address, sign a W5 gasless `0x73696e74` transfer after strictly verifying the relayer's proposed messages.

# Specification

> The key words “MUST”, “MUST NOT”, “REQUIRED”, “SHALL”, “SHALL NOT”, “SHOULD”, “SHOULD NOT”, “RECOMMENDED”, “MAY”, and “OPTIONAL” in this document are to be interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt).

## 1. Cryptographic Parameters & Point Validation

- **Group:** Twisted Edwards Curve25519 (RFC 8032 / Ed25519) with base point `G` and prime subgroup order:
  ```text
  L = 2^252 + 27742317777372353535851937790883648493
  ```
- **Scalar encoding:** All scalars are 32-byte little-endian unsigned integers strictly in `[1, L - 1]`. Implementations MUST reject scalar `0` and any non-canonical scalar `>= L`.
- **Domain separators:** Exact case-sensitive ASCII byte strings with no trailing NUL byte:
  ```text
  DOMAIN_MASTER_SPEND = "TON-STEALTH-V1-MASTER-SPEND"   (27 bytes)
  DOMAIN_MASTER_VIEW  = "TON-STEALTH-V1-MASTER-VIEW"    (26 bytes)
  DOMAIN_ECDH         = "TON-STEALTH-V1-ECDH"           (19 bytes)
  DOMAIN_TWEAK        = "TON-STEALTH-V1-TWEAK"          (20 bytes)
  DOMAIN_NONCE        = "TON-STEALTH-V1-NONCE"          (20 bytes)
  ```
- **Point validation rules (MUST):** Every 32-byte compressed Ed25519 point `P` accepted as `P_spend`, `P_view`, `R_eph`, or `P_stealth` MUST satisfy:
  1. Canonical decompression (`compress(decompress(bytes)) == bytes`, rejecting `y >= 2^255 - 19` and non-canonical sign bits on `y = 0`).
  2. Non-small-order (`[8]P != O`), rejecting the identity point and all 8-torsion points (also required by TVM Global Version 14 `CHKSIGNU`).
  3. Prime-order subgroup membership (`[L]P == O`), eliminating small-subgroup key-recovery attacks on ECDH.

## 2. Master Keys & Meta-Address Wire Format

Given a 32-byte CSPRNG master seed `sigma`:

```text
s_spend = SHA-512(DOMAIN_MASTER_SPEND || sigma) mod L    (reject if 0)
s_view  = SHA-512(DOMAIN_MASTER_VIEW  || sigma) mod L    (reject if 0)
P_spend = s_spend * G
P_view  = s_view  * G
```

where `SHA-512(...) mod L` interprets the 64-byte digest as a 512-bit little-endian unsigned integer reduced modulo `L` (wide reduction).

The canonical text encoding of a `StealthMetaAddress` is:

```text
st:ton:<base64url_nopad(P_spend[32] || P_view[32])>
```

The decoded payload length MUST equal exactly 64 bytes (86 unpadded base64url characters after `st:ton:`). Decoders MUST validate both `P_spend` and `P_view` per §1.

## 3. Sender Derivation & Watch-Only Scanning

### 3.1. Sender Derivation

Given validated `(P_spend, P_view)` and `network` (`mainnet` or `testnet`):

1. Sample 64 uniform random bytes from a CSPRNG, wide-reduce mod `L` to `r` in `[1, L - 1]` (retry if `r == 0`), and compute `R_eph = r * G`.
2. Compute shared point `S = r * P_view`.
3. Compute the 64-byte shared secret binding all public keys (preventing key-substitution attacks):
   ```text
   ss       = SHA-512(DOMAIN_ECDH || S || R_eph || P_spend || P_view)
   view_tag = ss[0]
   t        = SHA-512(DOMAIN_TWEAK || ss) mod L     (retry from step 1 if t == 0)
   ```
   All points (`S`, `R_eph`, `P_spend`, `P_view`) are encoded as 32-byte canonical compressed Ed25519 points.
4. Compute `P_stealth = P_spend + t * G` and validate `P_stealth` per §1.
5. Derive the workchain-0 `WalletContractV5R1` address (§5) for `public_key = P_stealth`.
6. Send funds to the **non-bounceable** address (`UQ...` mainnet / `0Q...` testnet) and emit the announcement `(scheme_id = 1, view_tag, R_eph)`.

### 3.2. Watch-Only Recipient Scanning

Using only `(P_spend, P_view, s_view)` (watch-only safe):

1. Precompute `s_view_inv8 = (s_view * 8^(-1)) mod L`.
2. For each candidate announcement `(R_eph, view_tag, expected_addr_hash?)`:
   a. Decompress `R_eph`; skip if invalid.
   b. Compute cofactor-cleared point `C = [8]R_eph` (3 point doublings). If `C == O`, reject (`InvalidPointOrder`). Clearing the cofactor prevents leaking any bits of `s_view mod 8` on adversarial mixed-order points.
   c. Compute `S = s_view_inv8 * C` (identical to `s_view * R_eph` for all `R_eph` in the prime-order subgroup) and `ss` per §3.1.
   d. **View-tag fast-reject:** if `ss[0] != view_tag`, skip immediately.
   e. On view-tag match, enforce full §1 validation (`[L]R_eph == O` and canonical encoding) on `R_eph` before accepting.
   f. Compute `t`, `P_stealth = P_spend + t * G`, validate `P_stealth` per §1, derive the W5 address (§5), and verify `addr_hash == expected_addr_hash` when present.

## 4. Raw-Scalar Ed25519 Signing (TVM `CHKSIGNU` Compatible)

Because additive derivation `a_stealth = (s_spend + t) mod L` produces a uniform scalar modulo `L` without an RFC 8032 seed pre-image or bit-clamping, implementations MUST sign directly with the canonical scalar `a_stealth` using deterministic domain-separated nonces:

1. Validate `s_spend` and `t` strictly in `[1, L - 1]`. Compute `a_stealth = (s_spend + t) mod L` (abort if `0`) and `P_stealth = a_stealth * G`.
2. Compute deterministic 32-byte nonce prefix:
   ```text
   prefix = SHA-512(DOMAIN_NONCE || s_spend || t)[0..32]
   ```
3. For message `M` (for TON W5 transfers, the 32-byte signing cell hash):
   ```text
   r_sig = SHA-512(prefix || M) mod L
   R     = r_sig * G
   k     = SHA-512(R || P_stealth || M) mod L
   S     = (r_sig + k * a_stealth) mod L
   sig   = R[32] || S[32]
   ```

The 64-byte signature `sig` satisfies standard RFC 8032 strict verification (`S * G == R + k * P_stealth`, `0 <= S < L`) and passes TON TVM `CHKSIGNU` with zero contract modifications.

## 5. Deterministic `WalletContractV5R1` Address Derivation

Stealth accounts MUST use the canonical audited `WalletContractV5R1` contract:

- **Code Hash:** `20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f`
- **Code Depth:** `6`
- **Workchain:** `0`
- **Default `wallet_id`:** `0x7FFFFF11` (mainnet, `network_global_id = -239`) or `0x7FFFFFFD` (testnet, `network_global_id = -3`)
- **Initial `data` cell (322 bits, 0 references):**
  ```tlb
  wallet_v5r1_data$_
    is_signature_allowed:Bool   // 1
    seqno:uint32                // 0
    wallet_id:uint32            // 0x7FFFFF11 (mainnet) or 0x7FFFFFFD (testnet)
    public_key:bits256          // P_stealth
    extensions:(HashmapE 256 int1) // 0 (empty)
    = WalletV5R1Data;
  ```
- **`StateInit` cell (5 bits, 2 references `[code, data]`):** standard `StateInit` with `split_depth=0`, `special=0`, `code=1`, `data=1`, `library=0`. The account hash is the TVM Cell Representation Hash (SHA-256) of `StateInit`.

## 6. Announcement Transport Wire Formats

This specification defines `scheme_id = 1` (Ed25519 + `WalletContractV5R1`) across two complementary transports:

### 6.1. Mode A — Inline TEP-74 `forward_payload` / Transfer Body (RECOMMENDED)

Senders that can attach a binary payload embed a 38-byte (304-bit) header directly in TEP-74 `forward_payload` (surfaced inside `transfer_notification#7362d09c`) or in a native GRAM transfer body. The root cell has 304 bits (plus optional trailing UTF-8 memo bits) and 0 references. Because the transfer destination is already the stealth W5 account, `stealth_addr_hash` is omitted — requiring **0 extra transactions** and **0 single-contract shard contention**:

```tlb
stealth_inline_payload#53544549
  scheme_id:uint8              // 1 = Ed25519 + WalletContractV5R1
  view_tag:uint8               // ss[0]
  ephemeral_pubkey:bits256     // compressed Ed25519 point R_eph
  = ForwardPayload;            // 304 bits (38 bytes); trailing memo bits OPTIONAL
```

The 32-bit opcode `0x53544549` is ASCII `"STEI"` (Stealth Inline).

### 6.2. Mode B — Optional Zero-TVL Announcement Registry (Fallback)

For wallets or exchanges that cannot attach binary `forward_payload` cells to Jetton transfers, a stateless registry contract accepts `announce_stealth` (`0x53544541`, ASCII `"STEA"`) and emits an external-out log `stealth_announcement_event` (`0x53544542`, ASCII `"STEB"`):

```tlb
announce_stealth#53544541
  scheme_id:uint8
  view_tag:uint8
  ephemeral_pubkey:bits256
  stealth_addr_hash:bits256
  metadata:^Cell?              // OPTIONAL inline slice <= 384 bits, 0 refs
  = InternalMsgBody;

stealth_announcement_event#53544542
  scheme_id:uint8
  view_tag:uint8
  ephemeral_pubkey:bits256
  stealth_addr_hash:bits256
  timestamp:uint32
  metadata:Slice               // <= 384 bits, 0 refs (592 + 384 = 976 <= 1023 bits)
  = ExternalOutMsgBody;
```

Registry implementations MUST reject payloads whose `metadata` exceeds 384 bits or contains child references (preventing TVM Cell Overflow, exit code 8), MUST hold at most `0.01 TON` storage reserve (`0` Jettons), and MUST refund all excess value to the sender.

### 6.3. Compact Binary Scanner Stream (65 Bytes / Record)

Indexers serving historical announcements to mobile/WASM clients SHOULD expose packed contiguous 65-byte records:

```text
Offset  Size  Field
0       32    ephemeral_pubkey   (compressed Ed25519 point R_eph)
32       1    view_tag           (ss[0])
33      32    stealth_addr_hash  (workchain-0 W5 StateInit hash)
```

### 6.4. Selective-Disclosure Payment Receipt (`obvel-rcpt:`)

Version 2 receipts sign an unambiguous length-prefixed SHA-256 digest using raw-scalar Ed25519 (§4) under `a_stealth`:

```text
digest = SHA-256(
  "TON-STEALTH-V2-RECEIPT" || version:u8(2) ||
  lp(network) || lp(address) || stealth_pubkey[32] ||
  lp(amount)  || lp(note)    || issued_at:u64_be
)
```

where `lp(x) = (len(x) as u32_be) || x`. Verifiers MUST re-derive the W5 address from `stealth_pubkey` and verify the Ed25519 signature over `digest`.

### 6.5. Gasless Relayer Pre-Sign Verification (MUST)

When withdrawing Jettons from a `0 GRAM` stealth W5 address via an untrusted gasless relayer (`/v2/gasless/estimate`), clients MUST decode and validate every returned message before signing `w5_internal_signed_request` (`0x73696e74`):

1. All outgoing messages target ONLY the expected TEP-74 Jetton wallet with opcode `0x0f8a7ea5`.
2. Exactly one user transfer matches the intended `destination` and `net_amount`.
3. Relayer commission does not exceed the client's configured ceiling, attached TON per message is bounded, `forward_ton_amount` is bounded, and `valid_until` lies within a short freshness window.

## 7. Normative Test Vectors

Complete cross-language vectors (8 positive mainnet/testnet vectors + 5 adversarial negative vectors) are maintained in [`test-vectors/obvel-v1-vectors.json`](https://github.com/obvel/obvel/blob/main/test-vectors/obvel-v1-vectors.json) and verified across pure Python, Rust/WASM, and `@ton/ton` + `@ton/crypto`.

### Vector `obvel-v1-tv-02` (Mainnet) & `obvel-v1-tv-03` (Testnet)

```text
master_seed       = 4242424242424242424242424242424242424242424242424242424242424242
ephemeral_scalar  = 0700000000000000000000000000000000000000000000000000000000000000
message_hash      = abababababababababababababababababababababababababababababababab

spend_scalar      = d683c254608c60bea7294ea5b71d6e154984351b6b810e1d7aff9bbc26385d0d
view_scalar       = ffe7b29adfd6b0d28c9031c016e4804cacca747bc0e0499fa3fa6ff16830c207
spend_pubkey      = 7d9f6038753bca1a3a49d85fa6e121e3edfb9d24538f7e39f2aeb80c157ed4a8
view_pubkey       = 05e0bcec84db660f1e3cc52c6f5d54ea5f91ae8de0d2b7833e025ae69b916e6f
meta_address      = st:ton:fZ9gOHU7yho6SdhfpuEh4-37nSRTj3458q64DBV-1KgF4LzshNtmDx48xSxvXVTqX5GujeDSt4M-Alrmm5Fubw

ephemeral_pubkey  = b862409fb5c4c4123df2abf7462b88f041ad36dd6864ce872fd5472be363c5b1
shared_point      = 214a7b7897e3de0220659259e713fe2517f6cc9522d005c33ed629f79cb16870
view_tag          = 0xab (171)
tweak             = 9b3c0ba286cfb7e403d0de11a26966dab100c535d6ba87c34b38ee4ee537950d
stealth_pubkey    = 4dcd7cb2b40ebefa6dd07da52bd151fb356c40ac2bafa8d11c651c9c3ed982d3
stealth_scalar    = 84ecd799ccf8054bd55c35147b8df5dafa84fa50413c96e0c5378a0b0c70f20a

inline_payload    = 5354454901abb862409fb5c4c4123df2abf7462b88f041ad36dd6864ce872fd5472be363c5b1
signature         = c31fac8ae510a2c747afb7e546914b45f3eb62d3c199e157c1694a4de8ac759a2fed25eba729a450e66bb5c45c1c7dbb611847ac7e0f87c11c0c9440069cc805

w5_mainnet_raw    = 0:17209fe4a8b0fd1dc24c1c33bd4addb5712cf6102bcccce9ca7cc860de6b3446
w5_mainnet_uq     = UQAXIJ_kqLD9HcJMHDO9St21cSz2ECvMzOnKfMhg3ms0Ro78
w5_testnet_raw    = 0:0abc413f2150f15325c1ea0fafb1a9e6837e0573c636f747b096524df1ef8714
w5_testnet_0q     = 0QAKvEE_IVDxUyXB6g-vsanmg34Fc8Y290ewllJN8e-HFOP1
```

# Drawbacks

- **Passive-observer unlinkability only:** Stealth addresses break the on-chain link between a recipient's published identity and incoming payments, but they do not hide amounts, timing, or sender addresses. Consolidating multiple stealth outputs into a single static destination address links those outputs retroactively.
- **No direct 24-word mnemonic import for individual stealth accounts:** Because `a_stealth` is an un-clamped canonical scalar modulo `L`, existing TON wallet apps cannot import an individual stealth account via a standard 24-word mnemonic; spending requires a wallet supporting raw-scalar Ed25519 signing (or `@obvel/sdk`'s `createTonW5Signer`).
- **Scanning cost scales linearly with global announcements:** Even with 1-byte view tags (~3.8x speedup, ~14.4k announcements/s single-thread in WASM, ~43k/s across 4 Web Workers), historical recovery from scratch requires downloading compact 65-byte records (`~62 MB` per 1,000,000 announcements) or trusting a watch-only indexer.
- **RPC metadata correlation:** Querying balances of discovered stealth addresses directly from a single IP leaks address clustering to the RPC provider unless proxied, delayed, or batched.

# Rationale and alternatives

- **Why standard `WalletContractV5R1` instead of a custom stealth wallet contract:** Reusing audited W5 preserves immediate compatibility with TON Connect, existing explorers, and gasless Jetton relayers, while guaranteeing zero custom contract custody risk.
- **Why Mode A inline `forward_payload` as primary transport:** On TON's sharded architecture, forcing every global payment through a single Mode B announcement contract creates an avoidable shard hotspot and doubles transaction count. Mode A piggybacks 38 bytes directly on the TEP-74 `forward_payload` already transmitted in every Jetton transfer, reserving Mode B strictly as a fallback for legacy senders.
- **Why cofactor-cleared scanning (`[8]R_eph` with `s_view * 8^(-1) mod L`):** Checking full `[L]R_eph == O` on every candidate announcement would double scanning cost. Multiplying by 8 (3 point doublings) annihilates any 8-torsion component before scalar multiplication (zero bits of `s_view mod 8` leaked), while full prime-order validation is enforced on the ~0.39% of records that match the view tag.
- **Why Tolk 1.5 for Mode B reference registry:** Compiled Tolk 1.5 produces a `215 B` BoC (`-46.3%` vs Tact `400 B`) and `5,802` compute gas (`-17.9%` vs Tact `7,069`), bringing Mode B fallback cost down to `0.00097 TON`.

# Prior art

- **Ethereum ERC-5564 / ERC-6538:** Established stealth meta-addresses, 1-byte view tags, and zero-TVL announcement registries on EVM. This TEP adapts the model from secp256k1 to cofactor-8 Ed25519, replaces single-contract announcements with Mode A inline TEP-74 payloads where possible, and leverages TON W5 gasless transfers to eliminate the stealth-gas funding problem.
- **Monero Stealth Addresses:** Pioneered additive Ed25519 stealth derivation (`Hs(rA)G + B`) and 1-byte view tags in production. This TEP omits RingCT/MLSAG to preserve native TON account-model compatibility and selective-disclosure auditability.
- **Bitcoin BIP-352 (Silent Payments):** Eliminates separate announcements on UTXO chains by deriving ECDH secrets from sender input keys. TON's account-based model and separate Jetton wallet contracts do not expose sender input keys on the recipient's Jetton wallet, making a compact 38-byte `R_eph` header necessary.
- **Reference Implementation & Formal Verification:** [obvel/obvel](https://github.com/obvel/obvel) (`crates/stealth-core`, `contracts/registry.tolk`, npm [`@obvel/sdk`](https://www.npmjs.com/package/@obvel/sdk)), with 6 Lean 4 algebraic proofs (`0 sorry`), 5 Kani model-checking harnesses, and live TON Testnet E2E transactions documented in [`docs/EVIDENCE.md`](https://github.com/obvel/obvel/blob/main/docs/EVIDENCE.md).

# Unresolved questions

1. **TON DNS (`.ton`) record key:** Should a standard DNS record key (e.g., `sha256("stealth_meta_address")`) be standardized alongside this TEP or in a companion DNS TEP so wallets can resolve `alice.ton` directly to `st:ton:...`?
2. **`ton://` transfer URI extension:** Should `ton://transfer/<meta>` or a query parameter (`?stealth=<meta>`) be standardized so QR codes can invoke Mode A derivation natively inside Tonkeeper and MyTonWallet?
3. **Subwallet ID scope:** Should `scheme_id = 1` restrict derivation strictly to the default W5 `wallet_id` (`0x7FFFFF11` / `0x7FFFFFFD`), or allow optional subwallet IDs inside an extended meta-address version?

# Future possibilities

- **TON DNS stealth resolution:** Native resolution of `.ton` domains to `st:ton:` meta-addresses without centralized handle directories.
- **Gasless relayer standardization:** A standardized stealth-aware gasless relayer protocol with blind or batched fee settlement to reduce relayer-side metadata visibility.
- **Post-quantum scheme agility (`scheme_id >= 2`):** Combining the `scheme_id` versioning field with post-quantum reserve commitments (as introduced in TEP-911) once post-quantum signature verification opcodes are available in TVM.
- **Unlinkable consolidation (`scheme_id >= 2`):** Optional privacy-preserving consolidation using TVM BLS12-381 primitives while keeping `scheme_id = 1` wallets permanently spendable.
