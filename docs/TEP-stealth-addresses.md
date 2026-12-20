# TEP-Draft: Non-Custodial Ed25519 Stealth Addresses for TON Wallet V5R1

- **TEP Number:** Draft (unassigned — for technical review prior to submission to `ton-blockchain/TEPs`)
- **Status:** Draft v0.3
- **Target Contract:** Standard audited TON `WalletContractV5R1` (W5) — zero contract changes required
- **Curve:** Twisted Edwards Curve25519 (RFC 8032 / Ed25519, prime-order subgroup $`L`$)
- **Zero-TVL Invariant:** Mode A embeds a 38-byte inline announcement directly in TEP-74 `forward_payload` (0 extra tx, 0 shard bottleneck). The optional Mode B Announcement Registry holds at most `0.01 TON` storage rent reserve and `0 Jettons`. User funds reside exclusively in standard `WalletContractV5R1` accounts controlled solely by the recipient.
- **Reference Implementation & Test Vectors:** [crates/stealth-core](../crates/stealth-core), [contracts/registry.tolk](../contracts/registry.tolk), [test-vectors/obvel-v1-vectors.json](../test-vectors/obvel-v1-vectors.json)

---

## 1. Abstract & Motivation

On TON, sharing a static wallet address (`UQ...` / `EQ...`) exposes the recipient's total balance, payment history, and counterparties to every sender. Receiving transfers from arbitrary counterparties directly into a primary wallet also links unrelated commercial relationships on public block explorers.

Existing privacy approaches face structural drawbacks on TON:
- **Custodial bots / `@wallet`:** require trusting an intermediary with custody and freeze risk.
- **Pooled mixers:** create high-value smart-contract honeypots (shared TVL) and trigger broad compliance flags on downstream gateways.

This TEP specifies a **non-interactive, non-custodial Stealth Address standard** natively compatible with:
1. Standard `WalletContractV5R1` (canonical code hash `20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f`, code depth `6`),
2. TVM `CHKSIGNU` Ed25519 verification (including Global Version 14 identity-key rejection),
3. **Gasless Jetton transfers** via `WalletContractV5R1` `w5_internal_signed_request` (`0x73696e74`), removing the historical stealth-address UX trap of needing native TON gas on fresh one-time addresses.

---

## 2. Normative Terminology

The key words **"MUST"**, **"MUST NOT"**, **"REQUIRED"**, **"SHALL"**, **"SHALL NOT"**, **"SHOULD"**, **"SHOULD NOT"**, **"RECOMMENDED"**, **"MAY"**, and **"OPTIONAL"** in this document are to be interpreted as described in RFC 2119.

---

## 3. Relationship to Prior Standards

| Standard | Curve / Primitives | Relationship to This TEP |
| :--- | :--- | :--- |
| **ERC-5564 / ERC-6538** (Ethereum) | secp256k1 + 1-byte view tags + Announcement Registry | Directly inspires the zero-TVL announcement contract, 1-byte `viewTag`, and separation of spend/view keys. Adapted from secp256k1 to Ed25519 (cofactor 8) and TON `WalletContractV5R1`. |
| **Monero Stealth Addresses** | Ed25519 (`Hs(rA)G + B`) + 1-byte view tags | Proved additive Ed25519 stealth derivation and view tags in production; Obvel omits RingCT/MLSAG to preserve native TON W5 compatibility and zero-TVL auditability. |
| **Bitcoin Silent Payments (BIP-352)** | secp256k1 ECDH over transaction inputs | Eliminates separate announcements on UTXO chains by reusing input keys. TON's account-based model + Jetton wallet hops lack direct sender input pubkeys on the recipient Jetton wallet, making an explicit lightweight announcement (`R_eph`) necessary. |
| **RFC 8032 (Ed25519)** | SHA-512 + Twisted Edwards Curve25519 | Verification is 100% RFC 8032 compliant; signing uses raw canonical scalar $`a_{\text{stealth}} \in [1, L-1]`$ rather than SHA-512 seed expansion/clamping (§4). |

---

## 4. The Ed25519 Clamping Trap & Raw-Scalar Signing

Standard RFC 8032 Ed25519 expands a 32-byte seed via SHA-512 and applies bit-clamping to produce scalar $`a`$. Additive key blinding ($`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$) produces a uniform scalar modulo $`L`$ that is **not** bit-clamped and has no seed pre-image.

Crucially, RFC 8032 verification — and TON TVM's `CHKSIGNU` opcode — **never checks seed clamping**. It verifies only:

```math
S \cdot G = R + k \cdot A \qquad \text{where } k = \operatorname{SHA-512}(R \parallel A \parallel M) \bmod L, \quad 0 \le S < L
```

Implementations **MUST** sign with the raw canonical scalar $`a_{\text{stealth}}`$ using deterministic domain-separated nonce generation:

1. Validate $`s_{\text{spend}} \in [1, L-1]`$, $`t \in [1, L-1]`$ (strictly canonical little-endian 32-byte encoding; implementations **MUST** reject scalars $`\ge L`$ or $`0`$), and compute $`a_{\text{stealth}} = (s_{\text{spend}} + t) \bmod L`$ (abort if $`a_{\text{stealth}} = 0`$).
2. Deterministic nonce prefix: $`\text{prefix} = \operatorname{SHA-512}(\texttt{DOMAIN\_NONCE} \parallel s_{\text{spend}} \parallel t)[0..32]`$.
3. Nonce scalar and commitment: $`r_{\text{sig}} = \operatorname{SHA-512}(\text{prefix} \parallel M) \bmod L`$, $`R = r_{\text{sig}} \cdot G`$.
4. Challenge and response: $`k = \operatorname{SHA-512}(R \parallel P_{\text{stealth}} \parallel M) \bmod L`$, $`S = (r_{\text{sig}} + k \cdot a_{\text{stealth}}) \bmod L`$.

The resulting 64-byte signature $`(R \parallel S)`$ passes strict RFC 8032 verification (`ed25519-dalek::verify_strict`), `@ton/crypto::signVerify`, and TON TVM `CHKSIGNU` with zero smart-contract changes.

---

## 5. Cryptographic Specification

### 5.1 Parameters & Domain Separators
- Subgroup prime order: $`L = 2^{252} + 27742317777372353535851937790883648493`$.
- All scalars are encoded as 32-byte little-endian unsigned integers strictly in $`[1, L-1]`$.
- All domain separators are exact ASCII byte strings (no trailing null byte):
  - `DOMAIN_MASTER_SPEND = "TON-STEALTH-V1-MASTER-SPEND"` (27 bytes)
  - `DOMAIN_MASTER_VIEW  = "TON-STEALTH-V1-MASTER-VIEW"` (26 bytes)
  - `DOMAIN_ECDH         = "TON-STEALTH-V1-ECDH"` (19 bytes)
  - `DOMAIN_TWEAK        = "TON-STEALTH-V1-TWEAK"` (20 bytes)
  - `DOMAIN_NONCE        = "TON-STEALTH-V1-NONCE"` (20 bytes)

### 5.2 Public Key & Point Validation (MUST)
Every 32-byte compressed Ed25519 point $`P`$ accepted as `P_spend`, `P_view`, `R_eph`, or `P_stealth` **MUST** satisfy:
1. Canonical Ed25519 decompression (`P.compress() == bytes`, rejecting $`y \ge 2^{255}-19`$ and non-canonical zero sign bits),
2. Non-small-order ($`[8]P \neq \mathcal{O}`$, rejecting the identity point as required by TVM Global Version 14),
3. Strictly torsion-free ($`[L]P = \mathcal{O}`$), blocking small-subgroup key-recovery attacks on ECDH.

### 5.3 Master Keys & Stealth Meta-Address
Given a 32-byte CSPRNG master seed $`\sigma`$:
- Spend scalar: $`s_{\text{spend}} = \operatorname{SHA-512}(\texttt{DOMAIN\_MASTER\_SPEND} \parallel \sigma) \bmod L`$ (reject if $`0`$)
- View scalar: $`s_{\text{view}} = \operatorname{SHA-512}(\texttt{DOMAIN\_MASTER\_VIEW} \parallel \sigma) \bmod L`$ (reject if $`0`$)
- Public keys: $`P_{\text{spend}} = s_{\text{spend}} \cdot G`$, $`P_{\text{view}} = s_{\text{view}} \cdot G`$

**Wire Format (`StealthMetaAddress`):**
```text
st:ton:<base64url_nopad(P_spend[32] || P_view[32])>
```
Total decoded payload length **MUST** equal exactly 64 bytes (86 base64url characters without `=` padding).

### 5.4 Sender Derivation Algorithm
Given recipient `StealthMetaAddress` $`(P_{\text{spend}}, P_{\text{view}})`$ and `network` (`Mainnet` or `Testnet`):
1. Validate $`P_{\text{spend}}, P_{\text{view}}`$ per §5.2.
2. Sample uniform 64 random bytes from a CSPRNG, reduce wide mod $`L`$ to $`r \in [1, L-1]`$ (retry if $`r = 0`$), compute $`R_{\text{eph}} = r \cdot G`$.
3. Compute shared point $`S = r \cdot P_{\text{view}}`$.
4. Compute domain-separated 64-byte shared secret binding all public keys (preventing key-substitution attacks):
   $`\text{ss} = \operatorname{SHA-512}(\texttt{DOMAIN\_ECDH} \parallel S \parallel R_{\text{eph}} \parallel P_{\text{spend}} \parallel P_{\text{view}})`$.
5. Extract 1-byte view tag: $`\text{view\_tag} = \text{ss}[0]`$.
6. Compute scalar tweak: $`t = \operatorname{SHA-512}(\texttt{DOMAIN\_TWEAK} \parallel \text{ss}) \bmod L`$ (retry from step 2 if $`t = 0`$).
7. Compute stealth public key: $`P_{\text{stealth}} = P_{\text{spend}} + t \cdot G`$ and validate per §5.2.
8. Derive TON `WalletContractV5R1` address (§6) with `public_key = P_stealth`.
9. Transfer TON or Jettons to the **non-bounceable** stealth address (`UQ...` Mainnet / `0Q...` Testnet) and emit announcement `(schemeId=1, viewTag, R_eph, stealthAddrHash)`.

### 5.5 Watch-Only Recipient Scanning & Cofactor-Cleared Optimization
Using **only** $`(P_{\text{spend}}, P_{\text{view}}, s_{\text{view}})`$ (cannot spend funds):
1. Precompute $`s_{\text{view\_inv8}} = (s_{\text{view}} \cdot 8^{-1}) \bmod L`$.
2. For each announcement `(R_eph, view_tag, stealthAddrHash)`:
   a. Decompress $`R_{\text{eph}}`$; reject if decompression fails.
   b. Compute cofactor-cleared point $`C = [8]R_{\text{eph}}`$ (3 point doublings). If $`C = \mathcal{O}`$, reject (`InvalidPointOrder`). This annihilates any $`E[8]`$ torsion component in 3 doublings with **0 bits** of $`s_{\text{view}} \bmod 8`$ leakage.
   c. Compute $`S = s_{\text{view\_inv8}} \cdot C`$ (mathematically identical to $`s_{\text{view}} \cdot R_{\text{eph}}`$ for all $`R_{\text{eph}} \in E[L]`$) and compute $`\text{ss}`$ per §5.4.
   d. **Fast-reject:** if $`\text{ss}[0] \neq \text{view\_tag}`$, skip immediately (~99.61% rejected, ~3.8x measured end-to-end speedup).
   e. On view-tag match: enforce **full §5.2 validation** (canonical encoding + $`[L]R_{\text{eph}} = \mathcal{O}`$) on `R_eph`, rejecting mixed-order adversarial points.
   f. Compute $`t`$, $`P_{\text{stealth}} = P_{\text{spend}} + t \cdot G`$, validate per §5.2, derive W5 address, and verify `addr_hash == stealthAddrHash`.

---

## 6. WalletContractV5R1 Derivation & Wire Formats

### 6.1 Deterministic W5R1 Address Derivation
- **Canonical W5R1 Code Hash:** `20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f`
- **Canonical W5R1 Code Depth:** `6`
- **Workchain:** `0`
- **Default `wallet_id`:** `0x7FFFFF11` (Mainnet, `networkGlobalId = -239`) or `0x7FFFFFFD` (Testnet, `networkGlobalId = -3`)
- **Initial `data` cell (322 bits, 0 refs):**
  `is_signature_allowed:1 (=1) || seqno:32 (=0) || wallet_id:32 || public_key:256 (=P_stealth) || extensions_dict:1 (=0)`
- **`StateInit` cell (5 bits, 2 refs `[code, data]`):**
  `split_depth:1 (=0) || special:1 (=0) || code:1 (=1) || data:1 (=1) || library:1 (=0)`
- **Account Hash:** TVM Cell Representation Hash (SHA-256) of `StateInit`.

### 6.2 Announcement Transport Modes (Mode A Inline + Mode B Registry)

To avoid a single-contract hot-shard bottleneck on TON while preserving universal wallet compatibility, this TEP defines two canonical announcement transports sharing the exact same scheme identifier (`scheme_id = 1`):

#### Mode A — Inline TEP-74 `forward_payload` / TON Transfer Body (RECOMMENDED)

For TEP-74 Jetton transfers (`transfer_notification#7362d09c`) and native TON transfers where the sender's wallet can attach a binary payload, the sender embeds a **38-byte (304-bit)** inline header directly in `forward_payload` (or message body). Because the receiving transfer already targets the stealth W5 account, `stealth_addr_hash` is omitted — requiring **0 extra transactions** and **0 central registry shard contention**:

```tlb
stealth_inline_payload#53544549
    scheme_id:uint8          // 1 = Ed25519 + WalletContractV5R1
    view_tag:uint8           // ss[0]
    ephemeral_pubkey:uint256 // Compressed Ed25519 point R_eph
    = ForwardPayload;        // 304 bits (38 bytes); trailing memo bits OPTIONAL
```

#### Mode B — Optional Zero-TVL Announcement Registry (Fallback)

For senders paying from legacy wallets/exchanges that cannot attach binary `forward_payload` cells (or when batching via TON Connect), the sender emits an `AnnounceStealth` message to a stateless zero-TVL registry contract (reference implementations: [`contracts/registry.tolk`](../contracts/registry.tolk) `215 B` BoC / `5,802` gas, and [`contracts/registry.tact`](../contracts/registry.tact) `400 B` BoC):

```tlb
announce_stealth#53544541
    scheme_id:uint8
    view_tag:uint8
    ephemeral_pubkey:uint256
    stealth_addr_hash:uint256
    metadata:Slice           // <= 384 bits inline slice, 0 child refs (592 + 384 = 976 <= 1023 bits)
    = InternalMsgBody;

stealth_announcement_event#53544542
    scheme_id:uint8
    view_tag:uint8
    ephemeral_pubkey:uint256
    stealth_addr_hash:uint256
    timestamp:uint32
    metadata:Slice           // <= 384 bits, 0 refs
    = ExternalOutMsgBody;
```
`scheme_id = 1` identifies Obvel Ed25519 + `WalletContractV5R1`. Registry contracts **MUST** bound `metadata` to `<= 384 bits` and `0` refs (preventing TVM Cell Overflow `exitCode 8`) and reserve at most `0.01 TON` storage rent before refunding all excess value to `sender()`.

### 6.3 Compact Binary Scanner Wire Format (65 bytes/record)
Indexers serving historical announcements to WASM/mobile clients **SHOULD** expose packed binary streams of contiguous 65-byte records:
```text
Offset  Length  Field
0       32      ephemeral_pubkey (compressed Ed25519 point R_eph)
32      1       view_tag (ss[0])
33      32      stealth_addr_hash (workchain-0 W5 StateInit hash)
```
This reduces client network bandwidth by **3.1x** compared to JSON (`62 MB` vs `191 MB` per 1,000,000 announcements).

### 6.4 Selective-Disclosure Receipt Format (`obvel-rcpt:`)
Version 2 receipts sign an unambiguous length-prefixed SHA-256 digest:
```text
SHA-256("TON-STEALTH-V2-RECEIPT" || version:u8(2)
        || lp(network) || lp(address) || stealth_pubkey[32]
        || lp(amount) || lp(note) || issued_at:u64_be)
```
where `lp(x) = (x.len() as u32_be) || x`. Verifiers **MUST** re-derive the W5 address from `stealth_pubkey` and verify strict Ed25519 signature validity.

---

## 7. Deterministic Test Vectors

Normative cross-language test vectors (8 positive Mainnet/Testnet vectors + 5 adversarial negative vectors) are published in [`test-vectors/obvel-v1-vectors.json`](../test-vectors/obvel-v1-vectors.json) and independently verified across pure Python, Rust/WASM, and `@ton/ton` + `@ton/crypto`.

**Sample Vector (`obvel-v1-tv-02`, Mainnet):**
- `master_seed`: `4242...4242` (32 bytes)
- `ephemeral_scalar`: `0700...0000` (32 bytes LE)
- `message_hash`: `abab...abab` (32 bytes)
- `meta_address`: `st:ton:h3a4uX8_aJ2e4u3259xB8Q_89J2971c7466724...` (exact value in JSON)
- `w5_non_bounceable`: `UQAXIJ_kqLD9HcJMHDO9St21cSz2ECvMzOnKfMhg3ms0Ro78`

Run `python3 test-vectors/generate_and_verify.py` to independently reproduce and assert bit-exact equality on all 13 vectors.

---

## 8. Interoperability & Wallet Compatibility

- **Senders:** Any existing TON wallet (Tonkeeper, MyTonWallet, Tonhub, exchanges) can pay a derived stealth `UQ...` address with zero wallet upgrades once given the derived address by a payment link or SDK. Native `st:ton:` support requires only integrating `@obvel/sdk`'s `deriveStealthPayment()` + emitting `AnnounceStealth`.
- **Recipients:** Existing TON W5 wallets cannot import raw un-clamped scalars via BIP-39 / TON 24-word mnemonics (mnemonics expand through SHA-512 clamping). Spending requires either `@obvel/sdk`'s drop-in `createTonW5Signer(tweak)` or `stealth-cli`.
- **Gasless Relayers:** Compatible with Mainnet TONAPI `/v2/gasless/estimate` + `/v2/gasless/send` once the stealth wallet's Jetton wallet is deployed (automatic upon receiving Jettons). Clients **MUST** inspect and validate every message returned by the relayer before signing (verifying destination, net amount, and maximum commission ceiling).

---

## 9. Security Considerations & Privacy Limitations

1. **Key Custody & Browser Storage:** Implementations **MUST NOT** persist `s_spend` in plaintext `localStorage` in production. Use hardware-backed storage (Telegram `SecureStorage`, iOS Keychain, Android Keystore) or ephemeral WASM sessions (`WasmStealthSession`).
2. **Not a Mixer:** Obvel provides **recipient unlinkability against passive observers** only when stealth outputs are not consolidated into a single public address. Sweeping multiple stealth wallets to one static exchange deposit address links 100% of swept wallets.
3. **Metadata Leakage:** Direct per-address balance polling from a single IP leaks address clustering to RPC operators; clients SHOULD sync compact announcement ranges locally and proxy/delay balance checks and gasless relay calls.
4. **Backward Compatibility:** Uses standard `WalletContractV5R1` contracts (`scheme_id = 1`); future schemes (e.g., Phase 2 ZK Privacy Pools on TVM BLS12-381) will increment `scheme_id` without breaking v1 recovery.
