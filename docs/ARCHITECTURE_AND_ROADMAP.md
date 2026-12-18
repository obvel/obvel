# Announcement Infrastructure, Product Validation, Research Frontier & Production Roadmap

---

## 1. Announcement Infrastructure Scaling Analysis (Section 7)

### Current Design (`contracts/registry.tact`)
`StealthAnnouncementRegistry` is a stateless-accumulation zero-TVL contract emitting `StealthAnnouncementEvent` external-out messages (`schemeId: u8`, `viewTag: u8`, `ephemeralPubkey: u256`, `stealthAddrHash: u256`, `timestamp: u32`, `metadata <= 512 bits`) and refunding excess gas.

### Quantitative Scaling & Risk Analysis

| Dimension | Current Single-Contract Registry | Scaling Bottleneck / Risk | Recommended Evolution |
| :--- | :--- | :--- | :--- |
| **On-Chain Storage Growth** | Constant (`totalAnnouncements: uint64` only, **0 dict growth**). Rent is negligible (~`0.001 TON/year`). | None on contract state! All announcement history lives in block transaction logs (`ext_out_msg`), not contract storage. | Keep zero-dict contract design. |
| **Transaction Cost** | ~`0.01–0.015 TON` per `AnnounceStealth` message (~`$0.03–$0.05`). | Adds 1 extra internal message per stealth payment if sent separately from the Jetton transfer. | **Optimization:** Embed `33` bytes (`viewTag[1] || R_eph[32]`) directly in TEP-74 `forward_payload` with a standard opcode `0x53544541` when sender already calls Jetton transfer — eliminating the second message! Keep `StealthAnnouncementRegistry` as fallback for native TON and wallets that strip `forward_payload`. |
| **Throughput / Sharding** | Single TON account maxes out at ~`20–50 tx/s` (~`1.7M–4.3M` announcements/day). | A single hot registry contract becomes a shard contention bottleneck under mass adoption (>50 TPS) or spam attacks. | Shard registry across `N = 16` or `256` deterministic sub-registries keyed by `view_tag & 0x0F` (bonus: recipients only query shards, though care is needed not to leak `view_tag` subsets!). Better: shard by `R_eph[0] & 0x0F` (uniform random, zero privacy leakage!). |
| **Spam / DoS Economics** | Attacker pays ~`0.01 TON` (~`$0.03`) per fake announcement (`$30,000` to inject `1,000,000` spam announcements, adding `62 MB` compact bandwidth & `23 s` 4-worker scan time). | Cheap spam can inflate client scan latency if there is no minimum burn/fee or client-side spam filter. | (1) Require minimum attached fee/burn or prioritize announcements backed by an actual incoming transfer (`amount > dust`); (2) Serve announcements by block time range (`from_utime`) so new users never scan pre-account-creation history! |
| **Indexing & Trust Assumptions** | Clients rely on TONAPI / Toncenter / Obvel indexers to fetch `ext_out_msg` logs. | A malicious/incomplete indexer can **omit** announcements (censorship/DoS, NOT theft). | Run multiple independent public indexers + direct Liteserver fallback; Phase 2 **Verifiable Announcement Indexing** (Merkle Mountain Range root anchored on-chain or cross-checked across 2+ indexers). |

---

## 2. Product Validation & Ecosystem Positioning (Section 10)

### Target Segments on TON (Who Actually Needs Recipient Privacy?)

| Segment | Concrete Pain Point on Public TON | Why Obvel Fits Better Than Alternatives |
| :--- | :--- | :--- |
| **Freelancers & Contractors paid in TON/USDT** | Sending a static `UQ...` address lets every client see their total savings and all other clients' payments. | Zero custody (unlike `@wallet`), works with any sender wallet, gasless USDT spend on Mainnet, selective-disclosure `obvel-rcpt:` v2 receipts for accounting. |
| **Telegram Merchants & SaaS Bots** | Publishing a static checkout wallet exposes exact real-time revenue and customer list to competitors. | `@obvel/sdk` generates unique per-order stealth W5 addresses deterministically without running a hot-key server (server only needs public `st:ton:` meta-address!). |
| **Wallet Developers (Tonkeeper, MyTonWallet, Tonhub)** | Users ask for "private receive" / "hide balance" features, but wallets refuse to touch mixers or custodial relays due to regulatory & security liability. | Obvel is **0 TVL, non-custodial, uses standard audited `WalletContractV5R1`**, and integrates via `@obvel/sdk` in <30 lines without modifying L1 or smart contracts. |
| **Donation & Creator Platforms** | Public donation addresses reveal total donations and link personal spending to donor inflows. | Single static `st:ton:` meta-address in Telegram bio generates unlimited unlinkable one-time wallets. |

### Obstacles for Third-Party Wallet Integration (Honest Assessment)
1. **Mnemonic incompatibility:** Existing TON wallets derive keys via 24-word TON mnemonic -> SHA-512 clamped Ed25519. Obvel stealth spending keys are unclamped raw scalars, requiring a small raw-scalar Ed25519 signing path (handled by `@obvel/sdk`'s `createTonW5Signer`).
2. **Historical scanning UX:** Wallets must run background incremental announcement sync (Web Worker / native mobile background thread) and manage multi-wallet stealth balances seamlessly without confusing users into consolidating them all to one address.
3. **Standardization prerequisite:** Major wallets will not adopt a proprietary scheme; completing a reviewed **TON TEP** with deterministic test vectors is the primary unlock.

### Minimal Viable Commercial Model (Zero Token, Zero Custody, Zero Speculation)
- **Open-Source Protocol & SDK (MIT):** Free forever to maximize wallet/TEP adoption.
- **Commercial Infrastructure Services:**
  1. **Hosted High-Throughput Compact Announcement Indexer + Webhook API** for merchants/wallets (SaaS tiered pricing in USDT/fiat — zero custody of funds).
  2. **Enterprise Merchant Billing & Automated Selective-Disclosure Audit Pack** (accounting exports of `obvel-rcpt:` v2 proofs + multi-seat watch-only dashboards using only `s_view`).
  3. **Optional Managed Gasless Relayer SLA** with transparent per-tx flat fee (e.g., `$0.05–$0.10` USDT over network gas) for merchants who want guaranteed gasless stealth settlement.

---

## 3. Research Frontier Evaluation (Section 11)

| Direction | Practical Value | Novelty on TON | Existing Analogues | Complexity | Security Assumptions | Protocol Compat | Commercial Potential |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: | :---: |
| **Interoperable TON Stealth TEP + `@obvel/sdk`** | **Very High** | High (no finalized TON stealth TEP yet) | ERC-5564, BIP-352 | Low–Med | Ed25519 CDH/DLOG | **100% v1** | **High** (ecosystem standard) |
| **TEP-74 `forward_payload` Inline Announcements** | **High** (cuts tx cost in half) | High | Monero tx extra | Low | Same as v1 | **Backward-compat** | High (better UX) |
| **Verifiable Announcement Indexing (MMR + Light Client)** | **High** (eliminates indexer omission trust) | Med–High | Eth Light Clients, Zcash Warp Sync | Medium | TON Masterchain validator set | **100% v1** | Medium (indexer differentiation) |
| **Cryptographic Payment Receipts (`obvel-rcpt:` v2 + tx proof)** | **High** (merchant/tax/compliance UX) | Medium | Monero tx proofs | Low | Ed25519 + TON Merkle tx proof | **100% v1** | **High** (B2B accounting) |
| **Formally Verified WASM Core (Lean 4 + Kani CI)** | **Medium–High** (enterprise & wallet trust) | High for TON WASM | `curve25519-dalek` hax, HACL* | Medium | Lean/CBMC soundness | **100% v1** | Medium (audit credibility) |
| **Compliant ZK Privacy Pools (TVM `BLS12-381`)** | **High** (solves consolidation + amount privacy) | Very High on TON | Privacy Pools (Buterin et al.), Railgun | **Very High** | Groth16, ASP honesty, trusted setup | Phase 2 (`schemeId=2`) | High (long-term), **defer until v1 proven** |

---

## 4. Unresolved Risks & Concrete Roadmap to Production Readiness

### Explicitly Unresolved Risks
1. **No third-party cryptographic audit yet:** `stealth-core` has internal tests, Lean 4 algebraic proofs, and 3-way differential verification, but has NOT undergone an independent external audit.
2. **Testnet gasless infrastructure gap:** `testnet.tonapi.io/v2/gasless/estimate` is currently broken upstream (`HTTP 500`); live funded Testnet E2E tx hash still requires maintainer execution with `@testgiver_ton_bot` testnet TON.
3. **Mini App registry sync not yet wired:** `miniapp/` currently tracks locally generated invoices; full trustless discovery requires deploying `StealthAnnouncementRegistry` (or inline TEP-74 indexer) and wiring a Web Worker running `scan_announcements_compact`.
4. **RPC & Relayer Network Metadata (O4/O5):** Naive per-address balance polling leaks IP clustering to TONAPI; production Mini App must route balance queries independently/batched and warn users clearly against consolidating stealth wallets into one public exchange address.
5. **Reproducible WASM release hashes:** Release builds need a pinned Docker/Nix toolchain (`--remap-path-prefix`) so anyone can reproduce the exact SHA-256 of `stealth_wasm_bg.wasm`.

### Concrete Roadmap to Production

| Milestone | Scope | Exit Criteria |
| :--- | :--- | :--- |
| **M1: Live Testnet Proof & Registry Deployment** | Deploy `StealthAnnouncementRegistry` on TON Testnet; execute `scripts/testnet-e2e.mjs` with live `@testgiver_ton_bot` TON + Testnet Jetton; deploy compact binary indexer endpoint. | Verified Testnet tx hashes for receive, scan, recovery, and spend documented in `docs/TESTNET_VALIDATION.md`. |
| **M2: Non-Blocking Mini App Sync & Privacy UX** | Move `scan_announcements_compact` into a Web Worker with `last_utime` cursor checkpoints; wire Testnet registry sync; add explicit consolidation warning & session-key banner in browser mode. | Zero main-thread jank scanning `50k` announcements on mobile Safari/Android Telegram WebView. |
| **M3: TON Ecosystem TEP Review** | Publish `docs/TEP-stealth-addresses.md` + `test-vectors/obvel-v1-vectors.json` for feedback from TON Core, Tonkeeper, and MyTonWallet engineers; incorporate feedback (incl. TEP-74 `forward_payload` inline announcement opcode). | At least 1 external wallet/library implements and passes all 13 deterministic vectors. |
| **M4: External Security Audit & Mainnet v1.0** | Commission focused audit on `crates/stealth-core` (~750 LOC), `crates/stealth-wasm`, and `contracts/registry.tact`; ship reproducible Docker WASM builds + `@obvel/sdk` npm package. | Zero open P0/P1 audit findings; verified Mainnet release tag with reproducible `.wasm` checksums. |
