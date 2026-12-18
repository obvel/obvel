# Obvel Privacy Threat Model & Quantitative Evaluation

**Evaluation Harness:** [`eval/privacy-eval.mjs`](../eval/privacy-eval.mjs)
**Raw Data:** [`eval/privacy-eval-results.json`](../eval/privacy-eval-results.json)
**Simulation Scale:** `100` independent recipients × `20` stealth payments each = `2,000` real WASM-generated TON `WalletContractV5R1` stealth payments.

> **Scope Statement:** Obvel provides **non-custodial recipient unlinkability** against passive observers. It does **NOT** provide sender anonymity, amount confidentiality, or transaction graph breaking after consolidation. Obvel is **NOT** a mixer and is **NOT** designed to evade AML/KYC obligations or sanctions enforcement.

---

## 1. Quantitative Observer-Model Results

### Cryptographic Uniformity Baseline
- **Unique stealth addresses:** `2,000 / 2,000` (`0%` collision/reuse rate)
- **1-byte `view_tag` uniformity:** Pearson $\chi^2 = 231.81$ ($\text{df} = 255$, 95% uniform interval `[212, 301]`, **PASS** — indistinguishable from uniform random bytes).

### Measured Recipient Linkability Across 5 Adversary Models

| Observer Model | Adversary Capability | Measured Linkability | Verdict |
| :--- | :--- | :---: | :--- |
| **O1: Passive On-Chain (No Consolidation)** | Reads all announcements (`R_eph`, `view_tag`, `stealthAddrHash`) & incoming transfers; recipients spend independently. | **0.95%** pair-guess baseline (`anonymity set = 100`, `H = 6.64 bits`) | **Strong recipient unlinkability** |
| **O2: On-Chain Consolidation** | User sweeps `50%` or `100%` of stealth wallets to 1 static main/CEX address. | **49.6%** (at 50% sweep) / **100.0%** (at 100% sweep) | **Broken by consolidation** — spend directly from stealth wallets |
| **O3: Timing + Exact-Amount Correlation** | Matches incoming transfer to outgoing sweep of `amount - 0.15 USDT` within time window: | | |
| — *Immediate exact sweep (`<= 60s`)* | Unique invoice amounts swept immediately | **87.5%** uniquely linked (`avg candidates = 1.15`) | **High leakage** |
| — *Delayed exact sweep (`<= 24h`)* | Exact amount swept after up to 24h | **48.8%** uniquely linked (`avg candidates = 72`) | **Moderate leakage** (unique cents still link) |
| — *Delayed + split spend (`<= 24h`)* | Spent in partial chunks / round denominations | **0.0%** uniquely linked by exact-amount matching | **Mitigated** |
| **O4: RPC / TONAPI Polling Observer** | Observes `/v2/accounts/{addr}` requests from one client IP/session. | **100%** of polled stealth addresses clustered (vs **0%** with full-stream compact scan) | **Critical metadata leak** unless using full-stream local scan + proxied/independent balance lookups |
| **O5: Gasless Relayer Observer** | Operates `/v2/gasless/estimate` + `/v2/gasless/send`; sees `wallet_public_key`, destination, commission, IP, timing. | **100%** linkable across same-IP gasless spends; **0%** visibility into master `st:ton:` meta-address | **Network-layer linkability** unless routed via independent sessions/VPN/Tor or self-hosted relayer |

---

## 2. Leakage Taxonomy & Mitigations

| Leakage Class | Root Cause in TON / Obvel | Practical Mitigation |
| :--- | :--- | :--- |
| **Consolidation Graph** | Sweeping multiple stealth W5 wallets to one CEX or main wallet merges all prior stealth keys into one cluster. | Spend or swap directly from individual stealth wallets; never batch-sweep unrelated counterparties into one public address. |
| **Amount & Timing Correlation** | Public Jetton amounts + fast pass-through sweeps create 1-to-1 fingerprints (`87.5%` unique link rate in O3). | Use standard denominations where possible, avoid immediate full-balance pass-through, or spend incrementally. |
| **Wallet Deployment Metadata** | Every fresh stealth W5 deploys with identical canonical `WalletContractV5R1` `StateInit` (good: blends with millions of standard W5 wallets), but first-tx timing reveals activation. | Standard W5 bytecode gives maximum crowd blending on TON; gasless deploy+transfer avoids separate funding tx. |
| **Announcement Metadata** | On-chain `AnnounceStealth` links the sender's tx to `R_eph` and `stealthAddrHash`. | Expected under recipient-privacy threat model (sender already knows they paid the stealth address); never place plaintext user handles in `metadata`. |
| **Jetton Transfer Metadata** | TEP-74 transfer deploys the recipient's Jetton wallet and emits public amount/sender/receiver on-chain. | Inherent to public TEP-74 Jettons; full amount hiding requires shielded pools (Phase 2 research). |
| **RPC Provider Visibility** | Querying `/v2/accounts/{addr}` for `k` stealth addresses simultaneously links all `k` addresses to one IP (O4). | Download global compact announcement batches (`65 B/record`) without querying per-address; proxy or stagger balance checks for matched addresses. |
| **Telegram Identity Correlation** | Sharing `st:ton:` in a public Telegram bio ties the *meta-address* to `@username` (by design), while individual payments remain unlinkable to that bio. Telegram bot/Mini App backend servers can see `initData` (user ID) if a centralized backend is used. | Obvel Mini App has **zero backend** storing user keys or payment mappings; `initData` is never transmitted to an Obvel server. |
| **Address Reuse** | Reusing a derived `UQ...` address across two payers links both payers to the same stealth wallet. | SDK generates a fresh CSPRNG ephemeral scalar $r$ for every single payment. |

---

## 3. Privacy Comparison Matrix

| Property | Ordinary TON Wallet (W5) | **Obvel (Phase 1)** | Ethereum Stealth (ERC-5564) | Bitcoin Silent Payments (BIP-352) | Monero | Zcash (Orchard Shielded) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Recipient Unlinkability (Passive)** | No | **Yes** | Yes | Yes | Yes | Yes |
| **Sender Anonymity** | No | **No** | No | No | Yes (Ring/FCMP) | Yes (ZK) |
| **Amount Confidentiality** | No | **No** | No | No | Yes (RingCT) | Yes (ZK) |
| **Consolidation Protection** | N/A | **No** | No | No | Yes | Yes |
| **Zero Shared Pool / Zero TVL** | Yes | **Yes** | Yes | Yes | N/A (L1 native) | No (shielded pool) |
| **Gasless Stablecoin Spend** | Yes (W5) | **Yes (Mainnet W5)** | Requires ERC-4337 paymaster | N/A (BTC only) | N/A (XMR only) | N/A (ZEC only) |
| **Zero Extra On-Chain Announcement Tx** | N/A | No (optional registry) | No (ERC-5564 registry) | **Yes** (reuses input keys) | Yes (tx extra) | Yes (encrypted note) |
| **Selective Single-Payment Audit Receipt** | Manual | **Yes (`obvel-rcpt:` v2)** | Custom | Custom | Tx key / view key | Viewing key |
| **Works on TON Today (Zero L1 Fork)** | Yes | **Yes** | No (EVM) | No (Bitcoin) | No | No |
