# Obvel Privacy Science & Implemented-Client Evaluation

**Evaluation Harness:** [`eval/privacy-eval.mjs`](../eval/privacy-eval.mjs)
**Raw Data:** [`eval/privacy-eval-results.json`](../eval/privacy-eval-results.json)

> **Critical Epistemic Boundary:**
> 1. **Uniform `view_tag` values ($\chi^2 = 289.07$) and unique addresses are sanity checks ONLY — they do NOT prove recipient unlinkability.** Cryptographic unlinkability against a passive on-chain observer is an **assumption** reducing to DDH/CDH hardness in Ed25519 subgroup $E[L]$ and SHA-512 Random Oracle behavior.
> 2. **A protocol's privacy is bounded by its weakest implemented client layer.** Evaluating the *currently implemented* `miniapp/` client proves that network-layer RPC polling completely breaks unlinkability against the RPC operator (`F1 = 1.0`) unless mitigated.

---

## 1. Empirical Evaluation of the Implemented Client (Zero Hardcoded Metrics)

### Experiment 1 — Implemented Mini App RPC Burst-Polling Trace (`[EMPIRICAL CLIENT TRACE]`)
- **Target code:** `miniapp/src/App.tsx:325-338` (`refreshLiveBalances` issues `Promise.all(addrs.slice(0, 6).map(fetch))` to TONAPI `/v2/accounts/{addr}`).
- **Setup:** Replayed exact client polling behavior for `30` users × `6` stealth addresses (`180` logged requests) against an RPC clustering adversary grouping addresses requested from the same client IP within a `500 ms` burst window.
- **Observed Result:** **`Precision = 1.0000`, `Recall = 1.0000`, `F1 = 1.0000`**.
- **Conclusion:** In `v0.1.0-alpha`, **the RPC operator (TONAPI) can link 100% of stealth addresses polled by the reference Mini App.** True RPC-level unlinkability requires (a) scanning global compact announcement streams locally (`65 B/record`) without per-address queries, and (b) querying matched account balances independently over staggered/proxied connections or a user-controlled Liteserver.

### Experiment 2 — On-Chain Consolidation Adversary (`[SIMULATION]`)
- **Dataset:** `80` recipients × `15` WASM-generated stealth payments = `1,200` payments (`mulberry32` deterministic seed).
- **Adversary:** Common-destination pairwise clustering (links any two stealth wallets that forward funds to the same destination address).
- **Observed Pairwise Results:**

| Consolidation Rate | TP | FP | FN | Precision | Recall | F1 |
| :---: | ---: | ---: | ---: | :---: | :---: | :---: |
| `0%` (direct spend only) | `0` | `0` | `8,400` | `0.0000` | `0.0000` | `0.0000` |
| `25%` | `470` | `0` | `7,930` | `1.0000` | `0.0560` | `0.1060` |
| `50%` | `1,941` | `0` | `6,459` | `1.0000` | `0.2311` | `0.3754` |
| `100%` (all swept to 1 CEX/wallet) | `8,400` | `0` | `0` | **`1.0000`** | **`1.0000`** | **`1.0000`** |

*(Pairwise recall scales as $\approx p^2$ for independent sweep probability $p$; precision is `1.0` — zero false positives.)*

### Experiment 3 — Timing + Exact-Amount Pass-Through Adversary (`[SIMULATION]`)
- **Adversary:** Links an outgoing spend to a unique candidate receive within `[spendTime - maxDelay - 10s, spendTime]` matching `receiveAmount == spendAmount + 0.15 USDT (±0.02)`.
- **Observed Results (`1,200` payments; 50% common round denominations, 50% unique invoice cents):**

| Scenario | TP | FP | FN | Precision | Recall | F1 |
| :--- | ---: | ---: | ---: | :---: | :---: | :---: |
| Immediate exact pass-through (`<= 60s`) | `1,053` | `0` | `147` | `1.0000` | `0.8775` | **`0.9348`** |
| Delayed exact pass-through (`<= 24h`) | `606` | `0` | `594` | `1.0000` | `0.5050` | **`0.6711`** |
| Delayed + partial/split spend (`<= 24h`) | `0` | `0` | `1,200` | `0.0000` | `0.0000` | `0.0000` |

---

## 2. Explicit Separation: Theory vs Simulation vs Reality

| Property | Category | What Is Actually Known |
| :--- | :--- | :--- |
| Passive on-chain recipient unlinkability (no consolidation, no RPC leak) | **Theoretical Assumption** | Reduces to DDH/CDH in $E[L]$ + SHA-512 ROM. Not proven by simulations or chi-squared checks. |
| Reference Mini App RPC metadata leakage | **Empirically Observed Defect** | `F1 = 1.0` clustering by RPC operator under current `App.tsx` polling loop. |
| Gasless relayer IP & destination visibility | **Architectural Limitation** | Relayer always sees `wallet_public_key`, destination, commission, and client IP/session. |
| Sender anonymity / amount hiding | **Not Provided** | All TON & TEP-74 Jetton amounts and sender addresses remain 100% public on-chain. |

---

## 3. Privacy Comparison Matrix

| Property | Ordinary TON W5 | **Obvel (`v0.1.0-alpha`)** | Ethereum ERC-5564 | Bitcoin BIP-352 | Monero | Zcash (Orchard) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Recipient Unlinkability (Passive On-Chain)** | No | **Assumed (DDH)** | Assumed (DDH) | Assumed (DDH) | Yes | Yes |
| **Sender Anonymity** | No | **No** | No | No | Yes | Yes |
| **Amount Confidentiality** | No | **No** | No | No | Yes | Yes |
| **Consolidation Protection** | N/A | **No** | No | No | Yes | Yes |
| **Zero Shared Pool / Zero User TVL** | Yes | **Yes** (`<=0.01 TON` registry reserve) | Yes | Yes | N/A (L1) | No |
| **Gasless Stablecoin Spend** | Yes (Mainnet W5) | **Yes (Mainnet W5)** | Needs ERC-4337 | N/A | N/A | N/A |
| **Selective Single-Payment Audit Receipt** | Manual | **Yes (`obvel-rcpt:` v2)** | Custom | Custom | Tx key | Viewing key |
