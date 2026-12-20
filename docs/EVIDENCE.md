# Verification & Evidence Sheet (`v0.1.0-alpha`)

Single-page summary of what Obvel has actually proven, executed, and measured — with direct links to reproducible code, CI proofs, and public TON Testnet transactions.

---

## 1. Claim Classification Matrix

| Claim | Classification | Evidence / Source |
| :--- | :--- | :--- |
| Ed25519 ECDH symmetry, key blinding equivalence, RFC 8032 raw-scalar signature algebra, and `v2` length-prefixed receipt injectivity | **Formally proven** (algebraic) | [`formal/lean/ObvelProtocol.lean`](../formal/lean/ObvelProtocol.lean) (`leanprover/lean4:v4.16.0`, 6 theorems, 0 `sorry`) |
| Production Rust GF(256) field axioms, Shamir 2-of-3 soundness, W5 cell packing (`<= 1023` bits), receipt framing injectivity, and Mode A inline payload bijection | **Formally proven** (bounded Rust CBMC) | [`crates/stealth-core/src/kani_proofs.rs`](../crates/stealth-core/src/kani_proofs.rs) (`kani-verifier 0.68.0`, 5/5 harnesses verified) |
| Cross-language determinism across 13 positive/negative vectors (Pure Python, Rust/WASM, `@ton/ton` + `@ton/crypto`) | **Experimentally verified** | [`test-vectors/obvel-v1-vectors.json`](../test-vectors/obvel-v1-vectors.json) (`npm run test:vectors`) |
| Mode A inline TEP-74 `forward_payload` (`0x53544549`) discovery + 0-TON gasless W5 deploy & Jetton spend on live TON Testnet | **Experimentally verified** (live Testnet) | [`scripts/testnet-jetton-proof.json`](../scripts/testnet-jetton-proof.json) (`99 tUSDT` + `1 tUSDT` relayer commission) |
| 7-step native TON lifecycle (Registry deploy -> pay -> announce -> wipe -> 2-of-3 Shamir recovery -> spend) on live TON Testnet | **Experimentally verified** (live Testnet) | [`scripts/testnet-lifecycle-proof.json`](../scripts/testnet-lifecycle-proof.json) |
| Pre-sign defense against 12 malicious gasless relayer exploits (attached TON drain, `response_destination` hijack, commission shift, `valid_until` replay, `stateInit` injection) | **Experimentally verified** | [`verify-ton/adversarial-security.mjs`](../verify-ton/adversarial-security.mjs) (12/12 passing) |
| Zero-TVL refund (`<= 0.01 TON` reserve) and `<= 384-bit / 0-ref` overflow guard on Tolk 1.5 and Tact Registry contracts | **Experimentally verified** (TVM sandbox) | [`contracts/test-registry.mjs`](../contracts/test-registry.mjs) |
| Recipient unlinkability against passive L1 observers (without consolidation) | **Assumed** (Ed25519 DDH/CDH + SHA-512 ROM) | Standard cryptographic assumptions |
| Consolidation / RPC burst / timing-amount linkability bounds | **Simulated** (empirical harness) | [`eval/privacy-eval.mjs`](../eval/privacy-eval.mjs) |

---

## 2. Live TON Testnet Transactions

### A. Mode A Inline TEP-74 `forward_payload` + 0-TON Gasless W5 Relayer

Executed via `node scripts/testnet-jetton-e2e.mjs --live` using [`examples/testnet-relayer/relayer.mjs`](../examples/testnet-relayer/relayer.mjs) and Tolk 1.5 TEP-74 TestJettonWallet (`398 B` BoC).

- **Stealth W5 address (pre-spend `status = uninit`, `balance = 1 nanoTON`):** `0QCxCvctnQomY1VebMYBc_WiwDS0Gd4neHnWVTUIVJ_zcpP7`
- **Mode A inline TEP-74 `transfer_notification` (`0x53544549`, 0 extra registry tx):** `d5d0fffef52ab30101ec664c511b3e3bd66e3185b53e6be4e60962549cce38cf`
- **Gasless W5 deploy + `CHKSIGNU` + TEP-74 spend (`99 tUSDT` net + `1 tUSDT` commission):** `e6a88e3a14dd23f0a7725d8c55528256a6425f56b3c5181e3496940f4093d201`

### B. Mode B Registry + 7-Step Native TON Lifecycle (Wipe & 2-of-3 Recovery)

Executed via `node scripts/testnet-full-lifecycle.mjs` ([`scripts/testnet-lifecycle-proof.json`](../scripts/testnet-lifecycle-proof.json)):

- **Live Testnet Registry (`balance = 0.01 TON` exact reserve):** `kQBY5v2gLeGMWaE2vx7XQpXLrP9HRfsjNmnP6sfrBIrmIm4q`
- **Deploy Registry:** `7a7aa93403655fa74677fab9dd3a2b47928efc3f2fa8194189d720e718ac11fb`
- **Fund Stealth W5 (`0.15 TON` to `0QBG8_3nkmMvcwCKzl6_SR5P2dA7GIaHHyYSIZNVfwyl9gtu`):** `a8f9b50d180a0824e27bc6d76da07f0d8a368e4a8ecd40d23b9a7229b6878823`
- **Publish Announcement (`0x53544541` -> `0x53544542`):** `134ed025c875ef2500feba423aff1261269b946af363f4188b791d41e01021fd`
- **Spend after full client wipe & 2-of-3 Shamir recovery (WASM raw-scalar Ed25519 -> TVM `CHKSIGNU`):** `774ee4150f8a1cc57512514c91d7e834dcabac45899afcb922db456e0078a8ae`

*(Note: `testnet.tonapi.io/v2/gasless/estimate` currently returns upstream `HTTP 500`; Mainnet `tonapi.io` gasless accepts Obvel's W5 pubkeys and TEP-74 format, and [`examples/testnet-relayer/relayer.mjs`](../examples/testnet-relayer/relayer.mjs) provides a working open-source Testnet relayer.)*

---

## 3. Benchmarks

### Announcement Registry: Tolk 1.5 vs Tact (`contracts/test-registry.mjs`)

| Compiler | BoC Size | Compute Gas | Steady-State Net Cost | Overflow & Zero-TVL Guards |
| :--- | :---: | :---: | :---: | :--- |
| **Tolk 1.5** (`registry.tolk`) | **`215 B`** (`-46.3%`) | **`5,802`** (`-17.9%`) | **`0.00097 TON`** | `<= 384 bits / 0 refs`, `0.01 TON` cap |
| Tact (`registry.tact`) | `400 B` | `7,069` | `0.00106 TON` | `<= 384 bits / 0 refs`, `0.01 TON` cap |

### WASM Compact Scanner Throughput (Apple Silicon / Node 24, `65 B/record`)

| Announcements | 1 Thread (`PreparedScanner`) | 4 Workers (`bench-workers.mjs`) | Compact Stream Size |
| :---: | :---: | :---: | :---: |
| `1,000` | `70 ms` | `26 ms` | `65 KB` |
| `10,000` | `695 ms` | `235 ms` | `650 KB` |
| `100,000` | `6.94 s` | `2.33 s` | `6.2 MB` |
| `1,000,000` | `69.4 s` (`14.4k/s`) | **`23.16 s`** (`43.2k/s`) | `62 MB` (`3.1x` smaller than JSON) |

Measured end-to-end 1-byte view-tag speedup: **`3.82x`** (vs scanning without view tags).

---

## 4. Privacy Evaluation Summary (`eval/privacy-eval.mjs`)

| Observer / Leakage Vector | Obvel Result | Notes |
| :--- | :--- | :--- |
| **O1: Passive L1 observer (no consolidation)** | Unlinkable under Ed25519 DDH | Fresh W5 address per payment; zero static address reuse |
| **O2: Post-sweep consolidation to 1 static address** | **100% linked** (`F1 = 1.0`) | Obvel warns before repeat withdrawal destinations |
| **O3: Timing + unique amount correlation** | **High risk** (`F1 = 0.80–1.0` on unique amounts) | Amounts are public on L1 (not confidential) |
| **O4: RPC operator on burst balance polling** | **100% clustered** if polled simultaneously | Mitigated via shuffled jittered polling + custom RPC proxy |
| **O5: Gasless relayer** | Sees `wallet_pubkey`, destination, IP | Does not see `st:ton:` identity or unspent stealth wallets |

### Protocol Comparison

| Protocol | Recipient Unlinkability | Sender Anonymity | Hidden Amounts | Zero Pooled TVL | Native TON W5 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Standard TON Wallet | No | No | No | Yes | Yes |
| **Obvel (v1)** | **Yes** | No | No | **Yes** | **Yes** |
| ERC-5564 (Ethereum) | Yes | No | No | Yes | No |
| Bitcoin Silent Payments | Yes | No | No | Yes | No |
| Monero / Zcash Shielded | Yes | Yes | Yes | N/A (L1) | No |
