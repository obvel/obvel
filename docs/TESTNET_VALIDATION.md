# Real TON Infrastructure & Testnet Validation Report

This report documents **executed live TON Testnet transactions** (verifiable independently on Tonviewer Testnet), **live TONAPI/Toncenter infrastructure probes**, and **local TVM sandbox verification** (`@ton/sandbox`).

Zero real Mainnet funds were spent; no contracts were deployed to Mainnet.

---

## 1. Executed Live TON Testnet 7-Step Two-Client Lifecycle

**Runner:** [`scripts/testnet-full-lifecycle.mjs`](../scripts/testnet-full-lifecycle.mjs)
**Captured Proof Artifact:** [`scripts/testnet-lifecycle-proof.json`](../scripts/testnet-lifecycle-proof.json)
**Deployed Tact `StealthAnnouncementRegistry` (Testnet):** [`kQBY5v2gLeGMWaE2vx7XQpXLrP9HRfsjNmnP6sfrBIrmIm4q`](https://testnet.tonviewer.com/kQBY5v2gLeGMWaE2vx7XQpXLrP9HRfsjNmnP6sfrBIrmIm4q) (`0:58e6fda02de18c59a136bf1ed74295cbacff4745fb233669cfeac7eb048ae622`)

| Step | Action Performed Live on TON Testnet | Public Transaction Hash / Explorer Link | Verified On-Chain State |
| :---: | :--- | :--- | :--- |
| **0** | Deploy compiled Tact `StealthAnnouncementRegistry` (`390 B` BoC) | [`7a7aa934...8ac11fb`](https://testnet.tonviewer.com/transaction/7a7aa93403655fa74677fab9dd3a2b47928efc3f2fa8194189d720e718ac11fb) | `status = active`, `balance = 10,000,000 nano` (exact `0.01 TON` reserve — **0 trapped user TVL**), `getTotalAnnouncements() = 2` |
| **1** | Client A (Recipient) generates Stealth Keypair + `st:ton:M8JwKK...` + 2-of-3 Shamir shares | Off-chain in Rust/WASM | — |
| **2–3a** | Client B (Sender) derives one-time Testnet W5 `0QBG8_3nkmMvcwCKzl6_SR5P2dA7GIaHHyYSIZNVfwyl9gtu` and sends `0.15 TON` | [`a8f9b50d...b6878823`](https://testnet.tonviewer.com/transaction/a8f9b50d180a0824e27bc6d76da07f0d8a368e4a8ecd40d23b9a7229b6878823) | Received `0.1500 TON` (`uninit` stealth W5) |
| **3b** | Client B publishes `AnnounceStealth` (`0x53544541`) to live Testnet Registry | [`134ed025...1e01021fd`](https://testnet.tonviewer.com/transaction/134ed025c875ef2500feba423aff1261269b946af363f4188b791d41e01021fd) | Emitted `StealthAnnouncementEvent` (`0x53544542`) `ext_out_msg`; excess TON refunded |
| **4–5** | Client A queries live Testnet Registry `ext_out_msgs` watch-only (`view_scalar` only) | Discovered `0QBG8_3nkmMvcwCKzl6_SR5P2dA7GIaHHyYSIZNVfwyl9gtu` across live registry events | Live balance verified: `0.1500 TON` |
| **6** | **Complete Client Reset:** Client A wipes memory, restores keys from 2-of-3 Shamir (`Share 1 + Share 3`), re-scans live Testnet Registry | Re-discovered exact stealth wallet `0QBG8_3nkmMvcwCKzl6_SR5P2dA7GIaHHyYSIZNVfwyl9gtu` | Exact key & tweak match |
| **7** | Client A signs `WalletContractV5R1` deploy+sweep in Rust/WASM (unclamped raw-scalar Ed25519 -> live TVM `CHKSIGNU`) & broadcasts | [`774ee415...0078a8ae`](https://testnet.tonviewer.com/transaction/774ee4150f8a1cc57512514c91d7e834dcabac45899afcb922db456e0078a8ae) | `status = active`, `balance = 0 nano` (deployed & swept live on TON Testnet) |

### Reproduce Independently
```bash
# Fund any temporary Testnet W5 sender with >= 0.50 Testnet TON (via @testgiver_ton_bot)
node scripts/testnet-full-lifecycle.mjs
```

---

## 2. Live TON Network Infrastructure & Gasless Relayer Findings (`scripts/testnet-probe.mjs`)

Raw captured output: [`scripts/testnet-probe-results.json`](../scripts/testnet-probe-results.json).

| Check | Endpoint | Observed Live Result | Engineering Significance |
| :--- | :--- | :--- | :--- |
| **Testnet W5 Address Parsing (TONAPI & Toncenter)** | `testnet.tonapi.io/v2/accounts/...` & `testnet.toncenter.com` | Both `HTTP 200`, exact raw hash `0:0abc413f...8714` | Live validators/indexers agree bit-exact on Obvel W5 derivation. |
| **Live Gasless Config (Mainnet)** | `GET tonapi.io/v2/gasless/config` | `HTTP 200`, `13` gas jettons incl. Mainnet USDT (`0:b113a994...`), relay `0:7ae5056c...` | Mainnet W5 gasless USDT relay is live. |
| **Live Gasless Config & Estimate (Testnet)** | `GET/POST testnet.tonapi.io/v2/gasless/*` | Config returns **Mainnet** jettons (`testnetHasTestnetUsdt = false`); `estimate` returns **`HTTP 500`** (`dial tcp: address 127.0.0.1: missing port in address`) | **Upstream Testnet Limitation:** TONAPI's hosted gasless relayer is unconfigured/offline on Testnet. Gasless USDT settlement could therefore **not** be executed via TONAPI on Testnet (verified on real TVM via local relayer in `verify-ton/tvm-sandbox.mjs` Test C instead). |
| **Live Gasless Estimate (Mainnet, Undeployed Stealth W5)** | `POST tonapi.io/v2/gasless/estimate/{USDT_MAINNET}` | `HTTP 400` (`failed to resolve jetton master for jetton wallet ...`) | Proved TONAPI Mainnet accepts Obvel stealth W5 pubkeys + `storeMessageRelaxed(TEP-74)` wire format, and requires the recipient's Jetton Wallet contract to already exist on-chain (auto-deployed upon receiving USDT), while W5 itself can remain `uninit` (`0 TON`). |
| **Live Testnet Validator Emulation (`0 TON`)** | `POST testnet.tonapi.io/v2/traces/emulate` | `HTTP 406` (`Error -701: inbound external message rejected before smart-contract execution`) | Confirms TON consensus rule: `0 TON` accounts reject external messages before `CHKSIGNU`; deploying with `0 TON` requires a gasless internal message (`w5_internal_signed_request`). |

---

## 3. Local TVM Sandbox Coverage (`@ton/sandbox`)

- `node verify-ton/tvm-sandbox.mjs`: External W5 deploy+spend (Test A), gasless internal W5 via relayer (Test B), and `0 TON` undeployed stealth W5 gasless deploy+spend after 2-of-3 Shamir recovery (Test C) — all `TVM exitCode = 0`.
- `node contracts/test-registry.mjs`: Compiled Tact registry `384`-bit metadata pass, `440`-bit metadata clean `require` reject (no cell overflow `exitCode 8`), and excess TON refund (`<= 0.01 TON` reserve).
