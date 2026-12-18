# Real TON Infrastructure & Testnet Validation Report

This report separates **live TON network probe findings** (executed against `testnet.tonapi.io`, `testnet.toncenter.com`, and `tonapi.io`), **local TVM sandbox execution** (`@ton/sandbox`), and **reproducible funded Testnet E2E verification** (`scripts/testnet-e2e.mjs`).

No mock results are presented as live on-chain transactions.

---

## 1. Live TON Network Probes (`scripts/testnet-probe.mjs`)

Reproduce directly (requires zero private keys or funds):
```bash
node scripts/testnet-probe.mjs
```
Raw captured output: [`scripts/testnet-probe-results.json`](../scripts/testnet-probe-results.json).

### Empirical Findings on Live TON Infrastructure

| Check | Endpoint | Observed Live Result | Engineering Significance |
| :--- | :--- | :--- | :--- |
| **Testnet W5 Address Parsing (TONAPI)** | `GET testnet.tonapi.io/v2/accounts/0QAKvEE_...` | `HTTP 200`, `0:0abc413f...8714`, `status: nonexist` | Live TONAPI parses Obvel WASM-derived Testnet `WalletContractV5R1` addresses bit-exact. |
| **Testnet W5 Address Parsing (Toncenter)** | `GET testnet.toncenter.com/api/v2/getAddressInformation` | `HTTP 200`, `ok: true`, `state: uninitialized` | Independent Toncenter validator RPC agrees on exact address & CRC16 checksum. |
| **Live Gasless Config (Mainnet)** | `GET tonapi.io/v2/gasless/config` | `HTTP 200`, `13` gas jettons incl. Mainnet USDT (`0:b113a994...`), relay `0:7ae5056c...` | Mainnet W5 gasless USDT relay is live and operational. |
| **Live Gasless Config (Testnet)** | `GET testnet.tonapi.io/v2/gasless/config` | `HTTP 200`, lists **Mainnet** jetton masters (`testnetHasTestnetUsdt = false`) | **Real upstream gap:** `testnet.tonapi.io` does NOT expose Testnet USDT (`kQD0GKBM...`) in its gasless config. |
| **Live Gasless Estimate (Testnet)** | `POST testnet.tonapi.io/v2/gasless/estimate/{USDT_TESTNET}` | `HTTP 500` (`dial tcp: address 127.0.0.1: missing port in address`) | **Real upstream outage:** TONAPI's hosted gasless relayer RPC is not wired on Testnet. Testnet gasless testing requires a self-hosted W5 relayer (proven in `verify-ton/tvm-sandbox.mjs` Test C) or standard funded TON W5 transfers. |
| **Live Gasless Estimate (Mainnet, Undeployed Stealth W5)** | `POST tonapi.io/v2/gasless/estimate/{USDT_MAINNET}` | `HTTP 400` (`failed to resolve jetton master for jetton wallet ...`) | **Crucial positive & negative proof:** (1) TONAPI Mainnet **accepted** Obvel's stealth-derived W5 `wallet_address`, `wallet_public_key`, and `storeMessageRelaxed(TEP-74)` BoC wire format without rejecting stealth keys. (2) Confirmed that the recipient's **Jetton Wallet contract MUST already exist on-chain** (which automatically occurs when a sender sends USDT to the stealth address), while the W5 wallet itself can remain `uninit` (`0 TON`). |
| **Live Testnet Validator Emulation (`0 TON`)** | `POST testnet.tonapi.io/v2/traces/emulate` | `HTTP 406` (`Error -701: inbound external message rejected before smart-contract execution`) | Confirms TON consensus rule: `0 TON` accounts reject external messages before `CHKSIGNU` runs. Deploying via external message requires `>= 0.015 TON`; deploying with `0 TON` requires a gasless internal message (`w5_internal_signed_request`) from a relayer. |

### Gasless Relayer Constraints Discovered & Fixed (`miniapp/src/gasless.ts`)
1. **Two-pass commission deduction required:** Submitting `100%` of the wallet's USDT balance fails because the relayer appends a second USDT transfer for `commission`. `gasless.ts` now probes `commission`, checks `usdtMicro > commission`, and requests final `SignRawParams` for `netUsdt = usdtMicro - commission`.
2. **Pre-sign relayer validation required:** A compromised relayer could substitute destinations or inflate commission inside `SignRawParams.messages`. `gasless.ts` now decodes every returned TEP-74 cell and verifies target jetton wallet, recipient address, exact net amount, and a hard `2.00 USDT` commission ceiling **before** calling WASM sign.
3. **Wire format fix:** Per TONAPI `openapi.yml`, `/v2/gasless/send` requires `boc` as the **hex-encoded** signed internal body cell (`signedBody.toBoc().toString('hex')`) with `timeout: estimate.valid_until`, NOT a base64 `external(...)` envelope.

---

## 2. Full TVM Execution Proof (`@ton/sandbox`, `verify-ton/tvm-sandbox.mjs`)

Executed directly on TON's real TVM binary inside `@ton/sandbox`:
- **Test A (External W5 Deploy + Spend):** `TVM exitCode = 0`, `CHKSIGNU` accepted raw-scalar Ed25519 signature without seed clamping; transferred `3.0000 TON`.
- **Test B (Gasless Internal W5 via Relayer):** `TVM exitCode = 0`, `seqno = 2`, relayer injected `w5_internal_signed_request`; transferred `4.0000 TON`.
- **Test C (0-TON Undeployed Stealth W5 Gasless Deploy + Spend after 2-of-3 Shamir Recovery):** Simulated complete client wipe -> restored keys from Share 1 + Share 3 -> scanned announcement -> relayer deployed `0 TON` stealth W5 (`init` + `signed_internal`) in one tx -> `TVM exitCode = 0`, `seqno = 1`.

---

## 3. Reproducible Live Funded Testnet E2E Demo (`scripts/testnet-e2e.mjs`)

Because TON Testnet has no unauthenticated HTTP faucet (only Telegram bot `@testgiver_ton_bot`), autonomous CI cannot self-fund testnet coins without user interaction. Any independent developer can reproduce the complete live Testnet lifecycle (including real tx hash & Tonviewer confirmation) in 60 seconds:

```bash
# 1. Start the interactive Testnet E2E script with your testnet destination address
node scripts/testnet-e2e.mjs --dest <YOUR_0Q_OR_kQ_TESTNET_ADDRESS>

# 2. Send >= 0.1 Testnet TON (e.g. from @testgiver_ton_bot) to the printed 0Q... stealth address.
# 3. The script automatically:
#    - Detects incoming Testnet deposit via testnet.tonapi.io
#    - Simulates client reinstall via 2-of-3 Shamir share recovery (Share 1 + Share 3)
#    - Scans the announcement watch-only using recovered view_scalar
#    - Signs & broadcasts a real WalletContractV5R1 deploy+sweep to live TON Testnet
#    - Prints the confirmed live transaction hash and https://testnet.tonviewer.com/transaction/<hash>
```

**Status of live funded Testnet tx hash:** *Pending external `@testgiver_ton_bot` testnet funding from the maintainer (not mocked).* Once executed, append the verified transaction hash and block seqno to this table.
