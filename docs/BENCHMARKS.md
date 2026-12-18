# Obvel WASM Security & Performance Benchmarks

All numbers below are **directly measured** on this repository via reproducible scripts ([`benchmarks/bench-wasm.mjs`](../benchmarks/bench-wasm.mjs) and [`benchmarks/bench-workers.mjs`](../benchmarks/bench-workers.mjs)). No theoretical extrapolations are presented as measured throughput.

**Measurement Environment:**
- Host: Apple M5 (`darwin/arm64`), Node `v24.21.0` (V8 WASM engine)
- Compiler: `rustc 1.98.0-nightly` + `wasm-pack 0.15.0` + `wasm-opt -Oz --enable-bulk-memory --enable-nontrapping-float-to-int`
- Raw artifacts: [`benchmarks/results-baseline.json`](../benchmarks/results-baseline.json), [`benchmarks/results-optimized.json`](../benchmarks/results-optimized.json)

---

## 1. Binary Size & Cold Start

| Metric | Unmodified Baseline | Hardened + Compact API (`WasmStealthSession`) |
| :--- | :---: | :---: |
| Raw `.wasm` size | `185.24 KB` (`189,687 B`) | `201.99 KB` (`206,836 B`) |
| Gzip `.wasm` size | `81.82 KB` (`83,784 B`) | `88.33 KB` (`90,450 B`) |
| Cold-start load time | `1.89 ms` | `2.64 ms` |

---

## 2. Primitive Throughput (Single Thread)

| Operation | Baseline (`us/op`) | Optimized (`us/op`) | Throughput (`ops/s`) | Notes |
| :--- | :---: | :---: | :---: | :--- |
| `generate_keypair` | `271.3 us` | `281.1 us` | `3,557` | CSPRNG + 2 basepoint mults + torsion check |
| `create_stealth_payment` | `541.3 us` | `541.8 us` | `1,846` | Validates `P_spend`, `P_view`, ECDH, W5 hash |
| `sign_stealth_ton_hash` | `197.5 us` | `200.4 us` | `4,989` | Raw-scalar Ed25519 + strict canonical scalar check + zeroize |
| `verify_ton_signature` | `78.7 us` | `142.6 us` | `7,015` | Intentional +64 us hardening: added `is_torsion_free()` check on pubkey |
| `check_scam_bloom` | `1.0 us` | `1.1 us` | `869,723` | Zero-telemetry local Tier-1 check |

---

## 3. View-Tag Reality Check (Debunking the "256x" Claim)

A common misconception in stealth-address marketing is claiming that a 1-byte `view_tag` speeds up scanning by **256x**. By Amdahl's Law, the `view_tag` only skips *post-ECDH* work (`tweak * G + P_spend`, W5 cell hashing, CRC16), while ECDH (`s_view * R_eph`) + point decompression + SHA-512 still execute on **100%** of announcements.

**Measured on 1,000 announcements (`ON` = ~1/256 hit rate vs `OFF` = 100% full derivation):**

| Implementation | View-Tag OFF (ms) | View-Tag ON (ms) | **Measured End-to-End Speedup** |
| :--- | :---: | :---: | :---: |
| Baseline (`is_torsion_free()` before tag) | `334.07 ms` | `134.40 ms` | **2.49x** |
| Optimized (Cofactor-cleared `PreparedScanner`, JSON) | `273.03 ms` | `73.26 ms` | **3.73x** |
| Optimized (Cofactor-cleared `PreparedScanner`, 65B Compact) | `271.89 ms` | `71.08 ms` | **3.82x** |

**Key Engineering Finding:** Eliminating the 253-bit `is_torsion_free()` scalar multiplication on rejected announcements via the mathematically equivalent cofactor-clearing identity $[s_{\text{view}} \cdot 8^{-1} \bmod L]([8]R_{\text{eph}}) = [s_{\text{view}}]R_{\text{eph}}$ (proven in `formal/lean/ObvelProtocol.lean`) nearly **doubled** real end-to-end throughput while preserving 100% small-subgroup defense (0 bits of $s_{\text{view}} \bmod 8$ leaked; full `is_torsion_free()` still enforced on all `1/256` hits).

---

## 4. Scaling Benchmarks: 1,000 to 1,000,000 Announcements

| Announcements (`N`) | Baseline JSON (1T) | Optimized JSON (1T) | Optimized Compact 65B (1T) | **4 Workers Compact 65B** | Peak RSS | Wire Size (JSON / 65B Binary) |
| ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| **1,000** | `149.06 ms` (`6.7k/s`) | `72.37 ms` (`13.8k/s`) | `70.82 ms` (`14.1k/s`) | — | `34.7 MB` | `0.19 MB` / `0.06 MB` |
| **10,000** | `1,326.32 ms` (`7.5k/s`) | `708.19 ms` (`14.1k/s`) | `694.51 ms` (`14.4k/s`) | — | `36.4 MB` | `1.91 MB` / `0.62 MB` |
| **100,000** | `13,326.49 ms` (`7.5k/s`) | `7,070.12 ms` (`14.1k/s`) | `6,947.08 ms` (`14.4k/s`) | **`2,566.63 ms` (`39.0k/s`)** | `36.4 MB` | `19.13 MB` / `6.20 MB` |
| **1,000,000** | `~133,265 ms`* | `70,640.85 ms` (`14.2k/s`) | `69,592.79 ms` (`14.4k/s`) | **`23,162.31 ms` (`43.2k/s`)** | `34.7 MB` | `191.28 MB` / `61.99 MB` |

*\*Baseline 1M extrapolated linearly from 100k; all Optimized & 4-Worker 1M numbers are directly measured.*

### Mobile & Telegram WebView Realities (Honest Assessment)
- Mid-range Android WebView / iOS WKWebView executes WASM roughly **2.5x–4x slower** than Apple Silicon desktop V8. Expect `~3,500–5,500 ann/s` per core on mobile (~15–20k ann/s across 4 Web Workers).
- **UI Responsiveness:** Running `>2,000` announcements synchronously on the browser main thread drops frames (`>140 ms`). Production apps **MUST** execute `scan_announcements_compact` inside a Web Worker with incremental cursor checkpoints (`last_lt` / `last_seq`), so routine syncs scan only delta announcements (`10–500` records = `<50 ms`).
- **SIMD:** Standard `curve25519-dalek` WASM uses 32-bit portable limbs (`fiat`/serial backend). `wasm32` `simd128` can provide an additional `~1.3x–1.7x` speedup in browsers supporting WASM SIMD (Chrome 91+, Safari 16.4+, Telegram WebView on modern iOS/Android), at the cost of maintaining dual SIMD/fallback bundles.

---

## 5. Browser & WASM Security Boundaries

**WASM is NOT a hardware enclave or XSS boundary.** Any script executing in the same origin can inspect WASM linear memory (`wasm.memory.buffer`) or call exported signing functions.

| Threat Vector | Old Behavior (Pre-Audit) | Hardened Behavior (Post-Fix) | Remaining Risk |
| :--- | :--- | :--- | :--- |
| **Plaintext `localStorage` theft** | `secureSet()` always mirrored `spend_scalar_hex` to `localStorage` | `SecureStorage` ONLY inside Telegram >=9.0 (purges legacy `localStorage`); ephemeral RAM-only in prod browsers; `localStorage` restricted to `DEV` | XSS active *during* an unlocked session can still invoke signing APIs |
| **JS Heap String Retention** | Secret hex strings passed across JS/WASM boundary on every scan/sign | Added `WasmStealthSession` keeping scalars inside WASM linear memory with `.free()` zeroization | Legacy string helpers retained for CLI/test backwards compatibility |
| **Script Injection / Supply Chain** | No CSP header in `miniapp/index.html` | Strict CSP restricting `script-src`, `connect-src`, `object-src 'none'`, `base-uri 'self'` | Telegram WebApp host still injects `telegram-web-app.js` (trusted platform boundary) |
| **CSPRNG Quality** | `getrandom` (`js` feature -> `crypto.getRandomValues`) | Same (OS CSPRNG via Web Crypto); verified retry on zero scalar | Requires secure HTTPS context |
| **Reproducible WASM Builds** | Unpinned `wasm-pack` installer in CI | Documented exact `Cargo.lock` + `wasm-opt` flags; deterministic container build recommended for Phase 2 release tags | Host path remapping (`--remap-path-prefix`) needed for bit-identical cross-OS `.wasm` hashes |
