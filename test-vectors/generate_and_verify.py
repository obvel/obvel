#!/usr/bin/env python3
"""
Independent Pure-Python Reference Implementation & Differential Verifier for Obvel v1.

Zero cryptographic dependencies outside Python's standard library (`hashlib`, `base64`, `json`).
Implements Twisted Edwards Curve25519 arithmetic (RFC 8032), Obvel Stealth Key Derivation,
Raw-Scalar RFC 8032 Signing/Verification, and TON WalletContractV5R1 Cell Representation Hashing
from first principles, then generates `test-vectors/obvel-v1-vectors.json` and cross-checks
every single byte against the Rust/WASM implementation and official `@ton/ton` + `@ton/crypto`.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

# ==============================================================================
# 1. Twisted Edwards Curve25519 (RFC 8032) from first principles
# ==============================================================================
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I = pow(2, (P - 1) // 4, P)

def inv_p(x: int) -> int:
    return pow(x, P - 2, P)

def recover_x(y: int, sign: int):
    if y >= P:
        return None
    x2 = ((y * y - 1) * inv_p(D * y * y + 1)) % P
    if x2 == 0:
        if sign:
            return None
        return 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = (x * I) % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x

# Extended coordinates (X, Y, Z, T) where x = X/Z, y = Y/Z, x*y = T/Z
IDENTITY = (0, 1, 1, 0)

def point_add(P1, P2):
    X1, Y1, Z1, T1 = P1
    X2, Y2, Z2, T2 = P2
    A = ((Y1 - X1) * (Y2 - X2)) % P
    B = ((Y1 + X1) * (Y2 + X2)) % P
    C = (2 * D * T1 * T2) % P
    D_val = (2 * Z1 * Z2) % P
    E = (B - A) % P
    F = (D_val - C) % P
    G = (D_val + C) % P
    H = (B + A) % P
    return ((E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P)

def point_mul(s: int, pt):
    s %= L
    Q = IDENTITY
    R = pt
    while s > 0:
        if s & 1:
            Q = point_add(Q, R)
        R = point_add(R, R)
        s >>= 1
    return Q

def point_compress(pt) -> bytes:
    X, Y, Z, _ = pt
    zi = inv_p(Z)
    x = (X * zi) % P
    y = (Y * zi) % P
    b = bytearray(y.to_bytes(32, "little"))
    b[31] |= (x & 1) << 7
    return bytes(b)

def point_decompress(b: bytes):
    assert len(b) == 32
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = (b[31] >> 7) & 1
    x = recover_x(y, sign)
    if x is None:
        return None
    pt = (x, y, 1, (x * y) % P)
    # Enforce canonical encoding
    if point_compress(pt) != b:
        return None
    return pt

def is_torsion_free(pt) -> bool:
    return point_compress(point_mul(L, pt)) == point_compress(IDENTITY)

def is_small_order(pt) -> bool:
    return point_compress(point_mul(8, pt)) == point_compress(IDENTITY)

GY = (4 * inv_p(5)) % P
GX = recover_x(GY, 0)
BASEPOINT = (GX, GY, 1, (GX * GY) % P)
assert point_compress(BASEPOINT).hex() == "5866666666666666666666666666666666666666666666666666666666666666"

# ==============================================================================
# 2. Obvel Protocol Primitives (TEP Draft v1)
# ==============================================================================
DOMAIN_MASTER_SPEND = b"TON-STEALTH-V1-MASTER-SPEND"
DOMAIN_MASTER_VIEW  = b"TON-STEALTH-V1-MASTER-VIEW"
DOMAIN_ECDH         = b"TON-STEALTH-V1-ECDH"
DOMAIN_TWEAK        = b"TON-STEALTH-V1-TWEAK"
DOMAIN_NONCE        = b"TON-STEALTH-V1-NONCE"

W5_CODE_HASH = bytes.fromhex("20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f")
W5_CODE_DEPTH = 6
W5_MAINNET_ID = 0x7FFFFF11
W5_TESTNET_ID = 0x7FFFFFFD

def sha512_mod_l(*parts: bytes) -> int:
    h = hashlib.sha512()
    for p in parts:
        h.update(p)
    return int.from_bytes(h.digest(), "little") % L

def scalar_to_bytes(s: int) -> bytes:
    return (s % L).to_bytes(32, "little")

def crc16_xmodem(data: bytes) -> int:
    crc = 0
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc

def cell_hash(bits: list[int], refs: list[tuple[int, bytes]]) -> tuple[int, bytes]:
    bit_len = len(bits)
    d1 = len(refs)
    full_bytes = bit_len // 8
    ceil_bytes = (bit_len + 7) // 8
    d2 = full_bytes + ceil_bytes
    data = bytearray(ceil_bytes)
    for idx, b in enumerate(bits):
        if b:
            data[idx // 8] |= 1 << (7 - (idx % 8))
    if bit_len % 8 != 0:
        data[full_bytes] |= 1 << (7 - (bit_len % 8))
    h = hashlib.sha256()
    h.update(bytes([d1, d2]))
    h.update(data)
    max_depth = 0
    for depth, _ in refs:
        h.update(depth.to_bytes(2, "big"))
        if depth >= max_depth:
            max_depth = depth + 1
    for _, rh in refs:
        h.update(rh)
    return max_depth, h.digest()

def push_uint(bits: list[int], val: int, n: int):
    for i in range(n - 1, -1, -1):
        bits.append((val >> i) & 1)

def push_bytes(bits: list[int], data: bytes):
    for b in data:
        push_uint(bits, b, 8)

def format_ton_addr(workchain: int, addr_hash: bytes, bounceable: bool, testnet: bool) -> str:
    tag = (0x11 if bounceable else 0x51) | (0x80 if testnet else 0x00)
    payload = bytes([tag, workchain & 0xFF]) + addr_hash
    crc = crc16_xmodem(payload)
    return base64.urlsafe_b64encode(payload + crc.to_bytes(2, "big")).decode("ascii")

def derive_w5_address(pubkey: bytes, testnet: bool) -> dict:
    wallet_id = W5_TESTNET_ID if testnet else W5_MAINNET_ID
    data_bits: list[int] = []
    data_bits.append(1)             # is_signature_allowed = 1
    push_uint(data_bits, 0, 32)     # seqno = 0
    push_uint(data_bits, wallet_id, 32)
    push_bytes(data_bits, pubkey)
    data_bits.append(0)             # extensions_dict = empty
    data_depth, data_hash = cell_hash(data_bits, [])

    state_bits = [0, 0, 1, 1, 0]    # split=0, special=0, code=1, data=1, lib=0
    _, addr_hash = cell_hash(state_bits, [(W5_CODE_DEPTH, W5_CODE_HASH), (data_depth, data_hash)])
    return {
        "hash_hex": addr_hash.hex(),
        "raw": f"0:{addr_hash.hex()}",
        "non_bounceable": format_ton_addr(0, addr_hash, False, testnet),
        "bounceable": format_ton_addr(0, addr_hash, True, testnet),
    }

def raw_ed25519_sign(spend_scalar: int, tweak: int, stealth_pubkey: bytes, msg: bytes) -> dict:
    a = (spend_scalar + tweak) % L
    assert a != 0
    nonce_prefix = hashlib.sha512(
        DOMAIN_NONCE + scalar_to_bytes(spend_scalar) + scalar_to_bytes(tweak)
    ).digest()[:32]
    r = sha512_mod_l(nonce_prefix, msg)
    R_bytes = point_compress(point_mul(r, BASEPOINT))
    k = sha512_mod_l(R_bytes, stealth_pubkey, msg)
    S = (r + k * a) % L
    sig = R_bytes + scalar_to_bytes(S)

    # Independent verification equation: S*G == R + k*A
    A_pt = point_decompress(stealth_pubkey)
    R_pt = point_decompress(R_bytes)
    assert A_pt is not None and R_pt is not None
    lhs = point_compress(point_mul(S, BASEPOINT))
    rhs = point_compress(point_add(R_pt, point_mul(k, A_pt)))
    assert lhs == rhs, "RFC 8032 verification equation failed in pure-Python reference!"

    return {
        "stealth_scalar_hex": scalar_to_bytes(a).hex(),
        "nonce_prefix_hex": nonce_prefix.hex(),
        "signature_hex": sig.hex(),
    }

def build_vector(idx: int, seed_hex: str, eph_scalar_hex: str, msg_hex: str, testnet: bool) -> dict:
    seed = bytes.fromhex(seed_hex)
    s_spend = sha512_mod_l(DOMAIN_MASTER_SPEND, seed)
    s_view = sha512_mod_l(DOMAIN_MASTER_VIEW, seed)
    P_spend = point_compress(point_mul(s_spend, BASEPOINT))
    P_view = point_compress(point_mul(s_view, BASEPOINT))
    meta_addr = "st:ton:" + base64.urlsafe_b64encode(P_spend + P_view).decode("ascii").rstrip("=")

    r = int.from_bytes(bytes.fromhex(eph_scalar_hex), "little")
    assert 0 < r < L
    R_eph_pt = point_mul(r, BASEPOINT)
    R_eph = point_compress(R_eph_pt)

    P_view_pt = point_decompress(P_view)
    P_spend_pt = point_decompress(P_spend)
    assert P_view_pt is not None and P_spend_pt is not None

    # Sender ECDH
    S_sender = point_compress(point_mul(r, P_view_pt))
    # Receiver ECDH (must equal S_sender)
    S_receiver = point_compress(point_mul(s_view, R_eph_pt))
    assert S_sender == S_receiver, "ECDH mismatch!"

    shared_secret = hashlib.sha512(DOMAIN_ECDH + S_sender + R_eph + P_spend + P_view).digest()
    view_tag = shared_secret[0]
    tweak = sha512_mod_l(DOMAIN_TWEAK, shared_secret)
    assert tweak != 0

    P_stealth_pt = point_add(P_spend_pt, point_mul(tweak, BASEPOINT))
    P_stealth = point_compress(P_stealth_pt)
    assert is_torsion_free(P_stealth_pt) and not is_small_order(P_stealth_pt)

    # Verify additive key equivalence: (s_spend + tweak) * G == P_spend + tweak * G
    assert point_compress(point_mul((s_spend + tweak) % L, BASEPOINT)) == P_stealth

    w5 = derive_w5_address(P_stealth, testnet)
    sig_info = raw_ed25519_sign(s_spend, tweak, P_stealth, bytes.fromhex(msg_hex))

    return {
        "id": f"obvel-v1-tv-{idx:02d}",
        "network": "testnet" if testnet else "mainnet",
        "inputs": {
            "master_seed_hex": seed_hex,
            "ephemeral_scalar_hex": eph_scalar_hex,
            "message_hash_hex": msg_hex,
        },
        "expected": {
            "spend_scalar_hex": scalar_to_bytes(s_spend).hex(),
            "view_scalar_hex": scalar_to_bytes(s_view).hex(),
            "spend_pubkey_hex": P_spend.hex(),
            "view_pubkey_hex": P_view.hex(),
            "meta_address": meta_addr,
            "ephemeral_pubkey_hex": R_eph.hex(),
            "shared_point_hex": S_sender.hex(),
            "shared_secret_hex": shared_secret.hex(),
            "view_tag": view_tag,
            "tweak_hex": scalar_to_bytes(tweak).hex(),
            "stealth_pubkey_hex": P_stealth.hex(),
            "w5_address": w5,
            **sig_info,
        },
    }

def main():
    root = Path(__file__).resolve().parent.parent
    seeds = [
        ("00" * 31 + "01", "01" + "00" * 31, "00" * 32, False),
        ("42" * 32, "07" + "00" * 31, "ab" * 32, False),
        ("42" * 32, "07" + "00" * 31, "ab" * 32, True),
        ("de" * 16 + "ad" * 16, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f00", "ff" * 32, False),
        ("fe" * 32, "10" * 31 + "0f", "1234567890abcdef" * 4, True),
        (hashlib.sha256(b"obvel-tv-6").hexdigest(), scalar_to_bytes(L - 1).hex(), hashlib.sha256(b"msg-6").hexdigest(), False),
        (hashlib.sha256(b"obvel-tv-7").hexdigest(), scalar_to_bytes(L - 2).hex(), hashlib.sha256(b"msg-7").hexdigest(), True),
        (hashlib.sha256(b"obvel-tv-8").hexdigest(), scalar_to_bytes(123456789).hex(), hashlib.sha256(b"msg-8").hexdigest(), False),
    ]

    vectors = [build_vector(i + 1, s, e, m, t) for i, (s, e, m, t) in enumerate(seeds)]

    negative_vectors = [
        {
            "id": "obvel-v1-neg-01",
            "reason": "Identity point (0x01, 0x00*31) MUST be rejected as public/ephemeral key",
            "invalid_point_hex": "01" + "00" * 31,
        },
        {
            "id": "obvel-v1-neg-02",
            "reason": "Order-2 torsion point (y = p - 1, sign = 0) MUST be rejected",
            "invalid_point_hex": "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        },
        {
            "id": "obvel-v1-neg-03",
            "reason": "Non-canonical field coordinate (y = p = 2^255 - 19) MUST be rejected",
            "invalid_point_hex": "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        },
        {
            "id": "obvel-v1-neg-04",
            "reason": "Non-canonical scalar (L = 2^252 + 27742317777372353535851937790883648493) MUST be rejected",
            "invalid_scalar_hex": L.to_bytes(32, "little").hex(),
        },
        {
            "id": "obvel-v1-neg-05",
            "reason": "Zero scalar MUST be rejected",
            "invalid_scalar_hex": "00" * 32,
        },
    ]

    doc = {
        "schema": "obvel-test-vectors-v1",
        "curve": "Ed25519 (Twisted Edwards Curve25519)",
        "wallet_contract": "WalletContractV5R1",
        "w5_code_hash_hex": W5_CODE_HASH.hex(),
        "w5_code_depth": W5_CODE_DEPTH,
        "w5_mainnet_wallet_id": f"0x{W5_MAINNET_ID:08x}",
        "w5_testnet_wallet_id": f"0x{W5_TESTNET_ID:08x}",
        "domains": {
            "master_spend": DOMAIN_MASTER_SPEND.decode(),
            "master_view": DOMAIN_MASTER_VIEW.decode(),
            "ecdh": DOMAIN_ECDH.decode(),
            "tweak": DOMAIN_TWEAK.decode(),
            "nonce": DOMAIN_NONCE.decode(),
        },
        "vectors": vectors,
        "negative_vectors": negative_vectors,
    }

    out_path = root / "test-vectors" / "obvel-v1-vectors.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"Generated {len(vectors)} positive + {len(negative_vectors)} negative vectors -> {out_path}")

    # Differential verification against Rust/WASM + @ton/ton + @ton/crypto
    verify_js = root / "test-vectors" / "verify-vectors.mjs"
    if verify_js.exists():
        res = subprocess.run(["node", str(verify_js)], capture_output=True, text=True)
        print(res.stdout)
        if res.returncode != 0:
            print(res.stderr, file=sys.stderr)
            sys.exit(res.returncode)

if __name__ == "__main__":
    main()
