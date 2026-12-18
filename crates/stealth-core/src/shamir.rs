//! Information-theoretically secure Shamir's Secret Sharing over GF(2^8) (AES field 0x11b).
//!
//! Enables seedless 2-of-3 Social Recovery across:
//!   Share 1 -> User's own device (Telegram SecureStorage / Keychain)
//!   Share 2 -> Trusted contact in Telegram (encrypted / shareMessage)
//!   Share 3 -> Offline backup QR / second device
//!
//! Any 1 share reveals mathematically ZERO bits of information about the secret.
//! Any M shares reconstruct the exact secret bytes and verify a 4-byte SHA-256 integrity tag.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::StealthError;

const SHARE_PREFIX: &str = "obvel-key-";
const SHARE_MAGIC: u8 = 0x4F; // 'O'

/// GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x + 1 (0x11b).
#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// GF(2^8) multiplicative inverse via Fermat's little theorem: a^(254).
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0, "division by zero in GF(256)");
    let mut result: u8 = 1;
    let mut base = a;
    let mut exp: u8 = 254;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

/// Evaluates polynomial `coeffs[0] + coeffs[1]*x + ...` at `x` in GF(256).
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut acc: u8 = 0;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

fn checksum4(data: &[u8]) -> [u8; 4] {
    let digest = Sha256::digest(data);
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Splits `secret` into `total` encoded shares requiring `threshold` shares to reconstruct.
/// Appends a 4-byte SHA-256 integrity checksum inside the secret payload so bad shares are detected.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
) -> Result<Vec<String>, StealthError> {
    if threshold < 2 || total < threshold || secret.is_empty() {
        return Err(StealthError::InvalidShare);
    }

    // Payload = secret || sha256(secret)[0..4]
    let mut payload = Vec::with_capacity(secret.len() + 4);
    payload.extend_from_slice(secret);
    payload.extend_from_slice(&checksum4(secret));

    let deg = (threshold - 1) as usize;
    let mut rand_coeffs = vec![0u8; payload.len() * deg];
    getrandom::getrandom(&mut rand_coeffs).map_err(|_| StealthError::RngError)?;

    let mut shares_raw: Vec<Vec<u8>> = (1..=total)
        .map(|idx| {
            let mut buf = Vec::with_capacity(3 + payload.len());
            buf.push(SHARE_MAGIC);
            buf.push(threshold);
            buf.push(idx);
            buf
        })
        .collect();

    let mut poly = vec![0u8; threshold as usize];
    for (byte_i, &secret_byte) in payload.iter().enumerate() {
        poly[0] = secret_byte;
        for c in 0..deg {
            poly[c + 1] = rand_coeffs[byte_i * deg + c];
        }
        for (share_pos, share_buf) in shares_raw.iter_mut().enumerate() {
            let x = (share_pos + 1) as u8;
            share_buf.push(eval_poly(&poly, x));
        }
    }

    poly.zeroize();
    rand_coeffs.zeroize();
    payload.zeroize();

    let encoded = shares_raw
        .into_iter()
        .enumerate()
        .map(|(i, raw)| format!("{}{}:{}", SHARE_PREFIX, i + 1, URL_SAFE_NO_PAD.encode(raw)))
        .collect();

    Ok(encoded)
}

/// Reconstructs the original secret from any `>= threshold` valid encoded shares.
/// Verifies the embedded 4-byte SHA-256 checksum to detect tampered or mismatched shares.
pub fn combine_shares(encoded_shares: &[String]) -> Result<Vec<u8>, StealthError> {
    if encoded_shares.len() < 2 {
        return Err(StealthError::InvalidShare);
    }

    let mut parsed: Vec<(u8, Vec<u8>)> = Vec::with_capacity(encoded_shares.len());
    let mut expected_threshold: Option<u8> = None;
    let mut expected_len: Option<usize> = None;

    for s in encoded_shares {
        let trimmed = s.trim();
        let after_prefix = trimmed
            .strip_prefix(SHARE_PREFIX)
            .ok_or(StealthError::InvalidShare)?;
        let (_label, b64) = after_prefix
            .split_once(':')
            .ok_or(StealthError::InvalidShare)?;
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| StealthError::InvalidShare)?;
        if raw.len() < 8 || raw[0] != SHARE_MAGIC {
            return Err(StealthError::InvalidShare);
        }
        let thresh = raw[1];
        let x = raw[2];
        if x == 0 || thresh < 2 {
            return Err(StealthError::InvalidShare);
        }
        let body = raw[3..].to_vec();
        match expected_threshold {
            None => expected_threshold = Some(thresh),
            Some(t) if t != thresh => return Err(StealthError::InvalidShare),
            _ => {}
        }
        match expected_len {
            None => expected_len = Some(body.len()),
            Some(l) if l != body.len() => return Err(StealthError::InvalidShare),
            _ => {}
        }
        if parsed.iter().any(|(existing_x, _)| *existing_x == x) {
            return Err(StealthError::InvalidShare);
        }
        parsed.push((x, body));
    }

    let threshold = expected_threshold.ok_or(StealthError::InvalidShare)? as usize;
    let payload_len = expected_len.ok_or(StealthError::InvalidShare)?;
    if parsed.len() < threshold || payload_len <= 4 {
        return Err(StealthError::InvalidShare);
    }

    let used = &parsed[..threshold];

    // Precompute Lagrange basis coefficients at x = 0:
    // L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
    let mut lambdas = vec![0u8; threshold];
    for i in 0..threshold {
        let mut num: u8 = 1;
        let mut den: u8 = 1;
        let xi = used[i].0;
        for (j, (xj, _)) in used.iter().enumerate() {
            if i == j {
                continue;
            }
            num = gf_mul(num, *xj);
            den = gf_mul(den, xj ^ xi);
        }
        lambdas[i] = gf_mul(num, gf_inv(den));
    }

    let mut payload = vec![0u8; payload_len];
    for byte_idx in 0..payload_len {
        let mut val: u8 = 0;
        for (i, (_, share_body)) in used.iter().enumerate() {
            val ^= gf_mul(share_body[byte_idx], lambdas[i]);
        }
        payload[byte_idx] = val;
    }

    let secret_len = payload_len - 4;
    let secret = payload[..secret_len].to_vec();
    let tag = &payload[secret_len..];
    if checksum4(&secret) != tag {
        payload.zeroize();
        return Err(StealthError::InvalidShare);
    }

    payload.zeroize();
    Ok(secret)
}
