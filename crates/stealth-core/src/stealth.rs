use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    keys::{
        decompress_verified_point, hash_to_scalar, scalar_from_canonical_nonzero,
        StealthMetaAddress,
    },
    ton_w5::{derive_w5_address, Network, TonAddress},
    StealthError, DOMAIN_ECDH, DOMAIN_NONCE, DOMAIN_TWEAK,
};

/// Fixed byte length of a packed announcement record:
/// `ephemeral_pubkey (32) || view_tag (1) || stealth_address_hash (32) = 65 bytes`.
pub const COMPACT_ANNOUNCEMENT_LEN: usize = 65;

/// Mode A inline stealth announcement opcode (`"STEI"` = 0x53544549) for TEP-74 `forward_payload`
/// or native TON transfer bodies (zero extra registry transaction, zero shard bottleneck).
/// Wire layout (38 bytes = 304 bits):
///   `op:u32_be (0x53544549) || scheme_id:u8 (1) || view_tag:u8 || ephemeral_pubkey:32B`
pub const INLINE_PAYLOAD_OPCODE: u32 = 0x53544549;
pub const INLINE_PAYLOAD_LEN: usize = 38;

/// Encodes a Mode A inline stealth payload (`0x53544549 || scheme_id=1 || view_tag || R_eph`).
pub fn encode_inline_payload(ephemeral_pubkey: &[u8; 32], view_tag: u8) -> [u8; INLINE_PAYLOAD_LEN] {
    let mut out = [0u8; INLINE_PAYLOAD_LEN];
    out[0..4].copy_from_slice(&INLINE_PAYLOAD_OPCODE.to_be_bytes());
    out[4] = crate::PROTOCOL_VERSION;
    out[5] = view_tag;
    out[6..38].copy_from_slice(ephemeral_pubkey);
    out
}

/// Decodes a Mode A inline stealth payload (from a TEP-74 `forward_payload` or TON transfer body).
/// Allows optional trailing encrypted memo bytes after the 38-byte header.
pub fn decode_inline_payload(bytes: &[u8]) -> Result<Announcement, StealthError> {
    if bytes.len() < INLINE_PAYLOAD_LEN {
        return Err(StealthError::InvalidPublicKey);
    }
    let op = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if op != INLINE_PAYLOAD_OPCODE || bytes[4] != crate::PROTOCOL_VERSION {
        return Err(StealthError::InvalidPublicKey);
    }
    let view_tag = bytes[5];
    let mut ephemeral_pubkey = [0u8; 32];
    ephemeral_pubkey.copy_from_slice(&bytes[6..38]);
    Ok(Announcement {
        ephemeral_pubkey,
        view_tag,
        stealth_address_hash: None,
    })
}

/// Public announcement emitted on-chain (or in transfer payload) so the recipient can discover the payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    /// Ephemeral public key `R_eph = r * G` (32 bytes compressed Edwards point).
    pub ephemeral_pubkey: [u8; 32],
    /// 1-byte view tag for fast post-ECDH rejection (`shared_secret[0]`).
    pub view_tag: u8,
    /// Optional target W5 stealth address raw hash (32 bytes) to confirm exact match during scan.
    pub stealth_address_hash: Option<[u8; 32]>,
}

/// Complete output for the sender: where to send USDT/TON and what to announce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthPayment {
    pub ephemeral_pubkey: [u8; 32],
    pub view_tag: u8,
    pub stealth_pubkey: [u8; 32],
    pub address: TonAddress,
}

/// Output when the recipient's view key matches an announcement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedPayment {
    pub stealth_pubkey: [u8; 32],
    pub tweak_bytes: [u8; 32],
    pub address: TonAddress,
}

/// Indexed match returned from compact binary batch scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactScanMatch {
    pub index: usize,
    pub payment: ScannedPayment,
}

/// Reusable watch-only scanner holding precomputed `spend_point` and cofactor-cleared view scalar
/// `s_view * 8^{-1} mod L`.
///
/// For any torsion-free `R_eph` in the prime-order subgroup `E[L]`:
///   `[s_view * 8^{-1} mod L] * ([8] R_eph) == [s_view] R_eph`
/// while any low-order torsion component `T in E[8]` is annihilated in 3 doublings (`mul_by_cofactor`),
/// leaking 0 bits of `s_view mod 8` and avoiding a 253-bit `is_torsion_free()` scalar multiplication
/// on the 99.6% of announcements rejected by `view_tag`.
pub struct PreparedScanner {
    meta: StealthMetaAddress,
    spend_point: EdwardsPoint,
    view_scalar_inv8: Scalar,
}

impl Drop for PreparedScanner {
    fn drop(&mut self) {
        self.view_scalar_inv8.zeroize();
    }
}

impl PreparedScanner {
    pub fn new(meta: StealthMetaAddress, view_scalar: Scalar) -> Result<Self, StealthError> {
        if view_scalar == Scalar::ZERO {
            return Err(StealthError::DegenerateKey);
        }
        let spend_point = meta.spend_point()?;
        let _ = meta.view_point()?;
        let inv8 = Scalar::from(8u64).invert();
        let view_scalar_inv8 = view_scalar * inv8;
        Ok(Self {
            meta,
            spend_point,
            view_scalar_inv8,
        })
    }

    pub fn scan_one(
        &self,
        announcement: &Announcement,
        network: Network,
    ) -> Result<Option<ScannedPayment>, StealthError> {
        let raw_point = CompressedEdwardsY(announcement.ephemeral_pubkey)
            .decompress()
            .ok_or(StealthError::InvalidPublicKey)?;

        // Cofactor clearing in 3 doublings annihilates any E[8] torsion component without
        // exposing s_view mod 8, and immediately catches all 8 small-order points.
        let cleared = raw_point.mul_by_cofactor();
        if cleared.is_identity() {
            return Err(StealthError::InvalidPointOrder);
        }

        let shared_point = cleared * self.view_scalar_inv8;
        let shared_secret = compute_shared_secret(
            &shared_point.compress().to_bytes(),
            &announcement.ephemeral_pubkey,
            &self.meta,
        );

        // Fast path: 1-byte view tag filter (~99.6% rejected before full validation & W5 hashing)
        if shared_secret[0] != announcement.view_tag {
            return Ok(None);
        }

        // Strict canonical + torsion-free validation on the ~0.39% view-tag hits
        decompress_verified_point(&announcement.ephemeral_pubkey)?;

        let tweak = hash_to_scalar(DOMAIN_TWEAK, &[&shared_secret]);
        if tweak == Scalar::ZERO {
            return Ok(None);
        }

        let stealth_point = self.spend_point + (ED25519_BASEPOINT_POINT * tweak);
        let stealth_pubkey = stealth_point.compress().to_bytes();
        decompress_verified_point(&stealth_pubkey)?;

        let address = derive_w5_address(&stealth_pubkey, network);

        if let Some(expected_hash) = announcement.stealth_address_hash {
            if address.hash != expected_hash {
                return Ok(None);
            }
        }

        Ok(Some(ScannedPayment {
            stealth_pubkey,
            tweak_bytes: tweak.to_bytes(),
            address,
        }))
    }

    /// Scans a contiguous byte slice of 65-byte records (`eph[32] || view_tag[1] || addr_hash[32]`).
    /// Malformed or low-order records are skipped cleanly rather than aborting the batch.
    pub fn scan_compact_batch(
        &self,
        packed: &[u8],
        network: Network,
    ) -> Result<Vec<CompactScanMatch>, StealthError> {
        let (chunks, remainder) = packed.as_chunks::<COMPACT_ANNOUNCEMENT_LEN>();
        if !remainder.is_empty() {
            return Err(StealthError::InvalidPublicKey);
        }
        let mut matches = Vec::new();
        for (index, chunk) in chunks.iter().enumerate() {
            let mut ephemeral_pubkey = [0u8; 32];
            ephemeral_pubkey.copy_from_slice(&chunk[0..32]);
            let view_tag = chunk[32];
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&chunk[33..65]);
            let ann = Announcement {
                ephemeral_pubkey,
                view_tag,
                stealth_address_hash: Some(hash),
            };
            if let Ok(Some(payment)) = self.scan_one(&ann, network) {
                matches.push(CompactScanMatch { index, payment });
            }
        }
        Ok(matches)
    }
}

/// One-time Ed25519 raw-scalar signing key for a specific stealth Wallet W5.
/// Zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StealthSigningKey {
    scalar_bytes: [u8; 32],
    nonce_prefix: [u8; 32],
    #[zeroize(skip)]
    public_key: [u8; 32],
}

impl StealthSigningKey {
    /// Derives `a_stealth = (s_spend + t) mod L` and deterministic RFC-8032-style nonce prefix.
    /// Rejects zero `spend_scalar` and non-canonical or zero `tweak_bytes`.
    pub fn derive(spend_scalar: Scalar, tweak_bytes: &[u8; 32]) -> Result<Self, StealthError> {
        if spend_scalar == Scalar::ZERO {
            return Err(StealthError::DegenerateKey);
        }
        let mut tweak = scalar_from_canonical_nonzero(tweak_bytes)?;

        let mut stealth_scalar = spend_scalar + tweak;
        if stealth_scalar == Scalar::ZERO {
            tweak.zeroize();
            return Err(StealthError::DegenerateKey);
        }

        let public_point = ED25519_BASEPOINT_POINT * stealth_scalar;
        let public_key = public_point.compress().to_bytes();
        decompress_verified_point(&public_key)?;

        // Derive deterministic, domain-separated 32-byte nonce prefix using canonical scalar bytes
        let mut spend_bytes = spend_scalar.to_bytes();
        let mut canon_tweak = tweak.to_bytes();
        let mut h = Sha512::new();
        h.update(DOMAIN_NONCE);
        h.update(spend_bytes);
        h.update(canon_tweak);
        let mut digest: [u8; 64] = h.finalize().into();
        let mut nonce_prefix = [0u8; 32];
        nonce_prefix.copy_from_slice(&digest[..32]);

        let scalar_bytes = stealth_scalar.to_bytes();
        spend_bytes.zeroize();
        canon_tweak.zeroize();
        digest.zeroize();
        tweak.zeroize();
        stealth_scalar.zeroize();

        Ok(Self {
            scalar_bytes,
            nonce_prefix,
            public_key,
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    pub fn scalar_bytes(&self) -> [u8; 32] {
        self.scalar_bytes
    }

    /// Signs a 32-byte TON Cell hash (compatible with TVM `CHKSIGNU` and standard Ed25519 `verify_strict`).
    pub fn sign_message_hash(&self, message: &[u8]) -> [u8; 64] {
        sign_message_hash(self, message)
    }
}

/// Computes domain-separated ECDH shared secret binding all public keys to prevent key-substitution attacks.
fn compute_shared_secret(
    shared_point_bytes: &[u8; 32],
    ephemeral_pubkey: &[u8; 32],
    meta: &StealthMetaAddress,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(DOMAIN_ECDH);
    hasher.update(shared_point_bytes);
    hasher.update(ephemeral_pubkey);
    hasher.update(meta.spend_pubkey);
    hasher.update(meta.view_pubkey);
    hasher.finalize().into()
}

/// Generates a fresh random stealth payment for `meta` on `network` (Mainnet or Testnet).
pub fn generate_stealth_payment(
    meta: &StealthMetaAddress,
    network: Network,
) -> Result<StealthPayment, StealthError> {
    for _ in 0..8 {
        let mut rng_bytes = [0u8; 64];
        getrandom::getrandom(&mut rng_bytes).map_err(|_| StealthError::RngError)?;
        let mut r = Scalar::from_bytes_mod_order_wide(&rng_bytes);
        rng_bytes.zeroize();
        if r == Scalar::ZERO {
            continue;
        }
        let res = derive_stealth_payment_deterministic(meta, r, network);
        r.zeroize();
        match res {
            Err(StealthError::DegenerateKey) => continue,
            other => return other,
        }
    }
    Err(StealthError::DegenerateKey)
}

/// Deterministic stealth derivation given explicit ephemeral scalar `r` (ideal for test vectors & fuzzing).
pub fn derive_stealth_payment_deterministic(
    meta: &StealthMetaAddress,
    ephemeral_scalar: Scalar,
    network: Network,
) -> Result<StealthPayment, StealthError> {
    if ephemeral_scalar == Scalar::ZERO {
        return Err(StealthError::DegenerateKey);
    }

    let spend_point = meta.spend_point()?;
    let view_point = meta.view_point()?;

    let ephemeral_point = ED25519_BASEPOINT_POINT * ephemeral_scalar;
    let ephemeral_pubkey = ephemeral_point.compress().to_bytes();

    // ECDH: S = r * P_view (P_view is already verified torsion-free)
    let shared_point = view_point * ephemeral_scalar;
    let shared_secret = compute_shared_secret(
        &shared_point.compress().to_bytes(),
        &ephemeral_pubkey,
        meta,
    );

    let view_tag = shared_secret[0];
    let tweak = hash_to_scalar(DOMAIN_TWEAK, &[&shared_secret]);
    if tweak == Scalar::ZERO {
        return Err(StealthError::DegenerateKey);
    }

    let stealth_point = spend_point + (ED25519_BASEPOINT_POINT * tweak);
    let stealth_pubkey = stealth_point.compress().to_bytes();
    // Ensure resulting key is non-identity (TVM Global v14 rejects identity key)
    decompress_verified_point(&stealth_pubkey)?;

    let address = derive_w5_address(&stealth_pubkey, network);

    Ok(StealthPayment {
        ephemeral_pubkey,
        view_tag,
        stealth_pubkey,
        address,
    })
}

/// Scans a single announcement using ONLY the recipient's view scalar (watch-only safe!).
/// For batch scanning, prefer `PreparedScanner` to reuse precomputed `spend_point` and `s_view * 8^{-1}`.
pub fn scan_announcement(
    meta: &StealthMetaAddress,
    view_scalar: Scalar,
    announcement: &Announcement,
    network: Network,
) -> Result<Option<ScannedPayment>, StealthError> {
    let scanner = PreparedScanner::new(meta.clone(), view_scalar)?;
    scanner.scan_one(announcement, network)
}

/// Raw-scalar RFC 8032 Ed25519 signing:
///   r = SHA-512(nonce_prefix || M) mod L
///   R = r * G
///   k = SHA-512(R || A || M) mod L
///   S = (r + k * a) mod L
///   sig = R || S
///
/// Crucially, this bypasses RFC 8032 seed clamping because `a = (s_spend + tweak) mod L`
/// is already a valid scalar mod L, while producing signatures 100% compliant with RFC 8032
/// verification (`ed25519-dalek::verify_strict`, TweetNaCl, `@ton/crypto`, and TVM `CHKSIGNU`).
pub fn sign_message_hash(signing_key: &StealthSigningKey, message: &[u8]) -> [u8; 64] {
    let mut a = Scalar::from_bytes_mod_order(signing_key.scalar_bytes);

    // r = SHA-512(nonce_prefix || M) mod L
    let mut h_r = Sha512::new();
    h_r.update(signing_key.nonce_prefix);
    h_r.update(message);
    let mut r_wide: [u8; 64] = h_r.finalize().into();
    let mut r = Scalar::from_bytes_mod_order_wide(&r_wide);

    let r_point = ED25519_BASEPOINT_POINT * r;
    let r_bytes = r_point.compress().to_bytes();

    // k = SHA-512(R || A || M) mod L
    let mut h_k = Sha512::new();
    h_k.update(r_bytes);
    h_k.update(signing_key.public_key);
    h_k.update(message);
    let mut k_wide: [u8; 64] = h_k.finalize().into();
    let k = Scalar::from_bytes_mod_order_wide(&k_wide);

    // S = (r + k * a) mod L
    let mut s = r + k * a;
    let s_bytes = s.to_bytes();

    // Zeroize secret intermediates from stack
    a.zeroize();
    r_wide.zeroize();
    r.zeroize();
    k_wide.zeroize();
    s.zeroize();

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s_bytes);
    sig
}

/// Verifies a 64-byte Ed25519 signature strictly against a 32-byte canonical torsion-free public key.
pub fn verify_signature_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), StealthError> {
    // Reject non-canonical, small-order, or torsion-contaminated pubkeys
    decompress_verified_point(public_key)?;
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| StealthError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| StealthError::InvalidSignature)
}
