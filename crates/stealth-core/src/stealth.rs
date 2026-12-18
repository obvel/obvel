use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::CompressedEdwardsY,
    scalar::Scalar,
};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    keys::{decompress_verified_point, hash_to_scalar, StealthMetaAddress},
    ton_w5::{derive_w5_address, Network, TonAddress},
    StealthError, DOMAIN_ECDH, DOMAIN_NONCE, DOMAIN_TWEAK,
};

/// Public announcement emitted on-chain (or in transfer payload) so the recipient can discover the payment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    /// Ephemeral public key `R_eph = r * G` (32 bytes compressed Edwards point).
    pub ephemeral_pubkey: [u8; 32],
    /// 1-byte view tag for ~256x faster scanning (`shared_secret[0]`).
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
    pub fn derive(spend_scalar: Scalar, tweak_bytes: &[u8; 32]) -> Result<Self, StealthError> {
        let tweak = Scalar::from_bytes_mod_order(*tweak_bytes);
        if tweak == Scalar::ZERO {
            return Err(StealthError::DegenerateKey);
        }

        let stealth_scalar = spend_scalar + tweak;
        if stealth_scalar == Scalar::ZERO {
            return Err(StealthError::DegenerateKey);
        }

        let public_point = ED25519_BASEPOINT_POINT * stealth_scalar;
        let public_key = public_point.compress().to_bytes();
        decompress_verified_point(&public_key)?;

        // Derive deterministic, domain-separated 32-byte nonce prefix (prevents nonce reuse)
        let mut h = Sha512::new();
        h.update(DOMAIN_NONCE);
        h.update(spend_scalar.to_bytes());
        h.update(tweak_bytes);
        let digest: [u8; 64] = h.finalize().into();
        let mut nonce_prefix = [0u8; 32];
        nonce_prefix.copy_from_slice(&digest[..32]);

        Ok(Self {
            scalar_bytes: stealth_scalar.to_bytes(),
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
    let mut rng_bytes = [0u8; 64];
    getrandom::getrandom(&mut rng_bytes).map_err(|_| StealthError::RngError)?;
    let r = Scalar::from_bytes_mod_order_wide(&rng_bytes);
    rng_bytes.zeroize();
    derive_stealth_payment_deterministic(meta, r, network)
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
/// Uses the 1-byte `view_tag` to reject ~99.6% of non-matching announcements before doing
/// full point addition or TON Wallet W5 hashing.
pub fn scan_announcement(
    meta: &StealthMetaAddress,
    view_scalar: Scalar,
    announcement: &Announcement,
    network: Network,
) -> Result<Option<ScannedPayment>, StealthError> {
    let ephemeral_point = decompress_verified_point(&announcement.ephemeral_pubkey)?;

    // ECDH: S = s_view * R_eph == r * P_view
    let shared_point = ephemeral_point * view_scalar;
    let shared_secret = compute_shared_secret(
        &shared_point.compress().to_bytes(),
        &announcement.ephemeral_pubkey,
        meta,
    );

    // Fast path: 1-byte view tag filter
    if shared_secret[0] != announcement.view_tag {
        return Ok(None);
    }

    let tweak = hash_to_scalar(DOMAIN_TWEAK, &[&shared_secret]);
    if tweak == Scalar::ZERO {
        return Ok(None);
    }

    let spend_point = meta.spend_point()?;
    let stealth_point = spend_point + (ED25519_BASEPOINT_POINT * tweak);
    let stealth_pubkey = stealth_point.compress().to_bytes();
    decompress_verified_point(&stealth_pubkey)?;

    let address = derive_w5_address(&stealth_pubkey, network);

    // If the announcement specifies the expected address hash, verify exact match (filters 1/256 view_tag collisions)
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
    let a = Scalar::from_bytes_mod_order(signing_key.scalar_bytes);

    // r = SHA-512(nonce_prefix || M) mod L
    let mut h_r = Sha512::new();
    h_r.update(signing_key.nonce_prefix);
    h_r.update(message);
    let r_wide: [u8; 64] = h_r.finalize().into();
    let r = Scalar::from_bytes_mod_order_wide(&r_wide);

    let r_point = ED25519_BASEPOINT_POINT * r;
    let r_bytes = r_point.compress().to_bytes();

    // k = SHA-512(R || A || M) mod L
    let mut h_k = Sha512::new();
    h_k.update(r_bytes);
    h_k.update(signing_key.public_key);
    h_k.update(message);
    let k_wide: [u8; 64] = h_k.finalize().into();
    let k = Scalar::from_bytes_mod_order_wide(&k_wide);

    // S = (r + k * a) mod L
    let s = r + k * a;
    let s_bytes = s.to_bytes();

    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_bytes);
    sig[32..].copy_from_slice(&s_bytes);
    sig
}

/// Verifies a 64-byte Ed25519 signature strictly against a 32-byte compressed public key.
pub fn verify_signature_strict(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), StealthError> {
    // Reject non-canonical or small-order pubkeys
    let _ = CompressedEdwardsY(*public_key)
        .decompress()
        .ok_or(StealthError::InvalidPublicKey)?;
    let vk = VerifyingKey::from_bytes(public_key).map_err(|_| StealthError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    vk.verify_strict(message, &sig)
        .map_err(|_| StealthError::InvalidSignature)
}
