use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT,
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{StealthError, DOMAIN_MASTER_SPEND, DOMAIN_MASTER_VIEW, META_ADDRESS_PREFIX};

/// Validates that a 32-byte scalar is strictly canonically reduced (`0 < s < L`).
/// Prevents non-canonical scalar malleability and divergent nonce derivation.
pub(crate) fn scalar_from_canonical_nonzero(bytes: &[u8; 32]) -> Result<Scalar, StealthError> {
    let opt = Scalar::from_canonical_bytes(*bytes);
    if bool::from(opt.is_none()) {
        return Err(StealthError::NonCanonicalScalar);
    }
    let scalar = opt.unwrap();
    if scalar == Scalar::ZERO {
        return Err(StealthError::DegenerateKey);
    }
    Ok(scalar)
}

/// Validates that a 32-byte compressed Ed25519 point:
/// 1. Decompresses canonically,
/// 2. Is NOT the identity point (rejected by TVM Global Version 14),
/// 3. Is strictly torsion-free (in the prime-order subgroup, blocking small-subgroup attacks).
pub(crate) fn decompress_verified_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, StealthError> {
    let compressed = CompressedEdwardsY(*bytes);
    let point = compressed
        .decompress()
        .ok_or(StealthError::InvalidPublicKey)?;

    // Reject canonical encoding ambiguity (non-canonical compressed representation)
    if point.compress().to_bytes() != *bytes {
        return Err(StealthError::InvalidPublicKey);
    }

    // Reject identity point and any small-order / torsion-contaminated points
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(StealthError::InvalidPointOrder);
    }

    Ok(point)
}

/// Derives a uniform non-zero scalar modulo L using SHA-512 wide reduction.
pub(crate) fn hash_to_scalar(domain: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha512::new();
    hasher.update(domain);
    for p in parts {
        hasher.update(p);
    }
    let wide: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Public Stealth Meta-Address (`P_spend || P_view`), safe to publish in Telegram bios/invoices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthMetaAddress {
    pub spend_pubkey: [u8; 32],
    pub view_pubkey: [u8; 32],
}

impl StealthMetaAddress {
    pub fn from_bytes(spend_pubkey: [u8; 32], view_pubkey: [u8; 32]) -> Result<Self, StealthError> {
        decompress_verified_point(&spend_pubkey)?;
        decompress_verified_point(&view_pubkey)?;
        Ok(Self {
            spend_pubkey,
            view_pubkey,
        })
    }

    /// Encodes as `st:ton:<base64url(64 bytes)>`.
    pub fn encode(&self) -> String {
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&self.spend_pubkey);
        raw[32..].copy_from_slice(&self.view_pubkey);
        format!("{}{}", META_ADDRESS_PREFIX, URL_SAFE_NO_PAD.encode(raw))
    }

    /// Decodes and cryptographically validates `st:ton:<base64url>`.
    pub fn decode(encoded: &str) -> Result<Self, StealthError> {
        let payload = encoded
            .strip_prefix(META_ADDRESS_PREFIX)
            .ok_or(StealthError::InvalidMetaAddress)?;
        let raw = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| StealthError::InvalidMetaAddress)?;
        if raw.len() != 64 {
            return Err(StealthError::InvalidMetaAddress);
        }
        let mut spend = [0u8; 32];
        let mut view = [0u8; 32];
        spend.copy_from_slice(&raw[..32]);
        view.copy_from_slice(&raw[32..]);
        Self::from_bytes(spend, view)
    }

    pub(crate) fn spend_point(&self) -> Result<EdwardsPoint, StealthError> {
        decompress_verified_point(&self.spend_pubkey)
    }

    pub(crate) fn view_point(&self) -> Result<EdwardsPoint, StealthError> {
        decompress_verified_point(&self.view_pubkey)
    }
}

/// Master Stealth Keypair held ONLY on the user's device (e.g. Telegram SecureStorage / Keychain).
/// Automatically zeroized from memory when dropped.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StealthKeyPair {
    spend_scalar_bytes: [u8; 32],
    view_scalar_bytes: [u8; 32],
    #[zeroize(skip)]
    spend_pubkey: [u8; 32],
    #[zeroize(skip)]
    view_pubkey: [u8; 32],
}

impl StealthKeyPair {
    /// Generates a brand new keypair using OS / browser CSPRNG (`getrandom`).
    pub fn generate() -> Result<Self, StealthError> {
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|_| StealthError::RngError)?;
        let res = Self::from_master_seed(&seed);
        seed.zeroize();
        res
    }

    /// Deterministically derives `(s_spend, s_view)` from a 32-byte master seed.
    /// Allows full offline recovery from a single backup seed without any server.
    pub fn from_master_seed(master_seed: &[u8; 32]) -> Result<Self, StealthError> {
        let spend_scalar = hash_to_scalar(DOMAIN_MASTER_SPEND, &[master_seed]);
        let view_scalar = hash_to_scalar(DOMAIN_MASTER_VIEW, &[master_seed]);

        if spend_scalar == Scalar::ZERO || view_scalar == Scalar::ZERO {
            return Err(StealthError::DegenerateKey);
        }

        let spend_point = ED25519_BASEPOINT_POINT * spend_scalar;
        let view_point = ED25519_BASEPOINT_POINT * view_scalar;

        let spend_pubkey = spend_point.compress().to_bytes();
        let view_pubkey = view_point.compress().to_bytes();

        // Sanity verify both derived public points are strictly torsion-free and non-identity
        decompress_verified_point(&spend_pubkey)?;
        decompress_verified_point(&view_pubkey)?;

        Ok(Self {
            spend_scalar_bytes: spend_scalar.to_bytes(),
            view_scalar_bytes: view_scalar.to_bytes(),
            spend_pubkey,
            view_pubkey,
        })
    }

    /// Reconstructs a keypair from canonical non-zero `(s_spend, s_view)` scalar bytes.
    pub fn from_scalar_bytes(
        spend_bytes: [u8; 32],
        view_bytes: [u8; 32],
    ) -> Result<Self, StealthError> {
        let mut spend_scalar = scalar_from_canonical_nonzero(&spend_bytes)?;
        let mut view_scalar = scalar_from_canonical_nonzero(&view_bytes)?;

        let spend_pubkey = (ED25519_BASEPOINT_POINT * spend_scalar)
            .compress()
            .to_bytes();
        let view_pubkey = (ED25519_BASEPOINT_POINT * view_scalar)
            .compress()
            .to_bytes();

        decompress_verified_point(&spend_pubkey)?;
        decompress_verified_point(&view_pubkey)?;

        let out = Self {
            spend_scalar_bytes: spend_scalar.to_bytes(),
            view_scalar_bytes: view_scalar.to_bytes(),
            spend_pubkey,
            view_pubkey,
        };
        spend_scalar.zeroize();
        view_scalar.zeroize();
        Ok(out)
    }

    pub fn meta_address(&self) -> StealthMetaAddress {
        StealthMetaAddress {
            spend_pubkey: self.spend_pubkey,
            view_pubkey: self.view_pubkey,
        }
    }

    pub fn spend_scalar(&self) -> Scalar {
        Scalar::from_bytes_mod_order(self.spend_scalar_bytes)
    }

    pub fn view_scalar(&self) -> Scalar {
        Scalar::from_bytes_mod_order(self.view_scalar_bytes)
    }

    /// Exports view-only key bytes (`s_view`) for a watch-only scanner that CANNOT spend funds.
    pub fn export_view_scalar_bytes(&self) -> [u8; 32] {
        self.view_scalar_bytes
    }

    /// Exports spend key bytes (`s_spend`) for encrypted backup / SecureStorage.
    pub fn export_spend_scalar_bytes(&self) -> [u8; 32] {
        self.spend_scalar_bytes
    }
}
