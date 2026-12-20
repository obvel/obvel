//! TON Stealth Protocol Core (`stealth-core`)
//!
//! Pure-Rust, zero-custody Ed25519 Stealth Addresses designed for TON Wallet V5R1 (W5):
//! - Torsion-free Ed25519 stealth key derivation (resistant to small-subgroup attacks)
//! - 1-byte View Tags for ~256x faster client-side scanning in WASM
//! - Raw-scalar RFC 8032 Ed25519 signing compatible with TVM `CHKSIGNU` and `ed25519-dalek::verify_strict`
//! - Pure-Rust TON Cell hashing & WalletContractV5R1 address derivation (mainnet & testnet)
//! - Compact client-side Bloom filter for zero-cost local scam/OFAC screening

pub mod bloom;
#[cfg(kani)]
mod kani_proofs;
pub mod keys;
pub mod receipt;
pub mod shamir;
pub mod stealth;
pub mod ton_w5;

use thiserror::Error;

pub const PROTOCOL_VERSION: u8 = 1;
pub const DOMAIN_MASTER_SPEND: &[u8] = b"TON-STEALTH-V1-MASTER-SPEND";
pub const DOMAIN_MASTER_VIEW: &[u8] = b"TON-STEALTH-V1-MASTER-VIEW";
pub const DOMAIN_ECDH: &[u8] = b"TON-STEALTH-V1-ECDH";
pub const DOMAIN_TWEAK: &[u8] = b"TON-STEALTH-V1-TWEAK";
pub const DOMAIN_NONCE: &[u8] = b"TON-STEALTH-V1-NONCE";
pub const META_ADDRESS_PREFIX: &str = "st:ton:";

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StealthError {
    #[error("invalid compressed Ed25519 public key")]
    InvalidPublicKey,
    #[error("public key is identity or contains a low-order torsion component")]
    InvalidPointOrder,
    #[error("derived stealth scalar or public key is degenerate (zero/identity)")]
    DegenerateKey,
    #[error("scalar is not canonically reduced modulo Ed25519 group order L")]
    NonCanonicalScalar,
    #[error("invalid stealth meta-address encoding")]
    InvalidMetaAddress,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("randomness generation failed")]
    RngError,
    #[error("invalid bloom filter binary format")]
    InvalidBloomFilter,
    #[error("invalid or corrupted recovery share")]
    InvalidShare,
    #[error("invalid or tampered payment receipt")]
    InvalidReceipt,
}

pub use bloom::ScamBloomFilter;
pub use keys::{StealthKeyPair, StealthMetaAddress};
pub use receipt::{create_payment_receipt, verify_payment_receipt, PaymentReceipt, RECEIPT_PREFIX};
pub use shamir::{combine_shares, split_secret};
pub use stealth::{
    decode_inline_payload, derive_stealth_payment_deterministic, encode_inline_payload,
    generate_stealth_payment, scan_announcement, sign_message_hash, verify_signature_strict,
    Announcement, CompactScanMatch, PreparedScanner, ScannedPayment, StealthPayment,
    StealthSigningKey, COMPACT_ANNOUNCEMENT_LEN, INLINE_PAYLOAD_LEN, INLINE_PAYLOAD_OPCODE,
};
pub use ton_w5::{
    derive_w5_address, derive_w5_address_with_wallet_id, format_user_friendly_address, Network,
    TonAddress, W5_CODE_HASH_HEX, W5_MAINNET_WALLET_ID, W5_TESTNET_WALLET_ID,
};
