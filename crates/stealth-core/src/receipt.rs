//! Single-Payment Selective Disclosure Receipts (`obvel-rcpt:...`).
//!
//! Proves cryptographic ownership of ONE specific stealth Wallet W5 address (for an accountant,
//! client, or exchange compliance check) WITHOUT revealing the user's master spend key,
//! view key, or any other stealth payments.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    stealth::{sign_message_hash, verify_signature_strict, StealthSigningKey},
    ton_w5::{derive_w5_address, Network},
    StealthError,
};

pub const RECEIPT_PREFIX: &str = "obvel-rcpt:";
const RECEIPT_DOMAIN_V2: &[u8] = b"TON-STEALTH-V2-RECEIPT";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentReceipt {
    pub version: u8,
    pub network: String,
    pub address: String,
    pub stealth_pubkey_hex: String,
    pub amount: String,
    pub note: String,
    pub issued_at: u64,
    pub signature_hex: String,
}

#[inline]
fn update_length_prefixed(h: &mut Sha256, bytes: &[u8]) {
    h.update((bytes.len() as u32).to_be_bytes());
    h.update(bytes);
}

/// Unambiguous length-prefixed receipt signing digest (prevents cross-field delimiter collisions).
fn receipt_signing_digest(
    version: u8,
    network: &str,
    address: &str,
    stealth_pubkey: &[u8; 32],
    amount: &str,
    note: &str,
    issued_at: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(RECEIPT_DOMAIN_V2);
    h.update([version]);
    update_length_prefixed(&mut h, network.as_bytes());
    update_length_prefixed(&mut h, address.as_bytes());
    h.update(stealth_pubkey);
    update_length_prefixed(&mut h, amount.as_bytes());
    update_length_prefixed(&mut h, note.as_bytes());
    h.update(issued_at.to_be_bytes());
    h.finalize().into()
}

/// Signs a single-payment ownership receipt using ONLY the one-time stealth key.
/// Never embeds or leaks `spend_scalar` or `view_scalar`.
pub fn create_payment_receipt(
    signing_key: &StealthSigningKey,
    network: Network,
    amount: &str,
    note: &str,
    issued_at: u64,
) -> Result<String, StealthError> {
    let pk = signing_key.public_key();
    let ton_addr = derive_w5_address(&pk, network);
    let net_str = match network {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
    };

    let version = 2u8;
    let digest = receipt_signing_digest(
        version,
        net_str,
        &ton_addr.non_bounceable,
        &pk,
        amount,
        note,
        issued_at,
    );
    let sig = sign_message_hash(signing_key, &digest);

    let receipt = PaymentReceipt {
        version,
        network: net_str.to_string(),
        address: ton_addr.non_bounceable,
        stealth_pubkey_hex: hex::encode(pk),
        amount: amount.to_string(),
        note: note.to_string(),
        issued_at,
        signature_hex: hex::encode(sig),
    };

    let json = serde_json::to_vec(&receipt).map_err(|_| StealthError::InvalidReceipt)?;
    Ok(format!("{}{}", RECEIPT_PREFIX, URL_SAFE_NO_PAD.encode(json)))
}

/// Verifies an `obvel-rcpt:...` receipt offline:
/// 1. Decodes payload,
/// 2. Re-derives the exact TON Wallet W5 address from `stealth_pubkey` and asserts it matches `address`,
/// 3. Strictly verifies the Ed25519 signature over the canonical length-prefixed receipt digest.
pub fn verify_payment_receipt(encoded: &str) -> Result<PaymentReceipt, StealthError> {
    let body = encoded
        .trim()
        .strip_prefix(RECEIPT_PREFIX)
        .ok_or(StealthError::InvalidReceipt)?;
    let raw = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| StealthError::InvalidReceipt)?;
    let receipt: PaymentReceipt =
        serde_json::from_slice(&raw).map_err(|_| StealthError::InvalidReceipt)?;

    if receipt.version != 2 {
        return Err(StealthError::InvalidReceipt);
    }

    let network = match receipt.network.as_str() {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        _ => return Err(StealthError::InvalidReceipt),
    };

    let pk_vec = hex::decode(&receipt.stealth_pubkey_hex).map_err(|_| StealthError::InvalidReceipt)?;
    let pk: [u8; 32] = pk_vec.try_into().map_err(|_| StealthError::InvalidReceipt)?;

    let sig_vec = hex::decode(&receipt.signature_hex).map_err(|_| StealthError::InvalidReceipt)?;
    let sig: [u8; 64] = sig_vec.try_into().map_err(|_| StealthError::InvalidReceipt)?;

    // Cryptographically prove the claimed TON W5 address belongs to this exact pubkey
    let derived = derive_w5_address(&pk, network);
    if derived.non_bounceable != receipt.address {
        return Err(StealthError::InvalidReceipt);
    }

    let digest = receipt_signing_digest(
        receipt.version,
        &receipt.network,
        &receipt.address,
        &pk,
        &receipt.amount,
        &receipt.note,
        receipt.issued_at,
    );
    verify_signature_strict(&pk, &digest, &sig).map_err(|_| StealthError::InvalidReceipt)?;

    Ok(receipt)
}
