use serde::{Deserialize, Serialize};
use stealth_core::{
    combine_shares, create_payment_receipt, generate_stealth_payment, scan_announcement,
    sign_message_hash, split_secret, verify_payment_receipt, verify_signature_strict, Announcement,
    Network, ScamBloomFilter, StealthKeyPair, StealthMetaAddress, StealthSigningKey,
};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct WasmKeyBundle {
    meta_address: String,
    spend_scalar_hex: String,
    view_scalar_hex: String,
}

#[derive(Serialize)]
struct WasmStealthInvoice {
    ephemeral_pubkey_hex: String,
    view_tag: u8,
    stealth_pubkey_hex: String,
    raw_address: String,
    non_bounceable: String,
    bounceable: String,
}

#[derive(Deserialize)]
struct WasmAnnouncementInput {
    ephemeral_pubkey_hex: String,
    view_tag: u8,
    stealth_address_hash_hex: Option<String>,
}

#[derive(Serialize)]
struct WasmScanMatch {
    index: usize,
    stealth_pubkey_hex: String,
    tweak_hex: String,
    raw_address: String,
    non_bounceable: String,
    bounceable: String,
}

fn parse_network(is_testnet: bool) -> Network {
    if is_testnet {
        Network::Testnet
    } else {
        Network::Mainnet
    }
}

fn decode_32(hex_str: &str) -> Result<[u8; 32], JsValue> {
    let bytes = hex::decode(hex_str).map_err(|e| JsValue::from_str(&format!("hex error: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| JsValue::from_str("expected exactly 32 bytes"))
}

/// Generates a fresh Stealth Keypair using browser CSPRNG.
/// Store `spend_scalar_hex` and `view_scalar_hex` ONLY in Telegram SecureStorage / Keychain.
#[wasm_bindgen]
pub fn generate_keypair() -> Result<JsValue, JsValue> {
    let kp = StealthKeyPair::generate().map_err(|e| JsValue::from_str(&e.to_string()))?;
    let bundle = WasmKeyBundle {
        meta_address: kp.meta_address().encode(),
        spend_scalar_hex: hex::encode(kp.export_spend_scalar_bytes()),
        view_scalar_hex: hex::encode(kp.export_view_scalar_bytes()),
    };
    serde_wasm_bindgen::to_value(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Deterministically restores a Stealth Keypair from a 32-byte hex master seed.
#[wasm_bindgen]
pub fn keypair_from_seed(seed_hex: &str) -> Result<JsValue, JsValue> {
    let seed = decode_32(seed_hex)?;
    let kp = StealthKeyPair::from_master_seed(&seed)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let bundle = WasmKeyBundle {
        meta_address: kp.meta_address().encode(),
        spend_scalar_hex: hex::encode(kp.export_spend_scalar_bytes()),
        view_scalar_hex: hex::encode(kp.export_view_scalar_bytes()),
    };
    serde_wasm_bindgen::to_value(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Sender-side: creates a one-time TON Wallet W5 stealth address and public announcement from `st:ton:...`.
#[wasm_bindgen]
pub fn create_stealth_payment(meta_address: &str, is_testnet: bool) -> Result<JsValue, JsValue> {
    let meta = StealthMetaAddress::decode(meta_address)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let payment = generate_stealth_payment(&meta, parse_network(is_testnet))
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let out = WasmStealthInvoice {
        ephemeral_pubkey_hex: hex::encode(payment.ephemeral_pubkey),
        view_tag: payment.view_tag,
        stealth_pubkey_hex: hex::encode(payment.stealth_pubkey),
        raw_address: payment.address.raw,
        non_bounceable: payment.address.non_bounceable,
        bounceable: payment.address.bounceable,
    };
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Recipient-side (watch-only safe): scans a batch of announcements in WASM using 1-byte view tags.
#[wasm_bindgen]
pub fn scan_announcements_batch(
    meta_address: &str,
    view_scalar_hex: &str,
    announcements_js: JsValue,
    is_testnet: bool,
) -> Result<JsValue, JsValue> {
    let meta = StealthMetaAddress::decode(meta_address)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let view_bytes = decode_32(view_scalar_hex)?;
    let view_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(view_bytes);
    let net = parse_network(is_testnet);

    let items: Vec<WasmAnnouncementInput> = serde_wasm_bindgen::from_value(announcements_js)
        .map_err(|e| JsValue::from_str(&format!("invalid announcements: {e}")))?;

    let mut matches = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        let eph = match decode_32(&item.ephemeral_pubkey_hex) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let hash = item
            .stealth_address_hash_hex
            .as_deref()
            .and_then(|h| decode_32(h).ok());
        let ann = Announcement {
            ephemeral_pubkey: eph,
            view_tag: item.view_tag,
            stealth_address_hash: hash,
        };
        if let Ok(Some(found)) = scan_announcement(&meta, view_scalar, &ann, net) {
            matches.push(WasmScanMatch {
                index,
                stealth_pubkey_hex: hex::encode(found.stealth_pubkey),
                tweak_hex: hex::encode(found.tweak_bytes),
                raw_address: found.address.raw,
                non_bounceable: found.address.non_bounceable,
                bounceable: found.address.bounceable,
            });
        }
    }

    serde_wasm_bindgen::to_value(&matches).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Signs a 32-byte TON Cell hash for WalletContractV5R1 (compatible with TVM `CHKSIGNU`).
#[wasm_bindgen]
pub fn sign_stealth_ton_hash(
    spend_scalar_hex: &str,
    tweak_hex: &str,
    cell_hash_hex: &str,
) -> Result<String, JsValue> {
    let spend_bytes = decode_32(spend_scalar_hex)?;
    let tweak_bytes = decode_32(tweak_hex)?;
    let msg_hash = decode_32(cell_hash_hex)?;

    let spend_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(spend_bytes);
    let sk = StealthSigningKey::derive(spend_scalar, &tweak_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let sig = sign_message_hash(&sk, &msg_hash);
    Ok(hex::encode(sig))
}

/// Strictly verifies a 64-byte Ed25519 signature against a 32-byte pubkey and 32-byte hash.
#[wasm_bindgen]
pub fn verify_ton_signature(
    pubkey_hex: &str,
    cell_hash_hex: &str,
    signature_hex: &str,
) -> Result<bool, JsValue> {
    let pk = decode_32(pubkey_hex)?;
    let hash = decode_32(cell_hash_hex)?;
    let sig_vec = hex::decode(signature_hex)
        .map_err(|e| JsValue::from_str(&format!("sig hex error: {e}")))?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| JsValue::from_str("signature must be 64 bytes"))?;
    Ok(verify_signature_strict(&pk, &hash, &sig).is_ok())
}

/// Local Tier-1 Bloom filter check for zero-cost, zero-telemetry scam/OFAC screening.
#[wasm_bindgen]
pub fn check_scam_bloom(bloom_bytes: &[u8], address: &str) -> Result<bool, JsValue> {
    let bf = ScamBloomFilter::from_bytes(bloom_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(bf.might_contain(address))
}

/// Builds a compact binary Bloom filter from a list of flagged addresses (for client-side sync or demos).
#[wasm_bindgen]
pub fn build_scam_bloom(addresses_js: JsValue, fp_rate: f64) -> Result<Vec<u8>, JsValue> {
    let items: Vec<String> = serde_wasm_bindgen::from_value(addresses_js)
        .map_err(|e| JsValue::from_str(&format!("invalid address list: {e}")))?;
    let mut bf = ScamBloomFilter::new(items.len().max(64), fp_rate);
    for addr in items {
        bf.insert(&addr);
    }
    Ok(bf.to_bytes())
}

/// Splits a 64-byte key bundle (spend || view hex) into 3 Shamir shares (any 2 reconstruct).
#[wasm_bindgen]
pub fn split_recovery_shares(
    spend_scalar_hex: &str,
    view_scalar_hex: &str,
) -> Result<JsValue, JsValue> {
    let spend = decode_32(spend_scalar_hex)?;
    let view = decode_32(view_scalar_hex)?;
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&spend);
    combined[32..].copy_from_slice(&view);
    let shares = split_secret(&combined, 2, 3).map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_wasm_bindgen::to_value(&shares).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[derive(Serialize)]
struct WasmRecoveredKeys {
    meta_address: String,
    spend_scalar_hex: String,
    view_scalar_hex: String,
}

/// Reconstructs the full key bundle (including `st:ton:...` meta-address) from any 2 valid recovery shares.
#[wasm_bindgen]
pub fn combine_recovery_shares(shares_js: JsValue) -> Result<JsValue, JsValue> {
    let shares: Vec<String> = serde_wasm_bindgen::from_value(shares_js)
        .map_err(|e| JsValue::from_str(&format!("invalid shares: {e}")))?;
    let secret = combine_shares(&shares).map_err(|e| JsValue::from_str(&e.to_string()))?;
    if secret.len() != 64 {
        return Err(JsValue::from_str("reconstructed secret has invalid length"));
    }
    let spend_bytes: [u8; 32] = secret[..32].try_into().unwrap();
    let view_bytes: [u8; 32] = secret[32..64].try_into().unwrap();
    let spend_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(spend_bytes);
    let view_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(view_bytes);
    let spend_pk = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * spend_scalar)
        .compress()
        .to_bytes();
    let view_pk = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * view_scalar)
        .compress()
        .to_bytes();
    let meta = StealthMetaAddress::from_bytes(spend_pk, view_pk)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let out = WasmRecoveredKeys {
        meta_address: meta.encode(),
        spend_scalar_hex: hex::encode(spend_bytes),
        view_scalar_hex: hex::encode(view_bytes),
    };
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Generates a single-payment selective-disclosure receipt (`obvel-rcpt:...`).
/// Proves ownership of ONLY this one stealth address without exposing any other funds.
#[wasm_bindgen]
pub fn create_receipt(
    spend_scalar_hex: &str,
    tweak_hex: &str,
    is_testnet: bool,
    amount: &str,
    note: &str,
    issued_at_sec: f64,
) -> Result<String, JsValue> {
    let spend = decode_32(spend_scalar_hex)?;
    let tweak = decode_32(tweak_hex)?;
    let spend_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(spend);
    let sk = StealthSigningKey::derive(spend_scalar, &tweak)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    create_payment_receipt(
        &sk,
        parse_network(is_testnet),
        amount,
        note,
        issued_at_sec as u64,
    )
    .map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Verifies an `obvel-rcpt:...` payment receipt completely offline inside WASM.
#[wasm_bindgen]
pub fn verify_receipt(encoded_receipt: &str) -> Result<JsValue, JsValue> {
    let receipt = verify_payment_receipt(encoded_receipt)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_wasm_bindgen::to_value(&receipt).map_err(|e| JsValue::from_str(&e.to_string()))
}

