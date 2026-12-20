use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize};
use stealth_core::{
    combine_shares, create_payment_receipt, decode_inline_payload,
    derive_stealth_payment_deterministic, encode_inline_payload, generate_stealth_payment,
    sign_message_hash, split_secret, verify_payment_receipt, verify_signature_strict, Announcement,
    Network, PreparedScanner, ScamBloomFilter, StealthKeyPair, StealthMetaAddress,
    StealthSigningKey,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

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

#[derive(Serialize)]
struct WasmRecoveredKeys {
    meta_address: String,
    spend_scalar_hex: String,
    view_scalar_hex: String,
}

fn parse_network(is_testnet: bool) -> Network {
    if is_testnet {
        Network::Testnet
    } else {
        Network::Mainnet
    }
}

fn decode_32(hex_str: &str) -> Result<[u8; 32], JsValue> {
    let mut bytes =
        hex::decode(hex_str).map_err(|e| JsValue::from_str(&format!("hex error: {e}")))?;
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err(JsValue::from_str("expected exactly 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

fn decode_canonical_scalar(hex_str: &str) -> Result<Scalar, JsValue> {
    let mut bytes = decode_32(hex_str)?;
    let opt = Scalar::from_canonical_bytes(bytes);
    bytes.zeroize();
    if bool::from(opt.is_none()) {
        return Err(JsValue::from_str("non-canonical scalar (>= L)"));
    }
    let s = opt.unwrap();
    if s == Scalar::ZERO {
        return Err(JsValue::from_str("zero scalar rejected"));
    }
    Ok(s)
}

/// Hardened WASM-resident key session.
/// Keeps `spend_scalar` and `view_scalar` inside WASM linear memory (zeroized on `free()`)
/// so scanning and signing do not allocate immutable JS secret strings on every call.
#[wasm_bindgen]
pub struct WasmStealthSession {
    keypair: StealthKeyPair,
    scanner: PreparedScanner,
}

#[wasm_bindgen]
impl WasmStealthSession {
    #[wasm_bindgen(constructor)]
    pub fn generate() -> Result<WasmStealthSession, JsValue> {
        let keypair = StealthKeyPair::generate().map_err(|e| JsValue::from_str(&e.to_string()))?;
        let scanner = PreparedScanner::new(keypair.meta_address(), keypair.view_scalar())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self { keypair, scanner })
    }

    pub fn from_seed_bytes(seed: &[u8]) -> Result<WasmStealthSession, JsValue> {
        if seed.len() != 32 {
            return Err(JsValue::from_str("seed must be exactly 32 bytes"));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(seed);
        let kp_res = StealthKeyPair::from_master_seed(&arr);
        arr.zeroize();
        let keypair = kp_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
        let scanner = PreparedScanner::new(keypair.meta_address(), keypair.view_scalar())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self { keypair, scanner })
    }

    pub fn from_scalars(spend_bytes: &[u8], view_bytes: &[u8]) -> Result<WasmStealthSession, JsValue> {
        if spend_bytes.len() != 32 || view_bytes.len() != 32 {
            return Err(JsValue::from_str("scalars must be 32 bytes each"));
        }
        let mut s = [0u8; 32];
        let mut v = [0u8; 32];
        s.copy_from_slice(spend_bytes);
        v.copy_from_slice(view_bytes);
        let kp_res = StealthKeyPair::from_scalar_bytes(s, v);
        s.zeroize();
        v.zeroize();
        let keypair = kp_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
        let scanner = PreparedScanner::new(keypair.meta_address(), keypair.view_scalar())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self { keypair, scanner })
    }

    pub fn meta_address(&self) -> String {
        self.keypair.meta_address().encode()
    }

    /// Scans packed 65-byte records (`eph[32] || view_tag[1] || addr_hash[32]`) without exposing view key to JS.
    pub fn scan_compact(&self, packed: &[u8], is_testnet: bool) -> Result<JsValue, JsValue> {
        let found = self
            .scanner
            .scan_compact_batch(packed, parse_network(is_testnet))
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let out: Vec<WasmScanMatch> = found
            .into_iter()
            .map(|m| WasmScanMatch {
                index: m.index,
                stealth_pubkey_hex: hex::encode(m.payment.stealth_pubkey),
                tweak_hex: hex::encode(m.payment.tweak_bytes),
                raw_address: m.payment.address.raw,
                non_bounceable: m.payment.address.non_bounceable,
                bounceable: m.payment.address.bounceable,
            })
            .collect();
        serde_wasm_bindgen::to_value(&out).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Signs a 32-byte TON Cell hash using the WASM-resident spend key (returns 64 raw signature bytes).
    pub fn sign_cell_hash(&self, tweak: &[u8], cell_hash: &[u8]) -> Result<Vec<u8>, JsValue> {
        if tweak.len() != 32 || cell_hash.len() != 32 {
            return Err(JsValue::from_str("tweak and cell_hash must be 32 bytes each"));
        }
        let mut t = [0u8; 32];
        t.copy_from_slice(tweak);
        let sk_res = StealthSigningKey::derive(self.keypair.spend_scalar(), &t);
        t.zeroize();
        let sk = sk_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
        let sig = sign_message_hash(&sk, cell_hash);
        Ok(sig.to_vec())
    }
}

/// Generates a fresh Stealth Keypair using browser CSPRNG.
/// Store `spend_scalar_hex` and `view_scalar_hex` ONLY in hardware-backed SecureStorage.
#[wasm_bindgen]
pub fn generate_keypair() -> Result<JsValue, JsValue> {
    let kp = StealthKeyPair::generate().map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut spend = kp.export_spend_scalar_bytes();
    let mut view = kp.export_view_scalar_bytes();
    let bundle = WasmKeyBundle {
        meta_address: kp.meta_address().encode(),
        spend_scalar_hex: hex::encode(spend),
        view_scalar_hex: hex::encode(view),
    };
    spend.zeroize();
    view.zeroize();
    serde_wasm_bindgen::to_value(&bundle).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Deterministically restores a Stealth Keypair from a 32-byte hex master seed.
#[wasm_bindgen]
pub fn keypair_from_seed(seed_hex: &str) -> Result<JsValue, JsValue> {
    let mut seed = decode_32(seed_hex)?;
    let kp_res = StealthKeyPair::from_master_seed(&seed);
    seed.zeroize();
    let kp = kp_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut spend = kp.export_spend_scalar_bytes();
    let mut view = kp.export_view_scalar_bytes();
    let bundle = WasmKeyBundle {
        meta_address: kp.meta_address().encode(),
        spend_scalar_hex: hex::encode(spend),
        view_scalar_hex: hex::encode(view),
    };
    spend.zeroize();
    view.zeroize();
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

/// Deterministic sender derivation for cross-language test vector verification.
#[wasm_bindgen]
pub fn create_stealth_payment_deterministic(
    meta_address: &str,
    ephemeral_scalar_hex: &str,
    is_testnet: bool,
) -> Result<JsValue, JsValue> {
    let meta = StealthMetaAddress::decode(meta_address)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut r = decode_canonical_scalar(ephemeral_scalar_hex)?;
    let res = derive_stealth_payment_deterministic(&meta, r, parse_network(is_testnet));
    r.zeroize();
    let payment = res.map_err(|e| JsValue::from_str(&e.to_string()))?;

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

/// Recipient-side (watch-only safe): scans a batch of JSON announcements using PreparedScanner.
#[wasm_bindgen]
pub fn scan_announcements_batch(
    meta_address: &str,
    view_scalar_hex: &str,
    announcements_js: JsValue,
    is_testnet: bool,
) -> Result<JsValue, JsValue> {
    let meta = StealthMetaAddress::decode(meta_address)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut view_scalar = decode_canonical_scalar(view_scalar_hex)?;
    let scanner_res = PreparedScanner::new(meta, view_scalar);
    view_scalar.zeroize();
    let scanner = scanner_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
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
        if let Ok(Some(found)) = scanner.scan_one(&ann, net) {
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

/// High-throughput compact binary batch scanner: accepts a contiguous `Uint8Array` of 65-byte records
/// (`ephemeral_pubkey[32] || view_tag[1] || stealth_address_hash[32]`), eliminating JSON/hex marshaling.
#[wasm_bindgen]
pub fn scan_announcements_compact(
    meta_address: &str,
    view_scalar_hex: &str,
    packed_bytes: &[u8],
    is_testnet: bool,
) -> Result<JsValue, JsValue> {
    let meta = StealthMetaAddress::decode(meta_address)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    let mut view_scalar = decode_canonical_scalar(view_scalar_hex)?;
    let scanner_res = PreparedScanner::new(meta, view_scalar);
    view_scalar.zeroize();
    let scanner = scanner_res.map_err(|e| JsValue::from_str(&e.to_string()))?;

    let found = scanner
        .scan_compact_batch(packed_bytes, parse_network(is_testnet))
        .map_err(|e| JsValue::from_str(&e.to_string()))?;

    let out: Vec<WasmScanMatch> = found
        .into_iter()
        .map(|m| WasmScanMatch {
            index: m.index,
            stealth_pubkey_hex: hex::encode(m.payment.stealth_pubkey),
            tweak_hex: hex::encode(m.payment.tweak_bytes),
            raw_address: m.payment.address.raw,
            non_bounceable: m.payment.address.non_bounceable,
            bounceable: m.payment.address.bounceable,
        })
        .collect();

    serde_wasm_bindgen::to_value(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Signs a 32-byte TON Cell hash for WalletContractV5R1 (compatible with TVM `CHKSIGNU`).
#[wasm_bindgen]
pub fn sign_stealth_ton_hash(
    spend_scalar_hex: &str,
    tweak_hex: &str,
    cell_hash_hex: &str,
) -> Result<String, JsValue> {
    let mut spend_scalar = decode_canonical_scalar(spend_scalar_hex)?;
    let mut tweak_bytes = decode_32(tweak_hex)?;
    let msg_hash = decode_32(cell_hash_hex)?;

    let sk_res = StealthSigningKey::derive(spend_scalar, &tweak_bytes);
    spend_scalar.zeroize();
    tweak_bytes.zeroize();

    let sk = sk_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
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

/// Local Tier-1 Bloom filter check for zero-cost, zero-telemetry scam screening.
#[wasm_bindgen]
pub fn check_scam_bloom(bloom_bytes: &[u8], address: &str) -> Result<bool, JsValue> {
    let bf = ScamBloomFilter::from_bytes(bloom_bytes)
        .map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(bf.might_contain(address))
}

/// Builds a compact binary Bloom filter from a list of flagged addresses.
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
    let mut spend = decode_32(spend_scalar_hex)?;
    let mut view = decode_32(view_scalar_hex)?;
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&spend);
    combined[32..].copy_from_slice(&view);
    spend.zeroize();
    view.zeroize();

    let shares_res = split_secret(&combined, 2, 3);
    combined.zeroize();
    let shares = shares_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
    serde_wasm_bindgen::to_value(&shares).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Reconstructs the full key bundle (including `st:ton:...` meta-address) from any 2 valid recovery shares.
#[wasm_bindgen]
pub fn combine_recovery_shares(shares_js: JsValue) -> Result<JsValue, JsValue> {
    let shares: Vec<String> = serde_wasm_bindgen::from_value(shares_js)
        .map_err(|e| JsValue::from_str(&format!("invalid shares: {e}")))?;
    let mut secret = combine_shares(&shares).map_err(|e| JsValue::from_str(&e.to_string()))?;
    if secret.len() != 64 {
        secret.zeroize();
        return Err(JsValue::from_str("reconstructed secret has invalid length"));
    }
    let mut spend_bytes = [0u8; 32];
    let mut view_bytes = [0u8; 32];
    spend_bytes.copy_from_slice(&secret[..32]);
    view_bytes.copy_from_slice(&secret[32..64]);
    secret.zeroize();

    let kp_res = StealthKeyPair::from_scalar_bytes(spend_bytes, view_bytes);
    let out = match kp_res {
        Ok(kp) => {
            let res = WasmRecoveredKeys {
                meta_address: kp.meta_address().encode(),
                spend_scalar_hex: hex::encode(spend_bytes),
                view_scalar_hex: hex::encode(view_bytes),
            };
            spend_bytes.zeroize();
            view_bytes.zeroize();
            res
        }
        Err(e) => {
            spend_bytes.zeroize();
            view_bytes.zeroize();
            return Err(JsValue::from_str(&e.to_string()));
        }
    };
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}

/// Generates a single-payment selective-disclosure receipt (`obvel-rcpt:...`).
#[wasm_bindgen]
pub fn create_receipt(
    spend_scalar_hex: &str,
    tweak_hex: &str,
    is_testnet: bool,
    amount: &str,
    note: &str,
    issued_at_sec: f64,
) -> Result<String, JsValue> {
    let mut spend_scalar = decode_canonical_scalar(spend_scalar_hex)?;
    let mut tweak = decode_32(tweak_hex)?;
    let sk_res = StealthSigningKey::derive(spend_scalar, &tweak);
    spend_scalar.zeroize();
    tweak.zeroize();

    let sk = sk_res.map_err(|e| JsValue::from_str(&e.to_string()))?;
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

/// Encodes a 38-byte Mode A inline stealth announcement (`0x53544549 || 0x01 || view_tag || R_eph`)
/// suitable for TEP-74 `forward_payload` or TON transfer bodies (zero extra registry tx).
#[wasm_bindgen]
pub fn encode_inline_stealth_payload(
    ephemeral_pubkey_hex: &str,
    view_tag: u8,
) -> Result<Vec<u8>, JsValue> {
    let eph = decode_32(ephemeral_pubkey_hex)?;
    Ok(encode_inline_payload(&eph, view_tag).to_vec())
}

/// Decodes a Mode A inline stealth payload into `{ ephemeral_pubkey_hex, view_tag }`.
#[wasm_bindgen]
pub fn decode_inline_stealth_payload(payload_bytes: &[u8]) -> Result<JsValue, JsValue> {
    let ann =
        decode_inline_payload(payload_bytes).map_err(|e| JsValue::from_str(&e.to_string()))?;
    #[derive(Serialize)]
    struct InlineDecoded {
        ephemeral_pubkey_hex: String,
        view_tag: u8,
    }
    let out = InlineDecoded {
        ephemeral_pubkey_hex: hex::encode(ann.ephemeral_pubkey),
        view_tag: ann.view_tag,
    };
    serde_wasm_bindgen::to_value(&out).map_err(|e| JsValue::from_str(&e.to_string()))
}
