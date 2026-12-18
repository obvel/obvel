//! Pure-Rust TON Cell representation hashing and WalletContractV5R1 (W5) address derivation.
//!
//! Reference:
//! - TON Whitepaper / TVM Cell Representation Hash
//! - `ton-blockchain/wallet-contract-v5` (`WalletContractV5R1`)

use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Canonical WalletContractV5R1 code cell hash (SHA-256).
pub const W5_CODE_HASH_HEX: &str =
    "20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f";

pub const W5_CODE_HASH_BYTES: [u8; 32] = [
    0x20, 0x83, 0x4b, 0x7b, 0x72, 0xb1, 0x12, 0x14, 0x7e, 0x1b, 0x2f, 0xb4, 0x57, 0xb8, 0x4e, 0x74,
    0xd1, 0xa3, 0x0f, 0x04, 0xf7, 0x37, 0xd4, 0xf6, 0x2a, 0x66, 0x8e, 0x95, 0x52, 0xd2, 0xb7, 0x2f,
];

/// Depth of the canonical WalletContractV5R1 code cell (verified directly against `@ton/ton`).
pub const W5_CODE_DEPTH: u16 = 6;

/// Default Mainnet wallet_id = (-239 as u32) ^ 0x8000_0000 = 0x7FFF_FF11 (2147483409).
pub const W5_MAINNET_WALLET_ID: u32 = 0x7FFF_FF11;

/// Default Testnet wallet_id = (-3 as u32) ^ 0x8000_0000 = 0x7FFF_FFFD (2147483645).
pub const W5_TESTNET_WALLET_ID: u32 = 0x7FFF_FFFD;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    Mainnet,
    Testnet,
}

impl Network {
    pub fn default_w5_wallet_id(self) -> u32 {
        match self {
            Network::Mainnet => W5_MAINNET_WALLET_ID,
            Network::Testnet => W5_TESTNET_WALLET_ID,
        }
    }

    pub fn is_testnet(self) -> bool {
        matches!(self, Network::Testnet)
    }
}

/// Derived TON address in raw and user-friendly formats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TonAddress {
    pub workchain: i8,
    pub hash: [u8; 32],
    /// Raw format: `0:<64-hex>`
    pub raw: String,
    /// User-friendly non-bounceable address (`UQ...` on mainnet, `0Q...` on testnet) — recommended for fresh undeployed stealth wallets!
    pub non_bounceable: String,
    /// User-friendly bounceable address (`EQ...` on mainnet, `kQ...` on testnet)
    pub bounceable: String,
}

/// Minimal bit-level TVM Cell Builder for deterministic representation hashing.
#[derive(Debug, Clone)]
pub struct BitBuilder {
    bits: Vec<bool>,
}

impl BitBuilder {
    pub fn new() -> Self {
        Self { bits: Vec::new() }
    }

    pub fn bit_len(&self) -> usize {
        self.bits.len()
    }

    pub fn store_bit(&mut self, bit: bool) -> &mut Self {
        self.bits.push(bit);
        self
    }

    pub fn store_uint(&mut self, value: u64, bit_len: usize) -> &mut Self {
        assert!(bit_len <= 64, "store_uint bit_len must be <= 64");
        for i in (0..bit_len).rev() {
            self.bits.push(((value >> i) & 1) == 1);
        }
        self
    }

    pub fn store_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        for &b in bytes {
            for i in (0..8).rev() {
                self.bits.push(((b >> i) & 1) == 1);
            }
        }
        self
    }

    /// Computes TVM ordinary cell representation hash given child `(depth, hash)` pairs.
    pub fn hash_with_refs(&self, refs: &[(u16, [u8; 32])]) -> (u16, [u8; 32]) {
        let bit_len = self.bits.len();
        assert!(bit_len <= 1023, "TON cell bit limit exceeded");
        assert!(refs.len() <= 4, "TON cell ref limit exceeded");

        let d1 = refs.len() as u8;
        let full_bytes = bit_len / 8;
        let ceil_bytes = bit_len.div_ceil(8);
        let d2 = (full_bytes + ceil_bytes) as u8;

        // Pack bits into bytes; if bit_len % 8 != 0, append completion tag `1` + zero padding.
        let mut data = vec![0u8; ceil_bytes];
        for (idx, &b) in self.bits.iter().enumerate() {
            if b {
                data[idx / 8] |= 1 << (7 - (idx % 8));
            }
        }
        if !bit_len.is_multiple_of(8) {
            let rem = bit_len % 8;
            data[full_bytes] |= 1 << (7 - rem);
        }

        let mut hasher = Sha256::new();
        hasher.update([d1, d2]);
        hasher.update(&data);

        let mut max_child_depth: u16 = 0;
        for &(depth, _) in refs {
            hasher.update(depth.to_be_bytes());
            if depth >= max_child_depth {
                max_child_depth = depth + 1;
            }
        }
        for (_, h) in refs {
            hasher.update(h);
        }

        let hash: [u8; 32] = hasher.finalize().into();
        (max_child_depth, hash)
    }
}

impl Default for BitBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes `WalletContractV5R1` StateInit hash and TON address for a given 32-byte Ed25519 public key.
///
/// Uses `code_depth` and `code_hash` of canonical `WalletContractV5R1` (verified against `@ton/ton`).
pub fn derive_w5_address_with_code(
    public_key: &[u8; 32],
    network: Network,
    code_depth: u16,
    code_hash: [u8; 32],
) -> TonAddress {
    let wallet_id = network.default_w5_wallet_id();

    // ContractState TL-B:
    // is_signature_allowed:(## 1) = 1
    // seqno:(## 32) = 0
    // wallet_id:(## 32)
    // public_key:(## 256)
    // extensions_dict:(HashmapE 256 int1) = 0 (empty)
    let mut data_cell = BitBuilder::new();
    data_cell
        .store_bit(true)
        .store_uint(0, 32)
        .store_uint(wallet_id as u64, 32)
        .store_bytes(public_key)
        .store_bit(false);
    let (data_depth, data_hash) = data_cell.hash_with_refs(&[]);

    // StateInit TL-B:
    // split_depth:(Maybe (## 5)) = 0
    // special:(Maybe TickTock)   = 0
    // code:(Maybe ^Cell)         = 1 (ref 0)
    // data:(Maybe ^Cell)         = 1 (ref 1)
    // library:(Maybe ^Cell)      = 0
    let mut state_init = BitBuilder::new();
    state_init
        .store_bit(false)
        .store_bit(false)
        .store_bit(true)
        .store_bit(true)
        .store_bit(false);
    let (_, addr_hash) = state_init.hash_with_refs(&[(code_depth, code_hash), (data_depth, data_hash)]);

    let workchain: i8 = 0;
    let raw = format!("{}:{}", workchain, hex::encode(addr_hash));
    let non_bounceable = format_user_friendly_address(workchain, &addr_hash, false, network.is_testnet());
    let bounceable = format_user_friendly_address(workchain, &addr_hash, true, network.is_testnet());

    TonAddress {
        workchain,
        hash: addr_hash,
        raw,
        non_bounceable,
        bounceable,
    }
}

pub fn derive_w5_address(public_key: &[u8; 32], network: Network) -> TonAddress {
    derive_w5_address_with_code(public_key, network, W5_CODE_DEPTH, W5_CODE_HASH_BYTES)
}

/// Derives a `WalletContractV5R1` address with explicit `workchain`, `wallet_id`, and `is_testnet`
/// flag for SDK consumers using custom subwallet IDs.
pub fn derive_w5_address_with_wallet_id(
    public_key: &[u8; 32],
    workchain: i8,
    wallet_id: u32,
    is_testnet: bool,
) -> TonAddress {
    let mut data_cell = BitBuilder::new();
    data_cell
        .store_bit(true)
        .store_uint(0, 32)
        .store_uint(wallet_id as u64, 32)
        .store_bytes(public_key)
        .store_bit(false);
    let (data_depth, data_hash) = data_cell.hash_with_refs(&[]);

    let mut state_init = BitBuilder::new();
    state_init
        .store_bit(false)
        .store_bit(false)
        .store_bit(true)
        .store_bit(true)
        .store_bit(false);
    let (_, addr_hash) =
        state_init.hash_with_refs(&[(W5_CODE_DEPTH, W5_CODE_HASH_BYTES), (data_depth, data_hash)]);

    let raw = format!("{}:{}", workchain, hex::encode(addr_hash));
    let non_bounceable = format_user_friendly_address(workchain, &addr_hash, false, is_testnet);
    let bounceable = format_user_friendly_address(workchain, &addr_hash, true, is_testnet);

    TonAddress {
        workchain,
        hash: addr_hash,
        raw,
        non_bounceable,
        bounceable,
    }
}

/// Formats a standard TON user-friendly base64url address with CRC16-CCITT (XMODEM).
pub fn format_user_friendly_address(
    workchain: i8,
    hash: &[u8; 32],
    bounceable: bool,
    testnet: bool,
) -> String {
    let mut tag: u8 = if bounceable { 0x11 } else { 0x51 };
    if testnet {
        tag |= 0x80;
    }

    let mut payload = [0u8; 36];
    payload[0] = tag;
    payload[1] = workchain as u8;
    payload[2..34].copy_from_slice(hash);

    let crc = crc16_xmodem(&payload[..34]);
    payload[34] = (crc >> 8) as u8;
    payload[35] = (crc & 0xFF) as u8;

    URL_SAFE.encode(payload)
}

pub(crate) fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}
