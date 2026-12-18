//! Compact zero-dependency Bloom filter for instant (<0.1ms) local scam/OFAC address screening in WASM.
//!
//! No user address query ever leaves the device for Tier-1 risk screening.

use sha2::{Digest, Sha256};

use crate::StealthError;

const MAGIC: &[u8; 4] = b"TSBF";
const VERSION: u8 = 1;

#[derive(Debug, Clone)]
pub struct ScamBloomFilter {
    num_bits: usize,
    num_hashes: u8,
    bits: Vec<u8>,
}

impl ScamBloomFilter {
    /// Creates an empty Bloom filter sized for `expected_items` and target false-positive rate (e.g. 0.001).
    pub fn new(expected_items: usize, fp_rate: f64) -> Self {
        let n = expected_items.max(16) as f64;
        let p = fp_rate.clamp(1e-6, 0.25);
        let m = (-(n * p.ln()) / (std::f64::consts::LN_2.powi(2))).ceil() as usize;
        let num_bits = m.max(64).next_multiple_of(8);
        let k = ((num_bits as f64 / n) * std::f64::consts::LN_2)
            .round()
            .clamp(1.0, 16.0) as u8;
        Self {
            num_bits,
            num_hashes: k,
            bits: vec![0u8; num_bits / 8],
        }
    }

    /// Inserts a normalized address/identifier (e.g., raw `0:<hex>` or lowercase domain).
    pub fn insert(&mut self, item: &str) {
        let normalized = item.trim().to_ascii_lowercase();
        let (h1, h2) = double_hash(normalized.as_bytes());
        for i in 0..self.num_hashes {
            let bit_idx = (h1.wrapping_add((i as u64).wrapping_mul(h2)) % (self.num_bits as u64)) as usize;
            self.bits[bit_idx / 8] |= 1 << (bit_idx % 8);
        }
    }

    /// Checks whether an address might be in the scam/sanctions set.
    /// Zero false negatives; tiny configurable false positive rate.
    pub fn might_contain(&self, item: &str) -> bool {
        let normalized = item.trim().to_ascii_lowercase();
        let (h1, h2) = double_hash(normalized.as_bytes());
        for i in 0..self.num_hashes {
            let bit_idx = (h1.wrapping_add((i as u64).wrapping_mul(h2)) % (self.num_bits as u64)) as usize;
            if (self.bits[bit_idx / 8] & (1 << (bit_idx % 8))) == 0 {
                return false;
            }
        }
        true
    }

    /// Compact binary serialization: `MAGIC(4) || VERSION(1) || num_hashes(1) || num_bits(4 BE) || bits`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.bits.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(self.num_hashes);
        out.extend_from_slice(&(self.num_bits as u32).to_be_bytes());
        out.extend_from_slice(&self.bits);
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, StealthError> {
        if data.len() < 10 || &data[..4] != MAGIC || data[4] != VERSION {
            return Err(StealthError::InvalidBloomFilter);
        }
        let num_hashes = data[5];
        let num_bits = u32::from_be_bytes(data[6..10].try_into().unwrap()) as usize;
        if num_hashes == 0
            || num_hashes > 32
            || num_bits == 0
            || num_bits > 64_000_000
            || !num_bits.is_multiple_of(8)
        {
            return Err(StealthError::InvalidBloomFilter);
        }
        let expected_len = 10 + (num_bits / 8);
        if data.len() != expected_len {
            return Err(StealthError::InvalidBloomFilter);
        }
        Ok(Self {
            num_bits,
            num_hashes,
            bits: data[10..].to_vec(),
        })
    }
}

fn double_hash(data: &[u8]) -> (u64, u64) {
    let digest = Sha256::digest(data);
    let h1 = u64::from_le_bytes(digest[0..8].try_into().unwrap());
    let h2 = u64::from_le_bytes(digest[8..16].try_into().unwrap()) | 1; // odd step for full cycle
    (h1, h2)
}
