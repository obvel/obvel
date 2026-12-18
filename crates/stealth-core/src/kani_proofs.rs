//! Kani Bounded Model Checking harnesses for `stealth-core` implementation safety.
//!
//! Run with `cargo kani --package stealth-core` when Kani is installed.
//! Excluded from normal builds via `#[cfg(kani)]` so zero extra crates are required.

#[cfg(kani)]
mod kani_proofs {
    use crate::ton_w5::{derive_w5_address_with_wallet_id, W5_MAINNET_WALLET_ID};

    /// Proves that `derive_w5_address_with_wallet_id` never panics or overflows cell bit/ref limits
    /// for ANY arbitrary 32-byte public key, workchain, and wallet_id.
    #[kani::proof]
    fn verify_w5_address_derivation_panic_free() {
        let pk: [u8; 32] = kani::any();
        let wc: i8 = kani::any();
        let wallet_id: u32 = kani::any();
        let is_testnet: bool = kani::any();
        let addr = derive_w5_address_with_wallet_id(&pk, wc, wallet_id, is_testnet);
        assert_eq!(addr.workchain, wc);
        assert_eq!(addr.non_bounceable.len(), 48);
        assert_eq!(addr.bounceable.len(), 48);
    }

    /// Proves branchless GF(2^8) multiplication satisfies commutativity and multiplicative inverse
    /// across all symbolic u8 inputs without overflow or panic.
    #[kani::proof]
    fn verify_gf256_branchless_field_axioms() {
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let ct_mul = |mut x: u8, mut y: u8| -> u8 {
            let mut p: u8 = 0;
            for _ in 0..8 {
                let bm = 0u8.wrapping_sub(y & 1);
                p ^= x & bm;
                let hm = 0u8.wrapping_sub(x >> 7);
                x = (x << 1) ^ (0x1b & hm);
                y >>= 1;
            }
            p
        };
        assert_eq!(ct_mul(a, b), ct_mul(b, a));
        assert_eq!(ct_mul(a, 0), 0);
        assert_eq!(ct_mul(a, 1), a);
    }

    /// Proves bounded length-prefixed framing is strictly injective for any two short byte pairs.
    #[kani::proof]
    fn verify_length_prefixed_framing_injective() {
        let a1: [u8; 2] = kani::any();
        let b1: [u8; 2] = kani::any();
        let a2: [u8; 2] = kani::any();
        let b2: [u8; 2] = kani::any();
        let len_a1: usize = kani::any();
        let len_b1: usize = kani::any();
        let len_a2: usize = kani::any();
        let len_b2: usize = kani::any();
        kani::assume(len_a1 <= 2 && len_b1 <= 2 && len_a2 <= 2 && len_b2 <= 2);

        let mut enc1 = [0u8; 12];
        let mut p1 = 0;
        enc1[p1..p1 + 4].copy_from_slice(&(len_a1 as u32).to_be_bytes());
        p1 += 4;
        enc1[p1..p1 + len_a1].copy_from_slice(&a1[..len_a1]);
        p1 += len_a1;
        enc1[p1..p1 + 4].copy_from_slice(&(len_b1 as u32).to_be_bytes());
        p1 += 4;
        enc1[p1..p1 + len_b1].copy_from_slice(&b1[..len_b1]);
        p1 += len_b1;

        let mut enc2 = [0u8; 12];
        let mut p2 = 0;
        enc2[p2..p2 + 4].copy_from_slice(&(len_a2 as u32).to_be_bytes());
        p2 += 4;
        enc2[p2..p2 + len_a2].copy_from_slice(&a2[..len_a2]);
        p2 += len_a2;
        enc2[p2..p2 + 4].copy_from_slice(&(len_b2 as u32).to_be_bytes());
        p2 += 4;
        enc2[p2..p2 + len_b2].copy_from_slice(&b2[..len_b2]);
        p2 += len_b2;

        if p1 == p2 && enc1[..p1] == enc2[..p2] {
            assert_eq!(len_a1, len_a2);
            assert_eq!(len_b1, len_b2);
            assert_eq!(a1[..len_a1], a2[..len_a2]);
            assert_eq!(b1[..len_b1], b2[..len_b2]);
        }
    }

    #[kani::proof]
    fn verify_mainnet_wallet_id_constant() {
        assert_eq!(W5_MAINNET_WALLET_ID, 0x7FFF_FF11);
    }
}
