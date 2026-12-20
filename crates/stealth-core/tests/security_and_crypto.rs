use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION},
    scalar::Scalar,
};
use proptest::prelude::*;
use stealth_core::{
    derive_stealth_payment_deterministic, generate_stealth_payment, scan_announcement,
    sign_message_hash, verify_signature_strict, Announcement, Network, ScamBloomFilter,
    StealthError, StealthKeyPair, StealthMetaAddress, StealthSigningKey,
};

#[test]
fn end_to_end_stealth_send_scan_sign_verify() {
    let seed = [0x42u8; 32];
    let recipient = StealthKeyPair::from_master_seed(&seed).expect("valid keypair");
    let meta = recipient.meta_address();

    // Meta-address string roundtrip
    let encoded = meta.encode();
    assert!(encoded.starts_with("st:ton:"));
    let decoded = StealthMetaAddress::decode(&encoded).expect("decode meta");
    assert_eq!(meta, decoded);

    // Sender generates one-time stealth Wallet W5 address
    let payment = generate_stealth_payment(&decoded, Network::Mainnet).expect("generate payment");
    assert_ne!(payment.stealth_pubkey, meta.spend_pubkey);
    assert!(payment.address.non_bounceable.starts_with("UQ"));
    assert!(payment.address.bounceable.starts_with("EQ"));

    // Recipient scans using ONLY view key (watch-only)
    let ann = Announcement {
        ephemeral_pubkey: payment.ephemeral_pubkey,
        view_tag: payment.view_tag,
        stealth_address_hash: Some(payment.address.hash),
    };
    let scanned = scan_announcement(&meta, recipient.view_scalar(), &ann, Network::Mainnet)
        .expect("scan ok")
        .expect("must match recipient");
    assert_eq!(scanned.stealth_pubkey, payment.stealth_pubkey);
    assert_eq!(scanned.address, payment.address);

    // Unrelated third party must NOT match
    let stranger = StealthKeyPair::from_master_seed(&[0x99u8; 32]).unwrap();
    let stranger_scan = scan_announcement(
        &stranger.meta_address(),
        stranger.view_scalar(),
        &ann,
        Network::Mainnet,
    )
    .expect("stranger scan ok");
    assert!(stranger_scan.is_none());

    // Recipient derives one-time raw-scalar Ed25519 signing key and signs a 32-byte TON Cell hash
    let signing_key =
        StealthSigningKey::derive(recipient.spend_scalar(), &scanned.tweak_bytes).unwrap();
    assert_eq!(signing_key.public_key(), payment.stealth_pubkey);

    let fake_ton_cell_hash = [0xABu8; 32];
    let signature = sign_message_hash(&signing_key, &fake_ton_cell_hash);

    // Must pass RFC 8032 strict verification (matching TVM CHKSIGNU)
    verify_signature_strict(&payment.stealth_pubkey, &fake_ton_cell_hash, &signature)
        .expect("strict Ed25519 verification must pass");

    // Tampered message must fail
    let mut bad_hash = fake_ton_cell_hash;
    bad_hash[0] ^= 0x01;
    assert_eq!(
        verify_signature_strict(&payment.stealth_pubkey, &bad_hash, &signature),
        Err(StealthError::InvalidSignature)
    );
}

#[test]
fn rejects_small_order_and_torsion_contaminated_points() {
    let valid_kp = StealthKeyPair::from_master_seed(&[0x11u8; 32]).unwrap();
    let valid_pk = valid_kp.meta_address().spend_pubkey;

    // All 8 low-order torsion points (including identity!) MUST be rejected
    for torsion_pt in EIGHT_TORSION.iter() {
        let bad_bytes = torsion_pt.compress().to_bytes();
        assert_eq!(
            StealthMetaAddress::from_bytes(bad_bytes, valid_pk),
            Err(StealthError::InvalidPointOrder)
        );
        assert_eq!(
            StealthMetaAddress::from_bytes(valid_pk, bad_bytes),
            Err(StealthError::InvalidPointOrder)
        );

        // Also reject valid prime-order point + non-identity torsion point (small-subgroup attack!)
        let contaminated = (ED25519_BASEPOINT_POINT * Scalar::from(7u64) + torsion_pt)
            .compress()
            .to_bytes();
        if torsion_pt != &EIGHT_TORSION[0] {
            assert_eq!(
                StealthMetaAddress::from_bytes(valid_pk, contaminated),
                Err(StealthError::InvalidPointOrder)
            );
        }
    }
}

#[test]
fn view_tag_mismatch_fast_rejects() {
    let recipient = StealthKeyPair::from_master_seed(&[0x22u8; 32]).unwrap();
    let meta = recipient.meta_address();
    let payment = generate_stealth_payment(&meta, Network::Testnet).unwrap();
    assert!(payment.address.non_bounceable.starts_with("0Q"));
    assert!(payment.address.bounceable.starts_with("kQ"));

    let wrong_tag = Announcement {
        ephemeral_pubkey: payment.ephemeral_pubkey,
        view_tag: payment.view_tag.wrapping_add(1),
        stealth_address_hash: Some(payment.address.hash),
    };
    let res = scan_announcement(&meta, recipient.view_scalar(), &wrong_tag, Network::Testnet).unwrap();
    assert!(res.is_none());
}

#[test]
fn matches_official_ton_sdk_wallet_v5r1_vectors() {
    let pk = [0x42u8; 32];

    let mainnet = stealth_core::derive_w5_address(&pk, Network::Mainnet);
    assert_eq!(
        mainnet.raw,
        "0:cb816f257a3e86f3e1f1309b52768fafe78ce70090d062f865766f4c4162a81f"
    );
    assert_eq!(
        mainnet.non_bounceable,
        "UQDLgW8lej6G8-HxMJtSdo-v54znAJDQYvhldm9MQWKoH0nB"
    );
    assert_eq!(
        mainnet.bounceable,
        "EQDLgW8lej6G8-HxMJtSdo-v54znAJDQYvhldm9MQWKoHxQE"
    );

    let testnet = stealth_core::derive_w5_address(&pk, Network::Testnet);
    assert_eq!(
        testnet.raw,
        "0:f0c20f0caeec2ce12899e4ec64d9eb27ad4a796ef53565c1724908e538806be6"
    );
    assert_eq!(
        testnet.non_bounceable,
        "0QDwwg8Mruws4SiZ5Oxk2esnrUp5bvU1ZcFySQjlOIBr5rHB"
    );
}

#[test]
fn shamir_2_of_3_reconstructs_and_detects_tampering() {
    let secret = [0x5Au8; 64];
    let shares = stealth_core::split_secret(&secret, 2, 3).expect("split 2-of-3");
    assert_eq!(shares.len(), 3);

    // Every pair of 2 shares must reconstruct the exact 64-byte secret
    for (i, j) in [(0, 1), (0, 2), (1, 2)] {
        let recovered = stealth_core::combine_shares(&[shares[i].clone(), shares[j].clone()])
            .expect("combine pair");
        assert_eq!(recovered.as_slice(), &secret);
    }

    // 1 share must fail
    assert_eq!(
        stealth_core::combine_shares(&[shares[0].clone()]),
        Err(StealthError::InvalidShare)
    );

    // Duplicate share must fail
    assert_eq!(
        stealth_core::combine_shares(&[shares[0].clone(), shares[0].clone()]),
        Err(StealthError::InvalidShare)
    );

    // Tampered share must fail checksum verification
    let mut corrupted = shares[1].clone();
    corrupted.pop();
    corrupted.push(if shares[1].ends_with('A') { 'B' } else { 'A' });
    assert_eq!(
        stealth_core::combine_shares(&[shares[0].clone(), corrupted]),
        Err(StealthError::InvalidShare)
    );
}

#[test]
fn single_payment_receipt_verifies_and_rejects_tampering() {
    let kp = StealthKeyPair::from_master_seed(&[0x77u8; 32]).unwrap();
    let meta = kp.meta_address();
    let pay = generate_stealth_payment(&meta, Network::Mainnet).unwrap();
    let ann = Announcement {
        ephemeral_pubkey: pay.ephemeral_pubkey,
        view_tag: pay.view_tag,
        stealth_address_hash: Some(pay.address.hash),
    };
    let scanned = scan_announcement(&meta, kp.view_scalar(), &ann, Network::Mainnet)
        .unwrap()
        .unwrap();
    let sk = StealthSigningKey::derive(kp.spend_scalar(), &scanned.tweak_bytes).unwrap();

    let encoded =
        stealth_core::create_payment_receipt(&sk, Network::Mainnet, "125.00", "Design sprint", 1766000000)
            .expect("create receipt");
    assert!(encoded.starts_with("obvel-rcpt:"));

    let verified = stealth_core::verify_payment_receipt(&encoded).expect("verify receipt");
    assert_eq!(verified.address, pay.address.non_bounceable);
    assert_eq!(verified.amount, "125.00");
    assert_eq!(verified.note, "Design sprint");

    // Any byte tampering must fail verification
    let mut bad = encoded.clone();
    bad.pop();
    bad.push('X');
    assert_eq!(
        stealth_core::verify_payment_receipt(&bad),
        Err(StealthError::InvalidReceipt)
    );

    // P0-1 regression: cross-field delimiter collision ("10" + "a|b" vs "10|a" + "b") MUST fail!
    let rcpt_pipe =
        stealth_core::create_payment_receipt(&sk, Network::Mainnet, "10", "a|b", 1766000000)
            .expect("create pipe receipt");
    let raw_b64 = rcpt_pipe.strip_prefix("obvel-rcpt:").unwrap();
    let mut parsed: stealth_core::PaymentReceipt = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, raw_b64)
            .unwrap(),
    )
    .unwrap();
    parsed.amount = "10|a".to_string();
    parsed.note = "b".to_string();
    let forged = format!(
        "obvel-rcpt:{}",
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_vec(&parsed).unwrap()
        )
    );
    assert_eq!(
        stealth_core::verify_payment_receipt(&forged),
        Err(StealthError::InvalidReceipt)
    );
}

#[test]
fn rejects_non_canonical_and_zero_scalars() {
    let kp = StealthKeyPair::from_master_seed(&[0x33u8; 32]).unwrap();

    // Zero spend scalar must be rejected
    let valid_tweak = [0x01u8; 32];
    assert_eq!(
        StealthSigningKey::derive(Scalar::ZERO, &valid_tweak).err(),
        Some(StealthError::DegenerateKey)
    );

    // Non-canonical tweak (>= L) must be rejected instead of silently reduced
    let non_canonical = [0xFFu8; 32];
    assert_eq!(
        StealthSigningKey::derive(kp.spend_scalar(), &non_canonical).err(),
        Some(StealthError::NonCanonicalScalar)
    );
    assert_eq!(
        StealthKeyPair::from_scalar_bytes(non_canonical, kp.export_view_scalar_bytes()).err(),
        Some(StealthError::NonCanonicalScalar)
    );

    // Zero view scalar must be rejected by scanner
    let pay = generate_stealth_payment(&kp.meta_address(), Network::Mainnet).unwrap();
    let ann = Announcement {
        ephemeral_pubkey: pay.ephemeral_pubkey,
        view_tag: pay.view_tag,
        stealth_address_hash: Some(pay.address.hash),
    };
    assert_eq!(
        scan_announcement(&kp.meta_address(), Scalar::ZERO, &ann, Network::Mainnet),
        Err(StealthError::DegenerateKey)
    );
}

#[test]
fn scanner_rejects_mixed_order_and_small_order_announcements() {
    let kp = StealthKeyPair::from_master_seed(&[0x44u8; 32]).unwrap();
    let meta = kp.meta_address();
    let pay = generate_stealth_payment(&meta, Network::Mainnet).unwrap();

    // All 8 small-order points must return InvalidPointOrder immediately
    for t_pt in EIGHT_TORSION.iter() {
        let ann = Announcement {
            ephemeral_pubkey: t_pt.compress().to_bytes(),
            view_tag: 0,
            stealth_address_hash: None,
        };
        assert_eq!(
            scan_announcement(&meta, kp.view_scalar(), &ann, Network::Mainnet),
            Err(StealthError::InvalidPointOrder)
        );
    }

    // Mixed-order ephemeral point (valid R_eph + non-identity torsion) MUST NEVER match,
    // even if attacker guesses/sets the exact view_tag!
    let base_eph = curve25519_dalek::edwards::CompressedEdwardsY(pay.ephemeral_pubkey)
        .decompress()
        .unwrap();
    let mixed = (base_eph + EIGHT_TORSION[1]).compress().to_bytes();
    for tag in 0u8..=255u8 {
        let ann = Announcement {
            ephemeral_pubkey: mixed,
            view_tag: tag,
            stealth_address_hash: None,
        };
        let res = scan_announcement(&meta, kp.view_scalar(), &ann, Network::Mainnet);
        assert!(
            matches!(res, Ok(None) | Err(StealthError::InvalidPointOrder)),
            "mixed-order point must never yield a valid ScannedPayment"
        );
    }
}

#[test]
fn shamir_rejects_corrupted_extra_share_and_compact_scanner_matches() {
    let secret = [0x9Cu8; 64];
    let shares = stealth_core::split_secret(&secret, 2, 3).unwrap();

    // All 3 consistent shares succeed
    let ok = stealth_core::combine_shares(&shares).expect("3 consistent shares must pass");
    assert_eq!(ok.as_slice(), &secret);

    // Corrupting the 3rd share (beyond threshold=2) MUST be detected and rejected!
    let mut bad3 = shares[2].clone();
    bad3.pop();
    bad3.push(if shares[2].ends_with('A') { 'B' } else { 'A' });
    assert_eq!(
        stealth_core::combine_shares(&[shares[0].clone(), shares[1].clone(), bad3]),
        Err(StealthError::InvalidShare)
    );

    // Compact binary batch scanner matches single-item scan
    let kp = StealthKeyPair::from_master_seed(&[0x55u8; 32]).unwrap();
    let stranger = StealthKeyPair::from_master_seed(&[0x66u8; 32]).unwrap();
    let p_noise = generate_stealth_payment(&stranger.meta_address(), Network::Testnet).unwrap();
    let p_real = generate_stealth_payment(&kp.meta_address(), Network::Testnet).unwrap();

    let mut packed = Vec::with_capacity(stealth_core::COMPACT_ANNOUNCEMENT_LEN * 2);
    packed.extend_from_slice(&p_noise.ephemeral_pubkey);
    packed.push(p_noise.view_tag);
    packed.extend_from_slice(&p_noise.address.hash);
    packed.extend_from_slice(&p_real.ephemeral_pubkey);
    packed.push(p_real.view_tag);
    packed.extend_from_slice(&p_real.address.hash);

    let scanner = stealth_core::PreparedScanner::new(kp.meta_address(), kp.view_scalar()).unwrap();
    let found = scanner
        .scan_compact_batch(&packed, Network::Testnet)
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].index, 1);
    assert_eq!(found[0].payment.address, p_real.address);
}

#[test]
fn bloom_filter_roundtrip_and_zero_false_negatives() {
    let mut bf = ScamBloomFilter::new(1000, 0.001);
    let scam_addrs = [
        "0:deadbeef00000000000000000000000000000000000000000000000000000001",
        "0:badc0ffe00000000000000000000000000000000000000000000000000000002",
        "EQScamDrainerAddressExample1234567890",
    ];
    for a in scam_addrs {
        bf.insert(a);
    }

    let bytes = bf.to_bytes();
    let restored = ScamBloomFilter::from_bytes(&bytes).expect("deserialize bloom");

    for a in scam_addrs {
        assert!(restored.might_contain(a));
        assert!(restored.might_contain(&a.to_uppercase()));
    }
    assert!(!restored.might_contain("0:1111111111111111111111111111111111111111111111111111111111111111"));
}

#[test]
fn inline_tep74_stealth_payload_roundtrip_and_scan() {
    let kp = StealthKeyPair::from_master_seed(&[0x77u8; 32]).unwrap();
    let meta = kp.meta_address();
    let pay = generate_stealth_payment(&meta, Network::Testnet).unwrap();

    let payload = stealth_core::encode_inline_payload(&pay.ephemeral_pubkey, pay.view_tag);
    assert_eq!(payload.len(), stealth_core::INLINE_PAYLOAD_LEN);
    assert_eq!(&payload[0..4], &stealth_core::INLINE_PAYLOAD_OPCODE.to_be_bytes());
    assert_eq!(payload[4], stealth_core::PROTOCOL_VERSION);

    // Optional trailing encrypted memo bytes must be tolerated cleanly
    let mut with_memo = payload.to_vec();
    with_memo.extend_from_slice(b"invoice-42");

    let decoded = stealth_core::decode_inline_payload(&with_memo).expect("decode inline payload");
    let matched = scan_announcement(&meta, kp.view_scalar(), &decoded, Network::Testnet)
        .unwrap()
        .expect("recipient must discover inline TEP-74 stealth payment");
    assert_eq!(matched.address, pay.address);

    // Wrong opcode or truncated payload must fail
    assert!(stealth_core::decode_inline_payload(&payload[..37]).is_err());
    let mut bad_op = payload;
    bad_op[0] ^= 0xff;
    assert!(stealth_core::decode_inline_payload(&bad_op).is_err());
}

proptest! {
    #[test]
    fn prop_any_seed_and_ephemeral_produces_verifiable_stealth_signature(
        seed in any::<[u8; 32]>(),
        eph_bytes in any::<[u8; 32]>(),
        msg_hash in any::<[u8; 32]>(),
    ) {
        let kp = StealthKeyPair::from_master_seed(&seed).unwrap();
        let meta = kp.meta_address();
        let r = Scalar::from_bytes_mod_order(eph_bytes);
        prop_assume!(r != Scalar::ZERO);

        let payment = derive_stealth_payment_deterministic(&meta, r, Network::Mainnet).unwrap();
        let ann = Announcement {
            ephemeral_pubkey: payment.ephemeral_pubkey,
            view_tag: payment.view_tag,
            stealth_address_hash: Some(payment.address.hash),
        };
        let scanned = scan_announcement(&meta, kp.view_scalar(), &ann, Network::Mainnet)
            .unwrap()
            .expect("recipient must always discover payment");

        prop_assert_eq!(scanned.stealth_pubkey, payment.stealth_pubkey);
        prop_assert_eq!(scanned.address.hash, payment.address.hash);

        let sk = StealthSigningKey::derive(kp.spend_scalar(), &scanned.tweak_bytes).unwrap();
        let sig = sign_message_hash(&sk, &msg_hash);
        prop_assert!(verify_signature_strict(&payment.stealth_pubkey, &msg_hash, &sig).is_ok());
    }
}
