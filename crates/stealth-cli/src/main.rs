use std::env;
use stealth_core::{
    combine_shares, create_payment_receipt, generate_stealth_payment, scan_announcement,
    sign_message_hash, split_secret, verify_payment_receipt, verify_signature_strict, Announcement,
    Network, StealthKeyPair, StealthMetaAddress, StealthSigningKey,
};

fn decode_32_hex(s: &str) -> [u8; 32] {
    let bytes = hex::decode(s).unwrap_or_else(|e| {
        eprintln!("Invalid hex: {e}");
        std::process::exit(1);
    });
    bytes.try_into().unwrap_or_else(|_| {
        eprintln!("Expected exactly 32 bytes (64 hex chars)");
        std::process::exit(1);
    })
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    match args[1].as_str() {
        "keygen" => {
            let kp = StealthKeyPair::generate().expect("CSPRNG failed");
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "meta_address": kp.meta_address().encode(),
                    "spend_scalar_hex": hex::encode(kp.export_spend_scalar_bytes()),
                    "view_scalar_hex": hex::encode(kp.export_view_scalar_bytes()),
                }))
                .unwrap()
            );
        }
        "pay" => {
            if args.len() < 3 {
                eprintln!("Usage: stealth-cli pay <st:ton:...> [--testnet]");
                std::process::exit(1);
            }
            let is_testnet = args.iter().any(|a| a == "--testnet");
            let net = if is_testnet {
                Network::Testnet
            } else {
                Network::Mainnet
            };
            let meta = StealthMetaAddress::decode(&args[2]).expect("invalid meta-address");
            let payment = generate_stealth_payment(&meta, net).expect("payment derivation failed");
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "network": if is_testnet { "testnet" } else { "mainnet" },
                    "ephemeral_pubkey_hex": hex::encode(payment.ephemeral_pubkey),
                    "view_tag": payment.view_tag,
                    "stealth_pubkey_hex": hex::encode(payment.stealth_pubkey),
                    "raw_address": payment.address.raw,
                    "non_bounceable": payment.address.non_bounceable,
                    "bounceable": payment.address.bounceable,
                }))
                .unwrap()
            );
        }
        "scan" => {
            if args.len() < 6 {
                eprintln!(
                    "Usage: stealth-cli scan <st:ton:...> <view_scalar_hex> <ephemeral_pubkey_hex> <view_tag_u8> [addr_hash_hex] [--testnet]"
                );
                std::process::exit(1);
            }
            let is_testnet = args.iter().any(|a| a == "--testnet");
            let net = if is_testnet {
                Network::Testnet
            } else {
                Network::Mainnet
            };
            let meta = StealthMetaAddress::decode(&args[2]).expect("invalid meta-address");
            let view_bytes = decode_32_hex(&args[3]);
            let view_scalar =
                curve25519_dalek::scalar::Scalar::from_canonical_bytes(view_bytes).unwrap();
            let eph = decode_32_hex(&args[4]);
            let view_tag: u8 = args[5].parse().expect("view_tag must be 0..=255");
            let hash = args
                .get(6)
                .filter(|s| !s.starts_with("--"))
                .map(|h| decode_32_hex(h));
            let ann = Announcement {
                ephemeral_pubkey: eph,
                view_tag,
                stealth_address_hash: hash,
            };
            match scan_announcement(&meta, view_scalar, &ann, net).expect("scan failed") {
                Some(found) => println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "matched": true,
                        "stealth_pubkey_hex": hex::encode(found.stealth_pubkey),
                        "tweak_hex": hex::encode(found.tweak_bytes),
                        "raw_address": found.address.raw,
                        "non_bounceable": found.address.non_bounceable,
                        "bounceable": found.address.bounceable,
                    }))
                    .unwrap()
                ),
                None => println!("{{\"matched\": false}}"),
            }
        }
        "sign" => {
            if args.len() < 5 {
                eprintln!("Usage: stealth-cli sign <spend_scalar_hex> <tweak_hex> <cell_hash_hex>");
                std::process::exit(1);
            }
            let spend_bytes = decode_32_hex(&args[2]);
            let tweak_bytes = decode_32_hex(&args[3]);
            let cell_hash = decode_32_hex(&args[4]);
            let spend_scalar =
                curve25519_dalek::scalar::Scalar::from_canonical_bytes(spend_bytes).unwrap();
            let sk =
                StealthSigningKey::derive(spend_scalar, &tweak_bytes).expect("key derive failed");
            let sig = sign_message_hash(&sk, &cell_hash);
            verify_signature_strict(&sk.public_key(), &cell_hash, &sig).expect("self-verify");
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "stealth_pubkey_hex": hex::encode(sk.public_key()),
                    "signature_hex": hex::encode(sig),
                }))
                .unwrap()
            );
        }
        "split-backup" => {
            if args.len() < 4 {
                eprintln!("Usage: stealth-cli split-backup <spend_scalar_hex> <view_scalar_hex>");
                std::process::exit(1);
            }
            let mut combined = [0u8; 64];
            combined[..32].copy_from_slice(&decode_32_hex(&args[2]));
            combined[32..].copy_from_slice(&decode_32_hex(&args[3]));
            let shares = split_secret(&combined, 2, 3).expect("split failed");
            println!("{}", serde_json::to_string_pretty(&shares).unwrap());
        }
        "recover" => {
            if args.len() < 4 {
                eprintln!("Usage: stealth-cli recover <share_1> <share_2> [share_3]");
                std::process::exit(1);
            }
            let shares: Vec<String> = args[2..].to_vec();
            let secret = combine_shares(&shares).expect("recovery failed");
            let spend: [u8; 32] = secret[..32].try_into().expect("64-byte bundle expected");
            let view: [u8; 32] = secret[32..64].try_into().expect("64-byte bundle expected");
            let kp = StealthKeyPair::from_scalar_bytes(spend, view).expect("invalid recovered key");
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "meta_address": kp.meta_address().encode(),
                    "spend_scalar_hex": hex::encode(spend),
                    "view_scalar_hex": hex::encode(view),
                }))
                .unwrap()
            );
        }
        "verify-receipt" => {
            if args.len() < 3 {
                eprintln!("Usage: stealth-cli verify-receipt <obvel-rcpt:...>");
                std::process::exit(1);
            }
            let r = verify_payment_receipt(&args[2]).expect("invalid receipt");
            println!("{}", serde_json::to_string_pretty(&r).unwrap());
        }
        "demo" => {
            let kp = StealthKeyPair::generate().unwrap();
            let meta = kp.meta_address();
            let pay = generate_stealth_payment(&meta, Network::Mainnet).unwrap();
            let ann = Announcement {
                ephemeral_pubkey: pay.ephemeral_pubkey,
                view_tag: pay.view_tag,
                stealth_address_hash: Some(pay.address.hash),
            };
            let found = scan_announcement(&meta, kp.view_scalar(), &ann, Network::Mainnet)
                .unwrap()
                .expect("recipient scan failed");
            let sk = StealthSigningKey::derive(kp.spend_scalar(), &found.tweak_bytes).unwrap();
            let hash = [0x42u8; 32];
            let sig = sign_message_hash(&sk, &hash);
            verify_signature_strict(&pay.stealth_pubkey, &hash, &sig).unwrap();
            let rcpt = create_payment_receipt(&sk, Network::Mainnet, "10.00", "offline-demo", 1766000000)
                .unwrap();
            verify_payment_receipt(&rcpt).unwrap();
            println!("OK! Full Ed25519 Stealth -> TON W5 -> Raw-Scalar Sign/Verify + Receipt passed.");
            println!("Meta-Address : {}", meta.encode());
            println!("Stealth W5   : {}", pay.address.non_bounceable);
            println!("View Tag     : 0x{:02x}", pay.view_tag);
        }
        _ => print_usage(),
    }
}

fn print_usage() {
    eprintln!("Obvel Offline CLI (TON Stealth Protocol)");
    eprintln!("Commands:");
    eprintln!("  keygen                                                Generate fresh Stealth Meta-Address & keys");
    eprintln!("  pay <st:ton:...> [--testnet]                          Derive one-time TON W5 stealth address");
    eprintln!("  scan <meta> <view_hex> <eph_hex> <tag> [hash] [--testnet]  Scan an announcement (watch-only)");
    eprintln!("  sign <spend_hex> <tweak_hex> <cell_hash_hex>          Sign a 32-byte TON cell hash");
    eprintln!("  split-backup <spend_hex> <view_hex>                   Split keys into 2-of-3 Shamir shares");
    eprintln!("  recover <share1> <share2> [share3]                    Recover keys from 2-of-3 shares offline");
    eprintln!("  verify-receipt <obvel-rcpt:...>                       Verify a selective-disclosure receipt");
    eprintln!("  demo                                                  Run full offline roundtrip smoke test");
}
