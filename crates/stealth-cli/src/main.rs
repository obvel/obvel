use std::env;
use stealth_core::{
    generate_stealth_payment, scan_announcement, sign_message_hash, verify_signature_strict,
    Announcement, Network, StealthKeyPair, StealthMetaAddress, StealthSigningKey,
};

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
        "demo" => {
            // Self-contained offline verification smoke test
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
            println!("OK! Full Ed25519 Stealth -> TON W5 -> Raw-Scalar Sign/Verify roundtrip passed.");
            println!("Meta-Address : {}", meta.encode());
            println!("Stealth W5   : {}", pay.address.non_bounceable);
            println!("View Tag     : 0x{:02x}", pay.view_tag);
        }
        _ => print_usage(),
    }
}

fn print_usage() {
    eprintln!("TON Stealth Protocol Offline CLI");
    eprintln!("Commands:");
    eprintln!("  keygen                        Generate fresh Stealth Meta-Address & keys");
    eprintln!("  pay <st:ton:...> [--testnet]  Derive one-time TON W5 stealth address & announcement");
    eprintln!("  demo                          Run full local send -> scan -> sign -> verify roundtrip");
}
