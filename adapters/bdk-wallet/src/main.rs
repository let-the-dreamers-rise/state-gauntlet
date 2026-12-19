//! state-gauntlet adapter for shrincsnet/bdk-dev (bdk_wallet with SHRINCS).
//!
//! It uses the wallet's own `FileStateStore` and performs the two steps of
//! `ShrincsSigner::sign_message` (which is crate-private): reserve the counter in the store, then
//! sign with it. The context string is empty so that the oracle can check the signatures.
//!
//!   signer create <state dir> <seed hex> <unbalanced depth>   -> prints pubkey hex
//!   signer sign   <state dir> <seed hex> <msg hex>            -> prints signature hex
//!   signer verify <pubkey hex> <msg hex> <sig hex>            -> ACCEPT / REJECT
//! The tree depth is kept in <state dir>/depth, next to the wallet's own files.
use bdk_wallet::shrincs::{self, FileStateStore, StateStore, Structure};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn seed(s: &str) -> [u8; 48] {
    unhex(s).try_into().expect("48-byte seed")
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "create" => {
            let depth: u8 = a[4].parse().expect("depth");
            let mut store = FileStateStore::open(&a[2]).expect("open store");
            let (_, pk) = shrincs::scheme::keygen(&seed(&a[3]), Structure::unbalanced(depth)).expect("keygen");
            if let Err(e) = store.register(&pk) {
                eprintln!("register failed: {e}");
                std::process::exit(1);
            }
            std::fs::write(std::path::Path::new(&a[2]).join("depth"), depth.to_string()).expect("depth");
            println!("{}", hex(&pk.to_bytes()));
        }
        "sign" => {
            let depth: u8 = std::fs::read_to_string(std::path::Path::new(&a[2]).join("depth"))
                .expect("depth").trim().parse().expect("depth");
            let structure = Structure::unbalanced(depth);
            let (sk, pk) = shrincs::scheme::keygen(&seed(&a[3]), structure).expect("keygen");
            let mut store = FileStateStore::open(&a[2]).expect("open store");
            // Store, then sign: exactly the order of ShrincsSigner::sign_message.
            let counter = match store.reserve(&pk, structure) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("reserve failed: {e}");
                    std::process::exit(1);
                }
            };
            let sig = shrincs::scheme::sign(&unhex(&a[4]), b"", &sk, counter, None).expect("sign");
            println!("{}", hex(&sig));
        }
        "verify" => {
            let pk = shrincs::PublicKey::from_slice(&unhex(&a[2])).expect("pubkey");
            let ok = shrincs::scheme::verify(&unhex(&a[3]), &unhex(&a[4]), b"", &pk);
            println!("{}", if ok { "ACCEPT" } else { "REJECT" });
        }
        _ => std::process::exit(2),
    }
}
