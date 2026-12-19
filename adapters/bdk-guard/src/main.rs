//! state-gauntlet adapter: bdk-dev's SHRINCS signing with a prototype restore/clone guard.
//!
//! Same commands as adapters/bdk-wallet. The guard is chosen by the environment:
//!   SG_GUARD=selfid    state file that knows its own inode and birth time (guard::SelfIdFileStore)
//!   SG_GUARD=witness   the wallet's FileStateStore plus a second FileStateStore in $SG_WITNESS
//!   SG_GUARD=both      SelfIdFileStore plus the second site
//! $SG_WITNESS is a directory which stands in for a site outside the device's backups (a TPM
//! counter, an HSM, a second host). "SG_WITNESS=@device" puts it next to the state directory, so
//! that a schedule copies and rolls it back together with the device.
mod guard;
use bdk_wallet::shrincs::{self, FileStateStore, StateStore, Structure};
use guard::{GuardError, Redundant, SelfIdFileStore};
use std::path::{Path, PathBuf};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn seed(s: &str) -> [u8; 48] {
    unhex(s).try_into().expect("48-byte seed")
}

/// A `StateStore` whose errors are all `GuardError`, so the modes fit one type.
struct Plain(FileStateStore);
impl StateStore for Plain {
    type Error = GuardError;
    fn register(&mut self, k: &shrincs::PublicKey) -> Result<(), GuardError> {
        self.0.register(k).map_err(|e| GuardError(e.to_string()))
    }
    fn state(&self, k: &shrincs::PublicKey) -> Result<Option<shrincs::KeyState>, GuardError> {
        self.0.state(k).map_err(|e| GuardError(e.to_string()))
    }
    fn reserve(&mut self, k: &shrincs::PublicKey, s: Structure) -> Result<Option<u64>, GuardError> {
        self.0.reserve(k, s).map_err(|e| GuardError(e.to_string()))
    }
    fn mark_exhausted(&mut self, k: &shrincs::PublicKey) -> Result<(), GuardError> {
        self.0.mark_exhausted(k).map_err(|e| GuardError(e.to_string()))
    }
}

fn witness_dir(state_dir: &str) -> PathBuf {
    match std::env::var("SG_WITNESS").expect("SG_WITNESS").as_str() {
        "@device" => Path::new(state_dir).with_extension("witness"),
        other => PathBuf::from(other),
    }
}

fn store(state_dir: &str) -> Box<dyn StateStore<Error = GuardError>> {
    let plain = |dir: &Path| Plain(FileStateStore::open(dir).expect("open store"));
    match std::env::var("SG_GUARD").expect("SG_GUARD").as_str() {
        "selfid" => Box::new(SelfIdFileStore::open(state_dir).expect("open store")),
        "witness" => Box::new(Redundant { a: plain(Path::new(state_dir)), b: plain(&witness_dir(state_dir)) }),
        "both" => Box::new(Redundant {
            a: SelfIdFileStore::open(state_dir).expect("open store"),
            b: plain(&witness_dir(state_dir)),
        }),
        other => panic!("unknown SG_GUARD {other}"),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a[1].as_str() {
        "create" => {
            let depth: u8 = a[4].parse().expect("depth");
            let mut store = store(&a[2]);
            let (_, pk) = shrincs::scheme::keygen(&seed(&a[3]), Structure::unbalanced(depth)).expect("keygen");
            if let Err(e) = store.register(&pk) {
                eprintln!("register failed: {e}");
                std::process::exit(1);
            }
            std::fs::write(Path::new(&a[2]).join("depth"), depth.to_string()).expect("depth");
            println!("{}", hex(&pk.to_bytes()));
        }
        "sign" => {
            let depth: u8 = std::fs::read_to_string(Path::new(&a[2]).join("depth"))
                .expect("depth").trim().parse().expect("depth");
            let structure = Structure::unbalanced(depth);
            let (sk, pk) = shrincs::scheme::keygen(&seed(&a[3]), structure).expect("keygen");
            let mut store = store(&a[2]);
            // Store, then sign: the order of ShrincsSigner::sign_message. `None` means stateless.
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
