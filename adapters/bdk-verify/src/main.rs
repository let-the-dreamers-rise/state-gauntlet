//! state-gauntlet adapter: ask the bdk-dev SHRINCS crate whether it accepts a signature.
//! usage: sg-bdk-verify <pubkey hex> <message hex> <signature hex>   (ctx is empty)
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let pk = bdk_shrincs::PublicKey::from_slice(&unhex(&a[1])).expect("pubkey");
    let ok = bdk_shrincs::verify(&unhex(&a[2]), &unhex(&a[3]), b"", &pk);
    println!("{}", if ok { "ACCEPT" } else { "REJECT" });
}
