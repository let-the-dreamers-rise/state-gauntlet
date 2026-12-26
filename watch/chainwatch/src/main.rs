//! state-gauntlet chainwatch: reads transactions and reports every SHRINCS signature in a P2MR
//! spend, with the position of the one-time key it used and the message it signed.
//!
//! It only verifies, with bdk-dev's own `verify_p2mr_input`. It signs nothing and sends nothing.
//!
//! stdin, one transaction per line:   <txid> <raw tx hex> <spk hex>:<sats>,<spk hex>:<sats>,...
//! stdout, one line per SHRINCS signature of a valid spend:
//!   <txid> <input> <shrincs pubkey> stateful <leaf height> <leaf index> <signed message|-> <signature|->
//!   <txid> <input> <shrincs pubkey> stateless
//!   <txid> <input> script:<leaf script>:<stack slot> unverified <leaf height> <leaf index> - <signature>
//! stderr: inputs that are P2MR but did not verify, with the reason.
use bdk_wallet::bitcoin::consensus::deserialize;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use bdk_wallet::p2mr::{p2mr_sighash, verify_p2mr_input, VerifyError};
use bdk_wallet::shrincs::{scheme, split_sighash_type, SignatureKind, TAPSCRIPT_CONTEXT};
use std::io::BufRead;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let mut parts = line.split_whitespace();
        let (Some(txid), Some(raw), Some(prev)) = (parts.next(), parts.next(), parts.next()) else { continue };
        let tx: Transaction = match deserialize(&unhex(raw)) {
            Ok(tx) => tx,
            Err(e) => {
                eprintln!("{txid} - undecodable: {e}");
                continue;
            }
        };
        let prevouts: Vec<TxOut> = prev
            .split(',')
            .map(|p| {
                let (spk, sats) = p.split_once(':').expect("spk:sats");
                TxOut { value: Amount::from_sat(sats.parse().expect("sats")), script_pubkey: ScriptBuf::from_bytes(unhex(spk)) }
            })
            .collect();
        for index in 0..tx.input.len() {
            let spend = match verify_p2mr_input(&tx, index, &prevouts) {
                Ok(spend) => spend,
                Err(VerifyError::NotP2mr) => continue,
                Err(e) => {
                    eprintln!("{txid} {index} not verified: {e}");
                    // A leaf this verifier has no template for. Still report elements that are
                    // encoded as stateful SHRINCS signatures, keyed by the leaf script, so that a
                    // repeated position under one script is visible. Not checked against a key.
                    let items: Vec<&[u8]> = tx.input[index].witness.iter().collect();
                    if items.len() >= 3 {
                        let script = hex(items[items.len() - 2]);
                        for (slot, element) in items[..items.len() - 2].iter().enumerate() {
                            let Some((sig, _)) = split_sighash_type(element) else { continue };
                            if let Some(SignatureKind::Stateful { leaf_height, leaf_index }) = scheme::signature_kind(sig) {
                                println!("{txid} {index} script:{script}:{slot} unverified {leaf_height} {leaf_index} - {}", hex(sig));
                            }
                        }
                    }
                    continue;
                }
            };
            let items: Vec<&[u8]> = tx.input[index].witness.iter().collect();
            let stack = &items[..items.len() - 2];
            for (pk, kind) in &spend.shrincs_signatures {
                let SignatureKind::Stateful { leaf_height, leaf_index } = kind else {
                    println!("{txid} {index} {} stateless", hex(&pk.to_bytes()));
                    continue;
                };
                // Recover the exact message and signature bytes for this key, for the cost count.
                let mut found = None;
                for (i, key) in spend.leaf.keys().iter().enumerate() {
                    let Some(key_pk) = key.shrincs() else { continue };
                    if key_pk.to_bytes() != pk.to_bytes() {
                        continue;
                    }
                    let element = stack[stack.len() - 1 - i];
                    // A plain SHRINCS element, or a hybrid element which ends with the SHRINCS part.
                    for start in 0..element.len() {
                        let Some((sig, ty)) = split_sighash_type(&element[start..]) else { continue };
                        if scheme::signature_kind(sig) != Some(*kind) {
                            continue;
                        }
                        let Ok(sighash) = p2mr_sighash(&tx, index, &Prevouts::All(&prevouts), spend.leaf_hash, key, ty) else { continue };
                        // The SHRINCS part of a hybrid signature signs the sighash followed by the
                        // parts before it (secp256k1, P-521). For a plain element that is the sighash.
                        let mut message = sighash.to_byte_array().to_vec();
                        message.extend_from_slice(&element[..start]);
                        if scheme::verify(&message, sig, TAPSCRIPT_CONTEXT, pk) {
                            found = Some((hex(&message), hex(sig)));
                            break;
                        }
                    }
                }
                let (message, sig) = found.unwrap_or((String::from("-"), String::from("-")));
                println!("{txid} {index} {} stateful {leaf_height} {leaf_index} {message} {sig}", hex(&pk.to_bytes()));
            }
        }
    }
}
