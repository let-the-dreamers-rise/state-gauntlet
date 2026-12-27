//! state-gauntlet chainwatch: reads transactions and reports every SHRINCS signature in a P2MR
//! spend, with the position of the one-time key it used and the message it signed.
//!
//! It only verifies. It signs nothing and sends nothing. Two rule sets:
//!
//! * default: the rules SHRINCSnet ran until 23 December 2026 (P2MR leaves `pk_mr`/`multi_mr`),
//!   checked with bdk-dev's own `verify_p2mr_input`;
//! * `--hashstone`: the rules it runs since (BIP 360 P2MR plus bip-tapscript-c2): a 48-byte key in
//!   a leaf of version 0xc2, in P2MR or Taproot, checked by `OP_CHECKSIG*` against the BIP 342
//!   signature message with `key_version` 3 and the SHRINCS context `bitcoin/tapscript`. In this
//!   mode the program only prepares candidates; `watch/judge.py` verifies them with the BIP
//!   reference implementation.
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
use bdk_wallet::bitcoin::script::Instruction;
use bdk_wallet::bitcoin::sighash::{Annex, SighashCache};
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash};
use bdk_wallet::bitcoin::{hashes::sha256, TapSighashType};
use std::io::BufRead;

const HASHSTONE_LEAF: u8 = 0xc2;
const HASHSTONE_SHRINCS_KEY_VERSION: u8 = 0x03;

fn tagged(tag: &str, data: &[u8]) -> [u8; 32] {
    let t = sha256::Hash::hash(tag.as_bytes()).to_byte_array();
    sha256::Hash::hash(&[&t[..], &t[..], data].concat()).to_byte_array()
}

/// BIP 342 signature message for a script path spend, with the key version bip-tapscript-c2
/// gives SHRINCS keys. rust-bitcoin writes key version 0; it is the fifth byte from the end.
fn hashstone_sighash(tx: &Transaction, index: usize, prevouts: &[TxOut], leaf: TapLeafHash, annex: Option<&[u8]>, ty: TapSighashType) -> Option<[u8; 32]> {
    let mut data = Vec::new();
    let annex = match annex {
        Some(a) => Some(Annex::new(a).ok()?),
        None => None,
    };
    SighashCache::new(tx)
        .taproot_encode_signing_data_to(&mut data, index, &Prevouts::All(prevouts), annex, Some((leaf, 0xffff_ffff)), ty)
        .ok()?;
    let at = data.len().checked_sub(5)?;
    data[at] = HASHSTONE_SHRINCS_KEY_VERSION;
    Some(tagged("TapSighash", &data))
}

/// Length of a SHRINCS signature whose first byte is `indicator`, as BIP 363 defines it now: the
/// leaf index of a stateful signature takes at most 4 bytes. (The pinned bdk-dev crate predates
/// that change and allows 8, so it cannot read stateful signatures deeper than 32 levels.)
fn bip363_len(indicator: u8) -> usize {
    if indicator == 255 {
        return 5777;
    }
    let depth = 255 - indicator as usize;
    1 + 16 + depth.min(32).div_ceil(8) + 2 + 512 + 16 * depth
}

/// Every stack element of the 0xc2 script path spends of one transaction that is encoded as a
/// SHRINCS signature, with the message it would sign for each 48-byte key in the leaf.
/// Nothing is verified here: `watch/judge.py` gives each candidate to the BIP reference verifier.
///
///   <txid> <input> <key> candidate <stack slot> <message> <signature> <leaf hash>
///   <txid> <input> - stateless
fn hashstone(txid: &str, tx: &Transaction, prevouts: &[TxOut]) {
    for index in 0..tx.input.len() {
        let spk = prevouts[index].script_pubkey.as_bytes();
        let p2mr = spk.len() == 34 && spk[0] == 0x52 && spk[1] == 0x20;
        let p2tr = spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20;
        if !p2mr && !p2tr {
            continue;
        }
        let mut items: Vec<&[u8]> = tx.input[index].witness.iter().collect();
        let annex = if items.len() >= 2 && items[items.len() - 1].first() == Some(&0x50) { items.pop() } else { None };
        if items.len() < 2 {
            continue; // Taproot key path
        }
        let (control, script) = (items[items.len() - 1], items[items.len() - 2]);
        // P2MR: version byte and a path. Taproot: version byte, internal key and a path.
        let path_at = if p2mr { 1 } else { 33 };
        if control.len() < path_at || (control.len() - path_at) % 32 != 0 || control[0] & 0xfe != HASHSTONE_LEAF {
            continue;
        }
        let script_buf = ScriptBuf::from_bytes(script.to_vec());
        let Ok(version) = LeafVersion::from_consensus(HASHSTONE_LEAF) else { continue };
        let leaf = TapLeafHash::from_script(&script_buf, version);
        if p2mr {
            // The Merkle root of the leaf and its path must be the witness program.
            let mut node = leaf.to_byte_array();
            for step in control[1..].chunks(32) {
                let (a, b) = if node[..] <= *step { (&node[..], step) } else { (step, &node[..]) };
                node = tagged("TapBranch", &[a, b].concat());
            }
            if node[..] != spk[2..] {
                eprintln!("{txid} {index} not read: the control block does not prove the leaf");
                continue;
            }
        }
        let keys: Vec<Vec<u8>> = script_buf
            .instructions()
            .filter_map(|i| match i {
                Ok(Instruction::PushBytes(p)) if p.len() == 48 => Some(p.as_bytes().to_vec()),
                _ => None,
            })
            .collect();
        for (slot, element) in items[..items.len() - 2].iter().enumerate() {
            let Some(&indicator) = element.first() else { continue };
            let expected = bip363_len(indicator);
            let (sig, ty) = if element.len() == expected {
                (*element, TapSighashType::Default)
            } else if element.len() == expected + 1 {
                match TapSighashType::from_consensus_u8(element[expected]) {
                    Ok(TapSighashType::Default) | Err(_) => continue,
                    Ok(ty) => (&element[..expected], ty),
                }
            } else {
                continue;
            };
            if indicator == 255 {
                println!("{txid} {index} - stateless");
                continue;
            }
            let Some(message) = hashstone_sighash(tx, index, prevouts, leaf, annex, ty) else { continue };
            for key in &keys {
                println!("{txid} {index} {} candidate {slot} {} {} {}", hex(key), hex(&message), hex(sig), hex(&leaf.to_byte_array()));
            }
            if keys.is_empty() {
                println!("{txid} {index} - candidate {slot} {} {} {}", hex(&message), hex(sig), hex(&leaf.to_byte_array()));
            }
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex")).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let hashstone_rules = std::env::args().any(|a| a == "--hashstone");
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
        if hashstone_rules {
            if prevouts.len() == tx.input.len() {
                hashstone(txid, &tx, &prevouts);
            }
            continue;
        }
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
