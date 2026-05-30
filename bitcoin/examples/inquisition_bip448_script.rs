// SPDX-License-Identifier: CC0-1.0

//! Build a Bitcoin Inquisition/BIP448 Taproot script output.
//!
//! This is construction-only support. Current Bitcoin consensus still treats these bytes as
//! `OP_SUCCESSx`; Bitcoin Inquisition signet gives them the BIP448 meanings.

use bitcoin::ext::*;
use bitcoin::key::{Keypair, PrivateKey};
use bitcoin::opcodes::all::{OP_CHECKSIGFROMSTACK, OP_INTERNALKEY, OP_TEMPLATEHASH};
use bitcoin::script::Builder;
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{ScriptPubKeyBuf, TapScriptBuf};
use hex::DisplayHex;

fn main() {
    let keypair = example_keypair();
    let internal_key = keypair.to_x_only_public_key();

    let script = bip448_rebindable_script();
    assert_eq!(script.as_bytes(), &[0xce, 0xcb, 0xcc]);

    let spend_info = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .expect("valid taproot tree")
        .finalize(internal_key)
        .expect("finalizable taproot tree");

    let script_pubkey = ScriptPubKeyBuf::new_p2tr_tweaked(spend_info.output_key());
    let control_block =
        spend_info.control_block(&(script, LeafVersion::TapScript)).expect("script is in tree");

    println!("scriptPubKey: {script_pubkey:x}");
    println!("control block: {:x}", control_block.serialize().as_hex());
}

fn bip448_rebindable_script() -> TapScriptBuf {
    Builder::new()
        .push_opcode(OP_TEMPLATEHASH)
        .push_opcode(OP_INTERNALKEY)
        .push_opcode(OP_CHECKSIGFROMSTACK)
        .into_script()
}

fn example_keypair() -> Keypair {
    let secret = [1u8; 32];
    let private_key = PrivateKey::from_secret_bytes(&secret).expect("valid secret key");
    Keypair::from_private_key(&private_key)
}
