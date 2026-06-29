// SPDX-License-Identifier: CC0-1.0

//! Sign a BIP446 `TemplateHash` for a Bitcoin Inquisition/BIP448 tapscript spend.
//!
//! The common script pattern is `OP_TEMPLATEHASH OP_INTERNALKEY OP_CHECKSIGFROMSTACK`. The signature
//! is a raw 64-byte BIP340 Schnorr signature over the 32-byte template hash, with no Taproot sighash
//! byte appended.

use bitcoin::ext::*;
use bitcoin::key::{Keypair, PrivateKey};
use bitcoin::locktime::absolute;
use bitcoin::opcodes::all::{OP_CHECKSIGFROMSTACK, OP_INTERNALKEY, OP_TEMPLATEHASH};
use bitcoin::script::Builder;
use bitcoin::sighash::SighashCache;
use bitcoin::taproot::{LeafVersion, TaprootBuilder};
use bitcoin::{
    transaction, Amount, OutPoint, ScriptPubKeyBuf, ScriptSigBuf, Sequence, TapScriptBuf,
    Transaction, TxIn, TxOut, Txid, Witness,
};

fn main() {
    let keypair = example_keypair();
    let internal_key = keypair.to_x_only_public_key();
    let script = bip448_rebindable_script();

    let spend_info = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .expect("valid taproot tree")
        .finalize(internal_key)
        .expect("finalizable taproot tree");
    let control_block = spend_info
        .control_block(&(script.clone(), LeafVersion::TapScript))
        .expect("script is in tree");

    let input = TxIn {
        previous_output: OutPoint { txid: Txid::from_byte_array([0x11; 32]), vout: 0 },
        script_sig: ScriptSigBuf::new(),
        sequence: Sequence::ENABLE_LOCKTIME_AND_RBF,
        witness: Witness::new(),
    };

    let destination = ScriptPubKeyBuf::new_p2tr(internal_key, None);
    let output = TxOut { amount: Amount::from_sat_u32(49_000), script_pubkey: destination };

    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        inputs: vec![input],
        outputs: vec![output],
    };

    let mut cache = SighashCache::new(&mut tx);
    let template_hash = cache.template_hash(0, None).expect("valid input index");
    let signature = template_hash.sign_checksigfromstack(&keypair);

    let mut witness = Witness::new();
    witness.push(signature.to_byte_array());
    witness.push_p2tr_script_spend(&script, &control_block, None);
    *cache.witness_mut(0).expect("valid input index") = witness;

    let signed_tx = cache.into_transaction();
    println!("template hash: {template_hash:x}");
    println!("signed transaction: {signed_tx:#?}");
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
