//! The output scripts: a NUMS internal key over two leaves, joint and unilateral.

use bitcoin::hex::DisplayHex;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CLTV, OP_CSV, OP_DROP};
use bitcoin::script::{Builder, ScriptBuf};
use bitcoin::secp256k1::{XOnlyPublicKey, SECP256K1};
use bitcoin::taproot::{ControlBlock, LeafVersion, TaprootBuilder, TaprootSpendInfo};
use serde::{Deserialize, Serialize};

/// BIP 341's unspendable point: its x is the SHA-256 of the uncompressed generator. Nobody knows
/// a private key for it, so these outputs can only be spent through a leaf.
pub const NUMS: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

/// When the user may spend an output alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expiry {
    /// D blocks after the output confirms. Boarding only, so funding late costs no channel time.
    Delay(u16),
    /// In any block after height H. All settlement change, so settling never moves the exit.
    Height(u32),
}

/// What an output's script is made from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// A + O, the FROST key of user and operator together.
    pub joint_key: XOnlyPublicKey,
    /// A, the user's own key.
    pub user_key: XOnlyPublicKey,
    pub expiry: Expiry,
}

/// A policy's scripts written out. The wallet saves these next to its keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scripts {
    pub script_pubkey: ScriptBuf,
    pub joint_leaf: ScriptBuf,
    pub joint_control_block: String,
    pub unilateral_leaf: ScriptBuf,
    pub unilateral_control_block: String,
}

impl Policy {
    /// `<A+O> OP_CHECKSIG`
    pub fn joint_leaf(&self) -> ScriptBuf {
        Builder::new()
            .push_x_only_key(&self.joint_key)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    /// `<D> OP_CHECKSEQUENCEVERIFY OP_DROP <A> OP_CHECKSIG`, or the same with
    /// `<H> OP_CHECKLOCKTIMEVERIFY`.
    pub fn unilateral_leaf(&self) -> ScriptBuf {
        let (lock, opcode) = match self.expiry {
            Expiry::Delay(blocks) => (blocks.into(), OP_CSV),
            Expiry::Height(height) => (height.into(), OP_CLTV),
        };
        Builder::new()
            .push_int(lock)
            .push_opcode(opcode)
            .push_opcode(OP_DROP)
            .push_x_only_key(&self.user_key)
            .push_opcode(OP_CHECKSIG)
            .into_script()
    }

    fn tree(&self) -> TaprootSpendInfo {
        TaprootBuilder::new()
            .add_leaf(1, self.joint_leaf())
            .and_then(|tree| tree.add_leaf(1, self.unilateral_leaf()))
            .expect("two leaves at depth one")
            .finalize(
                SECP256K1,
                XOnlyPublicKey::from_slice(&NUMS).expect("NUMS is on the curve"),
            )
            .expect("the tree is complete")
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_p2tr_tweaked(self.tree().output_key())
    }

    /// Proves that `leaf` belongs to this output. Only for one of the two leaves above.
    pub fn control_block(&self, leaf: &ScriptBuf) -> ControlBlock {
        self.tree()
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .expect("one of this policy's leaves")
    }

    pub fn scripts(&self) -> Scripts {
        let hex = |leaf| self.control_block(leaf).serialize().to_lower_hex_string();
        let (joint_leaf, unilateral_leaf) = (self.joint_leaf(), self.unilateral_leaf());
        Scripts {
            script_pubkey: self.script_pubkey(),
            joint_control_block: hex(&joint_leaf),
            unilateral_control_block: hex(&unilateral_leaf),
            joint_leaf,
            unilateral_leaf,
        }
    }
}
