//! Raising a settlement's fee. A child spends the settlement's anchor and a coin of the operator's,
//! and pays the miners for both. The settlement, and what the user signed, stay as they are.
//!
//! Rates are in sats per 1,000 vB.

use std::ops::RangeInclusive;

use bitcoin::absolute::LockTime;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, SECP256K1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

/// The size of every [`child`], in vB.
pub const CHILD_VSIZE: u64 = 153;
/// The least a child leaves in its own output, which nodes would not relay if it were smaller.
const DUST_SATS: u64 = 330;
/// What a replacement pays for its own relay. Nodes ask for this much or less.
const RELAY_RATE: u64 = 1_000;

/// One of the operator's coins, at [`script`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub sats: u64,
}

/// What the mempool has that spends the channel, with everything that builds on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waiting {
    Nothing,
    /// The settlement itself, and perhaps a child.
    Settlement {
        fee_sats: u64,
        vsize: u64,
    },
    /// The user's refund.
    Rival {
        fee_sats: u64,
        vsize: u64,
    },
}

/// Where the operator keeps the coins that pay for children: a plain output of this key.
pub fn script(key: &Keypair) -> ScriptBuf {
    ScriptBuf::new_p2tr(SECP256K1, key.x_only_public_key().0, None)
}

/// The rate to aim for: what the node asks for, and a quarter more for each block that went by
/// since there were `window` of them left.
pub fn rate(asked: u64, blocks_left: u32, window: u32) -> u64 {
    let lost = u64::from(window.saturating_sub(blocks_left));
    asked.saturating_mul(4 + lost) / 4
}

/// What `vsize` costs at a rate, rounded up.
fn cost(rate: u64, vsize: u64) -> u64 {
    rate.saturating_mul(vsize).div_ceil(1_000)
}

/// What a child should pay to bring itself and the settlement to `rate`: at least the start of the
/// range, or nodes would not take it, and at best its end. `None` if no child is needed, or none
/// within `most_sats` would do.
pub fn fee(
    settlement_fee: u64,
    settlement_vsize: u64,
    rate: u64,
    waiting: Waiting,
    most_sats: u64,
) -> Option<RangeInclusive<u64>> {
    let vsize = settlement_vsize + CHILD_VSIZE;
    let raised = |sats: u64| sats.saturating_add(sats.div_ceil(10));
    let least = match waiting {
        Waiting::Nothing => 1,
        Waiting::Settlement { fee_sats, vsize } if fee_sats >= cost(rate, vsize) => return None,
        // The child that is there now, if there is one, whoever made it.
        Waiting::Settlement { fee_sats, .. } => match fee_sats.saturating_sub(settlement_fee) {
            0 => 1,
            child => raised(child).max(child.saturating_add(cost(RELAY_RATE, CHILD_VSIZE))),
        },
        // It has to be beaten both in all and for its size.
        Waiting::Rival {
            fee_sats,
            vsize: theirs,
        } => {
            let in_all = fee_sats.saturating_add(cost(RELAY_RATE, vsize));
            let for_its_size = raised(fee_sats)
                .saturating_mul(vsize)
                .div_ceil(theirs.max(1));
            in_all
                .max(for_its_size)
                .saturating_sub(settlement_fee)
                .max(1)
        }
    };
    let aim = cost(rate, vsize).saturating_sub(settlement_fee);
    if aim == 0 && !matches!(waiting, Waiting::Rival { .. }) {
        return None;
    }
    (least <= most_sats).then(|| least..=aim.clamp(least, most_sats))
}

/// The child: it spends the anchor and one coin, and gives the rest back to `key`. It takes the
/// smallest coin that can pay the whole fee, or else the largest, as long as that can pay the least.
pub fn child(
    settlement: &Transaction,
    coins: &[Coin],
    fee: &RangeInclusive<u64>,
    key: &Keypair,
) -> Option<Transaction> {
    let anchor = settlement.output.first()?;
    // Everything but what has to come back.
    let pays = |coin: &Coin| (coin.sats + anchor.value.to_sat()).saturating_sub(DUST_SATS);
    let enough = coins.iter().filter(|coin| pays(coin) >= *fee.end());
    let coin = (enough.min_by_key(|coin| coin.sats)).or(coins.iter().max_by_key(|c| c.sats))?;
    let fee_sats = pays(coin).min(*fee.end());
    if fee_sats < *fee.start() {
        return None;
    }
    let input = |previous_output| TxIn {
        previous_output,
        sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
        ..TxIn::default()
    };
    let mut tx = Transaction {
        // Only such a child can spend a version 3 transaction that is not confirmed.
        version: Version(3),
        lock_time: LockTime::ZERO,
        input: vec![
            input(OutPoint::new(settlement.compute_txid(), 0)),
            input(coin.outpoint),
        ],
        output: vec![TxOut {
            value: Amount::from_sat(coin.sats + anchor.value.to_sat() - fee_sats),
            script_pubkey: script(key),
        }],
    };
    let spent = TxOut {
        value: Amount::from_sat(coin.sats),
        script_pubkey: script(key),
    };
    // The digest commits to what both inputs are worth. If a node lied about that, the signature is
    // invalid, and nothing is lost.
    let digest = SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(
            1,
            &Prevouts::All(&[anchor, &spent]),
            TapSighashType::Default,
        )
        .ok()?;
    let key = key.tap_tweak(SECP256K1, None).to_keypair();
    let signature = SECP256K1.sign_schnorr_no_aux_rand(&digest.into(), &key);
    tx.input[1].witness = Witness::from_slice(&[signature.serialize()]);
    Some(tx)
}
