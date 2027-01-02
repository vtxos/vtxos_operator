//! One channel as either side sees it: the agreed terms, the transactions that can spend it, and
//! what a confirmed spend means. Both sides build every transaction themselves, from here.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, Message, XOnlyPublicKey, SECP256K1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde::{Deserialize, Serialize};

use crate::messages::{Obligation, Receipt, Renewal, Request};
use crate::policy::{Expiry, Policy};
use crate::Error;

/// What goes to the anchor of every settlement: an output that anyone can spend, so that a child
/// can pay a higher fee for both. It is the least that nodes relay.
pub const ANCHOR_SATS: u64 = 240;

/// The services a user can pay, each with one fixed payout script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    pub version: u32,
    pub payouts: BTreeMap<String, ScriptBuf>,
}

/// Where a channel stops taking payments. Both sides check every candidate against these.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_fee_sats: u64,
    /// In sat/vB. The fee is fixed, so every added output thins it out.
    pub min_feerate: u64,
    /// Of the signed settlement, in vB.
    pub max_vsize: u64,
    /// For every output but the anchor, change included.
    pub dust_sats: u64,
    /// Blocks left in which a settlement can confirm before the user can contest it.
    pub min_blocks_left: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_fee_sats: 1_000,
            min_feerate: 1,
            max_vsize: 2_000,
            dust_sats: 330,
            min_blocks_left: 6,
        }
    }
}

/// What the operator offers and the wallet accepts before boarding. Fixed for the channel's life.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agreement {
    pub registry: Registry,
    /// What one settlement pays the miners.
    pub fee_sats: u64,
    pub limits: Limits,
    /// Signs the operator's receipts.
    pub receipt_key: XOnlyPublicKey,
}

/// One off-chain state: everything paid so far, per service.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub sequence: u64,
    pub paid: BTreeMap<String, u64>,
}

impl State {
    pub fn paid_to(&self, service: &str) -> u64 {
        self.paid.get(service).copied().unwrap_or(0)
    }
}

/// The confirmed output a channel spends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Funding {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    /// C, the block that confirmed it.
    pub height: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Channel {
    pub policy: Policy,
    pub agreement: Agreement,
    /// `None` while there is nothing to spend: before the deposit, and after the exit.
    pub funding: Option<Funding>,
}

/// How a channel was spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Spend {
    /// By the settlement of this state.
    Settled(u64),
    /// By the user alone.
    Refund,
    /// By a settlement this side has no record of, as after restoring an old backup.
    Unknown,
}

/// A confirmed spend, compared with the last state this side accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub txid: Txid,
    pub height: u32,
    pub spend: Spend,
    /// The last accepted state. A settlement of anything older is stale.
    pub latest: u64,
    /// What services hold receipts for and this transaction did not pay them.
    pub shortfall: BTreeMap<String, u64>,
}

impl Channel {
    pub fn new(policy: Policy, agreement: Agreement) -> Result<Self, Error> {
        let scripts: BTreeSet<_> = agreement.registry.payouts.values().collect();
        let anchor = scripts.contains(&ScriptBuf::new_p2a());
        if scripts.len() != agreement.registry.payouts.len() || anchor {
            return Err(Error::DuplicateOutput);
        }
        if agreement.fee_sats > agreement.limits.max_fee_sats {
            return Err(Error::FeeTooHigh {
                fee_sats: agreement.fee_sats,
            });
        }
        if policy.expiry == Expiry::Delay(0) {
            return Err(Error::BadExpiry);
        }
        Ok(Self {
            policy,
            agreement,
            funding: None,
        })
    }

    /// Takes the confirmed transaction that pays this channel's script, and with it fixes H.
    pub fn fund(&self, tx: &Transaction, height: u32) -> Result<Self, Error> {
        let script = self.policy.script_pubkey();
        let mut paying = (0..)
            .zip(&tx.output)
            .filter(|(_, o)| o.script_pubkey == script);
        let (Some((vout, output)), None) = (paying.next(), paying.next()) else {
            return Err(Error::WrongFunding);
        };
        self.fund_output(OutPoint::new(tx.compute_txid(), vout), output, height)
    }

    /// The same, of one confirmed output.
    pub fn fund_output(
        &self,
        outpoint: OutPoint,
        output: &TxOut,
        height: u32,
    ) -> Result<Self, Error> {
        if self.funding.is_some() || output.script_pubkey != self.policy.script_pubkey() {
            return Err(Error::WrongFunding);
        }
        Ok(Self {
            funding: Some(Funding {
                outpoint,
                value_sats: output.value.to_sat(),
                height,
            }),
            ..self.clone()
        })
    }

    pub fn funding(&self) -> Result<&Funding, Error> {
        self.funding.as_ref().ok_or(Error::NotFunded)
    }

    /// Whether this receipt is for the output the channel now spends, not an earlier one.
    pub fn issued(&self, receipt: &Receipt) -> bool {
        self.funding.as_ref().map(|f| f.outpoint) == Some(receipt.obligation.request.channel)
    }

    /// H, the last block in which a refund cannot contest a settlement.
    pub fn expiry_height(&self) -> Result<u32, Error> {
        match self.policy.expiry {
            Expiry::Delay(blocks) => (self.funding()?.height)
                .checked_add(u32::from(blocks) - 1)
                .ok_or(Error::Overflow),
            Expiry::Height(height) => Ok(height),
        }
    }

    /// The first block that can contain the user's refund.
    pub fn exit_height(&self) -> Result<u32, Error> {
        Ok((self.expiry_height()? + 1).max(self.funding()?.height))
    }

    fn change(&self, height: u32) -> Policy {
        Policy {
            expiry: Expiry::Height(height),
            ..self.policy.clone()
        }
    }

    /// The unsigned settlement of a state: the anchor, one output per paid service, sorted by
    /// script, then the change, which the user can take alone after `change_height`.
    ///
    /// Version 3 lets it have one small unconfirmed child, so nobody can use the anchor to make
    /// raising the fee expensive.
    pub fn settlement(&self, state: &State, change_height: u32) -> Result<Transaction, Error> {
        let funding = self.funding()?;
        let output = |sats, script_pubkey| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey,
        };
        let mut change = (funding.value_sats)
            .checked_sub(self.agreement.fee_sats)
            .and_then(|sats| sats.checked_sub(ANCHOR_SATS))
            .ok_or(Error::InsufficientFunds)?;
        let mut outputs = Vec::new();
        for (service, sats) in &state.paid {
            let script = self.agreement.registry.payouts.get(service);
            let script = script.ok_or_else(|| Error::UnknownService(service.clone()))?;
            change = change.checked_sub(*sats).ok_or(Error::InsufficientFunds)?;
            outputs.push(output(*sats, script.clone()));
        }
        outputs.sort_by(|a, b| a.script_pubkey.cmp(&b.script_pubkey));
        outputs.insert(0, output(ANCHOR_SATS, ScriptBuf::new_p2a()));
        outputs.push(output(change, self.change(change_height).script_pubkey()));

        let scripts: BTreeSet<_> = outputs.iter().map(|o| &o.script_pubkey).collect();
        if scripts.len() != outputs.len() {
            return Err(Error::DuplicateOutput);
        }
        Ok(Transaction {
            version: Version(3),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: funding.outpoint,
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..TxIn::default()
            }],
            output: outputs,
        })
    }

    /// The state one more payment leads to and its settlement, if the terms and limits allow it.
    pub fn next(
        &self,
        state: &State,
        request: &Request,
        tip: u32,
    ) -> Result<(State, Transaction), Error> {
        let registry = &self.agreement.registry;
        if request.channel != self.funding()?.outpoint {
            return Err(Error::WrongChannel);
        }
        if request.registry_version != registry.version {
            return Err(Error::WrongRegistry);
        }
        if request.sequence != state.sequence + 1 {
            return Err(Error::StaleSequence {
                expected: state.sequence + 1,
                got: request.sequence,
            });
        }
        // The wallet makes it up, and the operator has to have room for it.
        let printable = request.id.bytes().all(|byte| matches!(byte, b' '..=b'~'));
        if !(1..=64).contains(&request.id.len()) || !printable {
            return Err(Error::BadRequestId);
        }
        if !registry.payouts.contains_key(&request.service) {
            return Err(Error::UnknownService(request.service.clone()));
        }
        if request.sats == 0 {
            return Err(Error::ZeroIncrement);
        }
        let mut next = State {
            sequence: request.sequence,
            paid: state.paid.clone(),
        };
        let paid = next.paid.entry(request.service.clone()).or_default();
        *paid = paid.checked_add(request.sats).ok_or(Error::Overflow)?;
        let tx = self.settlement(&next, self.expiry_height()?)?;
        self.check_limits(&tx, tip)?;
        Ok((next, tx))
    }

    /// The settlement that moves the exit to a later block. It pays every service what it is owed.
    pub fn renewed(
        &self,
        state: &State,
        renewal: &Renewal,
        tip: u32,
    ) -> Result<Transaction, Error> {
        if renewal.channel != self.funding()?.outpoint {
            return Err(Error::WrongChannel);
        }
        if renewal.sequence != state.sequence {
            return Err(Error::StaleSequence {
                expected: state.sequence,
                got: renewal.sequence,
            });
        }
        let later = renewal.expiry_height > self.expiry_height()?;
        if !later || LockTime::from_height(renewal.expiry_height).is_err() {
            return Err(Error::BadExpiry);
        }
        let tx = self.settlement(state, renewal.expiry_height)?;
        self.check_limits(&tx, tip)?;
        Ok(tx)
    }

    fn check_limits(&self, tx: &Transaction, tip: u32) -> Result<(), Error> {
        let (limits, fee_sats) = (&self.agreement.limits, self.agreement.fee_sats);
        let vsize = self.signed_vsize(tx);
        if vsize > limits.max_vsize {
            return Err(Error::TooLarge { vsize });
        }
        if fee_sats < vsize.saturating_mul(limits.min_feerate) {
            return Err(Error::FeerateTooLow { fee_sats, vsize });
        }
        for output in tx.output.iter().skip(1) {
            // Some scripts need more than the configured minimum before nodes relay them.
            let relayable = output.script_pubkey.minimal_non_dust().to_sat();
            let sats = output.value.to_sat();
            if sats < limits.dust_sats.max(relayable) {
                return Err(Error::Dust { sats });
            }
        }
        let blocks_left = self.expiry_height()?.saturating_sub(tip);
        if blocks_left < limits.min_blocks_left {
            return Err(Error::TooCloseToExpiry { blocks_left });
        }
        Ok(())
    }

    /// The size a settlement will have once signed. Every signature is 64 bytes.
    pub fn signed_vsize(&self, tx: &Transaction) -> u64 {
        let placeholder = Signature::from_slice(&[0; 64]).expect("64 bytes");
        self.complete(tx.clone(), &placeholder).vsize() as u64
    }

    /// The wallet's check of the operator's transaction. The only one it accepts is the one it
    /// built itself; for any other, the error names the first difference.
    pub fn verify(
        &self,
        tx: &Transaction,
        expected: &Transaction,
        before: &State,
        after: &State,
    ) -> Result<(), Error> {
        if tx == expected {
            return Ok(());
        }
        let funding = self.funding()?;
        if tx.input.len() != 1 || tx.input[0].previous_output != funding.outpoint {
            return Err(Error::WrongInput);
        }
        let Some((anchor, rest)) = tx.output.split_first() else {
            return Err(Error::NotCanonical);
        };
        if *anchor != expected.output[0] {
            return Err(Error::WrongAnchor);
        }
        let Some((change, payouts)) = rest.split_last() else {
            return Err(Error::NotCanonical);
        };
        let registry = &self.agreement.registry.payouts;
        let mut paid = BTreeMap::new();
        for TxOut {
            value,
            script_pubkey,
        } in payouts
        {
            let Some((service, _)) = registry.iter().find(|(_, s)| *s == script_pubkey) else {
                return Err(Error::UnexpectedOutput(script_pubkey.to_hex_string()));
            };
            if paid.insert(service, value.to_sat()).is_some() {
                return Err(Error::DuplicateOutput);
            }
        }
        if Some(&change.script_pubkey) != expected.output.last().map(|o| &o.script_pubkey) {
            return Err(Error::ChangePolicy);
        }
        for service in registry.keys() {
            let now = paid.get(service).copied().unwrap_or(0);
            if now < before.paid_to(service) {
                return Err(Error::BalanceDecreased(service.clone()));
            }
            if now != after.paid_to(service) {
                return Err(Error::WrongIncrement(service.clone()));
            }
        }
        // Wide enough that no set of outputs can overflow it.
        let total: u128 = (tx.output.iter())
            .map(|o| u128::from(o.value.to_sat()))
            .sum();
        if total + u128::from(self.agreement.fee_sats) != u128::from(funding.value_sats) {
            return Err(Error::WrongFee);
        }
        if !payouts.is_sorted_by(|a, b| a.script_pubkey < b.script_pubkey) {
            return Err(Error::OutputOrder);
        }
        Err(Error::NotCanonical)
    }

    /// What a receipt for this state promises.
    pub fn obligation(
        &self,
        request: &Request,
        state: &State,
        tx: &Transaction,
    ) -> Result<Obligation, Error> {
        Ok(Obligation {
            request: request.clone(),
            cumulative_sats: state.paid_to(&request.service),
            settlement_digest: self.joint_digest(tx)?,
            settlement_txid: tx.compute_txid(),
        })
    }

    /// The `SIGHASH_DEFAULT` digest for a joint spend. It commits to every output, and no message
    /// carries a sighash mode, so neither side can be asked for a weaker one.
    pub fn joint_digest(&self, tx: &Transaction) -> Result<TapSighash, Error> {
        self.digest(tx, &self.policy.joint_leaf())
    }

    fn digest(&self, tx: &Transaction, leaf: &ScriptBuf) -> Result<TapSighash, Error> {
        let spent = TxOut {
            value: Amount::from_sat(self.funding()?.value_sats),
            script_pubkey: self.policy.script_pubkey(),
        };
        SighashCache::new(tx)
            .taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[spent]),
                TapLeafHash::from_script(leaf, LeafVersion::TapScript),
                TapSighashType::Default,
            )
            .map_err(|_| Error::WrongInput)
    }

    /// Adds the joint signature. The result can be broadcast.
    pub fn complete(&self, tx: Transaction, signature: &Signature) -> Transaction {
        self.with_witness(tx, signature, self.policy.joint_leaf())
    }

    /// The user's way out: everything in the channel, less a fee, to `to`. It needs the user's own
    /// key and nothing from the operator.
    pub fn refund(
        &self,
        key: &Keypair,
        to: ScriptBuf,
        fee_sats: u64,
    ) -> Result<Transaction, Error> {
        let funding = self.funding()?;
        let (lock_time, sequence) = match self.policy.expiry {
            Expiry::Delay(blocks) => (LockTime::ZERO, Sequence::from_height(blocks)),
            Expiry::Height(height) => (
                LockTime::from_height(height).map_err(|_| Error::BadExpiry)?,
                Sequence::ENABLE_LOCKTIME_NO_RBF,
            ),
        };
        let sats = (funding.value_sats)
            .checked_sub(fee_sats)
            .ok_or(Error::InsufficientFunds)?;
        if sats < to.minimal_non_dust().to_sat() {
            return Err(Error::Dust { sats });
        }
        let tx = Transaction {
            version: Version::TWO,
            lock_time,
            input: vec![TxIn {
                previous_output: funding.outpoint,
                sequence,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(sats),
                script_pubkey: to,
            }],
        };
        self.sign_alone(tx, key)
    }

    /// Signs a spend through the unilateral leaf.
    pub fn sign_alone(&self, tx: Transaction, key: &Keypair) -> Result<Transaction, Error> {
        let leaf = self.policy.unilateral_leaf();
        let digest = Message::from(self.digest(&tx, &leaf)?);
        let signature = SECP256K1.sign_schnorr_no_aux_rand(&digest, key);
        Ok(self.with_witness(tx, &signature, leaf))
    }

    fn with_witness(
        &self,
        mut tx: Transaction,
        signature: &Signature,
        leaf: ScriptBuf,
    ) -> Transaction {
        let control_block = self.policy.control_block(&leaf).serialize();
        tx.input[0].witness =
            Witness::from_slice(&[&signature.serialize()[..], leaf.as_bytes(), &control_block]);
        tx
    }

    /// What a confirmed spend did, and the channel afterwards: the change as a new channel with
    /// the same keys and its own exit block, or this one with nothing left in it.
    ///
    /// `owed` is the last state this side accepted, `known` every state it signed, and
    /// `change_heights` the exit blocks it agreed to.
    pub fn reconcile(
        &self,
        owed: &State,
        known: &[State],
        change_heights: &[u32],
        spend: &Transaction,
        height: u32,
    ) -> Result<(Report, Channel), Error> {
        let outpoint = self.funding()?.outpoint;
        let input = (spend.input.iter())
            .find(|input| input.previous_output == outpoint)
            .ok_or(Error::UnrelatedSpend)?;
        let txid = spend.compute_txid();
        let settles = |state: &&State| {
            change_heights.iter().any(|height| {
                let tx = self.settlement(state, *height);
                tx.is_ok_and(|tx| tx.compute_txid() == txid)
            })
        };
        let leaf = input.witness.taproot_leaf_script().map(|leaf| leaf.script);
        // Every channel starts from the empty state, which has no receipt to be known by.
        let start = State::default();
        let how = match known.iter().chain([&start]).find(settles) {
            Some(state) => Spend::Settled(state.sequence),
            None if leaf == Some(self.policy.unilateral_leaf().as_script()) => Spend::Refund,
            None => Spend::Unknown,
        };

        let mut shortfall = BTreeMap::new();
        for (service, owed) in &owed.paid {
            let script = self.agreement.registry.payouts.get(service);
            let paid = (spend.output.iter())
                .filter(|o| Some(&o.script_pubkey) == script)
                .fold(0u64, |sum, o| sum.saturating_add(o.value.to_sat()));
            if paid < *owed {
                shortfall.insert(service.clone(), owed - paid);
            }
        }

        // Found by script, not by state, so a wallet with an old backup still finds its change.
        let empty = Self {
            funding: None,
            ..self.clone()
        };
        let successor = change_heights.iter().find_map(|change_height| {
            let policy = self.change(*change_height);
            let change = Self {
                policy,
                ..empty.clone()
            };
            change.fund(spend, height).ok()
        });
        if how == Spend::Unknown && successor.is_none() {
            // There is change somewhere that this side cannot place. Keep the old record.
            return Err(Error::LostChange);
        }
        let report = Report {
            txid,
            height,
            spend: how,
            latest: owed.sequence,
            shortfall,
        };
        Ok((report, successor.unwrap_or(empty)))
    }
}
