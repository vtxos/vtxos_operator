//! The operator's rules for one user's channel, and its record of what was paid. The settlement
//! guest stores one of these for each user.
//!
//! No private key is in here and nothing is signed here. Every change is made in memory, and the
//! caller stores it before acting on it.

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, SECP256K1};
use bitcoin::{OutPoint, TapSighash, Transaction, TxOut};
use serde::{Deserialize, Serialize};

use crate::channel::{Agreement, Channel, Report, State};
use crate::messages::{Obligation, Renewal, Request};
use crate::policy::Policy;
use crate::Error;

/// Payments one channel takes before it has to be settled, and how many older ones stay on record
/// after that. The settlement guest stores a channel manager as one value of at most 384 KiB, and
/// one that did not fit could not be settled either.
// ponytail: some 500 bytes each, read and written with every payment. Keep each obligation under a
// key of its own to lift the limit.
pub const MAX_PAYMENTS: usize = 250;

/// How many earlier channels' reports stay on record, for the same reason.
pub const MAX_REPORTS: usize = 20;

/// The operator's side of one channel. There is one for each user, not one for all of them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChannelManager {
    channel: Channel,
    /// The last accepted state.
    state: State,
    /// Settles `state`. Older signatures are not kept: Bitcoin would take them just as well.
    signature: Option<Signature>,
    /// Everything promised in this channel, after the last promises made before it.
    obligations: Vec<Obligation>,
    /// The signed transaction that ends the channel. It is stored before anyone broadcasts it,
    /// and no payment is accepted after that.
    closing: Option<Transaction>,
    /// The later H of a renewal that may have been broadcast.
    renewed_expiry_height: Option<u32>,
    reports: Vec<Report>,
}

impl ChannelManager {
    pub fn new(policy: Policy, agreement: Agreement) -> Result<Self, Error> {
        Ok(Self {
            channel: Channel::new(policy, agreement)?,
            state: State::default(),
            signature: None,
            obligations: vec![],
            closing: None,
            renewed_expiry_height: None,
            reports: vec![],
        })
    }

    pub fn channel(&self) -> &Channel {
        &self.channel
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// The transaction that is ending the channel.
    pub fn closing(&self) -> Option<&Transaction> {
        self.closing.as_ref()
    }

    /// What services are to get from the settlement of the last state.
    pub fn owed_sats(&self) -> u64 {
        self.state.paid.values().sum()
    }

    pub fn reports(&self) -> &[Report] {
        &self.reports
    }

    /// The block height from which the operator has to act for the services' sake: at once when the
    /// channel is closing, and otherwise while a settlement still has time to confirm. `None` if
    /// it owes nobody anything.
    pub fn due(&self) -> Option<u32> {
        if self.closing.is_some() {
            return Some(0);
        }
        self.signature?;
        let last = self.channel.expiry_height().ok()?;
        Some(last.saturating_sub(self.channel.agreement.limits.min_blocks_left))
    }

    /// Takes a channel that is still empty, or is empty again after the user left. The record of
    /// the last one stays.
    pub fn reopen(&mut self, policy: Policy, agreement: Agreement) -> Result<(), Error> {
        if self.channel.funding.is_some() {
            return Err(Error::WrongFunding);
        }
        self.channel = Channel::new(policy, agreement)?;
        Ok(())
    }

    /// Records the confirmed deposit, as the operator's own node reports it.
    pub fn record_funding(
        &mut self,
        deposit: OutPoint,
        output: &TxOut,
        height: u32,
    ) -> Result<(), Error> {
        self.channel = self.channel.with_funding_output(deposit, output, height)?;
        Ok(())
    }

    fn next(&self, request: &Request, tip: u32) -> Result<(State, Transaction), Error> {
        if self.closing.is_some() {
            return Err(Error::Closing);
        }
        if self.state.sequence >= MAX_PAYMENTS as u64 {
            return Err(Error::HistoryFull);
        }
        self.channel.next(&self.state, request, tip)
    }

    /// What was promised for a request that was accepted before.
    pub fn accepted(&self, request: &Request) -> Result<Option<Obligation>, Error> {
        match (self.obligations.iter()).find(|known| known.request.id == request.id) {
            None => Ok(None),
            Some(known) if known.request == *request => Ok(Some(known.clone())),
            Some(_) => Err(Error::ReusedRequestId(request.id.clone())),
        }
    }

    /// The settlement a new request leads to, and the digest to sign it by. Changes nothing.
    pub fn propose(&self, request: &Request, tip: u32) -> Result<(Transaction, TapSighash), Error> {
        let (_, tx) = self.next(request, tip)?;
        let digest = self.channel.joint_digest(&tx)?;
        Ok((tx, digest))
    }

    /// Accepts a request with the joint signature on its settlement, and returns what that
    /// promises. A request that was accepted before is not accepted twice.
    pub fn accept(
        &mut self,
        request: &Request,
        signature: &Signature,
        tip: u32,
    ) -> Result<Obligation, Error> {
        if let Some(known) = self.accepted(request)? {
            return Ok(known);
        }
        let (state, tx) = self.next(request, tip)?;
        self.verify(&tx, signature)?;
        let obligation = self.channel.obligation(request, &state, &tx)?;
        self.state = state;
        self.signature = Some(*signature);
        self.obligations.push(obligation.clone());
        Ok(obligation)
    }

    /// Whether this is the joint key's signature on a transaction this manager built itself.
    fn verify(&self, tx: &Transaction, signature: &Signature) -> Result<(), Error> {
        let digest = Message::from(self.channel.joint_digest(tx)?);
        SECP256K1
            .verify_schnorr(signature, &digest, &self.channel.policy.joint_key)
            .map_err(|_| Error::BadSignature)
    }

    /// Stops all payments, and returns the settlement of the last state to broadcast. Asked again,
    /// it returns what is already ending the channel.
    pub fn close(&mut self) -> Result<Transaction, Error> {
        if let Some(closing) = &self.closing {
            return Ok(closing.clone());
        }
        let signature = self.signature.ok_or(Error::NothingToSettle)?;
        let tx = (self.channel).settlement(&self.state, self.channel.expiry_height()?)?;
        let tx = self.channel.complete(tx, &signature);
        self.closing = Some(tx.clone());
        Ok(tx)
    }

    /// The transaction a renewal leads to, and the digest to sign it by. One that was cut short
    /// can be asked for again, but nothing overtakes a settlement.
    pub fn propose_renewal(
        &self,
        renewal: &Renewal,
        tip: u32,
    ) -> Result<(Transaction, TapSighash), Error> {
        if self.closing.is_some() && self.renewed_expiry_height != Some(renewal.expiry_height) {
            return Err(Error::Closing);
        }
        let tx = self.channel.renewal_settlement(&self.state, renewal, tip)?;
        let digest = self.channel.joint_digest(&tx)?;
        Ok((tx, digest))
    }

    /// Ends the channel with a renewal, and returns it to broadcast.
    pub fn accept_renewal(
        &mut self,
        renewal: &Renewal,
        signature: &Signature,
        tip: u32,
    ) -> Result<Transaction, Error> {
        let (tx, _) = self.propose_renewal(renewal, tip)?;
        self.verify(&tx, signature)?;
        let tx = self.channel.complete(tx, signature);
        self.closing = Some(tx.clone());
        self.renewed_expiry_height = Some(renewal.expiry_height);
        Ok(tx)
    }

    /// Records a confirmed spend, flags what services are still owed, and carries on with the
    /// change if there is any.
    pub fn record_spend(&mut self, spend: &Transaction, height: u32) -> Result<Report, Error> {
        let (ended, txid) = (self.channel.funding()?.outpoint, spend.compute_txid());
        // The state this transaction settles, or the last one if it settles none.
        let mut state = State::default();
        for paid in (self.obligations.iter()).filter(|o| o.request.channel == ended) {
            state.sequence = paid.request.sequence;
            let pay_to = paid.request.pay_to.clone();
            state.paid.insert(pay_to, paid.cumulative_sats);
            if paid.settlement_txid == txid {
                break;
            }
        }
        let mut heights = vec![self.channel.expiry_height()?];
        heights.extend(self.renewed_expiry_height);
        let (report, channel) =
            (self.channel).reconcile(&self.state, &[state], &heights, spend, height)?;
        self.channel = channel;
        self.state = State::default();
        self.signature = None;
        let forgotten = self.obligations.len().saturating_sub(MAX_PAYMENTS);
        self.obligations.drain(..forgotten);
        self.closing = None;
        self.renewed_expiry_height = None;
        self.reports.push(report.clone());
        let forgotten = self.reports.len().saturating_sub(MAX_REPORTS);
        self.reports.drain(..forgotten);
        Ok(report)
    }
}
