//! The operator's rules for one user's channel, and its record of what was paid.
//!
//! No private key is in here and nothing is signed here, so this part can run away from the keys:
//! the settlement guest keeps one ledger for each user, and [`crate::Operator`] is a ledger with
//! its keys and a file. Every change is made in memory; the caller stores it before acting on it.

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, SECP256K1};
use bitcoin::Transaction;
use serde::{Deserialize, Serialize};

use crate::channel::{Agreement, Channel, Report, State};
use crate::messages::{Obligation, Renewal, Request};
use crate::policy::Policy;
use crate::Error;

/// Payments one channel takes before it has to be settled, and how many older ones stay on record
/// after that. The settlement guest stores a ledger as one value of at most 4 MiB.
// ponytail: about 500 bytes each, read and written with every payment. Keep each obligation under
// a key of its own to lift the limit.
pub const MAX_PAYMENTS: usize = 3_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ledger {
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
    /// The later exit block of a renewal that may have been broadcast.
    renewal: Option<u32>,
    reports: Vec<Report>,
}

/// What a request still needs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proposed {
    /// Nothing: it was accepted before, and this is what was promised.
    Accepted(Obligation),
    /// Both halves of a signature on this settlement.
    Sign(Transaction),
}

impl Ledger {
    pub fn new(policy: Policy, agreement: Agreement) -> Result<Self, Error> {
        Ok(Self {
            channel: Channel::new(policy, agreement)?,
            state: State::default(),
            signature: None,
            obligations: vec![],
            closing: None,
            renewal: None,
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

    /// Takes the channel with its confirmed deposit, as the operator's own node reports it.
    pub fn fund(&mut self, funded: Channel) {
        self.channel = funded;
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

    /// What a request needs before it can be accepted. Changes nothing.
    pub fn propose(&self, request: &Request, tip: u32) -> Result<Proposed, Error> {
        match (self.obligations.iter()).find(|known| known.request.id == request.id) {
            None => Ok(Proposed::Sign(self.next(request, tip)?.1)),
            Some(known) if known.request == *request => Ok(Proposed::Accepted(known.clone())),
            Some(_) => Err(Error::ReusedRequestId(request.id.clone())),
        }
    }

    /// Accepts a request with the joint signature on its settlement, and returns what that
    /// promises. A request that was accepted before is not accepted twice.
    pub fn accept(
        &mut self,
        request: &Request,
        signature: &Signature,
        tip: u32,
    ) -> Result<Obligation, Error> {
        if let Proposed::Accepted(known) = self.propose(request, tip)? {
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

    /// Whether this is the joint key's signature on a transaction this ledger built itself.
    fn verify(&self, tx: &Transaction, signature: &Signature) -> Result<(), Error> {
        let digest = Message::from(self.channel.joint_digest(tx)?);
        SECP256K1
            .verify_schnorr(signature, &digest, &self.channel.policy.joint_key)
            .map_err(|_| Error::BadSignature)
    }

    /// Stops all payments, and returns the settlement of the last state to broadcast. Asked again,
    /// it returns what is already ending the channel.
    pub fn close(&mut self) -> Result<Transaction, Error> {
        match (&self.closing, self.signature) {
            (Some(closing), _) => Ok(closing.clone()),
            (None, Some(signature)) => self.settle(&self.state.clone(), &signature),
            (None, None) => Err(Error::NothingToSettle),
        }
    }

    /// Ends the channel with this state, whichever it is.
    pub(crate) fn settle(
        &mut self,
        state: &State,
        signature: &Signature,
    ) -> Result<Transaction, Error> {
        let tx = (self.channel).settlement(state, self.channel.expiry_height()?)?;
        let tx = self.channel.complete(tx, signature);
        self.closing = Some(tx.clone());
        Ok(tx)
    }

    /// The transaction a renewal needs signed. One that was cut short can be asked for again, but
    /// nothing overtakes a settlement.
    pub fn propose_renewal(&self, renewal: &Renewal, tip: u32) -> Result<Transaction, Error> {
        if self.closing.is_some() && self.renewal != Some(renewal.expiry_height) {
            return Err(Error::Closing);
        }
        self.channel.renewed(&self.state, renewal, tip)
    }

    /// Ends the channel with a renewal, and returns it to broadcast.
    pub fn accept_renewal(
        &mut self,
        renewal: &Renewal,
        signature: &Signature,
        tip: u32,
    ) -> Result<Transaction, Error> {
        let tx = self.propose_renewal(renewal, tip)?;
        self.verify(&tx, signature)?;
        let tx = self.channel.complete(tx, signature);
        self.closing = Some(tx.clone());
        self.renewal = Some(renewal.expiry_height);
        Ok(tx)
    }

    /// Records a confirmed spend, flags what services are still owed, and carries on with the
    /// change if there is any. `older` are accepted states besides the last one, which the report
    /// can only name if it is told of them.
    pub fn confirm(
        &mut self,
        older: &[State],
        spend: &Transaction,
        height: u32,
    ) -> Result<Report, Error> {
        let known = [older, std::slice::from_ref(&self.state)].concat();
        let mut heights = vec![self.channel.expiry_height()?];
        heights.extend(self.renewal);
        let (report, channel) =
            (self.channel).reconcile(&self.state, &known, &heights, spend, height)?;
        self.channel = channel;
        self.state = State::default();
        self.signature = None;
        let forgotten = self.obligations.len().saturating_sub(MAX_PAYMENTS);
        self.obligations.drain(..forgotten);
        self.closing = None;
        self.renewal = None;
        self.reports.push(report.clone());
        Ok(report)
    }
}
