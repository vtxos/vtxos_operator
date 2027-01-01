//! The operator's side. Services trust it to acknowledge, pick and settle the right state.

use std::collections::BTreeMap;
use std::path::Path;

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, XOnlyPublicKey};
use bitcoin::Transaction;
use serde::{Deserialize, Serialize};

use crate::channel::{Agreement, Channel, Report, State};
use crate::joint::{JointKey, Round};
use crate::messages::{Answer, Proposal, Receipt, Renewal, Request, SignedRenewal, SignedRequest};
use crate::policy::{Expiry, Policy};
use crate::store::Saved;
use crate::Error;

/// Rounds a wallet can leave open before they are all dropped. It can simply ask again.
const MAX_OPEN_ROUNDS: usize = 16;

/// Serves one user. Every change needs `&mut self` and the file's lock, so updates are made one
/// at a time.
// ponytail: one user per file. Key the channels by outpoint to serve many.
pub struct Operator {
    data: Saved<Data>,
    /// By request ID. In memory only: a nonce that reached a disk could come back and be reused.
    rounds: BTreeMap<String, Round>,
    renewal_round: Option<Round>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Data {
    receipt_key: Keypair,
    joint: JointKey,
    channel: Channel,
    accepted: Vec<Accepted>,
    /// Set before a settlement can be broadcast. No payment is accepted after that.
    closing: bool,
    /// The later exit block of a renewal that may have been broadcast.
    renewal: Option<u32>,
    reports: Vec<Report>,
}

/// An accepted state and the signature that settles it. Nothing ever sends that signature to the
/// wallet, which could otherwise broadcast an old state itself.
#[derive(Clone, Serialize, Deserialize)]
struct Accepted {
    state: State,
    receipt: Receipt,
    signature: Signature,
}

impl Operator {
    pub fn create(
        path: &Path,
        receipt_key: Keypair,
        joint: JointKey,
        user_key: XOnlyPublicKey,
        delay: u16,
        agreement: Agreement,
    ) -> Result<Self, Error> {
        if receipt_key.x_only_public_key().0 != agreement.receipt_key {
            return Err(Error::BadReceipt);
        }
        let policy = Policy {
            joint_key: joint.public(),
            user_key,
            expiry: Expiry::Delay(delay),
        };
        let data = Data {
            receipt_key,
            joint,
            channel: Channel::new(policy, agreement)?,
            accepted: vec![],
            closing: false,
            renewal: None,
            reports: vec![],
        };
        Ok(Self::with(Saved::create(path, data)?))
    }

    pub fn open(path: &Path) -> Result<Self, Error> {
        Ok(Self::with(Saved::open(path)?))
    }

    fn with(data: Saved<Data>) -> Self {
        Self {
            data,
            rounds: BTreeMap::new(),
            renewal_round: None,
        }
    }

    pub fn channel(&self) -> &Channel {
        &self.data.channel
    }

    /// The accepted states of the open channel, oldest first.
    fn history(&self) -> impl DoubleEndedIterator<Item = &Accepted> {
        (self.data.accepted.iter()).filter(|a| self.data.channel.issued(&a.receipt))
    }

    pub fn state(&self) -> State {
        let last = self.history().next_back();
        last.map_or_else(State::default, |a| a.state.clone())
    }

    pub fn closing(&self) -> bool {
        self.data.closing
    }

    pub fn reports(&self) -> &[Report] {
        &self.data.reports
    }

    /// Records the confirmed deposit, as the operator's own node reports it.
    pub fn fund(&mut self, tx: &Transaction, height: u32) -> Result<(), Error> {
        let channel = self.data.channel.fund(tx, height)?;
        self.data.update(|data| data.channel = channel)
    }

    /// The receipt for a request that was already accepted, closed channels included.
    fn repeat(&self, request: &Request) -> Result<Option<Receipt>, Error> {
        let mut receipts = self.data.accepted.iter().map(|a| &a.receipt);
        match receipts.find(|r| r.obligation.request.id == request.id) {
            None => Ok(None),
            Some(receipt) if receipt.obligation.request == *request => Ok(Some(receipt.clone())),
            Some(_) => Err(Error::ReusedRequestId(request.id.clone())),
        }
    }

    fn next(&self, request: &Request, tip: u32) -> Result<(State, Transaction), Error> {
        if self.data.closing {
            return Err(Error::Closing);
        }
        self.data.channel.next(&self.state(), request, tip)
    }

    /// Answers a request with the settlement to sign, and opens a signing round for it.
    pub fn propose(&mut self, request: &Request, tip: u32) -> Result<Answer, Error> {
        if let Some(receipt) = self.repeat(request)? {
            return Ok(Answer::Receipt(receipt));
        }
        let (_, tx) = self.next(request, tip)?;
        let (round, commitment) = self.data.joint.open(self.data.channel.joint_digest(&tx)?);
        if self.rounds.len() >= MAX_OPEN_ROUNDS {
            self.rounds.clear();
        }
        self.rounds.insert(request.id.clone(), round);
        Ok(Answer::Proposal(Proposal { tx, commitment }))
    }

    /// Finishes the signature, keeps it, and returns a receipt. The receipt exists only once the
    /// state and its signature are on disk.
    pub fn accept(&mut self, signed: &SignedRequest, tip: u32) -> Result<Receipt, Error> {
        let request = &signed.request;
        if let Some(receipt) = self.repeat(request)? {
            return Ok(receipt);
        }
        let (state, tx) = self.next(request, tip)?;
        let obligation = self.data.channel.obligation(request, &state, &tx)?;
        let round = (self.rounds.remove(&request.id))
            .filter(|round| round.digest == obligation.settlement_digest)
            .ok_or(Error::NoOpenRound)?;
        let signature = self.data.joint.finish(round, &signed.half)?;
        let receipt = Receipt::sign(obligation, &self.data.receipt_key);
        let accepted = Accepted {
            state,
            receipt: receipt.clone(),
            signature,
        };
        self.data.update(|data| data.accepted.push(accepted))?;
        Ok(receipt)
    }

    /// Stops all payments, then returns the settlement to broadcast: the latest state, unless an
    /// older one is named. Any accepted state can be settled; Bitcoin does not know which is last.
    pub fn close(&mut self, sequence: Option<u64>) -> Result<Transaction, Error> {
        let sequence = sequence.unwrap_or(self.state().sequence);
        let Accepted {
            state, signature, ..
        } = (self.history())
            .find(|a| a.state.sequence == sequence)
            .ok_or(Error::NothingToSettle)?
            .clone();
        self.data.update(|data| data.closing = true)?;
        let channel = &self.data.channel;
        let tx = channel.settlement(&state, channel.expiry_height()?)?;
        Ok(channel.complete(tx, &signature))
    }

    /// A renewal that was cut short can be asked for again, but nothing overtakes a settlement.
    fn renewed(&self, renewal: &Renewal, tip: u32) -> Result<Transaction, Error> {
        if self.data.closing && self.data.renewal != Some(renewal.expiry_height) {
            return Err(Error::Closing);
        }
        self.data.channel.renewed(&self.state(), renewal, tip)
    }

    pub fn propose_renewal(&mut self, renewal: &Renewal, tip: u32) -> Result<Proposal, Error> {
        let tx = self.renewed(renewal, tip)?;
        let (round, commitment) = self.data.joint.open(self.data.channel.joint_digest(&tx)?);
        self.renewal_round = Some(round);
        Ok(Proposal { tx, commitment })
    }

    /// Finishes a renewal, which closes the old channel, and returns it to broadcast.
    pub fn accept_renewal(
        &mut self,
        signed: &SignedRenewal,
        tip: u32,
    ) -> Result<Transaction, Error> {
        let tx = self.renewed(&signed.renewal, tip)?;
        let digest = self.data.channel.joint_digest(&tx)?;
        let round = (self.renewal_round.take())
            .filter(|round| round.digest == digest)
            .ok_or(Error::NoOpenRound)?;
        let signature = self.data.joint.finish(round, &signed.half)?;
        self.data.update(|data| {
            data.closing = true;
            data.renewal = Some(signed.renewal.expiry_height);
        })?;
        Ok(self.data.channel.complete(tx, &signature))
    }

    /// Records a confirmed spend, flags what services are still owed, and carries on with the
    /// change if there is any.
    pub fn confirm(&mut self, spend: &Transaction, height: u32) -> Result<Report, Error> {
        let data = &*self.data;
        let known: Vec<State> = self.history().map(|a| a.state.clone()).collect();
        let mut heights = vec![data.channel.expiry_height()?];
        heights.extend(data.renewal);
        let (report, channel) =
            (data.channel).reconcile(&self.state(), &known, &heights, spend, height)?;
        self.rounds.clear();
        self.renewal_round = None;
        self.data.update(|data| {
            data.channel = channel;
            data.closing = false;
            data.renewal = None;
            data.reports.push(report.clone());
        })?;
        Ok(report)
    }
}
