//! The operator's side as one program: a [`Ledger`] with its keys and a file. Services trust it to
//! acknowledge, pick and settle the right state.

use std::collections::BTreeMap;
use std::path::Path;

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, XOnlyPublicKey};
use bitcoin::Transaction;
use serde::{Deserialize, Serialize};

use crate::channel::{Agreement, Channel, Report, State};
use crate::joint::{JointKey, Round};
use crate::ledger::{Ledger, Proposed};
use crate::messages::{Answer, Obligation, Proposal, Receipt, Renewal, Request};
use crate::messages::{SignedRenewal, SignedRequest};
use crate::policy::{Expiry, Policy};
use crate::store::Saved;
use crate::Error;

/// Rounds a wallet can leave open before they are all dropped. It can simply ask again.
const MAX_OPEN_ROUNDS: usize = 16;

/// Serves one user. Every change needs `&mut self` and the file's lock, so updates are made one
/// at a time.
// ponytail: one user per file. The settlement guest keeps a ledger for each of many.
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
    ledger: Ledger,
    /// Every state accepted in this channel and the signature that settles it. The ledger keeps
    /// only the last; the older ones are here to show what settling one of them does. Nothing ever
    /// sends a signature to the wallet, which could otherwise broadcast an old state itself.
    accepted: Vec<Accepted>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Accepted {
    state: State,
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
            ledger: Ledger::new(policy, agreement)?,
            accepted: vec![],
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
        self.data.ledger.channel()
    }

    pub fn state(&self) -> State {
        self.data.ledger.state().clone()
    }

    pub fn closing(&self) -> bool {
        self.data.ledger.closing().is_some()
    }

    pub fn reports(&self) -> &[Report] {
        self.data.ledger.reports()
    }

    /// Records the confirmed deposit, as the operator's own node reports it.
    pub fn fund(&mut self, tx: &Transaction, height: u32) -> Result<(), Error> {
        let channel = self.channel().fund(tx, height)?;
        self.data.update(|data| data.ledger.fund(channel))
    }

    fn receipt(&self, obligation: Obligation) -> Receipt {
        Receipt::sign(obligation, &self.data.receipt_key)
    }

    /// Answers a request with the settlement to sign, and opens a signing round for it.
    pub fn propose(&mut self, request: &Request, tip: u32) -> Result<Answer, Error> {
        let tx = match self.data.ledger.propose(request, tip)? {
            Proposed::Accepted(obligation) => return Ok(Answer::Receipt(self.receipt(obligation))),
            Proposed::Sign(tx) => tx,
        };
        let (round, commitment) = self.data.joint.open(self.channel().joint_digest(&tx)?);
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
        let tx = match self.data.ledger.propose(request, tip)? {
            Proposed::Accepted(obligation) => return Ok(self.receipt(obligation)),
            Proposed::Sign(tx) => tx,
        };
        let digest = self.channel().joint_digest(&tx)?;
        let round = (self.rounds.remove(&request.id))
            .filter(|round| round.digest == digest)
            .ok_or(Error::NoOpenRound)?;
        let signature = self.data.joint.finish(round, &signed.half)?;
        let mut ledger = self.data.ledger.clone();
        let obligation = ledger.accept(request, &signature, tip)?;
        self.data.update(|data| {
            let state = ledger.state().clone();
            data.accepted.push(Accepted { state, signature });
            data.ledger = ledger;
        })?;
        Ok(self.receipt(obligation))
    }

    /// Stops all payments, then returns the settlement to broadcast: the latest state, unless an
    /// older one is named. Any accepted state can be settled; Bitcoin does not know which is last.
    pub fn close(&mut self, sequence: Option<u64>) -> Result<Transaction, Error> {
        let mut ledger = self.data.ledger.clone();
        let tx = match sequence {
            None => ledger.close()?,
            Some(sequence) => {
                let old = (self.data.accepted.iter())
                    .find(|a| a.state.sequence == sequence)
                    .ok_or(Error::NothingToSettle)?;
                ledger.settle(&old.state, &old.signature)?
            }
        };
        self.data.update(|data| data.ledger = ledger)?;
        Ok(tx)
    }

    pub fn propose_renewal(&mut self, renewal: &Renewal, tip: u32) -> Result<Proposal, Error> {
        let tx = self.data.ledger.propose_renewal(renewal, tip)?;
        let (round, commitment) = self.data.joint.open(self.channel().joint_digest(&tx)?);
        self.renewal_round = Some(round);
        Ok(Proposal { tx, commitment })
    }

    /// Finishes a renewal, which closes the old channel, and returns it to broadcast.
    pub fn accept_renewal(
        &mut self,
        signed: &SignedRenewal,
        tip: u32,
    ) -> Result<Transaction, Error> {
        let renewal = &signed.renewal;
        let tx = self.data.ledger.propose_renewal(renewal, tip)?;
        let digest = self.channel().joint_digest(&tx)?;
        let round = (self.renewal_round.take())
            .filter(|round| round.digest == digest)
            .ok_or(Error::NoOpenRound)?;
        let signature = self.data.joint.finish(round, &signed.half)?;
        let mut ledger = self.data.ledger.clone();
        let tx = ledger.accept_renewal(renewal, &signature, tip)?;
        self.data.update(|data| data.ledger = ledger)?;
        Ok(tx)
    }

    /// Records a confirmed spend, flags what services are still owed, and carries on with the
    /// change if there is any.
    pub fn confirm(&mut self, spend: &Transaction, height: u32) -> Result<Report, Error> {
        let older: Vec<State> = self.data.accepted.iter().map(|a| a.state.clone()).collect();
        let mut ledger = self.data.ledger.clone();
        let report = ledger.confirm(&older, spend, height)?;
        self.rounds.clear();
        self.renewal_round = None;
        self.data.update(|data| {
            data.ledger = ledger;
            data.accepted.clear();
        })?;
        Ok(report)
    }
}
