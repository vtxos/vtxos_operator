//! The user's side. It trusts nothing the operator sends, and can leave with this file alone.

use std::path::Path;

use bitcoin::secp256k1::Keypair;
use bitcoin::{ScriptBuf, Transaction};
use serde::{Deserialize, Serialize};

use crate::channel::{Agreement, Channel, Report, State};
use crate::joint::{Half, JointKey};
use crate::messages::{Proposal, Receipt, Renewal, Request, SignedRenewal, SignedRequest};
use crate::policy::{Expiry, Policy, Scripts};
use crate::store::Saved;
use crate::Error;

pub struct Wallet {
    data: Saved<Data>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Data {
    /// A. With `channel`, this is all an exit needs.
    user_key: Keypair,
    /// Needed to pay, not to leave.
    joint: Option<JointKey>,
    channel: Channel,
    recovery: Recovery,
    accepted: Vec<Accepted>,
    /// Signed, with no receipt yet. The operator may settle it, so it counts as spent.
    pending: Option<Pending>,
    /// The later exit block the user has agreed to, until a spend confirms.
    renewal: Option<u32>,
    reports: Vec<Report>,
}

/// The scripts, control blocks and H, written out. Derived again and compared on every load.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Recovery {
    expiry_height: Option<u32>,
    scripts: Scripts,
}

impl Recovery {
    fn of(channel: &Channel) -> Self {
        Self {
            expiry_height: channel.expiry_height().ok(),
            scripts: channel.policy.scripts(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct Accepted {
    state: State,
    receipt: Receipt,
}

#[derive(Clone, Serialize, Deserialize)]
struct Pending {
    state: State,
    signed: SignedRequest,
}

impl Wallet {
    pub fn create(
        path: &Path,
        user_key: Keypair,
        joint: JointKey,
        delay: u16,
        agreement: Agreement,
    ) -> Result<Self, Error> {
        let policy = Policy {
            joint_key: joint.public(),
            user_key: user_key.x_only_public_key().0,
            expiry: Expiry::Delay(delay),
        };
        let channel = Channel::new(policy, agreement)?;
        let data = Data {
            user_key,
            joint: Some(joint),
            recovery: Recovery::of(&channel),
            channel,
            accepted: vec![],
            pending: None,
            renewal: None,
            reports: vec![],
        };
        Ok(Self {
            data: Saved::create(path, data)?,
        })
    }

    /// Refuses a file whose keys, scripts, control blocks and H do not belong together.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let data: Saved<Data> = Saved::open(path)?;
        let policy = &data.channel.policy;
        let joint = data.joint.as_ref().map_or(policy.joint_key, |j| j.public());
        let keys = (data.user_key.x_only_public_key().0, joint);
        if keys != (policy.user_key, policy.joint_key)
            || data.recovery != Recovery::of(&data.channel)
        {
            return Err(Error::Storage("the wallet file is inconsistent".into()));
        }
        Ok(Self { data })
    }

    pub fn channel(&self) -> &Channel {
        &self.data.channel
    }

    /// The acknowledged states of the open channel, oldest first.
    fn history(&self) -> impl DoubleEndedIterator<Item = &State> {
        (self.data.accepted.iter())
            .filter(|a| self.data.channel.issued(&a.receipt))
            .map(|a| &a.state)
    }

    /// The last state the operator has acknowledged.
    pub fn state(&self) -> State {
        self.history().next_back().cloned().unwrap_or_default()
    }

    /// The payment this wallet has signed and has no receipt for.
    pub fn pending(&self) -> Option<&SignedRequest> {
        self.data.pending.as_ref().map(|p| &p.signed)
    }

    pub fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.data.accepted.iter().map(|a| &a.receipt)
    }

    pub fn reports(&self) -> &[Report] {
        &self.data.reports
    }

    /// Records the confirmed deposit, as the user's own node reports it.
    pub fn fund(&mut self, tx: &Transaction, height: u32) -> Result<(), Error> {
        let channel = self.data.channel.fund(tx, height)?;
        self.data.update(|data| {
            data.recovery = Recovery::of(&channel);
            data.channel = channel;
        })
    }

    /// A payment to ask the operator for. A known ID gives the original request back. There is
    /// one unacknowledged payment at a time, and none after agreeing to a renewal.
    pub fn request(&self, id: &str, service: &str, sats: u64) -> Result<Request, Error> {
        let accepted = self.receipts().map(|r| &r.obligation.request);
        let pending = self.pending().map(|p| &p.request);
        if let Some(known) = accepted.chain(pending).find(|r| r.id == id) {
            return if (known.service.as_str(), known.sats) == (service, sats) {
                Ok(known.clone())
            } else {
                Err(Error::ReusedRequestId(id.into()))
            };
        }
        if let Some(pending) = self.pending() {
            return Err(Error::PaymentPending(pending.request.id.clone()));
        }
        if self.data.renewal.is_some() {
            return Err(Error::Closing);
        }
        Ok(Request {
            channel: self.data.channel.funding()?.outpoint,
            registry_version: self.data.channel.agreement.registry.version,
            sequence: self.state().sequence + 1,
            id: id.into(),
            service: service.into(),
            sats,
        })
    }

    /// Checks the operator's transaction against this wallet's own, and signs it. What was signed
    /// is on disk before it is returned.
    pub fn sign(
        &mut self,
        request: &Request,
        proposal: &Proposal,
        tip: u32,
    ) -> Result<SignedRequest, Error> {
        self.request(&request.id, &request.service, request.sats)?;
        let channel = &self.data.channel;
        let before = self.state();
        let (state, expected) = channel.next(&before, request, tip)?;
        channel.verify(&proposal.tx, &expected, &before, &state)?;
        let signed = SignedRequest {
            request: request.clone(),
            half: self.answer(&expected, proposal)?,
        };
        let pending = Pending {
            state,
            signed: signed.clone(),
        };
        self.data.update(|data| data.pending = Some(pending))?;
        Ok(signed)
    }

    fn answer(&self, tx: &Transaction, proposal: &Proposal) -> Result<Half, Error> {
        let joint = self.data.joint.as_ref().ok_or(Error::NoJointKey)?;
        joint.answer(self.data.channel.joint_digest(tx)?, &proposal.commitment)
    }

    /// Checks that a receipt is the operator's, and promises exactly what was signed for.
    pub fn receive(&mut self, receipt: &Receipt) -> Result<(), Error> {
        let channel = &self.data.channel;
        receipt.verify(&channel.agreement.receipt_key)?;
        if self.receipts().any(|known| known == receipt) {
            return Ok(());
        }
        let Pending { state, signed } = self.data.pending.clone().ok_or(Error::BadReceipt)?;
        let tx = channel.settlement(&state, channel.expiry_height()?)?;
        if receipt.obligation != channel.obligation(&signed.request, &state, &tx)? {
            return Err(Error::BadReceipt);
        }
        let receipt = receipt.clone();
        self.data.update(|data| {
            data.accepted.push(Accepted { state, receipt });
            data.pending = None;
        })
    }

    /// The user agrees to a later exit block. Payments never come here.
    pub fn authorize_renewal(&self, expiry_height: u32) -> Result<Renewal, Error> {
        if let Some(pending) = self.pending() {
            return Err(Error::PaymentPending(pending.request.id.clone()));
        }
        if (self.data.renewal).is_some_and(|agreed| agreed != expiry_height) {
            return Err(Error::Closing);
        }
        Ok(Renewal {
            channel: self.data.channel.funding()?.outpoint,
            sequence: self.state().sequence,
            expiry_height,
        })
    }

    /// Signs a renewal. From here on this wallet pays nothing more from the old output.
    pub fn sign_renewal(
        &mut self,
        renewal: &Renewal,
        proposal: &Proposal,
        tip: u32,
    ) -> Result<SignedRenewal, Error> {
        self.authorize_renewal(renewal.expiry_height)?;
        let (channel, state) = (&self.data.channel, self.state());
        let expected = channel.renewed(&state, renewal, tip)?;
        channel.verify(&proposal.tx, &expected, &state, &state)?;
        let half = self.answer(&expected, proposal)?;
        self.data
            .update(|data| data.renewal = Some(renewal.expiry_height))?;
        Ok(SignedRenewal {
            renewal: renewal.clone(),
            half,
        })
    }

    /// Leaves alone. Valid from [`Channel::exit_height`] on, whatever the operator does, and the
    /// user picks the fee then.
    pub fn refund(&self, to: ScriptBuf, fee_sats: u64) -> Result<Transaction, Error> {
        self.data.channel.refund(&self.data.user_key, to, fee_sats)
    }

    /// Records a confirmed spend of the channel, and carries on with the change if there is any.
    pub fn confirm(&mut self, spend: &Transaction, height: u32) -> Result<Report, Error> {
        let data = &*self.data;
        let pending = data.pending.iter().map(|p| &p.state);
        let known: Vec<State> = self.history().chain(pending).cloned().collect();
        let mut heights = vec![data.channel.expiry_height()?];
        heights.extend(data.renewal);
        let (report, channel) =
            (data.channel).reconcile(&self.state(), &known, &heights, spend, height)?;
        self.data.update(|data| {
            data.recovery = Recovery::of(&channel);
            data.channel = channel;
            data.pending = None;
            data.renewal = None;
            data.reports.push(report.clone());
        })?;
        Ok(report)
    }
}
