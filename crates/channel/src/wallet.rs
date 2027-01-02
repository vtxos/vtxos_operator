//! The user's side. It trusts nothing the operator sends, and can leave with this file alone.
//!
//! The wallet's half of the joint key is not in here. Whoever calls [`Wallet::sign`] makes the
//! signature with it, once the wallet has checked what is being signed.

use std::path::Path;

use bitcoin::secp256k1::{Keypair, XOnlyPublicKey};
use bitcoin::{Script, ScriptBuf, TapSighash, Transaction};
use serde::{Deserialize, Serialize};

use crate::channel::{Agreement, Channel, Report, State};
use crate::messages::{Receipt, Renewal, Request};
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
    channel: Channel,
    recovery: Recovery,
    accepted: Vec<Accepted>,
    /// Signed, with no receipt yet. The operator may settle it, so it counts as spent.
    pending: Option<Pending>,
    /// The later H the user has agreed to, until a spend confirms.
    renewed_expiry_height: Option<u32>,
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
    request: Request,
}

impl Wallet {
    pub fn create(
        path: &Path,
        user_key: Keypair,
        joint_key: XOnlyPublicKey,
        delay: u16,
        agreement: Agreement,
    ) -> Result<Self, Error> {
        let policy = Policy {
            joint_key,
            user_key: user_key.x_only_public_key().0,
            expiry: Expiry::Delay(delay),
        };
        let channel = Channel::new(policy, agreement)?;
        let data = Data {
            user_key,
            recovery: Recovery::of(&channel),
            channel,
            accepted: vec![],
            pending: None,
            renewed_expiry_height: None,
            reports: vec![],
        };
        Ok(Self {
            data: Saved::create(path, data)?,
        })
    }

    /// Refuses a file whose keys, scripts, control blocks and H do not belong together.
    pub fn open(path: &Path) -> Result<Self, Error> {
        let data: Saved<Data> = Saved::open(path)?;
        if data.user_key.x_only_public_key().0 != data.channel.policy.user_key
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
            .filter(|a| self.data.channel.owns_receipt(&a.receipt))
            .map(|a| &a.state)
    }

    /// The last state the operator has acknowledged.
    pub fn state(&self) -> State {
        self.history().next_back().cloned().unwrap_or_default()
    }

    /// The payment this wallet has signed and has no receipt for.
    pub fn pending(&self) -> Option<&Request> {
        self.data.pending.as_ref().map(|p| &p.request)
    }

    pub fn receipts(&self) -> impl Iterator<Item = &Receipt> {
        self.data.accepted.iter().map(|a| &a.receipt)
    }

    pub fn reports(&self) -> &[Report] {
        &self.data.reports
    }

    /// Records the confirmed deposit, as the user's own node reports it.
    pub fn record_funding(&mut self, tx: &Transaction, height: u32) -> Result<(), Error> {
        let channel = self.data.channel.with_funding(tx, height)?;
        self.data.update(|data| {
            data.recovery = Recovery::of(&channel);
            data.channel = channel;
        })
    }

    /// A payment to ask the operator for. A known ID gives the original request back. There is
    /// one unacknowledged payment at a time, and none after agreeing to a renewal.
    pub fn request(&self, id: &str, pay_to: &Script, sats: u64) -> Result<Request, Error> {
        let accepted = self.receipts().map(|r| &r.obligation.request);
        if let Some(known) = accepted.chain(self.pending()).find(|r| r.id == id) {
            return if (&*known.pay_to, known.sats) == (pay_to, sats) {
                Ok(known.clone())
            } else {
                Err(Error::ReusedRequestId(id.into()))
            };
        }
        if let Some(pending) = self.pending() {
            return Err(Error::PaymentPending(pending.id.clone()));
        }
        if self.data.renewed_expiry_height.is_some() {
            return Err(Error::Closing);
        }
        Ok(Request {
            channel: self.data.channel.funding()?.outpoint,
            sequence: self.state().sequence + 1,
            id: id.into(),
            pay_to: pay_to.into(),
            sats,
        })
    }

    /// Checks the operator's transaction against this wallet's own, and has it signed by `half`.
    /// That it was signed is on disk before the signature is returned.
    pub fn sign<T, E: From<Error>>(
        &mut self,
        request: &Request,
        tx: &Transaction,
        tip: u32,
        half: impl FnOnce(TapSighash) -> Result<T, E>,
    ) -> Result<T, E> {
        self.request(&request.id, &request.pay_to, request.sats)?;
        let channel = &self.data.channel;
        let before = self.state();
        let (state, expected) = channel.next(&before, request, tip)?;
        channel.verify(tx, &expected, &before, &state)?;
        let half = half(channel.joint_digest(&expected)?)?;
        let request = request.clone();
        self.data
            .update(|data| data.pending = Some(Pending { state, request }))?;
        Ok(half)
    }

    /// Checks that a receipt is the operator's, and promises exactly what was signed for.
    pub fn receive(&mut self, receipt: &Receipt) -> Result<(), Error> {
        let channel = &self.data.channel;
        receipt.verify(&channel.agreement.receipt_key)?;
        if self.receipts().any(|known| known == receipt) {
            return Ok(());
        }
        let Pending { state, request } = self.data.pending.clone().ok_or(Error::BadReceipt)?;
        let tx = channel.settlement(&state, channel.expiry_height()?)?;
        if receipt.obligation != channel.obligation(&request, &state, &tx)? {
            return Err(Error::BadReceipt);
        }
        let receipt = receipt.clone();
        self.data.update(|data| {
            data.accepted.push(Accepted { state, receipt });
            data.pending = None;
        })
    }

    /// A renewal to ask the operator for. The user only agrees to it with [`Self::sign_renewal`], and
    /// payments never come here.
    pub fn renewal_request(&self, expiry_height: u32) -> Result<Renewal, Error> {
        if let Some(pending) = self.pending() {
            return Err(Error::PaymentPending(pending.id.clone()));
        }
        if (self.data.renewed_expiry_height).is_some_and(|agreed| agreed != expiry_height) {
            return Err(Error::Closing);
        }
        Ok(Renewal {
            channel: self.data.channel.funding()?.outpoint,
            sequence: self.state().sequence,
            expiry_height,
        })
    }

    /// Has a renewal signed. From here on this wallet pays nothing more from the old output.
    pub fn sign_renewal<T, E: From<Error>>(
        &mut self,
        renewal: &Renewal,
        tx: &Transaction,
        tip: u32,
        half: impl FnOnce(TapSighash) -> Result<T, E>,
    ) -> Result<T, E> {
        self.renewal_request(renewal.expiry_height)?;
        let (channel, state) = (&self.data.channel, self.state());
        let expected = channel.renewal_settlement(&state, renewal, tip)?;
        channel.verify(tx, &expected, &state, &state)?;
        let half = half(channel.joint_digest(&expected)?)?;
        self.data
            .update(|data| data.renewed_expiry_height = Some(renewal.expiry_height))?;
        Ok(half)
    }

    /// Leaves alone. Valid from [`Channel::exit_height`] on, whatever the operator does, and the
    /// user picks the fee then.
    pub fn exit(&self, to: ScriptBuf, fee_sats: u64) -> Result<Transaction, Error> {
        self.data.channel.exit(&self.data.user_key, to, fee_sats)
    }

    /// Records a confirmed spend of the channel, and carries on with the change if there is any.
    pub fn record_spend(&mut self, spend: &Transaction, height: u32) -> Result<Report, Error> {
        let data = &*self.data;
        let pending = data.pending.iter().map(|p| &p.state);
        let known: Vec<State> = self.history().chain(pending).cloned().collect();
        let mut heights = vec![data.channel.expiry_height()?];
        heights.extend(data.renewed_expiry_height);
        let (report, channel) =
            (data.channel).reconcile(&self.state(), &known, &heights, spend, height)?;
        self.data.update(|data| {
            data.recovery = Recovery::of(&channel);
            data.channel = channel;
            data.pending = None;
            data.renewed_expiry_height = None;
            data.reports.push(report.clone());
        })?;
        Ok(report)
    }
}
