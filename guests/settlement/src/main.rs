//! The settlement guest: every user's channel record, and the way to the chain.
//!
//! The offchain guest calls it for the user who signed in. It checks what is asked, keeps what was
//! agreed in the KV store, and signs the receipts. Once a minute it settles the channels that are
//! running out of time, whether or not their users ever come back.
//!
//! Its settings are `TERMS`, the agreement it offers as JSON, `NODE_URL`, and `MAX_BUMP_SATS`, the
//! most it may add to one settlement's fee. Its secrets are `RECEIPT_KEY` and `FEE_KEY`, each 32
//! bytes of hex, and `NODE_AUTH`, the node's `user:password`.
//!
//! The runtime has one run of it at a time, so it can read, decide and write back with nothing
//! happening in between.

mod blockchain;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, XOnlyPublicKey, SECP256K1};
use bitcoin::{OutPoint, Transaction};
use channel::bump;
use channel::policy::{Expiry, Policy};
use channel::{
    Agreement, ChannelManager, Error, Open, Proposed, Receipt, Renewal, Request, Status,
};
use enclave_wit::callee::wasi::keyvalue::atomics::{swap, Cas, CasError};
use enclave_wit::callee::wasi::keyvalue::store;
use enclave_wit::callee::Guest;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

pub type Result<T> = std::result::Result<T, String>;

/// Who to look at, and from which block height: everyone whose channel owes a service something.
/// A tick reads this instead of every channel record there is.
// ponytail: one value of at most 384 KiB, so some 5,000 such users at a time. Split it by height
// when there are more.
const DUE: &str = "due";

/// How long a tick goes on starting new work. It is stopped after 15 seconds.
// ponytail: that is some hundred channels a minute, one after another. Ask the node about many at
// once when more than that can fall due together.
const TICK: Duration = Duration::from_secs(8);

fn text(error: impl ToString) -> String {
    error.to_string()
}

fn setting(name: &str) -> Result<String> {
    std::env::var(name).map_err(|_| format!("the settlement guest has no {name}"))
}

fn receipt_key() -> Result<Keypair> {
    Keypair::from_seckey_str(SECP256K1, &setting("RECEIPT_KEY")?).map_err(text)
}

/// What it takes to raise fees, as it is during one tick.
struct Fees {
    wallet: blockchain::FeeWallet,
    most_sats: u64,
    rate: u64,
}

fn fee_wallet() -> Result<blockchain::FeeWallet> {
    let key = Keypair::from_seckey_str(SECP256K1, &setting("FEE_KEY")?);
    Ok(blockchain::FeeWallet::new(key.map_err(text)?))
}

fn fees() -> Result<Fees> {
    Ok(Fees {
        wallet: fee_wallet()?,
        most_sats: setting("MAX_BUMP_SATS")?.parse().map_err(text)?,
        rate: blockchain::rate()?,
    })
}

/// What every new channel is offered.
fn agreement() -> Result<Agreement> {
    let mut terms: Value = parse(setting("TERMS")?.as_bytes())?;
    terms["receipt_key"] = json!(receipt_key()?.x_only_public_key().0);
    serde_json::from_value(terms).map_err(text)
}

fn parse<T: DeserializeOwned>(json: &[u8]) -> Result<T> {
    serde_json::from_slice(json).map_err(text)
}

fn answer(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(text)
}

/// What is stored at a key, and the handle that replaces it, if nobody else has by then.
fn read<T: DeserializeOwned>(key: &str) -> Result<(Option<T>, Cas)> {
    let failed = |error| format!("reading {key}: {error:?}");
    let bucket = store::open("default").map_err(failed)?;
    let cas = Cas::new(&bucket, key).map_err(failed)?;
    let value = cas.current().map_err(failed)?;
    Ok((value.map(|value| parse(&value)).transpose()?, cas))
}

fn replace(cas: Cas, value: &impl Serialize) -> Result<()> {
    swap(cas, &answer(value)?).map_err(|error| match error {
        CasError::StoreError(error) => format!("writing to the KV store: {error:?}"),
        CasError::CasFailed(_) => "the stored value has changed since it was read".into(),
    })
}

/// Sets the height from which to look at a user, or that there is no need to.
fn look_at(user: &str, from: Option<u32>) -> Result<()> {
    let (due, cas) = read::<BTreeMap<String, u32>>(DUE)?;
    let mut due = due.unwrap_or_default();
    match from {
        Some(height) => due.insert(user.into(), height),
        None => due.remove(user),
    };
    replace(cas, &due)
}

/// One user's channel record, out of the KV store.
struct Account {
    user: String,
    manager: ChannelManager,
    /// When the stored channel record is due. [`DUE`] has that height, or an earlier one.
    due: Option<u32>,
    /// Replaces the channel record as it was read. Used up by the first time it is stored.
    swap_handle: Option<Cas>,
}

impl Account {
    fn load(user: &str) -> Result<Option<Self>> {
        let (manager, cas) = read::<ChannelManager>(&format!("channel/{user}"))?;
        Ok(manager.map(|manager| Self {
            user: user.into(),
            due: manager.due(),
            manager,
            swap_handle: Some(cas),
        }))
    }

    /// Stores the channel record, and when to look at it. Whichever comes first is the one that,
    /// if it were the only one, would have a tick look too early and not too late.
    fn save(&mut self) -> Result<()> {
        let due = self.manager.due();
        let sooner = due.unwrap_or(u32::MAX) < self.due.unwrap_or(u32::MAX);
        if sooner {
            look_at(&self.user, due)?;
        }
        let cas = match self.swap_handle.take() {
            Some(cas) => cas,
            // A new channel record, or one that this run has stored before.
            None => read::<ChannelManager>(&format!("channel/{}", self.user))?.1,
        };
        replace(cas, &self.manager)?;
        if due != self.due && !sooner {
            look_at(&self.user, due)?;
        }
        self.due = due;
        Ok(())
    }

    /// Follows the channel to the output it is in now. Returns the chain's height, or `None` if
    /// there is no deposit, or the mempool has a transaction that spends it.
    fn catch_up(&mut self) -> Result<Option<u32>> {
        while let Some(funding) = self.manager.channel().funding.clone() {
            if let Some(found) = blockchain::unspent(funding.outpoint)? {
                let blocks = found.confirmations.checked_sub(1);
                let blocks = blocks.ok_or("the deposit is no longer confirmed")?;
                return Ok(Some(funding.height + blocks));
            }
            let Some((spend, height)) = blockchain::spender(funding.outpoint)? else {
                return Ok(None);
            };
            let report = self.manager.record_spend(&spend, height).map_err(text)?;
            self.save()?;
            eprintln!("{}: {}", self.user, json!(report));
        }
        Ok(None)
    }

    /// The chain's height, if there is anything to pay from.
    fn tip(&mut self) -> Result<u32> {
        let tip = self.catch_up()?;
        tip.ok_or_else(|| "the channel has no deposit, or it is being spent".into())
    }

    fn record_funding(&mut self, deposit: OutPoint) -> Result<()> {
        self.catch_up()?;
        let channel = self.manager.channel();
        if channel.funding.as_ref().map(|f| f.outpoint) == Some(deposit) {
            return Ok(());
        }
        let found = blockchain::unspent(deposit)?.filter(|found| found.confirmations > 0);
        let found = found.ok_or("the node has no such output, confirmed and unspent")?;
        if found.coinbase {
            return Err("a block reward cannot be spent for 100 blocks".into());
        }
        let funded = (self.manager).record_funding(deposit, &found.output, found.height()?);
        funded.map_err(text)?;
        self.save_or_abort();
        Ok(())
    }

    fn propose(&mut self, request: &Request) -> Result<Proposed> {
        let key = receipt_key()?;
        if let Some(known) = self.manager.accepted(request).map_err(text)? {
            return Ok(Proposed::Accepted(Receipt::sign(known, &key)));
        }
        // Before anything is signed: the wallet would take no receipt by another key.
        if key.x_only_public_key().0 != self.manager.channel().agreement.receipt_key {
            return Err("receipts have a new key since this channel was opened: close it".into());
        }
        let tip = self.tip()?;
        let (tx, digest) = self.manager.propose(request, tip).map_err(text)?;
        Ok(Proposed::Sign(tx, digest))
    }

    fn accept(&mut self, request: &Request, signature: &Signature) -> Result<Receipt> {
        let (key, tip) = (receipt_key()?, self.tip()?);
        let obligation = self.manager.accept(request, signature, tip);
        let obligation = obligation.map_err(text)?;
        self.save_or_abort();
        Ok(Receipt::sign(obligation, &key))
    }

    /// Stores the channel record before anybody is told of what changed. If that fails nobody knows
    /// whether it is stored, and a guest that breaks off is what tells the caller just that.
    fn save_or_abort(&mut self) {
        self.save().expect("storing the channel record");
    }

    /// Stores that this transaction ends the channel, and only then broadcasts it: once it is
    /// out, no payment may be accepted.
    fn end(&mut self, tx: &Transaction) -> Result<()> {
        self.save()?;
        self.broadcast(tx);
        Ok(())
    }

    fn broadcast(&self, tx: &Transaction) {
        if let Err(error) = blockchain::broadcast(tx) {
            eprintln!("a settlement is not broadcast yet: {error}");
        }
    }

    /// Adds a child that pays for the settlement, or a better one, if services are owed something,
    /// the time to settle runs out, and what is in the mempool pays too little. It costs the
    /// operator no more than the services would lose.
    ///
    /// The child is not stored. It owes nobody anything, and the node knows which one is waiting.
    fn raise(&self, settlement: &Transaction, tip: u32, fees: &Fees) -> Result<()> {
        let channel = self.manager.channel();
        let window = channel.agreement.limits.min_blocks_left;
        let blocks_left = channel.expiry_height().map_err(text)?.saturating_sub(tip);
        let most_sats = self.manager.owed_sats().min(fees.most_sats);
        if blocks_left > window || most_sats == 0 {
            return Ok(());
        }
        let txid = settlement.compute_txid();
        let waiting = blockchain::waiting(channel.funding().map_err(text)?.outpoint, txid)?;
        let (own, vsize) = (channel.agreement.fee_sats, settlement.vsize() as u64);
        let rate = bump::rate(fees.rate, blocks_left, window);
        let Some(fee) = bump::fee(own, vsize, rate, waiting, most_sats) else {
            return Ok(());
        };
        let coins = fees.wallet.coins(OutPoint::new(txid, 0))?;
        let child = bump::child(settlement, &coins, &fee, &fees.wallet.key);
        blockchain::submit(
            settlement,
            &child.ok_or("the fee wallet has no coin for it")?,
        )
    }

    fn status(&self) -> Status {
        Status {
            channel: self.manager.channel().clone(),
            state: self.manager.state().clone(),
            closing: self.manager.closing().map(Transaction::compute_txid),
            reports: self.manager.reports().to_vec(),
        }
    }
}

/// A channel for this user, or the one they have if it holds a deposit.
fn open(user: &str, joint_key: XOnlyPublicKey, open: Open) -> Result<Account> {
    let policy = Policy {
        joint_key,
        user_key: open.user_key,
        expiry: Expiry::Delay(open.delay),
    };
    let mut account = match Account::load(user)? {
        Some(mut account) => {
            account.catch_up()?;
            match account.manager.reopen(policy, agreement()?) {
                Err(Error::WrongFunding) => return Ok(account),
                reopened => reopened.map_err(text)?,
            }
            account
        }
        None => Account {
            user: user.into(),
            manager: ChannelManager::new(policy, agreement()?).map_err(text)?,
            due: None,
            swap_handle: None,
        },
    };
    account.save_or_abort();
    Ok(account)
}

/// Settles one channel if it is time to, or broadcasts again what is already settling it. It goes
/// on while the mempool has something that spends the channel: that may be the settlement with too
/// low a fee, or the user's exit.
fn settle(user: &str, looked_from: u32, tip: u32, fees: &Result<Fees>) -> Result<()> {
    let mut account = Account::load(user)?.ok_or("there is no channel record")?;
    account.catch_up()?;
    match account.manager.due() {
        Some(due) if due <= tip => {
            let already_closing = account.manager.closing().is_some();
            let tx = account.manager.close().map_err(text)?;
            match already_closing {
                true => account.broadcast(&tx),
                false => account.end(&tx)?,
            }
            let fees = fees.as_ref().map_err(String::clone);
            if let Err(error) = fees.and_then(|fees| account.raise(&tx, tip, fees)) {
                eprintln!("the fee of a settlement was not raised: {error}");
            }
            Ok(())
        }
        // A run that was cut short between its two writes left a height that is too early.
        due if due != Some(looked_from) => look_at(user, due),
        _ => Ok(()),
    }
}

struct Settlement;

impl Guest for Settlement {
    fn handle(user: String, method: String, message: Vec<u8>) -> Result<Vec<u8>> {
        if method == "open" {
            let (joint_key, asked): (XOnlyPublicKey, Open) = parse(&message)?;
            return answer(&open(&user, joint_key, asked)?.status());
        }
        let account = Account::load(&user)?;
        let mut account = account.ok_or("this user has no channel yet")?;
        match method.as_str() {
            "record_funding" => account.record_funding(parse(&message)?)?,
            "propose" => return answer(&account.propose(&parse(&message)?)?),
            "accept" => {
                let (request, signature) = parse(&message)?;
                return answer(&account.accept(&request, &signature)?);
            }
            "propose_renewal" => {
                let (renewal, tip): (Renewal, _) = (parse(&message)?, account.tip()?);
                let proposed = account.manager.propose_renewal(&renewal, tip);
                return answer(&proposed.map_err(text)?);
            }
            "accept_renewal" => {
                let (renewal, signature) = parse(&message)?;
                let tip = account.tip()?;
                let tx = account.manager.accept_renewal(&renewal, &signature, tip);
                account
                    .end(&tx.map_err(text)?)
                    .expect("storing the channel record");
            }
            "close" => {
                account.catch_up()?;
                let tx = account.manager.close().map_err(text)?;
                account.end(&tx).expect("storing the channel record");
            }
            "status" => drop(account.catch_up()?),
            _ => return Err(format!("no method {method}")),
        }
        answer(&account.status())
    }

    fn tick() -> Result<()> {
        let started = Instant::now();
        // Before there is anything to settle, so that the node sees the coins arrive.
        if let Err(error) = fee_wallet().and_then(|wallet| wallet.watch()) {
            eprintln!("the fee wallet: {error}");
        }
        let due: BTreeMap<String, u32> = read(DUE)?.0.unwrap_or_default();
        if due.is_empty() {
            return Ok(());
        }
        let tip = blockchain::height()?;
        let mut due: Vec<_> = due.into_iter().filter(|(_, from)| *from <= tip).collect();
        // The closest to running out first, and after them those that are already settling (0).
        due.sort_by_key(|(_, from)| (*from == 0, *from));
        if due.is_empty() {
            return Ok(());
        }
        let fees = fees();
        for (n, (user, from)) in due.iter().enumerate() {
            if started.elapsed() > TICK {
                eprintln!("{} channels are left for the next tick", due.len() - n);
                break;
            }
            if let Err(error) = settle(user, *from, tip, &fees) {
                eprintln!("{user}: not settled: {error}");
            }
        }
        Ok(())
    }
}

enclave_wit::callee::export!(Settlement);

fn main() {}
