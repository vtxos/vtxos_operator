//! The settlement guest: every user's ledger, and the way to the chain.
//!
//! The operator guest calls it for the user who signed in. It checks what is asked, keeps what was
//! agreed in the KV store, and signs the receipts. Once a minute it settles the channels that are
//! running out of time, whether or not their users ever come back.
//!
//! Its settings are `TERMS`, the agreement it offers as JSON, and `NODE_URL`. Its secrets are
//! `RECEIPT_KEY`, 32 bytes of hex, and `NODE_AUTH`, the node's `user:password`.
//!
//! The runtime has one run of it at a time, so it can read, decide and write back with nothing
//! happening in between.

mod node;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, XOnlyPublicKey, SECP256K1};
use bitcoin::{OutPoint, Transaction};
use channel::policy::{Expiry, Policy};
use channel::{Agreement, Error, Ledger, Open, Proposed, Receipt, Renewal, Request, Status};
use enclave_wit::callee::wasi::keyvalue::store::{self, Bucket};
use enclave_wit::callee::Guest;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

pub type Result<T> = std::result::Result<T, String>;

/// Who to look at, and from which block height: everyone whose channel owes a service something.
/// A tick reads this instead of every ledger there is.
// ponytail: one value of at most 4 MiB, so some 50,000 such users at a time. Split it by height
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

fn bucket() -> Result<Bucket> {
    store::open("default").map_err(|error| format!("the KV store: {error:?}"))
}

fn read<T: DeserializeOwned>(key: &str) -> Result<Option<T>> {
    let value = bucket()?.get(key);
    let value = value.map_err(|error| format!("reading {key}: {error:?}"))?;
    value.map(|value| parse(&value)).transpose()
}

fn write(key: &str, value: &impl Serialize) -> Result<()> {
    let written = bucket()?.set(key, &answer(value)?);
    written.map_err(|error| format!("writing {key}: {error:?}"))
}

/// Sets the height from which to look at a user, or that there is no need to.
fn look_at(user: &str, from: Option<u32>) -> Result<()> {
    let mut due: BTreeMap<String, u32> = read(DUE)?.unwrap_or_default();
    match from {
        Some(height) => due.insert(user.into(), height),
        None => due.remove(user),
    };
    write(DUE, &due)
}

/// One user's ledger, out of the KV store.
struct Account {
    user: String,
    ledger: Ledger,
    /// When the stored ledger is due. [`DUE`] has that height, or an earlier one.
    due: Option<u32>,
}

impl Account {
    fn load(user: &str) -> Result<Option<Self>> {
        let ledger: Option<Ledger> = read(&format!("channel/{user}"))?;
        Ok(ledger.map(|ledger| Self {
            user: user.into(),
            due: ledger.due(),
            ledger,
        }))
    }

    /// Stores the ledger, and when to look at it. Whichever comes first is the one that, if it
    /// were the only one, would have a tick look too early and not too late.
    fn save(&mut self) -> Result<()> {
        let due = self.ledger.due();
        let sooner = due.unwrap_or(u32::MAX) < self.due.unwrap_or(u32::MAX);
        if sooner {
            look_at(&self.user, due)?;
        }
        write(&format!("channel/{}", self.user), &self.ledger)?;
        if due != self.due && !sooner {
            look_at(&self.user, due)?;
        }
        self.due = due;
        Ok(())
    }

    /// Follows the channel to the output it is in now. Returns the chain's height, or `None` if
    /// there is no deposit, or the mempool has a transaction that spends it.
    fn catch_up(&mut self) -> Result<Option<u32>> {
        while let Some(funding) = self.ledger.channel().funding.clone() {
            if let Some(found) = node::unspent(funding.outpoint)? {
                let blocks = found.confirmations.checked_sub(1);
                let blocks = blocks.ok_or("the deposit is no longer confirmed")?;
                return Ok(Some(funding.height + blocks));
            }
            let Some((spend, height)) = node::spender(funding.outpoint)? else {
                return Ok(None);
            };
            let report = self.ledger.confirm(&spend, height).map_err(text)?;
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

    fn fund(&mut self, deposit: OutPoint) -> Result<()> {
        self.catch_up()?;
        let channel = self.ledger.channel();
        if channel.funding.as_ref().map(|f| f.outpoint) == Some(deposit) {
            return Ok(());
        }
        let found = node::unspent(deposit)?.filter(|found| found.confirmations > 0);
        let found = found.ok_or("the node has no such output, confirmed and unspent")?;
        if found.coinbase {
            return Err("a block reward cannot be spent for 100 blocks".into());
        }
        let funded = (self.ledger).fund(deposit, &found.output, found.height()?);
        funded.map_err(text)?;
        self.store();
        Ok(())
    }

    fn propose(&mut self, request: &Request) -> Result<Proposed> {
        let key = receipt_key()?;
        if let Some(known) = self.ledger.accepted(request).map_err(text)? {
            return Ok(Proposed::Accepted(Receipt::sign(known, &key)));
        }
        // Before anything is signed: the wallet would take no receipt by another key.
        if key.x_only_public_key().0 != self.ledger.channel().agreement.receipt_key {
            return Err("receipts have a new key since this channel was opened: close it".into());
        }
        let tip = self.tip()?;
        let (tx, digest) = self.ledger.propose(request, tip).map_err(text)?;
        Ok(Proposed::Sign(tx, digest))
    }

    fn accept(&mut self, request: &Request, signature: &Signature) -> Result<Receipt> {
        let (key, tip) = (receipt_key()?, self.tip()?);
        let obligation = self.ledger.accept(request, signature, tip);
        let obligation = obligation.map_err(text)?;
        self.store();
        Ok(Receipt::sign(obligation, &key))
    }

    /// Stores the ledger before anybody is told of what changed. If that fails nobody knows
    /// whether it is stored, and a guest that breaks off is what tells the caller just that.
    fn store(&mut self) {
        self.save().expect("storing the ledger");
    }

    /// Stores that this transaction ends the channel, and only then broadcasts it: once it is
    /// out, no payment may be accepted.
    fn end(&mut self, tx: &Transaction) -> Result<()> {
        self.save()?;
        if let Err(error) = node::broadcast(tx) {
            eprintln!("{}: not broadcast yet: {error}", self.user);
        }
        Ok(())
    }

    fn status(&self) -> Status {
        Status {
            channel: self.ledger.channel().clone(),
            state: self.ledger.state().clone(),
            closing: self.ledger.closing().map(Transaction::compute_txid),
            reports: self.ledger.reports().to_vec(),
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
            match account.ledger.reopen(policy, agreement()?) {
                Err(Error::WrongFunding) => return Ok(account),
                reopened => reopened.map_err(text)?,
            }
            account
        }
        None => Account {
            user: user.into(),
            ledger: Ledger::new(policy, agreement()?).map_err(text)?,
            due: None,
        },
    };
    account.store();
    Ok(account)
}

/// Settles one channel if it is time to, or broadcasts again what is already settling it.
fn settle(user: &str, looked_from: u32) -> Result<()> {
    let mut account = Account::load(user)?.ok_or("there is no ledger")?;
    let tip = account.catch_up()?;
    match (tip, account.ledger.due()) {
        (Some(tip), Some(due)) if due <= tip => {
            let tx = account.ledger.close().map_err(text)?;
            account.end(&tx)
        }
        // A run that was cut short between its two writes left a height that is too early.
        (_, due) if due != Some(looked_from) => look_at(user, due),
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
            "fund" => account.fund(parse(&message)?)?,
            "propose" => return answer(&account.propose(&parse(&message)?)?),
            "accept" => {
                let (request, signature) = parse(&message)?;
                return answer(&account.accept(&request, &signature)?);
            }
            "renew" => {
                let (renewal, tip): (Renewal, _) = (parse(&message)?, account.tip()?);
                let proposed = account.ledger.propose_renewal(&renewal, tip);
                return answer(&proposed.map_err(text)?);
            }
            "accept_renewal" => {
                let (renewal, signature) = parse(&message)?;
                let tip = account.tip()?;
                let tx = account.ledger.accept_renewal(&renewal, &signature, tip);
                account.end(&tx.map_err(text)?).expect("storing the ledger");
            }
            "close" => {
                account.catch_up()?;
                let tx = account.ledger.close().map_err(text)?;
                account.end(&tx).expect("storing the ledger");
            }
            "status" => drop(account.catch_up()?),
            _ => return Err(format!("no method {method}")),
        }
        answer(&account.status())
    }

    fn tick() -> Result<()> {
        let started = Instant::now();
        let due: BTreeMap<String, u32> = read(DUE)?.unwrap_or_default();
        if due.is_empty() {
            return Ok(());
        }
        let tip = node::height()?;
        let mut due: Vec<_> = due.into_iter().filter(|(_, from)| *from <= tip).collect();
        // The closest to running out first, and after them those that are already settling (0).
        due.sort_by_key(|(_, from)| (*from == 0, *from));
        for (n, (user, from)) in due.iter().enumerate() {
            if started.elapsed() > TICK {
                eprintln!("{} channels are left for the next tick", due.len() - n);
                break;
            }
            if let Err(error) = settle(user, *from) {
                eprintln!("{user}: not settled: {error}");
            }
        }
        Ok(())
    }
}

enclave_wit::callee::export!(Settlement);

fn main() {}
