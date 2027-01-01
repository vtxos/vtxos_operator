//! A one-way Bitcoin channel. One user boards once, pays several services off-chain, and can
//! always leave alone at one fixed block.
//!
//! Nothing here talks to a node: callers pass in transactions and block heights. The three
//! functions below run both sides in one process and show the order the messages travel in.

mod channel;
pub mod fixture;
pub mod joint;
pub mod ledger;
mod messages;
mod operator;
pub mod policy;
mod store;
mod wallet;

use std::fmt;
use std::path::Path;

pub use channel::{Agreement, Channel, Funding, Limits, Registry, Report, Spend, State};
pub use messages::{Answer, Obligation, Proposal, Receipt, Renewal, Request};
pub use messages::{SignedRenewal, SignedRequest};
pub use operator::Operator;
pub use wallet::Wallet;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, SECP256K1};
use bitcoin::Transaction;
use joint::KeyGen;

/// Makes the joint key and starts both state files, `wallet.json` and `operator.json`.
///
/// The seeds are secret, and random unless these are test keys. `delay` is D, the blocks between
/// the deposit confirming and the user being able to leave alone.
pub fn open(
    dir: &Path,
    [wallet_seed, operator_seed]: [&[u8; 32]; 2],
    delay: u16,
    agreement: Agreement,
) -> Result<(Wallet, Operator), Error> {
    let (wallet, operator) = (KeyGen::new(wallet_seed), KeyGen::new(operator_seed));
    let (from_wallet, from_operator) = (wallet.package.clone(), operator.package.clone());

    // 1. wallet → operator: its commitment and proof of knowledge.
    let to_wallet = operator.deal(&from_wallet)?;
    // 2. operator → wallet: the same, and the share it deals the wallet.
    let to_operator = wallet.deal(&from_operator)?;
    let wallet_half = wallet.finish(&from_operator, &to_wallet)?;
    // 3. wallet → operator: the share it deals the operator, and its own key A.
    let operator_half = operator.finish(&from_wallet, &to_operator)?;
    let user_key = own_key(wallet_seed);
    let user_public = user_key.x_only_public_key().0;
    // 4. operator → wallet: the joint key it ended up with. No address unless they agree.
    if operator_half.public() != wallet_half.public() {
        return Err(Error::KeyGeneration("the two sides disagree".into()));
    }

    let receipt_key = own_key(operator_seed);
    Ok((
        Wallet::create(
            &dir.join("wallet.json"),
            user_key,
            wallet_half,
            delay,
            agreement.clone(),
        )?,
        Operator::create(
            &dir.join("operator.json"),
            receipt_key,
            operator_half,
            user_public,
            delay,
            agreement,
        )?,
    ))
}

/// A key one side makes alone: the user's exit key A, or the operator's receipt key.
pub fn own_key(seed: &[u8; 32]) -> Keypair {
    let secret = sha256::Hash::hash(&[b"vtxos/own-key/v1", &seed[..]].concat());
    Keypair::from_seckey_slice(SECP256K1, secret.as_byte_array()).expect("a hash is a valid key")
}

/// One payment. Running it again with the same `id` finishes or repeats the same payment, from
/// wherever it stopped; it never pays twice.
pub fn pay(
    wallet: &mut Wallet,
    operator: &mut Operator,
    id: &str,
    service: &str,
    sats: u64,
    tip: u32,
) -> Result<Receipt, Error> {
    let request = wallet.request(id, service, sats)?;
    let receipt = match operator.propose(&request, tip)? {
        Answer::Receipt(receipt) => receipt,
        Answer::Proposal(proposal) => {
            let signed = wallet.sign(&request, &proposal, tip)?;
            operator.accept(&signed, tip)?
        }
    };
    wallet.receive(&receipt)?;
    Ok(receipt)
}

/// Moves the exit to a later block, which only the user can authorize. Returns the transaction to
/// broadcast; nothing changes until it confirms.
pub fn renew(
    wallet: &mut Wallet,
    operator: &mut Operator,
    expiry_height: u32,
    tip: u32,
) -> Result<Transaction, Error> {
    let renewal = wallet.authorize_renewal(expiry_height)?;
    let proposal = operator.propose_renewal(&renewal, tip)?;
    let signed = wallet.sign_renewal(&renewal, &proposal, tip)?;
    operator.accept_renewal(&signed, tip)
}

/// Why something was refused. Every check has its own variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    // The request.
    WrongChannel,
    WrongRegistry,
    UnknownService(String),
    ZeroIncrement,
    StaleSequence {
        expected: u64,
        got: u64,
    },
    ReusedRequestId(String),
    /// The wallet has signed this payment and has no receipt for it yet.
    PaymentPending(String),
    /// The channel is being settled or renewed.
    Closing,
    /// This channel has taken all the payments it can. It goes on once it has been settled.
    HistoryFull,
    Overflow,
    InsufficientFunds,
    // The limits.
    FeeTooHigh {
        fee_sats: u64,
    },
    FeerateTooLow {
        fee_sats: u64,
        vsize: u64,
    },
    TooLarge {
        vsize: u64,
    },
    Dust {
        sats: u64,
    },
    TooCloseToExpiry {
        blocks_left: u32,
    },
    // The operator's transaction, as the wallet checks it.
    WrongInput,
    /// Pays a script that is no registered service's.
    UnexpectedOutput(String),
    DuplicateOutput,
    OutputOrder,
    /// Change goes anywhere but this channel's own script, so the exit block could move.
    ChangePolicy,
    BalanceDecreased(String),
    WrongIncrement(String),
    WrongFee,
    /// Anything else that differs from the transaction the wallet built.
    NotCanonical,
    // Keys, signatures and receipts.
    KeyGeneration(String),
    NoJointKey,
    /// The operator has no open signing round for this request. Ask for a new proposal.
    NoOpenRound,
    InvalidShare,
    /// Not the joint key's signature on the transaction it is for.
    BadSignature,
    BadReceipt,
    // The channel's life.
    BadExpiry,
    NotFunded,
    WrongFunding,
    NothingToSettle,
    /// The transaction does not spend this channel.
    UnrelatedSpend,
    /// The channel was settled with an exit block this side never agreed to or has forgotten, as
    /// when a wallet is restored from a backup made before a renewal.
    LostChange,
    Storage(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Storage(error.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Error::Storage(error.to_string())
    }
}
