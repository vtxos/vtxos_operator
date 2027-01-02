//! A one-way Bitcoin channel. One user boards once, pays several services off-chain, and can
//! always leave alone at one fixed block.
//!
//! Nothing here talks to a node: callers pass in transactions and block heights. Nor does anything
//! here make or use the joint key A + O. The enclave runtime makes it when a wallet registers, and
//! each side signs with its half through the runtime's own code.

pub mod bump;
mod channel;
pub mod channel_manager;
pub mod fixture;
mod messages;
pub mod policy;
mod store;
mod wallet;

use std::fmt;

pub use channel::{Agreement, Channel, Funding, Limits, Report, Spend, State, ANCHOR_SATS};
pub use channel_manager::ChannelManager;
pub use messages::{Answer, Commitment, Half, Obligation, Open, Proposal, Proposed, Receipt};
pub use messages::{Renewal, Request, Status};
pub use store::Saved;
pub use wallet::Wallet;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, SECP256K1};

/// A key one side makes alone: the user's exit key A, or the operator's receipt key.
pub fn own_key(seed: &[u8; 32]) -> Keypair {
    let secret = sha256::Hash::hash(&[b"vtxos/own-key/v1", &seed[..]].concat());
    Keypair::from_seckey_slice(SECP256K1, secret.as_byte_array()).expect("a hash is a valid key")
}

/// Why something was refused. Every check has its own variant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    // The request.
    WrongChannel,
    /// Not one of the ordinary kinds of address.
    UnusualAddress,
    ZeroIncrement,
    StaleSequence {
        expected: u64,
        got: u64,
    },
    /// An ID is 1 to 64 printable ASCII characters.
    BadRequestId,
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
    /// The first output is not the agreed anchor, so nobody could raise the fee later.
    WrongAnchor,
    /// Pays a script that the user did not name.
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
    // Signatures and receipts.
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
