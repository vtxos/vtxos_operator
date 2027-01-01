//! What the two sides send each other.

use bitcoin::consensus::{serde as consensus, Encodable};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, Message, PublicKey, SecretKey, XOnlyPublicKey, SECP256K1};
use bitcoin::{OutPoint, TapSighash, Transaction, Txid};
use serde::{Deserialize, Serialize};

use crate::channel::{Channel, Report, State};
use crate::Error;

/// Step 1, wallet → operator: add this much to what this service gets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub channel: OutPoint,
    pub registry_version: u32,
    /// The state this payment creates: one more than the last accepted one.
    pub sequence: u64,
    /// Chosen by the wallet. One ID is one payment, however often it is sent.
    pub id: String,
    pub service: String,
    pub sats: u64,
}

/// A signer's public nonces for one FROST signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commitment {
    pub hiding: PublicKey,
    pub binding: PublicKey,
}

/// Step 2, operator → wallet: the settlement to sign. The wallet trusts nothing in it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proposal {
    #[serde(with = "consensus::With::<consensus::Hex>")]
    pub tx: Transaction,
    pub commitment: Commitment,
}

/// What the operator answers a request with: a proposal, or the receipt if it is already paid.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Proposal(Proposal),
    Receipt(Receipt),
}

/// Step 3, wallet → operator: the wallet's half of the signature, and nothing else of the
/// transaction. The operator builds its own copy. Useless without the operator's half.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Half {
    pub commitment: Commitment,
    /// A scalar, which has the same range and the same hex as a secret key.
    pub share: SecretKey,
}

/// Step 4, operator → wallet: a signed promise to settle at least this much.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub obligation: Obligation,
    pub signature: Signature,
}

/// What a receipt promises. Outstanding until a settlement that covers it confirms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Obligation {
    pub request: Request,
    /// Everything this channel now owes the service.
    pub cumulative_sats: u64,
    pub settlement_digest: TapSighash,
    pub settlement_txid: Txid,
}

impl Receipt {
    pub fn sign(obligation: Obligation, key: &Keypair) -> Self {
        let signature = SECP256K1.sign_schnorr_no_aux_rand(&obligation.message(), key);
        Self {
            obligation,
            signature,
        }
    }

    pub fn verify(&self, key: &XOnlyPublicKey) -> Result<(), Error> {
        SECP256K1
            .verify_schnorr(&self.signature, &self.obligation.message(), key)
            .map_err(|_| Error::BadReceipt)
    }
}

impl Obligation {
    /// A BIP 340 tagged hash of every field. Strings carry their length, so no two obligations
    /// encode alike.
    fn message(&self) -> Message {
        let tag = sha256::Hash::hash(b"vtxos/receipt/v1");
        let mut engine = sha256::Hash::engine();
        engine.input(tag.as_ref());
        engine.input(tag.as_ref());
        let Request {
            channel,
            registry_version,
            sequence,
            id,
            service,
            sats,
        } = &self.request;
        (
            (channel, registry_version, sequence, id, service, sats),
            self.cumulative_sats,
            self.settlement_digest.to_byte_array(),
            self.settlement_txid,
        )
            .consensus_encode(&mut engine)
            .expect("hashing does not fail");
        Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
    }
}

/// The user's separate consent to a later exit block. No payment message can express this.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Renewal {
    pub channel: OutPoint,
    pub sequence: u64,
    pub expiry_height: u32,
}

/// Wallet → operator: a channel for this key, which the user can leave alone after this many
/// blocks. The operator knows the joint key from the runtime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub user_key: XOnlyPublicKey,
    pub delay: u16,
}

/// Operator → wallet: the answer to everything that is not a payment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub channel: Channel,
    /// The last accepted state.
    pub state: State,
    /// The transaction that is ending the channel. Its ID only: the signature stays with the
    /// operator.
    pub closing: Option<Txid>,
    pub reports: Vec<Report>,
}

/// Settlement guest → operator guest: what a request still needs.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proposed {
    /// Nothing. It was accepted before.
    Accepted(Receipt),
    /// A joint signature on this settlement, by this digest.
    Sign(Transaction, TapSighash),
}
