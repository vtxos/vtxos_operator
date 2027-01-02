//! The wallet's way to the operator, which runs in an enclave. What comes back is checked by
//! [`Wallet`], and nothing of it is taken on trust.

use std::sync::Arc;
use std::time::Duration;

use bitcoin::hashes::Hash;
use bitcoin::hex::{FromHex, HexToBytesError};
use bitcoin::secp256k1::{PublicKey, SecretKey, XOnlyPublicKey};
use bitcoin::{OutPoint, Script, TapSighash};
use channel::{Answer, Commitment, Half, Open, Proposal, Receipt, Status, Wallet};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::runtime::{Builder, Runtime};
use vtxos_client::core::frost;
pub use vtxos_client::core::keys::WalletRecord;
use vtxos_client::net::{Enclave, Pins, Session, Stream};

use crate::Result;

/// Where the command line expects its [`Target`].
pub const TARGET: &str = "data/enclave.json";

/// An enclave, and what it has to be running, in hex. A wallet refuses an enclave whose
/// attestation says anything else. One that people use would have all this built in.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub url: String,
    /// What the attestation's certificates go back to, as DER. For a real enclave, AWS's root.
    pub trust_root: String,
    /// The runtime.
    pub pcr0: String,
    /// What each guest measures to, in any order.
    pub guests: Vec<String>,
}

impl Target {
    fn enclave(&self) -> Result<Enclave> {
        let bytes =
            |hex: &String| -> std::result::Result<_, HexToBytesError> { Vec::from_hex(hex) };
        let pins = Pins {
            trust_root: bytes(&self.trust_root)?,
            pcr0: bytes(&self.pcr0)?,
            guests: self
                .guests
                .iter()
                .map(bytes)
                .collect::<std::result::Result<_, _>>()?,
            max_age: Duration::from_secs(300),
        };
        Ok(Enclave::new(&self.url, &pins)?)
    }
}

/// An enclave, and a wallet that signs in to it.
///
/// The enclave takes one call from a user at a time. That is why every method that makes one
/// borrows this mutably: a second call would wait for the first to end.
pub struct Remote {
    runtime: Runtime,
    session: Session,
    record: WalletRecord,
}

impl Remote {
    /// Registers this passkey, and with that makes the joint key A + O. Registering it again, with
    /// any release of the enclave, gives the same key. `passkey` stands for the secret that a real
    /// wallet gets from its phone.
    pub fn register(target: &Target, passkey: &[u8; 32]) -> Result<Self> {
        let enclave = target.enclave()?;
        let record = runtime()?.block_on(enclave.register(passkey))?;
        Self::new(target, passkey, record)
    }

    /// For a passkey that is registered.
    pub fn new(target: &Target, passkey: &[u8; 32], record: WalletRecord) -> Result<Self> {
        let key = record.open(passkey)?;
        Ok(Self {
            runtime: runtime()?,
            session: Session::new(Arc::new(target.enclave()?), key),
            record,
        })
    }

    /// What signing in again needs besides the passkey. Nothing in it is secret.
    pub fn record(&self) -> &WalletRecord {
        &self.record
    }

    /// A + O. The enclave has one half of it and this wallet the other.
    pub fn joint_key(&self) -> Result<XOnlyPublicKey> {
        let key = PublicKey::from_slice(&self.session.key().group_key())?;
        Ok(key.x_only_public_key().0)
    }

    fn ask<T: DeserializeOwned>(&mut self, method: &str, message: &impl Serialize) -> Result<T> {
        let (method, message) = (path(method), serde_json::to_vec(message)?);
        let answer = self.session.call(&method, &message);
        Ok(serde_json::from_slice(&self.runtime.block_on(answer)?)?)
    }

    /// Asks for a channel. If this user has one with a deposit in it, that is what comes back.
    pub fn open(&mut self, user_key: XOnlyPublicKey, delay: u16) -> Result<Status> {
        self.ask("Open", &Open { user_key, delay })
    }

    /// Tells the operator of the deposit, which its own node has to have confirmed.
    pub fn record_funding(&mut self, deposit: OutPoint) -> Result<Status> {
        self.ask("RecordFunding", &deposit)
    }

    /// Asks for the last state to be settled now.
    pub fn close(&mut self) -> Result<Status> {
        self.ask("Close", &())
    }

    pub fn status(&mut self) -> Result<Status> {
        self.ask("Status", &())
    }

    /// Starts a call to pay in, as often as needed. Each call costs a sign-in.
    pub fn payments(&mut self) -> Result<Call<'_>> {
        self.call("Pay")
    }

    /// Moves the exit to a later block. The operator broadcasts the transaction that does it.
    pub fn renew(&mut self, wallet: &mut Wallet, expiry_height: u32, tip: u32) -> Result<Status> {
        let renewal = wallet.renewal_request(expiry_height)?;
        let call = self.call("Renew")?;
        call.send(&renewal)?;
        let Answer::Proposal(Proposal { tx, commitment }) = call.next()? else {
            return Err("expected a proposal".into());
        };
        let half = wallet.sign_renewal(&renewal, &tx, tip, |d| call.half(d, &commitment))?;
        call.send(&half)?;
        call.next()
    }

    /// Opens one of the offchain guest's methods.
    pub fn call(&mut self, method: &str) -> Result<Call<'_>> {
        let stream = self.runtime.block_on(self.session.stream(&path(method)))?;
        Ok(Call {
            remote: self,
            stream,
        })
    }
}

fn runtime() -> Result<Runtime> {
    Ok(Builder::new_current_thread().enable_all().build()?)
}

fn path(method: &str) -> String {
    format!("/vtxos.Channel/{method}")
}

/// One call, open both ways.
pub struct Call<'a> {
    remote: &'a Remote,
    stream: Stream,
}

impl Call<'_> {
    pub fn send(&self, message: &impl Serialize) -> Result<()> {
        let message = serde_json::to_vec(message)?;
        Ok(self.remote.runtime.block_on(self.stream.send(&message))?)
    }

    pub fn next<T: DeserializeOwned>(&self) -> Result<T> {
        let message = self.remote.runtime.block_on(self.stream.next())?;
        let message = message.ok_or("the operator ended the call")?;
        Ok(serde_json::from_slice(&message)?)
    }

    /// The wallet's half of a joint signature, which goes with the operator's commitment. Only
    /// [`Wallet`] knows what is safe to sign.
    pub fn half(&self, digest: TapSighash, theirs: &Commitment) -> Result<Half> {
        let key = self.remote.session.key();
        let rounds = frost::answer(
            key.key_package(),
            key.runtime(),
            &self.remote.record.runtime_identifier,
            &[digest.to_byte_array().to_vec()],
            &[frost::Commitment {
                hiding: theirs.hiding.serialize().to_vec(),
                binding: theirs.binding.serialize().to_vec(),
            }],
        )?;
        let round = rounds.first().ok_or("no half was made")?;
        Ok(Half {
            commitment: Commitment {
                hiding: PublicKey::from_slice(&round.hiding)?,
                binding: PublicKey::from_slice(&round.binding)?,
            },
            share: SecretKey::from_slice(&round.share)?,
        })
    }

    /// One payment. Running it again with the same ID finishes the same payment, or returns the
    /// same receipt. After an error the call is over.
    pub fn pay(
        &self,
        wallet: &mut Wallet,
        id: &str,
        pay_to: &Script,
        sats: u64,
        tip: u32,
    ) -> Result<Receipt> {
        let request = wallet.request(id, pay_to, sats)?;
        self.send(&request)?;
        let mut answer = self.next()?;
        if let Answer::Proposal(Proposal { tx, commitment }) = &answer {
            let half = wallet.sign(&request, tx, tip, |digest| self.half(digest, commitment))?;
            self.send(&half)?;
            answer = self.next()?;
        }
        let Answer::Receipt(receipt) = answer else {
            return Err("expected a receipt".into());
        };
        wallet.receive(&receipt)?;
        Ok(receipt)
    }
}
