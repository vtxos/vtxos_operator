//! The offchain guest: what a wallet talks to.
//!
//! It tells the settlement guest whose joint key this is, and adds the operator's half to the
//! signatures on what that guest proposes. It stores nothing and has no settings or secrets: the
//! runtime keeps the operator's share of the key, and the settlement guest everything else.
//!
//! Every message is JSON, one to a gRPC message, and defined in `crates/channel/src/messages.rs`.
//! The methods are `/vtxos.Channel/` and one of:
//!
//! | Method | The wallet sends | The guest answers |
//! |---|---|---|
//! | `Open` | `Open` | `Status` |
//! | `Fund` | the deposit's outpoint | `Status` |
//! | `Pay` | `Request`, then `Half`; and again | `Answer::Proposal`, then `Answer::Receipt` |
//! | `Renew` | `Renewal`, then `Half` | `Answer::Proposal`, then `Status` |
//! | `Close`, `Status` | `null` | `Status` |

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
use bitcoin::{OutPoint, TapSighash, Transaction};
use channel::{Answer, Commitment, Half, Open, Proposal, Proposed, Renewal, Request, Status};
use enclave_wit::enclave::calls::caller;
use enclave_wit::enclave::signer::wallet;
use enclave_wit::exports::enclave::rpc::service::{Guest, Status as Failure};
use enclave_wit::{wit_future, wit_stream};
use serde::de::DeserializeOwned;
use serde::Serialize;
use wit_bindgen::{FutureReader, StreamReader, StreamWriter};

const INVALID_ARGUMENT: u32 = 3;
const FAILED_PRECONDITION: u32 = 9;
const UNIMPLEMENTED: u32 = 12;
const INTERNAL: u32 = 13;
const UNAVAILABLE: u32 = 14;

type Result<T> = std::result::Result<T, Failure>;

fn failure(code: u32) -> impl Fn(String) -> Failure {
    move |message| Failure { code, message }
}

fn refused(error: impl ToString) -> Failure {
    failure(FAILED_PRECONDITION)(error.to_string())
}

/// Calls the settlement guest. The runtime adds which user it is for.
fn settlement<T: DeserializeOwned>(method: &str, message: &impl Serialize) -> Result<T> {
    let message = serde_json::to_vec(message).map_err(refused)?;
    let answer = caller::call("settlement", method, &message).map_err(|error| match error {
        caller::Error::Refused(why) => refused(why),
        // It may have been done. The wallet sends the same request again, and learns which.
        caller::Error::Unknown(why) => failure(UNAVAILABLE)(why),
    })?;
    serde_json::from_slice(&answer).map_err(|error| failure(INTERNAL)(error.to_string()))
}

/// A + O, from the runtime. A wallet that could name this key would name one it has both halves
/// of, and be able to take the services' money.
fn joint_key() -> Result<XOnlyPublicKey> {
    let key = wallet::wallet_key().map_err(refused)?.group_key;
    let key = PublicKey::from_slice(&key).map_err(refused)?;
    Ok(key.x_only_public_key().0)
}

/// One call from a wallet: what it sends, and what it is answered.
struct Call {
    requests: StreamReader<Vec<u8>>,
    replies: StreamWriter<Vec<u8>>,
}

impl Call {
    async fn next<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        let message = self.requests.next().await;
        let message = message.map(|message| serde_json::from_slice(&message));
        let message = message.transpose();
        message.map_err(|error| failure(INVALID_ARGUMENT)(error.to_string()))
    }

    async fn read<T: DeserializeOwned>(&mut self) -> Result<T> {
        let message = self.next().await?;
        message.ok_or_else(|| failure(INVALID_ARGUMENT)("a message is missing".into()))
    }

    async fn reply(&mut self, message: &impl Serialize) -> Result<()> {
        let message = serde_json::to_vec(message).map_err(refused)?;
        match self.replies.write_one(message).await {
            None => Ok(()),
            Some(_) => Err(refused("the wallet is gone")),
        }
    }

    /// One signing round with the wallet. What it makes is for the settlement guest alone: with
    /// the signature of an older state, a user could take back what they paid since.
    async fn sign(&mut self, tx: Transaction, digest: TapSighash) -> Result<Signature> {
        let (signing, ours) =
            wallet::Signing::begin(&[digest.to_byte_array().to_vec()]).map_err(refused)?;
        let ours = ours.first().ok_or_else(|| refused("no commitment"))?;
        let commitment = Commitment {
            hiding: PublicKey::from_slice(&ours.hiding).map_err(refused)?,
            binding: PublicKey::from_slice(&ours.binding).map_err(refused)?,
        };
        self.reply(&Answer::Proposal(Proposal { tx, commitment }))
            .await?;
        let half: Half = self.read().await?;
        let signatures = signing.finish(&[wallet::WalletRound {
            hiding: half.commitment.hiding.serialize().to_vec(),
            binding: half.commitment.binding.serialize().to_vec(),
            share: half.share.secret_bytes().to_vec(),
        }]);
        let signatures = signatures.map_err(refused)?;
        let signature = signatures.first().ok_or_else(|| refused("no signature"))?;
        Signature::from_slice(signature).map_err(refused)
    }

    async fn pay(&mut self, request: Request) -> Result<()> {
        let receipt = match settlement("propose", &request)? {
            Proposed::Accepted(receipt) => receipt,
            Proposed::Sign(tx, digest) => {
                let signature = self.sign(tx, digest).await?;
                settlement("accept", &(request, signature))?
            }
        };
        self.reply(&Answer::Receipt(receipt)).await
    }

    async fn serve(&mut self, method: &str) -> Result<()> {
        let status: Status = match method {
            "/vtxos.Channel/Open" => {
                let asked: Open = self.read().await?;
                settlement("open", &(joint_key()?, asked))?
            }
            "/vtxos.Channel/RecordFunding" => {
                let deposit: OutPoint = self.read().await?;
                settlement("record_funding", &deposit)?
            }
            "/vtxos.Channel/Pay" => {
                while let Some(request) = self.next().await? {
                    self.pay(request).await?;
                }
                return Ok(());
            }
            "/vtxos.Channel/Renew" => {
                let renewal: Renewal = self.read().await?;
                let (tx, digest) = settlement("propose_renewal", &renewal)?;
                let signature = self.sign(tx, digest).await?;
                settlement("accept_renewal", &(renewal, signature))?
            }
            "/vtxos.Channel/Close" => settlement("close", &())?,
            "/vtxos.Channel/Status" => settlement("status", &())?,
            _ => return Err(failure(UNIMPLEMENTED)(format!("no method {method}"))),
        };
        self.reply(&status).await
    }
}

struct Offchain;

impl Guest for Offchain {
    async fn call(
        method: String,
        requests: StreamReader<Vec<u8>>,
    ) -> (
        StreamReader<Vec<u8>>,
        FutureReader<std::result::Result<(), Failure>>,
    ) {
        let (replies, out) = wit_stream::new();
        let (done, outcome) =
            wit_future::new(|| Err(failure(INTERNAL)("the call ended without a status".into())));
        // Returned at once, so that the runtime can send the head. The work goes on after it.
        wit_bindgen::spawn(async move {
            let mut call = Call { requests, replies };
            let served = call.serve(&method).await;
            // The replies end before the status is sent.
            drop(call);
            let _ = done.write(served).await;
        });
        (out, outcome)
    }
}

/// The world's other export. This guest starts no background task, so nothing calls it.
impl enclave_wit::Guest for Offchain {
    fn run_task(_: String, _: Vec<u8>) -> std::result::Result<Vec<u8>, String> {
        Err("this guest starts no tasks".into())
    }
}

enclave_wit::export!(Offchain);

fn main() {}
