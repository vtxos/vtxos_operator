//! The joint key A + O: a 2-of-2 FROST key, made by both sides and used in two signing rounds.
//!
//! The maths is enclave-runtime's `threshold` crate. This file fixes the order of the messages,
//! as the runtime's signer does, and makes sure a nonce is used once.

use std::collections::BTreeMap;

use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Message, PublicKey, XOnlyPublicKey, SECP256K1};
use bitcoin::TapSighash;
use rand_core::OsRng;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use threshold::commitment::SigningPackage;
use threshold::dkg::{self, Round1SecretPackage, Round2SecretPackage};
pub use threshold::dkg::{Round1Package, Round2Package};
use threshold::identifier::Identifier;
use threshold::keys::{KeyPackage, PublicKeyPackage};
use threshold::nonce::{new_nonce, SigningCommitments, SigningNonce};
use threshold::point::{serialize_compressed, serialize_x_only};
use threshold::random::mod_n_random_seeded;
use threshold::scalar::{scalar_from_bytes, scalar_to_bytes};
use threshold::signing::{self, SignatureShare};

use crate::Error;

/// One side of the key generation, until its last message.
pub struct KeyGen {
    secret: Round1SecretPackage,
    /// Public: this side's commitment and proof of knowledge.
    pub package: Round1Package,
}

impl KeyGen {
    /// `seed` is secret, and random unless the keys are test keys.
    pub fn new(seed: &[u8; 32]) -> Self {
        let [constant, slope] = [0, 1].map(|i| mod_n_random_seeded(seed, i));
        let (secret, package) =
            dkg::dkg_part1(2, 2, &constant, &[slope], &mut OsRng).expect("2-of-2 is valid");
        Self { secret, package }
    }

    /// Checks the other side's commitment and proof, and deals it its share.
    pub fn deal(&self, peer: &Round1Package) -> Result<Round2Package, Error> {
        Ok(self.part2(peer)?.2)
    }

    /// Checks the share the other side dealt, and finishes this side's half of the key.
    pub fn finish(self, peer: &Round1Package, dealt: &Round2Package) -> Result<JointKey, Error> {
        let (id, secret, _) = self.part2(peer)?;
        let (key, group) = dkg::dkg_part3(
            &self.secret,
            &secret,
            &BTreeMap::from([(id.clone(), peer.clone())]),
            &BTreeMap::from([(id, dealt.clone())]),
            &[],
        )
        .map_err(key_generation)?;
        Ok(JointKey { key, group })
    }

    fn part2(
        &self,
        peer: &Round1Package,
    ) -> Result<(Identifier, Round2SecretPackage, Round2Package), Error> {
        if peer.commitment.coeffs.len() != 2 {
            return Err(key_generation("a 2-of-2 commitment has two points"));
        }
        // From the commitment that the proof is checked against. The package also names a
        // `verifying_key`, which nothing checks.
        let id = Identifier::derive(&peer.commitment.to_verifying_key().serialize())
            .map_err(key_generation)?;
        // Our own package sent back to us carries a valid proof.
        if id == self.secret.identifier {
            return Err(key_generation("this is our own package"));
        }
        let peers = BTreeMap::from([(id.clone(), peer.clone())]);
        let (secret, mut shares) =
            dkg::dkg_part2(&self.secret, &peers, &[]).map_err(key_generation)?;
        let share = shares.remove(&id).expect("a share for the only peer");
        Ok((id, secret, share))
    }
}

fn key_generation(reason: impl ToString) -> Error {
    Error::KeyGeneration(reason.to_string())
}

/// One side's half of the joint key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(into = "StoredKey", try_from = "StoredKey")]
pub struct JointKey {
    key: KeyPackage,
    group: PublicKeyPackage,
}

/// The `threshold` crate's own JSON.
#[derive(Serialize, Deserialize)]
struct StoredKey {
    key: String,
    group: String,
}

impl From<JointKey> for StoredKey {
    fn from(joint: JointKey) -> Self {
        Self {
            key: joint.key.to_json(),
            group: joint.group.to_json(),
        }
    }
}

impl TryFrom<StoredKey> for JointKey {
    type Error = threshold::error::Error;

    fn try_from(stored: StoredKey) -> Result<Self, Self::Error> {
        Ok(Self {
            key: KeyPackage::from_json(&stored.key)?,
            group: PublicKeyPackage::from_json(&stored.group)?,
        })
    }
}

/// A signer's public nonces for one signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commitment {
    pub hiding: PublicKey,
    pub binding: PublicKey,
}

/// The wallet's half of one signature. Useless without the operator's half.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Half {
    pub commitment: Commitment,
    #[serde(serialize_with = "to_hex", deserialize_with = "from_hex")]
    pub share: [u8; 32],
}

fn to_hex<S: Serializer>(bytes: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&bytes.to_lower_hex_string())
}

fn from_hex<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    FromHex::from_hex(&String::deserialize(d)?).map_err(de::Error::custom)
}

/// A signing round the operator has opened. Not `Clone`, never written to disk, and
/// [`JointKey::finish`] takes it by value: using a nonce twice can give the signing share away.
pub struct Round {
    nonce: SigningNonce,
    pub digest: TapSighash,
}

impl JointKey {
    /// A + O.
    pub fn public(&self) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(&serialize_x_only(&self.group.verifying_key.point))
            .expect("a point on the curve")
    }

    /// Operator, step one: a fresh nonce for this digest.
    pub fn open(&self, digest: TapSighash) -> (Round, Commitment) {
        let nonce = new_nonce(&mut OsRng, &self.key.secret_share);
        let public = |p| PublicKey::from_slice(&serialize_compressed(p)).expect("a curve point");
        let commitment = Commitment {
            hiding: public(&nonce.commitments.hiding),
            binding: public(&nonce.commitments.binding),
        };
        (Round { nonce, digest }, commitment)
    }

    /// Wallet, its only step. Its nonce never leaves this function.
    pub fn answer(&self, digest: TapSighash, operator: &Commitment) -> Result<Half, Error> {
        let (round, commitment) = self.open(digest);
        let share = signing::sign(&self.package(&round, operator)?, &round.nonce, &self.key)
            .map_err(|_| Error::InvalidShare)?;
        Ok(Half {
            commitment,
            share: scalar_to_bytes(&share.s),
        })
    }

    /// Operator, step two: checks the wallet's half, adds its own, and finishes the signature.
    pub fn finish(&self, round: Round, wallet: &Half) -> Result<Signature, Error> {
        let package = self.package(&round, &wallet.commitment)?;
        let sign = || {
            let ours = signing::sign(&package, &round.nonce, &self.key)?;
            let theirs = SignatureShare {
                s: scalar_from_bytes(&wallet.share)?,
            };
            let shares = BTreeMap::from([
                (self.key.identifier.clone(), ours),
                (self.peer().clone(), theirs),
            ]);
            signing::aggregate(&package, &shares, &self.group)
        };
        let signature = sign().map_err(|_: threshold::error::Error| Error::InvalidShare)?;
        let signature =
            Signature::from_slice(&signature.serialize()).map_err(|_| Error::InvalidShare)?;
        // Checked again with libsecp256k1, the code Bitcoin Core will check it with.
        SECP256K1
            .verify_schnorr(&signature, &Message::from(round.digest), &self.public())
            .map_err(|_| Error::InvalidShare)?;
        Ok(signature)
    }

    fn peer(&self) -> &Identifier {
        let mut others = self.group.verifying_shares.keys();
        others
            .find(|id| **id != self.key.identifier)
            .expect("a 2-of-2 key has a peer")
    }

    fn package(&self, round: &Round, peer: &Commitment) -> Result<SigningPackage, Error> {
        let theirs =
            SigningCommitments::from_bytes(&peer.hiding.serialize(), &peer.binding.serialize())
                .map_err(|_| Error::InvalidShare)?;
        let commitments = BTreeMap::from([
            (self.key.identifier.clone(), round.nonce.commitments.clone()),
            (self.peer().clone(), theirs),
        ]);
        Ok(SigningPackage::new(
            commitments,
            round.digest.to_byte_array().to_vec(),
        ))
    }
}
