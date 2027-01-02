//! Test keys, the example channel, and a stand-in for the enclave, so that the rules can be run
//! without one. Anyone can work out these keys: regtest only.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{Keypair, Message, SECP256K1};
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, ScriptBuf, TapSighash, Transaction, TxIn, TxOut};
use serde_json::{json, Value};

use crate::policy::{Expiry, Policy};
use crate::{own_key, Agreement, ChannelManager, Error, Limits, Obligation, Receipt, Wallet};

/// Of the user's exit key, and of the operator's receipt key.
pub const SEEDS: [&[u8; 32]; 2] = [
    b"vtxos regtest test wallet seed 1",
    b"vtxos regtest test operator seed",
];
pub const DEPOSIT_SATS: u64 = 100_000;
pub const FEE_SATS: u64 = 1_000;
/// D. A deposit in block 102, the first a new regtest chain allows, gives H = 130.
pub const DELAY: u16 = 29;
/// S1 to S4. A, B and C are simulated services.
pub const PAYMENTS: [(&str, u64); 4] = [("A", 20_000), ("B", 10_000), ("C", 10_000), ("A", 5_000)];

fn named_key(name: &str) -> Keypair {
    own_key(sha256::Hash::hash(format!("vtxos regtest {name}").as_bytes()).as_byte_array())
}

/// The key a simulated service is paid to.
pub fn service_key(name: &str) -> Keypair {
    named_key(&format!("service {name}"))
}

/// Of the coins with which the operator raises fees.
pub fn fee_key() -> Keypair {
    named_key("fee wallet")
}

/// One plain key where the joint key A + O goes. An enclave makes that one, and nobody has all of
/// it.
pub fn joint_key() -> Keypair {
    named_key("joint key")
}

/// What the wallet and the enclave do together.
pub fn sign(digest: TapSighash) -> Result<Signature, Error> {
    Ok(SECP256K1.sign_schnorr_no_aux_rand(&Message::from(digest), &joint_key()))
}

pub fn receipt(obligation: Obligation) -> Receipt {
    Receipt::sign(obligation, &own_key(SEEDS[1]))
}

/// Where a simulated service is paid.
pub fn service_script(name: &str) -> ScriptBuf {
    let key = service_key(name).x_only_public_key().0;
    ScriptBuf::new_p2tr(SECP256K1, key, None)
}

pub fn example_agreement() -> Agreement {
    Agreement {
        fee_sats: FEE_SATS,
        limits: Limits::default(),
        receipt_key: own_key(SEEDS[1]).x_only_public_key().0,
    }
}

/// A confirmed deposit to `script`, for tests that have no node.
pub fn deposit(script: ScriptBuf) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![TxOut {
            value: Amount::from_sat(DEPOSIT_SATS),
            script_pubkey: script,
        }],
    }
}

/// Both sides of a new channel, with the wallet's file in `dir`.
pub fn open(
    dir: &Path,
    delay: u16,
    agreement: Agreement,
) -> Result<(Wallet, ChannelManager), Error> {
    let (user_key, joint_key) = (own_key(SEEDS[0]), joint_key().x_only_public_key().0);
    let policy = Policy {
        joint_key,
        user_key: user_key.x_only_public_key().0,
        expiry: Expiry::Delay(delay),
    };
    let manager = ChannelManager::new(policy, agreement.clone())?;
    let path = dir.join("wallet.json");
    let wallet = Wallet::create(&path, user_key, joint_key, delay, agreement)?;
    Ok((wallet, manager))
}

/// Tells both sides of the deposit.
pub fn record_funding(
    wallet: &mut Wallet,
    manager: &mut ChannelManager,
    deposit: &Transaction,
    height: u32,
) -> Result<(), Error> {
    wallet.record_funding(deposit, height)?;
    let outpoint = wallet.channel().funding()?.outpoint;
    let output = &deposit.output[outpoint.vout as usize];
    manager.record_funding(outpoint, output, height)
}

/// The same, with a deposit in block 102.
pub fn boarded(dir: &Path, agreement: Agreement) -> Result<(Wallet, ChannelManager), Error> {
    let (mut wallet, mut manager) = open(dir, DELAY, agreement)?;
    let deposit = deposit(wallet.channel().policy.script_pubkey());
    record_funding(&mut wallet, &mut manager, &deposit, 102)?;
    Ok((wallet, manager))
}

/// One payment, in the order its messages travel. Running it again with the same ID finishes the
/// same payment, or returns the same receipt.
pub fn pay(
    wallet: &mut Wallet,
    manager: &mut ChannelManager,
    id: &str,
    service: &str,
    sats: u64,
    tip: u32,
) -> Result<Receipt, Error> {
    let request = wallet.request(id, &service_script(service), sats)?;
    let obligation = match manager.accepted(&request)? {
        Some(known) => known,
        None => {
            let (tx, _) = manager.propose(&request, tip)?;
            let signature = wallet.sign(&request, &tx, tip, sign)?;
            manager.accept(&request, &signature, tip)?
        }
    };
    let receipt = receipt(obligation);
    wallet.receive(&receipt)?;
    Ok(receipt)
}

/// Moves the exit to a later block. Returns the transaction to broadcast.
pub fn renew(
    wallet: &mut Wallet,
    manager: &mut ChannelManager,
    expiry_height: u32,
    tip: u32,
) -> Result<Transaction, Error> {
    let renewal = wallet.renewal_request(expiry_height)?;
    let (tx, _) = manager.propose_renewal(&renewal, tip)?;
    let signature = wallet.sign_renewal(&renewal, &tx, tip, sign)?;
    manager.accept_renewal(&renewal, &signature, tip)
}

/// A folder for one run's state files, deleted when dropped.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Result<Self, Error> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let (process, n) = (std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let path = std::env::temp_dir().join(format!("vtxos-{process}-{n}"));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The example channel: keys, scripts, S1 to S4 and their receipts. The same on every run, so a
/// change to the protocol shows up as a change to the file.
pub fn json() -> Result<Value, Error> {
    let dir = TempDir::new()?;
    let (mut wallet, mut manager) = boarded(&dir, example_agreement())?;
    let channel = wallet.channel().clone();
    let (funding, expiry_height) = (channel.funding()?.clone(), channel.expiry_height()?);

    let mut states = vec![];
    let mut change_script = None;
    for (n, (service, sats)) in (1..).zip(PAYMENTS) {
        let id = format!("payment-{n}");
        let receipt = pay(&mut wallet, &mut manager, &id, service, sats, 102)?;
        let state = wallet.state();
        let tx = channel.settlement(&state, expiry_height)?;
        let change = tx.output.last().ok_or(Error::NotCanonical)?;
        change_script = Some(change.script_pubkey.clone());
        states.push(json!({
            "name": format!("S{n}"),
            "payment": format!("{service} +{sats}"),
            "paid_sats": state.paid,
            "change_sats": change.value.to_sat(),
            "fee_sats": FEE_SATS,
            "unsigned_tx": serialize_hex(&tx),
            "signed_vsize": channel.signed_vsize(&tx),
            "receipt": receipt,
        }));
    }
    let services: BTreeMap<_, _> = ["A", "B", "C"]
        .map(|name| {
            let address = Address::from_script(&service_script(name), Network::Regtest);
            (name, address.expect("a taproot script has one").to_string())
        })
        .into();
    let s4 = channel.settlement(&wallet.state(), expiry_height)?;
    wallet.record_spend(&s4, 103)?;
    let change = wallet.channel();
    assert_eq!(change_script, Some(change.policy.script_pubkey()));

    Ok(json!({
        "warning": "Regtest test keys. Anyone can derive them.",
        "joint_key": "One test key. With an enclave, nobody has all of it.",
        "seeds": SEEDS.map(|seed| String::from_utf8_lossy(seed)),
        "agreement": channel.agreement,
        "services": services,
        "funding": {
            "delay": DELAY,
            "deposit": funding,
            "expiry_height": expiry_height,
            "first_exit_block": channel.exit_height()?,
        },
        "boarding_output": { "policy": channel.policy, "scripts": channel.policy.scripts() },
        "change_output": { "policy": change.policy, "scripts": change.policy.scripts() },
        "states": states,
    }))
}

/// Services named `s001`, `s002` and so on.
pub fn numbered_services(count: usize) -> Vec<String> {
    (1..=count).map(|n| format!("s{n:03}")).collect()
}

/// Amounts per service, written out for comparisons.
pub fn amounts<const N: usize>(amounts: [(&str, u64); N]) -> BTreeMap<ScriptBuf, u64> {
    amounts
        .map(|(service, sats)| (service_script(service), sats))
        .into()
}
