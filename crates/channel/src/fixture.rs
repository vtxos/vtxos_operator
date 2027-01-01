//! Test keys and the example channel. Anyone can work out these keys: regtest only.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, SECP256K1};
use bitcoin::transaction::Version;
use bitcoin::{Amount, ScriptBuf, Transaction, TxIn, TxOut};
use serde_json::{json, Value};

use crate::{own_key, Agreement, Error, Limits, Operator, Registry, Wallet};

/// The wallet's seed, then the operator's.
pub const SEEDS: [&[u8; 32]; 2] = [
    b"vtxos regtest test wallet seed 1",
    b"vtxos regtest test operator seed",
];
pub const DEPOSIT_SATS: u64 = 100_000;
pub const FEE_SATS: u64 = 1_000;
/// D. A deposit in block 102, the first a new regtest chain allows, gives H = 130.
pub const DELAY: u16 = 29;
/// S1 to S4.
pub const PAYMENTS: [(&str, u64); 4] = [("A", 20_000), ("B", 10_000), ("C", 10_000), ("A", 5_000)];

/// The key a simulated service is paid to.
pub fn service_key(name: &str) -> Keypair {
    own_key(sha256::Hash::hash(format!("vtxos regtest service {name}").as_bytes()).as_byte_array())
}

pub fn agreement(services: &[String]) -> Agreement {
    let payout = |name: &String| {
        let key = service_key(name).x_only_public_key().0;
        (name.clone(), ScriptBuf::new_p2tr(SECP256K1, key, None))
    };
    Agreement {
        registry: Registry {
            version: 1,
            payouts: services.iter().map(payout).collect(),
        },
        fee_sats: FEE_SATS,
        limits: Limits::default(),
        receipt_key: own_key(SEEDS[1]).x_only_public_key().0,
    }
}

/// Services A, B and C.
pub fn example_agreement() -> Agreement {
    agreement(&["A", "B", "C"].map(String::from))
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

/// A wallet and operator with test keys and a deposit in block 102.
pub fn boarded(dir: &Path, agreement: Agreement) -> Result<(Wallet, Operator), Error> {
    let (mut wallet, mut operator) = crate::open(dir, SEEDS, DELAY, agreement)?;
    let deposit = deposit(wallet.channel().policy.script_pubkey());
    wallet.fund(&deposit, 102)?;
    operator.fund(&deposit, 102)?;
    Ok((wallet, operator))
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

/// The example channel as a real wallet and operator make it: keys, scripts, S1 to S4 and their
/// receipts. The same on every run, so a change to the protocol shows up as a change to the file.
pub fn json() -> Result<Value, Error> {
    let dir = TempDir::new()?;
    let (mut wallet, mut operator) = boarded(&dir, example_agreement())?;
    let channel = wallet.channel().clone();
    let (funding, expiry_height) = (channel.funding()?.clone(), channel.expiry_height()?);

    let mut states = vec![];
    let mut change_script = None;
    for (n, (service, sats)) in (1..).zip(PAYMENTS) {
        let receipt = crate::pay(
            &mut wallet,
            &mut operator,
            &format!("payment-{n}"),
            service,
            sats,
            102,
        )?;
        let state = wallet.state();
        let tx = channel.settlement(&state, expiry_height)?;
        let change = tx.output.last().ok_or(Error::NotCanonical)?;
        change_script = Some(change.script_pubkey.clone());
        states.push(json!({
            "name": format!("S{n}"),
            "payment": format!("{service} +{sats}"),
            "service_sats": state.paid,
            "change_sats": change.value.to_sat(),
            "fee_sats": FEE_SATS,
            "unsigned_tx": serialize_hex(&tx),
            "signed_vsize": channel.signed_vsize(&tx),
            "receipt": receipt,
        }));
    }
    let s4 = channel.settlement(&wallet.state(), expiry_height)?;
    wallet.confirm(&s4, 103)?;
    let change = wallet.channel();
    assert_eq!(change_script, Some(change.policy.script_pubkey()));

    Ok(json!({
        "warning": "Regtest test keys. Anyone can derive them.",
        "seeds": SEEDS.map(|seed| String::from_utf8_lossy(seed)),
        "agreement": channel.agreement,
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
pub fn amounts<const N: usize>(amounts: [(&str, u64); N]) -> BTreeMap<String, u64> {
    amounts.map(|(service, sats)| (service.into(), sats)).into()
}
