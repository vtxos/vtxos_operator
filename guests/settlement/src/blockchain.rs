//! The Bitcoin node, over JSON-RPC. It runs outside the enclave, and its word is taken for what is
//! on the chain.

use std::time::Duration;

use bitcoin::base64::prelude::{Engine, BASE64_STANDARD};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::secp256k1::Keypair;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use channel::bump::{self, Coin, Waiting};
use serde_json::{json, Value};
use wstd::http::{Body, Client, Request};
use wstd::runtime::block_on;

use crate::{setting, text, Result};

/// For each of connecting, and waiting for the answer. A run has 15 seconds for everything.
const TIMEOUT: Duration = Duration::from_secs(3);

/// What the node answers when it has no such wallet, or has not loaded it.
const NO_WALLET: &str = "\"code\":-18";

fn rpc(method: &str, params: Value) -> Result<Value> {
    rpc_at("", method, params)
}

/// The same, at a path below the node's URL.
fn rpc_at(path: &str, method: &str, params: Value) -> Result<Value> {
    let call = json!({ "jsonrpc": "2.0", "id": 0, "method": method, "params": params });
    let login = BASE64_STANDARD.encode(setting("NODE_AUTH")?);
    let url = setting("NODE_URL")?;
    let request = Request::post(format!("{}/{path}", url.trim_end_matches('/')))
        .header("authorization", format!("Basic {login}"))
        .header("content-type", "application/json")
        .body(Body::from(call.to_string()))
        .map_err(text)?;
    let mut client = Client::new();
    client.set_connect_timeout(TIMEOUT);
    client.set_first_byte_timeout(TIMEOUT);
    client.set_between_bytes_timeout(TIMEOUT);
    let answer = block_on(async {
        let mut answer = client.send(request).await?;
        let status = answer.status();
        let body = answer.body_mut().json::<Value>().await;
        body.map_err(|error| error.context(format!("HTTP status {status}")))
    });
    let mut answer = answer.map_err(|error| format!("the node, {method}: {error:#}"))?;
    match &answer["error"] {
        Value::Null => Ok(answer["result"].take()),
        error => Err(format!("the node, {method}: {error}")),
    }
}

/// An output that no block spends.
pub struct Unspent {
    pub output: TxOut,
    /// 0 while it is in the mempool.
    pub confirmations: u32,
    /// Of a block reward, which cannot be spent for its first 100 blocks.
    pub coinbase: bool,
    best_block: Value,
}

impl Unspent {
    /// The block that confirmed it.
    pub fn height(&self) -> Result<u32> {
        // Of the block the confirmations were counted from: there may be another one by now.
        let header = rpc("getblockheader", json!([self.best_block]))?;
        (number(&header["height"])? + 1)
            .checked_sub(self.confirmations)
            .ok_or_else(|| "the node counts more confirmations than blocks".into())
    }
}

/// An output that nothing spends, not even in the mempool.
pub fn unspent(output: OutPoint) -> Result<Option<Unspent>> {
    txout(output, true)
}

fn txout(output: OutPoint, mempool_counts: bool) -> Result<Option<Unspent>> {
    let found = rpc(
        "gettxout",
        json!([output.txid, output.vout, mempool_counts]),
    )?;
    if found.is_null() {
        return Ok(None);
    }
    Ok(Some(Unspent {
        output: TxOut {
            value: Amount::from_sat(sats(&found["value"])?),
            script_pubkey: ScriptBuf::from_hex(string(&found["scriptPubKey"]["hex"])?)
                .map_err(text)?,
        },
        confirmations: number(&found["confirmations"])?,
        coinbase: found["coinbase"] != false,
        best_block: found["bestblock"].clone(),
    }))
}

/// The confirmed transaction that spent an output, and its height.
pub fn spender(output: OutPoint) -> Result<Option<(Transaction, u32)>> {
    let outputs = json!([{ "txid": output.txid, "vout": output.vout }]);
    let options = json!({ "mempool_only": false, "return_spending_tx": true });
    let found = &rpc("gettxspendingprevout", json!([outputs, options]))?[0];
    if found["blockhash"].is_null() {
        return Ok(None);
    }
    let header = rpc("getblockheader", json!([found["blockhash"]]))?;
    let tx = deserialize_hex(string(&found["spendingtx"])?).map_err(text)?;
    Ok(Some((tx, number(&header["height"])?)))
}

pub fn broadcast(tx: &Transaction) -> Result<()> {
    rpc("sendrawtransaction", json!([serialize_hex(tx)])).map(drop)
}

pub fn height() -> Result<u32> {
    number(&rpc("getblockcount", json!([]))?)
}

/// The transaction in the mempool that spends an output.
fn waiting_spender(output: OutPoint) -> Result<Option<Transaction>> {
    let outputs = json!([{ "txid": output.txid, "vout": output.vout }]);
    let options = json!({ "mempool_only": true, "return_spending_tx": true });
    let found = &rpc("gettxspendingprevout", json!([outputs, options]))?[0];
    match found["spendingtx"].as_str() {
        None => Ok(None),
        Some(tx) => deserialize_hex(tx).map_err(text).map(Some),
    }
}

/// What the mempool has that spends a channel, which may be this settlement.
pub fn waiting(channel: OutPoint, settlement: Txid) -> Result<Waiting> {
    let Some(tx) = waiting_spender(channel)? else {
        return Ok(Waiting::Nothing);
    };
    let txid = tx.compute_txid();
    let entry = rpc("getmempoolentry", json!([txid]))?;
    let fee_sats = sats(&entry["fees"]["descendant"])?;
    let vsize = number(&entry["descendantsize"])?.into();
    Ok(if txid == settlement {
        Waiting::Settlement { fee_sats, vsize }
    } else {
        Waiting::Rival { fee_sats, vsize }
    })
}

/// What it takes to confirm within two blocks, in sats per 1,000 vB. A node that cannot tell says
/// what it takes to get into its mempool.
pub fn rate() -> Result<u64> {
    let least = sats(&rpc("getmempoolinfo", json!([]))?["mempoolminfee"])?;
    let estimate = rpc("estimatesmartfee", json!([2]))?;
    Ok(sats(&estimate["feerate"]).unwrap_or(0).max(least))
}

/// Broadcasts a settlement together with the child that pays for it.
pub fn submit(settlement: &Transaction, child: &Transaction) -> Result<()> {
    let txs = [settlement, child].map(serialize_hex);
    let answer = rpc("submitpackage", json!([txs]))?;
    if answer["package_msg"] == "success" {
        return Ok(());
    }
    // Only the reasons: this ends up in the logs, and the rest names the transactions.
    let results = answer["tx-results"].as_object().into_iter().flatten();
    let reasons: Vec<_> = results.map(|(_, result)| &result["error"]).collect();
    Err(format!("the node refused it: {}", json!(reasons)))
}

/// The coins that pay for children. The key is here, and the node has a wallet that can only watch
/// its address.
pub struct FeeWallet {
    pub key: Keypair,
    script: ScriptBuf,
    name: String,
}

impl FeeWallet {
    pub fn new(key: Keypair) -> Self {
        let public = key.x_only_public_key().0.to_string();
        Self {
            key,
            script: bump::script(&key),
            name: format!("vtxos-fees-{}", &public[..16]),
        }
    }

    fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        rpc_at(&format!("wallet/{}", self.name), method, params)
    }

    /// Has the node watch the address, if it does not yet. It finds the coins of the last two
    /// hours, and all later ones.
    pub fn watch(&self) -> Result<()> {
        match self.rpc("listdescriptors", json!([])) {
            Ok(known) if known["descriptors"] != json!([]) => return Ok(()),
            // An earlier try was cut short.
            Ok(_) => {}
            Err(error) if error.contains(NO_WALLET) => {
                // Without private keys, empty, and loaded whenever the node starts.
                let new = json!([self.name, true, true, null, false, true, true]);
                if rpc("createwallet", new).is_err() {
                    rpc("loadwallet", json!([self.name, true]))?;
                }
            }
            Err(error) => return Err(error),
        }
        let descriptor = format!("tr({})", self.key.x_only_public_key().0);
        let descriptor = &rpc("getdescriptorinfo", json!([descriptor]))?["descriptor"];
        let watched = json!([[{ "desc": descriptor, "timestamp": "now" }]]);
        let done = self.rpc("importdescriptors", watched)?;
        match done[0]["success"] == true {
            true => Ok(()),
            false => Err(format!("the node does not watch the fee wallet: {done}")),
        }
    }

    /// The coins that can pay for a child of this anchor: every confirmed one that nothing spends,
    /// and the one in the child it would replace.
    pub fn coins(&self, anchor: OutPoint) -> Result<Vec<Coin>> {
        let listed = self.rpc("listunspent", json!([1]))?;
        let listed = listed.as_array().ok_or("the node lists no coins")?;
        let mut coins = vec![];
        for coin in listed {
            if string(&coin["scriptPubKey"])? == self.script.to_hex_string() {
                coins.push(Coin {
                    outpoint: OutPoint {
                        txid: string(&coin["txid"])?.parse().map_err(text)?,
                        vout: number(&coin["vout"])?,
                    },
                    sats: sats(&coin["amount"])?,
                });
            }
        }
        let child = waiting_spender(anchor)?;
        for input in child.iter().flat_map(|child| &child.input) {
            let outpoint = input.previous_output;
            if outpoint == anchor {
                continue;
            }
            let spent = txout(outpoint, false)?.filter(|o| o.confirmations > 0);
            if let Some(spent) = spent.filter(|o| o.output.script_pubkey == self.script) {
                let sats = spent.output.value.to_sat();
                coins.push(Coin { outpoint, sats });
            }
        }
        Ok(coins)
    }
}

/// An amount the node gives in bitcoin.
fn sats(value: &Value) -> Result<u64> {
    let bitcoin = value.as_f64().ok_or("the node names no amount")?;
    Ok(Amount::from_btc(bitcoin).map_err(text)?.to_sat())
}

fn string(value: &Value) -> Result<&str> {
    Ok(value.as_str().ok_or("the node sent no string")?)
}

fn number(value: &Value) -> Result<u32> {
    let number = value.as_u64().and_then(|n| n.try_into().ok());
    Ok(number.ok_or("the node sent no number")?)
}
