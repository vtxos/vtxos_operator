//! The Bitcoin node, over JSON-RPC. It runs outside the enclave, and its word is taken for what is
//! on the chain.

use std::time::Duration;

use bitcoin::base64::prelude::{Engine, BASE64_STANDARD};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use serde_json::{json, Value};
use wstd::http::{Body, Client, Request};
use wstd::runtime::block_on;

use crate::{setting, text, Result};

/// For each of connecting, and waiting for the answer. A run has 15 seconds for everything.
const TIMEOUT: Duration = Duration::from_secs(3);

fn rpc(method: &str, params: Value) -> Result<Value> {
    let call = json!({ "jsonrpc": "2.0", "id": 0, "method": method, "params": params });
    let login = BASE64_STANDARD.encode(setting("NODE_AUTH")?);
    let request = Request::post(setting("NODE_URL")?)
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

/// An output that nothing spends, not even in the mempool.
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

pub fn unspent(output: OutPoint) -> Result<Option<Unspent>> {
    let found = rpc("gettxout", json!([output.txid, output.vout, true]))?;
    if found.is_null() {
        return Ok(None);
    }
    let sats = found["value"].as_f64().ok_or("the node names no value")?;
    Ok(Some(Unspent {
        output: TxOut {
            value: Amount::from_btc(sats).map_err(text)?,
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

fn string(value: &Value) -> Result<&str> {
    Ok(value.as_str().ok_or("the node sent no string")?)
}

fn number(value: &Value) -> Result<u32> {
    let number = value.as_u64().and_then(|n| n.try_into().ok());
    Ok(number.ok_or("the node sent no number")?)
}
