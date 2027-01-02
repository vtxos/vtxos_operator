//! One Bitcoin Core regtest node in a Docker container, driven through `docker exec`.

use std::net::TcpListener;
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Address, Amount, Denomination, Network, OutPoint, Script, Transaction, Txid};
use serde_json::{json, Value};

use crate::Result;

/// btcpayserver/bitcoin:31.0
pub const IMAGE: &str =
    "btcpayserver/bitcoin@sha256:a753d6fe3d8051ff03015ec77f068d9698b85b9abe8864a783ed22a572c9dcce";

/// The one address, besides public ones, that a runtime built for tests can let its guests reach.
/// Docker gives it to this machine, as the gateway of a network of that name.
pub const HOST: &str = "192.168.127.254";
const NETWORK: &str = "vtxos-enclave";

/// Where `vtxos up` writes the URL of its node, for an enclave.
pub const URL: &str = "data/node.url";

/// Who an enclave is to such a node: the user `vtxos` with the password `regtest`.
pub const LOGIN: &str = "vtxos:regtest";
const LOGIN_HASH: &str = "-rpcauth=vtxos:0123456789abcdef0123456789abcdef$5b2161e66d9267c894270899a1790600c8644292a4ab3a9e089005919985fd38";

/// An address at which guests can reach a node on this machine.
pub fn reachable_address() -> Result<String> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _guard = ONE_AT_A_TIME.lock();
    // Refused if the network is there already. Any other reason shows in the next line.
    let subnet = ["--subnet", "192.168.127.0/24", "--gateway", HOST];
    let options = [&["network", "create", "--label", "vtxos-poc"], &subnet[..]].concat();
    let made = docker(&[&options[..], &[NETWORK]].concat());
    let free = TcpListener::bind((HOST, 0))
        .map_err(|error| format!("this machine does not have {HOST}: {error}, {made:?}"))?;
    Ok(free.local_addr()?.to_string())
}

/// A node with a wallet of its own. Its chain lives in memory, and it has no network, unless it is
/// told to answer RPC at a [`reachable_address`].
pub struct Node {
    name: String,
    throwaway: bool,
}

impl Drop for Node {
    fn drop(&mut self) {
        if self.throwaway {
            let _ = docker(&["kill", &self.name]);
        }
    }
}

impl Node {
    /// For one run. It stops with this value, or after 15 minutes if the run is killed.
    pub fn throwaway(options: &[&str]) -> Result<Self> {
        Self::throwaway_at(None, options)
    }

    /// The same, answering RPC at `address`.
    pub fn throwaway_at(address: Option<&str>, options: &[&str]) -> Result<Self> {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let (process, n) = (std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let name = format!("vtxos-run-{process}-{n}");
        let program = ["timeout", "900", "bitcoind"];
        Self::start(name, true, address, &program, options)
    }

    /// For the command line. It runs until [`Node::stop`].
    pub fn lasting(name: &str, address: &str) -> Result<Self> {
        Self::start(name.into(), false, Some(address), &["bitcoind"], &[])
    }

    /// The node an earlier command started.
    pub fn attach(name: &str) -> Result<Self> {
        let node = Self {
            name: name.into(),
            throwaway: false,
        };
        node.height().map_err(|error| {
            format!("no node answers for this folder; start one with `vtxos up` ({error})")
        })?;
        Ok(node)
    }

    pub fn stop(self) -> Result<()> {
        docker(&["rm", "--force", &self.name])?;
        // Refused while another folder's node is on it.
        let _ = docker(&["network", "rm", NETWORK]);
        Ok(())
    }

    fn start(
        name: String,
        throwaway: bool,
        address: Option<&str>,
        program: &[&str],
        options: &[&str],
    ) -> Result<Self> {
        let published = address.map(|address| format!("{address}:18443"));
        let (network, answers) = match &published {
            None => (&["--network", "none"][..], &[][..]),
            Some(published) => (
                &["--network", NETWORK, "--publish", published][..],
                &["-rpcbind=0.0.0.0", "-rpcallowip=0.0.0.0/0", LOGIN_HASH][..],
            ),
        };
        let container = [
            &["run", "--detach", "--rm", "--name", &name][..],
            &["--label", "vtxos-poc"],
            network,
            &["--cpus", "1", "--memory", "512m", "--tmpfs", "/data"],
            &["--entrypoint", program[0], IMAGE],
            &program[1..],
        ];
        let bitcoind = [
            &["-regtest", "-datadir=/data", "-listen=0", "-dbcache=16"][..],
            &["-fallbackfee=0.0001", "-txospenderindex=1"],
            answers,
            options,
        ];
        docker(&[container.concat(), bitcoind.concat()].concat())?;
        let node = Self { name, throwaway };
        node.text(&["-rpcwait", "-rpcwaittimeout=30", "createwallet", "regtest"])?;
        Ok(node)
    }

    /// Runs one RPC.
    fn text(&self, command: &[&str]) -> Result<String> {
        let cli = ["exec", &self.name, "bitcoin-cli", "-regtest"];
        // An enclave keeps a wallet of its own in the same node.
        docker(&[&cli[..], &["-datadir=/data", "-rpcwallet=regtest"], command].concat())
    }

    fn json(&self, command: &[&str]) -> Result<Value> {
        Ok(serde_json::from_str(&self.text(command)?)?)
    }

    /// As the node reports it, like `/Satoshi:31.0.0/`.
    pub fn version(&self) -> Result<String> {
        string(&self.json(&["getnetworkinfo"])?["subversion"])
    }

    pub fn height(&self) -> Result<u32> {
        Ok(self.text(&["getblockcount"])?.parse()?)
    }

    pub fn mine(&self, blocks: u32) -> Result<()> {
        // Zero is how a caller says the height is already there.
        if blocks > 0 {
            self.text(&["-generate", &blocks.to_string()])?;
        }
        Ok(())
    }

    /// Mines up to and including this height.
    pub fn mine_to(&self, height: u32) -> Result<()> {
        self.mine(height.saturating_sub(self.height()?))
    }

    /// Pays `sats` to a script and confirms it. Returns the transaction and its block's height.
    pub fn deposit(&self, script: &Script, sats: u64) -> Result<(Transaction, u32)> {
        let address = Address::from_script(script, Network::Regtest)?.to_string();
        let amount = Amount::from_sat(sats).to_string_in(Denomination::Bitcoin);
        let txid = self.text(&["sendtoaddress", &address, &amount])?;
        self.mine(1)?;
        let found = self.json(&["gettransaction", &txid])?;
        Ok((transaction(&found["hex"])?, number(&found["blockheight"])?))
    }

    /// Why the mempool would refuse a transaction, or its virtual size if it would not.
    pub fn check(&self, tx: &Transaction) -> Result<std::result::Result<u64, String>> {
        let txs = json!([serialize_hex(tx)]).to_string();
        let result = &self.json(&["testmempoolaccept", &txs])?[0];
        Ok(if result["allowed"] == true {
            Ok(result["vsize"].as_u64().ok_or("no vsize")?)
        } else {
            Err(string(&result["reject-reason"])?)
        })
    }

    pub fn broadcast(&self, tx: &Transaction) -> Result<()> {
        (self.text(&["sendrawtransaction", &serialize_hex(tx)])).map(drop)
    }

    /// Broadcasts a transaction and mines it into the next block. Returns that block's height.
    pub fn confirm(&self, tx: &Transaction) -> Result<u32> {
        self.broadcast(tx)?;
        self.mine(1)?;
        self.confirmed(tx)
    }

    /// Broadcasts a parent and the child that pays for it.
    pub fn submit(&self, parent: &Transaction, child: &Transaction) -> Result<()> {
        let txs = json!([serialize_hex(parent), serialize_hex(child)]).to_string();
        let result = self.json(&["submitpackage", &txs])?;
        if result["package_msg"] != "success" {
            return Err(format!("package refused: {result}").into());
        }
        Ok(())
    }

    /// Mines exactly these transactions, past the mempool's own rules. What is refused here breaks
    /// a consensus rule.
    pub fn mine_exactly(&self, txs: &[&Transaction]) -> Result<u32> {
        let address = self.text(&["getnewaddress"])?;
        let txs = json!(txs.iter().map(|tx| serialize_hex(*tx)).collect::<Vec<_>>());
        self.text(&["generateblock", &address, &txs.to_string()])?;
        self.height()
    }

    /// The height of the block that has this transaction.
    pub fn confirmed(&self, tx: &Transaction) -> Result<u32> {
        let (found, height) = (self.spender(tx.input[0].previous_output)?)
            .ok_or("the transaction did not confirm")?;
        if found != *tx {
            return Err("another transaction confirmed instead".into());
        }
        Ok(height)
    }

    /// Whether the mempool holds this transaction.
    pub fn holds(&self, txid: Txid) -> bool {
        self.text(&["getmempoolentry", &txid.to_string()]).is_ok()
    }

    /// What the child of a transaction in the mempool pays, if it has one.
    pub fn child_fee(&self, parent: Txid) -> Result<Option<u64>> {
        let Ok(entry) = self.json(&["getmempoolentry", &parent.to_string()]) else {
            return Ok(None);
        };
        let sats = |kind: &str| -> Result<u64> {
            let fee = entry["fees"][kind].as_f64().ok_or("no fee")?;
            Ok(Amount::from_btc(fee)?.to_sat())
        };
        let child = sats("descendant")? - sats("base")?;
        Ok((child > 0).then_some(child))
    }

    /// The confirmed transaction that spent an output, and its height.
    pub fn spender(&self, output: OutPoint) -> Result<Option<(Transaction, u32)>> {
        let outputs = json!([{ "txid": output.txid, "vout": output.vout }]).to_string();
        let options = json!({ "mempool_only": false, "return_spending_tx": true }).to_string();
        let found = &self.json(&["gettxspendingprevout", &outputs, &options])?[0];
        let Some(block) = found["blockhash"].as_str() else {
            return Ok(None);
        };
        let header = self.json(&["getblockheader", block])?;
        let tx = transaction(&found["spendingtx"])?;
        Ok(Some((tx, number(&header["height"])?)))
    }

    /// Size in vB and fee in sats of a confirmed transaction, both worked out by the node.
    pub fn measure(&self, txid: Txid, height: u32) -> Result<(u64, u64)> {
        let block = self.text(&["getblockhash", &height.to_string()])?;
        let found = self.json(&["getrawtransaction", &txid.to_string(), "2", &block])?;
        let fee = Amount::from_btc(found["fee"].as_f64().ok_or("no fee")?)?;
        Ok((found["vsize"].as_u64().ok_or("no vsize")?, fee.to_sat()))
    }
}

fn docker(arguments: &[&str]) -> Result<String> {
    let output = (Command::new("docker").args(arguments).output())
        .map_err(|error| format!("cannot run docker: {error}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().into())
}

fn string(value: &Value) -> Result<String> {
    Ok(value.as_str().ok_or("expected a string")?.into())
}

fn number(value: &Value) -> Result<u32> {
    Ok(value.as_u64().ok_or("expected a number")?.try_into()?)
}

fn transaction(hex: &Value) -> Result<Transaction> {
    Ok(deserialize_hex(hex.as_str().ok_or("expected hex")?)?)
}
