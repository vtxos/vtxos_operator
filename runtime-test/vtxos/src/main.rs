//! `vtxos`: a user's wallet on regtest, from the command line. The operator it talks to runs in an
//! enclave.
//!
//! Everything is in `./data`: `wallet.json`, which is all the user needs to leave alone;
//! `login.json`, which signs in to the enclave; and `enclave.json`, which says which one that is.

use std::path::Path;
use std::process::ExitCode;
use std::{env, fs};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, Network, Script};
use channel::{fixture, own_key, Report, Saved, Spend, Status, Wallet};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use vtxos::enclave::{Remote, WalletRecord, TARGET};
use vtxos::node::{reachable_address, Node, URL};
use vtxos::scenarios::{home, thousands, EXIT_FEE_SATS};
use vtxos::{bench, scenarios, Result};

const USAGE: &str = "\
usage: vtxos <command>

  up                         start a regtest node for this folder
  address <blocks>           register with the enclave and print the deposit address
                             (<blocks>: how long after the deposit the user can leave alone)
  board <sats>               deposit, and confirm it
  pay <address> <sats> [id]  pay any address; the same id is always the same payment
  status                     what the wallet knows, and whether the operator agrees
  settle                     ask the operator to settle now
  renew <height>             agree to a later exit block
  mine <blocks>              let time pass
  recover [fee]              leave alone, without the operator
  down                       stop the node and forget its chain

  scenarios                  run every ending on its own chain and print the results
  bench                      measure settlement sizes and what stops a channel
  fixture                    print the example channel, as in fixtures/channel.json
";

const DATA: &str = "data";
const WALLET: &str = "data/wallet.json";
const LOGIN: &str = "data/login.json";

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(arguments: &[&str]) -> Result<()> {
    match *arguments {
        ["up"] => up(),
        ["address", blocks] => address(blocks.parse()?),
        ["board", sats] => board(sats.parse()?),
        ["pay", address, sats] => pay(address, sats.parse()?, None),
        ["pay", address, sats, id] => pay(address, sats.parse()?, Some(id)),
        ["status"] => status(),
        ["settle"] => settle(),
        ["renew", height] => renew(height.parse()?),
        ["mine", blocks] => mine(blocks.parse()?),
        ["recover"] => recover(EXIT_FEE_SATS),
        ["recover", fee] => recover(fee.parse()?),
        ["down"] => node()?.stop(),
        ["scenarios"] => print(&scenarios::table()?),
        ["bench"] => print(&bench::table()?),
        ["fixture"] => print(&(serde_json::to_string_pretty(&fixture::json()?)? + "\n")),
        _ => Err(USAGE.into()),
    }
}

fn print(text: &str) -> Result<()> {
    print!("{text}");
    Ok(())
}

/// One node per folder.
fn node_name() -> Result<String> {
    let folder = env::current_dir()?;
    let hash = sha256::Hash::hash(folder.as_os_str().as_encoded_bytes());
    Ok(format!("vtxos-{}", &hash.to_string()[..12]))
}

fn node() -> Result<Node> {
    Node::attach(&node_name()?)
}

/// What signs in to the enclave. A phone's passkey gives a wallet this secret when it is unlocked.
#[derive(Clone, Serialize, Deserialize)]
struct Login {
    passkey: [u8; 32],
    record: WalletRecord,
}

fn operator() -> Result<Remote> {
    let login: Saved<Login> = Saved::open(Path::new(LOGIN))?;
    Remote::new(&target()?, &login.passkey, login.record.clone())
}

fn target() -> Result<vtxos::enclave::Target> {
    let target = fs::read(TARGET).map_err(|error| format!("{TARGET}: {error}"))?;
    Ok(serde_json::from_slice(&target)?)
}

/// The wallet, caught up with the chain.
fn wallet(node: &Node) -> Result<Wallet> {
    let mut wallet = Wallet::open(Path::new(WALLET))?;
    catch_up(node, &mut wallet)?;
    Ok(wallet)
}

fn catch_up(node: &Node, wallet: &mut Wallet) -> Result<()> {
    while let Ok(funding) = wallet.channel().funding() {
        let Some((spend, height)) = node.spender(funding.outpoint)? else {
            break;
        };
        wallet.record_spend(&spend, height)?;
    }
    Ok(())
}

fn describe(report: &Report) {
    let Report {
        txid,
        height,
        latest,
        shortfall,
        ..
    } = report;
    match report.spend {
        Spend::Settled(n) if n < *latest => {
            println!(
                "block {height}: settled S{n}, which is STALE: S{latest} was accepted ({txid})"
            )
        }
        Spend::Settled(n) => println!("block {height}: settled S{n} ({txid})"),
        Spend::Exit => println!("block {height}: the user left alone ({txid})"),
        Spend::Unknown => println!("block {height}: settled a state not on file ({txid})"),
    }
    for (script, sats) in shortfall {
        let (address, sats) = (address_of(script), thousands(*sats));
        println!("  {address} has receipts for {sats} sats it was not paid");
    }
}

/// How people write a script down.
fn address_of(script: &Script) -> String {
    let address = Address::from_script(script, Network::Regtest);
    address.map_or_else(|_| script.to_hex_string(), |address| address.to_string())
}

fn up() -> Result<()> {
    if node().is_ok() {
        return Err("a node is already running for this folder".into());
    }
    if Path::new(DATA).exists() {
        return Err("./data belongs to a chain that is gone; remove it first: rm -r data".into());
    }
    let address = reachable_address()?;
    let node = Node::lasting(&node_name()?, &address)?;
    node.mine(101)?;
    fs::create_dir(DATA)?;
    fs::write(URL, format!("http://{address}/"))?;
    println!("{} at block {}", node.version()?, node.height()?);
    Ok(())
}

fn address(delay: u16) -> Result<()> {
    node()?;
    if Path::new(WALLET).exists() {
        return Err(format!("{WALLET} already exists").into());
    }
    let [mut passkey, mut seed] = [[0; 32]; 2];
    OsRng.fill_bytes(&mut passkey);
    OsRng.fill_bytes(&mut seed);
    let (target, user_key) = (target()?, own_key(&seed));
    let mut operator = Remote::register(&target, &passkey)?;
    let record = operator.record().clone();
    Saved::create(Path::new(LOGIN), Login { passkey, record })?;

    let offered = operator
        .open(user_key.x_only_public_key().0, delay)?
        .channel;
    // What to accept is up to the wallet. This one knows one set of terms.
    let agreement = fixture::example_agreement();
    if offered.agreement != agreement {
        return Err("the operator offers other terms than this wallet knows".into());
    }
    let joint_key = operator.joint_key()?;
    let wallet = Wallet::create(Path::new(WALLET), user_key, joint_key, delay, agreement)?;
    if offered != *wallet.channel() {
        return Err("the operator opened another channel than this wallet".into());
    }
    let script = wallet.channel().policy.script_pubkey();
    println!("{}", address_of(&script));
    Ok(())
}

fn board(sats: u64) -> Result<()> {
    let node = node()?;
    let (mut wallet, mut operator) = (wallet(&node)?, operator()?);
    if let Ok(funding) = wallet.channel().funding() {
        // The last try may have ended before the operator heard of it.
        operator.record_funding(funding.outpoint)?;
        return Err("this channel already has its deposit".into());
    }
    let script = wallet.channel().policy.script_pubkey();
    let (deposit, height) = node.deposit(&script, sats)?;
    wallet.record_funding(&deposit, height)?;
    let channel = wallet.channel();
    if operator
        .record_funding(channel.funding()?.outpoint)?
        .channel
        != *channel
    {
        return Err("the operator does not see the same deposit".into());
    }
    println!("deposit       {}", channel.funding()?.outpoint);
    println!("confirmed in  block {height}");
    println!("settle by     block {}", channel.expiry_height()?);
    println!("leave alone   from block {}", channel.exit_height()?);
    Ok(())
}

fn pay(address: &str, sats: u64, id: Option<&str>) -> Result<()> {
    let pay_to = (address.parse::<Address<_>>())
        .and_then(|address| address.require_network(Network::Regtest))
        .map_err(|_| format!("{address} is not a regtest address"))?
        .script_pubkey();
    let node = node()?;
    let (mut wallet, mut operator) = (wallet(&node)?, operator()?);
    // Numbered by receipts, so that running this again after a crash finishes the same payment.
    let next = format!("payment-{}", wallet.receipts().count() + 1);
    let (id, tip) = (id.unwrap_or(&next), node.height()?);
    let receipt = (operator.payments()?).pay(&mut wallet, id, &pay_to, sats, tip)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

fn status() -> Result<()> {
    let node = node()?;
    let (wallet, tip) = (wallet(&node)?, node.height()?);
    println!("node          {} at block {tip}", node.version()?);
    for report in wallet.reports() {
        describe(report);
    }
    describe_channel(&wallet, tip)?;
    match operator().and_then(|mut operator| operator.status()) {
        Err(error) => println!("operator      no answer: {error}"),
        Ok(Status {
            closing: Some(txid),
            ..
        }) => println!("operator      no more payments: settling with {txid}"),
        Ok(theirs) if (&theirs.channel, &theirs.state) != (wallet.channel(), &wallet.state()) => {
            println!(
                "operator      DISAGREES: {}",
                serde_json::to_string(&theirs)?
            )
        }
        Ok(_) => println!("operator      agrees"),
    }
    Ok(())
}

fn describe_channel(wallet: &Wallet, tip: u32) -> Result<()> {
    let channel = wallet.channel();
    let Ok(funding) = channel.funding() else {
        println!("channel       empty");
        return Ok(());
    };
    let (state, expiry) = (wallet.state(), channel.expiry_height()?);
    println!("channel       {}", funding.outpoint);
    println!("value         {} sats", thousands(funding.value_sats));
    println!(
        "settle by     block {expiry}, {} left",
        expiry.saturating_sub(tip)
    );
    println!("leave alone   from block {}", channel.exit_height()?);
    println!("state         S{}", state.sequence);
    for (script, sats) in &state.paid {
        println!("  {}   {} sats", address_of(script), thousands(*sats));
    }
    if state.sequence > 0 {
        let tx = channel.settlement(&state, expiry)?;
        let change = tx.output.last().map_or(0, |o| o.value.to_sat());
        let (fee, vsize) = (channel.agreement.fee_sats, channel.signed_vsize(&tx));
        println!("  change      {} sats", thousands(change));
        println!("  fee         {} sats for {vsize} vB", thousands(fee));
    }
    if let Some(pending) = wallet.pending() {
        println!("no receipt    {}", pending.id);
    }
    Ok(())
}

fn settle() -> Result<()> {
    let node = node()?;
    let mut wallet = wallet(&node)?;
    let closing = operator()?.close()?;
    confirm(&node, &mut wallet, &closing)
}

fn renew(height: u32) -> Result<()> {
    let node = node()?;
    let mut wallet = wallet(&node)?;
    let closing = operator()?.renew(&mut wallet, height, node.height()?)?;
    confirm(&node, &mut wallet, &closing)
}

/// Mines what the operator has just broadcast.
fn confirm(node: &Node, wallet: &mut Wallet, closing: &Status) -> Result<()> {
    if !closing.closing.is_some_and(|txid| node.holds(txid)) {
        return Err("the operator has not broadcast anything yet; it keeps trying".into());
    }
    node.mine(1)?;
    catch_up(node, wallet)?;
    let report = wallet.reports().last().ok_or("nothing was settled")?;
    describe(report);
    let (vsize, fee) = node.measure(report.txid, report.height)?;
    println!("  {vsize} vB, {} sats fee", thousands(fee));
    if let Ok(funding) = wallet.channel().funding() {
        let (sats, exit) = (funding.value_sats, wallet.channel().exit_height()?);
        println!("  change: {} sats in {}", thousands(sats), funding.outpoint);
        println!("  the user can leave alone from block {exit}");
    }
    Ok(())
}

fn mine(blocks: u32) -> Result<()> {
    let node = node()?;
    node.mine(blocks)?;
    println!("block {}", node.height()?);
    Ok(())
}

fn recover(fee_sats: u64) -> Result<()> {
    let node = node()?;
    let mut wallet = wallet(&node)?;
    let exit = wallet.exit(home(&wallet), fee_sats)?;
    let (first, next) = (wallet.channel().exit_height()?, node.height()? + 1);
    if next < first {
        let wait = first - next;
        return Err(format!("too early: the next block is {next} and the first one that can hold this exit is {first}. Run `vtxos mine {wait}` first").into());
    }
    let height = node.confirm(&exit)?;
    describe(&wallet.record_spend(&exit, height)?);
    let (sats, home) = (exit.output[0].value.to_sat(), &exit.output[0].script_pubkey);
    let home = Address::from_script(home, Network::Regtest)?;
    println!("  recovered {} sats to {home}", thousands(sats));
    Ok(())
}
