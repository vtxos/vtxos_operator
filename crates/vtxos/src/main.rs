//! `vtxos`: both sides of a channel from one command line, on regtest.
//!
//! The two sides keep separate files, `./data/wallet.json` and `./data/operator.json`, and this
//! program passes their messages across.

use std::env;
use std::path::Path;
use std::process::ExitCode;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::{Address, Network, Transaction};
use channel::{fixture, own_key, Channel, Operator, Report, Spend, Wallet};
use rand_core::{OsRng, RngCore};
use vtxos::node::Node;
use vtxos::scenarios::{home, thousands, REFUND_FEE_SATS};
use vtxos::{bench, scenarios, Result};

const USAGE: &str = "\
usage: vtxos <command>

  up                         start a regtest node for this folder
  address <blocks>           make the keys and print the deposit address
                             (<blocks>: how long after the deposit the user can leave alone)
  board <sats>               deposit, and confirm it
  pay <service> <sats> [id]  pay A, B or C; the same id is always the same payment
  status                     what both sides know
  settle [sequence]          the operator settles the latest state, or an older one
  renew <height>             the user agrees to a later exit block
  mine <blocks>              let time pass
  recover [fee]              the user leaves alone, without the operator's file
  down                       stop the node and forget its chain

  scenarios                  run every ending on its own chain and print the results
  bench                      measure settlement sizes and what stops a channel
  fixture                    print the example channel, as in fixtures/channel.json
";

const DATA: &str = "data";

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
        ["pay", service, sats] => pay(service, sats.parse()?, None),
        ["pay", service, sats, id] => pay(service, sats.parse()?, Some(id)),
        ["status"] => status(),
        ["settle"] => settle(None),
        ["settle", sequence] => settle(Some(sequence.parse()?)),
        ["renew", height] => renew(height.parse()?),
        ["mine", blocks] => mine(blocks.parse()?),
        ["recover"] => recover(REFUND_FEE_SATS),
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

/// Both sides, caught up with the chain.
fn both() -> Result<(Node, Wallet, Operator)> {
    let node = node()?;
    let wallet = wallet(&node)?;
    let mut operator = Operator::open(&Path::new(DATA).join("operator.json"))?;
    while let Some((tx, height)) = spend(&node, operator.channel())? {
        operator.confirm(&tx, height)?;
    }
    Ok((node, wallet, operator))
}

/// The user's side alone, caught up with the chain.
fn wallet(node: &Node) -> Result<Wallet> {
    let mut wallet = Wallet::open(&Path::new(DATA).join("wallet.json"))?;
    while let Some((tx, height)) = spend(node, wallet.channel())? {
        describe(&wallet.confirm(&tx, height)?);
    }
    Ok(wallet)
}

fn spend(node: &Node, channel: &Channel) -> Result<Option<(Transaction, u32)>> {
    match &channel.funding {
        Some(funding) => node.spender(funding.outpoint),
        None => Ok(None),
    }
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
        Spend::Refund => println!("block {height}: the user left alone ({txid})"),
        Spend::Unknown => println!("block {height}: settled a state not on file ({txid})"),
    }
    for (service, sats) in shortfall {
        let sats = thousands(*sats);
        println!("  service {service} holds receipts for {sats} sats it was not paid");
    }
}

fn up() -> Result<()> {
    if node().is_ok() {
        return Err("a node is already running for this folder".into());
    }
    if Path::new(DATA).exists() {
        return Err("./data belongs to a chain that is gone; remove it first: rm -r data".into());
    }
    let node = Node::lasting(&node_name()?)?;
    node.mine(101)?;
    println!("{} at block {}", node.version()?, node.height()?);
    Ok(())
}

fn address(delay: u16) -> Result<()> {
    node()?;
    let [mut wallet, mut operator] = [[0; 32]; 2];
    OsRng.fill_bytes(&mut wallet);
    OsRng.fill_bytes(&mut operator);
    let mut agreement = fixture::example_agreement();
    agreement.receipt_key = own_key(&operator).x_only_public_key().0;
    let (wallet, _) = channel::open(Path::new(DATA), [&wallet, &operator], delay, agreement)?;
    let script = wallet.channel().policy.script_pubkey();
    println!("{}", Address::from_script(&script, Network::Regtest)?);
    Ok(())
}

fn board(sats: u64) -> Result<()> {
    let (node, mut wallet, mut operator) = both()?;
    if wallet.channel().funding.is_some() {
        return Err("this channel already has its deposit".into());
    }
    let script = wallet.channel().policy.script_pubkey();
    let (deposit, height) = node.deposit(&script, sats)?;
    wallet.fund(&deposit, height)?;
    operator.fund(&deposit, height)?;
    let channel = wallet.channel();
    println!("deposit       {}", channel.funding()?.outpoint);
    println!("confirmed in  block {height}");
    println!("settle by     block {}", channel.expiry_height()?);
    println!("leave alone   from block {}", channel.exit_height()?);
    Ok(())
}

fn pay(service: &str, sats: u64, id: Option<&str>) -> Result<()> {
    let (node, mut wallet, mut operator) = both()?;
    // Numbered by receipts, so that running this again after a crash finishes the same payment.
    let next = format!("payment-{}", wallet.receipts().count() + 1);
    let (id, tip) = (id.unwrap_or(&next), node.height()?);
    let receipt = channel::pay(&mut wallet, &mut operator, id, service, sats, tip)?;
    println!("{}", serde_json::to_string_pretty(&receipt)?);
    Ok(())
}

fn status() -> Result<()> {
    let (node, wallet, operator) = both()?;
    let (channel, tip) = (wallet.channel(), node.height()?);
    println!("node          {} at block {tip}", node.version()?);
    for report in operator.reports() {
        describe(report);
    }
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
    for (service, sats) in &state.paid {
        println!("  service {service}   {} sats", thousands(*sats));
    }
    if state.sequence > 0 {
        let tx = channel.settlement(&state, expiry)?;
        let change = tx.output.last().map_or(0, |o| o.value.to_sat());
        let (fee, vsize) = (channel.agreement.fee_sats, channel.signed_vsize(&tx));
        println!("  change      {} sats", thousands(change));
        println!("  fee         {} sats for {vsize} vB", thousands(fee));
    }
    if let Some(pending) = wallet.pending() {
        println!("no receipt    {}", pending.request.id);
    }
    if operator.closing() {
        println!("closing       no more payments");
    }
    Ok(())
}

fn settle(sequence: Option<u64>) -> Result<()> {
    let (node, wallet, mut operator) = both()?;
    let settlement = operator.close(sequence)?;
    confirm(&node, (wallet, operator), &settlement)
}

fn renew(height: u32) -> Result<()> {
    let (node, mut wallet, mut operator) = both()?;
    let settlement = channel::renew(&mut wallet, &mut operator, height, node.height()?)?;
    confirm(&node, (wallet, operator), &settlement)
}

fn confirm(node: &Node, sides: (Wallet, Operator), tx: &Transaction) -> Result<()> {
    let (mut wallet, mut operator) = sides;
    let height = node.confirm(tx)?;
    wallet.confirm(tx, height)?;
    describe(&operator.confirm(tx, height)?);
    let (vsize, fee) = node.measure(tx, height)?;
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
    let exit = wallet.refund(home(&wallet), fee_sats)?;
    let (first, next) = (wallet.channel().exit_height()?, node.height()? + 1);
    if next < first {
        let wait = first - next;
        return Err(format!("too early: the next block is {next} and the first one that can hold this exit is {first}. Run `vtxos mine {wait}` first").into());
    }
    let height = node.confirm(&exit)?;
    describe(&wallet.confirm(&exit, height)?);
    let (sats, home) = (exit.output[0].value.to_sat(), &exit.output[0].script_pubkey);
    let home = Address::from_script(home, Network::Regtest)?;
    println!("  recovered {} sats to {home}", thousands(sats));
    Ok(())
}
