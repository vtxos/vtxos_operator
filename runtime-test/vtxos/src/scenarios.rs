//! The ways a channel can end, each on a chain of its own.

use std::collections::BTreeMap;
use std::fmt::Write;

use bitcoin::secp256k1::SECP256K1;
use bitcoin::{ScriptBuf, Transaction};
use channel::fixture::{self, service_script, TempDir, DELAY, DEPOSIT_SATS, FEE_SATS, PAYMENTS};
use channel::{Agreement, ChannelManager, Receipt, Report, Spend, Wallet, ANCHOR_SATS};

use crate::node::Node;
use crate::Result;

/// What the user pays the miners to leave alone.
pub const EXIT_FEE_SATS: u64 = 500;
/// H, when the deposit confirms in block 102.
const H: u32 = 130;

/// One user, the operator's channel manager for them, and one node. There is no enclave here:
/// these runs are about the chain, and about what either side makes of it.
pub struct World {
    pub node: Node,
    pub wallet: Wallet,
    pub manager: ChannelManager,
    /// The manager after each payment. The settlement guest keeps only the last one.
    pub older: Vec<ChannelManager>,
    dir: TempDir,
}

/// How a run ended for the user and for the services.
#[derive(Debug, PartialEq)]
pub struct Outcome {
    /// What spent the deposit.
    pub confirmed: String,
    /// The first block that could hold the user's exit, which is where the run put it.
    pub exit_height: u32,
    pub recovered_sats: u64,
    pub shortfall: BTreeMap<ScriptBuf, u64>,
}

pub type Scenario = (&'static str, fn() -> Result<Outcome>);

pub const ALL: [Scenario; 8] = [
    ("Normal close", normal_close),
    ("Operator disappears", operator_disappears),
    ("Late close", late_close),
    ("Stale close", stale_close),
    ("Competing spends, exit first", exit_first),
    ("Competing spends, settlement first", settlement_first),
    ("Renewal to block 160", renewal),
    ("Deposit 1,440 blocks late", late_deposit),
];

/// Runs every scenario and writes the results as a table.
pub fn table() -> Result<String> {
    let outcomes = crate::in_parallel(&ALL, |(_, run)| run())?;
    let mut table = String::from(
        "| Scenario | What spent the deposit | Earliest recovery block | User recovers | Service shortfall |\n\
         |---|---|---:|---:|---|\n",
    );
    for ((name, _), outcome) in ALL.iter().zip(outcomes) {
        let short = |service| {
            let sats = outcome.shortfall.get(&service_script(service))?;
            Some(format!("{service} {}", thousands(*sats)))
        };
        let short: Vec<_> = ["A", "B", "C"].into_iter().filter_map(short).collect();
        writeln!(
            table,
            "| {name} | {} | {} | {} | {} |",
            outcome.confirmed,
            outcome.exit_height,
            thousands(outcome.recovered_sats),
            if short.is_empty() {
                "none".into()
            } else {
                short.join(", ")
            },
        )?;
    }
    Ok(table)
}

/// `12,345`
pub fn thousands(number: u64) -> String {
    let digits = number.to_string();
    let groups = digits.as_bytes().rchunks(3).rev();
    let groups: Vec<_> = groups.map(String::from_utf8_lossy).collect();
    groups.join(",")
}

/// The user's own address: a plain output of the exit key A.
pub fn home(wallet: &Wallet) -> ScriptBuf {
    ScriptBuf::new_p2tr(SECP256K1, wallet.channel().policy.user_key, None)
}

fn expect(holds: bool, what: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(format!("expected that {what}").into())
    }
}

impl World {
    /// The example channel, its deposit in block 102.
    pub fn new() -> Result<Self> {
        Self::with(fixture::example_agreement(), 0, &[])
    }

    /// Makes the address at height 101, then deposits `late` blocks after the earliest block.
    pub fn with(agreement: Agreement, late: u32, node_options: &[&str]) -> Result<Self> {
        let node = Node::throwaway(node_options)?;
        // The first coinbase becomes spendable in block 102.
        node.mine(101)?;
        let dir = TempDir::new()?;
        let (mut wallet, mut manager) = fixture::open(&dir, DELAY, agreement)?;
        node.mine(late)?;
        let script = wallet.channel().policy.script_pubkey();
        let (deposit, height) = node.deposit(&script, DEPOSIT_SATS)?;
        fixture::record_funding(&mut wallet, &mut manager, &deposit, height)?;
        Ok(Self {
            node,
            wallet,
            manager,
            older: vec![],
            dir,
        })
    }

    pub fn pay(&mut self, id: &str, service: &str, sats: u64) -> Result<Receipt> {
        let tip = self.node.height()?;
        let (wallet, manager) = (&mut self.wallet, &mut self.manager);
        let receipt = fixture::pay(wallet, manager, id, service, sats, tip)?;
        self.older.push(self.manager.clone());
        Ok(receipt)
    }

    /// S1 to S4.
    pub fn paid() -> Result<Self> {
        let mut world = Self::new()?;
        for (n, (service, sats)) in (1..).zip(PAYMENTS) {
            world.pay(&format!("payment-{n}"), service, sats)?;
        }
        Ok(world)
    }

    /// Tells both sides what confirmed. Each works out on its own what it means.
    pub fn reconcile(&mut self, spend: &Transaction, height: u32) -> Result<Report> {
        let report = self.manager.record_spend(spend, height)?;
        expect(
            self.wallet.record_spend(spend, height)? == report,
            "both sides agree on what confirmed",
        )?;
        expect(
            self.wallet.channel() == self.manager.channel(),
            "both sides carry on with the same channel",
        )?;
        Ok(report)
    }

    /// The operator settles the latest state.
    pub fn settle(&mut self) -> Result<(Transaction, Report)> {
        let settlement = self.manager.close()?;
        let report = self.confirm(&settlement)?;
        Ok((settlement, report))
    }

    /// Mines a spend of the channel, and tells both sides.
    fn confirm(&mut self, spend: &Transaction) -> Result<Report> {
        let height = self.node.confirm(spend)?;
        self.reconcile(spend, height)
    }

    /// The user leaves alone: there is no operator, and the wallet starts again from its file.
    /// Shows that the block before the first eligible one refuses the exit, and that the first
    /// eligible one takes it.
    pub fn leave(self) -> Result<(u32, u64, Report)> {
        let Self {
            node, wallet, dir, ..
        } = self;
        drop(wallet);
        let mut wallet = Wallet::open(&dir.join("wallet.json"))?;
        let exit_height = wallet.channel().exit_height()?;
        let exit = wallet.exit(home(&wallet), EXIT_FEE_SATS)?;
        node.mine_to(exit_height - 2)?;
        if node.height()? == exit_height - 2 {
            let reason = node.check(&exit)?;
            let early = ["non-final", "non-BIP68-final"].map(|reason| Err(reason.into()));
            expect(early.contains(&reason), "the mempool refuses an early exit")?;
            let mined = node.mine_exactly(&[&exit]).err();
            let mined = mined.map_or(String::new(), |error| error.to_string());
            expect(
                mined.contains("bad-txns-nonfinal"),
                "an early exit is invalid in a block",
            )?;
            node.mine(1)?;
        }
        let height = node.confirm(&exit)?;
        expect(height == exit_height, "the exit confirms on time")?;
        let report = wallet.record_spend(&exit, height)?;
        Ok((height, exit.output[0].value.to_sat(), report))
    }

    /// Leaves with the change of whatever settled the channel.
    fn leave_after(self, settled: &Report) -> Result<Outcome> {
        let Spend::Settled(sequence) = settled.spend else {
            return Err("expected a settlement".into());
        };
        let (exit_height, recovered_sats, _) = self.leave()?;
        Ok(Outcome {
            confirmed: format!("S{sequence} in block {}", settled.height),
            exit_height,
            recovered_sats,
            shortfall: settled.shortfall.clone(),
        })
    }

    /// Leaves with the whole deposit.
    fn leave_from_boarding(self) -> Result<Outcome> {
        let (exit_height, recovered_sats, report) = self.leave()?;
        expect(report.spend == Spend::Exit, "the user left alone")?;
        Ok(Outcome {
            confirmed: format!("exit in block {exit_height}"),
            exit_height,
            recovered_sats,
            shortfall: report.shortfall,
        })
    }
}

/// S4 confirms. Every output is checked against the chain, and the change becomes a channel.
fn normal_close() -> Result<Outcome> {
    let mut world = World::paid()?;
    let boarding = world.wallet.channel().clone();
    let (settlement, report) = world.settle()?;
    let confirmed = world.node.spender(boarding.funding()?.outpoint)?;
    let (on_chain, _) = confirmed.ok_or("nothing spent the deposit")?;
    expect(on_chain == settlement, "S4 is what confirmed")?;

    let mut left: BTreeMap<_, _> = (on_chain.output.iter())
        .map(|output| (output.script_pubkey.clone(), output.value.to_sat()))
        .collect();
    expect(
        left.len() == on_chain.output.len(),
        "every script appears once",
    )?;
    let anchor = left.remove(&ScriptBuf::new_p2a());
    expect(anchor == Some(ANCHOR_SATS), "there is an anchor")?;
    for (service, sats) in [("A", 25_000), ("B", 10_000), ("C", 10_000)] {
        let paid = left.remove(&service_script(service)) == Some(sats);
        expect(paid, &format!("{service} is paid {sats}"))?;
    }
    let channel = world.wallet.channel().clone();
    let change = left.remove(&channel.policy.script_pubkey());
    expect(
        change == Some(53_760) && left.is_empty(),
        "the rest is change",
    )?;
    expect(
        world.node.measure(report.txid, report.height)?.1 == FEE_SATS,
        "the fee is the agreed one",
    )?;
    expect(
        channel.funding()?.outpoint.txid == on_chain.compute_txid(),
        "the change is tracked under its new outpoint",
    )?;
    expect(channel.expiry_height()? == H, "H has not moved")?;
    world.leave_after(&report)
}

/// Nothing settles. The user gets the deposit back, and the services hold unpaid receipts.
fn operator_disappears() -> Result<Outcome> {
    World::paid()?.leave_from_boarding()
}

/// S4 confirms in block H, the last one in which the user cannot contest it.
fn late_close() -> Result<Outcome> {
    let mut world = World::paid()?;
    world.node.mine_to(H - 1)?;
    let (_, report) = world.settle()?;
    world.leave_after(&report)
}

/// The operator settles S1 although S4 was accepted. Bitcoin does not mind.
fn stale_close() -> Result<Outcome> {
    let mut world = World::paid()?;
    let s1 = world.older[0].close()?;
    let report = world.confirm(&s1)?;
    expect(report.latest == 4, "the report names the newer state")?;
    world.leave_after(&report)
}

/// Mines up to H with S4 and the exit both unspent, and shows that each is valid by itself.
fn both_valid() -> Result<(World, Transaction, Transaction)> {
    let mut world = World::paid()?;
    world.node.mine_to(H)?;
    let settlement = world.manager.close()?;
    let exit = world.wallet.exit(home(&world.wallet), EXIT_FEE_SATS)?;
    for tx in [&settlement, &exit] {
        expect(
            world.node.check(tx)?.is_ok(),
            "either spend is valid in the next block",
        )?;
    }
    Ok((world, settlement, exit))
}

/// Shows that a transaction has lost the output it wanted to spend.
fn too_late(node: &Node, tx: &Transaction) -> Result<()> {
    let refused = node.check(tx)? == Err("missing-inputs".into());
    expect(refused, "the mempool refuses the second spend")?;
    let mined = node.mine_exactly(&[tx]).err();
    let mined = mined.map_or(String::new(), |error| error.to_string());
    expect(
        mined.contains("bad-txns-inputs-missingorspent"),
        "the second spend is invalid in a block",
    )
}

fn exit_first() -> Result<Outcome> {
    let (mut world, settlement, exit) = both_valid()?;
    let height = world.node.mine_exactly(&[&exit])?;
    too_late(&world.node, &settlement)?;
    let report = world.reconcile(&exit, height)?;
    expect(report.spend == Spend::Exit, "the user left alone")?;
    Ok(Outcome {
        confirmed: format!("exit in block {height}"),
        exit_height: height,
        recovered_sats: exit.output[0].value.to_sat(),
        shortfall: report.shortfall,
    })
}

/// The settlement wins, and the user leaves with its change in the same block.
fn settlement_first() -> Result<Outcome> {
    let (mut world, settlement, exit) = both_valid()?;
    let report = world.reconcile(&settlement, H + 1)?;
    let exit_height = world.wallet.channel().exit_height()?;
    let from_change = world.wallet.exit(home(&world.wallet), EXIT_FEE_SATS)?;
    let height = world.node.mine_exactly(&[&settlement, &from_change])?;
    expect(
        height == exit_height,
        "both confirm in the first exit block",
    )?;
    too_late(&world.node, &exit)?;
    Ok(Outcome {
        confirmed: format!("S4 in block {height}"),
        exit_height,
        recovered_sats: from_change.output[0].value.to_sat(),
        shortfall: report.shortfall,
    })
}

/// The user agrees to a later exit, which then holds: block 131 no longer takes one.
fn renewal() -> Result<Outcome> {
    let mut world = World::paid()?;
    let tip = world.node.height()?;
    let settlement = fixture::renew(&mut world.wallet, &mut world.manager, 160, tip)?;
    let report = world.confirm(&settlement)?;
    world.node.mine_to(H)?;
    let exit = world.wallet.exit(home(&world.wallet), EXIT_FEE_SATS)?;
    let refused = world.node.check(&exit)? == Err("non-final".into());
    expect(refused, "the old exit block is gone")?;
    world.leave_after(&report)
}

/// About ten days pass between making the address and the deposit. The channel still lasts D
/// blocks.
fn late_deposit() -> Result<Outcome> {
    let world = World::with(fixture::example_agreement(), 1_440, &[])?;
    expect(
        world.wallet.channel().funding()?.height == 1_542,
        "the deposit is late",
    )?;
    world.leave_from_boarding()
}
