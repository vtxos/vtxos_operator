//! The offchain and settlement guests in the real runtime, with a wallet that signs in to them and
//! a Bitcoin node they reach over HTTP. Run it with `scripts/test-enclave.sh`.

use std::io::{copy, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, XOnlyPublicKey};
use bitcoin::{OutPoint, Transaction, Txid};
use channel::bump;
use channel::fixture::{
    amounts, example_agreement, fee_key, TempDir, DELAY, DEPOSIT_SATS, PAYMENTS,
};
use channel::{own_key, Answer, Receipt, Request, Spend, Status, Wallet};
use dev_enclave::target;
use enclave_runtime::store::backend::memory::MemoryBackend;
use enclave_runtime::store::error::StoreError;
use enclave_runtime::testing::Enclave;
use serde_json::{json, Value};
use tokio::runtime::Runtime;
use vtxos::enclave::{Remote, Target};
use vtxos::node::{reachable_address, Node, HOST};
use vtxos::scenarios::home;
use vtxos_client::Error;

/// The last block in which a refund cannot contest a settlement, when the deposit is in block 102.
const H: u32 = 130;
/// From here on a settlement has only just enough time.
const LAST_CALL: u32 = H - 6;

const INVALID_ARGUMENT: u32 = 3;
const FAILED_PRECONDITION: u32 = 9;
const UNAVAILABLE: u32 = 14;

/// What stands between the enclave and the node: it passes everything on, except that it can be
/// told to lose the transactions that are to be broadcast.
#[derive(Default)]
struct Line {
    loses_broadcasts: AtomicBool,
    /// Only a tick asks for the height, and only when there is a channel to look at.
    ticks: AtomicUsize,
}

impl Line {
    /// Returns the address to reach the node at.
    fn to(self: &Arc<Self>, node: String) -> String {
        let listener = TcpListener::bind((HOST, 0)).unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let line = self.clone();
        std::thread::spawn(move || {
            for enclave in listener.incoming().map_while(Result::ok) {
                let (line, node) = (line.clone(), TcpStream::connect(&node));
                if let Ok(node) = node {
                    std::thread::spawn(move || line.carry(enclave, node));
                }
            }
        });
        address
    }

    fn carry(&self, mut enclave: TcpStream, mut node: TcpStream) {
        let (mut answers, mut to) = (node.try_clone().unwrap(), enclave.try_clone().unwrap());
        std::thread::spawn(move || {
            let _ = copy(&mut answers, &mut to);
            let _ = to.shutdown(Shutdown::Both);
        });
        let (mut said, mut chunk) = (Vec::<u8>::new(), [0; 16_384]);
        while let Ok(n @ 1..) = enclave.read(&mut chunk) {
            said.extend(&chunk[..n]);
            let asks = |method: &[u8]| said.windows(method.len()).any(|w| w == method);
            let broadcasts = asks(b"sendrawtransaction") || asks(b"submitpackage");
            if broadcasts && self.loses_broadcasts.load(SeqCst) {
                break;
            }
            if asks(b"getblockcount") {
                self.ticks.fetch_add(1, SeqCst);
                said.clear();
            }
            if node.write_all(&chunk[..n]).is_err() {
                break;
            }
        }
        let _ = node.shutdown(Shutdown::Both);
    }
}

/// A chain, a bucket, and the enclaves that come and go.
struct World {
    node: Node,
    line: Arc<Line>,
    node_url: String,
    bucket: MemoryBackend,
    runtime: Runtime,
}

impl World {
    fn new() -> Self {
        Self::with(&[])
    }

    fn with(node_options: &[&str]) -> Self {
        let address = reachable_address().unwrap();
        let node = Node::throwaway_at(Some(&address), node_options).unwrap();
        node.mine(101).unwrap();
        let line = Arc::new(Line::default());
        Self {
            node,
            node_url: format!("http://{}/", line.to(address)),
            line,
            bucket: MemoryBackend::new(),
            runtime: Runtime::new().unwrap(),
        }
    }

    fn enclave(&self, release: &str) -> Enclave {
        let (node, tick) = (&self.node_url, Duration::from_millis(100));
        let enclave = dev_enclave::start(node, &self.bucket, release, tick);
        self.runtime.block_on(enclave).unwrap()
    }

    fn stop(&self, enclave: Enclave) {
        self.runtime.block_on(enclave.stop());
    }

    /// Waits until the mempool holds a transaction.
    fn holds(&self, txid: Txid) {
        wait_until("it is broadcast", || self.node.holds(txid));
    }

    /// Lets the settlement guest look at what is due a few times.
    fn let_it_tick(&self) {
        let enough = self.line.ticks.load(SeqCst) + 3;
        wait_until("it has ticked", || self.line.ticks.load(SeqCst) >= enough);
    }

    /// Gives the settlement guest a coin to raise fees with.
    fn fee_coin(&self) {
        let script = bump::script(&fee_key());
        self.node.deposit(&script, 20_000).unwrap();
    }

    /// Waits for a child that pays this much for a settlement.
    fn raised_to(&self, settlement: Txid, sats: u64) {
        wait_until(&format!("a child pays {sats}"), || {
            self.node.child_fee(settlement).unwrap() == Some(sats)
        });
    }

    fn spender(&self, wallet: &Wallet) -> Option<(Transaction, u32)> {
        let deposit = wallet.channel().funding().unwrap().outpoint;
        self.node.spender(deposit).unwrap()
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let started = Instant::now();
    while !done() {
        let waited = started.elapsed();
        assert!(waited < Duration::from_secs(20), "waiting until {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The transaction that settles what this wallet knows of.
fn settlement(wallet: &Wallet) -> Txid {
    let (channel, state) = (wallet.channel(), wallet.state());
    let h = channel.expiry_height().unwrap();
    channel.settlement(&state, h).unwrap().compute_txid()
}

/// One user: a passkey, a wallet file, and a connection to whichever enclave is running.
struct User {
    passkey: [u8; 32],
    wallet: Wallet,
    remote: Remote,
    _dir: TempDir,
}

impl User {
    /// Registers and opens a channel. There is nothing in it yet.
    fn new(enclave: &Enclave, name: &str) -> Self {
        let passkey = sha256::Hash::hash(name.as_bytes()).to_byte_array();
        let mut remote = Remote::register(&target(enclave), &passkey).unwrap();
        let (user_key, dir) = (own_key(&passkey), TempDir::new().unwrap());
        let status = remote.open(public(&user_key), DELAY).unwrap();
        let (path, joint_key) = (dir.join("wallet.json"), remote.joint_key().unwrap());
        let wallet = Wallet::create(&path, user_key, joint_key, DELAY, example_agreement());
        let wallet = wallet.unwrap();
        assert_eq!(status.channel, *wallet.channel());
        Self {
            passkey,
            wallet,
            remote,
            _dir: dir,
        }
    }

    /// The same, with a deposit in the next block.
    fn boarded(world: &World, enclave: &Enclave, name: &str) -> Self {
        let mut user = Self::new(enclave, name);
        let script = user.wallet.channel().policy.script_pubkey();
        let (deposit, height) = world.node.deposit(&script, DEPOSIT_SATS).unwrap();
        user.wallet.fund(&deposit, height).unwrap();
        let status = user.remote.fund(user.deposit()).unwrap();
        assert_eq!(status.channel, *user.wallet.channel());
        user
    }

    /// The same wallet at another enclave.
    fn at(mut self, enclave: &Enclave) -> Self {
        let remote = Remote::register(&target(enclave), &self.passkey).unwrap();
        assert_eq!(
            remote.joint_key().unwrap(),
            self.remote.joint_key().unwrap()
        );
        self.remote = remote;
        self
    }

    fn deposit(&self) -> OutPoint {
        self.wallet.channel().funding().unwrap().outpoint
    }

    fn pay(&mut self, id: &str, service: &str, sats: u64, tip: u32) -> vtxos::Result<Receipt> {
        let call = self.remote.payments()?;
        call.pay(&mut self.wallet, id, service, sats, tip)
    }

    /// S1 to S4, in one call.
    fn pay_all(&mut self, tip: u32) {
        let call = self.remote.payments().unwrap();
        for (n, (service, sats)) in (1..).zip(PAYMENTS) {
            let id = format!("payment-{n}");
            call.pay(&mut self.wallet, &id, service, sats, tip).unwrap();
        }
    }

    /// What the operator answers to a payment request that this wallet would not make.
    fn ask(&mut self, request: &Value) -> vtxos::Result<Answer> {
        let call = self.remote.payments()?;
        call.send(request)?;
        call.next()
    }
}

fn public(key: &Keypair) -> XOnlyPublicKey {
    key.x_only_public_key().0
}

fn lost() -> StoreError {
    StoreError::IoTimeout
}

/// The gRPC status a call ended with, and why.
#[track_caller]
fn failure<T: std::fmt::Debug>(result: vtxos::Result<T>) -> (u32, String) {
    match result.unwrap_err().downcast_ref() {
        Some(Error::Status { code, message }) => (*code, message.clone()),
        other => panic!("not a status: {other:?}"),
    }
}

/// The point of all this. The user has paid and stays away, and a newer settlement guest replaces
/// the one they paid through. Nobody signs in, and the services still get what they are owed.
#[test]
fn a_channel_is_settled_without_its_user_by_the_next_release() {
    let world = World::new();
    let first = world.enclave("1");
    let mut user = User::boarded(&world, &first, "a user who pays and leaves");
    user.pay_all(102);
    let paid = amounts([("A", 25_000), ("B", 10_000), ("C", 10_000)]);
    let status = user.remote.status().unwrap();
    assert_eq!((status.state.sequence, &status.state.paid), (4, &paid));
    assert_eq!((status.state, status.closing), (user.wallet.state(), None));
    let old = target(&first);
    world.stop(first);

    let second = world.enclave("2");
    let moved = target(&second).guests;
    let same = moved.iter().filter(|g| old.guests.contains(g)).count();
    assert_eq!((moved.len(), same), (2, 1), "only settlement is new");
    let old = Target {
        url: second.url(),
        ..old
    };
    let refused = Remote::register(&old, &user.passkey).err().unwrap();
    assert!(
        matches!(refused.downcast_ref(), Some(Error::Attestation(_))),
        "a wallet takes no release it has not pinned: {refused}"
    );

    assert_eq!(user.wallet.channel().expiry_height(), Ok(H));
    let s4 = settlement(&user.wallet);
    world.node.mine_to(LAST_CALL - 1).unwrap();
    world.let_it_tick();
    assert!(!world.node.holds(s4), "it is not time yet");

    world.node.mine_to(LAST_CALL).unwrap();
    world.holds(s4);
    world.node.mine(1).unwrap();
    let (spend, height) = world.spender(&user.wallet).unwrap();
    assert_eq!(height, LAST_CALL + 1);
    let mut outputs: Vec<u64> = spend.output.iter().map(|o| o.value.to_sat()).collect();
    assert_eq!(outputs.pop(), Some(53_760), "the change");
    outputs.sort();
    assert_eq!(outputs, [240, 10_000, 10_000, 25_000]);

    // The operator is gone for good, and the user leaves with the change, alone.
    world.stop(second);
    let report = user.wallet.confirm(&spend, height).unwrap();
    assert_eq!(report.spend, Spend::Settled(4));
    world.node.mine_to(H - 1).unwrap();
    let exit = user.wallet.refund(home(&user.wallet), 500).unwrap();
    let early = world.node.check(&exit).unwrap();
    assert_eq!(early, Err("non-final".into()));
    world.node.mine(1).unwrap();
    assert_eq!(world.node.confirm(&exit).unwrap(), H + 1);
    assert_eq!(exit.output[0].value.to_sat(), 53_260);
}

/// What a wallet could gain by, and is refused: keys, signatures and requests of its own making.
#[test]
fn a_wallet_cannot_bend_the_rules() {
    let world = World::new();
    let enclave = world.enclave("1");

    // The joint key is the runtime's. One in the message counts for nothing.
    let mut mallory = User::new(&enclave, "mallory");
    let (own, joint) = (
        public(&own_key(&[7; 32])),
        mallory.remote.joint_key().unwrap(),
    );
    let call = mallory.remote.call("Open").unwrap();
    call.send(&json!({ "user_key": own, "delay": DELAY, "joint_key": own }))
        .unwrap();
    let policy = call.next::<Status>().unwrap().channel.policy;
    drop(call);
    assert_eq!((policy.user_key, policy.joint_key), (own, joint));
    let (code, why) = failure(mallory.remote.fund(OutPoint::null()));
    assert_eq!(code, FAILED_PRECONDITION, "{why}");

    let mut user = User::boarded(&world, &enclave, "an honest user");
    user.pay("p1", "A", 20_000, 102).unwrap();
    user.pay("p2", "B", 10_000, 102).unwrap();
    let deposit = user.deposit();
    let request = |sequence: u64, id: &str, sats: u64| {
        json!({
            "channel": deposit, "registry_version": 1, "sequence": sequence,
            "id": id, "service": "A", "sats": sats,
        })
    };
    // The same ID with the same contents is the same receipt, and with others it is refused.
    let again = user.ask(&request(1, "p1", 20_000)).unwrap();
    assert!(matches!(&again, Answer::Receipt(r) if Some(r) == user.wallet.receipts().next()));
    for (wrong, expected) in [
        (request(1, "p1", 1), "ReusedRequestId(\"p1\")"),
        (
            request(2, "p3", 1_000),
            "StaleSequence { expected: 3, got: 2 }",
        ),
        (
            request(4, "p3", 1_000),
            "StaleSequence { expected: 3, got: 4 }",
        ),
        (request(3, "p3", 0), "ZeroIncrement"),
        (request(3, "p3", 90_000), "InsufficientFunds"),
    ] {
        let refused = failure(user.ask(&wrong));
        assert_eq!(refused, (FAILED_PRECONDITION, expected.into()));
    }
    assert_eq!(failure(user.ask(&json!({}))).0, INVALID_ARGUMENT);

    // A half signature for anything but the settlement that was proposed.
    let channel = user.wallet.channel().clone();
    let older = channel.settlement(&user.wallet.state(), H).unwrap();
    let call = user.remote.payments().unwrap();
    call.send(&request(3, "p3", 1_000)).unwrap();
    let Answer::Proposal(proposal) = call.next().unwrap() else {
        panic!("this request is new")
    };
    assert_ne!(proposal.tx, older);
    // The finished signature is never sent, and neither is the operator's half.
    assert!(proposal.tx.input[0].witness.is_empty());
    let digest = channel.joint_digest(&older).unwrap();
    call.send(&call.half(digest, &proposal.commitment).unwrap())
        .unwrap();
    assert_eq!(failure(call.next::<Answer>()).0, FAILED_PRECONDITION);
    drop(call);

    // None of it changed anything.
    let status = user.remote.status().unwrap();
    assert_eq!((status.state, status.closing), (user.wallet.state(), None));
}

/// Receipts never run ahead of the store: what is not stored is not promised, and a receipt that
/// got lost comes back for the same request.
#[test]
fn a_receipt_means_it_is_stored() {
    let world = World::new();
    let enclave = world.enclave("1");
    let mut user = User::boarded(&world, &enclave, "a user with a bad line");
    user.pay("p1", "A", 20_000, 102).unwrap();

    for (n, (id, stored)) in (2..).zip([("p2", false), ("p3", true)]) {
        if stored {
            world.bucket.fail_next_put_after_storing(lost());
        } else {
            world.bucket.fail_next_put(lost());
        }
        let (code, why) = failure(user.pay(id, "B", 1_000, 102));
        assert_eq!(code, UNAVAILABLE, "{why}");
        assert_eq!(user.wallet.receipts().count(), n - 2 + 1);
        assert_eq!(user.wallet.pending().unwrap().id, id);
        let known = user.remote.status().unwrap().state.sequence;
        assert_eq!(known, if stored { n as u64 } else { n as u64 - 1 });

        // The wallet does not know which it was, and need not: it asks again.
        let receipt = user.pay(id, "B", 1_000, 102).unwrap();
        assert_eq!(receipt.obligation.request.sequence, n as u64);
        assert_eq!(user.remote.status().unwrap().state, user.wallet.state());
    }
    let paid = amounts([("A", 20_000), ("B", 2_000)]);
    assert_eq!(user.wallet.state().paid, paid);
}

/// Nothing is broadcast before it is stored that the channel is closing. An enclave that stops in
/// between has taken no more payments, and the next one broadcasts.
#[test]
fn a_settlement_is_stored_before_it_is_broadcast() {
    let world = World::new();
    let first = world.enclave("1");
    let mut user = User::boarded(&world, &first, "a user whose operator crashes");
    user.pay_all(102);
    let s4 = settlement(&user.wallet);

    world.bucket.fail_next_put(lost());
    assert_eq!(failure(user.remote.close()).0, UNAVAILABLE);
    world.let_it_tick();
    assert!(!world.node.holds(s4), "this was never stored");
    assert_eq!(user.remote.status().unwrap().closing, None);

    world.line.loses_broadcasts.store(true, SeqCst);
    assert_eq!(user.remote.close().unwrap().closing, Some(s4));
    let refused = failure(user.pay("payment-5", "A", 1_000, 102));
    assert_eq!(refused, (FAILED_PRECONDITION, "Closing".into()));
    world.stop(first);
    world.line.loses_broadcasts.store(false, SeqCst);
    assert!(!world.node.holds(s4));

    let _second = world.enclave("2");
    world.holds(s4);
}

/// Each user has a channel of their own, whoever else is paying at the same time.
#[test]
fn two_users_do_not_meet() {
    let world = World::new();
    let enclave = world.enclave("1");
    let mut alice = User::boarded(&world, &enclave, "alice");
    let mut bob = User::boarded(&world, &enclave, "bob");
    let tip = world.node.height().unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| alice.pay_all(tip));
        scope.spawn(|| {
            for n in 1..=4 {
                bob.pay(&format!("payment-{n}"), "C", 2_500, tip).unwrap();
            }
        });
    });
    for user in [&mut alice, &mut bob] {
        let status = user.remote.status().unwrap();
        assert_eq!(status.state, user.wallet.state());
        assert_eq!(status.channel, *user.wallet.channel());
    }
    assert_eq!(bob.wallet.state().paid, amounts([("C", 10_000)]));

    // Bob names Alice's deposit: as his own, and to pay from.
    let request = Request {
        channel: alice.deposit(),
        registry_version: 1,
        sequence: 5,
        id: "theft".into(),
        service: "C".into(),
        sats: 1_000,
    };
    let refused = failure(bob.ask(&json!(request)));
    assert_eq!(refused, (FAILED_PRECONDITION, "WrongChannel".into()));
    assert_eq!(
        failure(bob.remote.fund(alice.deposit())).0,
        FAILED_PRECONDITION
    );

    // Both are settled, one because its user asked and the other because its time is up.
    bob.remote.close().unwrap();
    world.holds(settlement(&bob.wallet));
    world.node.mine_to(LAST_CALL).unwrap();
    world.holds(settlement(&alice.wallet));
    let (spend, height) = world.spender(&bob.wallet).unwrap();
    bob.wallet.confirm(&spend, height).unwrap();
    assert_eq!(bob.remote.status().unwrap().channel, *bob.wallet.channel());
}

/// A renewal settles the channel and moves its exit, and payments go on from the change.
#[test]
fn a_renewed_channel_goes_on() {
    let world = World::new();
    let first = world.enclave("1");
    let mut user = User::boarded(&world, &first, "a user who stays");
    user.pay_all(102);
    let status = user.remote.renew(&mut user.wallet, 160, 102).unwrap();
    world.holds(status.closing.unwrap());
    world.node.mine(1).unwrap();
    let (spend, height) = world.spender(&user.wallet).unwrap();
    assert_eq!(Some(spend.compute_txid()), status.closing);
    user.wallet.confirm(&spend, height).unwrap();
    assert_eq!(user.wallet.channel().exit_height(), Ok(161));

    // The next release goes on with it, and with the receipts of the channel before.
    world.stop(first);
    let second = world.enclave("2");
    let mut user = user.at(&second);
    let receipt = user.pay("after", "B", 5_000, height).unwrap();
    assert_eq!(receipt.obligation.request.channel, user.deposit());
    let status = user.remote.status().unwrap();
    assert_eq!(status.channel, *user.wallet.channel());
    assert_eq!(status.reports, user.wallet.reports());
    assert_eq!(status.reports[0].spend, Spend::Settled(4));
    let known = user.pay("payment-1", "A", 20_000, height).unwrap();
    assert_eq!(known.obligation.cumulative_sats, 20_000);

    // It is due at the new height now, and not at the old one.
    world.node.mine_to(H).unwrap();
    world.let_it_tick();
    assert_eq!(user.remote.status().unwrap().closing, None);
    world.node.mine_to(160 - 6).unwrap();
    world.holds(settlement(&user.wallet));
}

/// An operator that was away for too long. The user took everything back, and the ledger says
/// whom that cost what.
#[test]
fn a_refund_that_came_first_is_written_down() {
    let world = World::new();
    let first = world.enclave("1");
    let mut user = User::boarded(&world, &first, "a user who takes it back");
    user.pay_all(102);
    world.stop(first);
    world.node.mine_to(H).unwrap();
    let exit = user.wallet.refund(home(&user.wallet), 500).unwrap();
    assert_eq!(world.node.confirm(&exit).unwrap(), H + 1);
    assert_eq!(exit.output[0].value.to_sat(), 99_500);

    let second = world.enclave("1");
    let mut user = user.at(&second);
    let status = user.remote.status().unwrap();
    assert_eq!(status.channel.funding, None);
    let report = &status.reports[0];
    assert_eq!((report.spend, report.height), (Spend::Refund, H + 1));
    let owed = amounts([("A", 25_000), ("B", 10_000), ("C", 10_000)]);
    assert_eq!(report.shortfall, owed);

    // With nothing in it, the channel can be opened again, on other terms.
    let status = user.remote.open(public(&own_key(&user.passkey)), 50);
    let status = status.unwrap();
    assert_eq!(
        status.channel.policy.expiry,
        channel::policy::Expiry::Delay(50)
    );
    assert_eq!(status.reports.len(), 1);
}

// Fees that rise after the user signed.

/// Nodes want 5 sat/vB to pass anything on, and miners 8 to take it. S4 pays less than 4.
const BUSY: [&str; 2] = ["-minrelaytxfee=0.00005", "-blockmintxfee=0.00008"];

/// S4 and its child are 432 vB, and S4 pays 1,000 sats itself.
fn child_fee(rate: u64) -> u64 {
    (rate * 432).div_ceil(1_000) - 1_000
}

/// The user is away, and nodes refuse what they signed. The operator pays the rest, and more with
/// every block that leaves the settlement out, whichever release of it is running.
#[test]
fn a_settlement_is_raised_until_it_confirms() {
    let logs = Logs::collect();
    let world = World::with(&BUSY);
    let first = world.enclave("1");
    let mut user = User::boarded(&world, &first, "a user who pays before fees rise");
    user.pay_all(102);
    world.fee_coin();
    let s4 = settlement(&user.wallet);
    world.node.mine_to(LAST_CALL - 1).unwrap();
    world.let_it_tick();
    assert!(!world.node.holds(s4), "it is not time yet");

    world.node.mine_to(LAST_CALL).unwrap();
    world.raised_to(s4, child_fee(5_000));
    world.let_it_tick();
    world.raised_to(s4, child_fee(5_000));
    // There is one coin, which every child spends again.
    world.node.mine(1).unwrap();
    world.raised_to(s4, child_fee(6_250));
    world.stop(first);
    world.node.mine(1).unwrap();
    assert_eq!(world.spender(&user.wallet), None);
    let second = world.enclave("2");
    world.raised_to(s4, child_fee(7_500));
    world.node.mine(1).unwrap();
    world.raised_to(s4, child_fee(8_750));
    world.node.mine(1).unwrap();
    let (spend, height) = world.spender(&user.wallet).unwrap();
    assert_eq!((spend.compute_txid(), height), (s4, LAST_CALL + 4));
    let status = user.at(&second).remote.status().unwrap();
    assert!(status.reports[0].shortfall.is_empty());

    let logs = logs.text();
    assert!(logs.contains("not broadcast yet"), "S4 alone was refused");
    let key = fee_key().display_secret().to_string();
    for secret in [key, s4.to_string()] {
        let lines: Vec<_> = logs.lines().filter(|l| l.contains(&secret)).collect();
        // What confirmed is reported, and that is not about the fee.
        assert!(lines.iter().all(|l| l.contains("shortfall")), "{lines:?}");
    }
}

/// Without coins nothing can be raised, and nothing else stops. Each coin that arrives pays for
/// one settlement.
#[test]
fn an_empty_fee_wallet_holds_nobody_else_up() {
    let world = World::with(&BUSY[..1]);
    let enclave = world.enclave("1");
    let mut users = ["one of two", "two of two"].map(|name| User::boarded(&world, &enclave, name));
    for user in &mut users {
        user.pay_all(103);
    }
    world.node.mine_to(LAST_CALL + 1).unwrap();
    world.let_it_tick();
    for user in &mut users {
        let s4 = settlement(&user.wallet);
        assert!(!world.node.holds(s4));
        assert_eq!(user.remote.status().unwrap().closing, Some(s4));
    }
    world.fee_coin();
    let count = || {
        let held = users.iter().map(|user| settlement(&user.wallet));
        held.filter(|s4| world.node.holds(*s4)).count()
    };
    wait_until("one is raised", || count() == 1);
    world.let_it_tick();
    assert_eq!(count(), 1, "the other one waits for a coin");
    world.fee_coin();
    // That block took the first, and its child left a coin for the next.
    let settled = || {
        let spent = users.iter().filter(|u| world.spender(&u.wallet).is_some());
        spent.count() + count()
    };
    wait_until("both are raised", || settled() == 2);
    world.node.mine(1).unwrap();
    for user in &users {
        let (spend, height) = world.spender(&user.wallet).unwrap();
        assert_eq!(spend.compute_txid(), settlement(&user.wallet));
        assert!(height <= H);
    }
}

/// The enclave was off until it was too late, and the refund got to the mempool first.
#[test]
fn a_waiting_refund_is_outbid() {
    let world = World::new();
    let first = world.enclave("1");
    let mut user = User::boarded(&world, &first, "a user who is quick");
    user.pay_all(102);
    world.fee_coin();
    world.stop(first);
    world.node.mine_to(H).unwrap();
    let refund = user.wallet.refund(home(&user.wallet), 1_500).unwrap();
    world.node.broadcast(&refund).unwrap();

    let _second = world.enclave("1");
    world.holds(settlement(&user.wallet));
    assert!(!world.node.holds(refund.compute_txid()));
}

/// Everything the guests write to their logs from now on, in all tests.
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn collect() -> Self {
        struct To(Arc<Mutex<Vec<u8>>>);
        impl Write for To {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logs = Arc::new(Mutex::new(vec![]));
        let to = logs.clone();
        tracing_subscriber::fmt()
            .with_writer(move || To(to.clone()))
            .init();
        Self(logs)
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// Prints how long a settlement takes when it needs a child, for the README. It checks nothing:
/// `scripts/test-enclave.sh --test enclave how_fast_settlements -- --ignored --nocapture`.
#[test]
#[ignore]
fn how_fast_settlements_go() {
    const USERS: u32 = 12;
    let world = World::with(&BUSY[..1]);
    (0..USERS).for_each(|_| world.fee_coin());
    let first = world.enclave("1");
    // Each wallet hangs up when it has paid: the runtime serves eight at once.
    let settlements: Vec<Txid> = (0..USERS)
        .map(|n| {
            let mut user = User::boarded(&world, &first, &format!("one of many, {n}"));
            user.pay_all(world.node.height().unwrap());
            settlement(&user.wallet)
        })
        .collect();
    world.stop(first);
    world.node.mine(u32::from(DELAY)).unwrap();
    let _second = world.enclave("1");
    let started = Instant::now();
    for settlement in settlements {
        world.holds(settlement);
    }
    let each = started.elapsed().as_secs_f64() * 1_000.0 / f64::from(USERS);
    println!("{each:.0} ms for each settlement with a child");
}

/// Prints the payments a second in RESULTS.md. It checks nothing, and wants the machine to itself:
/// `scripts/test-enclave.sh --test enclave -- --ignored --nocapture`.
#[test]
#[ignore]
fn how_fast_payments_go() {
    const EACH: Duration = Duration::from_secs(15);
    let world = World::new();
    let enclave = world.enclave("1");
    for users in [1, 4] {
        let mut users: Vec<User> = (0..users)
            .map(|n| User::boarded(&world, &enclave, &format!("one of {users}, {n}")))
            .collect();
        let (tip, started) = (world.node.height().unwrap(), Instant::now());
        let pay = |user: &mut User| {
            let call = user.remote.payments().unwrap();
            let mut count = 0;
            while started.elapsed() < EACH {
                // The least an output may have, and then a sat at a time.
                let (id, sats) = (format!("payment-{count}"), if count == 0 { 330 } else { 1 });
                call.pay(&mut user.wallet, &id, "A", sats, tip).unwrap();
                count += 1;
            }
            count
        };
        let counts: Vec<u32> = std::thread::scope(|scope| {
            let threads: Vec<_> = (users.iter_mut())
                .map(|user| scope.spawn(|| pay(user)))
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let second = counts.iter().sum::<u32>() as f64 / started.elapsed().as_secs_f64();
        println!("{} at once: {second:.0} payments a second", counts.len());
    }
}
