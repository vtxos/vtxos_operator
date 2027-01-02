//! Everything that needs Bitcoin Core. Each test has a container of its own.

use bitcoin::absolute::LockTime;
use bitcoin::key::TapTweak;
use bitcoin::secp256k1::{Keypair, Message, SECP256K1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};
use channel::bump::{self, Coin, Waiting, CHILD_VSIZE};
use channel::fixture::{self, amounts, DELAY, SEEDS};
use channel::{own_key, Channel, Error};
use vtxos::bench::{self, Row};
use vtxos::scenarios::{home, Outcome, World, ALL};

/// H, with the deposit in block 102.
const H: u32 = 130;

// The endings in the brief, and two more.

fn ends(name: &str, confirmed: &str, exit_height: u32, sats: u64, short: &[(&str, u64)]) {
    let (_, run) = ALL.iter().find(|(n, _)| *n == name).unwrap();
    let expected = Outcome {
        confirmed: confirmed.into(),
        exit_height,
        recovered_sats: sats,
        shortfall: short
            .iter()
            .map(|(s, sats)| (s.to_string(), *sats))
            .collect(),
    };
    assert_eq!(run().unwrap(), expected);
}

const EVERYTHING: [(&str, u64); 3] = [("A", 25_000), ("B", 10_000), ("C", 10_000)];

#[test]
fn normal_close() {
    ends("Normal close", "S4 in block 103", 131, 53_260, &[]);
}

#[test]
fn operator_disappears() {
    let confirmed = "refund in block 131";
    ends("Operator disappears", confirmed, 131, 99_500, &EVERYTHING);
}

#[test]
fn late_close() {
    ends("Late close", "S4 in block 130", 131, 53_260, &[]);
}

#[test]
fn stale_close() {
    let short = [("A", 5_000), ("B", 10_000), ("C", 10_000)];
    ends("Stale close", "S1 in block 103", 131, 78_260, &short);
}

#[test]
fn competing_spends_refund_first() {
    let name = "Competing spends, refund first";
    ends(name, "refund in block 131", 131, 99_500, &EVERYTHING);
}

#[test]
fn competing_spends_settlement_first() {
    let name = "Competing spends, settlement first";
    ends(name, "S4 in block 131", 131, 53_260, &[]);
}

#[test]
fn renewal() {
    ends("Renewal to block 160", "S4 in block 103", 161, 53_260, &[]);
}

#[test]
fn late_deposit() {
    let name = "Deposit 1,440 blocks late";
    ends(name, "refund in block 1571", 1_571, 99_500, &[]);
}

// Transactions, one rule at a time.

#[test]
fn every_state_is_valid_alone_and_as_large_as_predicted() {
    let mut world = World::paid().unwrap();
    let channel = world.wallet.channel().clone();
    for state in &mut world.older {
        let settlement = state.close().unwrap();
        let input = &settlement.input[0];
        assert_eq!(input.previous_output, channel.funding().unwrap().outpoint);
        // A 65-byte signature would name another sighash mode.
        assert_eq!(input.witness.nth(0).unwrap().len(), 64);
        let predicted = channel.signed_vsize(&settlement);
        assert_eq!(world.node.check(&settlement).unwrap(), Ok(predicted));
    }
}

#[test]
fn an_exit_cannot_claim_an_earlier_block() {
    let mut world = World::paid().unwrap();
    let key = own_key(SEEDS[0]);
    let boarding = world.wallet.channel().clone();
    let from_boarding = world.wallet.refund(home(&world.wallet), 500).unwrap();
    // One block less than the script asks for, which the next block (130) would allow.
    let mut early = from_boarding.clone();
    early.input[0].sequence = Sequence::from_height(DELAY - 1);
    let early = boarding.sign_alone(early, &key).unwrap();
    world.node.mine_to(H - 1).unwrap();
    refused(&world, &early, "Locktime requirement not satisfied");

    world.settle().unwrap();
    let change = world.wallet.channel().clone();
    let from_change = world.wallet.refund(home(&world.wallet), 500).unwrap();
    assert_eq!(from_change.lock_time, LockTime::from_consensus(H));
    for (lock_time, sequence) in [
        (H - 1, Sequence::ENABLE_LOCKTIME_NO_RBF),
        // A final sequence switches nLockTime off, which the script notices.
        (H, Sequence::MAX),
    ] {
        let mut early = from_change.clone();
        early.lock_time = LockTime::from_consensus(lock_time);
        early.input[0].sequence = sequence;
        let early = change.sign_alone(early, &key).unwrap();
        refused(&world, &early, "Locktime requirement not satisfied");
    }
}

/// By the mempool and, since these are consensus rules, in a block too.
fn refused(world: &World, tx: &Transaction, reason: &str) {
    let refusal = world.node.check(tx).unwrap().unwrap_err();
    assert!(refusal.contains(reason), "{refusal}");
    let refusal = world.node.mine_exactly(&[tx]).unwrap_err().to_string();
    assert!(refusal.contains(reason), "{refusal}");
}

#[test]
fn neither_side_can_use_the_joint_leaf_alone() {
    let world = World::new().unwrap();
    let channel = world.wallet.channel();
    let state = channel::State {
        sequence: 1,
        paid: amounts([("A", 20_000)]),
    };
    let tx = channel.settlement(&state, H).unwrap();
    let digest = Message::from(channel.joint_digest(&tx).unwrap());
    for seed in SEEDS {
        let signature = SECP256K1.sign_schnorr_no_aux_rand(&digest, &own_key(seed));
        let forged = channel.complete(tx.clone(), &signature);
        refused(&world, &forged, "Invalid Schnorr signature");
    }
}

// The life of a channel.

#[test]
fn two_settlements_in_a_row_leave_the_exit_where_it_was() {
    let mut world = World::paid().unwrap();
    world.settle().unwrap();
    world.node.mine(10).unwrap();
    world.pay("more", "B", 4_000).unwrap();
    let (_, report) = world.settle().unwrap();
    assert_eq!(report.height, 114);
    let (exit_height, sats, _) = world.leave().unwrap();
    // 53,760, less 4,000, a second settlement fee and anchor, and the exit's own fee.
    assert_eq!((exit_height, sats), (H + 1, 48_020));
}

#[test]
fn the_last_payment_before_the_expiry_limit_still_settles_in_time() {
    let mut world = World::new().unwrap();
    world.node.mine_to(H - 6).unwrap();
    world.pay("in time", "A", 20_000).unwrap();
    world.node.mine(1).unwrap();
    let late = world.pay("late", "A", 1_000).unwrap_err();
    let limit = Error::TooCloseToExpiry { blocks_left: 5 };
    assert_eq!(late.downcast_ref::<Error>(), Some(&limit));
    let (_, report) = world.settle().unwrap();
    assert!(report.height <= H && report.shortfall.is_empty());
}

// Raising the fee.

/// A confirmed coin that pays for children.
fn fee_coin(world: &World, key: &Keypair, sats: u64) -> Coin {
    let script = bump::script(key);
    let (tx, _) = world.node.deposit(&script, sats).unwrap();
    let vout = tx.output.iter().position(|o| o.script_pubkey == script);
    Coin {
        outpoint: OutPoint::new(tx.compute_txid(), vout.unwrap() as u32),
        sats,
    }
}

#[test]
fn a_fee_that_became_too_low_is_paid_by_a_child() {
    // Nodes now want 5 sat/vB, and S4 was signed at 1,000 sats for 279 vB.
    let options = ["-minrelaytxfee=0.00005"];
    let mut world = World::with(fixture::example_agreement(), 0, &options).unwrap();
    for (n, (service, sats)) in fixture::PAYMENTS.into_iter().enumerate() {
        world.pay(&format!("p{n}"), service, sats).unwrap();
    }
    // Anyone with a coin can do this, here service A.
    let key = fixture::service_key("A");
    let coin = fee_coin(&world, &key, 20_000);
    let channel = world.wallet.channel().clone();
    let settlement = world.ledger.close().unwrap();
    let refusal = world.node.check(&settlement).unwrap();
    assert_eq!(refusal, Err("min relay fee not met".into()));

    // The user is away, and the signature fixes the fee.
    let mut raised = settlement.clone();
    let change = raised.output.last_mut().unwrap();
    change.value -= Amount::from_sat(1_000);
    refused(&world, &raised, "Invalid Schnorr signature");

    let vsize = channel.signed_vsize(&settlement);
    let fee = bump::fee(1_000, vsize, 5_000, Waiting::Nothing, 45_000).unwrap();
    let child = bump::child(&settlement, &[coin], &fee, &key).unwrap();
    world.node.submit(&settlement, &child).unwrap();
    world.node.mine(1).unwrap();
    let height = world.node.confirmed(&settlement).unwrap();
    assert_eq!(world.node.confirmed(&child).unwrap(), height);
    assert_eq!(
        world.node.measure(child.compute_txid(), height).unwrap(),
        (CHILD_VSIZE, *fee.end())
    );
    let report = world.reconcile(&settlement, height).unwrap();
    assert!(report.shortfall.is_empty());
}

#[test]
fn a_better_child_replaces_the_one_that_waits() {
    let mut world = World::paid().unwrap();
    let key = fixture::fee_key();
    let coins = [
        fee_coin(&world, &key, 20_000),
        fee_coin(&world, &key, 30_000),
    ];
    let channel = world.wallet.channel().clone();
    let settlement = world.ledger.close().unwrap();
    let vsize = channel.signed_vsize(&settlement);
    world.node.broadcast(&settlement).unwrap();

    // Service A spends its own output first, and that is the one child there can be.
    let mut waiting = child_of(&channel, &settlement, "A", 2_000);
    let mut paid = 2_000;
    world.node.broadcast(&waiting).unwrap();
    // The same coin again, and then another one.
    for (rate, coin) in [(10_000, 0), (15_000, 0), (20_000, 1)] {
        let there = Waiting::Settlement {
            fee_sats: 1_000 + paid,
            vsize: vsize + waiting.vsize() as u64,
        };
        let fee = bump::fee(1_000, vsize, rate, there, 45_000).unwrap();
        let child = bump::child(&settlement, &coins[coin..=coin], &fee, &key).unwrap();
        world.node.submit(&settlement, &child).unwrap();
        assert!(world.node.holds(child.compute_txid()));
        assert!(!world.node.holds(waiting.compute_txid()));
        (waiting, paid) = (child, *fee.end());
    }
    world.node.mine(1).unwrap();
    let height = world.node.confirmed(&waiting).unwrap();
    assert_eq!(world.node.confirmed(&settlement).unwrap(), height);
}

/// From H on, the settlement needs a child to push out a refund that came first.
#[test]
fn a_refund_that_waits_is_outbid_unless_it_pays_more() {
    let mut world = World::paid().unwrap();
    let key = fixture::fee_key();
    let coin = fee_coin(&world, &key, 40_000);
    let vsize = world.wallet.channel().clone();
    let settlement = world.ledger.close().unwrap();
    let vsize = vsize.signed_vsize(&settlement);
    world.node.mine_to(H).unwrap();

    let refund = |fee| world.wallet.refund(home(&world.wallet), fee).unwrap();
    let rival = |refund: &Transaction, fee_sats| Waiting::Rival {
        fee_sats,
        vsize: refund.vsize() as u64,
    };
    let (cheap, dear) = (refund(2_000), refund(20_000));
    world.node.broadcast(&cheap).unwrap();
    assert!(world.node.broadcast(&settlement).is_err());
    let fee = bump::fee(1_000, vsize, 1_000, rival(&cheap, 2_000), 30_000).unwrap();
    let child = bump::child(&settlement, &[coin], &fee, &key).unwrap();
    world.node.submit(&settlement, &child).unwrap();
    assert!(world.node.holds(settlement.compute_txid()));
    assert!(!world.node.holds(cheap.compute_txid()));

    world.node.broadcast(&dear).unwrap();
    assert!(!world.node.holds(settlement.compute_txid()));
    let beaten = bump::fee(1_000, vsize, 1_000, rival(&dear, 20_000), 30_000);
    assert_eq!(beaten, None);
    assert!(world.node.submit(&settlement, &child).is_err());
}

/// Spends what a settlement paid a service, leaving a fee.
fn child_of(channel: &Channel, parent: &Transaction, service: &str, fee: u64) -> Transaction {
    let script = &channel.agreement.registry.payouts[service];
    let mut outputs = (0..).zip(&parent.output);
    let (vout, paid) = outputs.find(|(_, o)| o.script_pubkey == *script).unwrap();
    let mut child = Transaction {
        version: Version(3),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(parent.compute_txid(), vout),
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: paid.value - Amount::from_sat(fee),
            script_pubkey: script.clone(),
        }],
    };
    let digest = SighashCache::new(&child)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&[paid]), TapSighashType::Default)
        .unwrap();
    let key = fixture::service_key(service).tap_tweak(SECP256K1, None);
    let signature = SECP256K1.sign_schnorr_no_aux_rand(&digest.into(), &key.to_keypair());
    child.input[0].witness = Witness::from_slice(&[signature.serialize()]);
    child
}

// Growth and limits. Each run settles its last accepted state on-chain.

fn measures(case: usize, expected: Row) {
    assert_eq!(bench::run(&bench::cases()[case]).unwrap(), expected);
}

#[test]
fn repeat_payments_do_not_grow_the_settlement() {
    measures(
        0,
        Row {
            payments: 100,
            outputs: 3,
            vsize: 193,
            fee_sats: 1_000,
            stopped_by: None,
        },
    );
}

#[test]
fn one_service_is_stopped_by_dust() {
    measures(
        1,
        Row {
            payments: 196,
            outputs: 3,
            vsize: 193,
            fee_sats: 1_000,
            stopped_by: Some(Error::Dust { sats: 260 }),
        },
    );
}

#[test]
fn new_services_are_stopped_by_the_feerate() {
    let limit = Error::FeerateTooLow {
        fee_sats: 1_000,
        vsize: 1_010,
    };
    measures(
        2,
        Row {
            payments: 19,
            outputs: 21,
            vsize: 967,
            fee_sats: 1_000,
            stopped_by: Some(limit),
        },
    );
}

#[test]
fn with_a_larger_fee_they_are_stopped_by_size() {
    measures(
        3,
        Row {
            payments: 43,
            outputs: 45,
            vsize: 1_999,
            fee_sats: 5_000,
            stopped_by: Some(Error::TooLarge { vsize: 2_042 }),
        },
    );
}

#[test]
fn a_hundred_services_fit_into_one_settlement() {
    measures(
        4,
        Row {
            payments: 100,
            outputs: 102,
            vsize: 4_450,
            fee_sats: 1_000,
            stopped_by: None,
        },
    );
}
