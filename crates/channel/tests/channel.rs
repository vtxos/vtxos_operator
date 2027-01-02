//! Everything that can be checked without a node.

use std::fs;
use std::sync::mpsc;
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{constants, Keypair, XOnlyPublicKey, SECP256K1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxOut, Txid};
use serde_json::{json, Value};

use channel::bump::{self, Coin, Waiting, CHILD_VSIZE};
use channel::channel_manager::{MAX_PAYMENTS, MAX_REPORTS};
use channel::fixture::{self, TempDir, DELAY, DEPOSIT_SATS, FEE_SATS, PAYMENTS, SEEDS};
use channel::policy::{Expiry, NUMS};
use channel::{
    own_key, Agreement, ChannelManager, Error, Obligation, Receipt, Renewal, Request, Spend, State,
    Wallet, ANCHOR_SATS,
};

const TIP: u32 = 102;
const H: u32 = 130;

fn example() -> (TempDir, Wallet, ChannelManager) {
    let dir = TempDir::new().unwrap();
    let (wallet, manager) = fixture::boarded(&dir, fixture::example_agreement()).unwrap();
    (dir, wallet, manager)
}

/// Pays the first `count` of S1 to S4, or those of them that are not paid yet.
fn pay(wallet: &mut Wallet, manager: &mut ChannelManager, count: usize) -> Vec<Receipt> {
    let pay = |(n, (service, sats))| {
        fixture::pay(wallet, manager, &format!("p{n}"), service, sats, TIP).unwrap()
    };
    (1..).zip(PAYMENTS).take(count).map(pay).collect()
}

/// Both sides as they come back after a crash: from the wallet's file, and from what the
/// settlement guest stores.
fn restart(dir: &TempDir, wallet: Wallet, manager: ChannelManager) -> (Wallet, ChannelManager) {
    drop(wallet);
    let stored = serde_json::to_vec(&manager).unwrap();
    let wallet = Wallet::open(&dir.join("wallet.json")).unwrap();
    (wallet, serde_json::from_slice(&stored).unwrap())
}

fn script_of(service: &str) -> ScriptBuf {
    fixture::service_script(service)
}

fn output_of<'a>(tx: &'a mut Transaction, service: &str) -> &'a mut TxOut {
    let script = script_of(service);
    let mut outputs = tx.output.iter_mut();
    outputs.find(|o| o.script_pubkey == script).unwrap()
}

fn shift(value: &mut Amount, sats: i64) {
    *value = Amount::from_sat(value.to_sat().checked_add_signed(sats).unwrap());
}

// Scripts.

#[test]
fn nums_is_the_hash_of_the_generator() {
    let uncompressed = [&[4], &constants::GENERATOR_X[..], &constants::GENERATOR_Y].concat();
    assert_eq!(sha256::Hash::hash(&uncompressed).to_byte_array(), NUMS);
    assert!(XOnlyPublicKey::from_slice(&NUMS).is_ok());
}

#[test]
fn the_leaves_are_the_agreed_scripts_and_the_control_blocks_prove_them() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let boarding = wallet.channel().clone();
    let close = manager.close().unwrap();
    wallet.record_spend(&close, 103).unwrap();
    let change = wallet.channel();

    let joint = format!("20{}ac", boarding.policy.joint_key);
    let user = boarding.policy.user_key;
    // D = 29 is 0x1d; H = 130 is 0x8200, two bytes because script numbers are signed.
    let delay = format!("011db27520{user}ac");
    let height = format!("028200b17520{user}ac");
    for (channel, unilateral) in [(&boarding, delay), (change, height)] {
        let scripts = channel.policy.scripts();
        assert_eq!(scripts.joint_leaf.to_hex_string(), joint);
        assert_eq!(scripts.unilateral_leaf.to_hex_string(), unilateral);
        let output = XOnlyPublicKey::from_slice(&scripts.script_pubkey.as_bytes()[2..]).unwrap();
        for leaf in [&scripts.joint_leaf, &scripts.unilateral_leaf] {
            let control: ControlBlock = channel.policy.control_block(leaf);
            assert_eq!(control.internal_key.serialize(), NUMS);
            assert!(control.verify_taproot_commitment(SECP256K1, output, leaf));
        }
    }
}

#[test]
fn the_exit_block_follows_the_deposit_and_then_never_moves() {
    let dir = TempDir::new().unwrap();
    let (wallet, _) = fixture::open(&dir, DELAY, fixture::example_agreement()).unwrap();
    let boarding = wallet.channel();
    assert_eq!(boarding.exit_height(), Err(Error::NotFunded));
    let deposit = fixture::deposit(boarding.policy.script_pubkey());
    for (height, exit) in [(102, 131), (1_542, 1_571)] {
        let funded = boarding.with_funding(&deposit, height).unwrap();
        assert_eq!(funded.exit_height(), Ok(exit));
        assert_eq!(funded.expiry_height(), Ok(exit - 1));
        assert_eq!(
            funded.with_funding(&deposit, height),
            Err(Error::WrongFunding)
        );
    }
    let stranger = fixture::deposit(script_of("A"));
    assert_eq!(
        boarding.with_funding(&stranger, 102),
        Err(Error::WrongFunding)
    );
}

// The example channel.

#[test]
fn s1_to_s4_match_the_table() {
    let (_dir, mut wallet, mut manager) = example();
    let rows = [
        (78_760, [20_000, 0, 0], 193),
        (68_760, [20_000, 10_000, 0], 236),
        (58_760, [20_000, 10_000, 10_000], 279),
        (53_760, [25_000, 10_000, 10_000], 279),
    ];
    let outpoint = wallet.channel().funding().unwrap().outpoint;
    for (n, ((service, sats), (change, paid, vsize))) in PAYMENTS.iter().zip(rows).enumerate() {
        let id = format!("p{n}");
        fixture::pay(&mut wallet, &mut manager, &id, service, *sats, TIP).unwrap();
        let state = wallet.state();
        assert_eq!(state, *manager.state());
        assert_eq!(state.sequence, n as u64 + 1);
        assert_eq!(["A", "B", "C"].map(|s| state.paid_to(&script_of(s))), paid);

        let tx = wallet.channel().settlement(&state, H).unwrap();
        // Every state spends the deposit itself, never the change of the state before.
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, outpoint);
        assert_eq!(wallet.channel().signed_vsize(&tx), vsize);
        assert_eq!(tx.version.0, 3);
        let (anchor, rest) = tx.output.split_first().unwrap();
        assert!(
            anchor.script_pubkey == ScriptBuf::new_p2a() && anchor.value.to_sat() == ANCHOR_SATS
        );
        let (last, services) = rest.split_last().unwrap();
        assert_eq!(last.value.to_sat(), change);
        assert_eq!(
            services.len(),
            paid.iter().filter(|sats| **sats > 0).count()
        );
        assert!(services.is_sorted_by(|a, b| a.script_pubkey < b.script_pubkey));
        let paid: u64 = paid.iter().sum();
        assert_eq!(ANCHOR_SATS + paid + change + FEE_SATS, DEPOSIT_SATS);
    }
}

#[test]
fn the_fixture_file_is_what_the_code_makes() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/channel.json");
    let made = serde_json::to_string_pretty(&fixture::json().unwrap()).unwrap() + "\n";
    assert!(
        fs::read_to_string(path).is_ok_and(|saved| saved == made),
        "run `cargo run -- fixture > fixtures/channel.json` and review the difference"
    );
}

// What the wallet refuses to sign.

#[test]
fn the_wallet_signs_only_its_own_transaction() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 3);
    let request = wallet.request("s4", &script_of("A"), 5_000).unwrap();
    let (honest, _) = manager.propose(&request, TIP).unwrap();

    let stranger = script_of("nobody");
    let boarding = wallet.channel().policy.clone();
    let mut later = boarding.clone();
    later.expiry = Expiry::Height(H + 1);
    let mut earlier = boarding.clone();
    earlier.expiry = Expiry::Height(H - 1);
    let change_script = honest.output[4].script_pubkey.clone();
    let unexpected = |script: &ScriptBuf| Error::UnexpectedOutput(script.to_hex_string());

    type Change<'a> = Box<dyn Fn(&mut Transaction) + 'a>;
    let cases: Vec<(&str, Change, Error)> = vec![
        (
            "another input",
            Box::new(|tx| tx.input[0].previous_output.vout += 1),
            Error::WrongInput,
        ),
        (
            "a second input",
            Box::new(|tx| tx.input.push(tx.input[0].clone())),
            Error::WrongInput,
        ),
        (
            "a changed destination",
            Box::new(|tx| output_of(tx, "A").script_pubkey = stranger.clone()),
            unexpected(&stranger),
        ),
        (
            "an extra output",
            Box::new(|tx| {
                shift(&mut tx.output[4].value, -330);
                let script_pubkey = stranger.clone();
                let value = Amount::from_sat(330);
                tx.output.insert(
                    1,
                    TxOut {
                        value,
                        script_pubkey,
                    },
                );
            }),
            unexpected(&stranger),
        ),
        (
            "a service paid in two outputs",
            Box::new(|tx| {
                let mut half = output_of(tx, "A").clone();
                half.value = Amount::from_sat(12_500);
                output_of(tx, "A").value = half.value;
                tx.output.insert(1, half);
            }),
            Error::DuplicateOutput,
        ),
        (
            "change that is not last",
            Box::new(|tx| tx.output.swap(1, 4)),
            unexpected(&change_script),
        ),
        (
            "an extended expiry",
            Box::new(|tx| tx.output[4].script_pubkey = later.script_pubkey()),
            Error::ChangePolicy,
        ),
        (
            "a shortened expiry",
            Box::new(|tx| tx.output[4].script_pubkey = earlier.script_pubkey()),
            Error::ChangePolicy,
        ),
        (
            "a fresh relative delay",
            Box::new(|tx| tx.output[4].script_pubkey = boarding.script_pubkey()),
            Error::ChangePolicy,
        ),
        (
            "change to someone else",
            Box::new(|tx| tx.output[4].script_pubkey = stranger.clone()),
            Error::ChangePolicy,
        ),
        (
            "a decreased balance",
            Box::new(|tx| {
                shift(&mut output_of(tx, "B").value, -1);
                shift(&mut tx.output[4].value, 1);
            }),
            Error::BalanceDecreased(script_of("B").to_hex_string()),
        ),
        (
            "a dropped service",
            Box::new(|tx| {
                shift(&mut tx.output[4].value, 10_000);
                let script = script_of("C");
                tx.output.retain(|o| o.script_pubkey != script);
            }),
            Error::BalanceDecreased(script_of("C").to_hex_string()),
        ),
        (
            "a larger increment",
            Box::new(|tx| {
                shift(&mut output_of(tx, "A").value, 1);
                shift(&mut tx.output[4].value, -1);
            }),
            Error::WrongIncrement(script_of("A").to_hex_string()),
        ),
        (
            "a smaller increment",
            Box::new(|tx| {
                shift(&mut output_of(tx, "A").value, -1);
                shift(&mut tx.output[4].value, 1);
            }),
            Error::WrongIncrement(script_of("A").to_hex_string()),
        ),
        (
            "an increment to another service",
            Box::new(|tx| {
                shift(&mut output_of(tx, "C").value, 10);
                shift(&mut tx.output[4].value, -10);
            }),
            Error::WrongIncrement(script_of("C").to_hex_string()),
        ),
        (
            "an excess fee",
            Box::new(|tx| shift(&mut tx.output[4].value, -1)),
            Error::WrongFee,
        ),
        (
            "a smaller fee",
            Box::new(|tx| shift(&mut tx.output[4].value, 1)),
            Error::WrongFee,
        ),
        (
            "amounts that overflow",
            Box::new(|tx| tx.output[4].value = Amount::from_sat(u64::MAX)),
            Error::WrongFee,
        ),
        (
            "outputs out of order",
            Box::new(|tx| tx.output.swap(1, 2)),
            Error::OutputOrder,
        ),
        (
            "no anchor",
            Box::new(|tx| drop(tx.output.remove(0))),
            Error::WrongAnchor,
        ),
        (
            "an anchor in another place",
            Box::new(|tx| tx.output.swap(0, 1)),
            Error::WrongAnchor,
        ),
        (
            "a larger anchor",
            Box::new(|tx| {
                shift(&mut tx.output[0].value, 1);
                shift(&mut tx.output[4].value, -1);
            }),
            Error::WrongAnchor,
        ),
        (
            "an anchor that is not for everyone",
            Box::new(|tx| tx.output[0].script_pubkey = stranger.clone()),
            Error::WrongAnchor,
        ),
        (
            "a version that allows any number of children",
            Box::new(|tx| tx.version = Version::TWO),
            Error::NotCanonical,
        ),
        (
            "a timelock on the settlement",
            Box::new(|tx| tx.input[0].sequence = Sequence::from_height(1)),
            Error::NotCanonical,
        ),
        (
            "no outputs",
            Box::new(|tx| tx.output.clear()),
            Error::NotCanonical,
        ),
    ];
    for (what, change, error) in cases {
        let mut altered = honest.clone();
        change(&mut altered);
        let signed = wallet.sign(&request, &altered, TIP, never);
        assert_eq!(signed, Err(error), "{what}");
        assert_eq!(wallet.pending(), None, "{what}");
    }
    wallet.sign(&request, &honest, TIP, fixture::sign).unwrap();
}

/// For what has to be refused before the joint key is asked to sign anything.
fn never(_: TapSighash) -> Result<Signature, Error> {
    panic!("this would have been signed")
}

// What the operator refuses to accept.

#[test]
fn the_operator_refuses_bad_requests() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 2);
    let good = wallet.request("s3", &script_of("C"), 10_000).unwrap();
    let change = |change: fn(&mut Request)| {
        let mut request = good.clone();
        change(&mut request);
        request
    };
    let cases = [
        (change(|r| r.channel.vout += 1), Error::WrongChannel),
        (
            change(|r| r.sequence = 2),
            Error::StaleSequence {
                expected: 3,
                got: 2,
            },
        ),
        (
            change(|r| r.sequence = 4),
            Error::StaleSequence {
                expected: 3,
                got: 4,
            },
        ),
        // The anchor's script, data that pays nobody, and nothing at all.
        (
            change(|r| r.pay_to = ScriptBuf::new_p2a()),
            Error::UnusualAddress,
        ),
        (
            change(|r| r.pay_to = ScriptBuf::new_op_return([0; 8])),
            Error::UnusualAddress,
        ),
        (
            change(|r| r.pay_to = ScriptBuf::new()),
            Error::UnusualAddress,
        ),
        (change(|r| r.sats = 0), Error::ZeroIncrement),
        (
            change(|r| (r.pay_to, r.sats) = (script_of("A"), u64::MAX)),
            Error::Overflow,
        ),
        (change(|r| r.sats = 68_761), Error::InsufficientFunds),
        (change(|r| r.sats = 68_760), Error::Dust { sats: 0 }),
        (
            change(|r| r.id = "p1".into()),
            Error::ReusedRequestId("p1".into()),
        ),
        (change(|r| r.id = String::new()), Error::BadRequestId),
        (change(|r| r.id = "x".repeat(65)), Error::BadRequestId),
        // One byte each here, and six in the JSON the channel record is stored as.
        (change(|r| r.id = "\u{1}".into()), Error::BadRequestId),
    ];
    let (tx, _) = manager.propose(&good, TIP).unwrap();
    let signature = wallet.sign(&good, &tx, TIP, fixture::sign).unwrap();
    for (request, error) in cases {
        let known = manager.accepted(&request);
        let refused = known.and_then(|_| manager.propose(&request, TIP));
        assert_eq!(refused, Err(error.clone()), "{request:?}");
        // The same checks run again on the signed request, which need not be the one proposed.
        let refused = manager.accept(&request, &signature, TIP);
        assert_eq!(refused, Err(error));
    }
    assert_eq!(manager.state().sequence, 2);

    // An amount below zero cannot be written down in the first place.
    let json = serde_json::to_string(&good).unwrap();
    let negative = json.replace("\"sats\":10000", "\"sats\":-10000");
    assert_ne!(negative, json);
    assert!(serde_json::from_str::<Request>(&negative).is_err());
}

#[test]
fn a_request_id_means_one_payment() {
    let (_dir, mut wallet, mut manager) = example();
    let first = pay(&mut wallet, &mut manager, 1).remove(0);
    let again = fixture::pay(&mut wallet, &mut manager, "p1", "A", 20_000, TIP).unwrap();
    assert_eq!(again, first);
    assert_eq!(wallet.state().paid_to(&script_of("A")), 20_000);

    let reused = Err(Error::ReusedRequestId("p1".into()));
    assert_eq!(wallet.request("p1", &script_of("A"), 20_001), reused);
    assert_eq!(wallet.request("p1", &script_of("B"), 20_000), reused);
    // The operator enforces it too, for a wallet that does not.
    let altered = Request {
        sats: 20_001,
        ..first.obligation.request.clone()
    };
    let reused = Err(Error::ReusedRequestId("p1".into()));
    assert_eq!(manager.accepted(&altered), reused);
}

#[test]
fn only_the_joint_keys_signature_on_exactly_this_settlement_is_accepted() {
    let (_dir, wallet, mut manager) = example();
    let request = wallet.request("p1", &script_of("A"), 20_000).unwrap();
    let (tx, agreed) = manager.propose(&request, TIP).unwrap();
    let channel = wallet.channel();
    let digest = |tx: &Transaction, mode| {
        let spent = TxOut {
            value: Amount::from_sat(DEPOSIT_SATS),
            script_pubkey: channel.policy.script_pubkey(),
        };
        let leaf = TapLeafHash::from_script(&channel.policy.joint_leaf(), LeafVersion::TapScript);
        SighashCache::new(tx)
            .taproot_script_spend_signature_hash(0, &Prevouts::All(&[spent]), leaf, mode)
            .unwrap()
    };
    assert_eq!(agreed, digest(&tx, TapSighashType::Default));

    let mut wrong = vec![];
    for mode in [
        TapSighashType::All,
        TapSighashType::None,
        TapSighashType::Single,
        TapSighashType::AllPlusAnyoneCanPay,
        TapSighashType::NonePlusAnyoneCanPay,
        TapSighashType::SinglePlusAnyoneCanPay,
    ] {
        let signature = fixture::sign(digest(&tx, mode)).unwrap();
        wrong.push((mode.to_string(), signature));
    }
    let mut another = tx.clone();
    shift(&mut another.output[1].value, 1);
    let another = fixture::sign(digest(&another, TapSighashType::Default)).unwrap();
    wrong.push(("another transaction".into(), another));
    // The user's key, the operator's receipt key, and a stranger's.
    for seed in [SEEDS[0], SEEDS[1], &[9; 32]] {
        let signature = SECP256K1.sign_schnorr_no_aux_rand(&agreed.into(), &own_key(seed));
        wrong.push(("another key".into(), signature));
    }
    let good = fixture::sign(agreed).unwrap();
    for byte in [0, 63] {
        let mut altered = good.serialize();
        altered[byte] ^= 1;
        let altered = Signature::from_slice(&altered).unwrap();
        wrong.push((format!("byte {byte} altered"), altered));
    }
    for (what, signature) in wrong {
        let refused = manager.accept(&request, &signature, TIP);
        assert_eq!(refused, Err(Error::BadSignature), "{what}");
    }

    // A signature for one payment, sent with another under the same ID.
    let moved = Request {
        sats: 30_000,
        ..request.clone()
    };
    let refused = manager.accept(&moved, &good, TIP);
    assert_eq!(refused, Err(Error::BadSignature));
    assert_eq!(*manager.state(), State::default());
    assert_eq!(manager.close(), Err(Error::NothingToSettle));
    manager.accept(&request, &good, TIP).unwrap();
}

#[test]
fn closing_stops_payments_but_not_lost_receipts() {
    let (_dir, mut wallet, mut manager) = example();
    assert_eq!(manager.close(), Err(Error::NothingToSettle));
    assert_eq!((manager.closing(), manager.due()), (None, None));
    let first = pay(&mut wallet, &mut manager, 1).remove(0);
    // Something is owed now, and this is the last moment to see to it.
    assert_eq!(manager.due(), Some(H - 6));

    let request = wallet.request("p2", &script_of("B"), 10_000).unwrap();
    let (tx, _) = manager.propose(&request, TIP).unwrap();
    let signature = wallet.sign(&request, &tx, TIP, fixture::sign).unwrap();
    let close = manager.close().unwrap();
    assert_eq!((manager.closing(), manager.due()), (Some(&close), Some(0)));
    let refused = manager.accept(&request, &signature, TIP);
    assert_eq!(refused, Err(Error::Closing));
    assert_eq!(manager.propose(&request, TIP), Err(Error::Closing));
    assert_eq!(
        manager.close(),
        Ok(close),
        "asked again, it is the same one"
    );
    let known = manager.accepted(&first.obligation.request);
    assert_eq!(known, Ok(Some(first.obligation)));
}

// Limits.

/// Makes `count` payments and expects both sides, each on its own, to refuse the next.
fn stops_after(agreement: Agreement, count: usize, sats: u64, error: Error) {
    let services = fixture::numbered_services(count + 1);
    let dir = TempDir::new().unwrap();
    let (mut wallet, mut manager) = fixture::boarded(&dir, agreement).unwrap();
    // Any transaction will do: the wallet must refuse before it compares them.
    let request = wallet
        .request("any", &script_of(&services[0]), 1_000)
        .unwrap();
    let (any, _) = manager.propose(&request, TIP).unwrap();
    for (n, service) in services.iter().take(count).enumerate() {
        let id = format!("p{n}");
        fixture::pay(&mut wallet, &mut manager, &id, service, sats, TIP).unwrap();
    }
    let last = script_of(&services[count]);
    let request = wallet.request("one-more", &last, sats).unwrap();
    assert_eq!(manager.propose(&request, TIP), Err(error.clone()));
    assert_eq!(wallet.sign(&request, &any, TIP, never), Err(error));
}

#[test]
fn payments_stop_at_the_feerate_floor() {
    let agreement = fixture::example_agreement();
    let error = Error::FeerateTooLow {
        fee_sats: 1_000,
        vsize: 1_010,
    };
    stops_after(agreement, 19, 500, error);
}

#[test]
fn payments_stop_at_the_size_limit() {
    let mut agreement = fixture::example_agreement();
    agreement.fee_sats = 5_000;
    agreement.limits.max_fee_sats = 5_000;
    stops_after(agreement, 43, 500, Error::TooLarge { vsize: 2_042 });
}

#[test]
fn payments_stop_before_any_output_is_dust() {
    // 98,760 to spend: this leaves 329 in change, then pays a service 329.
    let agreement = fixture::example_agreement();
    for sats in [98_431, 329] {
        stops_after(agreement.clone(), 0, sats, Error::Dust { sats: 329 });
    }
    let (_dir, mut wallet, mut manager) = example();
    fixture::pay(&mut wallet, &mut manager, "p1", "A", 330, TIP).unwrap();
    fixture::pay(&mut wallet, &mut manager, "p2", "A", 98_100, TIP).unwrap();
    let close = manager.close().unwrap();
    assert_eq!(close.output[2].value.to_sat(), 330);

    // Nodes want more in an output that costs more to spend, whatever the configured minimum.
    let (_dir, wallet, manager) = example();
    let old_style = ScriptBuf::new_p2pkh(&PubkeyHash::all_zeros());
    let request = wallet.request("p1", &old_style, 545).unwrap();
    let refused = manager.propose(&request, TIP);
    assert_eq!(refused, Err(Error::Dust { sats: 545 }));
    let request = wallet.request("p1", &old_style, 546).unwrap();
    assert!(manager.propose(&request, TIP).is_ok());
}

#[test]
fn nobody_is_paid_at_the_change_address() {
    let (_dir, wallet, manager) = example();
    let channel = wallet.channel();
    let tx = channel.settlement(&State::default(), H).unwrap();
    let change = &tx.output.last().unwrap().script_pubkey;
    let request = wallet.request("p1", change, 1_000).unwrap();
    let refused = manager.propose(&request, TIP);
    assert_eq!(refused, Err(Error::DuplicateOutput));
}

#[test]
fn payments_stop_near_the_expiry() {
    let (_dir, mut wallet, mut manager) = example();
    let request = wallet.request("p1", &script_of("A"), 20_000).unwrap();
    let error = Error::TooCloseToExpiry { blocks_left: 5 };
    let (tx, _) = manager.propose(&request, TIP).unwrap();
    let late = wallet.sign(&request, &tx, H - 5, never);
    assert_eq!(late, Err(error.clone()));
    assert_eq!(manager.propose(&request, H - 5), Err(error.clone()));
    let signature = wallet.sign(&request, &tx, H - 6, fixture::sign).unwrap();
    assert_eq!(manager.accept(&request, &signature, H - 5), Err(error));
    manager.accept(&request, &signature, H - 6).unwrap();
    // Far past the expiry, the subtraction must not wrap.
    let next = Request {
        id: "next".into(),
        sequence: 2,
        ..request
    };
    let late = manager.propose(&next, H + 1_000);
    assert_eq!(late, Err(Error::TooCloseToExpiry { blocks_left: 0 }));
}

/// One that is too large could not be stored as closing, and so could never be settled.
#[test]
fn a_full_channel_record_still_fits_in_the_store() {
    // As many different addresses as one settlement has room for.
    let mut agreement = fixture::example_agreement();
    agreement.fee_sats = 5_000;
    agreement.limits.max_fee_sats = 5_000;
    let dir = TempDir::new().unwrap();
    let (mut wallet, mut manager) = fixture::boarded(&dir, agreement).unwrap();
    for service in fixture::numbered_services(43) {
        fixture::pay(&mut wallet, &mut manager, &service, &service, 500, TIP).unwrap();
    }
    let owed = manager.state().paid.keys();
    let owed: std::collections::BTreeMap<_, _> =
        owed.map(|to| (to, Amount::MAX_MONEY.to_sat())).collect();
    let mut stored = json!(manager);
    let mut paid = stored["obligations"][42].take();
    // The longest there can be: these are written with a backslash each.
    paid["request"]["sats"] = json!(Amount::MAX_MONEY.to_sat());
    paid["cumulative_sats"] = json!(Amount::MAX_MONEY.to_sat());
    let all = 2 * MAX_PAYMENTS;
    let paid = (0..all).map(|n| {
        let mut paid = paid.clone();
        paid["request"]["id"] = format!("{n:04}{}", "\\".repeat(60)).into();
        paid
    });
    stored["obligations"] = paid.collect();
    stored["state"]["sequence"] = json!(MAX_PAYMENTS);
    let mut manager: ChannelManager = serde_json::from_value(stored).unwrap();
    let one_more = Request {
        channel: funding_of(&wallet),
        sequence: MAX_PAYMENTS as u64 + 1,
        id: "one-more".into(),
        pay_to: script_of("A"),
        sats: 1_000,
    };
    assert_eq!(manager.propose(&one_more, TIP), Err(Error::HistoryFull));

    let close = manager.close().unwrap();
    let closed = json!(manager);
    let mut report = json!(manager.record_spend(&close, 103).unwrap());
    report["shortfall"] = json!(owed);
    let mut full = closed.clone();
    full["reports"] = vec![report; MAX_REPORTS].into();
    let size = full.to_string().len();
    assert!(size < 384 << 10, "{size} bytes, and 384 KiB is the limit");
    // One more report, and the oldest is gone.
    let mut full: ChannelManager = serde_json::from_value(full).unwrap();
    full.record_spend(&close, 104).unwrap();
    assert_eq!(full.reports().len(), MAX_REPORTS);
    assert_eq!(full.reports().last().unwrap().height, 104);
    let kept = json!(manager)["obligations"].as_array().unwrap().clone();
    assert_eq!(kept.len(), MAX_PAYMENTS);
    assert!(kept[0]["request"]["id"]
        .as_str()
        .unwrap()
        .starts_with("0250"));
}

#[test]
fn terms_that_cannot_work_are_refused_before_boarding() {
    let open = |agreement, delay| {
        let dir = TempDir::new().unwrap();
        let opened = fixture::open(&dir, delay, agreement);
        assert!(!dir.join("wallet.json").exists() || opened.is_ok());
        opened.err()
    };
    let good = fixture::example_agreement();
    assert_eq!(open(good.clone(), DELAY), None);
    assert_eq!(open(good.clone(), 0), Some(Error::BadExpiry));
    let mut greedy = good;
    greedy.fee_sats = 1_001;
    let error = Error::FeeTooHigh { fee_sats: 1_001 };
    assert_eq!(open(greedy, DELAY), Some(error));
}

// Receipts.

#[test]
fn a_receipt_covers_every_field() {
    let (_dir, mut wallet, mut manager) = example();
    let receipt = pay(&mut wallet, &mut manager, 1).remove(0);
    let key = wallet.channel().agreement.receipt_key;
    receipt.verify(&key).unwrap();
    let changes: [fn(&mut Obligation); 10] = [
        |o| o.request.channel.txid = Txid::all_zeros(),
        |o| o.request.channel.vout += 1,
        |o| o.request.sequence += 1,
        |o| o.request.id.push('x'),
        // The same bytes, split differently between the ID and the script.
        |o| {
            o.request.id = "p".into();
            o.request.pay_to = [b"1", o.request.pay_to.as_bytes()].concat().into();
        },
        |o| o.request.pay_to = script_of("B"),
        |o| o.request.sats += 1,
        |o| o.cumulative_sats += 1,
        |o| o.settlement_digest = TapSighash::all_zeros(),
        |o| o.settlement_txid = Txid::all_zeros(),
    ];
    for change in changes {
        let mut altered = receipt.clone();
        change(&mut altered.obligation);
        assert_ne!(altered, receipt);
        assert_eq!(altered.verify(&key), Err(Error::BadReceipt));
    }
}

#[test]
fn the_wallet_refuses_receipts_it_did_not_sign_for() {
    let (_dir, mut wallet, mut manager) = example();
    let request = wallet.request("p1", &script_of("A"), 20_000).unwrap();
    let (tx, _) = manager.propose(&request, TIP).unwrap();
    let signature = wallet.sign(&request, &tx, TIP, fixture::sign).unwrap();
    let receipt = fixture::receipt(manager.accept(&request, &signature, TIP).unwrap());

    let forged = Receipt::sign(receipt.obligation.clone(), &own_key(&[9; 32]));
    assert_eq!(wallet.receive(&forged), Err(Error::BadReceipt));
    // Signed by the operator, for less than the wallet signed away.
    let mut less = receipt.obligation.clone();
    less.cumulative_sats -= 1;
    let less = fixture::receipt(less);
    assert_eq!(wallet.receive(&less), Err(Error::BadReceipt));
    assert_eq!(wallet.state().sequence, 0);

    wallet.receive(&receipt).unwrap();
    wallet.receive(&receipt).unwrap();
    assert_eq!(wallet.receipts().count(), 1);
}

// Crashes, lost messages and rivals.

#[test]
fn a_payment_survives_a_crash_at_every_step() {
    // Nothing sent, proposal lost, signed but not sent, and receipt lost.
    for step in 0..4 {
        let (dir, mut wallet, mut manager) = example();
        let request = wallet.request("p1", &script_of("A"), 20_000).unwrap();
        let mut lost = None;
        if step >= 1 {
            let (tx, _) = manager.propose(&request, TIP).unwrap();
            if step >= 2 {
                let signature = wallet.sign(&request, &tx, TIP, fixture::sign).unwrap();
                if step == 3 {
                    lost = Some(manager.accept(&request, &signature, TIP).unwrap());
                }
            }
        }

        let (mut wallet, mut manager) = restart(&dir, wallet, manager);
        assert_eq!(wallet.pending(), (step >= 2).then_some(&request));
        if step >= 2 {
            let busy = Err(Error::PaymentPending("p1".into()));
            assert_eq!(wallet.request("p2", &script_of("B"), 1_000), busy);
            let busy = Err(Error::PaymentPending("p1".into()));
            assert_eq!(wallet.renewal_request(H + 30), busy);
            if step == 2 {
                // Nor does it sign another request for the same sequence.
                let other = Request {
                    id: "p2".into(),
                    ..request.clone()
                };
                let (tx, _) = manager.propose(&other, TIP).unwrap();
                let busy = Err(Error::PaymentPending("p1".into()));
                assert_eq!(wallet.sign(&other, &tx, TIP, never), busy);
            }
        }
        let receipt = fixture::pay(&mut wallet, &mut manager, "p1", "A", 20_000, TIP).unwrap();
        assert!(lost.is_none_or(|lost| lost == receipt.obligation));
        assert_eq!(wallet.pending(), None);
        for state in [&wallet.state(), manager.state()] {
            assert_eq!(
                (state.sequence, state.paid_to(&script_of("A"))),
                (1, 20_000)
            );
        }
    }
}

#[test]
fn the_wallet_goes_on_only_with_what_reached_the_disk() {
    let (dir, mut wallet, mut manager) = example();
    let (away, here) = (dir.with_extension("away"), dir.to_path_buf());
    let request = wallet.request("p1", &script_of("A"), 20_000).unwrap();
    let (tx, _) = manager.propose(&request, TIP).unwrap();

    fs::rename(&here, &away).unwrap();
    let signed = wallet.sign(&request, &tx, TIP, fixture::sign);
    fs::rename(&away, &here).unwrap();
    assert!(matches!(signed, Err(Error::Storage(_))));
    assert_eq!(wallet.pending(), None);

    let signature = wallet.sign(&request, &tx, TIP, fixture::sign).unwrap();
    let receipt = fixture::receipt(manager.accept(&request, &signature, TIP).unwrap());
    fs::rename(&here, &away).unwrap();
    let received = wallet.receive(&receipt);
    fs::rename(&away, &here).unwrap();
    assert!(matches!(received, Err(Error::Storage(_))));
    assert_eq!(wallet.pending(), Some(&request));
    assert_eq!(wallet.state(), State::default());
    wallet.receive(&receipt).unwrap();
    assert_eq!(wallet.state(), *manager.state());
}

#[test]
fn one_of_eight_rival_payments_wins() {
    let (dir, wallet, mut manager) = example();
    drop(wallet);
    // Eight copies of one wallet, each signing its own payment for the same sequence.
    let signed = (0..8).map(|n| {
        let copy = dir.join(format!("copy-{n}.json"));
        fs::copy(dir.join("wallet.json"), &copy).unwrap();
        let mut wallet = Wallet::open(&copy).unwrap();
        let request = wallet.request(&format!("rival-{n}"), &script_of("A"), 1_000 + n);
        let request = request.unwrap();
        let (tx, _) = manager.propose(&request, TIP).unwrap();
        let signature = wallet.sign(&request, &tx, TIP, fixture::sign).unwrap();
        (request, signature)
    });
    let signed: Vec<_> = signed.collect();

    let (request, signature) = &signed[0];
    let won = manager.accept(request, signature, TIP).unwrap();
    for (request, signature) in &signed[1..] {
        let stale = Error::StaleSequence {
            expected: 2,
            got: 1,
        };
        assert_eq!(manager.accept(request, signature, TIP), Err(stale));
    }
    // The winner's message counts once, however often it comes.
    assert_eq!(manager.accept(request, signature, TIP), Ok(won));
    let state = manager.state();
    assert_eq!((state.sequence, state.paid_to(&script_of("A"))), (1, 1_000));
}

#[test]
fn a_second_process_waits_and_then_sees_the_update() {
    let (dir, mut wallet, mut manager) = example();
    let path = dir.join("wallet.json");
    let (tell, told) = mpsc::channel();
    let waiting = std::thread::spawn(move || {
        let state = Wallet::open(&path).unwrap().state();
        tell.send(()).unwrap();
        state
    });
    let early = told.recv_timeout(Duration::from_millis(300));
    assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
    pay(&mut wallet, &mut manager, 1);
    drop(wallet);
    assert_eq!(waiting.join().unwrap().sequence, 1);
}

// The wallet's file.

#[test]
fn a_wallet_file_is_private_checked_and_never_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    drop(wallet);
    let path = dir.join("wallet.json");
    let mode = fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let again = fixture::open(&dir, DELAY, fixture::example_agreement());
    assert!(matches!(again.err(), Some(Error::Storage(_))));

    let saved = fs::read(&path).unwrap();
    let other = own_key(&[9; 32]);
    let changes: [(&str, Value); 6] = [
        ("/recovery/expiry_height", 131.into()),
        ("/recovery/scripts/unilateral_control_block", "c0".into()),
        ("/channel/policy/expiry/delay", 30.into()),
        ("/channel/funding/height", 103.into()),
        ("/user_key", secret_hex(&other).into()),
        ("/channel/policy/joint_key", hex_key(&other).into()),
    ];
    for (field, value) in changes {
        let mut json: Value = serde_json::from_slice(&saved).unwrap();
        *json.pointer_mut(field).expect(field) = value;
        fs::write(&path, json.to_string()).unwrap();
        let opened = Wallet::open(&path).err();
        assert!(matches!(opened, Some(Error::Storage(_))), "{field}");
    }
    fs::write(&path, &saved).unwrap();
    assert_eq!(Wallet::open(&path).unwrap().state().sequence, 1);
}

fn secret_hex(key: &Keypair) -> String {
    key.secret_bytes().to_lower_hex_string()
}

fn hex_key(key: &Keypair) -> String {
    key.x_only_public_key().0.to_string()
}

#[test]
fn leaving_needs_only_the_wallets_file() {
    let (dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let to = script_of("A");
    let exit = wallet.exit(to.clone(), 500).unwrap();
    drop((wallet, manager));

    let wallet = Wallet::open(&dir.join("wallet.json")).unwrap();
    assert_eq!(wallet.exit(to.clone(), 500).unwrap(), exit);
    assert_eq!(exit.output[0].value.to_sat(), 99_500);
    let broke = wallet.exit(to.clone(), 100_001);
    assert_eq!(broke, Err(Error::InsufficientFunds));
    let dust = wallet.exit(to, 99_700);
    assert_eq!(dust, Err(Error::Dust { sats: 300 }));
}

// Closing and carrying on.

#[test]
fn a_settlement_carries_on_as_a_new_channel_with_the_same_exit() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 4);
    for (round, height) in [(1, 103), (2, 104)] {
        let latest = wallet.state().sequence;
        let close = manager.close().unwrap();
        for report in [
            wallet.record_spend(&close, height).unwrap(),
            manager.record_spend(&close, height).unwrap(),
        ] {
            assert_eq!(report.spend, Spend::Settled(latest));
            assert!(report.shortfall.is_empty());
        }
        assert_eq!(wallet.channel(), manager.channel());
        let funding = wallet.channel().funding().unwrap();
        let vout = close.output.len() as u32 - 1;
        assert_eq!(funding.outpoint, OutPoint::new(close.compute_txid(), vout));
        assert_eq!(wallet.channel().policy.expiry, Expiry::Height(H));
        assert_eq!(wallet.channel().exit_height(), Ok(H + 1));
        assert_eq!(wallet.state(), State::default());
        assert_eq!((manager.closing(), manager.due()), (None, None));

        // IDs from a closed channel are still taken.
        let known = fixture::pay(&mut wallet, &mut manager, "p1", "A", 20_000, height).unwrap();
        assert_ne!(known.obligation.request.channel, funding_of(&wallet));
        let id = format!("round-{round}");
        fixture::pay(&mut wallet, &mut manager, &id, "B", 1_000, height).unwrap();
        assert_eq!(wallet.state().sequence, 1);
    }
    assert_eq!(wallet.reports(), manager.reports());
}

fn funding_of(wallet: &Wallet) -> OutPoint {
    wallet.channel().funding().unwrap().outpoint
}

#[test]
fn reconciling_names_what_each_service_is_still_owed() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let stale = manager.clone().close().unwrap();
    pay(&mut wallet, &mut manager, 4);
    let exited = wallet.exit(script_of("B"), 99_000).unwrap();
    let mut left = manager.clone();

    let unrelated = fixture::deposit(script_of("A"));
    let refused = manager.record_spend(&unrelated, 131);
    assert_eq!(refused, Err(Error::UnrelatedSpend));

    let report = manager.record_spend(&stale, 110).unwrap();
    assert_eq!((report.spend, report.latest), (Spend::Settled(1), 4));
    let short = fixture::amounts([("A", 5_000), ("B", 10_000), ("C", 10_000)]);
    assert_eq!(report.shortfall, short);
    let funding = manager.channel().funding().unwrap();
    assert_eq!(funding.value_sats, 78_760);
    assert_eq!(wallet.record_spend(&stale, 110), Ok(report));

    let report = left.record_spend(&exited, 131).unwrap();
    assert_eq!(report.spend, Spend::Exit);
    // This exit happens to pay B 1,000, which counts.
    let short = fixture::amounts([("A", 25_000), ("B", 9_000), ("C", 10_000)]);
    assert_eq!(report.shortfall, short);
    assert_eq!((&left.channel().funding, left.due()), (&None, None));
}

#[test]
fn an_unacknowledged_payment_can_still_be_settled() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let request = wallet.request("p2", &script_of("B"), 10_000).unwrap();
    let (tx, _) = manager.propose(&request, TIP).unwrap();
    let signature = wallet.sign(&request, &tx, TIP, fixture::sign).unwrap();
    manager.accept(&request, &signature, TIP).unwrap();
    let close = manager.close().unwrap();
    let report = wallet.record_spend(&close, 103).unwrap();
    assert_eq!((report.spend, report.latest), (Spend::Settled(2), 1));
    assert!(report.shortfall.is_empty());
    assert_eq!(wallet.pending(), None);
    assert_eq!(wallet.channel().funding().unwrap().value_sats, 68_760);
}

#[test]
fn an_old_backup_still_finds_the_change() {
    let (dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let backup = dir.join("backup.json");
    fs::copy(dir.join("wallet.json"), &backup).unwrap();
    fixture::pay(&mut wallet, &mut manager, "later", "B", 10_000, TIP).unwrap();
    let close = manager.close().unwrap();

    let mut restored = Wallet::open(&backup).unwrap();
    let report = restored.record_spend(&close, 103).unwrap();
    assert_eq!(report.spend, Spend::Unknown);
    let funding = restored.channel().funding().unwrap();
    assert_eq!(funding.value_sats, 68_760);
    assert_eq!(restored.channel().exit_height(), Ok(H + 1));
    let exit = restored.exit(script_of("A"), 500).unwrap();
    assert_eq!(exit.output[0].value.to_sat(), 68_260);
}

// Renewal.

#[test]
fn only_a_separate_authorization_moves_the_exit() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 4);
    for height in [0, H - 1, H, 500_000_000] {
        let refused = fixture::renew(&mut wallet, &mut manager, height, TIP);
        assert_eq!(refused, Err(Error::BadExpiry), "{height}");
    }
    let renewal = wallet.renewal_request(160).unwrap();
    let (tx, _) = manager.propose_renewal(&renewal, TIP).unwrap();
    let mut further = tx.clone();
    let mut policy = wallet.channel().policy.clone();
    policy.expiry = Expiry::Height(161);
    further.output[4].script_pubkey = policy.script_pubkey();
    let refused = wallet.sign_renewal(&renewal, &further, TIP, never);
    assert_eq!(refused, Err(Error::ChangePolicy));

    // Consent to block 160 cannot be passed off as consent to 161.
    let signature = wallet.sign_renewal(&renewal, &tx, TIP, fixture::sign);
    let signature = signature.unwrap();
    let further = Renewal {
        expiry_height: 161,
        ..renewal
    };
    let refused = manager.accept_renewal(&further, &signature, TIP);
    assert_eq!(refused, Err(Error::BadSignature));
    assert_eq!(manager.closing(), None);

    let close = fixture::renew(&mut wallet, &mut manager, 160, TIP).unwrap();
    // Agreed, so this output takes no more payments from either side.
    assert_eq!(
        wallet.request("p5", &script_of("A"), 1_000),
        Err(Error::Closing)
    );
    assert_eq!(wallet.renewal_request(170), Err(Error::Closing));
    let late = Request {
        channel: funding_of(&wallet),
        sequence: 5,
        id: "p5".into(),
        pay_to: script_of("A"),
        sats: 1_000,
    };
    assert_eq!(manager.propose(&late, TIP), Err(Error::Closing));
    // Until it confirms, the old exit stands.
    assert_eq!(wallet.channel().exit_height(), Ok(H + 1));

    for report in [
        wallet.record_spend(&close, 103).unwrap(),
        manager.record_spend(&close, 103).unwrap(),
    ] {
        assert_eq!(report.spend, Spend::Settled(4));
        assert!(report.shortfall.is_empty());
    }
    assert_eq!(wallet.channel(), manager.channel());
    assert_eq!(wallet.channel().policy.expiry, Expiry::Height(160));
    assert_eq!(wallet.channel().funding().unwrap().value_sats, 53_760);
    fixture::pay(&mut wallet, &mut manager, "p5", "A", 1_000, 103).unwrap();
}

#[test]
fn a_channel_can_be_renewed_before_its_first_payment() {
    let (_dir, mut wallet, mut manager) = example();
    let close = fixture::renew(&mut wallet, &mut manager, 160, TIP).unwrap();
    for report in [
        wallet.record_spend(&close, 103).unwrap(),
        manager.record_spend(&close, 103).unwrap(),
    ] {
        assert_eq!(report.spend, Spend::Settled(0));
    }
    assert_eq!(wallet.channel(), manager.channel());
    assert_eq!(wallet.channel().exit_height(), Ok(161));
}

#[test]
fn a_renewal_cut_short_can_be_asked_for_again() {
    let (dir, mut wallet, mut manager) = example();
    // Signed and accepted, and then nobody broadcasts it.
    let lost = fixture::renew(&mut wallet, &mut manager, 160, TIP).unwrap();
    let (mut wallet, mut manager) = restart(&dir, wallet, manager);
    let again = fixture::renew(&mut wallet, &mut manager, 160, TIP).unwrap();
    assert_eq!(again.compute_txid(), lost.compute_txid());

    let other = Renewal {
        expiry_height: 170,
        ..wallet.renewal_request(160).unwrap()
    };
    assert_eq!(manager.propose_renewal(&other, TIP), Err(Error::Closing));
}

#[test]
fn a_renewal_cannot_overtake_a_settlement() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let renewal = wallet.renewal_request(160).unwrap();
    let (tx, _) = manager.propose_renewal(&renewal, TIP).unwrap();
    let signature = wallet.sign_renewal(&renewal, &tx, TIP, fixture::sign);
    let close = manager.close().unwrap();
    let refused = manager.accept_renewal(&renewal, &signature.unwrap(), TIP);
    assert_eq!(refused, Err(Error::Closing));
    assert_eq!(manager.propose_renewal(&renewal, TIP), Err(Error::Closing));

    // The wallet agreed to block 160, but what confirmed kept the old exit.
    let report = wallet.record_spend(&close, 103).unwrap();
    assert_eq!(report.spend, Spend::Settled(1));
    assert_eq!(wallet.channel().exit_height(), Ok(H + 1));
}

#[test]
fn a_backup_from_before_a_renewal_says_it_lost_the_change() {
    let (dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 1);
    let backup = dir.join("backup.json");
    fs::copy(dir.join("wallet.json"), &backup).unwrap();
    let close = fixture::renew(&mut wallet, &mut manager, 160, TIP).unwrap();

    let mut restored = Wallet::open(&backup).unwrap();
    let before = restored.channel().clone();
    assert_eq!(restored.record_spend(&close, 103), Err(Error::LostChange));
    // It does not forget the channel, as it would if nothing were left.
    assert_eq!(*restored.channel(), before);
}

// Raising a settlement's fee. S4 pays 1,000 sats for 279 vB.

const SETTLEMENT: u64 = 279;
const BOTH: u64 = SETTLEMENT + CHILD_VSIZE;

fn fee(rate: u64, waiting: Waiting, most_sats: u64) -> Option<std::ops::RangeInclusive<u64>> {
    bump::fee(FEE_SATS, SETTLEMENT, rate, waiting, most_sats)
}

#[test]
fn the_rate_rises_as_the_expiry_comes_closer() {
    let rates = [9, 6, 5, 4, 2, 0].map(|left| bump::rate(4_000, left, 6));
    assert_eq!(rates, [4_000, 4_000, 5_000, 6_000, 8_000, 10_000]);
    // Whatever a node says, nothing overflows.
    let rate = bump::rate(u64::MAX, 0, 6);
    assert_eq!(fee(rate, Waiting::Nothing, 5_000), Some(1..=5_000));
}

#[test]
fn a_child_pays_what_both_need_and_never_more_than_allowed() {
    // 10 sat/vB for both, of which the settlement pays 1,000 sats itself.
    let all = BOTH * 10 - FEE_SATS;
    assert_eq!(fee(10_000, Waiting::Nothing, 50_000), Some(1..=all));
    assert_eq!(fee(10_000, Waiting::Nothing, 2_000), Some(1..=2_000));
    // Nobody is owed anything, or the settlement pays enough alone.
    assert_eq!(fee(10_000, Waiting::Nothing, 0), None);
    assert_eq!(fee(2_000, Waiting::Nothing, 50_000), None);
}

#[test]
fn a_waiting_child_is_replaced_only_by_one_that_is_worth_it() {
    let waiting = |child| Waiting::Settlement {
        fee_sats: FEE_SATS + child,
        vsize: BOTH,
    };
    let all = BOTH * 10 - FEE_SATS;
    assert_eq!(fee(10_000, waiting(all), 50_000), None);
    // A little short: then at least a tenth more, and something for its relay.
    let (tenth, relay) = ((all - 1) + (all - 1).div_ceil(10), 1_000 + CHILD_VSIZE);
    assert_eq!(fee(10_000, waiting(all - 1), 50_000), Some(tenth..=tenth));
    assert_eq!(fee(10_000, waiting(1_000), 50_000), Some(relay..=all));
    // It pays all that is allowed already.
    assert_eq!(fee(10_000, waiting(2_000), 2_000), None);
    // The settlement waits alone.
    let alone = Waiting::Settlement {
        fee_sats: FEE_SATS,
        vsize: SETTLEMENT,
    };
    assert_eq!(fee(10_000, alone, 50_000), Some(1..=all));
}

#[test]
fn an_exit_is_outbid_or_left_alone() {
    let exit = |fee_sats, vsize| Waiting::Rival { fee_sats, vsize };
    // It costs 3.57 sat/vB, which both together have to beat by a tenth.
    let least = (550 * BOTH).div_ceil(140) - FEE_SATS;
    let at_the_least = fee(1_000, exit(500, 140), 50_000);
    assert_eq!(at_the_least, Some(least..=least));
    // A large one has to be beaten in all.
    let least = 5_000 + BOTH - FEE_SATS;
    let at_the_least = fee(1_000, exit(5_000, 10_000), 50_000);
    assert_eq!(at_the_least, Some(least..=least));
    assert_eq!(fee(50_000, exit(500, 140), 500), None);
}

#[test]
fn a_child_takes_the_smallest_coin_that_is_enough() {
    let (_dir, mut wallet, mut manager) = example();
    pay(&mut wallet, &mut manager, 4);
    let settlement = manager.close().unwrap();
    assert_eq!(manager.owed_sats(), 45_000);
    let key = fixture::fee_key();
    let coin = |n: u8, sats| Coin {
        outpoint: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
        sats,
    };
    let coins = [
        coin(1, 50_000),
        coin(2, 3_090),
        coin(3, 3_089),
        coin(4, 200),
    ];
    let child = |coins: &[Coin], fee| bump::child(&settlement, coins, &fee, &key);

    let tx = child(&coins, 1..=3_000).unwrap();
    assert_eq!(tx.vsize() as u64, CHILD_VSIZE);
    let anchor = OutPoint::new(settlement.compute_txid(), 0);
    let spends: Vec<_> = tx.input.iter().map(|i| i.previous_output).collect();
    assert_eq!(spends, [anchor, coins[1].outpoint]);
    assert_eq!(tx.output.len(), 1);
    assert_eq!(tx.output[0].script_pubkey, bump::script(&key));
    // The coin and the anchor, less the fee.
    assert_eq!(tx.output[0].value.to_sat(), 330);

    // None is enough: the largest pays what it can, as long as nodes would take that.
    let tx = child(&coins[1..], 1..=9_000).unwrap();
    assert_eq!(tx.input[1].previous_output, coins[1].outpoint);
    assert_eq!(tx.output[0].value.to_sat(), 330);
    assert_eq!(child(&coins[1..], 3_001..=9_000), None);
    assert_eq!(child(&coins[3..], 200..=9_000), None);
    assert_eq!(child(&[], 1..=9_000), None);
}
