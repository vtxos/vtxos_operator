//! Everything that can be checked without a node.

use std::fs;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{constants, Keypair, Message, XOnlyPublicKey, SECP256K1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighash, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash};
use bitcoin::{Amount, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxOut, Txid};
use serde_json::Value;

use channel::fixture::{self, TempDir, DELAY, DEPOSIT_SATS, FEE_SATS, PAYMENTS, SEEDS};
use channel::joint::{JointKey, KeyGen};
use channel::policy::{Expiry, NUMS};
use channel::{
    own_key, Agreement, Answer, Channel, Error, Obligation, Operator, Proposal, Receipt, Renewal,
    Request, SignedRequest, Spend, State, Wallet,
};

const TIP: u32 = 102;
const H: u32 = 130;

fn example() -> (TempDir, Wallet, Operator) {
    let dir = TempDir::new().unwrap();
    let (wallet, operator) = fixture::boarded(&dir, fixture::example_agreement()).unwrap();
    (dir, wallet, operator)
}

/// Pays the first `count` of S1 to S4.
fn pay(wallet: &mut Wallet, operator: &mut Operator, count: usize) -> Vec<Receipt> {
    let pay = |(n, (service, sats))| {
        channel::pay(wallet, operator, &format!("p{n}"), service, sats, TIP).unwrap()
    };
    (1..).zip(PAYMENTS).take(count).map(pay).collect()
}

fn propose(operator: &mut Operator, request: &Request) -> Proposal {
    match operator.propose(request, TIP).unwrap() {
        Answer::Proposal(proposal) => proposal,
        Answer::Receipt(_) => panic!("already paid"),
    }
}

fn reopen(dir: &TempDir) -> (Wallet, Operator) {
    (
        Wallet::open(&dir.join("wallet.json")).unwrap(),
        Operator::open(&dir.join("operator.json")).unwrap(),
    )
}

/// The wallet's half of the joint key, which the seeds fix.
fn wallet_joint() -> JointKey {
    let [wallet, operator] = SEEDS.map(KeyGen::new);
    let dealt = operator.deal(&wallet.package).unwrap();
    wallet.finish(&operator.package, &dealt).unwrap()
}

fn script_of(service: &str) -> ScriptBuf {
    fixture::example_agreement().registry.payouts[service].clone()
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
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    let boarding = wallet.channel().clone();
    let close = operator.close(None).unwrap();
    wallet.confirm(&close, 103).unwrap();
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
    let (wallet, _operator) =
        channel::open(&dir, SEEDS, DELAY, fixture::example_agreement()).unwrap();
    let boarding = wallet.channel();
    assert_eq!(boarding.exit_height(), Err(Error::NotFunded));
    let deposit = fixture::deposit(boarding.policy.script_pubkey());
    for (height, exit) in [(102, 131), (1_542, 1_571)] {
        let funded = boarding.fund(&deposit, height).unwrap();
        assert_eq!(funded.exit_height(), Ok(exit));
        assert_eq!(funded.expiry_height(), Ok(exit - 1));
        assert_eq!(funded.fund(&deposit, height), Err(Error::WrongFunding));
    }
    let stranger = fixture::deposit(script_of("A"));
    assert_eq!(boarding.fund(&stranger, 102), Err(Error::WrongFunding));
}

// Key generation.

#[test]
fn both_sides_make_the_same_joint_key() {
    // Enough keys and nonces for both parities of each to come up.
    for n in 2..18 {
        let [wallet, operator] = [[1; 32], [n; 32]].map(|seed| KeyGen::new(&seed));
        let to_wallet = operator.deal(&wallet.package).unwrap();
        let to_operator = wallet.deal(&operator.package).unwrap();
        let packages = (wallet.package.clone(), operator.package.clone());
        let wallet = wallet.finish(&packages.1, &to_wallet).unwrap();
        let operator = operator.finish(&packages.0, &to_operator).unwrap();
        assert_eq!(wallet.public(), operator.public());

        let digest = TapSighash::from_byte_array([7; 32]);
        let (round, commitment) = operator.open(digest);
        let half = wallet.answer(digest, &commitment).unwrap();
        let signature = operator.finish(round, &half).unwrap();
        SECP256K1
            .verify_schnorr(&signature, &Message::from(digest), &wallet.public())
            .unwrap();
    }
}

#[test]
fn key_generation_refuses_anything_altered() {
    let [wallet, operator, other] = [[1; 32], [2; 32], [3; 32]].map(|seed| KeyGen::new(&seed));
    let refused = |reason: &str| Some(Error::KeyGeneration(reason.into()));

    let mut commitment = operator.package.clone();
    commitment.commitment = other.package.commitment.clone();
    let proof = "invalid proof of knowledge";
    assert_eq!(wallet.deal(&commitment).err(), refused(proof));

    let mut altered = operator.package.clone();
    altered.proof_of_knowledge = other.package.proof_of_knowledge.clone();
    assert_eq!(wallet.deal(&altered).err(), refused(proof));

    let mut long = operator.package.clone();
    long.commitment.coeffs.push(long.commitment.coeffs[0]);
    let points = "a 2-of-2 commitment has two points";
    assert_eq!(wallet.deal(&long).err(), refused(points));
    long.commitment.coeffs.clear();
    assert_eq!(wallet.deal(&long).err(), refused(points));

    let reflected = wallet.package.clone();
    let own = "this is our own package";
    assert_eq!(wallet.deal(&reflected).err(), refused(own));

    // The share meant for someone else.
    let stray = operator.deal(&other.package).unwrap();
    let finished = wallet.finish(&operator.package, &stray);
    assert_eq!(finished.err(), refused("invalid secret share"));
}

#[test]
fn the_unchecked_key_in_a_package_is_ignored() {
    let [wallet, operator, other] = [[1; 32], [2; 32], [3; 32]].map(|seed| KeyGen::new(&seed));
    let honest = wallet.deal(&operator.package).unwrap();
    let mut package = operator.package.clone();
    package.verifying_key = other.package.verifying_key.clone();
    let dealt = wallet.deal(&package).unwrap();
    assert_eq!(dealt.to_json(), honest.to_json());
}

// The example channel.

#[test]
fn s1_to_s4_match_the_table() {
    let (_dir, mut wallet, mut operator) = example();
    let rows = [
        (79_000, [20_000, 0, 0], 180),
        (69_000, [20_000, 10_000, 0], 223),
        (59_000, [20_000, 10_000, 10_000], 266),
        (54_000, [25_000, 10_000, 10_000], 266),
    ];
    let outpoint = wallet.channel().funding().unwrap().outpoint;
    for (n, ((service, sats), (change, paid, vsize))) in PAYMENTS.iter().zip(rows).enumerate() {
        let id = format!("p{n}");
        channel::pay(&mut wallet, &mut operator, &id, service, *sats, TIP).unwrap();
        let state = wallet.state();
        assert_eq!(state, operator.state());
        assert_eq!(state.sequence, n as u64 + 1);
        assert_eq!(["A", "B", "C"].map(|s| state.paid_to(s)), paid);

        let tx = wallet.channel().settlement(&state, H).unwrap();
        // Every state spends the deposit itself, never the change of the state before.
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, outpoint);
        assert_eq!(wallet.channel().signed_vsize(&tx), vsize);
        let (last, services) = tx.output.split_last().unwrap();
        assert_eq!(last.value.to_sat(), change);
        assert_eq!(
            services.len(),
            paid.iter().filter(|sats| **sats > 0).count()
        );
        assert!(services.is_sorted_by(|a, b| a.script_pubkey < b.script_pubkey));
        assert_eq!(change + paid.iter().sum::<u64>() + FEE_SATS, DEPOSIT_SATS);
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
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 3);
    let request = wallet.request("s4", "A", 5_000).unwrap();
    let honest = propose(&mut operator, &request);

    let stranger = fixture::service_key("nobody").x_only_public_key().0;
    let stranger = ScriptBuf::new_p2tr(SECP256K1, stranger, None);
    let boarding = wallet.channel().policy.clone();
    let mut later = boarding.clone();
    later.expiry = Expiry::Height(H + 1);
    let mut earlier = boarding.clone();
    earlier.expiry = Expiry::Height(H - 1);
    let change_script = honest.tx.output[3].script_pubkey.clone();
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
                shift(&mut tx.output[3].value, -330);
                let script_pubkey = stranger.clone();
                let value = Amount::from_sat(330);
                tx.output.insert(
                    0,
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
                tx.output.insert(0, half);
            }),
            Error::DuplicateOutput,
        ),
        (
            "change that is not last",
            Box::new(|tx| tx.output.swap(0, 3)),
            unexpected(&change_script),
        ),
        (
            "an extended expiry",
            Box::new(|tx| tx.output[3].script_pubkey = later.script_pubkey()),
            Error::ChangePolicy,
        ),
        (
            "a shortened expiry",
            Box::new(|tx| tx.output[3].script_pubkey = earlier.script_pubkey()),
            Error::ChangePolicy,
        ),
        (
            "a fresh relative delay",
            Box::new(|tx| tx.output[3].script_pubkey = boarding.script_pubkey()),
            Error::ChangePolicy,
        ),
        (
            "change to someone else",
            Box::new(|tx| tx.output[3].script_pubkey = stranger.clone()),
            Error::ChangePolicy,
        ),
        (
            "a decreased balance",
            Box::new(|tx| {
                shift(&mut output_of(tx, "B").value, -1);
                shift(&mut tx.output[3].value, 1);
            }),
            Error::BalanceDecreased("B".into()),
        ),
        (
            "a dropped service",
            Box::new(|tx| {
                shift(&mut tx.output[3].value, 10_000);
                let script = script_of("C");
                tx.output.retain(|o| o.script_pubkey != script);
            }),
            Error::BalanceDecreased("C".into()),
        ),
        (
            "a larger increment",
            Box::new(|tx| {
                shift(&mut output_of(tx, "A").value, 1);
                shift(&mut tx.output[3].value, -1);
            }),
            Error::WrongIncrement("A".into()),
        ),
        (
            "a smaller increment",
            Box::new(|tx| {
                shift(&mut output_of(tx, "A").value, -1);
                shift(&mut tx.output[3].value, 1);
            }),
            Error::WrongIncrement("A".into()),
        ),
        (
            "an increment to another service",
            Box::new(|tx| {
                shift(&mut output_of(tx, "C").value, 10);
                shift(&mut tx.output[3].value, -10);
            }),
            Error::WrongIncrement("C".into()),
        ),
        (
            "an excess fee",
            Box::new(|tx| shift(&mut tx.output[3].value, -1)),
            Error::WrongFee,
        ),
        (
            "a smaller fee",
            Box::new(|tx| shift(&mut tx.output[3].value, 1)),
            Error::WrongFee,
        ),
        (
            "amounts that overflow",
            Box::new(|tx| tx.output[3].value = Amount::from_sat(u64::MAX)),
            Error::WrongFee,
        ),
        (
            "outputs out of order",
            Box::new(|tx| tx.output.swap(0, 1)),
            Error::OutputOrder,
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
        change(&mut altered.tx);
        assert_eq!(wallet.sign(&request, &altered, TIP), Err(error), "{what}");
        assert_eq!(wallet.pending(), None, "{what}");
    }
    wallet.sign(&request, &honest, TIP).unwrap();
}

// What the operator refuses to accept.

#[test]
fn the_operator_refuses_bad_requests() {
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 2);
    let good = wallet.request("s3", "C", 10_000).unwrap();
    let change = |change: fn(&mut Request)| {
        let mut request = good.clone();
        change(&mut request);
        request
    };
    let cases = [
        (change(|r| r.channel.vout += 1), Error::WrongChannel),
        (change(|r| r.registry_version += 1), Error::WrongRegistry),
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
        (
            change(|r| r.service = "D".into()),
            Error::UnknownService("D".into()),
        ),
        (change(|r| r.sats = 0), Error::ZeroIncrement),
        (
            change(|r| (r.service, r.sats) = ("A".into(), u64::MAX)),
            Error::Overflow,
        ),
        (change(|r| r.sats = 69_001), Error::InsufficientFunds),
        (change(|r| r.sats = 69_000), Error::Dust { sats: 0 }),
        (
            change(|r| r.id = "p1".into()),
            Error::ReusedRequestId("p1".into()),
        ),
    ];
    let proposal = propose(&mut operator, &good);
    let signed = wallet.sign(&good, &proposal, TIP).unwrap();
    for (request, error) in cases {
        let refused = operator.propose(&request, TIP).err();
        assert_eq!(refused, Some(error.clone()), "{request:?}");
        // The same checks run again on the signed message, which need not match the proposal.
        let half = signed.half.clone();
        let refused = operator.accept(&SignedRequest { request, half }, TIP);
        assert_eq!(refused, Err(error));
    }
    assert_eq!(operator.state().sequence, 2);

    // An amount below zero cannot be written down in the first place.
    let json = serde_json::to_string(&good).unwrap();
    let negative = json.replace("\"sats\":10000", "\"sats\":-10000");
    assert_ne!(negative, json);
    assert!(serde_json::from_str::<Request>(&negative).is_err());
}

#[test]
fn a_request_id_means_one_payment() {
    let (_dir, mut wallet, mut operator) = example();
    let first = pay(&mut wallet, &mut operator, 1).remove(0);
    let again = channel::pay(&mut wallet, &mut operator, "p1", "A", 20_000, TIP).unwrap();
    assert_eq!(again, first);
    assert_eq!(wallet.state().paid_to("A"), 20_000);

    let reused = Err(Error::ReusedRequestId("p1".into()));
    assert_eq!(wallet.request("p1", "A", 20_001), reused);
    assert_eq!(wallet.request("p1", "B", 20_000), reused);
    // The operator enforces it too, for a wallet that does not.
    let altered = Request {
        sats: 20_001,
        ..first.obligation.request.clone()
    };
    let reused = Some(Error::ReusedRequestId("p1".into()));
    assert_eq!(operator.propose(&altered, TIP).err(), reused);
}

#[test]
fn only_a_half_made_for_this_digest_is_accepted() {
    let (_dir, mut wallet, mut operator) = example();
    let request = wallet.request("p1", "A", 20_000).unwrap();
    let accept = |operator: &mut Operator, digest: &dyn Fn(&Proposal) -> TapSighash| {
        let proposal = propose(operator, &request);
        let half = wallet_joint().answer(digest(&proposal), &proposal.commitment);
        let request = request.clone();
        let half = half.unwrap();
        operator.accept(&SignedRequest { request, half }, TIP)
    };
    let channel = wallet.channel().clone();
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
    for mode in [
        TapSighashType::All,
        TapSighashType::None,
        TapSighashType::Single,
        TapSighashType::AllPlusAnyoneCanPay,
        TapSighashType::NonePlusAnyoneCanPay,
        TapSighashType::SinglePlusAnyoneCanPay,
    ] {
        let refused = accept(&mut operator, &|p| digest(&p.tx, mode));
        assert_eq!(refused, Err(Error::InvalidShare), "{mode}");
    }
    let another = |p: &Proposal| {
        let mut tx = p.tx.clone();
        shift(&mut tx.output[1].value, 1);
        digest(&tx, TapSighashType::Default)
    };
    assert_eq!(accept(&mut operator, &another), Err(Error::InvalidShare));
    assert_eq!(operator.state(), State::default());

    // A half made for one payment, sent with another under the same ID.
    let proposal = propose(&mut operator, &request);
    let half = wallet_joint().answer(
        digest(&proposal.tx, TapSighashType::Default),
        &proposal.commitment,
    );
    let moved = SignedRequest {
        request: Request {
            sats: 30_000,
            ..request.clone()
        },
        half: half.unwrap(),
    };
    assert_eq!(operator.accept(&moved, TIP), Err(Error::NoOpenRound));
    assert_eq!(operator.state(), State::default());

    // An altered share, and one made for an earlier proposal of the same payment.
    let proposal = propose(&mut operator, &request);
    let signed = wallet.sign(&request, &proposal, TIP).unwrap();
    let mut altered = signed.clone();
    altered.half.share[31] ^= 1;
    assert_eq!(operator.accept(&altered, TIP), Err(Error::InvalidShare));
    // The failed attempt used up the operator's nonce.
    assert_eq!(operator.accept(&signed, TIP), Err(Error::NoOpenRound));
    propose(&mut operator, &request);
    assert_eq!(operator.accept(&signed, TIP), Err(Error::InvalidShare));
    assert_eq!(operator.state(), State::default());

    accept(&mut operator, &|p| digest(&p.tx, TapSighashType::Default)).unwrap();
}

#[test]
fn closing_stops_payments_but_not_lost_receipts() {
    let (_dir, mut wallet, mut operator) = example();
    assert_eq!(operator.close(None), Err(Error::NothingToSettle));
    assert!(!operator.closing());
    let first = pay(&mut wallet, &mut operator, 1).remove(0);

    let request = wallet.request("p2", "B", 10_000).unwrap();
    let proposal = propose(&mut operator, &request);
    let signed = wallet.sign(&request, &proposal, TIP).unwrap();
    operator.close(None).unwrap();
    assert_eq!(operator.accept(&signed, TIP), Err(Error::Closing));
    assert_eq!(operator.propose(&request, TIP).err(), Some(Error::Closing));
    let known = operator.propose(&first.obligation.request, TIP).unwrap();
    assert!(matches!(known, Answer::Receipt(receipt) if receipt == first));
}

// Limits.

/// Makes `count` payments and expects both sides, each on its own, to refuse the next.
fn stops_after(agreement: Agreement, count: usize, sats: u64, error: Error) {
    let services: Vec<String> = agreement.registry.payouts.keys().cloned().collect();
    let dir = TempDir::new().unwrap();
    let (mut wallet, mut operator) = fixture::boarded(&dir, agreement).unwrap();
    // Any proposal will do: the wallet must refuse before it compares transactions.
    let request = wallet.request("any", &services[0], 1_000).unwrap();
    let any = propose(&mut operator, &request);
    for (n, service) in services.iter().take(count).enumerate() {
        let id = format!("p{n}");
        channel::pay(&mut wallet, &mut operator, &id, service, sats, TIP).unwrap();
    }
    let request = wallet.request("one more", &services[count], sats).unwrap();
    assert_eq!(operator.propose(&request, TIP).err(), Some(error.clone()));
    assert_eq!(wallet.sign(&request, &any, TIP), Err(error));
}

#[test]
fn payments_stop_at_the_feerate_floor() {
    let agreement = fixture::agreement(&fixture::numbered_services(21));
    let error = Error::FeerateTooLow {
        fee_sats: 1_000,
        vsize: 1_040,
    };
    stops_after(agreement, 20, 500, error);
}

#[test]
fn payments_stop_at_the_size_limit() {
    let mut agreement = fixture::agreement(&fixture::numbered_services(44));
    agreement.fee_sats = 5_000;
    agreement.limits.max_fee_sats = 5_000;
    stops_after(agreement, 43, 500, Error::TooLarge { vsize: 2_029 });
}

#[test]
fn payments_stop_before_any_output_is_dust() {
    // 99,000 to spend: this leaves 329 in change, then pays a service 329.
    let agreement = fixture::example_agreement();
    for sats in [98_671, 329] {
        stops_after(agreement.clone(), 0, sats, Error::Dust { sats: 329 });
    }
    let (_dir, mut wallet, mut operator) = example();
    channel::pay(&mut wallet, &mut operator, "p1", "A", 330, TIP).unwrap();
    channel::pay(&mut wallet, &mut operator, "p2", "A", 98_340, TIP).unwrap();
    let close = operator.close(None).unwrap();
    assert_eq!(close.output[1].value.to_sat(), 330);

    // Nodes want more in an output that costs more to spend, whatever the configured minimum.
    let mut agreement = agreement;
    let old_style = ScriptBuf::new_p2pkh(&PubkeyHash::all_zeros());
    agreement.registry.payouts.insert("A".into(), old_style);
    stops_after(agreement, 0, 545, Error::Dust { sats: 545 });
}

#[test]
fn payments_stop_near_the_expiry() {
    let (_dir, mut wallet, mut operator) = example();
    let request = wallet.request("p1", "A", 20_000).unwrap();
    let error = Error::TooCloseToExpiry { blocks_left: 5 };
    let proposal = propose(&mut operator, &request);
    assert_eq!(wallet.sign(&request, &proposal, H - 5), Err(error.clone()));
    assert_eq!(operator.propose(&request, H - 5).err(), Some(error.clone()));
    let signed = wallet.sign(&request, &proposal, H - 6).unwrap();
    assert_eq!(operator.accept(&signed, H - 5), Err(error));
    let proposal = propose(&mut operator, &request);
    let signed = wallet.sign(&request, &proposal, H - 6).unwrap();
    operator.accept(&signed, H - 6).unwrap();
    // Far past the expiry, the subtraction must not wrap.
    let late = operator.propose(&wallet_next(&wallet, &signed), H + 1_000);
    assert_eq!(late.err(), Some(Error::TooCloseToExpiry { blocks_left: 0 }));
}

fn wallet_next(wallet: &Wallet, signed: &SignedRequest) -> Request {
    assert_eq!(wallet.pending(), Some(signed));
    Request {
        id: "next".into(),
        sequence: signed.request.sequence + 1,
        ..signed.request.clone()
    }
}

#[test]
fn terms_that_cannot_work_are_refused_before_boarding() {
    let open = |agreement, delay| {
        let dir = TempDir::new().unwrap();
        let opened = channel::open(&dir, SEEDS, delay, agreement);
        assert!(!dir.join("wallet.json").exists() || opened.is_ok());
        opened.err()
    };
    let good = fixture::example_agreement();
    assert_eq!(open(good.clone(), DELAY), None);
    assert_eq!(open(good.clone(), 0), Some(Error::BadExpiry));
    let mut greedy = good.clone();
    greedy.fee_sats = 1_001;
    let error = Error::FeeTooHigh { fee_sats: 1_001 };
    assert_eq!(open(greedy, DELAY), Some(error));
    let mut shared = good;
    let script = shared.registry.payouts["A"].clone();
    shared.registry.payouts.insert("B".into(), script);
    assert_eq!(open(shared, DELAY), Some(Error::DuplicateOutput));
}

#[test]
fn an_operator_cannot_start_with_someone_elses_receipt_key() {
    let mut agreement = fixture::example_agreement();
    agreement.receipt_key = own_key(&[9; 32]).x_only_public_key().0;
    let dir = TempDir::new().unwrap();
    let opened = channel::open(&dir, SEEDS, DELAY, agreement);
    assert_eq!(opened.err(), Some(Error::BadReceipt));
}

// Receipts, and what the wallet is never told.

#[test]
fn a_receipt_covers_every_field() {
    let (_dir, mut wallet, mut operator) = example();
    let receipt = pay(&mut wallet, &mut operator, 1).remove(0);
    let key = wallet.channel().agreement.receipt_key;
    receipt.verify(&key).unwrap();
    let changes: [fn(&mut Obligation); 11] = [
        |o| o.request.channel.txid = Txid::all_zeros(),
        |o| o.request.channel.vout += 1,
        |o| o.request.registry_version += 1,
        |o| o.request.sequence += 1,
        |o| o.request.id.push('x'),
        // The same bytes, split differently between the two strings.
        |o| (o.request.id, o.request.service) = ("p".into(), "1A".into()),
        |o| o.request.service = "B".into(),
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
    let (_dir, mut wallet, mut operator) = example();
    let request = wallet.request("p1", "A", 20_000).unwrap();
    let proposal = propose(&mut operator, &request);
    let signed = wallet.sign(&request, &proposal, TIP).unwrap();
    let receipt = operator.accept(&signed, TIP).unwrap();

    let forged = Receipt::sign(receipt.obligation.clone(), &own_key(&[9; 32]));
    assert_eq!(wallet.receive(&forged), Err(Error::BadReceipt));
    // Signed by the operator, for less than the wallet signed away.
    let mut less = receipt.obligation.clone();
    less.cumulative_sats -= 1;
    let less = Receipt::sign(less, &own_key(SEEDS[1]));
    assert_eq!(wallet.receive(&less), Err(Error::BadReceipt));
    assert_eq!(wallet.state().sequence, 0);

    wallet.receive(&receipt).unwrap();
    wallet.receive(&receipt).unwrap();
    assert_eq!(wallet.receipts().count(), 1);
}

#[test]
fn the_wallet_never_sees_the_operators_secrets() {
    let (dir, mut wallet, mut operator) = example();
    let mut sent = String::new();
    for (n, (service, sats)) in PAYMENTS.into_iter().enumerate() {
        let request = wallet.request(&format!("p{n}"), service, sats).unwrap();
        let answer = operator.propose(&request, TIP).unwrap();
        sent += &serde_json::to_string(&answer).unwrap();
        let Answer::Proposal(proposal) = answer else {
            panic!("already paid")
        };
        let signed = wallet.sign(&request, &proposal, TIP).unwrap();
        let receipt = operator.accept(&signed, TIP).unwrap();
        sent += &serde_json::to_string(&receipt).unwrap();
        wallet.receive(&receipt).unwrap();
    }
    sent += &fs::read_to_string(dir.join("wallet.json")).unwrap();

    let operator: Value =
        serde_json::from_slice(&fs::read(dir.join("operator.json")).unwrap()).unwrap();
    let key: Value = serde_json::from_str(operator["joint"]["key"].as_str().unwrap()).unwrap();
    let mut secrets = vec![&key["secretShare"], &operator["receipt_key"]];
    let accepted = operator["accepted"].as_array().unwrap();
    assert_eq!(accepted.len(), 4);
    secrets.extend(accepted.iter().map(|a| &a["signature"]));
    for secret in secrets {
        let secret = secret.as_str().unwrap();
        assert!(secret.len() >= 64);
        assert!(!sent.contains(secret));
        // Nor either half of a signature on its own.
        assert!(!sent.contains(&secret[secret.len() - 64..]));
    }
}

// Crashes, lost messages and races.

#[test]
fn a_payment_survives_a_crash_at_every_step() {
    // Nothing sent, proposal lost, signed but not sent, and receipt lost.
    for step in 0..4 {
        let (dir, mut wallet, mut operator) = example();
        let request = wallet.request("p1", "A", 20_000).unwrap();
        let mut lost = None;
        if step >= 1 {
            let proposal = propose(&mut operator, &request);
            if step >= 2 {
                let signed = wallet.sign(&request, &proposal, TIP).unwrap();
                if step == 3 {
                    lost = Some(operator.accept(&signed, TIP).unwrap());
                }
            }
        }
        drop((wallet, operator));

        let (mut wallet, mut operator) = reopen(&dir);
        assert_eq!(wallet.pending().is_some(), step >= 2);
        if let Some(pending) = wallet.pending().cloned() {
            let busy = Err(Error::PaymentPending("p1".into()));
            assert_eq!(wallet.request("p2", "B", 1_000), busy);
            let busy = Err(Error::PaymentPending("p1".into()));
            assert_eq!(wallet.authorize_renewal(H + 30), busy);
            if step == 2 {
                // Nor does it sign another request for the same sequence.
                let other = Request {
                    id: "p2".into(),
                    ..request.clone()
                };
                let proposal = propose(&mut operator, &other);
                let busy = Err(Error::PaymentPending("p1".into()));
                assert_eq!(wallet.sign(&other, &proposal, TIP), busy);
                // The restarted operator has lost its nonce and must be asked again.
                assert_eq!(operator.accept(&pending, TIP), Err(Error::NoOpenRound));
            }
        }
        let receipt = channel::pay(&mut wallet, &mut operator, "p1", "A", 20_000, TIP).unwrap();
        assert!(lost.is_none_or(|lost| lost == receipt));
        assert_eq!(wallet.pending(), None);
        for state in [wallet.state(), operator.state()] {
            assert_eq!((state.sequence, state.paid_to("A")), (1, 20_000));
        }
    }
}

#[test]
fn nothing_happens_unless_it_reaches_the_disk() {
    let (dir, mut wallet, mut operator) = example();
    let (away, here) = (dir.with_extension("away"), dir.to_path_buf());
    let request = wallet.request("p1", "A", 20_000).unwrap();
    let proposal = propose(&mut operator, &request);

    fs::rename(&here, &away).unwrap();
    let signed = wallet.sign(&request, &proposal, TIP);
    fs::rename(&away, &here).unwrap();
    assert!(matches!(signed, Err(Error::Storage(_))));
    assert_eq!(wallet.pending(), None);

    let signed = wallet.sign(&request, &proposal, TIP).unwrap();
    fs::rename(&here, &away).unwrap();
    let receipt = operator.accept(&signed, TIP);
    let closed = operator.close(None);
    fs::rename(&away, &here).unwrap();
    assert!(matches!(receipt, Err(Error::Storage(_))));
    assert_eq!(closed, Err(Error::NothingToSettle));
    assert_eq!(operator.state(), State::default());

    channel::pay(&mut wallet, &mut operator, "p1", "A", 20_000, TIP).unwrap();
    fs::rename(&here, &away).unwrap();
    let closed = operator.close(None);
    fs::rename(&away, &here).unwrap();
    assert!(matches!(closed, Err(Error::Storage(_))));
    assert!(!operator.closing());
}

#[test]
fn one_of_eight_racing_payments_wins() {
    let (dir, wallet, mut operator) = example();
    drop(wallet);
    // Eight copies of one wallet, each signing its own payment for the same sequence.
    let signed: Vec<SignedRequest> = (0..8)
        .map(|n| {
            let copy = dir.join(format!("copy-{n}.json"));
            fs::copy(dir.join("wallet.json"), &copy).unwrap();
            let mut wallet = Wallet::open(&copy).unwrap();
            let request = wallet.request(&format!("race-{n}"), "A", 1_000 + n);
            let request = request.unwrap();
            let proposal = propose(&mut operator, &request);
            wallet.sign(&request, &proposal, TIP).unwrap()
        })
        .collect();

    let operator = Mutex::new(operator);
    let results = race(&operator, &signed);
    let stale = Error::StaleSequence {
        expected: 2,
        got: 1,
    };
    let winners: Vec<&Receipt> = results.iter().flatten().collect();
    assert_eq!(winners.len(), 1);
    let losers = results.iter().filter(|r| **r == Err(stale.clone()));
    assert_eq!(losers.count(), 7);
    let winner = winners[0].obligation.request.clone();
    assert_eq!(operator.lock().unwrap().state().paid_to("A"), winner.sats);

    // Eight copies of the winning message all get the one receipt.
    let won = signed.iter().find(|s| s.request == winner).unwrap();
    let results = race(&operator, &vec![won.clone(); 8]);
    assert!(results.iter().all(|r| r.as_ref() == Ok(winners[0])));
    assert_eq!(operator.lock().unwrap().state().sequence, 1);
}

/// Sends every message from a thread of its own.
fn race(operator: &Mutex<Operator>, signed: &[SignedRequest]) -> Vec<Result<Receipt, Error>> {
    std::thread::scope(|scope| {
        let accept = |signed| scope.spawn(move || operator.lock().unwrap().accept(signed, TIP));
        let threads: Vec<_> = signed.iter().map(accept).collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn a_second_process_waits_and_then_sees_the_update() {
    let (dir, mut wallet, mut operator) = example();
    let path = dir.join("operator.json");
    let (tell, told) = mpsc::channel();
    let waiting = std::thread::spawn(move || {
        let state = Operator::open(&path).unwrap().state();
        tell.send(()).unwrap();
        state
    });
    let early = told.recv_timeout(Duration::from_millis(300));
    assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
    pay(&mut wallet, &mut operator, 1);
    drop(operator);
    assert_eq!(waiting.join().unwrap().sequence, 1);
}

// The wallet's file.

#[test]
fn a_wallet_file_is_private_checked_and_never_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    drop((wallet, operator));
    let path = dir.join("wallet.json");
    for file in ["wallet.json", "operator.json"] {
        let mode = fs::metadata(dir.join(file)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let again = channel::open(&dir, SEEDS, DELAY, fixture::example_agreement());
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
fn leaving_needs_neither_the_operator_nor_the_joint_key() {
    let (dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    let to = script_of("A");
    let refund = wallet.refund(to.clone(), 500).unwrap();
    drop((wallet, operator));
    fs::remove_file(dir.join("operator.json")).unwrap();
    let path = dir.join("wallet.json");
    let mut json: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    json["joint"] = Value::Null;
    fs::write(&path, json.to_string()).unwrap();

    let wallet = Wallet::open(&path).unwrap();
    assert_eq!(wallet.refund(to.clone(), 500).unwrap(), refund);
    assert_eq!(refund.output[0].value.to_sat(), 99_500);
    let broke = wallet.refund(to.clone(), 100_001);
    assert_eq!(broke, Err(Error::InsufficientFunds));
    let dust = wallet.refund(to, 99_700);
    assert_eq!(dust, Err(Error::Dust { sats: 300 }));
}

// Closing and carrying on.

#[test]
fn a_settlement_carries_on_as_a_new_channel_with_the_same_exit() {
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 4);
    for (round, height) in [(1, 103), (2, 104)] {
        let latest = wallet.state().sequence;
        let close = operator.close(None).unwrap();
        for report in [
            wallet.confirm(&close, height).unwrap(),
            operator.confirm(&close, height).unwrap(),
        ] {
            assert_eq!(report.spend, Spend::Settled(latest));
            assert!(report.shortfall.is_empty());
        }
        assert_eq!(wallet.channel(), operator.channel());
        let funding = wallet.channel().funding().unwrap();
        let vout = close.output.len() as u32 - 1;
        assert_eq!(funding.outpoint, OutPoint::new(close.compute_txid(), vout));
        assert_eq!(wallet.channel().policy.expiry, Expiry::Height(H));
        assert_eq!(wallet.channel().exit_height(), Ok(H + 1));
        assert_eq!(wallet.state(), State::default());
        assert!(!operator.closing());

        // IDs from a closed channel are still taken.
        let known = channel::pay(&mut wallet, &mut operator, "p1", "A", 20_000, height).unwrap();
        assert_ne!(known.obligation.request.channel, funding_of(&wallet));
        let id = format!("round-{round}");
        channel::pay(&mut wallet, &mut operator, &id, "B", 1_000, height).unwrap();
        assert_eq!(wallet.state().sequence, 1);
    }
    assert_eq!(wallet.reports(), operator.reports());
}

fn funding_of(wallet: &Wallet) -> OutPoint {
    wallet.channel().funding().unwrap().outpoint
}

#[test]
fn reconciling_names_what_each_service_is_still_owed() {
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 4);
    let (settled, refunded) = (operator.close(Some(1)).unwrap(), {
        wallet.refund(script_of("B"), 99_000).unwrap()
    });
    let channel: Channel = wallet.channel().clone();

    let unrelated = fixture::deposit(script_of("A"));
    assert_eq!(
        operator.confirm(&unrelated, 131),
        Err(Error::UnrelatedSpend)
    );

    let report = operator.confirm(&settled, 110).unwrap();
    assert_eq!((report.spend, report.latest), (Spend::Settled(1), 4));
    let short = fixture::amounts([("A", 5_000), ("B", 10_000), ("C", 10_000)]);
    assert_eq!(report.shortfall, short);
    let funding = operator.channel().funding().unwrap();
    assert_eq!(funding.value_sats, 79_000);

    let (report, after) = channel
        .reconcile(&wallet.state(), &[wallet.state()], &[H], &refunded, 131)
        .unwrap();
    assert_eq!(report.spend, Spend::Refund);
    // This refund happens to pay B 1,000, which counts.
    let short = fixture::amounts([("A", 25_000), ("B", 9_000), ("C", 10_000)]);
    assert_eq!(report.shortfall, short);
    assert_eq!(after.funding, None);
}

#[test]
fn an_unacknowledged_payment_can_still_be_settled() {
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    let request = wallet.request("p2", "B", 10_000).unwrap();
    let proposal = propose(&mut operator, &request);
    let signed = wallet.sign(&request, &proposal, TIP).unwrap();
    operator.accept(&signed, TIP).unwrap();
    let close = operator.close(None).unwrap();
    let report = wallet.confirm(&close, 103).unwrap();
    assert_eq!((report.spend, report.latest), (Spend::Settled(2), 1));
    assert!(report.shortfall.is_empty());
    assert_eq!(wallet.pending(), None);
    assert_eq!(wallet.channel().funding().unwrap().value_sats, 69_000);
}

#[test]
fn an_old_backup_still_finds_the_change() {
    let (dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    let backup = dir.join("backup.json");
    fs::copy(dir.join("wallet.json"), &backup).unwrap();
    let pay_more = channel::pay(&mut wallet, &mut operator, "later", "B", 10_000, TIP);
    pay_more.unwrap();
    let close = operator.close(None).unwrap();

    let mut restored = Wallet::open(&backup).unwrap();
    let report = restored.confirm(&close, 103).unwrap();
    assert_eq!(report.spend, Spend::Unknown);
    let funding = restored.channel().funding().unwrap();
    assert_eq!(funding.value_sats, 69_000);
    assert_eq!(restored.channel().exit_height(), Ok(H + 1));
    let refund = restored.refund(script_of("A"), 500).unwrap();
    assert_eq!(refund.output[0].value.to_sat(), 68_500);
}

// Renewal.

#[test]
fn only_a_separate_authorization_moves_the_exit() {
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 4);
    for height in [0, H - 1, H, 500_000_000] {
        let refused = channel::renew(&mut wallet, &mut operator, height, TIP);
        assert_eq!(refused, Err(Error::BadExpiry), "{height}");
    }
    let renewal = wallet.authorize_renewal(160).unwrap();
    let mut further = operator.propose_renewal(&renewal, TIP).unwrap();
    let mut policy = wallet.channel().policy.clone();
    policy.expiry = Expiry::Height(161);
    further.tx.output[3].script_pubkey = policy.script_pubkey();
    let refused = wallet.sign_renewal(&renewal, &further, TIP);
    assert_eq!(refused, Err(Error::ChangePolicy));

    // Consent to block 160 cannot be passed off as consent to 161.
    let proposal = operator.propose_renewal(&renewal, TIP).unwrap();
    let mut signed = wallet.sign_renewal(&renewal, &proposal, TIP).unwrap();
    signed.renewal.expiry_height = 161;
    let refused = operator.accept_renewal(&signed, TIP);
    assert_eq!(refused, Err(Error::NoOpenRound));
    assert!(!operator.closing());

    let close = channel::renew(&mut wallet, &mut operator, 160, TIP).unwrap();
    // Agreed, so this output takes no more payments from either side.
    assert_eq!(wallet.request("p5", "A", 1_000), Err(Error::Closing));
    assert_eq!(wallet.authorize_renewal(170), Err(Error::Closing));
    let late = channel::pay(&mut wallet, &mut operator, "p5", "A", 1_000, TIP);
    assert_eq!(late, Err(Error::Closing));
    // Until it confirms, the old exit stands.
    assert_eq!(wallet.channel().exit_height(), Ok(H + 1));

    for report in [
        wallet.confirm(&close, 103).unwrap(),
        operator.confirm(&close, 103).unwrap(),
    ] {
        assert_eq!(report.spend, Spend::Settled(4));
        assert!(report.shortfall.is_empty());
    }
    assert_eq!(wallet.channel(), operator.channel());
    assert_eq!(wallet.channel().policy.expiry, Expiry::Height(160));
    assert_eq!(wallet.channel().funding().unwrap().value_sats, 54_000);
    channel::pay(&mut wallet, &mut operator, "p5", "A", 1_000, 103).unwrap();
}

#[test]
fn a_channel_can_be_renewed_before_its_first_payment() {
    let (_dir, mut wallet, mut operator) = example();
    let close = channel::renew(&mut wallet, &mut operator, 160, TIP).unwrap();
    for report in [
        wallet.confirm(&close, 103).unwrap(),
        operator.confirm(&close, 103).unwrap(),
    ] {
        assert_eq!(report.spend, Spend::Settled(0));
    }
    assert_eq!(wallet.channel(), operator.channel());
    assert_eq!(wallet.channel().exit_height(), Ok(161));
}

#[test]
fn a_renewal_cut_short_can_be_asked_for_again() {
    let (dir, mut wallet, mut operator) = example();
    // Signed and accepted, and then nobody broadcasts it.
    let lost = channel::renew(&mut wallet, &mut operator, 160, TIP).unwrap();
    drop((wallet, operator));
    let (mut wallet, mut operator) = reopen(&dir);
    let again = channel::renew(&mut wallet, &mut operator, 160, TIP).unwrap();
    assert_eq!(again.compute_txid(), lost.compute_txid());

    let other = Renewal {
        expiry_height: 170,
        ..wallet.authorize_renewal(160).unwrap()
    };
    let refused = operator.propose_renewal(&other, TIP);
    assert_eq!(refused.err(), Some(Error::Closing));
}

#[test]
fn a_renewal_cannot_overtake_a_settlement() {
    let (_dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    let renewal = wallet.authorize_renewal(160).unwrap();
    let proposal = operator.propose_renewal(&renewal, TIP).unwrap();
    let signed = wallet.sign_renewal(&renewal, &proposal, TIP).unwrap();
    let close = operator.close(None).unwrap();
    assert_eq!(operator.accept_renewal(&signed, TIP), Err(Error::Closing));
    let refused = operator.propose_renewal(&renewal, TIP);
    assert_eq!(refused.err(), Some(Error::Closing));

    // The wallet agreed to block 160, but what confirmed kept the old exit.
    let report = wallet.confirm(&close, 103).unwrap();
    assert_eq!(report.spend, Spend::Settled(1));
    assert_eq!(wallet.channel().exit_height(), Ok(H + 1));
}

#[test]
fn a_backup_from_before_a_renewal_says_it_lost_the_change() {
    let (dir, mut wallet, mut operator) = example();
    pay(&mut wallet, &mut operator, 1);
    let backup = dir.join("backup.json");
    fs::copy(dir.join("wallet.json"), &backup).unwrap();
    let close = channel::renew(&mut wallet, &mut operator, 160, TIP).unwrap();

    let mut restored = Wallet::open(&backup).unwrap();
    let before = restored.channel().clone();
    assert_eq!(restored.confirm(&close, 103), Err(Error::LostChange));
    // It does not forget the channel, as it would if nothing were left.
    assert_eq!(*restored.channel(), before);
}
