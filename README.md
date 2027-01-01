# VTXOS one-way channel

One user deposits bitcoin once, then pays several services off-chain through an operator. If the
operator stops cooperating, the user can take back everything that was not settled, alone, from a
block that is fixed when the deposit confirms.

This is a proof of concept for Bitcoin Core regtest, with test keys and simulated services. It is
not ready for real money; see [Limits of this prototype](#limits-of-this-prototype). The
measurements are in [RESULTS.md](RESULTS.md).

## Try it

You need Docker and [rustup](https://rustup.rs). The Rust version, every dependency and the Bitcoin
Core 31.0 image are pinned; the first build and the first `vtxos up` download them. Run everything
from this folder: `vtxos` keeps its state in `./data` and starts one node per folder.

```sh
cargo build
export PATH="$PWD/target/debug:$PATH"

vtxos up                  # Bitcoin Core in a container, at block 101
vtxos address 29          # makes the keys and the address; the user can leave 29 blocks after the deposit
vtxos board 100000        # deposits 100,000 sats, confirmed in block 102
```

```text
confirmed in  block 102
settle by     block 130
leave alone   from block 131
```

Pay. Each payment prints the operator's signed receipt.

```sh
vtxos pay A 20000
vtxos pay B 10000
vtxos pay C 10000
vtxos pay A 5000 lunch    # "lunch" is a request ID: run this again and nothing more is paid
vtxos status
```

```text
state         S4
  service A   25,000 sats
  service B   10,000 sats
  service C   10,000 sats
  change      54,000 sats
  fee         1,000 sats for 266 vB
```

Settle. Then delete the operator's file and leave without it.

```sh
vtxos settle              # S4 confirms in block 103, and its change keeps the same exit block
rm data/operator.json     # the operator is gone
vtxos mine 27             # up to block 130
vtxos recover             # the user gets 53,500 sats in block 131
vtxos down
rm -r data
```

The same, with an operator that disappears before it settles anything:

```sh
vtxos up && vtxos address 29 && vtxos board 100000
vtxos pay A 20000 && vtxos pay B 10000 && vtxos pay C 10000 && vtxos pay A 5000
rm data/operator.json
vtxos mine 28
vtxos recover             # 99,500 sats in block 131, and what each service is still owed
vtxos down && rm -r data
```

Two more endings, each in place of `vtxos settle`:

- `vtxos settle 1` settles the old state S1. Bitcoin accepts it, and the report names each service's
  shortfall.
- `vtxos renew 160` settles S4 and moves the exit to block 161. Only the user can agree to this.

`vtxos recover` pays a 500 sat fee unless you name another, as in `vtxos recover 800`. Running
`vtxos` alone lists every command.

## Tests and benchmarks

```sh
cargo test                                        # all 58 tests, about a minute
cargo test -p channel                             # the protocol alone; needs no Docker
vtxos scenarios                                   # the table of endings in RESULTS.md
vtxos bench                                       # the table of sizes in RESULTS.md
vtxos fixture | cmp - fixtures/channel.json       # the example channel is reproducible
cargo clippy --workspace --all-targets -- -D warnings
```

At most four nodes run at once, each limited to one CPU and 512 MB, with no network, and they are
removed when a run ends. If you kill a run, its nodes stop by themselves within 15 minutes, except
those started by `vtxos up`, which the command-line tests also use. `docker ps --filter
label=vtxos-poc` lists any that are left, and `docker kill` removes them.

## How it works

### Two outputs, two ways to spend each

```text
NUMS = BIP 341's unspendable point, so there is no key path
AO   = one FROST 2-of-2 key: the user holds half, the operator holds half
A    = the user's own key
C    = the block that confirms the deposit
D    = the delay chosen with the address
H    = C + D - 1

deposit   taproot(NUMS, { <AO> OP_CHECKSIG,
                          <D> OP_CHECKSEQUENCEVERIFY OP_DROP <A> OP_CHECKSIG })

change    taproot(NUMS, { <AO> OP_CHECKSIG,
                          <H> OP_CHECKLOCKTIMEVERIFY OP_DROP <A> OP_CHECKSIG })
```

User and operator together can spend either output at any time. The user alone can spend either one
from block H + 1.

The deposit's lock is relative, so it starts when the deposit confirms, however late that is. The
change's lock is the height H itself, so no number of settlements moves the exit. The wallet saves
H, the scripts and the control blocks, and refuses to open a file in which they do not match.

Every settlement spends the deposit directly. It pays each service its running total in one output,
sorted by script, and puts the user's change last. A newer settlement replaces an older one and never
builds on it.

### One payment

1. **Wallet → operator:** a request with the channel, registry version, next sequence number, request
   ID, service and amount.
2. **Operator → wallet:** the unsigned settlement and a one-time FROST commitment.
3. **Wallet → operator:** the wallet builds the settlement again from its own records and refuses any
   difference. It signs its half with `SIGHASH_DEFAULT`, saves it, and only then sends it.
4. **Operator → wallet:** the operator checks the half, completes the signature, saves both the state
   and the signature, and only then returns a receipt.

The operator never sends the completed signature. With it, the user could broadcast an older state
that pays the services less.

Any step can be repeated after a crash. One request ID is always one payment and one receipt, and the
same ID with other contents is refused. A payment the wallet has signed counts as spent even without
a receipt, because the operator can settle it.

### When payments stop

Both sides check these limits before they sign. They are agreed before the deposit and do not change.

| Limit | Default | Stops a payment when |
|---|---:|---|
| `min_feerate` | 1 sat/vB | the fixed fee would fall below this for the signed size |
| `max_vsize` | 2,000 vB | the signed settlement would be larger |
| `dust_sats` | 330 | any output, change included, would be smaller |
| `min_blocks_left` | 6 | H is fewer than 6 blocks away |
| `max_fee_sats` | 1,000 | (before the deposit) the operator asks for a higher fee |

### A receipt

The operator signs every field below with a separate receipt key, so a service can check a receipt
without trusting the user. This is the receipt for S4 from
[fixtures/channel.json](fixtures/channel.json), which holds the whole example channel: keys, scripts,
transactions S1 to S4 and their receipts.

```json
{
  "obligation": {
    "cumulative_sats": 25000,
    "request": {
      "channel": "0db284cb0bb4479ff5dc20d77c6f08ff9185f71c507487d04a9309eade079ad9:0",
      "id": "payment-4",
      "registry_version": 1,
      "sats": 5000,
      "sequence": 4,
      "service": "A"
    },
    "settlement_digest": "ae0a32517e5c76b297e365cf46de59676419ff3f514f2cafb69a5a04d4b07d83",
    "settlement_txid": "14f31361a5a5b77a9e4fd5cf419776fb60422c59dbf933f18e877dbe8e4df411"
  },
  "signature": "fef7794d1942f3a83492308b4ad27506976488f3d27c49d1d6927fcfd19c4a94faf14ff2c53b456296e412b2e38b80e5c6b035fc7aca3f8e8f9c462b2c571ea4"
}
```

## What can go wrong

### Services can lose what they are owed

A receipt is the operator's promise, not a claim on the deposit. From block H + 1 the user can take
back the whole deposit, including money already promised to services. If no settlement has confirmed
by then, the services hold receipts that nothing on-chain backs. This happens when the operator
disappears, loses its file or waits too long.

Settling an old state causes a smaller loss of the same kind. Every state the operator accepted stays
valid, and Bitcoin does not know which came last.

A receipt proves who owes what, but it does not pay. Services limit their loss by choosing an operator
they trust, keeping the unsettled amount small, and having it settle often and well before H.

### The signed fee can become too low

A settlement's fee is whatever its outputs leave over, and the joint signature covers every output.
Neither side can change the fee alone afterwards. If fees rise while the user is offline:

- Nodes refuse the settlement. S4 pays 3.76 sat/vB, and a node that asks for 5 answers
  `min relay fee not met`.
- A service can still get it confirmed by spending its own output at a higher fee and submitting both
  transactions together. In the test, service A pays 2,000 sats and both confirm in the next block.
- If no service does that, the settlement waits. From block H + 1 the user's exit competes with it,
  at a fee the user chooses then. The user's money is safe. The services' is not.

This prototype has no other remedy, even with the user online, because the fee is fixed for the life
of the channel. A real version should add a small output for raising the fee later. Until then, agree
on a generous fee and settle early.

### Threat model

| Who | Can | Cannot |
|---|---|---|
| Operator | refuse payments, disappear, or settle any state the user signed, receipt or not | take the user's money, pay a script outside the registry, change the fee, or move the exit |
| User | from block H + 1, take back everything that is not settled | broadcast a settlement, or spend alone before H + 1 |
| Service | prove what the operator owes it | make anyone settle |
| Thief with `wallet.json` | pay registered services through the operator, and take the rest from block H + 1 | spend elsewhere before then |
| Thief with `operator.json` | settle any accepted state, and sign false receipts | take the user's money |
| Thief with both files | take everything at once | |

Each side trusts its own node for which transactions confirmed, and where. Wait until a reorganisation
of the deposit is unlikely before the first payment. If the deposit moved to another block, its own
exit would move with it, but the H in settlements already signed would not. The command line waits for
one block, because this is regtest.

### Limits of this prototype

- **Cryptography.** The FROST code is the `threshold` crate from
  [vtxos/runtime](https://github.com/vtxos/runtime). Its `docs/PRODUCTION_READINESS.md` lists an open
  blocker for mainnet, R12, about that crate's arithmetic.
- **Keys.** They sit unencrypted in `data/`, readable only by your user, and are not wiped from
  memory.
- **Backups.** Copy `wallet.json` once the deposit confirms, and again after every renewal. That copy
  can leave alone, and finds its change after a settlement. It does not know about later payments, so
  the operator refuses new ones from it. A copy from before a renewal does not know the new exit block
  and reports `LostChange`.
- **Scope.** One user per operator file, and one deposit per address. A second deposit to the same
  address is not tracked.
- **Transport.** The messages can be serialised, but there is no network between the two sides. The
  command line runs both, with separate files and one shared node.
- **Privacy.** Payout and change scripts are reused, so anyone can link a channel's settlements.

## Changes from the task brief

| `VTXOS-Claude-Task.md` | Here | Why |
|---|---|---|
| The cooperative leaf checks two signatures | It checks one, by a FROST 2-of-2 key | Reuses the runtime's tested FROST code |
| The deposit is locked to height H | It is locked for D blocks after it confirms | A late deposit would otherwise shorten the channel |
| Change returns to the deposit's script | It goes to one script locked to H, the same for every settlement | The deposit's relative lock would start again |
| The user sends a signature | The user sends half of one, after the operator's commitment | FROST signing takes both sides |

## Layout

- `crates/channel`: the protocol, with no access to a chain. Scripts are in `policy.rs`, FROST in
  `joint.rs`, transactions, checks and limits in `channel.rs`, the two sides in `wallet.rs` and
  `operator.rs`, and the state files in `store.rs`.
- `crates/vtxos`: the node container, the scenarios, the benchmarks and the command line.
- `fixtures/channel.json`: the example channel, written by `vtxos fixture`.
