# VTXOS one-way channel

One user deposits bitcoin once, then pays several services off-chain through an operator. If the
operator stops cooperating, the user can take back everything that was not settled, alone, from a
block that is fixed when the deposit confirms.

The operator runs in an enclave, as two guests of the
[enclave runtime](https://github.com/vtxos/runtime). Outside it are only the user's wallet and a
Bitcoin node.

This is a proof of concept for Bitcoin Core regtest, with test keys and simulated services. It is
not ready for real money; see [Limits of this prototype](#limits-of-this-prototype). The
measurements are in [RESULTS.md](RESULTS.md).

## Try it

You need:

- Docker and [rustup](https://rustup.rs). The Rust version, every dependency and the Bitcoin Core
  31.0 image are pinned, and the first build and the first `vtxos up` download them.
- The runtime's repository beside this one, in `../enclave-runtime-services`, on its branch
  `feat/guests`.
- wasi-sdk, which that repository's `scripts/wasi-sdk.sh` installs.

```sh
scripts/build-guests.sh
cargo build
cargo build --manifest-path runtime-test/enclave/Cargo.toml    # includes the whole runtime: slow the first time
export PATH="$PWD/target/debug:$PWD/runtime-test/enclave/target/debug:$PATH"
```

`vtxos` is the user's wallet. It keeps its state in `./data` and starts one node for each folder.
`dev-enclave` is the real runtime with both guests, as an ordinary program on this machine.

```sh
vtxos up                  # Bitcoin Core in a container, at block 101
dev-enclave               # in a second terminal, in the same folder; it runs until Ctrl-C
vtxos address 29          # registers with the enclave; the user can leave 29 blocks after the deposit
vtxos board 100000        # deposits 100,000 sats, confirmed in block 102
```

```text
confirmed in  block 102
settle by     block 130
leave alone   from block 131
```

Pay any Bitcoin address. Here are three, of the simulated services A, B and C. Each payment prints the
operator's signed receipt.

```sh
A=bcrt1p95gwsqk3dguwgw9r4nvyypfknfmecxzyjwk3rkmd42n9klfkh5kq4kc9ee
B=bcrt1pgtcx7hyggm6639xqfznsx0zwh9xvtzza4c95az7wl3yexaka83esftknj6
C=bcrt1pdsa8dll5yaahf8ngga0evktqstacr44lgtmmc78ysfwvpp2347ksmp2sn8
vtxos pay $A 20000
vtxos pay $B 10000
vtxos pay $C 10000
vtxos pay $A 5000 lunch    # "lunch" is a request ID: run this again and nothing more is paid
vtxos status
```

```text
state         S4
  bcrt1p95gwsqk3dguwgw9r4nvyypfknfmecxzyjwk3rkmd42n9klfkh5kq4kc9ee   25,000 sats
  bcrt1pgtcx7hyggm6639xqfznsx0zwh9xvtzza4c95az7wl3yexaka83esftknj6   10,000 sats
  bcrt1pdsa8dll5yaahf8ngga0evktqstacr44lgtmmc78ysfwvpp2347ksmp2sn8   10,000 sats
  change      53,760 sats
  fee         1,000 sats for 279 vB
operator      agrees
```

Now leave it alone. Nobody asks for it, and the operator settles six blocks before the last safe
one:

```sh
vtxos mine 22             # up to block 124; the settlement guest looks once a second here
vtxos mine 1              # its transaction confirms
vtxos status              # S4 settled in block 125, and the change keeps the same exit block
```

Stop the enclave with Ctrl-C. This one keeps everything in memory, so the operator is gone for good.
The user leaves without it:

```sh
vtxos mine 5              # up to block 130
vtxos recover             # the user gets 53,260 sats in block 131
vtxos down && rm -r data
```

Other endings to try:

- Stop the enclave before it settles, then `vtxos mine 28` and `vtxos recover`: the user gets 99,500
  sats in block 131, and the report names what each service is still owed.
- `vtxos settle` has the operator settle at once.
- `vtxos renew 160` settles and moves the exit to block 161. Only the user can agree to this.

`vtxos recover` pays a 500 sat fee unless you name another, as in `vtxos recover 800`. Running
`vtxos` alone lists every command.

## Tests and benchmarks

```sh
cargo test                                        # 60 tests, half a minute
cargo test -p channel                             # the rules alone; needs no Docker
scripts/test-enclave.sh                           # 12 more, with both guests in the real runtime
vtxos scenarios                                   # the table of endings in RESULTS.md
vtxos bench                                       # the table of sizes in RESULTS.md
vtxos fixture | cmp - fixtures/channel.json       # the example channel is reproducible
```

At most four nodes run at once, each limited to one CPU and 512 MB, and they are removed when a run
ends. If you kill a run, its nodes stop by themselves within 15 minutes, except those started by
`vtxos up`. `docker ps --filter label=vtxos-poc` lists any that are left, and `docker kill` removes
them. Nodes that an enclave has to reach are on a Docker network, `vtxos-enclave`, which gives this
machine the address 192.168.127.254.

## How it works

### Where things run

```text
wallet ───TLS──▶ offchain guest ───call──▶ settlement guest ───HTTP──▶ Bitcoin node
                 └──────────────── enclave ───────────────┘
```

| | Keeps | Does |
|---|---|---|
| Wallet | the user's key, and half of the joint key | checks every settlement before it signs |
| Offchain guest | nothing | talks to the wallet, and has the runtime sign with the other half |
| Settlement guest | every user's channel record, in the runtime's KV store | checks requests, signs receipts, settles |
| Bitcoin node | the chain | tells the settlement guest what confirmed, and broadcasts for it |

Each guest is a file of its own, measured into a register of its own. The wallet checks those
measurements, and the runtime's, before it sends anything.

The runtime and the wallet make the joint key between them when the user registers, and neither ever
has all of it. This project only uses that key: it has no code for making one. The runtime also tells
the settlement guest which user a call is for, so no user can act on another's channel.

### Two outputs, two ways to spend each

```text
NUMS = BIP 341's unspendable point, so there is no key path
AO   = one FROST 2-of-2 key: the user holds half, the enclave holds half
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

Every settlement spends the deposit directly. Its first output is an anchor of 240 sats that anyone can
spend, with which the [fee can be raised](#the-signed-fee-can-become-too-low) later. Then it pays each
address its running total in one output, sorted by script, and puts the user's change last. A newer
settlement replaces an older one and never builds on it.

### One payment

1. **Wallet → offchain guest:** a request with the channel, next sequence number, request ID, the
   script to pay (what an address stands for) and the amount.
2. **Offchain guest → settlement guest:** the same. The settlement guest checks the script, the limits, the
   chain's height and that nothing has spent the deposit, and answers with the unsigned settlement.
3. **Offchain guest → wallet:** that settlement and a one-time FROST commitment.
4. **Wallet → offchain guest:** the wallet builds the settlement again from its own records and
   refuses any difference. It signs its half with `SIGHASH_DEFAULT`, saves that it did, and only then
   sends it.
5. **Offchain guest → settlement guest:** the completed signature. The settlement guest builds the
   transaction once more from its own channel record, verifies the signature on it, stores both the state and
   the signature, and only then signs a receipt.
6. **Offchain guest → wallet:** the receipt.

The wallet is never sent the completed signature. With it, the user could broadcast an older state
that pays the services less.

Any step can be repeated after a crash. One request ID is always one payment and one receipt, and the
same ID with other contents is refused. A payment the wallet has signed counts as spent even without
a receipt, because the operator can settle it.

### Settling without the user

The runtime wakes the settlement guest when the enclave starts and every minute after that, with
nobody signed in. When a channel owes a service something and six blocks or fewer are left before H:

1. It stores the signed settlement and that the channel is closing. No payment is accepted after that.
2. It broadcasts the settlement, and again every minute until it confirms. If the fee is too low by
   then, it [pays the rest](#the-signed-fee-can-become-too-low).
3. The change goes on as the next channel, with the same H.

A new release of either guest finds the channel records where the last one left them, and settles for users
who never come back.

### When payments stop

Both sides check these limits before they sign. They are agreed before the deposit and do not change.

| Limit | Default | Stops a payment when |
|---|---:|---|
| `min_feerate` | 1 sat/vB | the fixed fee would fall below this for the signed size |
| `max_vsize` | 2,000 vB | the signed settlement would be larger |
| `dust_sats` | 330 | any output but the anchor, change included, would be smaller |
| `min_blocks_left` | 6 | H is fewer than 6 blocks away |
| `max_fee_sats` | 1,000 | (before the deposit) the operator asks for a higher fee |

Both also refuse an address that is not of an ordinary type (P2PKH, P2SH, P2WPKH, P2WSH or P2TR), because
nodes might not pass on a settlement that pays it. There is no list of who may be paid.

A channel also takes at most 250 payments before it has to be settled, so that its channel record always
fits into the KV store.

### A receipt

The settlement guest signs every field below with a separate receipt key, so a service can check a
receipt without trusting the user. It names the script that is paid, and the service has to know that
as its own. This is the receipt for S4 from
[fixtures/channel.json](fixtures/channel.json), which holds the whole example channel: keys, scripts,
transactions S1 to S4 and their receipts.

```json
{
  "obligation": {
    "cumulative_sats": 25000,
    "request": {
      "channel": "f8bcd4b21364205bbb6a0fdd38d60e07fa1cfb2e2c36aa44d2ebe0f4bf291776:0",
      "id": "payment-4",
      "pay_to": "51202d10e802d16a38e438a3acd84205369a779c184493ad11db6daaa65b7d36bd2c",
      "sats": 5000,
      "sequence": 4
    },
    "settlement_digest": "ac0aae94f049c4a4474f76937a26c65f44426fa1722324a2bf4fbdfe484403c1",
    "settlement_txid": "38fd0ccb5f158ce24d97a4f06c619874a982148ad02f92c12924b73c230ef598"
  },
  "signature": "17d7e81092548de0fe6528daae8c069e2ea51fec18e3290414003c75825f963732896259c51b84b7583450056014419486ebe6f46c9b09be2413970fed0a9a5d"
}
```

## Deploying the guests

How several guests are deployed is in the runtime's `docs/GUESTS.md`. What these two need:

- **Offchain guest:** nothing. Its file goes up as `scripts/build-guests.sh` built it.
- **Settlement guest:** its settings, written into its file, where they are measured with its code:

  ```sh
  cp guests/target/wasm32-wasip2/release/settlement.wasm .
  ../enclave-runtime-services/tests/qemu/guest-env.py settlement.wasm \
      AEGIRA_GUEST_ID=settlement \
      TERMS="$(jq -c .agreement fixtures/channel.json)" \
      NODE_URL=https://node.example/ \
      MAX_BUMP_SATS=20000
  ```

- **Three secrets** for the settlement guest: `RECEIPT_KEY` and `FEE_KEY`, each 32 random bytes in hex,
  and `NODE_AUTH`, the node's `user:password`. The terms name no receipt key of their own: the guest fills in the one
  that belongs to the secret.
- **The KV store**, which a deployment has to turn on.
- **A Bitcoin node**, version 31, with `-txospenderindex=1` and wallets enabled, at a public HTTPS
  address. The runtime lets guests reach nothing else. The guest makes a wallet named `vtxos-fees-…` in
  it, which watches the fee wallet's address and has no key.
- **A few coins in the fee wallet**, each in an output of its own and at least as large as
  `MAX_BUMP_SATS`. Start the enclave first, so that the node is watching. The address belongs to the key
  `FEE_KEY`: whoever made that secret should work it out from there, with `getdescriptorinfo` and
  `deriveaddresses` for `tr(<the public key>)`. If you move to another node, have it rescan the chain
  for older coins with `rescanblockchain` on that wallet.

## What can go wrong

### Services can lose what they are owed

A receipt is the operator's promise, not a claim on the deposit. From block H + 1 the user can take
back the whole deposit, including money already promised to services. If no settlement has confirmed
by then, the services hold receipts that nothing on-chain backs. This happens when the enclave is
switched off until then, its data is deleted, or its node does not pass the settlement on.

Settling an old state causes a smaller loss of the same kind. Every state the operator accepted stays
valid, and Bitcoin does not know which came last. The settlement guest keeps only the last one, but
whoever runs the enclave's host can put an older copy of its data back.

A receipt proves who owes what, but it does not pay. Services limit their loss by choosing an operator
they trust, keeping the unsettled amount small, and having it settle often and well before H.

### The signed fee can become too low

A settlement's fee is fixed when the user signs: S4 pays 1,000 sats, which is 3.58 sat/vB. If nodes ask
for more by the time it is broadcast, they refuse it. The anchor is there for that. A child that spends
it can pay for both transactions, and the two are sent together:

```text
settlement ─┬─ anchor ──┐
            ├─ A, B, C  ├──▶ child ──▶ the rest goes back to the fee wallet
            └─ change   │
fee wallet's coin ──────┘
```

The settlement guest adds such a child by itself when six blocks or fewer are left before H and a
service is owed something. It aims for the rate that the node estimates for two blocks, and a quarter
more for each block that goes by, and replaces a child that pays too little. After H it can push out a
exit that is waiting, if that pays less.

- **The operator pays for the child, up to a limit.** A child costs at most `MAX_BUMP_SATS`, and never
  more than the services are owed. Without that, a user with many tiny channels could empty the fee
  wallet. But nothing stops users from paying themselves, and then the operator spends up to
  `MAX_BUMP_SATS` on them. The user pays the 240 sats of the anchor.
- **A settlement asked for earlier** with `settle` or `renew` waits for lower fees, until six blocks
  are left.
- **Each settlement needs a coin of its own** in the fee wallet, because the child may spend nothing
  else that is unconfirmed. Keep as many coins there as may settle within a few blocks.
- **With an empty fee wallet, or fees above the limit,** the settlement waits. From block H + 1 the
  user's exit competes with it, and miners decide. The user's money is safe. The services' is not.
- **Anyone can spend the anchor,** so a service can do all this itself. To spend its own payout before
  the settlement confirms, it needs a version 3 transaction too.

### Threat model

| Who | Can | Cannot |
|---|---|---|
| User | from block H + 1, take back everything that is not settled | broadcast a settlement, spend alone before H + 1, or touch another user's channel |
| Whoever runs the enclave's host | switch it off, delete its stored data or put older data back | read or alter that data, sign anything, or take the user's money |
| Whoever runs the enclave's node | hide or invent deposits and blocks, hold settlements back, and have the fee wallet pay miners up to its limits | take the user's money, or the fee wallet's |
| Whoever releases the guests | all that an operator can: refuse payments, disappear, or settle any state the user signed, receipt or not | take the user's money, pay anyone the user did not name, change the fee, or move the exit |
| Service | prove what the operator owes it | make anyone settle |
| Thief with the wallet's `data` folder | pay themselves everything unspent at once, through the operator | take back what the operator already accepted for others, before block H + 1 |

The user's money does not depend on the enclave: the wallet signs nothing that could take it, and
leaves with its own file. What the enclave adds is for the services. Nobody can read the operator's
keys out of it, or change its channel record by hand.

Each side trusts its own node for which transactions confirmed, and where. Wait until a reorganisation
of the deposit is unlikely before the first payment. If the deposit moved to another block, its own
exit would move with it, but the H in settlements already signed would not. The command line waits for
one block, because this is regtest.

### Limits of this prototype

- **Enclave.** It has run on regtest and in the runtime's emulator, never on AWS Nitro hardware.
  Mainnet is blocked by what [vtxos/runtime](https://github.com/vtxos/runtime) lists in
  `docs/PRODUCTION_READINESS.md`, among it R12, about the arithmetic of its FROST crate.
- **Keys.** The command line keeps them unencrypted in `data/`, readable only by your user. A real
  wallet would get the secret in `login.json` from a passkey.
- **Backups.** Copy `wallet.json` once the deposit confirms, and again after every renewal. That copy
  can leave alone, and finds its change after a settlement. It does not know about later payments, so
  the operator refuses new ones from it. A copy from before a renewal does not know the new exit block
  and reports `LostChange`.
- **Scope.** One channel for each user, and one deposit for each address. A second deposit to the same
  address is not tracked.
- **Load.** The settlement guest serves one call at a time. A settlement with a child took 63 ms with a
  node on the same machine, which is some 120 channels a minute. Each child takes several questions to
  the node, so a distant one makes it fewer. No more than that should fall due together.
- **Connections.** The runtime serves eight calls at once, and a wallet that keeps one open without
  paying holds its place for up to five minutes.
- **Privacy.** Payout and change scripts are reused, so anyone can link a channel's settlements.

## Changes from the task brief

| `VTXOS-Claude-Task.md` | Here | Why |
|---|---|---|
| The cooperative leaf checks two signatures | It checks one, by a FROST 2-of-2 key | The runtime makes such a key for every user |
| The deposit is locked to height H | It is locked for D blocks after it confirms | A late deposit would otherwise shorten the channel |
| Change returns to the deposit's script | It goes to one script locked to H, the same for every settlement | The deposit's relative lock would start again |
| The user sends a signature | The user sends half of one, after the operator's commitment | FROST signing takes both sides |
| User and operator run in one program | The operator runs in an enclave, and the wallet reaches it over TLS | That is where it has to end up |

## Layout

- `crates/channel`: the rules, with no access to a chain, a network or the joint key. Scripts are in
  `policy.rs`, transactions, checks and limits in `channel.rs`, raising fees in `bump.rs`, the two sides in `wallet.rs` and
  `channel_manager.rs`, and what they send each other in `messages.rs`.
- `guests/offchain`, `guests/settlement`: the two guests.
- `runtime-test/vtxos`: the command line, the wallet's connection to an enclave, the node container, the
  scenarios and the benchmarks.
- `runtime-test/enclave`: `dev-enclave`, and the tests that need an enclave.
- `fixtures/channel.json`: the example channel, written by `vtxos fixture`.
