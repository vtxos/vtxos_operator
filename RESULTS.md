# Measured results

Measured on 2 January 2027 with Bitcoin Core `/Satoshi:31.0.0/` on regtest
(`btcpayserver/bitcoin@sha256:a753d6fe3d8051ff03015ec77f068d9698b85b9abe8864a783ed22a572c9dcce`)
and Rust 1.98.0.

Each run has its own node and chain. The user deposits 100,000 sats, which confirm in block 102, with
a delay of 29 blocks. That makes H = 130, and block 131 the first that can hold the user's exit. A
settlement pays 1,000 sats in fees and an exit pays 500.

## The four states

Each state is a separate spend of the same deposit, and Bitcoin Core accepts each one by itself. The
sizes the library predicts are the sizes Core reports.

| State | Payment | Change | A | B | C | Fee | vB | sat/vB |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| S1 | A +20,000 | 78,760 | 20,000 | 0 | 0 | 1,000 | 193 | 5.18 |
| S2 | B +10,000 | 68,760 | 20,000 | 10,000 | 0 | 1,000 | 236 | 4.24 |
| S3 | C +10,000 | 58,760 | 20,000 | 10,000 | 10,000 | 1,000 | 279 | 3.58 |
| S4 | A +5,000 | 53,760 | 25,000 | 10,000 | 10,000 | 1,000 | 279 | 3.58 |

The anchor takes the other 240 sats.

## How a channel ends

Reproduce with `vtxos scenarios`. All but the last run make the four payments first.

| Scenario | What spent the deposit | Earliest recovery block | User recovers | Service shortfall |
|---|---|---:|---:|---|
| Normal close | S4 in block 103 | 131 | 53,260 | none |
| Operator disappears | exit in block 131 | 131 | 99,500 | A 25,000, B 10,000, C 10,000 |
| Late close | S4 in block 130 | 131 | 53,260 | none |
| Stale close | S1 in block 103 | 131 | 78,260 | A 5,000, B 10,000, C 10,000 |
| Competing spends, exit first | exit in block 131 | 131 | 99,500 | A 25,000, B 10,000, C 10,000 |
| Competing spends, settlement first | S4 in block 131 | 131 | 53,260 | none |
| Renewal to block 160 | S4 in block 103 | 161 | 53,260 | none |
| Deposit 1,440 blocks late | exit in block 1571 | 1571 | 99,500 | none |

- **Every exit confirmed in the earliest block.** In five of the runs it was first tried one block
  too early, and both the mempool and a block refused it. The other three were already at block 130,
  the last one before the exit.
- **No exit needed the operator.** Except in the two competing runs, the wallet was restarted first,
  from its own file. That file has no part of the joint key in it.
- **Competing spends.** After block 130 the exit and S4 are each valid. Whichever confirmed first,
  Core then refused the other, because the deposit was already spent.
- **Late deposit.** About ten days of blocks passed between making the address and the deposit. The
  channel still lasted its full 29 blocks.

## Size, fee and what stops a channel

Reproduce with `vtxos bench`. Each run settles its last accepted state on-chain, and the size and fee
are read back from Core.

| Run, 500 sats a payment | Payments | Outputs | vB | Fee | sat/vB | Stopped by |
|---|---:|---:|---:|---:|---:|---|
| 100 payments to one service | 100 | 3 | 193 | 1,000 | 5.18 | nothing |
| One service, until refused | 196 | 3 | 193 | 1,000 | 5.18 | `Dust { sats: 260 }` |
| New service each time, until refused | 19 | 21 | 967 | 1,000 | 1.03 | `FeerateTooLow { fee_sats: 1000, vsize: 1010 }` |
| The same with a 5,000 sat fee | 43 | 45 | 1,999 | 5,000 | 2.50 | `TooLarge { vsize: 2042 }` |
| 100 services, size and feerate limits lifted | 100 | 102 | 4,450 | 1,000 | 0.22 | nothing |

- **Paying the same service again costs no space.** The settlement is 193 vB after 1 payment and
  after 196. That channel ends because the money runs out: payment 197 would leave 260 sats in change.
- **Each new service adds 43 vB.** A settlement to n services takes 150 + 43n vB.
- **The fixed fee sets the number of services.** At 1,000 sats, the 20th service would push the fee
  below 1 sat/vB. At 5,000 sats the fee lasts longer, and the 44th service would exceed 2,000 vB.

The block limit was tested too. With H six blocks away a payment was still accepted and settled in
time. One block later the next payment was refused with `TooCloseToExpiry { blocks_left: 5 }`.

## When the signed fee is too low

The node in this test relays nothing below 5 sat/vB, and S4 was signed at 3.58.

| Attempt | Bitcoin Core's answer |
|---|---|
| Broadcast S4 | refused: `min relay fee not met` |
| Lower the change by 1,000 sats to raise the fee | refused: `Invalid Schnorr signature` |
| Service A spends the anchor and a coin of its own, and pays 1,160 sats for both | both confirm in the next block |

With both guests in the real runtime, miners in the next test take nothing below 8 sat/vB. The user is
away, and the fee wallet has one coin:

| Blocks left before H | What the settlement guest's child pays | Both together | |
|---:|---:|---:|---|
| 6 | 1,160 sats | 5 sat/vB | accepted, not mined |
| 5 | 1,700 sats | 6.25 sat/vB | replaces the last one, not mined |
| 4 | 2,240 sats | 7.5 sat/vB | the same, from a newer release of the guest |
| 3 | 2,780 sats | 8.75 sat/vB | S4 confirms in block 128 |

## Payments a second

Measured with both guests in the real runtime on one desktop CPU (Intel i7-9700), which also ran the
wallets and the node. Reproduce with
`scripts/test-enclave.sh --test enclave -- --ignored --nocapture`.

| Users paying at once | Payments a second, all together |
|---:|---:|
| 1 | 36 |
| 4 | 93 |

Each payment is two messages each way, one joint signature, one stored channel record and one receipt.
The wallet sends the next one when it has the receipt. Two things make these numbers better than a
deployment's, and one makes them worse:

- The KV store is in memory. Every payment reads the channel record once for the proposal and once to accept it,
  and writes it once, so a real store adds three round trips.
- The wallet is on the same machine, so there is no network between it and the enclave.
- The runtime was built for development, with little optimisation.

A channel record is stored whole, so payments get slower as a channel fills up. These are averages over the
first few hundred of a channel.

## Tests

All 71 pass. `cargo test` runs 59 of them: 38 for the rules without a node, and 21 against Bitcoin
Core. `scripts/test-enclave.sh` runs the other 12, with both guests in the real runtime:

| Test | What it shows |
|---|---|
| The user pays and stays away | A newer settlement guest replaces the one that took the payments, nobody signs in, and S4 still confirms in block 125 |
| A wallet that cheats | A joint key of its own, a reused request ID, a wrong sequence and a signature on an older state are all refused |
| A write that fails | No receipt is given for a payment that is not stored, and one that got lost comes back for the same request |
| A crash before the broadcast | The next enclave broadcasts what the last one had stored |
| Two users at once | Each has a channel of their own, and neither can pay from or claim the other's |
| Renewal | Payments go on from the change, and the operator settles at the new height |
| An exit that came first | The channel record names what each service is still owed |
| Fees that rise | S4 is refused alone, and raised block by block until it confirms. The logs have neither the fee key nor the transaction |
| An empty fee wallet | Every channel is still closed in its channel record, and each coin that arrives pays for one settlement |
| An exit that waits | After H, S4 and its child push it out of the mempool |
| The command line, twice | The README's walkthrough, and every other command, one process each |
