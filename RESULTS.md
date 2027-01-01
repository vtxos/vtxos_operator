# Measured results

Measured on 1 January 2027 with Bitcoin Core `/Satoshi:31.0.0/` on regtest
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
| S1 | A +20,000 | 79,000 | 20,000 | 0 | 0 | 1,000 | 180 | 5.56 |
| S2 | B +10,000 | 69,000 | 20,000 | 10,000 | 0 | 1,000 | 223 | 4.48 |
| S3 | C +10,000 | 59,000 | 20,000 | 10,000 | 10,000 | 1,000 | 266 | 3.76 |
| S4 | A +5,000 | 54,000 | 25,000 | 10,000 | 10,000 | 1,000 | 266 | 3.76 |

## How a channel ends

Reproduce with `vtxos scenarios`. All but the last run make the four payments first.

| Scenario | What spent the deposit | Earliest recovery block | User recovers | Service shortfall |
|---|---|---:|---:|---|
| Normal close | S4 in block 103 | 131 | 53,500 | none |
| Operator disappears | refund in block 131 | 131 | 99,500 | A 25,000, B 10,000, C 10,000 |
| Late close | S4 in block 130 | 131 | 53,500 | none |
| Stale close | S1 in block 103 | 131 | 78,500 | A 5,000, B 10,000, C 10,000 |
| Competing spends, refund first | refund in block 131 | 131 | 99,500 | A 25,000, B 10,000, C 10,000 |
| Competing spends, settlement first | S4 in block 131 | 131 | 53,500 | none |
| Renewal to block 160 | S4 in block 103 | 161 | 53,500 | none |
| Deposit 1,440 blocks late | refund in block 1571 | 1571 | 99,500 | none |

- **Every exit confirmed in the earliest block.** In five of the runs it was first tried one block
  too early, and both the mempool and a block refused it. The other three were already at block 130,
  the last one before the exit.
- **No exit needed the operator.** Except in the two competing runs, the operator's file was deleted
  first, and the wallet was restarted from a file that had lost its half of the joint key.
- **Competing spends.** After block 130 the refund and S4 are each valid. Whichever confirmed first,
  Core then refused the other, because the deposit was already spent.
- **Late deposit.** About ten days of blocks passed between making the address and the deposit. The
  channel still lasted its full 29 blocks.

## Size, fee and what stops a channel

Reproduce with `vtxos bench`. Each run settles its last accepted state on-chain, and the size and fee
are read back from Core.

| Run, 500 sats a payment | Payments | Outputs | vB | Fee | sat/vB | Stopped by |
|---|---:|---:|---:|---:|---:|---|
| 100 payments to one service | 100 | 2 | 180 | 1,000 | 5.56 | nothing |
| One service, until refused | 197 | 2 | 180 | 1,000 | 5.56 | `Dust { sats: 0 }` |
| New service each time, until refused | 20 | 21 | 997 | 1,000 | 1.00 | `FeerateTooLow { fee_sats: 1000, vsize: 1040 }` |
| The same with a 5,000 sat fee | 43 | 44 | 1,986 | 5,000 | 2.52 | `TooLarge { vsize: 2029 }` |
| 100 services, size and feerate limits lifted | 100 | 101 | 4,437 | 1,000 | 0.23 | nothing |

- **Paying the same service again costs no space.** The settlement is 180 vB after 1 payment and
  after 197. That channel ends because the money runs out: payment 198 would leave no change.
- **Each new service adds 43 vB.** A settlement to n services takes 137 + 43n vB.
- **The fixed fee sets the number of services.** At 1,000 sats, the 21st service would push the fee
  below 1 sat/vB. At 5,000 sats the fee lasts longer, and the 44th service would exceed 2,000 vB.

The block limit was tested too. With H six blocks away a payment was still accepted and settled in
time. One block later the next payment was refused with `TooCloseToExpiry { blocks_left: 5 }`.

## When the signed fee is too low

The node in this test relays nothing below 5 sat/vB, and S4 was signed at 3.76.

| Attempt | Bitcoin Core's answer |
|---|---|
| Broadcast S4 | refused: `min relay fee not met` |
| Lower the change by 1,000 sats to raise the fee | refused: `Invalid Schnorr signature` |
| Service A spends its output with a 2,000 sat fee, submitted together with S4 | both confirm in the next block |

## Tests

`cargo test` runs 58 tests, and all pass: 37 for the protocol without a node, 19 against Bitcoin Core,
and 2 that drive the command line, one process per command.
