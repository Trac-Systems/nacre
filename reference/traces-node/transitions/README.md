# Isolated Rules transition history

The private tiny genesis uses network number 4, fork zero, Pool 2 and
OutcomeEnabled zero. Definition 10 pins the test report, the successor
document, both Pool IDs and both parameter tables. The successor preserves
the stored loss buckets and Suites and enables the full 32-family roster.
The default network has a different genesis and no approval for this bridge.

The fixture mines block 1 from the prepared zero-supply genesis. A trusted
test checkpoint then credits 50,000,000,000 units to the disposable proposal
author. This supplies the proposal principal while leaving the genesis bytes
and reward rules intact. Block 2 extends that funded fixture checkpoint.
Inspect the two State records separately when replaying the archive.

| Event | Height |
| --- | ---: |
| Signed Rules posting on each accepting branch | 512 |
| Staged closure rechecked during public review | 2528 |
| Voting starts | 4033 |
| Signaling edit registers | 4034 |
| Genuine paired comparison lands with a signed yes vote | 4051 |
| Final voting block writes the lock | 6048 |
| Lock boundary returns proposal principal | 6049 |
| Activation or the selected alternative | 8065 |
| First active ordinary block with the initial Plan | 8066 |

All windows use 2,016 blocks. The clock advances by 1,200,000 ms on every
block, with the original tiny work parameters and ordinary retargeting.
The archive contains complete header, body, State and detached EditPayload
bytes for each recorded block. The shared prefix ends at height 511.
The accepting and rejecting outcomes share the prepared parent at height
8064. The rejecting branch selects its fork and signs in that domain.
A separate Rules proposal keeps policy zero and sets the successor
BaseMax to one. Its last parent block executes enough billed transactions
to raise the base rate to two. The scheduled preflight fails without a
comparison and retains predecessor rules.

The three activation blocks each settle a transfer. The successful one uses
Tx and SignedTx 2 and proves inclusion with TxProof and ReceiptProof 3.
The posting's proofs use version 2. The version-7 ancestry page contains
the last prepared header and the active transition header. Each scheduled
outcome cancels a registered but unfinished old trial. The first active
child uses an empty v7 body and opens a new trial at scale zero with 32
zero levels.

`history.json` contains boundary records, proofs, the prepared definition
change and detached upgrade objects. `history.jsonl.gz` contains the complete
mined branches as UTF-8 JSON Lines. Its branch labels are `common`,
`prepared`, `active`, `rejected`, `drift` and `failed`. Each row includes the
work key and its ancestor height. The retained inputs contain no signing keys
or generated exam data.

From the repository root, build the locked local RandomX library and set
`NACRE_RANDOMX_LIB` and `NACRE_TEXT_TOKENIZER_DIR` to the pinned inputs.
Use these commands with the reference interpreter and its existing dependencies.

```sh
python reference/py/make_node_transitions.py --check
python reference/py/make_node_transitions.py --archive reference/traces-node/transitions/history.jsonl.gz
```

The first command remines and checks the boundary vector. The second also
writes the complete archive. Both use the complete history and normal
reference replay. The light interpreter can take substantial time. These
fixtures exercise the scheduled switch and its historical formats. They
provide no production activation approval.
