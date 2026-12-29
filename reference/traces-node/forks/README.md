# Fault and fork vectors

[`node_forks.py`](../../py/node_forks.py) builds these vectors on the
isolated test network with numeric ID 4 at integration base `e5eaad86`. The
history comes from the checked settlement and collection input fixtures. All 32 launch
families are enabled at scale 1, so each comparison has R = 2104 rows. The
landing parent is at height 8082 and every alternative is mined at 8083. The
switch scene uses the proof suite checked history, which activates policy 1 at 8065.

**Not mined blocks.** Headers use the fixture SHA-256 work function from
`tests/checkpoints.py`, not RandomX. The cut/raise scene injects two delivery
windows of checked observations and a capacity controller on its parent
(a simulated clock). Neither these pins nor these blocks are valid on a
published network. Private sample choices come from controlled entropy that
returns the first or last member of each population. Only the resulting
count and membership of the disputed position are recorded.

| Alternative | Change against the honest landing | Re-signed and re-mined |
|---|---|---|
| `honest` | none | yes |
| `thinking` | child history of row 2103 (kind 25, family 31): thinking ID 0 at offset 0 becomes 1. It is still inside the open thinking span, below 154820 and within the 128-ID allowance, so both histories parse to the same failing verdict. | yes |
| `first-value` | row 0 (kind 0) child loss value plus one | yes |
| `decisive` (cut/raise) | rows 1544–1555 (family 0) carry passing answer histories that the model never produced | yes, on the injected parent |

Each alternative has its own body ID, item root, part root and score
attestation over the same parent, bond and grant.

## Files

* `honest-body.zre` is the honest 681791-byte body in a zero-run recipe:
  repeated `varint literal, literal bytes, varint zeros` records until the
  end. Readers expand it and authenticate it against the signed body ID.
  The other bodies replace the listed `faults` rows in place.
* `forks.json` holds the public context and every scene:
  * `context`: net, parent, height, draw, seed, endpoint models, the
    detached payload, the 1544 stored ordinals and the ordered bands.
  * `blocks`: headers, body and package bindings, the offset of the item
    list and selected result IDs.
  * `sampled_detection`: the `thinking` landing staged with the last-member
    sample, which includes row 2103. The local mismatch evidence and
    exclusion are recorded.
  * `later_public_proof`: the first-member sample checks 82 positions and
    misses row 2103. The block and one descendant are selected. The
    ItemDispute 3 then runs two endpoint jobs, proves `item-mismatch` and
    restores the parent. The honest landing's proof at the same position is
    `item-correct`.
  * `exchanges`: ComparisonProof 2 inventory IDs and lengths for all 68
    pages of `thinking` (the last page has 27 rows), unaligned requests at
    2073 for both blocks, and full single-row replies for rows 0 and 2103.
  * `collection`: replacements at 8083 with sole action 55 against
    `honest` row 0 (equality: 208800 units, 100000 deposit burned),
    `first-value` row 0 (mismatch: 212768 units, 750000 burned) and
    `thinking` row 2103 (mismatch: 209696 units). They use the 469-byte
    Filing and 3953-byte SignedTx with 12 siblings and 65248 through
    dispatch from 08 §6.5. Row 2103 uses 6 siblings because of the
    promoted tail.
  * `missing_suffix`: copies without the detached payload, without the last
    body byte or without the last row stay pending. The complete copy
    proves the mismatch.
  * `pin`: 23, 24 and 25 rowless descendants of the `thinking` landing.
    Timely evidence always restores the parent. Evidence that arrives after
    selection still removes the block at 23. At 24 and 25 the target is
    pinned, so the index reports `finality-conflict`, stops and keeps the
    proof.
  * `losing_filing`: the paid `thinking` replacement loses to a two-block
    rowless branch. The reporter credit and grant debit are undone. The
    exclusion and the proof survive and a clean recovery reproduces them.
  * `cut_raise`: the decisive landing passes its sample and its branch
    raises family 0 to level 1 at height 8107. Both branches reach the same
    capacity cut to (9, 1, 1, 1). The proof at row 1544 removes the landing
    and its 24 descendants, so the 25-block branch without the raise is
    selected.
  * `switch_rollback`: a heavier fork from before the v6 to v7 activation
    replaces the selected activation and keeps the pin. Clean recovery
    replays both activations.

The fixtures store only public bytes and decisions. They store no signing
secret, generated prompt, checker key, unshown test or scripted reply.

## Checks

From `reference/py` with `PYTHONPATH=../..`, the pinned interpreter and the
RandomX library built under `target/debug`:

* `python -B node_forks.py` regenerates everything and compares it with
  these files (`--write` replaces them).
* `python -B -m unittest tests.test_node_faults` rebuilds the scenes, requires
  byte equality with the saved vectors, and repeats the binding failures,
  dispatch statuses and pending copies against the live reference.

`cargo test -p nacre-order --features fixture-replay --lib t3_` with
`NACRE_TEXT_TOKENIZER_DIR` checks the saved bytes with the Rust readers. It
expands the bodies and checks body, part and item roots, scans every row
and binds each ItemDispute 3 path. It resolves and binds each compact filing
and its SignedTx. It rebuilds and verifies all 68 pages and the single rows,
whose inventory IDs must equal Python's, and replays the invented thinking
history to the same verdict and counters.
