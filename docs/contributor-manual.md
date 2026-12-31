# Nacre contributor manual

This procedure applies to every contributor. The MCP server serves the same
manual at `nacre://contributor-manual`. Check the operation inventory and the
daemon's status before starting. The interface describes contributor operations
whose daemon owners are still in development. Use only a build and network
authorized for the work.

## Prepare a contribution

1. Select the checked network, fork and block. Record the trial anchor block ID
   as 64 lowercase hex characters, along with the start height and trial
   index. Use the exact base model, rules and pool fixed at that anchor.
   Check live capacity, funding and author availability before registration.
2. Record an unassisted builder as a `Script` recipe. For a model-assisted
   edit, record every exact model ID and its ordered provider request IDs in
   the recipe. Keep the original data, licenses and provenance in the local
   workbench. The edit recipe travels with the edit payload and carries data
   references with hashes, license identifiers and optional public locators.
   Anyone reusing the inputs needs independent lawful access. Keep private
   prompts, credentials, raw datasets, test fixtures and development logs
   out of submitted recipes. Keep contributor and teacher work apart: give
   each model in `models.json` only the roles it should serve.
3. Check the edit against the base and review its declared regions, ordered
   structural steps and live writes. Keep provisional inputs separate from
   checked branch and Release selections. An independent registration is the
   default. For a conditional attempt, review the exact expected model at
   height `b−1`, the required first position at `b`, dependencies and what
   happens if the prediction misses. Review other live attempts and their
   burns before committing.

### Price the edit before registering

For an ordinary improvement, estimate the quality gain `D` on the paired
exam. The network pays on **net gain** `G = D + C − K`. It counts allocated
parameter cells once per edit, from the model immediately before it to
the final result. Include stored zeros, disabled experts and draft weights.
Count a shared tensor once. Neither the payload length nor the number of
weights used for a particular token gives the size.

- If the edit adds cells, budget a growth charge `K` even for regrowth.
  At a starting size up to 549,913,472 cells, divide the number added by
  5,124 and round up. Above that size, the cost of the same percentage
  increase falls roughly with the inverse cube root of the starting size.
  Use the [integer steps in spec 04](../spec/04-edits.md) for an exact price.
- If it shrinks the model, credit `C` is one tick per full 1,281 cells
  below the previous record low. A new low is recorded even if the credit
  rounds to zero. Returning to a previous low earns nothing. Releasing an
  expert removes storage. Setting its weights to zero leaves it allocated.
- At unchanged size both terms are zero. Neither changes the paired
  standard error `se`. The growth charge is in ticks, separate from the
  registration fee and pledge.

Every guard must pass and `D` must be nonnegative. At `D = 0` the edit
must shrink the model and earn positive credit. Check `D + C > K` before
subtracting. Each net gain must reach `4,295 + 8 × se`. The sum of the
accepted net gains must meet block demand. The same net gains determine
author shares and upgrade voting weight. Migrations approved through the
upgrade process have neither a growth charge nor a shrink credit.

Adding one routed expert at launch adds 786,945 cells and costs 154 ticks.
With zero standard error, a quality gain of 4,449 leaves 4,295 ticks,
enough at floor demand. To meet initial demand of 17,180 alone, the same
edit needs 17,334 quality ticks. A first record-low release of one such
expert earns 614 ticks and still needs 3,681 quality ticks at the floor.

Check scoring work separately. Registration, landing, slot counts, bond
checks and migrations all use the same work prices. Registration checks
one declaration on the trial anchor. It reserves no slot or block budget.
Landing checks the actual models in order, with the smaller of the start
and live capacity multipliers for each resource. Count the baseline once,
each child once, its uncovered safety tests and all charged positions.
Other jobs also consume the block budget. For growth, check that the new
layout leaves room for future scoring and protected claims even after
capacity falls back to one unit. Recheck on the live prefix if an earlier
edit is omitted. See [spec 06](../spec/06-consensus.md#forward-capacity).

## Register and open an edit

Check the trial's registered schedule through the local node:

| Field | Meaning |
| --- | --- |
| `anchor` | Checked block before the trial starts |
| `start` | First registration height `a` |
| `trial` | Trial index `j` at the anchor |
| `seal` | Last registration height `c` |
| `draw_height` | Input height `s` for the trial draw |
| `first` | Earliest publication height `f` after delay and burial |
| `last` | Sole landing height `b` |

Before registration, review the author, payer, single payout account, exact
edit payload ID, declaration, hidden binding, stamp, fee, copy risk and
author's exclusive turn through `b`. When preparing a registration locally,
store the fresh secret salt with the payload in protected local storage
before transmission. Persist the signed submission ID and progress there as
well. At enrollment, the signed bytes suffice to relay an already signed
registration. Register during `a..c` and check successful inclusion on the
selected branch.
An enrollment burn stays charged on that branch even if the edit misses its
parent, is omitted or fails. Keep existing obligations visible when preparing
another attempt.

### Prepare, sign and file on a running node

The registration window is only a few blocks long, so prepare, sign and file
one commitment against the running node, without stopping it or copying its
archive:

1. `nacre work commit-prepare --payload REF` names your own verified build
   output. On the node's head it prepares the commitment for the start at the
   next height: declaration, fee, stamp, and a fresh secret salt bound into
   the hidden hash. Salt and payload are stored together in the node's
   protected training directory before the reply. The reply shows the
   trial deadline, `register_by` (the last block that can include it), the
   author, payer, payload, fee, stamp and the exact `core` bytes to sign.
   With `--expected MODEL` the core also carries a predicted parent: the
   checked model at the head now, since such an edit lands only first in
   its block; any other model is refused with `stale-reference`. A repair
   (`--repair-only true`) must name it and files with no bounty and zero
   signals. A standalone repair must land alone, change the model and clear
   all outstanding tests without increasing size or lowering quality.
   Every validator replays it in full. Unchanged size and `D = 0` can pass
   together. It lowers the recorded minimum on a new low, but its credit
   and paid gain are always zero. Only the repair payment applies. If a
   fix needs more cells, submit it as an ordinary improvement subject to
   the growth charge and all gain tests.
   A newer preparation replaces an older unsigned one, but not while a
   filing the node holds occupies your turn (`busy`). The filing reserves
   the node owner's per-opening device allowance (`opening_millis` of your
   grant in `training/policy.json`); without it the node prepares nothing
   (`human-action-required`), and it refuses `limit-exceeded` once your
   grant's remaining device time is below that allowance.
2. The node signs `core` itself with `--sign` and your installed automation
   key (see [Sign on the node](#sign-on-the-node)): the reply then also
   names the signed record as `commit` and its `authority`. Otherwise your
   isolated signer reviews and signs exactly `core` for `commit-sign` under
   the author's authority, with the initial rule if `initial` is true. The
   signed record is `core` followed by the authority and the sponsor flag.
3. `nacre work commit --commit REF --budget BUDGET --prepared ID --authority
   BYTES` files it. `REF` names the signed record, `BYTES` is everything
   after `core` in base64url. The reply repeats `register_by`. Once the
   window has passed the node refuses at once with "The commitment's
   registration window has passed." Prepare again on the current head. A
   commitment for a start the node has not reached yet is `not-found`.

A record signed and provisioned by a trusted local owner is still filed with
`--commit` and `--budget` alone.

A grant's `requests`, `fees` and `device_millis` are lifetime totals unless
the owner adds `"period": N` to it in `training/policy.json`. With a period
they are an allowance for every N blocks instead (for example 144): when a
period begins the node notes the grant's usage so far and allows one more
allowance on top, on the same work and filing IDs, so a filing that spans a
period change keeps its binding. `node principal` shows what is left in the
current period. The node registers new or changed grants of its approval
files at each new head, so an edited policy applies without a restart; a
grant whose terms conflict with its registered ones keeps the old terms
until it gets new IDs.

Use direct training authority for each commit or reveal. Session signers
need permission bit 48 for the commitment and bit 49 for the reveal, with
valid epoch, scope, expiry and allowance. On the founding network every
commitment also carries the author pledge, a separate signature over the
same core: your main key, or a session with permission bit 47 (see below). Only Master authority can sponsor
training. A human-created TrainingDelegate grant covers only the bound
work-only trial. Use the same initial authorization rule and delegation
bytes in both the commitment and opening, with each signed by that
delegate. Paid activity requires a matching bounded authority and any
required consent. Reveal incurs no second enrollment charge. Review fees
and maximum liability against the exact asset, branch and recipient. Keep
human signing and account secrets in the trusted local CLI.

### Sign on the node

The node itself signs your training filings with one automation key, so
nothing is signed by hand after this one-time setup:

1. Keep the automation key on the node: its 64-byte seed (the 32-byte
   ML-DSA-65 seed, then the 32-byte Ed25519 seed) in the node's private
   `sessions` directory as `key-<account>-<key ID>.seed`, readable by the
   node's account only. It is the same directory the node signs session
   payments from.
2. Once, with your main key at the private terminal, grant that key with
   `nacre wallet session-key-add`. Its AddSessionKey action names the key's
   public key, the training permissions (`actions` 844424930131968 for bits
   48 commitment and 49 opening; on the founding network 985162418487296,
   which adds bit 47 pledge), a NACRE daily limit, an expiry height and a
   free lane. The dashboard's "Add a session key" form builds that command
   when you tick "File training edits on its own". The terminal review
   names this training authority before you sign.

From then on:

- `nacre work commit-prepare --payload REF --sign` signs the prepared core
  under `commit-sign` and, on the founding network, the author pledge under
  `safety-pledge`, both with that key. File the returned `commit` and
  `authority` with `nacre work commit` as above.
- `nacre work reveal --commit ID --budget BUDGET` opens a commitment this
  node filed. Once the draw block `s` is checked, the node generates the
  delay proof, derives the draw from its own archive, takes the salt and
  payload from its protected handoff, signs the opening under `reveal-sign`
  and releases it as `work reveal` with `--opening` does. It answers
  `missing-data` until the draw is checked and the publication window has
  opened, and `busy` while a long delay proof is still being generated;
  ask again. The opening is signed once per draw; a draw on another branch
  is signed again.

The node picks the newest session key of the author that holds the needed
permissions, is current and unexpired, and whose seed it holds. Without one,
`--sign` and `--commit` refuse with `human-action-required` before anything
is signed. The node adds no limit of its own: your grant in
`training/policy.json` and the key's own limits set by you apply. Revoke the
key at any time with `nacre wallet session-key-revoke` or by changing the
account rule; the node then refuses to sign, and a revoked or expired key
also stops any edit it already pledged from landing.

### File unattended on the founding network

Create the key's seed in the node's sessions directory with
`nacre wallet session-key-new`, then once, with your main key at the
private terminal, grant it with `nacre wallet session-key-add`. Its AddSessionKey
action names the key's public key, `actions` 985162418487296 (permission
bits 47 pledge, 48 commitment and 49 opening), a NACRE daily limit, an
expiry height and a free lane. The
terminal review names this training authority before you sign. Each pledge
locks the full author pledge (0.04 NACRE) from your spendable balance and
counts against that daily limit together with the registration fee, so
choose a limit that covers the filings of 144 blocks. Nothing else limits
it.

With `--sign` the node signs `commit-sign` and `safety-pledge` over the
prepared version 8 core with that session key, and with `work reveal
--commit` the opening under `reveal-sign`. The signed record is `core`, the
commitment authority, the sponsor flag and the pledge authority. An isolated
signer may sign the same three with that key instead; `work commit` and
`work reveal` file either with no further approval. The pledge stays your
own deposit, returned or seized as before. A pledge with the main key still
goes through `nacre work pledge`.

Wait through the check height `s+K = first - 1`. Here `K` is the required
number of checked descendants of the draw block at `s`. Check the delay and
draw. Verify the exact seed, View and Draw ID before authorizing an opening
bound to the registered ID, salt and payload. A different draw requires
fresh authorization. Opening publicly discloses material that a later
rollback cannot recall. Review the ordered structural steps and any signed
rebase permission. Neutral rebase needs
explicit consent, disjoint live writes and sufficient post-growth capacity.
Ordinary Replace can overwrite newer values.

Before landing, recheck the branch, position, parent model and intervening
writes. If a conditional attempt misses, track its burn and recheck dependent
attempts against their original deadlines. A replacement parent can still
match if it has the same final model at `b−1` and the draw is unchanged.
Check position, conflicts, gain and inclusion even on a match. A scheduled
activation cancels every outstanding trial even if activation fails. A new
trial starts on the activation block's child. On stop, cancellation, reorg
or restart, keep the reveal material and obligations and check inclusion,
branch, window, consent, authority and remaining budget before resuming.

### Predict and read the landing decision

Once the draw block `s` is checked and the signed opening and its trial proof
are provisioned, `nacre work check-trial --opening REF --source SELECT` runs
the producer's own paired test with guards on your node against the trial's
current draw. It builds no block and discloses, signs and spends nothing, so
you can decide before filing the opening. On the landing parent `b−1` it is
the producer's exact preview (`check.exact` 1). Earlier it predicts that
decision for the case that no other edit lands first. The check scores on its
own copy of the head, so the node keeps serving and following while it runs.
If the head moved on before the check finished, `check.exact` is 0 and the
rows still name the parent they were measured on.

While the check runs, `nacre jobs status --job-id JOB` and `nacre work
release-status COMMIT --source head` show its `check` timing: `release_by`
(b−1, the last head on which a released opening still reaches the landing),
the blocks left until then, the rows scored out of both columns' total, an
estimated finish time from the rate so far, and whether that is before the
estimated time of `release_by` (`in_time`). The finish is estimated only
while the check runs; afterwards it is the time scoring ended. A queued or
cancelled check is shown as the latest one too. Add `--backend cpu` (or
`auto`, `metal`, `cuda`) to run this check on another scoring backend than
the node's; every backend returns the same decision. An active (policy 1)
trial is checked on the CPU only, so `metal` and `cuda` are refused for it
(`unsupported`).

When a producer compares your released edit, it keeps its decision as your
private measurement. `nacre work results COMMIT` shows it as `measured.*`
rows and `nacre work release-status COMMIT --source head` as `measured`.
Both report each guard and the first refusal under `refused.<reason>`.
The checks run in order of `guard`, `negative-gain`, `no-gain`,
`growth-charge`, `below-required-gain` and `below-demand`.

| Field | Meaning |
| --- | --- |
| `gain` | Measured quality gain D over the preceding model |
| `gain-pass` | Whether D alone reaches the threshold, for information |
| `credit` | Record-low shrink credit C |
| `credited-gain` | Net gain G = D + C − K once positive, otherwise null in the trial measurement |
| `required-gain` | Floor + ZScore × se, which G must reach |
| `guard.<name>.kind-<k>.change` | Child minus parent sum over that kind's rows |
| `guard.<name>.kind-<k>.allowance` | Rows × margin; the guard passes while change ≥ −allowance |
| `demand` | The block's required sum of net gains |
| `accepted-gain` | Sum of the block's accepted net gains |

Values are raw 05 ticks (2^32 per nat or score). Guard names are `loss`,
`graded`, `clean-recovery`, `calibration-correctness`,
`answerable-coverage`, `answerable-accuracy` and `generation`.

## Seal and open exam material

Use exam material only with checked rights, attribution, provenance and
novelty. Use an eligible license and a single immutable source with the
required attribution and license evidence. For an open-weight teacher post,
publish the teacher's identity, inputs and request hashes in the posting
report. The original exam material becomes public at opening. Before a
human seals an exam post, review the base, kind, public digest, exact tokens,
opening length, deposit and terms of public disclosure.
Review the deposit outcomes below and the maximum deposit loss separately
from the fees for sealing and opening. Keep the full post and fresh salt in
protected local storage.

Before sealing, check the per-block limits. Each block can include up to 4
seal attempts and up to 4 opening attempts, including failures. Overlapping
trials share the 4 opening attempts. A fifth attempt of either kind
invalidates the block. A successful seal at height `p` is assigned to the
trial starting at `p+1` and reserves no opening slot. Omission, duplicate
data, interruption or a base change can leave the deposit at risk.

Resolve the successful seal by its transaction ID, confirm its assigned
trial and check `c` on the selected branch. The opening interval is
`c+1..s−1`. The same sender must authorize the seal and opening with Master
authority. The opening has a separate fee, which a distinct Master may
sponsor. Review the full irreversible public disclosure, including the
original, tokens, license, attribution, report and salt. Confirm again
before authorizing the opening.

Check both the receipt status and the native event after inclusion.

- Status `0` with event data `010001` consumes the seal and burns the deposit
  immediately.
- Status `0` with event data `010000` consumes the seal and schedules the
  deposit return to the seal sender at `b + Maturity`, using Maturity at
  seal time.
- Revert (status `1`) or exhaustion (status `2`) emits no verdict event and
  leaves the seal and deposit pending. The failed attempt still costs fees.
- If no opening completes, the deposit burns at the originally scheduled
  landing height `b`, even if the trial was interrupted.

Record `b` and the return height once the seal is assigned, and recompute
them on a reorg.

## How to train

This chapter covers training the shared model and contributing gains with
the contributor loop in `tools/contributor/loop`. The loop trains, checks
and submits by itself, one attempt per trial, using the CLI operations
above.

### Verified gain, not memorized gain

The network uses the producer's paired test on the trial draw and
[prices each edit](#price-the-edit-before-registering) on the model it
actually changes. The draw is fixed only after registration, but the
pool it samples is public. An edit that memorizes public exam material can
still pass one draw without improving the model elsewhere. The loop
therefore submits an attempt only when both checks hold:

1. `trainer.py evaluate` runs the exact local check (`nacre work
   check-local`) and estimates quality gain D from held-out windows.
   By default the estimate must reach 1.25 × max(required gain, floor).
   One tick is 2⁻³² nat per scored target. Check the growth charge separately
   when planning an edit. The local margin alone cannot establish net gain.
2. The loss on a held-out set of broad open text must fall, by at least
   0.0005 nats per target and 0.02 % of the loss, measured over at least
   100000 targets. The held-out set shares no document and no 13-token
   window with the exam catalog, and training data shares none with the
   held-out set.

A gain on the exam sample with a flat or worse held-out loss counts as
memorized. The loop records it as `gate-failed` and does not register it.
It also costs no burn, because nothing is registered.

### Hardware

The trainer runs where PyTorch runs: a CUDA or Metal GPU with enough
memory for the model, its optimizer state and the chosen regions. The
loop's systemd unit (`tools/contributor/loop/nacre-contributor.service`)
caps the whole group with `MemoryMax=<about half your RAM>` and
`CPUQuota=<cores x 100%>`, numbers the person picks for the machine, and
runs it at `Nice=19` with idle I/O. The daemon config's `caps.memory_gb`
caps the trainer in decimal GB (1,000,000,000 bytes) and has no default.
The daemon compares the process group's combined resident memory with the
cap before rounding for display. If the machine also serves other
work, such as an inference service, `pause_when` names a command that
exits 0 while that work is busy (1 when it is free). The loop then stops
the trainer (SIGSTOP) and resumes it afterwards (`pause_mode` `end` ends
the attempt instead). The node's exact
checks run on the node's own scoring backend, and an active trial is
checked on the CPU.

### Data

Choose each source by these criteria. Never take a source from a list
because it is on the list.

- Its license allows training and redistributing the derived weights.
  Share-alike and attribution terms need a check against the network's
  terms.
- Its provenance can be verified: a fixed revision, a hash or commit, and
  a license file or dataset card at that revision.
- It contains no text generated by a language model, except teacher
  text that `loop.py teacher` or `loop.py distill` wrote: its shard names
  one teacher model and the request ID of every text, and the recipe
  records both.
- It is not exam material and not held-out audit material.
- It has the size and quality to matter: clean, deduplicated, broad text
  or code rather than boilerplate.

`tools/contributor/data/starter.json` lists pinned EXAMPLES (Wikipedia
dumps in six languages, OASST1 conversations, Lean mathlib, three
permissively licensed code trees, Project Gutenberg books). They are not
the place to get data. Search for datasets yourself or ask the person
which ones to use. The steering agent can run one read-only dataset search
on the Hugging Face Hub (a query string only). It can also propose
datasets from those results at a fixed commit. The loop then reads the
license from the dataset's own card.

Every source enters `contributor/sources.json` in the node data directory
as `pending`, including the starter examples. Only the person approves or
rejects a source, in the dashboard or at a terminal:

    python3 -I tools/contributor/loop/loop.py sources decide --contributor DATA/contributor ID approved

To decide once for many sources, the person can save a standing source
policy as `contributor/source-policy.json`:

    {"version": 1, "licenses": ["mit", "apache-2.0", "cc-by-4.0"],
     "origins": ["starter", "proposed-by-agent"], "max_bytes": 2000000000}

A new source whose license identifier is listed, whose origin is listed
(both by default) and whose pinned revision and known size fit then enters
as `approved`, recorded as decided by `policy`; every other source waits
as `pending`. `origins` and `max_bytes` are optional. Without the file, or
with a malformed one, every source waits. An entry already in the
registry keeps its decision and pin; a changed revision needs a new
entry. Only the person writes the file.

The loop trains only on approved sources. Fetch and prepare them with:

    python3 -I tools/contributor/data/fetch.py --registry DATA/contributor/sources.json \
        --manifest tools/contributor/data/starter.json --out DATASETS/fetched
    python3 -I tools/contributor/data/export_catalog.py DATA --out CATALOG.jsonl
    python3 -I tools/contributor/data/prepare.py --fetched DATASETS/fetched \
        --tokenizer TOKENIZER_DIR --catalog CATALOG.jsonl --out DATASETS/prepared

`fetch.py` checks every file against its pin and deletes a mismatch.
`export_catalog.py` reads exam Documents from a founding bundle's
`objects/` or a node data directory's catalog, where the node reads its
definition: `initial-inputs/objects/`, or `objects/` when the inputs lie at
the top. With no such folder or no Document in it there is nothing to
export: it says so, leaves `CATALOG.jsonl` as it was and exits 0. `prepare.py` writes token shards per source and the
held-out set. Point `daemon.json`'s `train` at `DATASETS/prepared/train`
and `heldout` at `DATASETS/prepared/heldout/heldout.bin`. The held-out
`manifest.json` lists each held-out document and each document dropped
for matching the catalog.

Preparing fetched sources rebuilds the shared held-out set. Include every
existing training shard in the rebuild or choose a fresh `--out` directory.
This also applies to `--only`. If you already added teacher shards, prepare
the fetched sources in a fresh directory, then add the teacher shards again
so they are checked against the new held-out set.

Teacher text comes from the person's `teacher` models through the node.
`loop.py distill` writes checked shards by category from a categories
file that the person writes:

    python3 -I tools/contributor/loop/loop.py distill --config steer.json \
        --categories categories.json --out DATASETS/teacher [--until 05:50]

For each category the teacher model writes a batch of prompts for one of
its topics, then answers each prompt in a request of its own. The
category's `check` decides what is kept: `conversation` (the turns after
the opening, alternating and ending with the assistant), `rust` (one
fenced `rust` block with `#[test]` functions and an assertion outside
comments and strings, which the configured `rustc` command, run as
written, type-checks with `--test --emit=metadata` in a folder inside the
output folder; nothing is run, and code that reads files or the
environment at compile time is refused), `math` (the prompt comes with its
final answer, kept as written, and the solution's last line must be
`Final answer: X` equal to it; a mixed number such as `1 1/2` counts as
its value and an exponent such as `2²` never as digits) or `none`.
Prompts and texts that repeat an earlier shard of any category, or nearly
repeat one of its prompts, are dropped, and so is a prompt or an answer
that is not valid Unicode text. A finished shard that the registry could
not take because another writer held it is entered at the next run.
`records`, `batch`, `max_record_chars`, `max_requests` (at most 250 per
shard, so a plan's teacher shards and its steering fit the recipe's 256
request IDs), `max_tokens` and `reasoning_effort` bound each category,
and `models` lists the teacher models the file allows. A failed request
counts toward `max_requests` too. A refusal for capacity waits with
backoff and asks again with the same request, so the node keeps its
idempotency key. Each wait is logged; `max_wait_seconds` bounds one wait
from the first refusal to the next answer, and since every category asks
the same model, a wait past it ends the run with its reason. A stop
signal (SIGTERM or SIGINT) ends dispatch while the request in flight
finishes: the node runs in a session of its own, out of reach of a signal
to the loop's process group. A request whose
outcome is unknown is asked again only as the same request of its run,
and once given up it is never sent again as a new one. A request refused
as too large counts as a request and is never asked again, and when two
requests in a row get the same refusal the category ends. `--until` stops
dispatch when no request could finish before that time, also after a
wait for steering, and `yield_to` names the steering agent's request
folder: while a request waits there or the agent is answering one, the
next teacher request waits. Each category gives one shard
`<source>/data.jsonl` with `provenance.json` (model, request IDs, the
license identifier and note, the check and the counts of refused
answers), entered as pending for the person. Then add the approved
shards to the prepared data without rebuilding the held-out set:

    python3 -I tools/contributor/data/prepare.py --add-teacher DATASETS/teacher \
        --tokenizer TOKENIZER_DIR --catalog CATALOG.jsonl --out DATASETS/prepared

A record that matches the exam catalog (by text, token sequence or
shingle), has the normalized text of a held-out document or shares a
13-token shingle with one is dropped, and a source that already has its
training shard keeps it. A shard is refused unless `provenance.json`
names one teacher model that `models.json` accepts and every record
carries that model and request IDs it lists; the counts next to the
tokens keep the model and the request IDs of the records kept, for the
recipe. The daemon reads them there for every plan, so `teacher_dir` in
`daemon.json` matters only for shards prepared before, and a teacher
shard without its provenance is never trained on as people's text. A
default plan takes the teacher shards of one teacher model in turn,
cycle by cycle, as many as fit the recipe's 256 request IDs.

### Methods

- `gradient` trains the chosen regions and exports Replace or LowRankAdd
  operations. Start here, with a small rank and a low learning rate on
  broad text.
- `grow` adds capacity that leaves the function unchanged at first (Grow,
  Allocate, Widen or AddLayer, spec 04) and then trains it. Include a
  bit-changing ordinary write. The whole edit must pay for the added cells
  even on a zero-fee trial. A paid structural registration also burns the
  structural surcharge. A structural win moves the next usable
  trial anchor to its landing height (spec 06, Trials).
- `weight-space` fits direct analytic edits, such as least-squares
  low-rank updates on activations, with no gradient loop. It is fast and
  small and suits narrow, well-measured targets.

With the bundled trainer, the default gradient plan starts a zero model
with the embedding, final normalization and output head. Once the model
is nonzero, the cycle number rotates the default selection through those
three tensors together and each active decoder block in turn. A block
selection covers attention and the dense or shared feed-forward network
with their input norms. It skips bypassed blocks, the sparse indexer and
routed experts. A trainer that lists explicit regions keeps its rotating
window of up to four names.

A plan names the method, regions, data sources and weights, a seed, a
rationale and bounded hyperparameters. The daemon rejects any other field,
an unapproved source, an unknown region and any value out of bounds.

`methods` in `daemon.json` lists the methods this machine may train with
(all three by default); the steering request offers only those, and a
plan with another method is refused before a trainer starts. A
`method_mix` keeps every group of methods in use:

    "method_mix": {"window": 10, "groups": [
        {"methods": ["weight-space"], "min_share": 0.4},
        {"methods": ["gradient", "grow"], "min_share": 0.4}]}

Over the last `window` attempts with an allowed method, whatever their
outcome, a group below its share is due. Of several, the one furthest
below its share goes first. A due group's methods are the only ones that
round, in the steering request (`methods`, with the counts in
`method_mix`) and in the default plan. Without a due group the steering
model chooses from every allowed method.

### The loop

The daemon runs on the training machine:

    python3 -I tools/contributor/loop/loop.py daemon --config daemon.json

Each cycle it syncs the node and reads the trial schedule and the model. It
asks the steering agent for a plan and waits `plan_wait_seconds`, then
falls back to its own default plan. The trainer gets the time left before
the target trial's registration window, less the evaluation reserve. The
daemon runs `trainer.py attempt` and `trainer.py evaluate` and applies the
gate. A passing edit is registered with `work build` (inert profile),
`work commit-prepare --sign` and `work commit`: the node signs with your
automation key ([Sign on the node](#sign-on-the-node)). After the draw it
is opened with `work reveal --commit`, which the node signs too, and the
verdict is read from `work release-status` and `work results`. External
`signer` commands in the daemon config (`commit` and `opening`) replace the
node's signature when you prefer an isolated signer. Training of
the next attempt overlaps a pending submission, but the author's turn
allows one registration at a time. If the model changes before
registration, the attempt is dropped as `stale-base`. The owner chooses
how each payload reaches the grant: `"provision": "builtin"` lets the loop
pass `--approve-build` so the trainer sets `build_payload` in
`training/policy.json`. With a command list, the daemon runs that command
before evaluation and again before submission. Starting the daemon is the owner's consent to file within
the grant without asking again.

A filing whose reply is lost (`filing-unconfirmed`, a timeout or a closed
reply) or that the node already holds (`filing-in-progress`) is reconciled
by its signed ID: the loop asks `work release-status` and otherwise sends
the same signed commitment again while its registration window is open,
never a fresh preparation. After the window release status decides. A
duplicate reveal means the node already holds the opening, so it is not
sent again.

The steering agent runs next to the person's local node:

    python3 -I tools/contributor/loop/loop.py steer --config steer.json

It sees the model inspection, the attempt history and the budget, and
answers with a plan. `instructions` in `steer.json` names a text file of
at most 16 KiB that is appended to the steering instructions for this
deployment; it never widens the request's bounds. `reasoning_effort`
is passed on to the service as written. A request that no model could
take only for capacity is asked again at the next poll when that poll,
`poll_seconds` later, comes before its deadline; a repair turn refused so
goes on at its own step with the first reply kept, also after a restart
of the agent. Nothing in the answer is run: the plan is checked
twice, and the search query is the only input to the daemon's search. The
agent also mirrors the machine's `contributor/` files into the local node's
data directory, so the dashboard shows the loop. It sends source decisions
and `control.json` back to the machine.

The loop sends every model request through the local node, named by
`nacre` (its binary) and `data` (its data directory) in `steer.json`. It
never reads `models.json` or the key file and speaks to no model service
itself. `nacre agent models --data PATH` gives it the checked model IDs
and roles and the steering choice in force, as the dashboard shows it;
each request is one job of `nacre agent contributor` or `nacre agent
teacher`, the node's own client for the service that the person's
`models.json` names. The agent manual (`SKILL.md`, "Model service") and
the node manual give the format and the rules. Steering asks the models
with the `contributor` role in file order (`auto`) or the one such model
the person chose; `off` asks none. The choice is read from the node
before every request and after every reply, and a reply from a model it
no longer names is dropped. `loop.py teacher` asks the `teacher` models
in file order: the first one that answers writes the whole shard, with
the request ID of every text. Each model gets at most its
`max_in_flight` requests at a time across every caller of the node, and
a top-level `max_in_flight` caps the requests of all models together.
With `key_files` each role reads only its own key file. The
node keeps the service's Retry-After and backoff per model, sends a
request whose outcome is unknown again only as the same request with the
same idempotency key, and refuses a reply that
names another model or holds the key. `max_tokens` is sent only when
`steer.json` or `--max-tokens` sets it. There is no spending, request,
token or time-of-day limit.
Without `models.json` no model request is sent: the daemon uses its own
default plan after `plan_wait_seconds`, and the person's own agent can
drive the node through MCP or the CLI. Every model-assisted plan records
the model ID and request IDs in the recipe.

The node's agent runs (`work agent-start`) cannot host this loop. Their
runner is built only on macOS, gives a run no network, an empty
environment and one image of at most 16 MiB, ends it after 24 hours, and
cannot commit or reveal.

### Reading the results

`contributor/status.json` shows the current state (`training`,
`evaluating`, `waiting-window`, `submitted`, `paused`, `stopped` or
`error`), the plan, the local figures and the resources.
`contributor/history.jsonl` has one line per attempt with
`outcome`, `why` and the network `verdict`:

| Outcome | Meaning |
| --- | --- |
| `landed` | Accepted at the landing height. Check `gain`, `award` and `burn` |
| `missed` | Registered and opened, not accepted (`why` names the refusal) |
| `not-registered` | Not included in the registration window |
| `gate-failed` | Failed the exact check, the gain margin or the held-out drop |
| `no-gain`, `out-of-budget`, `refused` | The trainer's exit codes 4, 3 and 2 |
| `stale-base`, `interrupted`, `failed` | Model changed, stopped or restarted, or an error |

The history field `exam_gain` is the local quality estimate. The loop
prefers the accepted block gain for `gain` and can fall back to measured
quality or public gain. For an edit's own net gain, check
`measured.credited-gain` in `nacre work results COMMIT` when available.

Many `gate-failed` lines with a small held-out drop can mean the data is too
narrow or the edit too large. For `growth-charge` the gain does not pay for
the added size. Try fewer new cells or a larger measured improvement.
For `below-required-gain` the net gain is positive but misses the threshold.
For `below-demand` the block total falls short. Burns are
charged only on registration, so the loop's network cost is the burns of
its registered attempts.
