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
   out of submitted recipes. Use separate, approved contributor and teacher
   processes and endpoints when those roles are enabled.
3. Check the edit against the base and review its declared regions, ordered
   structural steps and live writes. Keep provisional inputs separate from
   checked branch and Release selections. An independent registration is the
   default. For a conditional attempt, review the exact expected model at
   height `b−1`, the required first position at `b`, dependencies and what
   happens if the prediction misses. Review other live attempts and their
   burns before committing.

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
   A newer preparation replaces an older unsigned one, but not while a
   filing the node holds occupies your turn (`busy`). The filing reserves
   the node owner's per-opening device allowance (`opening_millis` of your
   grant in `training/policy.json`); without it the node prepares nothing
   (`human-action-required`), and it refuses `limit-exceeded` once your
   grant's remaining device time is below that allowance.
2. Your isolated signer reviews and signs exactly `core` for `commit-sign`
   under the author's authority, with the initial rule if `initial` is
   true. The signed record is `core` followed by the authority and the
   sponsor flag. The node never holds the key.
3. `nacre work commit --commit REF --budget BUDGET --prepared ID --authority
   BYTES` files it. `REF` names the signed record, `BYTES` is everything
   after `core` in base64url. The reply repeats `register_by`. Once the
   window has passed the node refuses at once with "The commitment's
   registration window has passed." Prepare again on the current head. A
   commitment for a start the node has not reached yet is `not-found`.

A record signed and provisioned by a trusted local owner is still filed with
`--commit` and `--budget` alone.

Use direct training authority for each commit or reveal. Session signers
need permission bit 48 for the commitment and bit 49 for the reveal, with
valid epoch, scope, expiry and allowance. Only Master authority can sponsor
training. A human-created TrainingDelegate grant covers only the bound
work-only trial. Use the same initial authorization rule and delegation
bytes in both the commitment and opening, with each signed by that
delegate. Paid activity requires a matching bounded authority and any
required consent. Reveal incurs no second enrollment charge. Review fees
and maximum liability against the exact asset, branch and recipient. Keep
human signing and account secrets in the trusted local CLI.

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
Both name the first failing condition (`refused.guard`, `negative-gain`,
`no-gain`, `below-required-gain` or `below-demand`) and every guard:

| Field | Meaning |
| --- | --- |
| `gain` | Measured gain D of the edit over its parent |
| `required-gain` | Floor + ZScore × se, which G = D + credit must reach |
| `guard.<name>.kind-<k>.change` | Child minus parent sum over that kind's rows |
| `guard.<name>.kind-<k>.allowance` | Rows × margin; the guard passes while change ≥ −allowance |
| `demand` | The block's required summed gain |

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

The network pays only for gain that the producer's paired test measures on
the trial draw: G must reach Floor + ZScore × se and the block's demand, and
every guard must pass. The draw is fixed only after registration, but the
pool it samples is public. An edit that memorizes public exam material can
still pass one draw without improving the model elsewhere. The loop
therefore submits an attempt only when both checks hold:

1. `trainer.py evaluate` runs the exact local check (`nacre work
   check-local`) and estimates the gain against the network floor. The
   estimate must reach 1.25 × max(required gain, floor). The gain is
   measured in 2⁻³² ticks.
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
reference machine is an aarch64 CUDA system with about 40 GB of usable
memory that it shares with a live inference service. The loop's systemd
unit (`tools/contributor/loop/nacre-contributor.service`) caps the whole
group with `MemoryMax=40G`, `CPUQuota=1400%`, `Nice=19` and idle I/O.
`pause_when` names a command that exits 0 while that service is busy (1
when it is free). The loop then stops the trainer (SIGSTOP) and resumes it
afterwards (`pause_mode` `end` ends the attempt instead). The node's exact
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
- It contains no text generated by Claude or GPT models. Teacher text
  from the approved open-weight teachers is allowed when the recipe names
  the teacher model and its request IDs.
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

The loop trains only on approved sources. Fetch and prepare them with:

    python3 -I tools/contributor/data/fetch.py --registry DATA/contributor/sources.json \
        --manifest tools/contributor/data/starter.json --out DATASETS/fetched
    python3 -I tools/contributor/data/export_catalog.py DATA --out CATALOG.jsonl
    python3 -I tools/contributor/data/prepare.py --fetched DATASETS/fetched \
        --tokenizer TOKENIZER_DIR --catalog CATALOG.jsonl --out DATASETS/prepared

`fetch.py` checks every file against its pin and deletes a mismatch.
`export_catalog.py` reads exam Documents from the node data directory
or a founding bundle. `prepare.py` writes token shards per source and the
held-out set. Point `daemon.json`'s `train` at `DATASETS/prepared/train`
and `heldout` at `DATASETS/prepared/heldout/heldout.bin`. The held-out
`manifest.json` lists each held-out document and each document dropped
for matching the catalog.

### Methods

- `gradient` trains the chosen regions and exports Replace or LowRankAdd
  operations. Start here, with a small rank and a low learning rate on
  broad text.
- `grow` adds capacity that leaves the function unchanged at first (Grow,
  Allocate or AddLayer, spec 04) and then trains it. Use it when gradient
  edits stall near the floor. A structural step pays the structural
  surcharge in paid trials, and a structural win moves the next usable
  trial anchor to its landing height (spec 06, Trials).
- `weight-space` fits direct analytic edits, such as least-squares
  low-rank updates on activations, with no gradient loop. It is fast and
  small and suits narrow, well-measured targets.

A plan names the method, regions, data sources and weights, a seed, a
rationale and bounded hyperparameters. The daemon rejects any other field,
an unapproved source, an unknown region and any value out of bounds.

### The loop

The daemon runs on the training machine:

    python3 -I tools/contributor/loop/loop.py daemon --config daemon.json

Each cycle it syncs the node and reads the trial schedule and the model. It
asks the steering agent for a plan and waits `plan_wait_seconds`, then
falls back to its own default plan. The trainer gets the time left before
the target trial's registration window, less the evaluation reserve. The
daemon runs `trainer.py attempt` and `trainer.py evaluate` and applies the
gate. A passing edit is registered with `work build` (inert profile),
`work commit-prepare`, the isolated signer and `work commit`. After the
draw it is opened with the opening signer and `work reveal`, and the
verdict is read from `work release-status` and `work results`. Training of
the next attempt overlaps a pending submission, but the author's turn
allows one registration at a time. If the model changes before
registration, the attempt is dropped as `stale-base`. The owner chooses
how each payload reaches the grant: `"provision": "builtin"` lets the loop
pass `--approve-build` so the trainer sets `build_payload` in
`training/policy.json`. With a command list, the daemon runs that command
before evaluation and again before submission. Starting the daemon is the owner's consent to file within
the grant without asking again.

The steering agent runs where the model API keys are:

    python3 -I tools/contributor/loop/loop.py steer --config steer.json

It sees the model inspection, the attempt history and the budget, and
answers with a plan. Nothing in the answer is run: the plan is checked
twice, and the search query is the only input to the daemon's search. The
agent also mirrors the machine's `contributor/` files into the local node's
data directory, so the dashboard shows the loop. It sends source decisions
and `control.json` back to the machine.

Model access follows the development access rules. There is one fixed
endpoint and the approved model IDs only. The contributor preference is
Flash-Next, then DeepSeek, then Rororova, then Kitani when free. At most
two requests are in flight project-wide, with immediate admission. Retries
and parking follow the rules, a reply naming another model suspends that
model, and the daily caps are $4 (contributor) and $1 (teacher). Teacher
text comes only from DeepSeek between 00:00 and 06:00 UTC or from
Rororova on fresh reported spare capacity (`loop.py teacher`). Every
model-assisted plan records the model ID and request IDs in the recipe.

The node's agent runs (`work agent-start`) cannot host this loop. Their
runner is built only on macOS, gives a run no network, an empty
environment and one image of at most 16 MiB, ends it after 24 hours, and
cannot commit or reveal.

### Reading the results

`contributor/status.json` shows the current state (`training`,
`evaluating`, `waiting-window`, `submitted`, `paused`, `stopped` or
`error`), the plan, the local figures, the resources and today's model
spend. `contributor/history.jsonl` has one line per attempt with
`outcome`, `why` and the network `verdict`:

| Outcome | Meaning |
| --- | --- |
| `landed` | Accepted at the landing height; `gain`, `award` and `burn` are set |
| `missed` | Registered and opened, not accepted (`why` names the refusal) |
| `not-registered` | Not included in the registration window |
| `gate-failed` | Failed the exact check, the gain margin or the held-out drop |
| `no-gain`, `out-of-budget`, `refused` | The trainer's exit codes 4, 3 and 2 |
| `stale-base`, `interrupted`, `failed` | Model changed, stopped or restarted, or an error |

Many `gate-failed` lines with a small held-out drop mean the data is too
narrow or the edit too large. `missed` with `below-required-gain` means
the local estimate was optimistic: raise the margin factor. Burns are
charged only on registration, so the loop's cost is the burns of its
registered attempts plus its model spend.
