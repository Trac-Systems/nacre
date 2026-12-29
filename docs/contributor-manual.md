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
