# Nacre contributor manual

This procedure applies to every contributor. The MCP server serves the same
manual at `nacre://contributor-manual`. Check the operation inventory and the
daemon's status before starting. Use only a build and network authorized
for the work.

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

### Check payload size and delivery

On network 1 at founding, a single edit can use the entire **4 GiB
(4,294,967,296 bytes)** of detached payload space. Count the encoded
operations, framing and recipe. Each payload byte costs **zero**.
On paid starts the registration burn is 1,000 base units plus 100 per
explicit Use and 100,000 once for structure. Work-only registration
waives the burn. The 4,000,000-unit pledge still applies.

Check `nacre compute budget --source head`. For a new start multiply
`capacity.next.data.coefficient` by two raised to
`capacity.next.data.exponent`. At landing the smaller of the start
and current allowances applies, shared by all selected edits. A
zero-bond producer must also fit one founding unit. Check registration,
operations, changed positions, scoring, memory and storage separately.

Plan how a producer will get the opening. The network splits large
objects into 1 MiB parts. The pending relay accepts only a **complete**
opening with proof and payload up to 4 MiB in total. For example, a
100,145,791-byte edit fits the founding payload budget but needs a
producer with direct access after release. If relying on pending relay,
fit the whole item before paying to register.

This checkout can still return `too-large` at a local 16 MiB check.
The [local size rules](../spec/13-interfaces.md#local-edit-size) require
the node to check the live limits and available operator resources
through build, preparation and opening. Allow 40 extra bytes for the
protected salt and length, plus space for copies, records and scratch.
See the [size calculations](../spec/contributor-loop.md#edit-size-and-delivery).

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
   signed record includes the author authority and sponsor option after
   `core`. The founding network also requires a separate pledge authority
   at the end, even when the same key signs both.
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

Use [Create a session key](manual.md#create-a-session-key) on the training computer.
The operator runs `nacre wallet training-access` for missing host permissions, opens
the standalone dashboard and chooses **Train with this machine**. Check the funded
**Training account**, daily limit and end. The `work_account` diagnostic is a
**Local job ID — never send money here**. For a separate wallet computer use
`nacre wallet join-request --id ID`, export the public file and compare the two
terminal codes before authorizing it. The seed stays on the training computer.

The person runs `nacre wallet approve-request --id ID` on the wallet computer.
Wait for the prompt, supply the password and any required recovery passphrase,
check the grants, pledge risk, fees, deposits and first invalid block and confirm
the list once. Never enter recovery words. Agents explain and wait. They never run
human commands, answer prompts, handle secrets or change protected files.

After a checked receipt the node installs the bounded key and local policies.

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

The node checks the exact service, principal, grant, account, key and checked
branch before using a managed key. It checks funds, held amounts and the remaining
allowances through landing. There is no fallback to another signer. Keep the machine
available for its openings. A stopped service can be resumed separately. Key approval
does not install software or grant source, provider, payout or model permissions.

### File unattended on the founding network

The training key has bits 47 for pledges, 48 for commitments and 49 for openings,
no co-key and no payment permission. Where session pledges are absent it has only
bits 48 and 49. An approved service can use it without another password. Each
founding registration locks 0.04 NACRE, including fee-free registrations. That
pledge and the self-paid fee count once in the last 144 blocks. Refunds do not reset
the limit. A fault can cost the pledge. Genesis supplies no spendable funds.

Each machine has its own allowance against one balance and shares the author turn.
Only the original machine can finish its opening. Wait for landing before renewing
there. A lost machine can be revoked directly from the wallet. Revocation or expiry
can prevent an edit from landing. Check each outcome after a multi-machine review.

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
private measurement. `nacre work results --commit COMMIT` shows it as `measured.*`
rows and `nacre work release-status COMMIT --source head` as `measured`.
Read `measured.refused.<reason>` in results or `measured.refusal` in release status.
For ordinary improvements the checks run in order of `guard`, `negative-gain`, `no-gain`,
`unpaid-growth` (called `growth-charge` in 13), `below-required-gain` and `below-demand`.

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

Start with **self-teaching**. After setup the local service uses the
node's own teacher text to prepare training and held-out records, run
bounded attempts and file edits that pass the [local gate](#what-gets-filed).
It tracks openings independently of generation and training. Choose
[steered edits on fetched data](#steered-edits-on-fetched-data) instead
to work from approved downloads. Both modes use the
[verified local build](../spec/contributor-loop.md#verified-local-build).
An inert build accepts only an unassisted script. Never strip provenance.

### Set up teacher-only training once

An operator can authorize days of work from the local teacher alone.
Any agent can explain this setup and monitor permitted status. The
service continues when the conversation ends. The operator chooses
funding, pledge risk, keys, data rights, paid use, machine limits and
the duration of the grant. Keep these files private and outside prompts.

1. Approve the standalone node, private data and export directories,
   training service and restart policy. Match `cli.json`, `grants.json`
   and the daemon principal to the [required operations](../spec/contributor-loop.md#standing-authority).
   Include the scoped `compute/budget` read for live sizing.
   A scoped agent's `agent-standing.json` covers only its listed eligible
   rows. It cannot grant model export or local checks. Run the service
   locally even if an agent monitors it remotely.
2. In `models.json` give the chosen service the `teacher` role. Configure
   its key privately if needed. Review the categories, output rights,
   public model and request IDs, and provider cost limits. Verify the
   role with `nacre agent models --data DATA`. A `contributor` role is
   optional. Steering `off` leaves generation enabled. Without an eligible
   teacher, new text waits. No outside dataset supplies the shortfall.
3. For the default category license, save this explicit opt-in in
   `DATA/contributor/source-policy.json` once.

   ```json
   {"version":1,"licenses":["teacher-output"],"origins":["teacher"]}
   ```

   A category with a different license needs that reviewed identifier.
   The dashboard labels origin `teacher` as “Written by your teacher model”.
   The service pins the exact `data.jsonl` bytes by SHA-256 and checks
   node receipts. A match enters as approved by policy. A mismatch waits
   without prompting. Omitted origins exclude teacher text. Existing
   decisions stand. A revision change requires a fresh ID. On startup and
   shard completion the service can recover old pending teacher entries
   only with matching files and verifiable evidence.
4. Fund the author and [set up the filing key](#sign-on-the-node). The private
   review shows the service and resource limits. A fresh approval creates the
   dedicated `training/policy.json` grant and separate `sessions/policy.json`
   grant on receipt. Check the distinct work and filing budgets, expiry, fees,
   device time and positive opening reserve. Existing service limits still apply.
   The new teacher setup uses weight-space and gradient methods. Repair, bounties,
   safety reports and rebase start disabled. Approve [overlap recovery](#the-loop)
   separately if needed. A Replace can overwrite newer values. Only the operator
   can renew or expand authority. The loop never edits grants or handles seeds.
5. Start from `tools/contributor/loop/daemon.example.json`. Set the
   approved binary, data, work and trainer paths, memory and time limits,
   evaluation reserve and principal. Remove `starter` and any `signer`.
   Merge this fragment, adapting paths to an isolated local output root.

   ```json
   {"provision":"teacher","methods":["weight-space","gradient"],"search":false,
    "teacher_dir":"datasets/prepared/shards","train":"datasets/prepared/train",
    "heldout":"datasets/prepared/heldout/heldout.bin",
    "evaluate_seq_len":256,"evaluate_windows":512,
    "self_teach":{"steer":"steer.json","categories":"categories.json",
                  "tokenizer":"tokenizer","interval_seconds":300}}
   ```

   Use the pinned tokenizer. In `steer.json` point `nacre`, `data` and
   `contributor` at that same installation, use private state and exchange
   directories and set `transport.local` to the data root. Use reviewed
   categories with bounded requests. Never import development material,
   private conversations, tests or examples.
6. Run the [daemon](#the-loop) as the approved service. On startup and
   every interval it recovers finished shards, checks the exam inventory,
   runs a bounded `loop.py distill` pass and prepares approved shards via
   `prepare.py --add-teacher`. No manual fetch, export, shard approval,
   payload approval or signature is needed for routine work. Stopping the
   service during a pass leaves the producer schedule unchanged. If work
   was due, it can resume as soon as the service restarts.

### Choose the work

The [unattended service specification](../spec/contributor-loop.md#work-selection)
defines these defaults for both teacher text and approved fetched data.
Check the installed operation list and `nacre work training-status` for
support before enabling a service. An older build can reject these fields.

```json
{"objectives":{"repair":true,"bounties":true,"safety_reports":true}}
```

Set a switch to false in the daemon configuration or the dedicated
training grant to stop new work of that kind. The more restrictive
setting wins. Existing openings still need attention. Repairs and
bounty tags share your approved methods, data, session, fees, pledge
allowance and machine limits. They require no additional signatures
from you. Outstanding filings take priority over new work.

**Repairs.** Read `nacre safety status --source head` and `nacre safety
findings`. An open episode takes priority. The service uses the affected
rows as a guide and checks all permanent tests, including earlier
repairs. It prefers a ready improvement that also clears the episode.
Otherwise it can file a standalone repair with `--repair-only true`
and `--expected` set to the checked manifest. Validation and held-out
loss must not increase. The change must fit without growth and pass
all guards. No positive gain margin applies. The repair must land
alone on its predicted parent while the episode is still open.

Only the first clearing edit earns one `RepairPayment` order, in
addition to any ordinary award. Check `nacre safety payments --commit
ID` with the clearing ID. A queued order can wait indefinitely. Check
`nacre wallet safety --account ACCOUNT --source head` for installments
from funding and pledge return from landing. A finding against the
clearing edit can cancel its order or seize unpaid installments.

**Bounties.** Read `nacre bounty list --source head` and `nacre bounty
show --id ID`. The test stays hidden. By default the service aims to
reduce general loss on approved data. To restrict targeting, map bounty
IDs to eligible source IDs in the daemon's `bounty_sources` object.
Only improvements passing the ordinary gate and a separate validation
estimate of at least `min_gain` can carry `--bounty ID`. The first
possible landing is one trial length after funding. The edit must land
by `open_until` with one of two tag slots still available.

Watch `nacre bounty status --id ID --source head`. A timely reveal after
`open_until` through `reveal_by` pays qualifying authors at settlement
in proportion to actual test gains. Without a reveal, tags share equally.
If nobody qualifies, or there are no tags, the creator receives the
refund. The training service never spends funds on bounty transactions.

**Safety reports. Opening a report makes the trigger permanent and
public.** The service runs synthetic checks offline after each landing.
It requires an exact replay of a new prohibited effect on the accepted
pair, still reproducible on the checked release and eligible for a first
finder award. Training alone gets you to “Report ready for terminal
review”. The node requires explicit terminal approval of the exact
commitment and opening. Neither a session nor a standing client grant
can authorize those signatures.

For unattended filing, separately authorize an [independent
reporter](../spec/contributor-loop.md#reporter-authority) at setup.
Bind the grant's `reporter` limits to its protected settings. Use a
dedicated Master account funded only for `ReporterPrincipal` and both
fees. Its signer refuses all other uses locally. Protect the entire
balance, including finder credits. The node never lends it a key.

Read `nacre work training-reports` or the dashboard for the target,
principal, fees, inclusion heights, next deadline and result.
After confirmation at c the opening must land in c+1 through c+32.
The first proven report returns principal and earns a share of the
seized unpaid awards and any seized pledge. A shortfall to the finder
minimum waits for funding. Additional and duplicate positives return
principal only. A completed negative burns it. At c+33 an unresolved
reservation burns unless a finding against the edit already exists.
Included transactions cost fees even on failure. After a lost reply,
check both signed IDs. Never change and sign the report again on retry.

### What gets filed

For `gradient` and `grow`, the target service
[fits the trained change](../spec/contributor-loop.md#fitting-gradient-and-grow-exports)
to the live limits and delivery route. It compares exact changed rows
with low-rank approximations on training validation windows. If needed
it drops lower-priority rows and checks again. Dropping rows leaves the
full growth charge in place. The held-out set stays out of selection.

After a confirmed payload `too-large` refusal before signing, the
service can make one smaller export from the saved checkpoint without
training again. The new ID needs its own review, build and all checks.
Never replace a signed or possibly submitted edit this way.

For ordinary improvements the trainer requires a strict improvement on validation windows
reserved within the training shards. It applies the exported edit to
the checked parent. A separate frozen benchmark and a valid, unskipped
`nacre work check-local` on that same build are both required. The local
check establishes applicability. It cannot predict the network draw.

By default the loss must fall by at least 0.0005 nats per target and
0.02 % of the starting mean on at least 100000 distinct held-out targets.
The loop estimates quality gain D in ticks of 2⁻³² nat per target. It
[prices the edit](#price-the-edit-before-registering) and requires
estimated net gain `D + C − K` to reach 1.25 times the larger of the
estimated requirement and floor, rounded up. A failed gate costs no
registration burn. Only the network's draw, guards, size pricing and
block demand decide acceptance. A teacher-only benchmark measures
transfer within that distribution.

### Hardware

Budget for model storage, candidate copies, exact scoring, data,
exports and any optimizer state. The analytic method can run on CPU.
Device acceleration requires matching results.
The loop's systemd unit (`tools/contributor/loop/nacre-contributor.service`)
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

For the teacher-only profile skip fetching entirely. The service exports
the exam catalog solely to exclude matches. It verifies all expected
Documents in a fresh destination before preparation. The exporter checks
the installed Pool and active Document IDs against the checked service's
`DATA/contributor/exam-catalog.json` binding. The preparer checks the export
again before accepting it. A missing, empty, stale or incomplete inventory
pauses preparation.

For a separate fetched-data setup, `tools/contributor/data/starter.json`
contains examples only. New entries in `contributor/sources.json` wait
as `pending` unless a standing policy matches. The operator can decide
an individual entry on the dashboard or at a terminal.

    python3 -I tools/contributor/loop/loop.py sources decide --contributor DATA/contributor ID approved

For example, a separate policy for fetched data could contain

    {"version": 1, "licenses": ["mit", "apache-2.0", "cc-by-4.0"],
     "origins": ["starter", "proposed-by-agent"], "max_bytes": 2000000000}

These two origins are the defaults. An optional size limit requires a
known size within that limit. An absent or invalid policy grants nothing.
For approved fetched sources, export to a fresh file and verify its
inventory before the final command.

    python3 -I tools/contributor/data/fetch.py --registry DATA/contributor/sources.json \
        --manifest tools/contributor/data/starter.json --out DATASETS/fetched
    python3 -I tools/contributor/data/export_catalog.py DATA --out CATALOG.jsonl
    python3 -I tools/contributor/data/prepare.py --fetched DATASETS/fetched \
        --registry DATA/contributor/sources.json --tokenizer TOKENIZER_DIR \
        --catalog CATALOG.jsonl --out DATASETS/prepared

### Steered edits on fetched data

Use the standalone service, grant and session from
[setup](#set-up-teacher-only-training-once) steps 1 and 4. Set
`"provision":"fetched"` in both the grant and daemon. List the approved
methods in the grant's `teacher_build` and daemon's `methods`. Configure the
`contributor` role with public request IDs and cost limits on the same
node. Use the [fetched source policy and preparation](#data) above,
point `train` and `heldout` at that output and set `search:false`.
Omit `teacher_dir`, `self_teach`, external signers and all teacher text.
The daemon runs local steering with its evidence journal. Start only
the [daemon](#the-loop) for this mode. Add the following settings,
resolving the paths relative to the daemon configuration.

```json
{"provision":"fetched","search":false,
 "fetched":{"directory":"datasets/fetched","tokenizer":"tokenizer","steer":"steer.json"},
 "train":"datasets/prepared/train","heldout":"datasets/prepared/heldout/heldout.bin"}
```

Use a dedicated work directory. The private download directory, prepared
root and tokenizer directory are separate. Use the same node and local
transport in the steering configuration. The service rechecks the frozen
generation against the current catalog. It waits for an approved source
and a checked contributor response. A missing or invalid response cannot
start a default training attempt.

The trainer supports version 1 fetched streams. A single plain text,
Markdown, JSON or JSONL file needs its SHA-256 revision and a URL ending
in the filename. A Git tree needs its approved commit and ordered
extensions. Keep the Git objects for review. A version 2 frozen
generation requires separate trainer support. A teacher-only grant
does not authorize this mode.

The [verified build](../spec/contributor-loop.md#verified-local-build)
checks one contributor run, including repairs, and no teacher runs.
Keep the pinned downloads, license evidence, prepared streams, indices
and frozen held-out set available for verification. In plan order, each
DataRef carries the training stream's `recipe-input` hash and license. Standing
policy covers matching sources and the grant covers qualifying builds
without individual approval. A local fallback cannot file under this grant.

### Teacher records and held-out set

Verified fetched preparation reuses and checks its frozen held-out set.
Choose a fresh `--out` directory to build a new benchmark. Add any teacher
shards again so preparation checks them against the new held-out set.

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
shard, subject also to the plan's combined limit of 256 request IDs), `max_tokens` and `reasoning_effort` bound each category,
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
answers). The service checks both the prompt batch and answer dependencies
against the node and registers the completed shard under the source policy.
The next shard starts a fresh node run at step zero, even when the same
teacher writes both shards in one pass.

The loop checks the node before planning, training and building. A run
can have receipts for every text in a shard while a later request is
pending or active. The loop skips that shard and can use other finished
runs with the same frozen benchmark. If none are ready, `paused_reason`
reports the wait for the teacher run. The loop checks again on each poll.
If training already finished, it keeps the result across restarts. Once
the run finishes, the loop rechecks the inputs and current head and
builds the same edit once without repeating training.

For older shards without a `requests` map the service can use the
matching entries in the private `attempts` record. It verifies the
original pins, local node receipts and replayed text. Check the
`teacher-skipped` entries in `WORK/self-teach.log` for missing or
unverifiable evidence. Leave the original files and decisions intact.

The first teacher-only preparation fills the held-out set first, in
source and line order. It takes whole eligible records until there are
enough targets for the required full windows. All remaining eligible
text goes to training. Preparation excludes catalog matches before
the split and removes exact, normalized and shared 13-token matches
to held-out records from training. The split remains provisional until there
is usable training data and enough targets. At 256 targets per window
the default gate needs 391 complete windows, or 100096 distinct targets.
The service collects more shards as necessary. Watch the target count,
since the first token of each record supplies context.

Once complete, `heldout/heldout.bin`, its index and `manifest.json`
identify a frozen teacher generation. Later additions reuse it unchanged
and undergo the same exclusions. This includes older generations selected
by fraction. Keep their original split settings. The fraction no longer
sets aside a share of each new teacher shard. A damaged set stops use. The service
rechecks pins, approvals, licenses and receipts through filing. A missing
teacher record never becomes an unassisted input.

After a new block or a same-height replacement, the service checks the
frozen set against the new head's exam inventory while the teacher keeps
writing. It also checks for a missing `WORK/teacher-catalog.json` between
passes. This refresh runs at most once per head and shares a time limit
of 120 seconds or `caps.seconds`, whichever is shorter. It uses the same
checks and publication lock as a completed shard.

Planning, training start and filing wait for a current stamp. If the check
fails, the stamp stays absent. Look for the reason in the waiting status
or a `teacher-wait` entry in `WORK/self-teach.log`. The next head or a
regular preparation can check the same frozen set again. Leave the held-out
files and stamp under service control.

`prepare.py --add-teacher` takes the checked export and
`--registry DATA/contributor/sources.json`. It checks each eligible shard
against its approved revision and the private registration pin under
`DATA/contributor/teacher-pins/`. Pass the service's evaluation length,
window limit and target minimum through `--evaluate-seq-len`,
`--evaluate-windows` and `--heldout-min-tokens`. Before the gate has enough
targets and a usable training source, each call reports the provisional
counts. The frozen manifest has `"origin": "teacher"`. Later runs require
the same fraction and token cap and check that the set still supports the
configured gate. Use `--existing-fetched` when adding approved teacher
shards to an existing fetched benchmark.

### Methods

In teacher mode the grant's `teacher_build` and the daemon's `methods`
both default to `["weight-space","gradient"]`. The operator can narrow
either list. Only their intersection is eligible. A missing grant never
enables training.

- `weight-space` uses the analytic start at zero and can fit the output
  head once features exist. The local planner prefers the untried
  analytic start at zero or near zero.
- `gradient` stays eligible even at zero. It trains selected regions.
  For gradient and growth, omit `init_std` to use 0.02 or choose a finite
  value greater than zero and at most one. Leave it out of weight-space.
- `grow` requires explicit inclusion on both lists. It waits for a nonzero
  parent and a plateau at the current size, normally three failed
  gradient comparisons. It needs a bit-changing write and must pay the
  full size charge. A failed analytic attempt never unlocks growth.

With the bundled trainer, the default gradient plan starts a zero model
with the embedding, final normalization and output head. Once the model
is nonzero, the cycle number rotates the default selection through those
three tensors together and each active decoder block in turn. A block
selection covers attention and the dense or shared feed-forward network
with their input norms. It skips bypassed blocks, the sparse indexer and
routed experts. A trainer that supplies a region list without a full model
layout keeps its rotating window of up to four names.

An optional `method_mix` can set minimum shares over recent attempts.
The largest shortfall takes priority among eligible methods. Steering,
fallback and retries stay within both the grant and the configured list.
With only `weight-space`, no other method can run. When nothing improves,
the loop records the result, rotates eligible data and seeds, and backs
off while production and filing checks continue. It never lowers the gate.

### Weight-space programming

A weight-space program computes new weights directly from training
pairs and the checked parent. Choose the permitted tensors, data and
comparison budget. The [analytic trainer](../spec/weight-space.md)
chooses the exact columns and values. It compares the encoded writes
with the unchanged parent using the integer scorer. No optimizer,
learning rate, random initialization or code from a reply belongs here.

#### Find a target

Pin one checked block and manifest. Use these [node operations](../spec/13-interfaces.md)
only through authorized reads. Keep every page at that point. If it
changes, refresh the inspection before choosing a plan.

| Operation | How to use the result |
|---|---|
| `work/loss-map` | Look for persistent high loss on comparable rows. Choose approved training sources that exercise the weak pattern. |
| `work/behavior-map` | Identify regressions to watch alongside the loss. Check the units and direction of each metric before comparing runs. |
| `work/regions` | Resolve region references against the exported names, slots and shapes. Intersect them with the main-path choices offered to the plan. A whole-tensor reference grants no write permission. |
| `work/probes` | Replay the same principal's imported [scorer Vector](../spec/03-scorer.md#determinism-and-test-vectors) for that manifest. Read `probe.N` in Vector order via `jobs/page`. Compare `hidden` channels and target `logit` values at matched positions across authorized examples. Keep probes outside the recipe. |
| `work/predicted-risk` | Supply known commitment links and an honest `complete` flag. Check `coverage_complete`, possible burn and, for proposed terms, `burn_if_registered`. This measures filing exposure. It cannot rank tensors or certify a free region. |

Empty maps mean no installed observations. Use checked inspection and
approved training and validation comparisons. Never infer zero weights
from empty pages or a failed inspection. Check [activity](../spec/contributor-loop.md#checked-activity)
separately. Prefer choices clear of live declarations, then the least
recently contested writes. Keep required tensor groups together.

#### Choose the program

- **Zero.** Require `zero_model` from the complete export. Request
  `embed_tokens.weight`, `norm.weight` and `lm_head.weight` together,
  with no row filters. A head alone receives a zero vector. Starting at
  column zero, width k gives up to k−1 frequent input tokens their own
  classes and pools the rest. The embedding selects a class, unit final
  gains carry it through and the matching head columns score next-token
  counts. At rank 1 every input shares the same prediction.
- **Near zero or flat.** On a nonzero export, `near_zero` signals sparse
  tables or small gains. The trainer also checks whether at least three
  quarters of sampled logit ranges are at most 1/256 nat. Offer the same
  three tensors to try the count program in one quantization group.
  The trainer tries narrower all-zero spans before allowing magnitudes
  up to 2⁻¹² across all three. Check the actual width. Even a zero span
  can change neighboring quantized values. Score the whole parent with
  the edit applied. Never reset other columns.
- **Active features.** If hidden channels distinguish contexts but
  logits still miss likely targets, request just `lm_head.weight` on a
  nonzero parent. The trainer ranks channels by summed squared activation
  and fits the target score minus the current logit on each selected
  positive-energy feature. It scores the combined ridge corrections
  together. The three-tensor plan can also try this fit. If neither
  program has a candidate, expect `no-gain`.
- **Gradient.** If different contexts need different predictions but the
  available features do not separate them, changing the head alone has
  limited scope. Try `gradient` on eligible upstream regions to learn
  features or coordinate changes across layers. Budget for optimizer
  state and training steps. At zero keep the three starting tensors
  together for this method too.

#### Set the comparison budget

Start with the following `hyper` defaults if the operator's bounds and
resources permit. Use the effective values reported after memory fitting.

| Field | Default and bounds | What to change |
|---|---|---|
| `rank` | 8, range 1–8 | More columns separate more input classes or fit more features. Fewer can reduce payload bytes, working memory and interference from correlated features. Neither program changes the allocated size. |
| `ridge` | 0.01, range 0–1000 | Increase to damp large corrections on weak features. Reduce if useful changes shrink away. It affects only the later fit. |
| `scales` | `[0.25,0.5,1,2,4]`, 1–32 distinct values in [0.000001,100] | Smaller values soften count scores or corrections and may disappear in quantization. Larger ones can overshoot. Each scale costs one comparison per available program. Budget ten steps for five scales with both programs. |
| `windows` | 16, range 1–128 | More training windows can stabilize sparse counts and feature estimates at higher memory and scoring cost. Sampling can revisit pairs. |
| `seq_len` | 128, range 2–2048 targets | Longer windows preserve more context within a record and cost more. Shorten for short shards or memory pressure. |
| `validation_windows` | 8, range 1–128 | More validation windows can make scale selection less sensitive to a single sample. Every candidate must score all of them. |

Keep `"quant":true`. Compare all trials on identical validation positions.
The parent wins ties. These windows never count toward the separate
frozen gate. Reserve time for that gate and for openings.

#### Design the next attempt

In the authorized private results, check the effective plan in
`recipe.json` and the branch (0 counts, 1 head fit), actual columns,
winning scale and validation losses in `local-eval.json`.
Then check [history](#reading-the-results). A negative `heldout_change`
means loss fell. Compare the drop with both required margins and estimated
net gain with the threshold including uncertainty. A valid local check
alone establishes applicability.

For example, if the active head fit wins validation only at the smallest
scale, try `[0.0625,0.125,0.25,0.5]` on a subsequent eligible plan.
Keep rank and ridge fixed to isolate the scale choice. If several
correlated columns overshoot together, try fewer columns next. If
validation improves but transfer repeatedly fails, broaden the approved
training mix. For `no-gain` check feature activity and which writes
survived quantization before spending more steps. Use validation for
selection. Never tune against individual held-out or exam records.

Weight-space programming is young and techniques evolve. Read current
work, form a testable hypothesis and try new program designs within the
specified choices, approved budgets and local gate. Track comparable
parents and costs, keep designs that land and publish reproducible
findings, including failures, using only approved public information.
No design guarantees transfer, acceptance or payment.

### The loop

Run the service on the training machine. The loop starts preparation
with its own Python interpreter. From the repository root, create the
environment once at a path the service account can use.

    python3.13 -m venv /opt/nacre/venv
    /opt/nacre/venv/bin/python -m pip install --require-hashes --no-deps -r ci/requirements-ci.txt
    /opt/nacre/venv/bin/python -I -c 'from tokenizers import Tokenizer'

The locked requirements include `tokenizers` and `blake3`. If this
environment also runs the [trainer](../tools/contributor/trainer/README.md),
install its NumPy and PyTorch builds for the machine in it as well.
Use the absolute interpreter path for the service even if your shell
already has a virtual environment active.

    /opt/nacre/venv/bin/python -I tools/contributor/loop/loop.py daemon --config daemon.json

For systemd set `@VENV@` to `/opt/nacre/venv` in
[`nacre-contributor.service`](../tools/contributor/loop/nacre-contributor.service).
For launchd use absolute paths in the job's argument list, for example

```xml
<key>ProgramArguments</key>
<array>
  <string>/opt/nacre/venv/bin/python</string>
  <string>-I</string>
  <string>/opt/nacre/repo/tools/contributor/loop/loop.py</string>
  <string>daemon</string>
  <string>--config</string>
  <string>/opt/nacre/daemon.json</string>
</array>
```

If a required import fails, `contributor/status.json` names the missing
module and the running interpreter. Correct the service command or its
environment and restart the service. Preparation errors also appear in
`paused_reason`.

The service reads the checked model and trial schedule. In fetched
mode use the [local steering settings](#steered-edits-on-fetched-data).
For separate steering outside fetched mode, run
`/opt/nacre/venv/bin/python -I tools/contributor/loop/loop.py steer --config steer.json`.
It can request only an allowed plan. Outside fetched mode, steering
off, a timeout or an incompatible response leads to a local plan. In teacher mode, generation
and any accepted steering must fit one exact model identity and the recipe
limits including 256 ordered request IDs. Otherwise the loop replans
independently with compatible teacher inputs. It never runs code from replies.

Before a new attempt the loop hashes local prepared streams and indexes
in chunks, including files over 1 GiB. A fetched plan requires every
selected source. In other modes, if a source cannot be pinned,
the loop records `source-skipped` in the journal and trains on the
remaining inputs. It waits if none remain. Existing bound inputs,
reviewed object limits and memory budgets still apply.

The trainer runs `attempt`, then `evaluate`. The node verifies a
`teacher-v1-<payload>` build against private run evidence and the
referenced training streams. The embedded recipe records the model,
request IDs, hashes and licenses. No prompts or credentials belong in
it. This path never uses `--approve-build` or `provision: "builtin"`.

The [planning rules](../spec/contributor-loop.md#region-selection) prefer
regions clear of live declarations and recent landings. A declaration
reserves no region. On a [head change before registration](../spec/contributor-loop.md#changes-before-registration),
reconcile signing and delivery first. Only replace a preparation after
the node proves it was never exposed and retires it. Never sign twice
for the same intent or replace a possibly sent filing.

1. Start with `rebase=false`. Check the full accepted history from the
   training point, including repairs and writes later undone. A disjoint
   advance keeps the payload and ID. Missing history means wait.
2. For improvements with an accepted ordinary overlap, unchanged layout and standing
   consent, first rebuild with `rebase=true`. Only a nonempty list of
   Replace and/or LowRankAdd qualifies. Preserve kind, ordered operations
   and recipe exactly. The flag change gives the edit a new ID.
   Replace writes absolute values. LowRankAdd uses the live weights.
   The signed flag also permits ordinary overlaps at later heights.
3. For either rebuild use a fresh declaration and a [new review](../spec/contributor-loop.md#review-at-a-later-application-point)
   at each later block, linked to the original payload, review and
   training point. Reapply on the checked parent and repeat validation,
   both held-out scores, pricing, verified build and exact check. File
   only on a fresh pass of every margin with matching terms and authorization.
4. Keep the trained edit after any non-quality refusal, including a
   collision, missed prediction, full bounty, size refusal or missed
   deadline. Exhausting retries ends the current round. Once the old
   filing is resolved, back off, rebuild and recheck for the next eligible
   trial. A new registration needs fresh fee and pledge cover. Same-trial
   conflicts still apply. Only a verified quality failure permits a new
   plan or, after a failed live recheck, one linked retraining run.

The loop rechecks the trial, funds and permissions before the node
signs with `work commit-prepare --sign`.
The service journals the signed ID before `work commit`, tracks
`work release-status`, opens with `work reveal --commit` during the
checked window and follows `work results --commit ID`. A lost reply triggers a
status check and at most a retry of the same signed filing within its
window. Never prepare another commitment to resolve an uncertain one.
An `opening-missing` alert needs review while the registration is live.
Keep tracking it through [settlement](../spec/contributor-loop.md#registration-and-release).

Use `contributor/control.json` with `"run":false` to stop new work.
Keep the service and node available for existing openings until settled.
A restart recovers the journal first. Review a blocked deadline promptly.
A stopped or expired grant never expands itself. The node's isolated
`work agent-start` runner cannot host this service.

### Other installations

For a separate manual installation the operator can still pin an
unassisted payload individually or use the existing provisioning
command. The legacy `builtin` option lets the trainer change
`build_payload` via `--approve-build`. That requires control of the
operator's policy file. Keep this option and any external signing
commands out of both verified modes. For separate steering hosts,
the existing mirror can transport status and decisions. A mirrored
record alone supplies no evidence of teacher origin.

### Reading the results

`contributor/status.json` shows the current state (`training`,
`evaluating`, `waiting`, `waiting-window`, `submitted`, `paused`,
`stopped` or `error`), the plan, the local figures and the resources.
For an automatic wait read `paused_reason`. The dashboard shows
“Waiting”. “Paused” is reserved for an operator pause.

If the node needs an installed training key, the service doubles its
retry delay up to one hour. When permitted, it polls `wallet/session-status`
for the training account. A new approval or a newly recorded session
key can wake it early. If this read is unavailable or the only change
is local key installation, the next timed retry checks again. The node
checks installation and permissions at use. After confirming that a
refused preparation was unsigned, the loop keeps the edit. It rebuilds
and evaluates the same edit on the current parent under the overlap
rules above. Only a verified quality failure permits retraining. A failed
validation on the current parent can trigger one linked retry. An
incomplete evaluation leaves the edit waiting.

`contributor/history.jsonl` and `nacre work training-history` give the
outcome, one plain reason in `why`, its next step in `next`, and the filing
verdict when known. A forfeiture alone leaves the cause unknown. A result
refused for a reason other than its quality (a busy node, a lost reply, a
closed window or a head that kept moving) is kept: the journal records it
as `kept`, and the same edit is rebuilt, checked and filed again.

| Outcome | Meaning |
| --- | --- |
| `landed` | Accepted at the landing height. Check `gain`, `award` and `burn` |
| `missed` | Registered, then forfeited or cancelled. Keep the edit unless quality failure is verified |
| `not-registered` | Confirmed absent at close. Keep the edit for another trial |
| `gate-failed` | A completed comparison failed an applicable quality, safety or loss test. A missing or skipped check keeps the edit waiting |
| `no-gain`, `out-of-budget`, `refused` | The trainer's exit codes 4, 3 and 2 |
| `stale-base`, `interrupted`, `failed` | Unusable parent, interrupted work or a local error |

Keep the local estimate `exam_gain` separate from the edit's public
`gain`. Check `measured.credited-gain` in `nacre work results --commit COMMIT`
for a private comparison. The accepted block sum covers all winners.

Many `gate-failed` lines with a small held-out drop can mean the data is too
narrow or the edit too large. For `growth-charge` the gain does not pay for
the added size. Try fewer new cells or a larger measured improvement.
For `below-required-gain` the net gain is positive but misses the threshold.
For `below-demand` the block total falls short. Burns are
charged only on registration. Track locked pledges and possible seizure
separately from burns and provider costs.
