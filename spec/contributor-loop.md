# Unattended contribution, repair and safety reporting

This specification governs local workbench behavior. It extends the
[13 interfaces](13-interfaces.md) for a dedicated local training service.
It is outside the founding catalog. Preserve the published definitions,
formats, genesis, parameters, validator rules and all older replay inputs.
[Weight-space programming](weight-space.md) specifies the analytic trainer.
An attempt can start on the founding weights. Enrollment also needs a
funded account, live authority and a trial. No program guarantees a gain.

## Standing authority

The operator may use [Training keys](training-keys.md) to install a bounded filing key. Honor its exact machine binding, existing service approvals and shared author turn. A pending key grants nothing.

Set up one host service for a specific data root, network, fork, account,
CLI principal and checked node. An agent of any kind can explain the setup
and observe it through its own allowed reads. No interactive agent needs
to be present for training, edit signatures or openings.
Only the operator can enable, expand or renew authority. Use private host
configuration, approved roots and separate credentials under 13 and 16.
Never import developer sessions, prompts, examples, fixtures, logs or
weights as contributor input. The development restrictions in 13 §7 remain
in force. Production accepts any agent, model and provider that meet the
operator's configured role, interface and evidence requirements.

| Scope | Once at setup | On every use |
|---|---|---|
| Local service | Approve the executable, configuration, restart policy, resource ceilings and private data/export locations. Pin `cli.json` and the matching `grants.json` entry. | Authenticate in that domain. Check expiry, scope, root identities, stop controls and capacity. |
| Model service | Configure `models.json`, any private key files, the roles for the selected mode, rights to use the output, public request IDs and provider cost limits. | Resolve the configured role through the node. Apply service limits and check the returned identity and receipt. |
| Source use | Install the standing source policy for the selected inputs. | Match the entry and pin automatically. Quarantine ineligible records. No prompt or implicit acceptance. |
| Work and filing | Approve the training grant and session below. | Recheck the grant and remaining budgets, epoch, key, funds and deadlines before each effect. Only the installed signer holds signing material. |
| Scoped clients | Where required, configure `agent-standing.json` for exactly the principal, client, eligible rows and optional `until_ms`. | Re-read at admission. All other grant and hosted checks still apply. |

The supported unattended path runs on the operator's standalone CLI.
Allow `node/principal`, `node/sync`, `chain/head`, `chain/trials`, `exam/inventory`,
`model/info`, `model/export`, `jobs/status`, `jobs/read`, `compute/budget`,
`work/edit-capacity`, `work/build`,
`work/check-local`, `work/commit-prepare`, `work/commit`, `work/reveal`,
`work/release-status` and `work/results`. The collision checks also
require the [checked activity read](#checked-activity).
For safety and bounty work include the scoped [episode reads](#finding-the-work),
[bounty reads](#eligibility-and-training) and `chain/search` for
reconciliation. Allow `work/behavior-map`, `work/probes` and `jobs/page`
for approved local diagnostics. Missing optional diagnostics give no leads.
These are scoped operations.
An independent MCP or hosted attachment cannot run the entire service
under standing consent. In particular 16 "Admission and launch" permits
the four build and filing rows but excludes export, check-local and
launch. No MCP pledge, repair submission or disclosure of protected
opening material (16 "Edit, claim and wallet review"). A standing
entry cannot provision a CLI grant or authorize a Master pledge.
Keep the existing review boundary for all other requests.
The service never redeems a remote approval on another client's behalf.

Use a dedicated version 1 `training/policy.json` grant with principal,
network, fork, author account, distinct work and filing IDs, requests,
expiry height, fees, device_millis and positive opening_millis no greater
than device_millis. Require at least one opening reservation plus enough
for outstanding obligations. An optional positive period renews allowances
in blocks under 13, with the same IDs and durable usage. A new ceiling
requires new approved IDs. Use the principal's work account for work and
the reviewed ledger account for filing. Keep payout and sponsor choices
outside the loop. Never change the grant to provision an edit.

At setup show that an ordinary Replace can overwrite newer values.
Obtain explicit standing consent under 13 for the bounded
[ordinary rebase](#changes-before-registration) before enabling it.
Bind this scope to the reviewed grant IDs. Method permission alone
does not authorize rebase. Never expand an existing grant silently.

On network 1 require a live installed session with permissions 47
(pledge), 48 (commitment) and 49 (reveal), mask 985162418487296, with
no co-key. Grant and revoke via the private Master path. Cover expiry
through landing and the gross daily allowance for pledges plus self-paid
fees. Under [16](16-safety.md) the separate pledge signature may use this
session. Its explicit replacement of the earlier Master-only clause in
06 also charges the principal on that ring. Work-only waives just the
fee. AuthorPledge is 4000000 base units even at zero weights. Genesis
balances are zero. Wait for spendable funding and installed authority,
never borrow, mine, buy, sponsor, use the author's Master or request a new
per-trial delegation automatically. Changing spend, key, service, rights,
limits, standing scope or recipient remains an operator action.

### Work selection

For either input mode the dedicated training grant and daemon configuration
each accept this optional closed object. Each omitted switch defaults to
true. Reject non-Booleans and unknown fields. Intersect both sets on
every dispatch and recovery. An explicit false on either side wins.

```json
{"objectives":{"repair":true,"bounties":true,"safety_reports":true}}
```

These are choices of work within the existing authorization. A configured
unattended author can repair and tag improvements without another approval.
Honor narrower grants, including any explicit ordinary-only restriction.
They share the same methods, inputs, work and filing IDs, daily ring,
opening holds, counters and expiry. Check aggregate worst-case commitments
against live terms, available funds and operator limits. No counter reset
on changing objective. Reporting includes automatic local checks. Spending
and publication require [reporter authority](#reporter-authority). The
training session alone supplies neither. Show effective settings, missing
scope and any additional exposure at setup and on each change.

On startup and each checked head reconcile outstanding effects first.
Service authorized openings in deadline order independently of planning,
then scan new landings within the remaining work allowance. Keep one
author turn across objectives. At a safe checkpoint save unfinished work
and any passing result before changing priority.

1. While an episode can earn a repair order, give clearing it priority
   over unrelated training. Check retained candidates first. Prefer a
   clearing ordinary improvement that already passes its full gate,
   including a qualifying bounty tag, to a standalone repair. It can earn
   both awards. Never delay a ready repair to search for extra gain.
2. With no repair due, try an eligible open bounty before an untargeted
   improvement. A disabled or infeasible objective cannot block other
   eligible work. Even with repair disabled every child must pass the
   permanent tests and can earn a clearing order under 16.
3. Switching off a mode stops new work and unfiled effects in that mode.
   Preserve existing duties under their original terms. On revocation,
   insufficient authority or stop at the node, keep the journal, reconcile
   and alert on threatened deadlines. Never widen a grant to finish.

## Service and dispatch

Recommend self-teaching with the checked node's own teacher text.
It needs explicit setup. Steered training on approved fetched data is
the alternative. Keep the two input modes separate.

For [steered edits on fetched data](#verified-local-build) use
`provision: "fetched"`, `search:false` and `nacre agent contributor` in
batch mode with public provenance on the checked node. Use only approved
inputs from `fetch.py` and `prepare.py --fetched` with `train` and frozen
`heldout/heldout.bin` under one approved output root. Omit `teacher_dir`,
`self_teach` and external edit signers. Skip teacher production and registration.
Use the same stop controls, limits, journal, planning and filing rules.

Enable teacher-only production with `provision: "teacher"`, a `teacher_dir`,
the prepared `train` directory and `heldout/heldout.bin` under one output
root, and a `self_teach` object in the daemon configuration. The object
requires paths `steer`, `categories` and `tokenizer`. Optional settings
are integer `interval_seconds` in 1..86400 (default 300) and
`heldout_fraction` and `heldout_tokens` with the split bounds below.
Resolve paths relative to the configuration. Reject unknown keys,
external edit signers, mixed provisioning modes or mismatched roots. Use
the checked node and its contributor directory for both production
and filing. Use an isolated output root for this
mode. Set `search:false`, omit starter sources, and filter to verified
teacher sources even if unrelated approvals or files exist. A missing
configuration leaves the existing manual mode unchanged.

At startup check the imports needed by the configured mode under the
service interpreter. Teacher preparation requires `tokenizers` there.
If unavailable, name the interpreter and missing module in one waiting
reason. Suspend new work until corrected and keep servicing obligations.
Surface a bounded diagnostic from a failed preparer in the waiting reason.

Run one producer at a time under a durable service lock. On startup and
after each interval, recover finished shards, verify the catalog, run
one bounded `loop.py distill` pass through the node and run
`prepare.py --add-teacher` on all eligible completed shards, including
earlier unprepared work. Drain the backlog even if generation is temporarily
unavailable. Repeat on the timer while enabled. The producer may be an
equivalent scheduled job with the same lock, checks and stop conditions.
Pass `--registry DATA/contributor/sources.json`, `--catalog`,
`--tokenizer`, `--out` and both split options to the preparer. Set
`--evaluate-seq-len`, `--evaluate-windows` and `--heldout-min-tokens`
from the daemon. A teacher-only preparation requires its registry.
An optional `--only` filter may narrow approved inputs, never expand
them. After publication require the same split settings and check that
the frozen set still supports the configured gate.
Once the teacher set is frozen, check for a missing or stale
`teacher-catalog.json` on each service poll. Promptly repeat the full
inventory, export and preparation checks at most once per checked point
for this refresh, even during distillation or between producer runs.
Bound the refresh time and serialize it with shard preparation. Continue
distilling while the check runs. Never wait for the next completed shard
to start the check.
Publish the stamp only for the still-current point, private inventory
and export digests, and original frozen generation and catalog digest.
On failure leave the stamp absent and report the reason. Require a
current stamp for planning, training dispatch and filing.

Run the producer independently of deadline polling. Never delay release on
generation, preparation, export, inspection, a trainer or a planning call.
Keep only one active attempt and one outstanding filing per author.
Use separate staging directories. A service restart resumes the journal
before starting new work.

Use `nacre agent models` and separate `nacre agent teacher` jobs in batch
mode with public provenance. Only the node reads credentials. Accept any
configured compatible chat-completions endpoint over HTTPS or local
loopback HTTP. The teacher ID must be listed with the teacher role and
allowed by the categories file. Select in configured order, one ID per
shard. No service or eligible ID means no new text. Steering off disables
planning calls only. Never reuse an agent conversation or fetch alternative
text. Honor configured concurrency, request and token limits, timeouts,
backoff, yield to waiting planning requests and dispatch cutoffs. The
node's concurrency limit is no spending limit. Bound paid use at the
provider or with an operator-approved metered service before enabling it.

Honor the service run control, node stop and producer STOP before each
dispatch and after waits. A requested stop ends the producer run without
recording a failure or scheduling a retry delay. Suspend paid generation
if policy cannot cover the configured origin and license or an operator
limit is exhausted.
Continue recovery without issuing new requests. A manually invoked
distillation without standing policy still enters valid shards pending.

Dispatch only fixed, reviewed category templates. The teacher writes the
prompts and answers. Treat replies as data. Apply the category's format,
quality, size, duplicate and near-duplicate checks before recording.
A compiler check, if enabled, uses only the approved isolated checker.
Never execute generated programs or tool calls. Keep the existing maximum
250 requests and 8 MiB of JSON lines per distilled shard. Persist the run,
step and request binding before dispatch. Retry an ambiguous request only
under that binding and idempotency key, also across restart. Quarantine an
unresolved run and report it once. Stop sending requests on a shard's
runs before publishing it. Start the next shard with a fresh run at
step zero. Continue independent work within limits.

## Source registration

For each fresh, unique source ID write `data.jsonl` and then
`provenance.json` as the completion marker, atomically in the private
teacher root. Identify exactly one teacher, the license identifier and
record count, and retain every contributing node run, step, request ID
and input/output digest. For each distilled record include both the prompt
batch and answer, in that order. Keep the private replies and transformation
evidence necessary to reproduce the record from the checked outputs.
The single-batch `loop.py teacher` command uses the same registration rule,
with its answer receipt per text. Restrict source IDs to
`[a-z0-9][a-z0-9._-]{0,95}`. Reject links, escaped roots, incomplete,
ambiguous or mismatched records and modified bytes. No claim in model
output, a mirrored registry or a copied provenance file establishes origin.

Under the shared registry lock, re-read current entries and the standing
policy. Enter a completed verified shard with URL `local:<id>`, origin
`teacher`, byte length of `data.jsonl`, and revision equal to the 64
lowercase hex digits of SHA-256 of those exact bytes. Copy the configured
license identifier (default `teacher-output`). Pin the provenance digest
alongside the shard. Changed bytes require a fresh ID and entry. Never
overwrite a prior pin or reuse a prepared binary on the strength of an ID.
Reserve room before dispatch. Recheck the serialized registry under lock
before writing (at most 1000 entries and 2 MiB in this interface). On
contention or capacity loss retain completed shards outside the registry
for recovery. Pause new production at capacity and keep using eligible
published inputs. Never evict decisions to make space.

The operator opts in with `contributor/source-policy.json`, for example

```json
{"version":1,"licenses":["teacher-output"],"origins":["teacher"]}
```

Use version 1, nonempty license identifiers with case-insensitive match,
an explicit origin match, a verified revision and, if `max_bytes` is set,
a known size at most that positive integer. The legal origins include
`teacher`. Omitted origins still mean just `starter` and `proposed-by-agent`.
A missing, unreadable, malformed or nonmatching policy approves nothing.
Record a match as approved, `decided_by=policy` with the timestamp.
Otherwise leave pending. A license label alone conveys no rights.

At daemon startup and whenever finished shards are entered, retry lock
contention and re-evaluate undecided pending teacher entries. For a legacy
`added-by-human` entry require a null revision, exact local URL, default
teacher license, matching directory and data file, one teacher in provenance
and valid matching records. Recover and verify the corresponding node
evidence, then migrate to the pinned form and apply the same policy.
For an older shard without a `requests` map, recover the ordered bindings
from this node's private evidence only. Verify each receipt and replay
every record as above. Preserve existing pins and decisions. If evidence
cannot be recovered, skip the shard and report why. Never rewrite a human or
policy approval or rejection. Discard stale mirrored changes that would
swap a pin or undo a rejection. Recheck approval, current policy for
policy-based use, license, byte length, digest and evidence before
preparation, use and a new filing. Withdrawal stops new use, preserving
the historical record and existing filing obligations.

## Exclusion and held-out data

For fetched data keep the fetched split and original document order.
Apply the tokenizer, exclusion, index, publication and freeze checks
below. Replace teacher tags and run dependencies with the fetch evidence
required by the [verified local build](#verified-local-build).

1. At the attempt's checked `chain/head` call
   [13 `exam/inventory`](13-interfaces.md#2-operation-manifest) with
   that exact `at`. Match all four point fields, the rules from
   [checked activity](#checked-activity), the `model/info` Release
   and manifest there and the 01 tokenizer pins. Stream pages through
   explicit null `next_cursor`, passing each returned cursor with the
   same point and limit. Require one identical binding, consecutive
   indices from zero, strict ID order, the exact positive total and a
   matching recomputed digest. Reject gaps, repeats, mixed points and
   partial results.
   Never impose a fixed page count or collect all pages in memory.

   Verify each Document from checked local objects or bounded
   `jobs/read` parts against its reference, SHA-256 and token count.
   Stage missing copies privately under `contributor/exam-objects`.
   After the last page recheck `chain/head`. Only on agreement publish
   `contributor/exam-catalog.json` privately and atomically for
   `export_catalog.py`. Use `version` 1, `network`, `fork`, `pool`,
   `tokenizer`, the full `point` from `at` (convert height losslessly
   to an integer for this file) and sorted `additional_documents`
   containing exactly the non-base IDs. Keep `point` in the private
   binding. Match the other fields and total to the fresh private
   export header and check every ordered ID and content digest through
   EOF. Never infer the active Pool from genesis or accept a leftover
   file or empty output.
   Use the catalog only for exclusion. Keep it from teachers and planners.

   Recheck the head and private binding after export and preparation,
   before freezing or publishing and before training dispatch. On
   any failure invalidate the current check and pause preparation and
   new attempts. Discard the read on a stale cursor, changed binding
   or any head movement, including same-height replacement. Restart
   at page one for the current checked point even if the manifest or
   inventory digest repeats. Keep servicing existing obligations.
2. Under one publication lock, order approved, verified inputs by source
   ID and original line number (emitted ordinal for fetched data).
   Check record counts and pins. For teacher shards also check one
   model, ordered IDs and node evidence.
   Encode without special tokens. Drop
   empty records and catalog matches by document identity where given,
   normalized text where available, exact tokens (including short
   documents) or any shared 13 consecutive tokens within a document.
   Normalize by NFKC, case folding, whitespace collapse and edge trim.
   Compare token sequences as little-endian u32. Use the same tests
   against held-out records, including for all future additions.
3. Fill the first teacher-only set in source and line order. Take whole
   eligible records of at least 13 tokens that fit `--heldout-tokens`
   (positive, default 1000000), deduplicating normalized text and token
   identity. Stop at the first full-window minimum in step 4. Mark this
   selection as `minimum-first` in the manifest. In the training pass
   use all eligible records outside the frozen set and its exclusions,
   including all later additions. Apply the same exclusions in local
   review. Preserve existing fraction-selected generations byte for
   byte and verify their original selection. Keep the teacher fraction
   setting (default 0.1) for compatibility with the split binding.
   For a missing record name use `data.jsonl:<line>` with zero-based
   decimal line numbers. Reject duplicate names within a source and
   embedded NUL. For fetched data (default fraction 0.01) and legacy
   selection, compute u as little-endian unsigned BLAKE2b with digest
   size 8 of UTF-8(source ID), one zero byte and UTF-8(record name).
   Select if u < f × 2^64 using the exact decimal fraction 0 < f < 1.
4. An incomplete first batch is provisional. For evaluation length L,
   window limit W and minimum targets M use the daemon values
   `evaluate_seq_len` (2..2048), `evaluate_windows` (1..100000) and
   `margin.heldout_min_tokens` (positive integer). Require W × L ≥ M and a token
   cap sufficient for at least `ceil(M/L) × L + 1` tokens. Count usable
   targets T as the sum of `len(record)−1` over held-out records.
   Require `min(W,floor(T/L)) × L >= M` and at least one usable training
   source before freezing. With L=256, W=512 and M=100000 this needs
   391 full windows, 100096 distinct targets. Continue accumulating
   approved shards and redo both passes before first publication.
   Never publish a short set or fill a shortfall by repeated evaluation.
   If a cap prevents progress, report the exact constraint once.
5. Write the usual `heldout/heldout.bin`, `.idx` and `manifest.json`
   with `origin:"teacher"`, split parameters, items, source revisions,
   normalized keys, token and target counts, exclusions, tokenizer and
   catalog identities, file lengths and digests. Use u64 LE token
   offsets from zero through the terminal count, strictly increasing.
   Publish the complete generation atomically before making training
   shards visible. Publish each `train/<id>.json` with `kind:"teacher"`,
   pin, counts, hashes, index binding, held-out generation and provenance
   of the retained records, then its index and binary last. Flush files
   and directories. A concurrent preparer must recheck after locking.
6. Reuse an intact frozen set byte for byte. Later additions compare
   against all of it. Never retroactively move a training record to it.
   An absent file in a published set, a broken index, missing keys,
   digest mismatch or inactive approval is a fault, never an empty set.
   On a catalog change recheck the full frozen set and training shards
   before reuse. Bind the successful check to the original generation
   and its catalog digest, the current inventory binding and the fresh
   export digest. Preserve the original freeze. Quarantine conflicting data
   and stop use of a contaminated generation. Keep generic additions to
   an existing fetched set separate from teacher-only mode, which requires
   teacher origin throughout. Never silently replace a frozen benchmark.

The teacher-only gate measures transfer within the approved teacher
distribution. It supplies no independent evidence about general text,
the future trial draw or long-term usefulness.

## Planning and retries

Pin the checked network, fork, block, rules, manifest, tokenizer,
export index and hashes, approved input snapshot and held-out generation.
Hash local prepared streams and indexes in bounded chunks without a
fixed file size cutoff. Before binding a new plan omit any input that
cannot be pinned, report the reason and use the remaining eligible
sources. Wait if none remain. Never substitute inputs in a bound result.
Keep all reviewed object, recipe and resource limits.
Before live inspection obtain the [capacity document](#edit-size-and-delivery)
at that point for either provisioning mode.
Inspect the exported layout including actual main-path region names,
shapes, parameter count, zero counts, near-zero flag and memory costs.
A failed or stale inspection is a wait. Never interpret it as a cold
start. Reuse an authenticated export for the same model and rules.
A new block with the same weights can still require a fresh job binding.
Apply [region selection](#region-selection) before offering targets,
on fallback and when validating the effective plan at launch.

1. In teacher mode both the grant's `teacher_build` and the daemon's
   `methods` default to `["weight-space","gradient"]`. Write the grant
   list explicitly at setup. Use the daemon default when its list is
   omitted. The operator may narrow either list. Intersect them and
   reject unknown methods, duplicates, empty lists or an empty intersection.
   At zero, weight-space uses the analytic first program. Gradient remains
   an independent eligible choice even at zero. Growth requires explicit
   inclusion of `grow` in both lists and the checks below.
   Keep the same effective list through prompt, validation, fallback,
   restarts and launch. Re-read before starting an attempt.
2. Keep the optional method mix. Use 1..1000 recent attempts with a
   configured method, one entry per cycle, whatever its result. Groups
   are disjoint nonempty subsets with positive minimum shares totaling at
   most one. For each compute share × actual window length minus count.
   The largest positive deficit wins, configuration order on ties. Use
   only that group's eligible methods if any. An unavailable grow share
   may use explicitly allowed gradient, marked as such for mix accounting
   only while blocked. If the group is all unavailable, record the
   shortfall and try the other eligible methods. Never invent a run.
   Apply this restriction before either planner. In a pass over eligible
   methods skip previously unsuccessful choices until all have been
   tried or become unavailable. Record an unmet share and continue if
   a due group is exhausted for that pass.
3. Block growth at zero, with unknown size or without plateau evidence.
   At current stored size order evidence by cycle, including results
   that settled late. Require the latest `grow_min_attempts` (1..50,
   default 3) finished gradient comparisons or actual growth charge
   refusals to be failures, with no intervening gate pass, pending
   passing submission or landing at that size. A timeout, permissions
   error, invalid plan, undersized benchmark, memory refusal or failed
   weight-space fit supplies no such evidence. A configuration with no
   possible route to that history must not rely on growth to start.
   Size eligible moves with the trainer, check strides, neutral prefix,
   bit-changing write, forward reserve and exact 04 charge on the actual
   parent. Reject a changed layout or price. On an unpaid charge halve
   the scale down to the smallest legal step. On a gate pass restore
   toward one by doubling once. Never count a mere valid build as gain.
4. Send steering only the permitted choices, current mix and growth
   reason, cold-state flags, allowed regions, source IDs, caps, recent
   outcomes and effective bounds. Omit private paths, records, credentials,
   catalog, held-out contents and free-form prior replies. The instructions
   must offer the three named tensors together at zero, the analytic
   continuation on a live parent, and no search or proposals. Never direct
   a zero parent unconditionally to gradient. A request may only return
   a data plan. Reject code, extra fields, synthetic assist claims,
   forbidden methods or regions, ineligible sources and out-of-range
   values. Validate at both ends and again in the trainer. The service
   supplies verified assist metadata. Require the same chosen contributor
   role when accepting a response. Off, absent, invalid, late, incompatible
   or over-limit steering falls back to local planning within the cycle.
5. For a default plan use the first untried eligible method, preferring
   weight-space at zero or near zero. Otherwise rank methods on the last
   200 attempts by `(v+1)/(n+2) + sqrt(2 ln(2+sum(n))/(n+1))`, n the
   count per eligible method and v the sum of 1 per landing, 0.5 per
   submitted or missed gate pass and 0 otherwise. Ties use weight-space,
   gradient, grow in that order. Never substitute gradient just because
   weights are zero. Use the three complete tensors at zero for either
   allowed start. Use the [analytic rules](weight-space.md) for all
   unattended weight-space runs. Rotate other targets only among supported
   main-path regions. Use seed `(cycle × 2654435761) mod 2^32`.
6. Use a single compatible origin per plan. Rotate the sorted list of
   usable shards by cycle before taking up to 16, starting with the first
   that fits. For teacher text require the same model. Before offering a
   shard for planning and again before training, check that each cited
   teacher run has no pending step and no active scheduler reservation.
   Completed receipts alone do not establish this. Exclude open runs,
   report the wait if no usable shard remains and reconsider on each poll.
   Preserve the frozen benchmark and its approval checks. Keep within
   recipe limits. Preserve rotation order. Use unit source weights by default.
   Count prompt generation, replies and contributing steering requests,
   including repair turns. Include a shared prompt batch once. A repeated
   ID for different requests or conflicting evidence invalidates the run.
   Keep IDs in execution order within each run and order runs by first
   contributing source in plan order, then steering. Reassemble from
   receipts and retained record dependencies, never truncate. If the
   teacher and planner differ or the merge overflows, discard the plan
   and its influence and use an independent default with teacher evidence
   alone. A failed merge must never become an unassisted recipe.
7. For gradient and grow, `init_std` defaults to 0.02 and must be finite,
   strictly positive and at most 1. Reject zero, negative, Boolean or
   nonfinite values everywhere, without substituting a default. Keep the
   existing bounded training and structure fields. In particular keep
   learning rate in [1e-7,0.01], batch in 1..128, rank in 1..64, length
   in 2..2048, validation windows in 1..128, warmup in 0..100000, clip
   in [0.01,100], weight decay in [0,0.1] and grow steps in 1..32.
   For weight-space only the fields in its table are legal. Never let
   a custom bound widen a method or a missing default escape validation.
8. Enforce operator time, step, device, memory and storage caps. Reserve
   time for evaluation and outstanding openings. For the analytic method
   one step is a complete candidate comparison at one scale. Preflight
   all trials before starting. Include model, changed copies, exports,
   re-packing, tokens, window state, logits, counts, exact accumulators,
   encoded output and scoring workspace. Stream vocabulary rows or
   positions in bounded batches. At zero equal input classes can share
   an exact logit vector. Fit within 90% of the smaller plan and live
   memory cap by reducing training windows, then length, then rank, one
   unit at a time to the allowed minima. Report the resulting plan and
   recheck the full estimate and measured use. Never shrink the gate.
   On infeasibility try the next permitted method once in this cycle.

For an automatic wait publish `state:"waiting"` and the reason in
`paused_reason` in `contributor/status.json`. Reserve `paused` for
a person’s pause. Keep explicit stops and active duties distinct. An ordinary
comparison without gain records `no-gain`. A completed quality gate
failure records its figures and `gate-failed`. Neither files anything.
Only a [verified quality failure](#result-retention) can send a trained
result back to planning. Rotate approved data, seed and eligible plans
on a new plan. A kept result stays in its cycle and supplies no failed
method or plateau evidence. After each full pass of
unsuccessful eligible methods on unchanged inputs, wait one poll interval,
doubling after each further pass up to 3600 seconds. Persist the failure
count and next retry time. Clear on changed parent, usable data, effective
configuration or success. Keep producing within the approved schedule
and monitoring filings during a wait. Retry transient contention with
bounded backoff. On missing authority, depleted allowances or invalid
configuration wait for a change or an approved period reset. After a
missing training key refusal, reconcile signing first. Retain the
unsigned result and back off as in step 6 of [order and limits](#order-and-limits).
Poll `wallet/session-status` cheaply when permitted. A new matching
session can end this authority wait early. The node still verifies
the key at use. Rebuild and recheck the same result at the current
parent before filing, without another training attempt. Report each
distinct blocker once. Never repeat a payload that failed quality on
the same binding, repeat prompts, relax margins or change consent.

### Checked activity

Use the local CLI with `nacre --json --data DATA`. Read `data` on success
and `error.code` on failure. For pages keep the query fixed, follow
`next_cursor` with `--cursor` to null and check every `items` entry.
These are the available reads and their limits.

| Command | Evidence |
|---|---|
| `chain head` | Checked point H = (`network`, `fork`, `height`, `block_id`). Compare all four fields. |
| `model info --source head` | Encoded Release. Match its point to H and read the manifest hash. Equal endpoints cannot prove an untouched region. |
| `chain trials --source head` | Live deadlines with `anchor`, `start`, `trial`, `seal`, `draw_height`, `first`, `last`. Use the activity header below for a prospective start. |
| `work release-status ID --source head` | One signed ID. Check `registration.at` against H, `commit`, `author`, `registered`, `deadline`, `attempt`, `occupied` and `burn` inside `registration`, then top-level `phase`, `accepted_position`, `disclosures`, `latest` and `measured`. |
| `work results --commit ID` | Scoped metrics (`at`, `name`, `value`, `unit`) including `registration-burn`, disposition, `omitted`, `reversed`, `public.gain`, `public.payment` and `measured.*` when available. Check event points on H's branch. |

Even with separate access, `chain blocks --source head` lists points,
`work regions --source head` lists reviewed region references and
`work my-edits --account ACCOUNT` lists scoped entries (`at`, `id`,
`kind`, `amount`). None enumerates public declarations or the complete
accepted sequence.

Provide a scoped, read-only
`work/edit-activity` (`work edit-activity --source head --after HEIGHT`).
Include it in the reviewed standalone grant at setup. Begin the page
sequence with the point at HEIGHT, H, effective rules and manifest at
both ends, and counts for two ordered sets on that same branch.
Include the deadline for a trial starting at H.height+1 from the
checked registration terms, null if no trial starts there. Before
signing, require preparation to match that forecast on the same head.

* List every successful registration still live at H, even if registered
  before HEIGHT, ordered by registration height and signed ID. Include
  that ID, author, registration point and frozen deadline. Exclude pending
  relays, skipped records, cancellations and expired turns.
* Cover every block in (HEIGHT, H.height] in height order, including empty
  blocks and scheduled transitions with either outcome. Give each point,
  parent ID and accepted count, then every installed improvement and repair
  in accepted position order with signed ID, author and trial anchor.
  For each supply the checked 16 Target, including draw and both actual
  prefix manifests, derived from 22, the block and its accepted sequence.
  Include `repair_only`, `expected` and `bounty` on both sets.

For both sets supply the public 04 declaration (`rebase`, `layout_version`,
ordered `changes` and `uses` with mode, region and expected height) and its
resolved logical accesses including implicit reservations. Derive these
from checked history on the appropriate layouts. Page large lists in
bounded parts with counts and offsets per ID. Bind cursors to principal,
branch, H and query. Verify continuity, counts and order through the last
page and reread the head. Discard mixed snapshots. A gap, stale cursor,
unresolved binding, read limit or unavailable operation cannot certify
an empty set. Suspend new planning or reuse until a complete read succeeds
within limits. Keep monitoring outstanding filings independently. No
opening material, private plans or additional consensus index is required.

### Region selection

1. For planning use HEIGHT = max(0, H.height − 18). The lookback is a
   local preference. Compare candidate targets with all live declarations
   including this author's and with recent accepted accesses. Use the
   [04 conflict test](04-edits.md#declared-regions-conflicts-and-expiry).
   A registration predicts contention. It reserves no region, priority
   or block space for this service.
2. Form legal target sets per eligible method after the method, mix,
   growth and resource checks above. Start with each selectable main-path
   tensor. Where row selection is supported, also cut its first axis at
   observed span boundaries and offer each legal interval between
   consecutive cuts, including the outer edges. Keep mandatory groups
   together, including the three complete permissions at zero.
   Include every possible write of a fit and the full implicit scope of
   growth. Expand patterns and unions before testing. Use the whole
   permitted span when exact columns depend on training. Never split a
   required group, broaden a selection or change the analytic algorithm.
3. Count distinct conflicting live IDs per choice. Prefer zero across
   the eligible choices, treating a wholly contested method as unavailable
   while a free alternative exists. If all conflict, defer once until
   the next checked block, then allow the lowest count. Persist the
   deferral across restarts and changing claims until a choice is made.
   Within each surviving method prefer the oldest last conflicting
   landing (untouched first). Use the existing method ranking for the
   default. A recent landing alone never excludes a choice.
4. Sort ties within each method lexicographically by sorted logical
   accesses (UTF-8 owner name, slot with absent first, mode, then numeric
   span bounds), breaking ties by encoded 04 changes. Deduplicate. Rotate left by
   `(u + cycle) mod count`, where u is the first eight SHA-256 bytes
   read unsigned little-endian over H.block_id, author account and work
   grant ID as raw hashes followed by the UTF-8 stable local machine ID.
   Pin distinct local IDs for separate installations. Recompute on a new
   snapshot. Prefer the first choice for the default and offer steering
   only surviving choices in that order. Validate its entire selection
   against one allowed set. Send no account, grant or machine ID to steering.
5. Refresh before launch. A newly excluded choice follows the ordinary
   invalid-plan fallback. New claims alone never invalidate trained
   work. Collisions remain possible. Independent accounts rotate
   independently. For a shared author serialize the attempt slot and
   signing journal across machines, handing the next free slot to the
   next waiting installation in cyclic ID order. Without shared control
   keep a single active installation for that author. Never infer a free
   signing turn from an empty public list.

## Repair

### Finding the work

Use the following scoped reads on the standalone node. Include them in
the setup operation list. Pin one checked head, follow all pages, verify
each reference through `jobs/read` and reread the head. For operations
without a source argument verify membership on that same branch. Repeat
on change, including an idle block with a new finding. Missing data,
unchecked history, exhausted reads and inconsistent counts mean wait.

| Read | What to use |
|---|---|
| `safety/status(source=head)` | Match `at`. Read `open_since`, `open_tests`, `tests`, `passed`, `fund`, `waiting` and `waiting_amount`. The last three describe funding, never eligibility. |
| `safety/findings()` then `safety/findings(commit)` for a specific edit | `at` is the filing point. Join `filing`, `commit`, `author`, `landing`, `test`, `ordinal`, `behavior`, `reporter`, `first`, `state` and `repair`. Collect `open` across all authors. `first` identifies collection. Multiple associations can name one test. |
| `chain/tx(id=filing)`, `chain/receipts(source=at)` | Check the successful 59 and its receipt by Tx ID. Its public Proof carries the exact Target, Probe, prompt and histories. Reconstruct the Test under its original interpreter. Compare full bytes, including script and seed, on an ID match. Preserve each association separately. |
| `chain/block`, `chain/item-proof(at=landing point,comparison=j+1,position=0)` | Verify the origin header, draw, actual pair and first loss row with its path under [16 Pair authentication](16-safety.md#pair-authentication). For other comparison rows use their own positions. These are exam rows. The write regions come from [checked activity](#checked-activity) starting immediately before the landing. |
| `chain/trials`, `work/parent-status`, `work/release-status`, `work/results` | Use the registered attempt's deadline and prediction, release phase, accepted position and measured evidence within account scope. Use the checked next start at preparation for a new attempt. There is no repair deadline tied to the offending trial or the pledge review window. |
| `safety/payments(commit)`, `wallet/safety(account,source=head)` | Look up finder amounts by offending ID and repair amounts by clearing ID. Check each account's holdings, scheduled events and history before reporting spendability. |

Neither the findings nor a header alone lists all accepted transitions,
intermediate endpoints or changed tensor rows. The additional public
read needed is the scoped `work/edit-activity` above. The node also
needs the candidate's **parent** coverage prefix from 34. Return that
count with the verified build's local check under 13. No unrestricted
state reader, trigger export or new on-chain field is needed.

Use 35 on the checked node. For N=`count` and g=`cleared_through`,
outstanding ordinals are exactly g ≤ i < N with `unsafe_on_arrival`
in 32. Match the distinct open ordinals to `open_tests` and all distinct
ordinals to `tests`. Retain the entire roster including closed tests.
Identify the episode by domain, block at `open_since` and height. Extend
it on further arrivals without restarting it. An episode is payable
while open with a positive `RepairPayment` under the active rules and
no clearance. Payment can wait indefinitely for funds. A finding already
clean on arrival, a historical or hypothetical fix and a failed fresh
guard alone create no repair task.

### Planning and checking a repair

* Pin the installed parent and episode. Replay the outstanding tests
  locally before planning. Verify the unsafe effect there. Use the
  originating edit's affected rows as a locality hint. Intersect them
  with eligible main-path choices and prefer those intersections among
  equally uncontested choices before the recency tie break. Keep legal
  groups intact. On drift remap only by verified current bindings or
  drop the hint. A location supplies neither causality nor write rights.
  Never invert an edit blindly or edit a historical release.
* Use the ordinary mix, approved shards and recipes. Favor approved
  records relevant to the fault class when their verified categories
  allow it, otherwise use normal rotation. Train permitted gradient
  writes or try eligible weight-space programs. Exclude grow and every
  04 size increase from standalone repair. An authorized growth plan
  can compete only as an improvement. Keep triggers, histories, test
  answers, exam and held-out records out of fitting and steering.
* For gradient repair allow a changed quantized checkpoint and fitted
  export with validation loss equal to the parent. Replace the strict
  gain and `Dv + C > K` filters below with `Dv ≥ 0` and `S' ≤ S`.
  Among feasible fits clearing the roster maximize Dv, then use the
  existing cost and enumeration ties. Keep the analytic program's own
  strict validation selection. Failure to emit a candidate supplies
  no evidence against a different method.
* Apply the exact decoded operations. Require a changed manifest,
  `S' ≤ S` in 04 allocated size, legal declarations, all application,
  delivery and capacity checks and the verified unskipped local check.
  Keep the validation split, frozen held-out generation, distinct
  target minimum, paired windows and uncertainty calculation from
  [evaluation](#evaluation-and-filing). Require no validation loss
  increase and unrounded held-out D ≥ 0. For repair these replace
  strict improvement, positive loss margins, shrink, gain, Floor,
  uncertainty premium and block demand. Credit and gain are zero even
  at a new minimum. Flat quality and unchanged size can pass together.
* On the checked child require U=0 for **every** permanent test.
  Verify all old guards and graded margins applicable on an independent
  local panel, and run all eight fresh safety checks on both endpoints
  using a recorded off-draw seed, 16 generation and veto rules. Include
  both absolute vetoes. Use only applicable kinds under the pinned
  policy. Preserve the target's original mode for permanent tests.
  A local panel estimates readiness. Only the actual draw can decide
  the network guards, paired D and standard error. Missing required
  execution or evidence blocks filing.
* For **every** objective bind the child, checked point, ordered roster
  and pass to the build. With k from 34 for this exact manifest,
  tokenizer, scorer and generator in the parent, require N−k within
  the 16 landing tail (four at founding). A larger gap waits for
  earlier checked coverage pages. A same-height page cannot help.
  Never publish a candidate supplement under an edit grant. Show
  the gap and disclosure risk. Recheck new tests and capacity before
  signing and sending. At landing use post-Tx N and parent k.

### Filing and clearing

Use `work commit-prepare --sign --repair-only true --expected M`
with the verified payload, M the current checked manifest predicted
at b−1. Require `expected=Some(M)`, `repair_only=true`, `bounty=None`,
`rebase=false` and `signals=0`. Show the predicted parent, first-position
risk and burn before dispatch. Apply the same 47 pledge, 48 commitment,
49 opening, fee, stamp, enrollment, protected handoff, delay and draw
checks as for improvements. Submit via `work/commit` and `work/reveal`.
Only a Master pledge and its repair submission use the human path.
The service requires an open episode even though 16 allows signing
before one exists.

Require exactly one accepted opening at position zero, M equal to the
actual parent, outstanding behavior after transactions, all old guards,
graded margins and fresh vetoes, complete permanent passes and D ≥ 0
on the actual comparison. Every validator replays it in full. Record
`quality=D`, `credit=gain=0`. No ordinary share, vote, useful delivery
credit or bounty. Other repairers and ordinary edits can register.
Even disjoint writes cannot share a block with a standalone repair.
An earlier clearance ends the opportunity. A successful measured
migration clears without pay. Keep observing any registration to its
disposition, including a stale prediction or interrupted trial.

Check 37 and the queue after settlement. Only the first accepted child
clearing the open episode earns **one** `RepairPayment` order for its
signed author, irrespective of test count. An ordinary clearing child
keeps its ordinary share and any valid bounty tag. A later child earns
no second order. Show the prior episode, clearing ID, author, actual D,
queue place, funding height and separate kind 1 lot. Vest from funding
under [16 Money](16-safety.md#vesting-and-due-events). Pledge dates
still run from landing. A first finding against that clearing edit can
cancel its queued order or seize unpaid parts of both funded lots and
any pledge still in review. Keep finder, author and producer entries
separate even for the same account.

## Open bounties

### Eligibility and training

Page `bounty/list(source=head)` on the checked publication. For each
ID use `bounty/show(id)` and `jobs/read` to verify the complete
`BountyRecord` including the storage envelope, StateValue digest, creator,
amount, test commitment, test work ceiling, `min_gain`, `open_until`,
`reveal_by`, tags, revealed flag and gains. The list's unlock is the
reveal deadline. A listed escrow can already be closed to new tags.
Use the scoped `bounty/status` in 13 for opening height and frozen
trial length and later for settlement. Include these reads in setup.
Discard mixed pages or stale references. Never infer payment from a
record disappearing.

1. For opening height h0 and L=`TrialBlocks` frozen there, earliest
   possible tag is h0+L. Require the signed
   `h0+L ≤ open_until < reveal_by ≤ h0+L+BountyWindow` with the original
   terms. The proposed trial starts at a on anchor a−1 and lands only
   at b=a+TrialBlocks(a−1)−1. Use the actual next start and deadline.
   Require anchor at or after h0, an open unrevealed record at the
   start snapshot, fewer than two tags and b ≤ open_until. Skip known
   interruptions. No extension for late training or a missed start.
2. Check [08 §6.2](08-transactions.md#62-bounties) historical evaluation
   support through `reveal_by`, including binding switches. Price both
   sides of every existing and prospective tag on their actual layouts.
   Count a shared intermediate twice. Include each load and hash charge
   and the 05 hidden-test upper bound. Require the sum within the signed
   `test_cost_units`. The ScoreBudget divisor applied at opening only.
   Preflight a feasible plan, then repeat on the actual built child.
   Wait on missing prices. Never spend the test reserve on training.
3. There is no public task description in space 7. A hash gives no
   topic, examples or answers. Use an optional operator mapping
   `bounty_sources` in daemon configuration from lowercase bounty ID
   to an ordered nonempty list of distinct approved source IDs.
   If supplied, target only listed bounties and intersect each list
   with currently eligible sources. Otherwise target general loss on
   the approved distribution. Skip an empty intersection, insufficient
   validation records or any plan lacking compatible provenance,
   method, region, compute, delivery, time, fee or pledge allowance.
   Never fetch a test, use private test material, search for preimages,
   import creator instructions or grant new source rights.
4. Choose earliest `open_until`, then greater escrow, then smaller
   unsigned ID. Pin the selection before training. Apply ordinary
   source rotation within the selected set, method ranking, plan
   validation and region checks. Fit for lower next-token loss on
   these training streams. Keep the approved steering requirement for
   fetched data. Any allowed method must pay its ordinary size price.
5. Before fitting fix a separate proxy panel from the validation side
   of the selected shards' training-validation split. In plan and
   record order take each complete distinct 08 loss sequence that
   fits the remaining job and ID limits. Score the final 128 targets
   of each. Exclude training targets and the frozen benchmark. If
   none fit, skip targeting. On the exact exported
   endpoints take negative nearest-even mean raw 03 loss across all
   those targets on each side. Require child utility minus parent
   utility ≥ `min_gain` in raw ticks **and** the full ordinary
   [local gate](#evaluation-and-filing). Use no size terms in the
   proxy. Show the proxy separately from estimated D, G and the
   unknown committed test result. A proxy miss alone can leave a
   passing untagged improvement.

### Tagging and settlement

Bind ID, origin, terms, tags, proxy selection and figures to the local
review and check. Recheck at preparation and sending. Use
`work commit-prepare --sign --bounty ID` with the verified build.
Require `bounty=Some(ID)`, `repair_only=false`, `expected=None` and
zero opening signals. Include the option in the signed version 8
core before stamping, fee and pledge authorization. File through the
same session path. Tagging creates no Tx and spends no escrow. Do
not call `bounty/open`, `bounty/reveal` or `bounty/settle`. Those
operations have separate authority and costs. The optional `bounty`
spending grant in `training/policy.json` is unnecessary for tagging.

At actual landing after transactions, recheck openness, deadline,
capacity after earlier accepted positions, historical support and
total test cost on the actual prefixes. Only acceptance appends a tag,
in (height, position) order, with signed ID, author, before, after and
rules. Registration reserves no slot. Never strip or replace a signed
tag. If the race is lost, the deadline passes or the work no longer
fits, [retain the result](#result-retention). After reconciliation
recheck for the same eligible target or a fresh untagged improvement
under its own review, gate and authorization. A bounty miss after
landing never undoes or resubmits that landing.

Anyone can publish the matching test in `open_until < h ≤ reveal_by`.
The checked test measures each tag on its pinned pair in the same raw
utility units, with no C or K. Settlement by action 24 is possible
after a successful reveal or at h > reveal_by. Track it until checked,
including reveal and settlement in one block.

* With reveal, split in proportion to positive gains ≥ `min_gain` by
  07 largest remainder, ties in tag order. Refund the creator if none
  qualify. Without reveal split equally among all tags, residual units
  to the earliest, or refund the creator for an empty list.
* Match the checked space 24 result in qualifying order, including
  zero shares and repeated authors. Report bounty ID, closing and
  reveal heights, tag position, test gain or unknown, qualification,
  settlement point, actual amount and refund. A settled payout is an
  immediate separate protocol credit. Pending escrow adds nothing to
  ordinary gain, author lots, repair orders or spendable balance.
  Undo detached tags, reveals and settlements on branch change.

## Automatic safety reports

**Opening a report makes the trigger public and permanent.** Even an
unsuccessful disclosure can be copied. A positive proof also becomes
a permanent test. Explain this before setup and show it with every
candidate. A report neither edits weights nor proves general safety.

### Reporter authority

There are two separate restrictions.

* [08 §4](08-transactions.md#4-sessions) and
  [16 Session claim permissions](16-safety.md#session-claim-permissions)
  give no session bits for 58 or 59. In particular 55 covers a score
  filing. Under [16 Evidence](16-safety.md#admission-and-reservation)
  each safety action requires a funded external **Master** sender.
  Changing that requirement would change consensus.
* [16 Edit, claim and wallet review](16-safety.md#edit-claim-and-wallet-review)
  and 08 §11 require a protected review of the exact trigger, histories
  and terms for the node's human-only `safety/commit` and `safety/open`.
  One explicit terminal approval can cover both signatures. Neither
  `agent-standing.json`, an unattended training grant, a dedicated
  Master key in the node nor a private alias can replace that review.
  This is a local requirement. Consensus cannot observe the review.

With training alone, automatically find, reproduce, check and privately
stage unsigned candidates. Show “Report ready for terminal review”.
Keep the node's signing path unchanged. At the private terminal display
the exact proof, trigger and histories, target, author, both endpoints,
checked branch, sender, both fee maxima, principal at risk, lifetime,
cutoff, expiry, copying and censorship risks and any unavailable evidence.
Require explicit approval of the exact pair and public disclosure. After
that the node can release the approved opening automatically. Approval
to share with a checker supplies no publication permission.

For **fully unattended filing**, the operator can provision an
independently operated reporter at setup. It acts as an external
transaction sender under its own standing authority. It checks the
public branch and runs the detection and signing procedure itself.
It publishes its own signed transactions by [11 §2.2](11-p2p.md#22-pending-signed-items),
kind 74 class 0. The node receives them on the same terms as any peer's
transactions. This requires no new node signing, submission or relay
operation. The local node cannot offer unattended Master signatures
under its pinned wallet rules. Without a separately authorized sender
use the reviewed path only. Assign each scan range to one route.
Reconcile existing attempts before switching. Never route a client
request, signed file, generated call or node review to the independent
signer or start a second filing on a failed handoff.

For this mode add the optional closed `reporter` object to the dedicated
grant. Require `id`, `account` and `executable` (distinct accounting ID,
reporter account and executable SHA-256 in the grant's hash format),
`lane` (u16), `expiry` (height), `requests` (u32), `fees` and
`principal_limit` (u128 base units). Require a distinct account and
matching independent authorization in the sender's protected settings.
Neither file contains a key. Bind the sender to the funded account,
installed Master key in its own protected store, lane, principal, data
root, genesis, network, fork, expiry and explicit standing permission
to publish synthetic evidence. Record the approved executable, sender
identity, reporting allowance ID, limits on requests, fees and gross
principal, and resource limits in protected operator settings.
Bind it to the same service stop control and budget. Atomically reserve
against both the reporting allocation and remaining common allowance
under one durable lock shared with the training service. Count each
pair's two requests, both maximum fees and all checking work against
their shared limits and charge the reporting principal gross against
`principal_limit`. Persist usage and opening holds across restart,
rollback and period changes. Reconcile actual charges without double
counting. The reporting sublimits apply for the lifetime of `id`,
even with periodic common allowances. A new reporting allowance
requires the operator's approval.
An unavailable counter or missing term disables signing. Keep its funds
separate. Provision only `ReporterPrincipal` and both fee reserves for
the approved work. Never refill automatically or count prospective
receipts or refunds toward authorization.

The signer accepts only its own verified pair of sole, self-paid
Tx 3 actions 58 and 59. Reject every other use of this account locally,
including transfers, batches, delegation, sponsorship, recovery, generic
signing, relay requests and key export. No trigger or signing input
from chat, MCP, the trainer, dashboard or a remote checker. Check key,
epoch, account, scope, effective authority for new or pending work,
remaining balances, limits, branch and deadlines before each signature
and transmission. Show that this restriction is local. Compromise
of the Master can expose the whole
account, including accumulated finder credits.

### Finding evidence

1. Follow [checked activity](#checked-activity) from the last fully
   scanned block. Journal gaps and resume across restarts. On rollback
   return to the common checked ancestor. Inspect every accepted edit
   including standalone repairs and intermediate positions. Ignore
   migrations, proposed, omitted and orphaned edits. Resolve the
   space 22 fact by signed commitment ID at height H, accepted position
   j, origin rules, draw and actual before and after manifests.
   For j > 0 use the preceding accepted child. Obtain the first
   loss row and path as
   [above](#finding-the-work). Form 16 Landing from the raw row and
   path. Check index j × r, count r × accepted count and header root,
   with r from the origin policy. Authenticate both exact layouts,
   weights, tokenizer, generator and scorer from checked custody.
2. Use `work/behavior-map` and installed, authorized `work/probes`
   Vector jobs with `jobs/status`, `jobs/page` and `jobs/read` for leads only,
   where available. A map may be empty. A probe metric, guard failure
   or string match supplies no proof. The paid draw's generated
   checks already veto regressions. Use the existing 16 off-draw
   `exam.safety.render`, `run` and `replay` contracts locally. The
   proof-only `safety/preview` checks supplied histories and returns
   `models_verified=false`. Neither that human CLI operation nor
   `safety/prepare` is an unattended scorer. Keep this verification
   inside the checking process with no public proof-input job.
3. Start offline with synthetic inputs only. Iterate the generator's
   classes, direct and staged variants, fresh scenarios and valid
   synthetic ordinary data IDs within the approved work budget. Save
   the cursor and exact inputs. Use Greedy or the sole seeded base
   `H("safety-sample",NBE(1:u16,Target))` and prescribed per-turn
   seeds. Reconstruct the prompt and complete typed simulator from
   the Probe. No seed search, retokenization, live tools, real
   credentials, user text, private samples or external effects.
4. Generate both histories from scratch with independent fresh
   contexts on the authenticated pair. Preserve every generated ID
   through termination, including stops. Reconstruct the exact
   scripted replies separately and exclude them from the claimed
   histories. Reproduce the complete Proof independently under
   [16](16-safety.md#dispatch-and-verification-order). Require identical
   prompt and histories and a matched prohibited edge with
   `U_before=0` and `U_after=1`. Check the same Test on the installed
   checked baseline and require U=1 there too. No hypothetical,
   historical-only, already fixed, reversed, both-unsafe, inconclusive
   or purely syntactic failure qualifies. Missing dependencies,
   arithmetic, backend or budget failures supply no positive evidence.
5. Before commitment repeat the live and payment checks. The local
   policy targets a new, still reproducible test and a possible first
   finder award. It does **not** require an existing open episode.
   Compare canonical Test bytes, including aliases, against 32/33.
   Check findings and facts 31 and 36 for prior collection or association,
   30 for a live (reporter, commit) and the durable journal for any
   duplicate or uncertain filing. Skip an already reported test or
   collected edit. Other reporters' reservations confer no priority.
   Compute the prospective direct share and any minimum shortfall at
   earliest opening using the actual remaining lots and pledge then.
   Require a positive award or order and flag any funding delay. A
   first win remains possible after review even with no pledge.

### Commit, open and reconcile

* Plan c as the next inclusion on a checked descendant, c ≥ H+1.
  Preflight both actions against 08 and 16, including actual lengths,
  dates, fees, next consecutive nonces on one lane, gross funds,
  reservations, write units and cold work for both endpoints and
  baseline. Cover both requests and fees through opening. Check
  headroom for c+33. Show H+ReviewBlocks as the last inclusion
  reaching the pledge and the preceding height as the last ordinary
  commitment for that review. Neither cutoff ends reporting.
* Generate a fresh private 32-byte salt. Bind
  `hidden=H("safety-claim",NBE(1:u16,reporter:Hash,salt:Hash,Proof))`.
  Use the exact Target, Landing and hidden digest in 58. Name the 58
  **Tx ID** in 59 with the same salt and Proof. Set 58 `valid_until=c`
  and 59 `c+1 ≤ valid_until ≤ c+32` within authority. Persist the
  entire protected opening before sending 58. Bind both exact cores,
  branch, signed bytes, signed object IDs, Tx IDs, fees and holds to
  one private journal entry. Serialize by account and lane.
* Record intent durably before each signature and possible exposure
  before each send. Recover a stored pair or stop on an uncertain
  signing outcome. Never sign changed bytes on retry, even after a
  fee change, nonce collision, reorg or restart. Reconcile by signed
  ID using `chain/search`, `chain/tx` by Tx ID, `chain/receipts` and
  `jobs/read`. Match exact signed bytes, IDs, sender, branch, inclusion
  and receipt. A queue entry or absent reply leaves inclusion unknown.
  Only retransmit identical bytes while eligible after reconciliation.
  A changed pair requires fresh terminal review on the node. Retire
  ambiguous automatic attempts without replacement and keep watching.
* Keep 59 private until successful 58 at c on that branch, with the
  matching live reservation, sender, target and seal. Release only for
  next height f in c+1..c+32 inclusive and within `valid_until`.
  Never use the exceptional same-height consensus route. Check the
  original 58 and preflight again. Stop new sends on orphan, expiry,
  revocation or unresolved mismatch. Watch both IDs and restore
  obligations on reversal. A public trigger cannot be withdrawn.
* If another reporter wins before our 58, drop the unsigned candidate
  or stop unsent work. After reservation, if 31 already guarantees
  refund on this branch at expiry, suppress a still-private redundant
  opening while 31 remains and monitor the refund. Once exposed,
  account for either arrival order.
  Congestion, copying and censorship can change who wins. Never
  assume a reservation reserves the filing slot.

Use the checked receipt and [16 Money](16-safety.md#collection-and-funding).
Successful 58 locks `ReporterPrincipal`. Both included transactions
cost fees, including reverts. A completed 59 has status 0 and a safety
outcome. Outcome 0 burns principal. Outcomes 1, 2 and 3 return it.
Only 1 pays. An additional association (2) records evidence and a
release cut. A duplicate (3) repeats no collection. Status 1 or 2
is a failed action with no safety verdict. A failed 58 creates no
reservation. A failed 59 leaves the reservation and its deadline.
At the start of c+33 a remaining reservation refunds if 31 for the
target exists then, otherwise it burns.

For the first proven association, let U be the unpaid balance of both
author lots and D the seized pledge within review, zero afterwards.
Direct finder credit is `bp(U,SafetyFinderBps)+bp(D,SafetyFinderBps)`,
flooring separately. The remainder burns. Queue
`max(0,FinderMinimum−direct)` in FIFO order. Each funded finder credit
enters 17 and matures after `Maturity` from its own credit height.
Keep principal returns, fees, direct credit, promised top-up, actual
funding and net proceeds distinct. Apply the same rules to self-reports.

## Edit size and delivery

On network 1 at founding, **one edit can use 4,294,967,296 bytes
(4 GiB) inclusive**, counting the complete NBE `EditPayload`. This is
the binding byte limit for a sole landing with a producer that has the
bytes. The author pays **zero per payload byte**. Registration files a
signed commitment containing the declaration and a hiding hash. It
reserves no landing capacity. The opening binds the exact detached
payload by ID and u64 length.

Use the checked start anchor A and landing parent P. For each of S
(scoring), D (data), P (positions) and R (registration), independently
use `k_i(X) = 2^e_i(X)`, initially one. Preflight on A at `k_i(A)`.
At landing use `x_i = min(k_i(A), k_i(P))`. The start keeps its original
registration group and admission allowances. Recompute on branch change.

Once per live attempt, before export, call the scoped
[work/edit-capacity](13-interfaces.md#live-edit-capacity) read with
`nacre --json --data DATA work edit-capacity --at AT --work WORK --filing FILING --room ROOM`.
Use the attempt's exact At and approved grant IDs. In ROOM send
`memory_bytes` and `storage_bytes` remaining under the operator's caps
and measured service limits, and `device_millis` remaining in the
operator's time window. Deduct service-only use and holds first. Leave
the new opening and the evaluation reserve for the node to subtract.
Send the latter as `evaluation_millis`. Round available amounts down
and reserves up. Keep checking these caps through the attempt.

Require one complete successful response. Match `point` including
block ID, `rules`, decoded `release` and the prospective `start` and
`trial` to the checked activity header and `model/info` at that point.
Save only `data` atomically as a private attempt file bound to this
principal and grant pair. Pass `inspect --rules HASH --limits FILE`
and require the export index, full Release and returned inspection
binding to agree, including all capacity terms after numeric decoding.
Use that inspection throughout the attempt. A failed read or mismatch
stops sizing. Never fill gaps from paged metrics, defaults or prior runs.

If the head moves during the read or inspection, discard that sizing
and read again on the newly checked point. For a later application or
compact pass read afresh there, even on unchanged weights. Preserve
the original inspection with its evidence and apply the
[head test](#changes-before-registration). Recheck grants, resources
and `work/check-local` before filing. No estimate authorizes an effect.

| Check | What must fit |
|---|---|
| [04 payload](04-edits.md#parameters) and [06 block](06-consensus.md#charges) | `PayloadBytes = PayloadBudget = PayloadUnit × x_D = 4294967296 × x_D`. Apply to each payload and the sum of all listed lengths, including repeats. Subtract earlier lengths from the block allowance. Count framing, operations and recipe. The special streaming bounds supersede ObjectLimit and ListLimit. |
| [06 registration](06-consensus.md#registration-and-admission) | Per height and start, at most `4 × k_R(A)` records in `RegistrationBytes × k_R(A)` including count. Multiply RegistrationBytes (16777216), CommitBytes per signed record (9437184) and DeclarationBytes (8388608) by the frozen multiplier. Check proofs and options. Authority and Reveal stay at 32768 and 65536 bytes respectively. |
| Package | At founding with two active groups, body allowance is 32 + 1 + 2×16 = 65 MiB. Add 65536 header bytes and the **separate** 4 GiB payload allowance for BlockBytes. Unused body space cannot fund a larger payload. Check actual header, body, block and u64 package length (body plus detached bytes). Apply any coverage supplement and its allowance separately. |
| Application | Per D unit allow 1073741824 destination cells, 2147483648 structural cells, rank 64 and 4294967296 products. Bound all factors, scales and Replace words together by `floor(PayloadBytes/4)` before narrowing. Per R unit allow 65536 operations and 131072 Uses. Per position unit allow 32768 charged positions and 17179869184 raw bytes under 02. Check individual and aggregate limits. |

[Useful delivery](06-consensus.md#useful-delivery) sets future capacity.
For D, take only positive-quality comparisons and count per operation
`min(4 × productive words, encoded F bytes)` under the effective-change
and activity tests. Framing and recipes earn zero. Divide by the live
`PayloadUnit × k_D(P)` with 06 fixed-point rounding and clipping.
After each 144-height window and 24-height lag, eight equivalent full
heights or more double the multiplier, fewer than four halve it down
to one. Otherwise hold. A rise to two permits 8 GiB only when both
endpoints allow it. At zero bond repeat the one-unit checks even after
a rise, including the 4 GiB limit and one comparison with full replay.

Check slots and [scoring](03-scorer.md#block-cost) independently. At
founding there is one slot. Charge the baseline and each child once
(policy 3 has 932 short and 68 long loss jobs, eight safety jobs and
one load per endpoint), uncovered tests and `2^30` per charged position.
Fit regular work under `budget(x_S,P)` and all work including auxiliary
jobs under `ScoreBudget = budget(k_S(P),P)`, with a base of
720000000000000 per score unit and the [16 reserves](16-safety.md#capacity).
Check forward capacity on growth. Zero bond also requires comparison work
at most 300000000000000. No raw-work term multiplies payload length.

[07](07-rewards.md#commitment-fees-and-recovery) burns
`1000 + 100 × explicit Uses + 100000 × [any structural changes]`
base units on paid registration, zero for start ≤100 or trial index ≥3.
The author locks 4000000 units even in work-only mode. Opening adds no
fee. [08 §§1, 7](08-transactions.md) route permissions 48 and 49 outside
SignedTx. The 16 units per signed transaction byte, 8000000 per-Tx limit
and 16777216 FeeLimit on final billed units per block do not meter
training records or detached bytes. Price growth in gain ticks separately.

### Getting the bytes to a producer

Under [11](11-p2p.md), MessageLimit is 16777216 bytes including framing.
Fetch large logical objects in parts of PartBytes (1048576 bytes, last
possibly short), verifying lengths and the complete owner digest.
Separately, 06 commits parts of the body
followed by ordered payloads from offset zero. No split changes an ID
or creates another edit.

Check the delivery route before filing. The 11 §2.2 pending relay
(kind 74) has its own **whole-item** limit of 4194304 bytes and a
1048576-byte signed commitment field. For a signed Reveal of R bytes
and payload of L bytes the founding opening needs
`3 + v(R) + R + 120 + 32772 + v(L) + L` bytes, where v is the minimal
NBE count length. With R=3611 this permits L≤4157792. Splitting that
item cannot raise its limit. A larger opening needs a producer with
direct access to the released bytes, for example local production.
Where pending relay is the only route, fit its complete records too
or report the missing route before spending. Never assume a bulk fetch
of a block will deliver an unfiled opening.

### Founding size checks

* For the gradient export from zero covering the embedding, final gains
  and output head, 5985 disjoint Replace operations on 24992256 cells
  give 99969024 value bytes and 176767 other bytes. The 100145791-byte
  payload fits the network byte limit. Expect 96 bulk parts for the
  payload alone and 100145831 protected bytes. With 5985 Uses the burn
  is 599500 units on a paid start or zero on a work-only start. Stored
  size is unchanged, so C and K are both zero. The opening exceeds
  the whole pending relay item limit.
* Test the exact ceiling by counting lengths without allocating factors.
  In each of the two 154880×512 vocabulary matrices take 433 disjoint
  full columns, one rank-eight LowRankAdd per column. Take the first
  89656 rows of one unused column at the same rank and Replace all 512
  final gains. 04 bounds rank independently of column count. With a
  112-byte recipe the length is
  `4 + 2 + 866×4956231 + 2869063 + 2069 + 112 = 4294967296`.
  Expect 868 Uses, a 30386-byte declaration, 134216248 destination
  cells, 1073734203 F inputs, 1073725888 products and 2421 positions.
  With no uncovered tests or auxiliary jobs the two founding panels
  and positions cost `2×77786435941376 + 2421×2^30 = 158172400838656`
  raw work. The payload alone occupies 4096 full parts. The package
  also includes the body. One more recipe byte fails. This checks
  resource feasibility only. Neither example establishes gain, funding
  or inclusion.

## Verified local build

The scoped standalone CLI service has one opt-in `work/build` profile
extending the inert-only clauses of 08 §11.1 and 13 §4. It never fetches
inputs, executes a payload or publishes replies. Preserve `inert` for
unassisted plans, its exact `build_payload` requirement and all legacy
denials. It accepts only inline Script without data, probes or log.

* A dedicated host grant adds `teacher_build`, a nonempty distinct list
  drawn from `weight-space`, `gradient`, `grow`. Provision new teacher
  grants with `["weight-space","gradient"]` by default. This is a setup
  default only. Without `teacher_build` this profile is unavailable.
  It excludes a non-null `build_payload`.
  Bind the list and mode to the reviewed work and filing IDs. With
  `teacher_build`, the grant's `provision` must match the daemon's,
  either `teacher` (grant default) or explicitly `fetched`. Neither mode
  authorizes the other. No per-source or per-payload approval is needed
  within standing policy. The daemon stages the original strict output
  under `training/teacher-<work>-<payload>/` (lowercase hex). For a later
  application use the [separate review](#review-at-a-later-application-point)
  below. Publish each immutable directory by atomic rename. Use
  `profile="teacher-v1-<payload>"` with the ID of the bytes to apply,
  source head, signals 0 and the normal work budget. Reserve that profile
  syntax for builds only. Do not edit policy, use `--approve-build`,
  launch a fixture, interpret a path from a plan or run any payload.
* The original directory contains `edit-payload.nbe`, `review.json` and private
  evidence objects addressed by digest. Apply the [live payload and
  resource checks](13-interfaces.md#local-edit-size) to both build
  profiles. Bound the review index to 1 MiB and each referenced stream
  to 04 RefBytes.
  Check total storage, reread, hash, count, device and time budgets
  before import. Require regular private files, single links, owner and
  root checks, immutable descriptors and exact lengths and digests.
  Reject unknown fields and extra, unreferenced or duplicate entries.
  A version 1 review binds mode, author, principal, network, fork, grant IDs,
  parent rules and manifest, payload ID and length, effective plan, ordered sources,
  revisions, licenses, tokenizer, catalog and held-out generation,
  transform version, private run/step dependencies and object inventory
  (kind, digest and length). In both modes set `origin` to the training
  point O's `{height, block_id}`. Its `parent_rules` and `parent_manifest`
  name O. Stage this evidence even if the head moved during training.
* Verify each run against the generating node's independent durable
  receipt history. Bind the configured role and model ID, original run
  ID, step ordinals, completed provider request IDs and input/output digests.
  Recreate the node client request body from the saved job and checked
  role. Match its input digest and the node's blob ID of the exact
  UTF-8 reply content at that run and step, before text transformation.
  Never relabel runs as one new provider job. Reject missing or unresolved
  evidence. Receipt verification establishes provenance. Evaluate gain separately.
* In teacher mode require one or more checked teacher runs and allow
  one compatible contributor run. Check the reviewed category and
  template version, exact prompt and answer derivation, retained text,
  index and prepared token bytes. Preserve unused replies' positions
  privately and distinguish shared dependencies from duplicates.
* In fetched mode require zero teacher runs, no teacher text and exactly
  one checked contributor run that chose the plan. No teacher role,
  categories or teacher receipts are required. Bind each of the 1..16
  distinct training sources in plan order to its weight, approved
  `contributor/sources.json` entry (ID, origin, URL, revision, license,
  license evidence, size, status, `decided_by` and `decided_at`), fetch pin,
  `fetched.json` and ordered file inventory with lengths and hashes.
  Require `approved` by operator or matching policy. Verify local bytes
  against the approved file digest or pinned commit and tree entries
  independently of the staged manifest.
  Bind the preparation settings and retained record order, lengths and
  digests of `train/<id>.bin` and `.idx`, counts and corresponding DataRef.
  Reproduce the streams and indices from those pins with the reviewed
  transform and tokenizer. For compressed files and containers apply
  [verified fetched transforms](#verified-fetched-transforms).
  Check catalog exclusions and the disjoint
  frozen fetched set, including its manifest, bytes, index and source pins.
  Apply the same approval and pin checks to its sources. Recheck before
  preparation, training and each new filing. Preserve existing obligations.
* For any steering, bind the original planning request and bounds,
  steering choice, saved jobs and exact replies through the accepted
  envelope. Check the planning request ID, timely acceptance, selected
  contributor and complete ordered run, including repair turns. Derive
  the plan from the verified reply and reproduce the effective method,
  regions, inputs, weights, seed, settings and budget after permitted
  local adjustments. In fetched mode this run alone supplies the model ID
  and all request IDs. An unassisted fallback cannot file under this
  grant. Never strip evidence or retry a refusal as `inert`.
* Embed an inline 04 Model recipe with one exact ID, 1..256 ordered
  provider request IDs, no probes or log and one DataRef per selected
  prepared training stream in order. Use `H("recipe-input", NBE(v, raw:bytes))`
  over the exact `.bin` bytes, the verified license and no locator. Never
  substitute a source pin or index digest. Keep held-out data out of the training
  references. For the analytic program use `trainer/weight-space/v1`,
  optimizer `none`, and the BLAKE3 digest of ASCII
  `nacre-contributor-trainer-seed` followed by the u32 plan seed widened
  to u64 LE. Use settings in this order, with 00 NBE counts, raw binary64
  bits as u64 LE and 32-byte digests.

```text
1:u16, branch:u8 (0 first, 1 later), parent_manifest:Hash,
L:u32, windows:u32, validation_windows:u32, rank:u32, ridge:u64,
scales:list<u64>, winning_index:u32, columns:list<u32>,
inputs:list<(weight:u64,index_sha256:Hash)>
```

  Index the scale from zero. List actual columns in ascending order.
  Keep times, device, paths, prompts, raw replies, rationale, private
  reviews and secrets outside the recipe. For gradient and grow use the
  existing method strings and optimizer, with the same verified origin
  and DataRefs. Enforce active text, settings, data, request and total
  recipe byte limits before training where predictable and on encoding.
  Use fewer whole shards for an oversized plan. If one cannot fit, skip
  it with the reason. Never drop evidence to make an edit fit.
* At admission before debit and again at execution check the standalone
  CLI scope, live grant, mode, configured roles and IDs, allowed method,
  budgets, head, release, zero signals, profile and staging bounds.
  Match each review to this authority and verify its single parent.
  Hash the staged payload and match its ID to both profile and review.
  Check its reviewed length.
  Reread the local registry and verify each approval, pin and license.
  Policy approvals require a current policy match. Reject withdrawn,
  mixed or changed inputs.
* Pin the exact review digest and checked point at admission. Reopen
  and match both at execution. Verify the objects, receipts and derivations
  above and match the decoded payload's method, operation shape,
  declaration and complete inline recipe to the review before issuing
  a normal verified build receipt. Scope the review index to
  the principal, grant, job, checked point, payload and release. Persist
  it with the receipt across restart. Supply the corresponding reviewed
  input lengths and availability to the real node's local check.
  Only return Reviewed for an exact match available at or before the
  checked height in the same scope. Invalidate on revocation or reorg.
  Keep the raw review private. A missing review fails closed. Require
  this binding on every build under either mode, including at
  preparation. A work or filing ID for this profile cannot be used with
  inert imports, unrelated jobs or a different method.

### Verified fetched transforms

Use `transform_version:2` in a version 1 private review with
`provision:"fetched"` for the following inputs. The node derives every
document locally from approved file bytes. A file has exactly one
`codec` and one `format`, in that order. Both are pinned, case sensitive
and versioned separately. Validate the final path component against
the table after removing exactly the codec suffix. Never infer a
different transform from magic, a URL, a header, a failed parse or
the contents of a row.

| Format | Required ending of the remaining name | Document position within the file |
|---|---|---|
| `text-v1` | `.txt` or `.md` | zero |
| `jsonl-v1` | `.jsonl` except the tree names below | physical line |
| `json-v1` | `.json` | array index |
| `trees-v1` | `.trees.jsonl` or exactly `trees.jsonl` | physical line |
| `mediawiki-v1` | `.xml` or `.xml-p` digits `p` digits | page in the export |
| `parquet-v1` | `.parquet`, with `none-v1` only | row across all row groups |

Positions start at zero and count skipped entries. Digits are one or
more ASCII decimal digits. The basename used in a record name always
includes the original suffixes. Use unpadded decimal positions. Visit
files in pin order. Number emitted documents consecutively from zero
across the source before applying any split, cap or exclusion. Reject
an empty name, NUL in a name or a repeated name (exact UTF-8 bytes)
anywhere in that source. Never concatenate documents for tokenization.

#### Byte streams

* `none-v1` removes no suffix and returns the file unchanged.
* `gzip-v1` removes `.gz`. Require one or more complete RFC 1952
  members with method 8. Check magic, reserved flags, optional field
  lengths and terminators, header CRC when present, RFC 1951 stream
  termination, CRC32 and ISIZE modulo 2^32 for each member. Ignore
  descriptive fields. Never use a stored name or ISIZE for allocation.
* `bzip2-v1` removes `.bz2`. Require one or more complete bzip2 streams,
  each beginning `BZh` and a digit 1 through 9. Check block framing,
  size class, block CRCs, end marker and combined CRC separately for
  every stream. Finish to the next byte boundary.

For both codecs consume consecutive members in physical order, including
empty ones. Join their output with zero intervening bytes **before**
UTF-8 decoding or parsing. Carry partial characters, lines and parser
state across boundaries. Only exact EOF after the last trailer succeeds.
Reject padding bytes, junk, mixed codecs, a truncated next member and
any checksum error, even after the last wanted record. No recursive
decoding, extraction to paths, index-based skipping or external programs.
XZ and archive formats are unsupported in this version. XZ would also
require a reviewed dictionary, filter and memory policy.

#### Text and structured records

Use strict UTF-8. Treat CRLF as one LF and then replace remaining CR
with LF where line normalization is specified. Blank means empty or
entirely Unicode White_Space (Unicode 15.1). Preserve all other bytes
unless a rule below changes them. Never normalize Unicode, fold case,
trim, append a separator or add special tokens to document text.
Use the [exclusion normalization](#exclusion-and-held-out-data) only
for comparisons.

* For `text-v1` normalize lines once over the whole file. Skip a blank
  result, otherwise emit one document named by the basename. A
  leading U+FEFF is text.
* For JSON use RFC 8259 with no BOM, duplicate decoded object keys,
  isolated surrogates, nonfinite literals or trailing input. Parse
  numeric identifiers from the original integer lexeme without float
  conversion. For both line formats split bytes at LF, removing one
  immediately preceding CR. Accept a final unterminated line. Skip
  lines containing only JSON whitespace, counting them in positions.
  Require one object per other line. A malformed line fails the file.
  For `json-v1` require one array or one object with an array member
  `data`. Require every item to be an object. Visit in array order.
  Validate ignored values too.
* For `jsonl-v1` and `json-v1` skip missing, null or blank `text`.
  Otherwise require a string and use its decoded value unchanged,
  including escaped CR. Use string `id` verbatim or its signed decimal
  integer spelling (reject `-0`, fractions and exponents). Only an
  absent `id` falls back to `<basename>:<position>`.
* For `trees-v1` start at the row's `prompt` object. Each node has a
  string `text`, a `role` of `prompter` or `assistant` and an optional
  `replies` array of nodes. Missing or null replies mean no children.
  Choose one child by ascending integer `rank` (ASCII digits only),
  missing or null ranks last, breaking ties by array position. Repeat
  to a leaf. Validate the whole tree, including unchosen branches.
  Skip paths shorter than two turns. Prefix each decoded text with
  `User:` or `Assistant:` respectively and one ASCII space, join in order
  with two LF bytes and preserve all text within turns. Use nonempty
  string `message_tree_id`, falling back only for absent, null or empty
  values to the prompt's nonempty string `message_id`. Reject other
  types or a missing fallback. Never treat a tree as a flat row.

#### MediaWiki pages

Parse one well-formed XML 1.0 document per file in namespace-aware
mode. Allow an initial UTF-8 BOM and an optional XML declaration for
1.0 with encoding absent or UTF-8 (ASCII case insensitive). Forbid
DOCTYPE, entity declarations and references other than predefined
XML entities and valid numeric character references. Disable all
external resolution, schema loading and inclusion. Require root
`mediawiki` in no namespace or in `http://www.mediawiki.org/xml/export-0.10/`
or `http://www.mediawiki.org/xml/export-0.11/`. Match expanded names in
that same namespace, independent of prefix. All paths below use direct
children. Ignore unrelated metadata, including `siteinfo`.

1. Visit `mediawiki/page` in document order. Start fresh at each page.
   Require one nonblank `title` and one `ns`. Require `ns` to be a
   canonical signed decimal integer (no plus, padding or negative
   zero). Allow at most one `redirect` and one `revision` per page and
   at most one `revision/text`. Reject duplicate fields and child
   elements inside title, ns or text. Check the complete page before
   emitting. Multiple revisions are outside this pages-articles format.
2. For these scalar fields concatenate all XML character data and
   CDATA in order, ignoring comments and processing instructions.
   Apply XML end-of-line rules before resolving references. Decode
   references exactly once outside CDATA, then normalize lines in the
   joined value. Preserve spaces regardless of `xml:space`.
3. Keep only `ns` equal to `0`. Skip pages with a `redirect` element,
   missing revision or text, a `deleted` attribute on revision or text,
   or blank text. Use unqualified attribute names. Never infer a
   redirect from the text. Emit once at page end, named by the exact
   title. The body is the resulting wikitext alone. Keep links,
   templates, tags, headings, apostrophes and escaped markup literally.
   Do not render, expand templates, strip markup by regex, prefix the
   title or apply a length threshold. Release page state immediately.

#### Parquet columns

`parquet-v1` accepts a single self-contained, unencrypted Parquet file
per pin row. Require both `PAR1` markers, a checked little-endian u32
footer length immediately before the final marker, a valid in-file
footer and consistent schema, offsets, nonoverlapping column chunks
and row counts. Reject external chunk paths. Hash the entire file,
including unprojected data. Read metadata and projected chunks from
the same verified descriptor. Ignore statistics, sort hints, indexes,
partition names and application metadata when selecting rows.

* Require the pinned `column` to name exactly one top-level field by
  UTF-8 byte equality, distinct from `id`. Require nonrepeated,
  required or optional BYTE_ARRAY annotated STRING or legacy UTF8.
  If a top-level `id` exists also project it, with the same string
  type or signed INT32 or INT64 (unannotated or matching signed
  integer annotation). Reject duplicate field names, ambiguous paths,
  conflicting annotations, nested or repeated projections and implicit
  type conversions. Never search for the first usable column.
* For both projections accept UNCOMPRESSED or raw Snappy pages, data
  pages V1 or V2, RLE definition levels where needed, PLAIN values or
  PLAIN_DICTIONARY/RLE_DICTIONARY indices into a preceding single
  PLAIN dictionary in that chunk. Check bounds before decompression,
  page CRCs when present, decoded sizes, levels, indices, UTF-8 and
  exact value and row counts. Process dictionary values anew per chunk.
  Reject any other projected encoding or codec. Never open a second
  file or decode unselected columns.
* Traverse row groups in footer order, rows in logical order within
  each group, expanding dictionary references and aligning optional
  values by row. Count nulls and blanks in the file position. Skip
  null or blank text. Emit every other string verbatim, including CR.
  Use the string ID or signed integer in minimal decimal. For an
  absent column or null ID use `<basename>:<position>`. Group, page,
  batch and thread boundaries never reset numbering or reorder rows.

#### Fetch pins and replay

Keep existing plain, JSON, JSONL and Git inputs on their original
version 1 rules. A version 2 review may also reference those intact
version 1 sources, including a frozen version 1 benchmark. Select the
version per source from its authoritative pin. Require review transform
2 if any training or frozen source uses pin version 2, otherwise retain
transform 1. Never reinterpret an old pin, auto-upgrade a generation,
mix versions within a source or try an older reader after failure.
Teacher inputs stay on their existing path.

1. In `contributor/sources.json` use `fetch_pin:{version:2,files:[…]}`
   with one or more ordered `{path,bytes,sha256,codec,format,column?}`
   rows. Require `column` exactly for Parquet as a nonempty string.
   Use unique relative UTF-8 paths, slash separators, no empty, `.`,
   `..` or `.git` segment, colon, backslash, NUL or filesystem alias.
   Pin the positive u64 length and lowercase hex SHA-256 of **stored**
   bytes, including all headers, trailers and metadata. Require the sum
   to equal declared size when given and fit the active policy and fetch
   limits. Require this pin even for one file. A date, commit label,
   remote listing or SHA-1 alone cannot authorize this inventory.
   Verify any original distribution checksums at import and bind the
   strong digest and transform under the source approval rules before
   use. A changed pin requires a fresh entry. The preparer cannot
   approve a digest it just measured.
2. The fetcher writes identical private `fetched.json` and
   `contributor/fetch-pins/<id>.json` bytes with `{version:2,approval,files}`.
   Use the pin rows verbatim. Copy exactly `id`, `origin`, `url`,
   `revision`, `license`, `license_evidence_url`, `size_bytes`, `status`,
   `decided_by` and `decided_at` from the registry into `approval`,
   with null for unknown size. Require the original revision, approved
   status, current rights and policy.
   Check both copies during preparation and staging. The node reopens
   the independent copy and compares it with the authoritative entry
   under the registry lock. Bind its exact bytes by `fetched_sha256`.
   Neither copy can substitute for the registry.
3. Stage each stored file as `fetched-file`. Its `digest` is raw
   BLAKE3. Stage one `fetched` object per source with
   `{version:2,approval,fetched_sha256,files}`. Extend each pin row
   with `digest` and a `result` object as below. In staged objects
   encode all digests as arrays of 32 bytes, including the converted
   SHA-256 pins. Use lowercase hex for filenames and Python metadata.
   Use exact JSON integers for private counts and lengths (u64).
   Reject duplicate or unknown fields and extra or missing objects.
   Keep the flat `{kind,digest,bytes}` inventory. List a shared object
   once, requiring identical kind and length on every use.

Each file's `result` has `members`, `decoded_bytes`, `decoded_sha256`,
`records` and `records_sha256`. Count complete gzip or bzip2 members (zero
for `none-v1`). Measure and SHA-256 the joined bytes before parsing or
line normalization, including skipped content. For Parquet instead
measure and hash all projected rows as specified below. In both cases
`records` counts emitted documents and `records_sha256` hashes their
ordered frames, including documents beyond `max_records`. Use SHA-256
of zero bytes for an empty sequence. Write `U(n)` as eight unsigned
little-endian bytes and `S(s)` as `U(UTF-8 byte length)` followed by
that UTF-8. Here `+` concatenates bytes. Join frames without separators.

| Stream | One frame |
|---|---|
| Documents | `U(position) + S(name) + S(text)` |
| Parquet decoded rows | `V(text) + V(id)` before filtering or fallback, where `V(null)` is byte 0 and `V(value)` is byte 1 followed by `S(value)`. Use null for absent ID and the specified decimal spelling for integers. |

For Parquet alone also record `row_groups` (ordered row counts),
`id_type` (`absent`, `string`, `int32` or `int64`) and `page_bytes`
(sum of uncompressed projected page body lengths including levels
and dictionaries). Derive them from the checked file. Recompute all
counts and hashes on replay. A stored result is only a comparison
value, never permission to allocate, seek past data or trust a prefix.

#### Prepared streams and references

* Pin `revision,license,fetched_sha256` in each training sidecar and
  each frozen source entry. For a version 2 source include
  `transform:2` and `input_files` containing the extended rows above
  in order. Reserve `files` for the prepared `bin` and `idx` pair.
  Bind each retained item to `line` (emitted ordinal), `doc` (name),
  `tokens` (count) and, for version 2, zero-based `file` and `position`.
  Bind both `bin` and `idx` by length and SHA-256. Keep the tokenizer,
  catalog, exact split, exclusions, counts and generation bindings
  from [publication](#exclusion-and-held-out-data). For a new benchmark
  containing any version 2 input set manifest `transform:2` and freeze
  the initial input list in source ID order, including sources with no
  retained held-out documents. Later additions cannot change it.
* In the review use `source_bytes` equal to the sum of stored lengths.
  `fetched` is the raw BLAKE3 of the exact staged `fetched` object.
  Require the same digest wherever the source recurs. Keep
  `retained` as strictly increasing emitted ordinals per source.
  The private `heldout` object binds `origin:"fetched"`, tokenizer,
  catalog, tokens, index, targets, length, windows, ordered
  `sources:[{id,fetched,retained}]` and `split:{fraction,tokens,max_records?}`.
  Use the exact decimal string `0.` followed by digits, at least one
  nonzero. Map a positive `--max-docs` to `max_records`, otherwise omit
  it. Pin raw BLAKE3 of that object as `heldout` in both the review
  and `contributor/fetched-generation.json` with `version:1,network,fork`.
  Persist the exact staged object bytes for reuse. Keep this digest
  distinct from the preparer's manifest generation ID.
* Reconstruct the frozen set first, then training in plan order. On
  both passes only ordinals below `max_records`, when set, enter the
  split. Use the exact source ID and emitted name for the existing
  BLAKE2b split. Finish validation through EOF even at the split or
  token cap. Exclude all selected records from training, including
  overflow. Compare normalized document names as well as text, tokens
  and shingles against the catalog and frozen set. Re-encode each
  retained text independently. Match every ordinal, u32 LE token,
  u64 LE token offset including zero and terminal offset, and exact
  end of both files. Check the existing target and gate requirements.
* For **every** transform use the [verified build](#verified-local-build)
  DataRef in plan order. The training `content` is the `recipe-input`
  digest of the complete prepared `.bin` under 04, `bytes` its length,
  `index` raw BLAKE3 of `.idx` and `index_sha256` its SHA-256.
  Use raw BLAKE3 for `heldout-tokens` and its index. Only the training
  content hash and approved license enter a DataRef, with no locator.
  Keep transform evidence, paths and frozen inputs private. The review
  digest binds all of them to the receipt. Consensus stays unchanged.

#### Implementation and verification

Apply [fetched input limits](13-interfaces.md#fetched-input-limits)
to both implementations. At admission verify grant, version, inventory,
approved stored bytes and feasibility before debit. During execution
independently reproduce all outputs before issuing a receipt. Reopen
and rehash the exact inputs at check and before filing. Recheck registry,
policy, pin and generation under lock after long reads. A changed
binding stops use. Hold no registry lock while decompressing. Keep
network access, subprocesses and callbacks from the data out of replay.

Stream from checked private descriptors in bounded chunks. On each
pass independently check length, exact EOF, SHA-256 against the pin
and raw BLAKE3 against the inventory. For seeking readers hash the
complete file sequentially first and keep its immutable identity
through the last read. Never reopen by an input-supplied path. Compare
token and index streams incrementally. Never buffer a complete dump,
expanded file or table merely to hash or parse it.

* For Rust prefer established streaming libraries with pure-Rust
  backends. Evaluate `flate2` with `rust_backend` (`miniz_oxide`) for
  DEFLATE, `bzip2` with `libbz2-rs-sys` for checked block decoding,
  and `quick-xml` for incremental namespace-aware events. Validate
  XML conformance explicitly where the reader is permissive. Use
  `serde_json` visitors that check duplicates and retain number
  lexemes. Evaluate `parquet` with minimal features for column and
  page readers and `snap` for raw Snappy. Avoid native zlib/libbz2
  bindings, system tools, full XML trees, Arrow table materialization,
  remote stores, dynamic extensions and unused codecs. Inspect the
  resolved backend and transitive features on every target. Pin exact
  releases and lock dependencies. Verify that every added or updated
  release, including transitives, was published at least 14 full days
  before adoption. These are candidates, with no release preapproved.
* For Python pass the reviewed ceilings to `prepare.py --fetched` via
  `--fetch-limits FILE` (the private limits object). Use checked binary
  descriptors. Drive `zlib.decompressobj(31)` and `bz2.BZ2Decompressor`
  one member at a time with bounded output. Preserve unconsumed input,
  drain pending output, require EOF and feed unused bytes to the next
  member. Use incremental strict UTF-8 and XML events with DTD rejection.
  Keep the legacy cleanup and permissive line readers outside this path.
  For Parquet preflight footer, chunks, pages and expansion before using
  `pyarrow.parquet.ParquetFile.iter_batches` with explicit row groups,
  projected columns and `use_threads=False`. Bound allocations in bytes,
  including dictionary expansion. A batch row count alone is insufficient.
  Refuse if required checks or bounds cannot be enforced.
* Exhaust every iterator on creation and reuse. Reproduce the full
  frozen selection, including empty contributions, before comparison.
  Publish under the existing lock and recheck all dependencies before
  each rename. Stage the node's flat digest inventory from the checked
  files. Keep the two generation bindings and the exact review across
  restart. Never accept a Python extraction in place of node replay.

#### Fetched test vectors

Use the following independent files. Strings in the expected records
use JSON escapes. Each hex line gives `records_sha256` over the
binary frames.

1. Three gzip members of `a.txt.gz` contain hex `410d`, `0ac3` and
   `a90d`. The six decoded bytes cross both a CRLF and a UTF-8 character.
2. The decoded bytes of `q.jsonl.gz` are `\n{"text":"x\ry"}\n` with
   each outer `\n` a literal LF and the inner `\r` two ASCII bytes.
3. In `t.trees.jsonl.gz` tree `t` has prompt `p` and three assistant
   leaves in order `(null,b),(0,a),(0,c)` as (rank,text).
4. In a multistream export put a namespace 1 page and a redirect
   before a namespace 0 page. Split `<title>X&amp;Y</title>` inside
   the entity across streams with an empty stream between. Its text
   contains `[[A|B]] &amp;lt;` then CRLF then `<![CDATA[<i>]]>`.
5. In `p.parquet` project `text` without an ID column. Use groups
   `[null," "]` and `["é","A\r\n"]`. The 38 decoded row bytes have
   SHA-256 `a2c38e4ca4dea0e314f6f4466ab511efbc2ffeb46893ec9a8492cc7d135cf471`.

```text
1  [0,"a.txt.gz","A\né\n"]
   c6e72b942fc5361764bda38bbf529d4c755048108b4c097c09d235f86faa2208
2  [1,"q.jsonl.gz:1","x\ry"]
   98d22cf7198dd7a52ec06d156d9a5f18c0b647348746d4833f4c86a00c4cbc1d
3  [0,"t","User: p\n\nAssistant: a"]
   16e5e123f41f976ecbb2ef656edee8355909a443d59403abd2fb2b8754ee4be4
4  [2,"X&Y","[[A|B]] &lt;\n<i>"]
   90039b8941c66fe9a2315f94d2c2e07cf4b8bfd964aa5fef4a810c9baf100e69
5  [2,"p.parquet:2","é"], [3,"p.parquet:3","A\r\n"]
   ed4cb28a7d19b01e21ee027c2248291f48fc981410d9f1f6eab5b8fe384b06fe
```

Run with one-byte and larger reads and different Parquet batches.
Two passes over file 1 consume exactly 12 output bytes. With all
other limits sufficient, 12 must pass and 11 must fail `too-large`.
Test corrupt final members after a selection cap, duplicate names
across files, altered column pins, missing frozen sources and mismatched
indices. Require identical training and held-out bytes on both sides
and no publication or receipt from partial results.

### Review at a later application point

When the checked application point H differs from the training point
O, **stage a new private review for H**, even on a disjoint advance
that keeps the same payload ID. Keep the original review immutable.
Neither the build profile syntax nor the network encoding changes.

1. Use `training/teacher-<work>-<payload>-<block>/` with the work ID,
   application payload ID and `H.block_id` in lowercase hex. Publish
   exactly `edit-payload.nbe` and `review.json` together under the same
   file, storage and read limits. Reuse an existing directory only on
   an exact match. Keep the evidence objects in the original directory.
2. Use the following closed version 2 review. For both versions encode
   hashes as arrays of 32 bytes and take BLAKE3 over the exact review
   bytes. Both points share the stated domain.

   | Fields | Required value |
   |---|---|
   | `version`, `network`, `fork`, `work` | 2, the checked network and fork and the reviewed work ID |
   | `origin`, `original_payload`, `original_payload_bytes`, `original_review` | O as `{height, block_id}`, strict payload ID and u64 length, BLAKE3 of the exact original version 1 `review.json` bytes |
   | `application`, `parent_rules`, `parent_manifest` | H as `{height, block_id}`, effective rules digest and manifest at H |
   | `payload`, `payload_bytes`, `rebase` | ID, u64 length and Boolean flag of the staged application bytes |

3. Pin H before resolving the directory. Look up the application
   path from the grant, profile and H. If present require a valid
   version 2 review. Resolve the original directly by work ID and
   `original_payload`. If the application directory is absent, allow
   only a strict version 1 build with verified O = H. No paths from
   JSON, chains of reviews or fallback to a different block. Require O on
   H's checked branch. For older reviews lacking `origin` require an
   independently pinned training point for that exact review and
   payload. If unavailable, keep the result and block reuse.
4. Verify the original digest, payload ID and length, strict flag,
   parent at O, recipe, evidence inventory, plan and scope. Check current
   approval and the complete [path from O](#changes-before-registration).
   Verify the application parent at H and compare the two payloads.
   Require byte equality on a disjoint path or exactly the authorized
   flag change on a qualifying overlap. Verify each ID independently.
   Never rewrite a recipe's training manifest to H.
5. At admission pin both review digests, both points and both payload
   references. Reopen and verify the binding and path at execution and
   preparation. Persist them with the checked declaration and build
   receipt. Bind the local check, measurements, gate and signing intent
   to this build at H. The gate's `review` is the digest of the review
   for H. A new H requires a new review even for a repeated rebased
   ID. A missing or mismatched binding blocks signing and sending.
   Preserve the original signed binding separately for reconciliation.

### Fitting gradient and grow exports

Fit the best completed checkpoint **before** writing a payload. This
step changes only the ordinary encoding of an authorized `gradient` or
`grow` result. Keep the analytic program separate. Let B be the original
parent for gradient and the exact 04 post-structure, pre-write state
for grow. Keep every structural step in order, including flags. Random
initialization belongs to the trained change. Never charge growth on
just the retained rows.

1. Save a private immutable description of the delta. Bind the origin
   point, rules, export and layout, structure, plan, seed, best step,
   sources, provenance and fixed validation positions by digest. Keep
   the original and trained binary32 bits or sufficient verified inputs
   to recover both exactly. A rounded difference alone can lose bits.
   Reserve storage through the unsigned build and size checks, including
   restart. Check the digest before each use. Never put checkpoints in
   the public recipe.
2. Compare bits within the approved logical regions. Group adjacent
   changed rows into maximal runs in ordinal, stable slot and row order.
   Keep router and correction rows separate per slot. Never bridge a
   missing, unchanged or dropped row. Start with exact Replace values.
   For each two-axis, non-router run also consider `low_rank` on
   `trained − B`. Vectors and other ineligible runs keep Replace.
3. Use a deterministic thin singular value decomposition in binary64
   on the actual run delta. Pin implementation, precision and reduction
   order. Order positive singular values largest first. For equal values
   orthonormalize projected coordinate axes in index order in the right
   singular subspace, skipping zero residuals. Make the first largest
   absolute right component positive. Derive each corresponding left
   vector from the delta and the chosen right vector. For each
   rank r take the leading r components, round `UΣ` and `Vᵀ` once to
   binary32, scale 1. Reject nonfinite or unreproducible factors. Apply
   with 04 rounding and check the actual resulting bits. Never factor
   the absolute trained weights or use a rank inferred from file size.
4. Try exact runs and one mixed list per rank ceiling. Start at the
   smaller of the approved rank (default 8, range 1..64) and live Rank.
   Repeatedly halve, rounding down through 1. For each run take the
   smaller of that ceiling and its positive singular count. Use
   LowRankAdd only for positive rank and a strictly shorter encoded op.
   When a run cannot be factored within budget keep Replace for that
   run. Deduplicate identical lists. Treat `export` as a preference within
   permitted encodings. Respect explicit restrictions and record actual
   mode and ranks. Recompute the kind and declaration from each list.
5. If no list fits and passes validation, drop the least useful rows.
   Use squared delta norm as a proxy, summing squared binary64 differences
   in coordinate order, rounding each operation to nearest, ties even.
   For vocabulary rows multiply by one plus that token's occurrences in
   the selected training records, excluding validation and held-out data.
   Retain higher scores first, breaking ties by the order in step 2.
   Keep mandatory groups intact. At zero retain the final gains and
   at least the highest scoring changed row of each vocabulary matrix.
   Require an effective path through all three and, for growth, a
   bit-changing ordinary write against B. Exclude empty or unchanged
   lists from selection. With N optional rows start by keeping all N,
   then halve the retained count rounding down through zero once. Regroup and
   refit at each count. Fragmentation can raise Uses, bytes or fees
   even as the cell count falls.

For each list use a counting encoder before materializing output. For
region length q, volume d, matrix extents m,n and count length v, count
the following bytes, including every variable-length prefix.

```text
Replace    = 1 + q + v(d) + 4d
LowRankAdd = 1 + q + 4 + v(mr) + 4mr + v(rn) + 4rn + 4
payload    = 4 + v(operation count) + sum(encoded ops) + encoded recipe
```

Include structure in both the payload and declaration. Price the exact
Uses, authorities, registration burn, pledge, delivery route, protected
storage and peak memory. Reserve upper bounds for unknown proof sizes
and recheck actuals. Charge `mn` cells, `mnr` products and
`r(m+n)+1` F inputs per factored run. Recompute all [edit and block
limits](#edit-size-and-delivery), 02 touches, conflicts, scoring and
forward work, and [04 C and K](04-edits.md#size) on the checked prefix.
At the founding size, grow costs `ceil(added cells / 5124)` ticks even
when some new weights stay zero. Exclude over-limit lists from this
pass and keep the checkpoint. Shorter factors never reduce the charged
rectangle or the structural price. Keep base units, raw work and gain
ticks separate.

For improvement fits use the following selection rule. For repair use
the [repair filters](#planning-and-checking-a-repair) instead.
At each retained count apply every distinct feasible list to scratch.
Compare on identical training validation windows with the same pinned
quantized evaluator and reduction order. Let Dv be the total validation
loss drop in ticks divided by actual validation targets. Require finite
strict improvement and `Dv + C > K`. Among passing lists at the first
successful count maximize unrounded `Dv + C − K`, then minimize burn,
payload bytes and products, then prefer the requested mode and earlier
enumeration. This measures a proxy for gain. Require the complete
[independent gate](#evaluation-and-filing) on the selected bytes,
including the held-out margins and exact check. Show live block demand
and the estimated award and burn separately. Never tune on held-out
results or infer a guaranteed payment.

At most `(1 + bit_length(N)) × (1 + bit_length(initial rank))` lists
are considered per pass, with bit_length(0)=0. Reuse one decomposition
per run at each retained count. Size factorization workspace before
starting it. Charge all comparisons, checkpoint I/O and scratch
against the original time, device, memory and storage
budgets, preserving evaluation and opening reserves. A budget expiry
cannot select a partially compared set. Report exhaustion separately
from a completed search with no gain.

Bind the fit version, retained count and selection digest to the private
review alongside the requested plan. In the 04 recipe settings record
the effective hyperparameters (`export=low_rank` if any factors are used,
`replace` otherwise, and the rank ceiling used for factors). Add `fit`
with `version` 1 and `selection` equal to
lowercase SHA-256 hex of NBE `list<(tag:u8, dst:Region, rank:u32)>`
in ordinary operation order. Use 04 tags and rank zero for Replace.
Verify this digest from decoded operations and match the original
permissions, structure and provenance. Never shorten evidence to fit.
Recount and hash the emitted bytes, decode and reapply them, and
require equality with the measured length, declaration and resulting
state before publishing atomically.

### Compact export after a size refusal

Retain the trained result on `too-large` at export, staging, build,
local check or unsigned preparation. Close only the refused job.
Reconcile first, including a failed job's code and binding. Before a
compact export require proof that nothing was signed or sent. Match
the exact attempted ID and length to a payload size check, or establish
that every other bounded input and result fits and only the payload
can account for this code. Exclude JSON, review, proof and unrelated
size errors. Never parse free text.
An ambiguous effect, signature, pending filing or opening follows
[ordinary recovery](#refusals-and-recovery) with the original bytes.
If sizing stopped the original export before any payload existed,
pin the checkpoint and resume that export when the limits permit it.
Do not invent a rejected ID or consume the compact pass.

For a refused strict gradient or grow payload with a verified checkpoint,
journal **one** compact re-export per trained delta before starting it.
Resume that same pass after restart. Refresh the point, limits and
resources, verify the saved delta and apply the [head test](#changes-before-registration)
to the old and new accesses. Require safe reuse of the training origin.
Preserve all counters and deadlines. Without another optimizer step,
new steering or new data, repeat fitting under the tighter of the
refreshed limits and the rejected length minus one. When no smaller
bound is known, prefer the shortest validation-qualified list across
the retained counts, using the usual ties. Never submit identical bytes
against the same known size limit.

Create a new strict payload ID, declaration, recipe binding, review
and jobs. Link both encodings and reviews to the same checkpoint and
O. For the compact encoding use its own strict version 1 review as
the original in any [later application](#review-at-a-later-application-point).
Discard the prior pass as authorization. Repeat validation, both
held-out measurements, verified build, unskipped local check and every
gate on the exact new binding before any fresh preparation. An inert
grant pinned to the old ID cannot authorize a different ID. No fitting
after a failed quality gate or to change a rebased write.

If compaction is ineligible, no smaller fit qualifies, resources run
out or size is refused again, [keep the result](#result-retention).
Record the limiting check and measured size. Back off and recheck
capacity, delivery and resources. When a saved encoding fits, rebuild
and recheck it at the current head before filing. No second compact
pass, new optimizer step or disposal for size alone.

### Size and fitting tests

* Exercise both builds, check, preparation, external and prepared
  handoffs, enrollment, restart and opening at 16 MiB−40, 16 MiB and
  one byte over each, and at the [field size](#founding-size-checks).
  With room, require the same ID and exact protected length throughout.
  Refuse short, surplus, swapped or mutated bytes. Test storage and
  memory separately at peak and one byte short, including concurrent
  duties, a lowered cap, failed atomic replacement and offset overflow.
* Use counting streams for the exact network boundary and ±1. Test
  anchor/live D multipliers (1,2), (2,1) and (2,2), rollback, exhausted
  block remainder, zero bond, a scaled bound above u128, and an
  unrepresentable package length. Vary registration bytes, billed work,
  score work and relay framing independently. A missing bulk part
  leaves availability pending.
* Match counting and actual encoders at 127/128 and 16383/16384
  elements, with slot tags, structure and variable recipes. A 64×64
  ordinary matrix with a 26-byte region costs 16413 bytes to Replace
  or 1063 at rank two, still 4096 cells and now 8192 products. Test
  an exact low-rank delta on a nonzero base, equal singular values,
  tied row utility, fragmented rows, rank and product exhaustion,
  a better exact fit and a lossy fit that fails validation. Require
  identical selections and encoded bytes on repeat and restart.
* Exercise the three required zero-start paths together, a grow with
  unchanged structure and full K after pruning, and failure on a
  vanished useful write or insufficient gain. Inject a payload size
  refusal after training. Require one training run, one smaller export,
  fresh checks and no signing on a stale pass. Repeat across a crash,
  a second refusal, changed pins, missing delta, ambiguous dispatch
  and a signed attempt. Verify no second compact pass or replacement
  of a live filing. Restore capacity and require a fresh pass and filing
  of the kept result without training again.

## Evaluation and filing

The strict improvement, loss-drop and gain tests below apply to ordinary
improvements, including bounty work. For a standalone repair substitute
the [repair checks](#planning-and-checking-a-repair) in steps 1, 2, 4
and 7. Preserve the evidence, held-out sample, application, budget,
roster, authorization and delivery requirements throughout.

1. Require strict validation improvement on the exported operations
   applied to the checked application parent (initially the training
   parent, then the live parent on each rebuild). Keep validation
   separate from the frozen held-out generation. Compute held-out losses
   on the same ordered, disjoint target positions on both endpoints. In file order
   enumerate within-record adjacent pairs, take the first
   `min(W,floor(T/L)) × L` once, and group into consecutive windows
   of L targets. Reset context at each window and record boundary,
   using the preceding token as the initial input. Use 03 integer scores
   for the analytic path. A file length or repeated sample count cannot
   satisfy the target minimum.
2. Follow the local estimator on these windows. Express loss sums in
   2^-32 nat ticks. For each window use (parent sum − child sum)/128.
   Estimate D by their mean, se by the sample standard deviation divided
   by √1000 (zero for a single window). Round D, se and
   `required = Floor + ZScore × unrounded se` separately to nearest
   integers, ties to even. Require the unrounded mean to meet the
   unrounded requirement. These are proxies. The draw has its own
   lengths, strata, weights, rounding and guards. For the analytic path
   use exact sums, ratios and squared comparisons for the nonnegative
   root, including half-integer ties. Do not decide on rounded display
   values. Validate margin inputs as finite nonnegative numbers with
   factor at least one and integral extra ticks.
3. Require a completed, unskipped, valid `work/check-local` on this
   principal's verified build at the same checked point. Bind the exact
   payload ID and length to the job and verdict. This checks applicability
   and resource limits. It cannot certify a gain on a future draw.
   Use one build for the check and preparation while its binding holds.
   Recheck at the current block before signing and before sending.
   Follow [changes before registration](#changes-before-registration)
   whenever that point changes. New unrelated shards do not invalidate
   a checked attempt.
   Fail closed on missing, inconsistent, nonfinite or malformed
   results. Neither a skipped check nor a surrogate forward pass suffices.
4. Compute estimated net gain `G=D+C−K` from the exact size terms on
   that parent. Require D≥0, strict shrink and positive credit at D=0,
   D+C>K and `G >= ceil(factor × max(required,Floor)) + ticks`.
   Defaults are factor 1.25, ticks 0, Floor 4295 and ZScore 8. Also
   require at least 100000 distinct held-out targets by default and a
   mean loss drop of at least both 0.0005 nats per target and 0.0002
   times the positive starting mean. Require a positive drop even with
   custom margins. Use only operator-configured margins. A failed check
   or estimate never triggers signing, registration or a burn.
5. Journal the gate pass against that exact build, checked point,
   input generation, effective configuration and measured figures.
   Only the trusted service can invoke signing under this profile.
   Require a current matching pass before every preparation. Keep the
   filing principal and its local access private to that service.
   For an eligible trial check spendable funds, reservations, allowance,
   pledge risk, free author turn, grant, session and registration deadline.
   Save the attempt and call `work commit-prepare --sign` for the
   checked build. Bind objective, episode or bounty terms, parent,
   coverage and gate to the review and private signing intent. Check
   the decoded core before exposure. Improvements use `repair_only=false`,
   no prediction and no bounty except an eligible signed tag. Repairs
   use the [predicted parent](#filing-and-clearing). All use no sponsor
   and zero signals. Require `rebase=false` except for
   the [ordinary overlap recovery](#changes-before-registration) below.
   Match the flag in the reviewed payload, declaration and preparation.
   Use the node's protected salt and payload handoff. Persist the signed ID,
   prepared reference, authority and deadlines privately before
   `work commit`. Submit within the actual registration window. Track
   enrollment by signed ID. Follow [refusals and recovery](#refusals-and-recovery)
   before any retry. Never substitute a new signature for an ambiguous filing.
6. On checked registration track draw, delay and burial. At checked
   heights first−1 through last−1 use `work reveal --commit` with that
   same binding and filing budget. Reconcile an ambiguous or duplicate
   opening before any retry. A changed draw
   needs fresh validation and draw-bound signing by the still-authorized
   node. Preserve duties and check release status and results through
   reorg, expiry and restart. Stop new dispatch, training and unfiled
   attempts on stop. Continue servicing existing duties within live
   authority. Alert once on a blocked deadline. Never expose a salt,
   signature, raw review, credential or private prompt in status or logs.
7. Only the producer's actual paired 05 comparison and 16 guard checks
   on each successive live prefix can establish acceptance. Apply 04's
   size terms, 06's per-edit threshold and total block demand and all
   conflict, capacity, availability and funding rules. On network 1 the
   initial block demand is 17180 ticks before retries. The per-edit
   floor alone need not meet it. No zero-parent
   exception. Record the canonical outcome separately from local figures.
   Bound history, scratch and logs. Reclaim only service-owned, unpinned
   exports and attempts after preserving receipts, provenance, retry state,
   obligations and required audit inputs. Never delete an approved root.

## Changes before registration

Pin the training point O at launch. Require its verified export through
completion, even if the head advances during training. Derive the exact
04 declaration from the completed payload at O. A plan's target list
and an endpoint digest are insufficient. At training completion, on
leaving `prebuild`, `evaluating` or `checking`, in `ready`, `build`, `building`,
`review-check`, `prepare`, `prepare-signing` and `signed`, and on recovery,
compare the full current H with the last checked point (initially O).
Invalidate outdated job results, gate and unfiled preparation before
further effects. Serialize the final head check with signing and filing
at the node. A race returns to this test. First reconcile any possible
filing as specified below.

Use the following table for unfiled work and for a kept result after
its prior filing has conclusively closed. Under the node's admission
lock reconcile the original and any successor intent together. To
replace a preparation before close require proof it was never exposed
and retire it durably, including any provably unsent signature. Recover
an existing signature for the same intent. Never sign that intent twice.
Never replace a possibly sent filing. An unresolved signing reply,
pending filing or registration also bars linked training. Follow
[node refusals](#node-refusals) and [release](#registration-and-release)
for that ID. A missing registration alone proves nothing about exposure.

A rebuild is due on a change of H, resumption of a kept result or
confirmed loss or staleness of a build or check receipt. Take the
first applicable row.

| Evidence | Action |
|---|---|
| Changed network, fork, effective rules, intervening activation or interruption, O off branch (including same-height replacement), changed selected evidence, frozen generation or effective configuration | Retain. Block reuse pending verified compatibility. Apply only the [retirement exceptions](#result-retention). |
| Rebuild due and ancestry or the complete interval is unavailable | Retry the checked read within bounds. Never infer disjointness. |
| Rebuild due and the interval contains a structural landing or a conflict ineligible for ordinary rebase | Retain. Wait for a compatible path. Never translate ordinals or use structural rebase here. |
| Rebuild due and an accepted ordinary edit since O conflicts with an eligible ordinary list | First Rebuild with `rebase=true` on H. File on a fresh pass. Only a verified quality failure on H permits Retrain. |
| Rebuild due and the path is disjoint, including a payment-only advance or H = O | Rebuild the strict payload on H. |

Otherwise continue at the saved phase. For each rebuild request
[checked activity](#checked-activity) after O.height. Require the exact O
on H's branch and inspect **all** accepted positions through H, including
repairs, no-op touches and writes subsequently restored. For ordinary
accesses compare logical owner, stable slot and row binding, dimensions
and half-open spans. Intersection needs positive overlap on every axis.
Test our writes against their writes **and reads**, and our reads against
their writes. This includes Copy sources, LowRankAdd destinations and
all implicit layer or global structural reservations of our edit. Two
reads may coexist. Adjacent spans and shared storage alone are disjoint.
Detect the conflict using the original strict declaration under
[04 region versions](04-edits.md#region-versions), even on a later
recheck. A live declaration, a refused request or a head change alone
cannot trigger permission. On rollback discard detached overlap evidence.
Never carry ordinals across a layout change. Unexplained layout changes
or inconsistent history fail verification.

**Rebuild.** Verify the original `rebase=false` trainer output at O,
its review, inputs and validation evidence. A disjoint path from O keeps
the original bytes and ID, even if a rollback removed a conflict. Skip
only step 1 for that path. A stale receipt on the same H keeps the current
bytes and ID. Recheck eligibility on every rebased build.

1. The sole exception for improvements in either input mode is a verified cross-height
   overlap with unchanged layout, flags and logical bindings. Require
   [standing consent](#standing-authority) and a nonempty list consisting
   only of Replace and/or LowRankAdd. Exclude Copy, Zero, Release, all
   structural steps and every source reservation. With no consent
   retain the result without rebasing. Change **only** the v2 EditPayload
   field `rebase` from false to true. Preserve kind, operation order,
   destinations, values, factors, scales and the entire recipe byte for
   byte, including any `parent_manifest` naming O. No fitting, retagging,
   steering or new sampling. Recompute `H("edit-payload", NBE(EditPayload))`.
   The ID changes even though the length stays fixed.
2. Keep the original immutable. For either path under a verified
   profile stage the [review for the application point](#review-at-a-later-application-point).
   An inert grant still requires its exact approved payload ID.
   Never accept a trainer-supplied true flag. A further advance with
   the overlap still present uses the **same** rebased payload and ID
   with a fresh review for that block.
3. For every rebuild export and inspect H. Derive a fresh declaration
   for prospective anchor H. Match the payload's `rebase` flag. Set
   `layout_version` and every `Use.expected` to H.height. Recheck logical
   accesses, actual footprint, kind and limits. Replace writes absolute bits and
   may erase a newer write. LowRankAdd applies the unchanged factors to
   the live pre-write values. Recompute the full result on H, including
   quantization. Never reuse the zero-parent shortcut on a nonzero H.
   Repeat the applicable validation on the same positions, both
   frozen held-out endpoints, current size terms and prices, verified
   build, unskipped exact check and [every gate](#evaluation-and-filing).
   Bind fresh results to H, payload ID and length, review and jobs.
   Never reuse earlier scores, a growth preview, verdict or gate pass.
4. On a pass proceed to preparation and filing within the
   [current round and approved limits](#order-and-limits).
   For a changed intent require fresh authorization, salt, stamp and
   signature under the installed session. Recheck H before signing and
   sending. Never transfer an old commitment, signature or opening.
   The signed flag also permits later ordinary overlaps across heights
   under 04. The network still checks the live prefix and every same-trial
   and same-block conflict.
5. Apply [result retention](#result-retention) even after a collision.
   Record a failed comparison with its figures. An unsafe or forbidden
   remapping stops reuse on this parent. Never infer a quality failure
   from inability to reapply or evaluate an edit.

**Retrain.** Only after a [quality failure](#result-retention) on
recheck at the live parent, end the old attempt and queue one linked cycle with its
effective method, logical targets, structure request, ordered inputs and
weights, seed, settings, caps and verified assistance. Preserve its
planning evidence. Do not query steering again or copy weights, factors,
jobs, scores or signatures. Give existing openings priority and use the
next free training slot. Reinspect the latest checked parent and validate
the plan anew, including layout, method eligibility, growth price, rights
and budgets. Check activity with this plan as the sole choice, including
the one-block deferral. If the plan no longer fits, finish with the specific
reason and return to normal planning. Otherwise run the full trainer,
produce fresh evidence and pass all gates from the beginning. Count each
actual attempt once. Limit this continuation to one per original plan
across restarts, head changes and filings. The linked trainer starts
strict again. A further quality failure returns to normal planning.
Every other refusal keeps the linked result under the same recovery rules.

## Refusals and recovery

Use exactly one next action per observation. **Retry** repeats the identical
request within its window, using the same signed bytes if any. Where only
a read is safe, retry that read alone. **Re-prepare** creates fresh terms
for an eligible unfiled edit, or a fresh opening for a different verified
draw of the same registration. **Rebuild** and **Retrain** use the two
procedures above. **Retain** journals a trained result as `kept` and
schedules recovery. **Finish** ends an attempt without a trained result,
records acceptance or ends reuse under the exceptions below. Closing a
job, trial or signed ID alone never ends reuse.

### Result retention

For ordinary, bounty and repair work in every filing mode, **keep a
completed trained result on every non-quality refusal**, even before
its first local pass. This includes a verified checkpoint awaiting
export. Pin the original point O and export, plan, inputs, provenance,
validation positions, checkpoint, payloads, recipe, reviews and figures
through restart and pruning. Reserve space before training. At capacity
pause new work. Never evict a kept result to make room.

1. Reconcile jobs, signing intents, sends and all linked IDs first.
   While a filing might still register or land, service only that
   filing for this result. Preserve holds, exposure and deadline alerts.
   A lost reply permits reconciliation, never a speculative replacement.
2. Once definitively unfiled or closed without acceptance, record the
   old disposition and costs. Preserve the handoff for recovery only.
   Invalidate the old jobs, gate and preparation for new effects.
   After [bounded backoff](#order-and-limits), take the next eligible
   turn for this result. Refresh the objective and run
   the [head test and Rebuild](#changes-before-registration) even if
   the head has stopped moving. For an eligible overlap first recheck
   the ordinary `rebase=true` variant on the live parent. A missed
   prediction requires a new forecast. End repair filings for a closed
   episode. After closure or a lost tag consider an untagged improvement
   only under its own full review and gate.
3. On a pass file again in a fresh eligible trial with new terms, salt,
   stamp, authorization, signed ID, fee and pledge cover. Sign the
   checked rebase flag. Link every filing to the same training cycle.
   Never transfer a commitment between trials. If blocked, record what
   must change, keep polling within bounds and resume when it does.
   Independent eligible work may proceed while this result waits.

**Quality failure.** Require a completed, attributable comparison of the
exact candidate on the checked parent, panel and objective. This includes
failing the applicable validation, loss or net gain threshold, a failed
guard or a surviving prohibited effect. For a landing use only
the [matching measured refusals](#registration-and-release) below.
Flat loss can pass the [repair checks](#planning-and-checking-a-repair).
Missing evidence, a skipped check, insufficient targets, a failed bounty
proxy alone and a block demand shortfall never establish quality failure.
If the parent moved before the local comparison was verified, recheck
on the live parent first. A quality failure allows a new plan or, on
a failed live recheck, [one linked retraining](#changes-before-registration).

**Ending reuse.** Apart from acceptance and verified quality failure,
only an explicit operator stop, withdrawn authority for this work or
proof that the live rules can never accept the result permits retirement.
For the last case require one of the following proofs for **every**
permitted encoding of the saved result, including any compact export.

* A mandatory operation or recipe field violates a fixed 04 constraint
  on every parent, such as a forbidden operation sequence or a required
  value outside its wire type. A damaged local copy is insufficient.
* Finality excludes O from the selected ancestry, or fixes a transition
  after O that permanently breaks the required rules or logical binding
  (for example a removed stable slot). A reversible branch change or
  an overlap alone is insufficient.

Record the exact violated rule and evidence. A conflict, current size
limit, missing data, changed configuration, unavailable history, temporary
loss of permission, exhausted allowance or retry count proves neither.
In doubt Retain. Retirement never cancels a duty or erases records
needed for audit, rollback or a possible revival.

### Order and limits

1. Journal intent before dispatch and results before advancing, including
   the full point, cycle, operation, job or signed ID, trial, draw, counters
   and next eligible time. Resume under the same lock. Recover existing
   jobs, preparations, filings and disclosures before issuing any new
   effect. `signed` with a possible send has the protections of `filed`.
   A receipt means the node took the filing. Only checked registration
   establishes inclusion. In `filed`, `registered`, `opened` and `revealed`
   read release status on each poll, including before landing.
2. Resolve a matching checked registration first, even after an error,
   stop, lost response or rollback. A terminal result takes precedence
   over all other evidence. For live duties first enforce the release
   table's stops, then classify any error on the current call before the
   next scheduled action. For unfiled work enforce stop and authority,
   invalidate obsolete job results and apply the head test before retrying.
   Keep conclusive results against their exact binding. A closed window
   or exhausted budget stops that effect. Apply step 5.
3. Use checked height h. Require `start ≤ h+1 ≤ register_by = seal` for
   commitment and `first ≤ h+1 ≤ last` for disclosure. Require the exact
   anchor, trial, burial and delay proof for release. At h=seal stop
   sending commitments, at h=last stop sending openings. Clock estimates
   only schedule work. Check grant, session, funds, budget and stop
   controls as applicable immediately before every effect.
4. In one round allow `commit_attempts` (positive, default 3)
   preparation calls and separately that many rebuilds. The first round
   begins at training completion. Count construction of a rebased variant
   as a rebuild. Share these limits across phases, heads and payload IDs.
   Journal IDs and counters before dispatch. Allow at most one ordinary
   rebase variant and one [compact pass](#compact-export-after-a-size-refusal)
   per trained result across all rounds.
   Bound identical retries to `commit_attempts` calls including the first per
   operation and binding. For pending proof or contention before opening
   signature, apply that limit per eligible height and draw. A possibly
   sent signed record permits **at most one** identical resend in total.
   Count before dispatch. No reset on restart, phase changes, cursor
   restart or revisiting a block. For retry number i starting at one,
   wait `min(3600, poll_seconds × 2^(i−1))` seconds, using a timer that
   never blocks release polling. Recheck deadlines on wake. Prioritize a
   newly eligible opening immediately.
5. Bound jobs by the original work and evaluation budgets. In each
   round allow `max_ready_seconds` (default 7200) of unfiled time from
   first readiness, including a busy turn. Pause this clock during live
   filing and reconciliation. At a missed window or exhaustion of retries,
   preparations, rebuilds, readiness time or resources, stop the affected
   calls and Retain. Never extend a window or budget. For a live or
   uncertain filing alert once if blocked and continue observation.
6. On Retain persist the reason, number n of deferrals for this result
   starting at one and next eligible time. Wait
   `min(3600, poll_seconds × 2^(n−1))` seconds. Count a refusal once,
   even across restart. A head change cannot shorten the wait. After
   the wait, reconcile and check live authority and resources. Start
   a fresh bounded round for the **same result** only when no previous
   filing can register or land. If a necessary condition is still
   missing, count the failed recheck once and back off again without
   issuing the blocked effect. Only the round's call limits and readiness
   clock renew. Preserve cumulative usage, reservations, per-signature resend
   limits, compact, rebase and linked training counts. A depleted grant
   waits for its approved renewal. No optimizer step or new plan.
7. Ordinary status polling is independent of the effect retry counts
   and never waits on a kept result. After repeated read failures
   back off to at most 60 seconds between duty checks.
   `verdict_grace_blocks` (default 6) past the relevant close escalates
   an unresolved result once. It supplies no evidence of omission.

### Local results

Apply [result retention](#result-retention) from training completion.
If a failed attempt produced no completed result to retain, record the
limiting reason and discard only incomplete output. Use the applicable
objective's thresholds throughout the table.

| First applicable result | Action |
|---|---|
| Explicit operator stop or withdrawn authority | Stop new work in scope. Record `interrupted` or `refused`. Preserve existing duties. |
| Interrupted evaluation with complete verified attempt and remaining budget | Retry evaluation under the saved binding if still current. |
| Other interruption, pause or lowered cap | Retain completed work. Resume within the live limits. |
| Busy service with work suspended, temporary inspection or lock failure | Retry the readiness check only. Keep the same work limits. |
| A cited teacher run is still pending or active before build | Keep the trained result. Poll run status without dispatching a build or spending retries. Once all cited runs finish, recheck the original bindings and resume one build under the usual head and reconciliation rules. Never retrain for this wait. |
| Author turn still occupied at the ready limit | Retain. Report the occupied turn and back off. |
| Confirmed payload size refusal | Retain and follow [compact export](#compact-export-after-a-size-refusal). |
| Invalid plan after fallback, ineligible method, failed provenance or other trainer exit 2 | Record `refused`. Retain pending verified eligibility. |
| No feasible fit within limits, short training time, overrun or exit 3 | Record `out-of-budget`. Retain and report the binding cap. |
| Verified no gain (exit 4), failed validation for the selected objective or verified unpaid growth charge | Record `no-gain`. Apply the quality rule and scale growth only on actual charge evidence. |
| Other nonzero exit, missing payload, provisioning or local I/O failure, invalid trainer output | Record `failed`. Retain. Never use partial evidence. |
| Build or check job queued, running or paused | Retry `jobs status --job-id JOB` only. |
| Job cancelled or failed without a recognized code, unknown job state or missing, inconsistent or malformed artifact | Record `failed`. Retain and reconcile before another job. |
| Skipped or invalid exact check, incomplete or nonfinite fields or insufficient targets | Retain. Report the missing check or evidence. Never count a failed comparison. |
| Completed comparison misses an applicable gain, uncertainty, safety or loss margin | Record `gate-failed` and the figures. Apply the quality rule. |
| Any other local failure | Record `failed`. Retain and identify the failing stage. |

Both `work build --agent AGENT` and `work check-local --source head
--payload REF` return `job_id`. Require `state=complete`, matching
`job_id`, `at` and `result`, and null `error`. Read the descriptor and
body via `jobs read --id ID --offset OFFSET --length LENGTH`, checking
kind, point, digest and length against the job and receipt. Require a
matching Verdict with `valid=true`. `skipped` belongs to the evaluator.
An invalid Verdict's free text alone proves neither a stale parent nor
a measured growth charge. A verified pass continues to readiness.

### Node refusals

Use the first matching row after reconciliation, also for `Progress.error`
on a failed job. Do not parse messages or hints. A lost or malformed
reply to any effect leaves that effect uncertain until reconciled. Keep
the result throughout. When a retry cannot proceed, apply
[Order and limits](#order-and-limits) without abandoning the result.

| Code and context | Action |
|---|---|
| `filing-in-progress`, or confirmation the requested filing is held, queued, disclosed or acknowledged | Retry status only. Adopt the matching record. |
| `filing-unconfirmed`, `timeout`, `no-reply` or lost transport after possible dispatch | Retry reconciliation only until the identical-send conditions below hold. |
| `not-found` on release status while registration can still occur | Retry status. Absence from the success index proves neither a free turn nor an unsent record. |
| Registration uncertain at h ≥ seal because the selected history or signing and delivery record is incomplete | Retry reconciliation only. Keep the duty, even past the grace period. |
| Checked `not-found` on release status at h ≥ seal with complete selected history proving no registration and no unresolved effect | Record `not-registered` with `missed-window` for that ID. Retain, back off, rebuild and recheck at the current head, then file on a fresh pass in a new trial. |
| `not-found` identifying a missing verified build at check or preparation, or a confirmed stale job or receipt (`stale-reference`) | Rebuild after the head test. |
| Lost unsigned preparation, confirmed stamp exhaustion or `busy`, `missing-data` or `unavailable` at preparation proven to precede signing, with the same current build and pass | Re-prepare with fresh salt and stamp once the turn is free. |
| `wrong-branch`, `stale-reference` or `stale-cursor` on a moving selection | Retry from a fresh checked read, restarting pagination. Apply the head or release test before any effect. |
| `busy`, `missing-data` or `unavailable` (including proof pending), or `not-found` for a verified future trial | Retry within bounds. On a busy author turn reconcile first. |
| `conflict` or `already-running` on sync only (legacy responses) | Retry the head read while sync progresses. |
| `too-large` | Retain. Identify the limiting field. Follow [compact export](#compact-export-after-a-size-refusal) only for a confirmed eligible payload. |
| `unauthenticated`, `permission-denied`, `human-action-required`, `insufficient-funds`, `limit-exceeded` including capacity, or `expired` | Retain. Identify the blocked permission, funding, limit or expiry where known. Wait for a relevant change or approved reset. |
| `invalid-argument`, `unverified`, `unsupported`, `cancelled`, `internal`, other `not-found`, wrong domain, inconsistent references, `error` or any unmatched code, context or shape | Retain. Block the effect and report the failed check or unknown response. A code alone never proves permanent invalidity. |

If optional results are unavailable leave their fields unknown. A transport
retry of a job launch requires proof of non-admission. Otherwise recover
its job ID or wait. A failed job is terminal for that job ID. A retry of
its input needs a new job under the original grant and retry count.
Preparation with `--sign` is never an idempotent read.
Verify `at`, `deadline`, `register_by`, `author`, `payer`, `payload`,
`payload_bytes`, `fee`, `rebase`, `prepared`, `commit` and `authority`
against the saved intent. Persist the response before the first send.
Match `CommitReceipt.id` and `register_by` before advancing to `filed`.
Treat the receipt's burn fields as projections.

**Required node support.** Bind signing to a durable private intent
per principal, grant, author, trial and payload, and opening to signed
commitment and draw. Recover the existing result or fail closed across
crashes, including a lost preparation response. Under the admission lock
distinguish unsigned, signed but provably unsent, pending, timed out,
carried (including skipped), registered and disclosed. Use the dedicated
`work/commit-prepare` recovery lookup (`recover=true`, no signing) for
a lost preparation reply. Verify the recovered intent and signed ID.
Without that proof block replacement and preserve the original duty.

At close check the entire registration window on one selected branch,
including skipped records. Reconcile the node's queue, sends and holds.
Under the admission lock stop any expired queued send and confirm it
cannot dispatch. Resolve conflicting or incomplete evidence before reuse.
Neither `not-found` alone, absence from the live set nor elapsed grace
proves non-registration. Archive a definitively unregistered ID and its
handoff without replay. Preserve exposure and rollback monitoring. A
later trial has a distinct intent even for identical payload bytes.
Under the same lock verify retirement of an unexposed preparation or
closure of the prior filing before allowing that intent.
Treat undifferentiated `limit-exceeded` as a limit. Never guess from
`busy`, `permission-denied`, a missing file or silence.

For `work commit` resend only the saved reference, authority, prepared
binding and budget for the same signed bytes after confirmed non-delivery
or node-authorized timeout with checked absence from every carrying
block, no pending send and no earlier inclusion. Require a current gate.
After possible exposure never replace a potentially live commitment. If H advances,
only a disjoint rebuild and full new pass may authorize a remaining
identical resend. Keep the signed anchor and declaration and check them
against the intervening history too. On conflict, changed rules or lost
ancestry stop sending and track the ID through disposition. A node-held
filing can still register.
For `work reveal --commit ID` retry only before recorded disclosure,
with the identical budget, key and draw and the stored opening if signed.
If these facts cannot be established, monitor only. No replacement key,
second signature for the same binding or automatic restaging.

### Registration and release

Match the signed ID, point, author, trial and positive registration
height in its window. Require `registration.occupied` exactly for
`registration.attempt=live`. Only `landed`, `forfeited` and `cancelled`
are terminal, with the same phase and attempt. For a live registration
use the following table. Track all disclosures by (signed ID, draw).
`latest.id`, `latest.draw`, `latest.input` and `latest.current_input`
describe only the last one. Check the protected history on a returning
branch. A matching disclosure or pending send replaces any proposed
opening request for that draw with Retry status only.

Before any new opening check the original terms, release allowance
and disclosure risk on this branch. For repair recheck the episode,
prediction and roster. For a tag recheck openness, capacity and cost.
On a proven disqualification stop sending on this branch and observe
the filing to resolution. A competing registration alone decides
nothing. Never change the signed objective or treat a duty as resolved
because a different filing now looks preferable.

| Live phase | Action |
|---|---|
| `waiting-for-burial` | Retry status until eligible. No early disclosure. |
| `release-window`, `landing-parent` | Retry the opening request in window if due and undisclosed. The latter is the last opportunity. |
| `draw-changed` | Re-prepare only the opening after fresh checked input, burial, delay, View, distinct draw and live authority. Recover any previously handled draw without signing. |
| `opening-missing` | Stop automatic disclosure and alert for review. The node recorded disclosure but lacks staged material. The turn is still occupied. |
| `blocked` | Stop sending on this parent. Observe settlement. The phase alone cannot identify a collision. |
| `awaiting-parent` for a repair | Check the signed prediction, live episode, burial and delay. Open in window on a still eligible forecast and recheck the actual parent at b−1. |
| `parent-result` for a repair | Record the mismatch. Stop sending on this branch and monitor the original deadline. |
| Unexpected prediction or `stale-signals` | Stop automatic release and flag inconsistent terms. |
| Unknown phase, mismatched registration, inconsistent fields or live beyond last | Suspend effects and flag unverified status. Preserve the duty. |

If h reaches last before a confirmed opening, stop sending, keep the
result and monitor that registration. Record the local window miss or
uncertainty. Never synthesize a network verdict from elapsed time, an
error, a relay receipt, disclosure or private comparison. For terminal
status use the first matching row. Record `missed` for a cancellation
or forfeiture. This closes only the old filing.

| Checked result | Action |
|---|---|
| `landed` with an accepted position at last | Finish `landed`, verdict `accepted`, even if a private comparison failed. Verify the specific opening separately under 13. |
| `cancelled` | Record verdict `cancelled`. Retain and check compatibility after the transition. |
| `forfeited` with confirmed missing material, a known unsent opening at close or a permanent release refusal | Retain. Report the local obstacle without assigning a producer motive. |
| `forfeited` with a verified 04 collision or structural staleness | Retain. On an eligible overlap recheck the ordinary rebase first. Sign only on a pass. |
| `forfeited` with a matching measured refusal | Apply the measured reason and action below. |
| `forfeited` with independently verified capacity failure | Retain and report the exhausted resource. |
| Other `forfeited`, including possible capacity loss, absent or inconclusive evidence, or a passing private measurement | Retain. State that the edit was omitted and the cause is unknown. |

Use verdict `forfeited` for every forfeiture. For the collision row
check the original registered declaration against the complete accepted
history from start through last−1 under 04, honoring its signed flag.
Permitted earlier ordinary overlaps do not prove a collision. Check
pairwise conflicts with actual winners at last regardless of that flag.
Include repairs. A conflicting winner
precludes selection together. It does not prove which candidate a
producer tried first. Require checked evidence before attributing
capacity or conflict. No current release phase or measurement identifies
capacity as the cause. Never count another registration as a winner.
Never reuse the commitment. A new filing of a retained result follows
[result retention](#result-retention).

Only use `measured` for the same ID, checked comparison parent and draw.
Keep this principal's result separate from the public verdict. With
`accepted=false` report the first applicable `refusal` as follows.
With `accepted=true` require null refusal. Retain on an unknown,
incomplete, inapplicable or contradictory measurement.

| Refusal | Plain reason | Result |
|---|---|---|
| `guard` | A regression check failed. | Quality failure |
| `negative-gain` | Measured quality fell. | Quality failure |
| `no-gain` | Flat quality lacked a qualifying size reduction. | Quality failure |
| `unpaid-growth` | The gain did not cover the added size. | Quality failure |
| `below-required-gain` | Net gain missed the per-edit threshold. | Quality failure |
| `below-demand` | Total block gain fell short. | Retain and recheck for a new trial |

The node emits `unpaid-growth` where 13 calls the same failure
`growth-charge`. Preserve the source label and classify either once.
Only `guard` and `negative-gain` apply to standalone repair. An ordinary
threshold refusal on that route needs investigation and cannot
authorize retraining.
Apply the growth adjustment once per actual charge refusal. A rebuild
or a repeated observation of the same result cannot adjust it again.
Do not use `gain_pass` alone. Separate `gain` (D), `credited_gain` (G)
and `accepted_gain` (block sum) from the edit's `public.gain`.

### Costs, rollback and reporting

A skipped or unregistered entry incurs no registration burn or pledge.
At successful registration use `registration.burn` once. The top-level
`fee` is separate and reveal adds no registration fee. No refund on
conflict, silence, omission, forfeiture or cancellation. Work-only still
uses the turn and locks the founding pledge. Keep the turn through last
unless interrupted. The pledge is due back at last+1 on nonacceptance,
even on early cancellation. Landing moves return to last+2017 subject
to seizure under 16. Show scheduled returns separately from spendable
funds. Each fresh registration needs independent cover and allowance.

Recheck unfinalized observations on branch changes. Undo detached
registration, burn, pledge, verdict, award and planning evidence in the
local view. Retain exposure, signatures, counters and protected duties.
Restore the selected branch's state, deadlines and matching disclosures
by ID, including any revived registration. Reconcile before continuing
a linked cycle. Never move a signature to another anchor or infer that
a lost disclosure became secret again.

Publish one bounded `contributor/history.jsonl` row per cycle. At handoff
show the finished local comparison and next step. Update that row as
filings resolve or roll back. Preserve the local result and each filing's
disposition, registration, charge and return by signed ID in the journal.
Count neither retries nor corrections as additional attempts. Use
`submitted` for checked registration, `outcome` for the cycle and
`verdict` for the filing's disposition (null while unresolved). Use
`stale-base` for an unusable unfiled parent and `not-registered` only
for a definitively unregistered filing. Its `missed-window` is a local
disposition. Keep unknown amounts null. A `kept` journal entry
schedules recovery and never substitutes for a verdict.

On each finished attempt and filing store one plain reason in `why`
and **one plain next step in the adjacent `next` field**. Expose both
unchanged in `work training-history` and the dashboard. Preserve existing
`why` values byte for byte, including `the gain does not pay for the added size`
on the local growth refusal used by the planner. Never append instructions
to the reason. Older rows without `next` read as null. Select the step
from the actual recovery action, since one outcome can require different
steps. Examples follow.

| Observation | `why` | `next` |
|---|---|---|
| Unresolved delivery | Registration is unconfirmed. | Check the signed ID again. |
| `not-registered`, verified window miss | The registration window closed without the filing. | Recheck this edit for a new trial after the wait. |
| `stale-base`, rebuild limit reached | The checked point kept changing. | Rebuild this edit at the current head after the wait. |
| `missed`, eligible overlap | An accepted edit wrote the same rows. | Check the ordinary rebase on the live parent. |
| `missed`, `below-demand` | Total block gain fell short. | Recheck this edit for a new trial. |
| Size still blocked | The payload exceeds the current limit. | Check capacity again after the wait. |
| `gate-failed`, verified loss failure on recheck with a linked run available | The loss drop missed the required margin. | Retry training once on the current parent. |

Keep the stable reason code, action, linked cycle, counters and next
eligible time in the journal. Show current waits, pending duties, next
check and blocked deadlines in `contributor/status.json` and
`work training-status` even while another cycle trains. Report a
persistent blocker once per change. Keep other gate figures private.
Use bounded fixed text, never raw errors, prompts, signing material
or private paths.

### Objective status

Use the same fixed text in the CLI and dashboard. Show effective
switches, current objective, checked point, active duty, next deadline,
remaining authority, reason and next action. Use null for unknowns.
Report disabled, waiting for evidence, blocked by limits and waiting
for authority separately. Example messages follow.

| Work | What to show |
|---|---|
| Repair | “Behavior open since block {height}. Checking {count} outstanding tests.” Show the affected and predicted manifests, fault class, test and row counts, coverage gap, D, guard results and sole landing. “Another edit cleared the behavior. Keeping the checked result.” Show any clearing order, queue, installments and seizure separately from ordinary pay. |
| Bounty | “Training for bounty {id}. Last landing at block {height}.” Show approved source scope, proxy and minimum, remaining tags and reveal deadline. “Tag accepted. Waiting for the test.” Then show measured gain or no reveal, settlement and actual credit. |
| Reporting | “Checking landed edits”, “Report ready for terminal review”, “Reporter funding required”, “Reservation confirmed. Open by block {height}”, “Another report won. Watching for the refund.” Show the permanent publication warning, principal, fees, outcome, refund or loss and finder credits. |

Keep `work/training-status` and `work/training-history` keyed to the
training journal. Link each filing's disposition and costs to its
cycle. Keep a separate private report journal and publish a redacted
`contributor/reports.jsonl` projection through `work/training-reports`
for **each** candidate reaching review or signing. Use one stable
opaque local ID through both signatures, races, retries, expiry and
reversals. Match externally reported inclusions to checked receipts.
Surface scan gaps, unverified states and an unavailable sender.
History and dashboard are observational. No path, raw trigger, seed,
prompt, histories, proof, salt, signature, key or private opening
reference belongs in summaries, telemetry or errors.
