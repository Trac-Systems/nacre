# 12 Node kinds, storage, sync and exports

Status: v8 (conditional exam profile inactive)

## 1. What a node verifies

| Kind | Data and service | Validation and trust |
|---|---|---|
| Light | Headers, selected account and receipt proofs, no history service | Checks domains, links and paths. May check puzzles and work sums with full context. Trusts an independently authenticated branch or checkpoint for settlement and any skipped work. |
| Sampler | Headers and bounded private 11 samples, optional local models | Verifies work and sampled paths. Follows an explicitly trusted validated tip for settlement and availability. Cannot certify the rest of the block. |
| Full | Headers, live ledger, one current canonical model, retained inputs, optional int8 cache, recent data service | Validates every transition after its sync boundary, recomputes 05 statistics from all rows and checks both endpoints under 06. |
| Serving | Full plus pinned serving derivatives | Same validation as full, plus 14 signed service. |
| Archive | Full history, all replay inputs, optional snapshots, replay to any height | Full replay from genesis. A promoted node must first acquire and verify missing history. |

Use `nacre node start --kind light|sampler|full|serving|archive`. Full, serving and
archive default to `--check sample`. With no rows require zero bond
and absent score_auth. With rows verify the 06 mode, exact collateral and, only at
positive bond, MiningProof and grant in both states.
On positive locks choose q via 06 (at most four by default).
Sample 30 short, two long, 16 graded and one generation within each,
including 05 histories. At zero lock with rows enforce the one-unit
fallback in 06 and re-score every item on both sides. Check regular
edits and scored migrations including losses in sync, live validation
and branch replay after the trust boundary. Count qualifying regular
observations identically under either mode. Migrations never count. Raise the fraction locally or use `--check all` for every
item. A complete audit uses all. The independent quarter audits in 15
are additional sampled checks with their own coverage assumptions.
Always check roots, row domains, shared endpoints,
arithmetic, guards, edits, transactions, auxiliary jobs and disputes.
Reject and relay 06 mismatches. Producers reproduce every row before mining.
Light nodes perform neither scoring check. Without RandomX verification
they also trust a named validator or authenticated checkpoint for the
claimed work and selected branch. A checkpoint covers only its ancestors
and itself. Identify the trust source for any later tip. Do not treat
headers reported by an arbitrary peer as checked.

Full, serving and archive nodes check every 06 puzzle on replay after
the sync boundary, regardless of score mode. Either the 256 MiB cache
or the full dataset (about 2 GiB) gives the same result. A nonce worker
normally builds the dataset. A light client can run the same cache
verifier without accepting responsibility for settlement. On one chain
from genesis to h budget h VM calls and ceil(h/2048) cache builds with
reuse, plus competing headers, siblings and optional dataset builds.

Show kind, check mode, sync method, Net, genesis, trusted checkpoint and
work, skipped checks, verified-through height and ID, selected tip, local
finality and lag. Separate claimed from verified work. Show block height
and improvement count. Derive cumulative gain by summing the selected branch
header gains for analysis only. A puzzle, path, depth or peer count cannot establish admission,
availability, historical scoring or settlement.

The local light follower uses check mode `none`. Refuse an explicit
`check`. Read `genesis.nbe` and its bound `parameters.nbe` under the
approved data root. For an independently authenticated tip use private
`light/trust.json` (directory 0700, files 0600) with version 1, source
label, lowercase hex genesis ID and the exact 13 `at`. The local pin
supplies the authority. A source label alone conveys none.

The local feed supports only the original profile. Publish canonical
Ancestry 6 pages atomically in `light/<height>.nbe`. Use the first
height as 20 decimal digits, begin at 1 and continue immediately
after each page. Read one page at startup and one per second.
Check framing, domain, IDs, heights, links
and genesis rules, parameter, pool and guard commitments. Accept only
fork 0 under those rules. For feeds supporting later profiles select
the wrapper by the last header as in §4.1. Use Ancestry 7 for active
rules and 8 for founding safety. Check each header under its origin
rules. Never accept Ancestry 6 for a founding chain.

Retry a replaced page. Rebuild from genesis on restart.
Keep selection at genesis until the linked prefix reaches
the pin. Select only through the pin and sum claimed work there. Report
later linked headers separately. Verified work is unknown, verification
and finality remain at genesis and skipped checks include puzzles and
retargets. A changed, withdrawn or unreadable policy resets selection
to genesis at the next poll and stops following until restart.

On a validating node read `NACRE_SCORE_BACKEND` at open. Both `auto`
(default) and `cpu` select the CPU everywhere. Only explicit `metal`
or `cuda` selects a device. For an unknown name or a missing or
unusable device fall back to CPU and report the reason. Use the same
selection for production, training previews and ordinary score checks.
For active policy 1 trial checks score row by row on CPU only. Refuse
an explicit device choice as unsupported at enqueue and in the scorer.

Bind a device worker to the immutable endpoint and compare its fixed
benchmark sample with the CPU reference before use. Check every device
projection and saturation count against the reference. Only the CPU
reference enters a score. On disagreement disable device scoring for
all scorers on the node until reopen, including jobs with an explicit
backend. Metal uses CPU alone below 2^20 rows × columns × inputs.
Otherwise compute the reference once between device submission and
wait, or after an early device failure. Propagate a reference failure.
CUDA has no size cutoff.
An explicit Metal benchmark under 03 uses the strict projector for
every nonempty projection regardless of size. A submission failure
leaves throughput unmeasured.

For a block or edit audit replay the approved archive independently in
disposable storage. Use the saved selection or stronger checks for a
block. Require the signed edit's actual application on the pinned
history for an edit verdict. A model hash check verifies the canonical
manifest and fields in the checked store. Return the point and verdict
without private indices, payloads or proof bytes.

### Bounded ordinary sampling

A sampler is a light node with mandatory puzzle and path checks.
Use authenticated header history, a user-selected independent source
of checked tips and availability, and local secret random draws after
fixing the candidate. A proposed deployment requires matching checked
block IDs from three separately operated validating archives over
independently authenticated connections. Configure their identities
locally, never by unsolicited peer count. On disagreement, missing
responses or randomness failure stay pending. No new consensus
signatures or committee. Agreement assumes at least one honest,
reachable, fully informed source and timely independent score audits.
It can be censored by any required source. Report that trust explicitly.

For that deployment query 13 archive/check independently on each
configured operator. Use its private local socket with authenticated
OS identity and read handle, or a separately authenticated and
encrypted operator channel with pinned service identity to that local
read operation. Never expose a daemon listener or share bootstrap
credentials. Provision identities and check-mode requirements out of
band. Require distinct operators. Bind each fresh random 32-byte
challenge to one request, candidate (genesis, split, Net, height, ID)
and channel. Require a live matching response from every source,
checked from genesis through that exact selected ancestor, archive
custody and availability true, and mode sample under 06 or all as
configured. All must meet at least the configured minimum. A sampled
validator has checked the whole transition with sampled scores.
Require all for complete score replay. A trusted snapshot boundary
above genesis cannot qualify in this deployment.

Report each identity, boundary, mode, checked point, availability and
failure through 13. Requery on a changed tip or connection. Retire
the old claim on reorg, contradiction or lost custody. Timeout,
replay, disagreement, fetching, unverified history, missing data or
insufficient mode means pending. Hello, Page, an inventory, work or
a valid proof path supplies no such assertion. These are local trust
decisions with no fork weight.

Keep the candidate, operators and minimum modes in one versioned
private profile under the approved root. Reject repeated identities,
endpoints or read handles. Identify a Unix socket by its inode and a
Windows endpoint by the rendezvous file, nonce and server process.
Use separate connections. Discard the entire outstanding batch on any
change to the profile, endpoint or handle. Repeat availability checks
periodically. Keep all three results, replacing stale claims on failure.
Agreement alone leaves local verification and finality at genesis.

* Check linkage, Net, work including key history and the authenticated
  rules. At each header independently sample 16 distinct package part
  indices uniformly without replacement, or all if fewer. Request 11
  PartProof for each. Check lengths, positions and roots. With rows
  require a multiple of 1544 and independently choose **one** uniform
  comparison offset for 11 ComparisonProof. Check every path, shared
  context, kind sequence, counts and score ranges. Recompute the sampled
  pair's 05 statistics from its columns. This does not establish
  its membership in a correct trial, the block sum or the payment.
* If the exact draw, rules and both authenticated models are already
  verified locally and the 03 reservation fits CheckBudget, privately
  replay the 06 stratum sample within that comparison on both sides.
  At zero bond require the entire pair for any local score verdict.
  Choose item indices only after obtaining all rows. Include local
  proof checks in the allowance, never fetch a model on this budget.
  Otherwise report scores unchecked and rely on the named validators
  for that work. Relay authenticated evidence for independent replay.
  Never count a mere path check as scoring coverage or a sampler as
  a full validator. Full validation always checks any admitted proof
  before pinning and requires complete historical inputs.
* For one attempt allow at most 16×1050680 + 4194304 = 21005184
  response bytes for sample objects and one header up to HeaderBytes.
  Use at most 64 siblings per path, one 1544-row calculation and
  CheckBudget local score units. No scan of the body, weight delta,
  ledger events, sibling, upgrade closure or delay. Bound control,
  retries, additional forks and any proof queue separately by local
  quotas. If exhausted, wait. Keep a rolling journal of sample results,
  origins, skipped checks and reversible headers. Never silently change
  a validating node's role, report sampler work as validated chainwork,
  build on a sample alone or claim historical settlement from a puzzle.

This policy bounds ordinary work **per candidate**, including when
a model exceeds local storage. Private unpredictable requests can
detect fixed withholding. A peer can serve only requested parts.
A missing answer proves neither invalidity nor global unavailability.
The replication assumption below is essential. No amount of header
sampling establishes that every edit was applied correctly.

**Policy 2 validation and bounded sampling.** Full validators check
all 1552 rows per comparison, reconstruct all eight guards locally,
verify both histories, shared endpoints, statistics and vetoes and
apply 06 mandatory and private causal checks. Check both endpoints
at 1546 and 1547 on every backed pair, and add one of the other six
to each selected pair's original strata. Reserve mandatory and
auxiliary work first. Replay standalone repairs in full even with a
bond. Execute every coverage page, uncovered tail and required
historical job in full. Keep private choices across restart under 06.

For the partial role retain the part draws, one comparison and
4194304 comparison bytes **in total**. Require item_count divisible
by 1552. With authenticated context and sufficient local work use a
uniform comparison offset. Bound all 11 kind 72 pages together by
`147×ceil(1552/31)+84672+1552×(53+32×ceil_log2(item_count))`.
Start at 1552×offset and resume at first absolute index plus count.
Check every consecutive path and row, reconstruct the jobs and
histories and recompute that pair's statistics. Require independent
authenticated inputs and sufficient CheckBudget for causal checks.
If the comparison cannot be checked within the allowance, request
one privately uniform absolute leaf by the single-row key. Verify
membership and framing only. Report unchecked statistics, scoring
and other skipped work and reliance on the named validated tips.
No retry on a different index and no validation credit for paths.

### Policy 1 validation and bounded sampling

For policy 1 a full validator streams all R rows of every comparison
from the complete authenticated package. Regenerate each problem
and its exact checks by seed and coordinates. Check every history
by the 05 checker and every statistic, including each new stratum.
For private forward checks add 06's independent sample in each
(family, e) to the old samples. Check every ID on both endpoints
of each chosen job. Retain full checks at zero, producer replay and
the complete audit option. Check all auxiliary jobs. Recover the
actual sibling row for each compact filing. The 320B first panel
already exceeds ordinary CheckBudget for one backed pair under 06.

Price comparisons before drawing. Charge each endpoint's packed load
even for adjacent pairs. Keep the SamplePairs largest prices. Choose
the largest q whose q highest prices plus every auxiliary job fit
CheckBudget. If none fits and rows exist, reserve at least the highest
price plus all auxiliary work for q=1 or wait. Require the reservation
again on reuse. The local policy 0 path waits when the ordinary
allowance is insufficient. At zero bond reserve full production plus
auxiliary work or wait. An explicit all-item audit bypasses sample pricing.

Hold the package, endpoints, output indices and scratch for the largest
draw before taking entropy. Use sparse partial Fisher–Yates on implicit
ranges, rejecting u64 words below 2^64 mod bound. Draw comparisons
uniformly over the full population, then the four stored strata and
nonempty bands in position order for each selected pair. Use the 06
quota max(1,ceil(z/32)) for each nonempty stratum of size z. Store
ordered choices. The flat index is R × (comparison + m − 1) + position
with migration comparison 0. See §2 for restart and failure.

For enrollment price the frozen schedule at anchor A with k(A).
At landing use P and the componentwise minimum of k(A) and k(P).
Keep each group's anchored registration limit even if zero landing
slots later prevent inclusion through expiry. Before initializing a
growing layout check two scheduled panels, one position and the higher
service charge on the result. Check one-unit recovery there with two
stored panels and both lengths of the shortest editable rank-one
field. Keep live work floors at the stored panel price. A keyless
Reveal, 56-byte Accepted suffix and rows may exactly fill 1 MiB.
BodyBase covers Improvement framing, delay and list counts. Enforce
the enclosing limits separately.

For the partial sampler replace the fixed comparison and keep
the part draws, trust, single header, CheckBudget and 4194304
comparison bytes **in total**. With rows,
before any comparison request use the locally authenticated Plan
and context if available. Require a multiple of R and use a uniform
comparison offset when the entire comparison fits. A sufficient
preflight bound for all §6.2 pages under 11 is

```text
147 ceil(R/31) + rows_bytes + R (34 + 19 + 32 ceil_log2(item_count))
```

Use ceil_log2(1)=0. For one comparison with all 32 enabled
at r=1 the bound is 1607212 bytes. Use this bound for deciding
the route. Require the registry, Plan and context locally.
For this partial role include generation and checking of all claimed
answer histories on both sides at 03's construction and checker
prices within CheckBudget before attempting a full comparison.
Obtain consecutive pages beginning at R×offset. Check every path
and context, assemble
exactly R rows, then recompute that pair's statistics. Only do
private forward checks with authenticated local inputs and sufficient
budget as above. At zero require complete replay for a score verdict.

If Plan or comparison cannot be checked within the allowance, draw
one uniform flat index in [0,item_count) privately and use the 11
single-row request at 72. Check the exact requested path, count and
root with the supplied exam-result preimage. Check row framing by
kind. Treat the supplied context, offset and first as unverified
where not independently known. Report **membership only, score and
statistics unchecked** and explicit reliance on the configured
validating archives. Never infer correct scoring or availability
from a page. No retry on another index to hide a failure. Missing
requested data or archive disagreement stays pending.

## 2. Storage and rollback

Use a private 0700 data directory. Keep headers, bodies, witnesses, receipts,
work sums, success heights and fork index in chain/, 08 tree, 06 State,
10 state and derived indexes in state/, verified fp32 fields by digest and
manifests in model/chunks/, disposable 03 data in model/int8/, 04 EditPayload
including recipes in payloads/, rule catalogs, tables, base Pools, suites,
05 posts and Views in exam/, user derivatives in exports/ and separate 09 and 11
keys in keys/. Use bounded durable staging and a write-ahead journal or copy-on-write.
Never read an export as canonical consensus state.

For policy 2 journal prior roots and reversible deltas per restorable
state. Restore pledges, reservations, due events, lots, orders
including cancellations and funding, roles, wallet and reverse
indices, associations, test ordinals, coverage, open episodes,
eligibility, historical price maxima, service anchors and data pins
together with the ledger, model and trial history. Return to the
common checked ancestor before replay. Revalidate each new block and
publish all derived indices atomically. Equal weights never preserve
orphan coverage. Reset stale work and approvals, preserve signed tab
obligations and require original dates, ancestry, domain and live
reservation for a displaced opening. Replay grants no local authority.

Lease the approved root exclusively for writing. After admission take
the `chain/writer` lease. Capture the committed inventory under a
shared commit lock and publish under its exclusive lock. Store the
identity as magic, first sealed slot (u64) and content including split
history. From that slot bind each record to its slot and frame with a
32-byte seal. Verify the entire earlier prefix under its original
framing. Require prior slot evidence for ambiguous unsealed records.
A checked block record (kind 6) carries a registration count (u64)
and digest between header and body. Recheck the side records against
the summary, header and actual enrollment. The digest confers no
enrollment rights. Keep older block forms without summaries readable.

Prepare link checks, history growth and allocations before committing.
Sync the staged record, publish at its vacant numbered name and sync
the directory. Commit the inventory row before publishing the new
committed end. That end determines the prefix. Remove uncommitted
suffixes on writer open. Reuse a pending record only on an exact
fingerprint match at the next slot. A retry of a committed append
must advance the cursor without duplicating it. Readers wait at a
recovery fence or held lock. Preflight for the next writer sizes the
synced prefix at the committed end even with a fence. The writer
resolves the fence at open without new allocation. A missing committed
record still gives `Pending`. For a gap, short record, bad seal,
fingerprint, decoding or summary, identify the first missing slot
and retain only the intact prefix. Report missing data. Preserve
other I/O failures, including failed syncs and denied reads. Keep
earlier points readable when a suffix is excluded. Requests for the
excluded suffix give `wrong-branch`.

On Unix install a fresh root in one rename. Open the directory before
renaming a record and hold at most one extra file alongside the record
during commit. Explicitly unlock writer and mining publication locks
before close. On Windows pin the private chain directory, build in
place and bind redo publications to file identities. Under the existing
writer lease check genesis and finish interrupted identity, inventory,
record and catalog publications before startup measurement. Recover
plans before reuse. Publish the verified index plus new row by redo
replacement, then the end. Remove abandoned stages and repair slots
only by checked identity. A reader leaves outstanding publications to
the writer, including a pending catalog length. For a sample or plan
that differs from its redo copy, apply the damaged-plan rule below if
undecodable and otherwise wait for verified bytes.

A byte copy of a Windows archive changes those identities. Refuse it
for inspection (`WouldBlock`, pending publication or replaced target)
and writing. Restart in the same directory, repair one numbered slot
from an exact trusted copy with `restore_journal_copy` or import a §4.2 snapshot and lookback
into a fresh directory. A writer may finish a pending publication in
place, never adopt an unrelated replacement. Unix permits reopening a
copy of a closed archive.

Pin the transport's store directory by device and inode on Unix, or
volume serial and the XOR of the two file ID halves on Windows. Use
private retry storage and regular lock files. On Windows require an
owner-only DACL, open reparse points without following them and keep
the approved native path spelling for store access and replay audits.

The private 06 check journal has no wire encoding. Keep policy 0
record version 2 under the v6 mined ID. For policy 1 use local version
3 under `<v7 mined ID>.sample` with an empty `<id>.checking` marker.
Use fixed-width fields in order. Record the version, mined ID, header
version 7, R, comparison count, first wire comparison, layout digest
and mode. Cover the four stored strata and each nonempty band's first
position, size and quota in the digest. For sample mode append q and,
for each chosen pair, its zero-based index, count and positions. End
with a seal over all preceding bytes. Keep names, lengths and write
order independent of the particular choices.

For a first check with neither file present durably mark the start,
draw once and durably publish the record before scoring. On reuse admit
memory for the shape-bounded read and decoded choices before I/O, then
verify every field, seal, mode and priced q against the checked block.
Require strictly increasing, in-range pairs and positions and exact
stratum counts. Sync the directory before reusing the plan. A lone
file, damaged marker, missing replay plan, bad draw, unusable record
or failed entropy requires all rows. Keep an all-mode result after a
pass. Never reroll. Wait for unknown or insufficient capacity. A zero
bond needs no record. An explicit all-item audit leaves a sample intact.

On Windows the Python reference cannot provide the optional durable
choice journal. A request for it returns `Pending` without redrawing.

Before publishing a head durably store inputs, undo and roots. A crash must expose one
complete verified head. On 06 reorg restore the common ancestor's ledger including due events,
deposits, nonce lanes, session rings, slash state, tabs, grants, revocations, free and locked principal and immature
credits. Restore supply, epoch opening, tail, rate, receipts, votes, proposal
history, minimum, rules, model layout and exact fp32 bits. Reverse BlockPay, cuts, tips, author
and reporter postings and coalesced events with their blocks. Restore work,
current and prepared key bindings, median history, I, Q, L, r, every active A, snapshots and trial boundaries, four capacity exponents,
live author exclusions and signed expected model hashes,
observation windows, frozen rates and package part indexes,
score checks, seal counts and assignments, escrow, dispositions, novelty
and Views. Preserve verified fraud proofs. Rebuild transient 04 reservations
by anchor, layout and accepted prefix. Recreate bindings for
implicit zero extensions, packed coordinates and caches. Discard stale
work templates even when the replacement uses the same key. No persistent cell-version tree.
Reverify the winning suffix and recheck orphaned transactions. Require explicit 04 permission for any overlap across heights. Pin readers through the atomic switch.

Parse a detached block with its checked envelope and settlement rules,
including successor rules on successful activation. Bound edits by its
recorded slots. Try each transaction at the winning branch's next
height. Bind retained reads to block ID, body digest and numbered
record fingerprint. Keep only the requested transaction range. For
proofs retain the checked prefix, bounded row buffer, ordered Merkle
frontier and requested paths. Use the target's checked version.
Revalidate saved verdicts by replay. If a verdict fails revalidation,
report its slot as missing. If restoring local dispute accounting
fails, preserve the accounting error and leave the slot intact.

Keep a payload ID conflict authenticated by the signed package root
intact under the sibling header ID. Reauthenticate on recovery. A
filing against it is invalid. If only a detached copy fails, retain
the matching body and verified payloads and wait for the missing
bytes. Later partial deliveries cannot erase authenticated evidence.

Keep live signed registrations by start and ID with enrollment height
and expected option. Derive them from checked bodies and admission
outside State. For replay and sibling checks use the checked common
parent's model hash, including on an idle carry. Check the opening's
signed ID, hiding preimage, draw and position on this branch. No
terminal edit index or recursive registration lookup. A sampler's
paths alone cannot verify eligibility. Disclose archive trust per §1.

Keep the training review, public core and protected salt, length and
payload together in `prepared-record-<principal>.nbe`. Replace by one
durable rename. Read the review first. Check a known registration close
and any outstanding filing before reading signed or opening bytes.
Verify that the opening matches the signed hiding commitment and exact
reviewed payload before reserving time or copying the protected handoff.
Reserve the reviewed per-opening milliseconds. Recheck an admitted
filing from its ID-bound signed, protected and commitment files even
after a new preparation. If a filing fails to start before anything was queued or
sent, settle a started attempt at zero. Release the hold once no filing,
obligation or other attempt needs it. Recover such holds on reopen.

Keep signed exam seals and their openings in protected obligations
across interruptions. Enroll recovered duties at the finalized checked
point. Treat a submission that may have escaped as consumed. Use the
same recovered store for status and guarded stop on every node kind.
For a hosted attempt check both authority and host ceilings and append
both grant IDs and the shared attempt and debit in one checksummed
frame. Replay both charges together and ignore a torn tail.

For a trial check pin the opening, trial proof, scoped payload, checked
history, parent state, scoring environment and catalog under the admission
lock. Score on that snapshot outside the lock. Reacquire it to save
rows with their measured parent. Mark exact only on the landing parent
while the head is still that snapshot. Reject an orphaned plan as
stale. For production capture ready landings in order and the first
other ready candidate on that parent. Record outcomes on reacquiring
the lock. Discard the template on a moved head or stop.

Stage a scored block from production or follow up to the private check.
Until it passes, only check markers, the saved plan and content-addressed
replay writes may remain. Hold the inputs and allowance while scoring
outside the lock. Unless stopped, restart staging under the lock,
including parent, exclusion, capacity, replay and plan checks. Reuse
the score or failure only for the same block, plan, panel root, models,
auxiliary work and order rules. Otherwise score the new check. Record
a candidate or registrations only after staging succeeds. The foreground
training producer requires the head parent in both passes. A miner's
stale block may remain a sibling.

`mining run` serves the node as its sole writer and producer. Preserve
the recorded check mode. Require host-written `mining.json` beside
`approvals.json` (0600, version 1, payout and optional grant hashes).
Match the requested payout and any requested grant. With no unlocked
signer use keyless work. Clamp time to the child window. Take the first
eligible released landing, queued registration or transfer, in that
order, else mine an empty block. Rebuild a registration child from the
same signed bytes. New commitments or released openings invalidate
older empty searches only. Bound a range by the nonce allowance, one
hour including setup and the process memory reservation. Retry busy or
missing feed data after a pause. Stop on other feed errors. Drain the
runner before releasing stores on guarded stop.

Issue work only after local replay for the pinned payout reproduces
the template, including package length and part root. For a backed
single comparison reserve the 3997-byte header room for both variants.
Replay the keyless twin from the exact published parent. Check the
grant and free amount both there and after transactions before locking
the bond. Derive the new State on the same height journal. Export the
574-byte prefix, both pre-lock ledgers, actual gross reward and tips,
grant terms and authority policy to the signer. On grant refusal report
the cause and retain the keyless template. Require a verified score
proof against those commitments before searching backed work and full
block replay on staging.

Measure nonce rate (`hash_rate`) over completed checkpoints with
monotonic time. Refresh at least once per second while checkpoints
arrive and expire after five seconds. For `stale_work` count searches
returned stale with a saturating counter per run and payout.

For `blocks_won` use the selected chain from height 1 through the
pinned block inclusive. Count a block once if its BlockPay (07)
credits the payout account, even before maturity. Producer cuts,
tips and author awards do not count. Include blocks mined elsewhere
or before a restart. On reorganization subtract matching blocks in
the detached suffix and add those in the new suffix.

### Exam inventory

For [13 `exam/inventory`](13-interfaces.md#2-operation-manifest) pin
one checked publication for the catalog, trial assignments, opening
transactions, receipts and closed Views. Use the same membership for
local build review. Rebuild from authenticated inputs on rollback or
snapshot recovery. A directory listing or the historical novelty index
cannot establish membership.

Stream verified metadata in ID order from an index or a bounded
external merge. Reuse checked base entries by their catalog pins.
Seek to the continuation without rebuilding the collection per page.
Bound working memory to one page, one bounded object at a time and
bounded index buffers. Charge any private scratch space under §6.
Impose no additional total object, byte or page count ceiling. On
insufficient capacity return limit-exceeded without truncation.
Keep this derived index disposable and outside consensus.

### Optional workbench

Keep 11 §3.1 offers and provisional models in separate, disposable
storage. Accept only requested peers, domain, rules and known exact
before. Check lengths, offsets, disk and transfer limits before
staging. Authenticate the after manifest by 02 hash and canonical
layout under the agreed profile. Reuse verified chunks by digest
and length, obtain and verify every other field, synthesize known
zeros and check 01–03 bounds before building. Reject mismatches.
Never follow an unsolicited dependency tree. An acknowledgment can
record actual use in the group's log. It proves no eligibility.
The submitting group must still reproduce its net result under 04.
No provisional head, availability pin, archival duty or budget for
consensus. Keep validation, proof and replay resources separate.
On a miss, reorg, growth or rule change, retain the private work if
desired but resolve the new checked input and all permissions anew.

## 3. Retention

For policy 2 extend every restorable tip's pins under
[16 Custody](16-safety.md#custody). Through H+2016 retain H−1, exact
signed landings, position paths, original rows and both manifests
and recoverable fields for every accepted pair. Extend through open
reservations, evidence, adjudication and rollback. Keep executable
permanent tests locally. Archives retain original rules, headers,
bodies, witnesses, rows, payloads, coverage supplements, all endpoint
manifests including intermediates and nonsynthetic fields from
genesis. Index by digest at each block and recheck on restart.
Require recovery without the original producer before claiming
availability. Release full-node copies only after all rights and
rollback pins expire.

Retain verified Releases and recoverable canonical data for
[max(0,t−4032),t] and the single earlier fallback if needed. For
the last 16 possible service anchors preserve all then-protected
choices, eligibility roots, settled State, rules, keys, tab, stake,
profile, budget and price. Allow 4049 contiguous heights plus 17
fallback references per restorable tip before other pins. Use exact
manifests and fields or verified bases and at most 4032 changes for
local reconstruction. Budget record and manifest bytes plus four
times stored cells per layout before deduplication, including each
fallback and intermediate. Measure disk, memory and cold transport
separately. Keep private obligations through reconciliation and
evidence through verdict expiry and rollback.

Use 06's baseline max(Retain, Maturity, Finality+1, TrialBlocks+Finality),
initially max(100,100,25,42)=100 work blocks. Keep at least this much undo
and all dependencies to validate every reversible branch and its first child. Apply
the longest applicable historical requirements through upgrades. For each restorable
state also retain the following.

- Keep all live objects to resolution, their rules and original deadlines, including
  due indexes, locks, claim rights and proposal postings. Preserve
  authenticated 08 facts 22–24 and branch-local first-seen proposal IDs.
  Maintain 08 §2.3's reverse roles and indefinitely retain 14 §1's
  per-account provider component history on each branch. Undo reverted
  updates, including same-height ones. Keep historical Release profiles,
  scorer and cost versions for 14 §5 through filing and rollback. Rebuild indexes
  from checked records when necessary. Do not claim constant ledger size.
- Keep original headers, bodies, signatures, witnesses, billed lengths,
  receipts, registration lists, trial anchors, delays, draws, Views,
  catalogs, item results, endpoint models and scorer inputs. Retain
  disputes, mined targets including replaced siblings, score proofs,
  historical collateral and collection inputs through the last challenge,
  settlement and rollback. For 13 mining status preserve or recover
  verified grant history, including 42, 43 and 55 effects, per grant
  and branch through close and rollback. A current leaf or local
  signing log cannot establish prior losses. Pin every live seal through disposition,
  every return through unlock, and original posting inputs through all
  dependent exams, each plus rollback. Keep the 05 novelty index including
  retired posts and replaced bases. Restore counts even before assignment.
- For each parent needed for extension, page verification or rollback,
  keep its work and at least the last max(Median,4) headers through it
  (11 at defaults). Four timestamps suffice for both filtered times.
  Keep at least the last Window+Median success heights (155). Use all
  available back to genesis for shorter histories, including genesis time
  in range. Preserve L[0]=0, I, Q, r, all live starts
  and anchors through a drought. Retain the delivery state and every
  observation since the last processed window, including its inputs and
  the 24-block lag (up to 167 unprocessed heights at defaults).
  Budget conservatively for 167+24=191 original heights with rollback,
  plus earlier anchors and other pins. Derive the actual union for each tip. Extend lookback to reproduce each required
  snapshot at a, admission, signal mask and demand on each branch.
  Retain authenticated key IDs, ancestry and work definitions for every
  replay, sibling, reversible epoch and next prepared key. At height
  4096 the active key still needs ID 1984, beyond 11 recent headers.
  Rebuild disposable caches and datasets from the checked IDs.
- Keep manifests, changes, canonical chunks and 04 payloads for all needed endpoints
  and intra-block prefixes. Pin 08 bounty before/after inputs through reveal_by plus
  rollback, and through settlement where needed. Keep all 14 eligible service ancestors,
  releases, rules, quotes supplied in evidence, provider keys, tab and stake history,
  verdict and slash evidence through final eligible height, expiry and rollback. A later
  update, deletion or rotation does not erase historical liability. Honor active readers,
  pending upgrades, prepared migrations and earlier rules of outstanding claims.
- Full nodes may prune unneeded witnesses and old inputs only outside all these spans.
  Preserve complete headers and reproducible block IDs. Never prune the only copy of
  a still-required proof input. Recover missing inputs before validating a child,
  undoing a block or switching. Archives retain every block preimage, original
  signatures, rule data including replaced pools, migration artifacts and replay inputs from
  genesis. They may reconstruct versions, with independently checkable intermediate
  snapshots. External optimizer material remains optional.

### Publication and custody

Use full replication, without assuming erasure recovery. Honest
producers seed the complete mined package and dependencies by 11
inventory over independent paths. Before relying on it, test independent
reconstruction after removing the producer. Target at least three
independently operated archival replicas in separate failure domains,
each retaining every original input indefinitely, serving resumable
parts, comparison paths, proofs and periodic snapshots. A replica can
shard internally if it reconstructs the whole history independently.
No consensus payment, receipt or enforced storage duration for archives.
Costs, sustained funding and reachability are deployment assumptions.

The six kinds of the basic 11 §2.1 follow endpoint limit that service
only. An archive advertises its additional kinds in Hello and offers
retained objects by 11 inventory on the selected branch. Use Inv and
Get by 02 ID for Release (18), Manifest (17), Chunk (16) and Patch
(19), including an older fallback. Bind the Release to its checked
header, follow its manifest and field digests and verify both Release
endpoints of an offered patch. For proofs and snapshots use the 11 §2
Find selectors, including block ID for SnapshotIndex (50) and index
ID and ordinal for SnapshotPage (69) and SnapshotPart (51). Use the
inventory in Found to Get the object and verify it under §§4.1–4.2.

Apply the same branch and offer checks, 11 §6 bounded part, length
and digest checks and withdrawal on branch replacement. While stopping
or halted on a finality conflict advertise nothing and answer Find and
Get as absent. An `archive/check` reply supplies no object bytes.
Missing validation inputs leave the block pending.

At 320B a dense payload alone takes at least 1223602 parts.
Sixteen uniform samples find one fixed missing part with probability
at most 16/1223602, about 0.00131%. Selective replies can defeat
that check entirely. Report archive claims separately from successful
local reconstruction.

A full operator obtains or reconstructs every byte, verifies all hashes
and roots, applies the transformations and checks live state, including
any actual filing's sibling inputs. A validator may shard storage and
jobs under its own control. Outsourcing unverified results changes the
trust boundary. Missing data gives no work. Preserve authenticated
inputs through finality, original rights and all rollback pins. Archive
loss can stop sync or checking permanently even after sampling succeeds.

For each `archive/check` recompute custody by independent replay of
retained inputs through the selected point. Reuse the tokenizer verified
at startup only after rereading the retained files and matching their
pinned identity. Missing replay inputs clear both custody and availability
for affected points. Availability also requires active service on that
domain, a ready current transport and reconstruction within live serving
limits. Reconstruct each whole package through the point and prepare its
first part proof through the serving path. A serving refusal can leave
custody true.

## 4. Sync and trust boundaries

Under policy 2 authenticate 58 from its small witness without model
retrieval. After 59 preflight stage only the named historical pair
and at most one new fallback. Use retained authenticated ancestry,
bounded 11 parts and checked custody. Verify any older fallback by
digest before accepting its pin. Require independent durable
reconstruction even on cache hits. Use origin manifest bounds,
checked tensor lengths, ≤262149 encoded bytes per Chunk and at most
four times stored cells in raw values per layout. Count occurrences
before verification and deduplicate only verified bytes. Authenticate
lengths and prices by replay or a disclosed trusted boundary. No
genesis walk on the filing path. Missing service data suspends
protected issuance. Missing validation inputs leave the block pending.
Rebuild eligibility and maxima from validated history or disclose
the trusted boundary. A membership path cannot establish eligibility.

Use 00 NBE, v=1:u16, v2=2:u16, v6=6:u16, Net, Hash and full records as defined by their owners.

```text
Checkpoint = v2, Net, genesis:Hash, height:u64, block_id:Hash, chainwork:u128,
             lookback_start:u64, lookback_root:Hash
```

Use 06's Checkpoint. Take the 00 ordered root of NBE
(height:u64, block_id:Hash) from lookback_start through the checkpoint
inclusive. Include Genesis ID for zero. Start no later than the earliest
ancestor needed for §3, work including each key height, median, gain demand, r, A, live trials,
Views, delivery observations and reversible windows. Verify consecutive links, split selection,
RandomX outputs against targets, work sums, retargets and trial history against authenticated earlier
context. For every puzzle checked here authenticate its 06 key ID
from that history or extend the lookback through k. Never trust a key
supplied by the miner. Go back to genesis if necessary. A release may suggest a
checkpoint. Trusting one is an explicit decision.

1. Fetch headers with the 11 locator. Use claimed work only to schedule
   downloads. Keep independent candidates while data is pending. A bad
   copy calls for another source. Authenticated invalidity excludes the
   branch. Missing data gives no verified work for the affected suffix.
2. **Full replay** starts at Genesis. Obtain all rules, bodies, witnesses,
   model inputs and dependencies. Recompute every 06 transition including
   activation, due events, registrations, predebits, ordered transactions,
   receipts, exam history, draws, edits, item rows and roots, statistics,
   collateral, awards, upgrades and state. Apply §1 checks at every height.
   Compare complete available histories before first pinning depth.
3. **Assumevalid replay** authenticates a chosen finalized Checkpoint and its ancestry.
   It trusts validity, availability and score honesty through that point.
   Still check item lists, roots, all statistics and guards in replay. Fetch original
   signed bytes from archives even when skipping historical signature checks and
   rescoring. Verify links, digests, signed byte lengths, structural edits, model and
   state roots, fees and other replayed effects. Use committed outcomes only where
   sufficient to reproduce the transition. If skipped computation affects unrecorded
   state, run it or import authenticated state. Missing bytes cannot be reconstructed
   from witness roots.
4. **Snapshot** imports §4.2 at a checkpoint authenticated as above or reached by full
   replay. Trust is inherited from that choice. Verify imported state and lookback
   before accepting a child. Allow trusted imports only at explicit finalized
   checkpoints. From **every** sync boundary validate subsequent transitions
   including all signatures and §1 sampling or all-item checks. Never skip
   the reversible suffix. Report trusted history separately even with
   `--check all`. A full historical audit needs genesis replay in that mode.
5. **Follow** ranks fully available eligible checked tips on the selected
   split by greatest chainwork, then least raw tip ID. Exclude stopped
   candidates. Compare the winner against the local pin after ranking.
   Resolve admitted proofs before advancing the checkpoint, including on
   arrival of descendant 24. With 24 checked descendants pin payments
   and edits together, honoring each origin window in order. Undo a proven
   mismatch and its suffix while reversible. Reconsider delayed valid data.
   A superior checked branch or proven fault contradicting the checkpoint
   causes a finality conflict. Stop advancing, preserve histories and
   evidence and report for explicit recovery.

The foreground `node/sync` accepts a boundary only within finalized
history already replayed from genesis. Read private `trust/checkpoint.json`
on each such request (directory 0700, file 0600). Require version 1,
a source label and `checkpoint` equal to the lowercase hex 13 reference
ID of the exact Checkpoint bytes. No client operation writes this file.
Before resolving objects require a named checkpoint for a snapshot and
matching local authorization (`human-action-required` if missing or
different, `unverified` for malformed or nonprivate policy).

Require the principal's imported references at the checked head
(`not-found` if absent). Check height at or below local finality,
chainwork and the ordered root through the checkpoint (`unverified`).
Require lookback_start=0 (`missing-data` otherwise). Check genesis,
Net and block ID on this branch and the snapshot's block, Net and
model (`wrong-branch`). Compare snapshot State and rules at that block
(`unverified`). Refuse before creating a job, debit or journal entry.
An import ahead of checked history waits without issuing a reference.
Acceptance starts or returns the principal's single follow job at the
checked head. Other principals get `busy`. Resume after restart until
cancelled. After a round without progress against the same usable
peers pause 500 ms, doubling up to 8 s; progress, another peer or a
reconnected one retries at once. This path fetches no snapshot parts, skips no history and
does not move the head. Report genesis sync, null checkpoint, replayed
work and the checks skipped by score mode.

Exclude a proven mismatch immediately. Persist the pending verdict
first and any pending Stop next, checking capacity before each write
under §6. Complete both before any unrelated append, checkpoint
advance or ordinary work. Preserve each outstanding obligation across
a capacity wait. A late verdict retains the pin and restores the stop
on replay. A filing records proof knowledge independently of
settlement on its branch.
Preserve the stopped publication, candidates and evidence. Suspend
archive service but allow scoped diagnostics. Show both tips, the
common ancestor and recorded pin. For a proven fault report the
disproven block and use its parent's verified prefix as the alternative
and verified point even when finality lies above it.

For 13 `node/finality-recover` require complete read-only replay of
the stopped archive under the writer lock. Review the stopped tip and
pin even if ordinary reads rolled back to an earlier publication.
Derive the shared ancestor and any verified prefix from that tip.
Durably write `governance/finality.json` binding the kind, both tips,
shared block, fault if any, pin and confirmed choice. At the next
writable start before follow discard any choice that no longer matches
the complete stop. With no matching choice keep the stop.

- Keeping the selected history retains the pin. Permanently decline
  the alternative's first block after the shared block and its subtree.
- Choosing the superior history resets the pin to the shared block
  and permanently declines the former publication's suffix. Apply §2
  undo including payments, rewards and edits.
- After a proven error only the verified prefix qualifies. Selecting
  the disproven history gives `unverified`. Pin the prefix, exclude the
  fault and retain the evidence.

Journal recovery (tag 7, same length as Head and Stop) after its Stop
and before the new Head. Record the resulting pin and first declined
block. Refuse recovery without a preceding stop on replay. Refuse
children of a declined branch even if they would lead in work. Resume
selection and normal finality among remaining checked tips. Finish
interrupted publication on writable reopen. Consume the choice once,
including when another contradiction immediately requires a new Stop.

At upgrade lock report activation and missing support. At the
activation parent with unsupported rules allow checked reads and
guarded stop, refuse effects as `unsupported` and prepare no block.
For a confirmed 10 split persist the complete selection from fork zero
in `governance/splits.json`. Require any saved history to be a prefix.
Sync before clearing old governance and wallet queues. Repeating the
same choice completes cleanup. A conflicting choice is stale. Keep
protected training inputs and branch-bound jobs. Require agreement
with the archive before start or offline signing. For a different
selection replay from genesis into a fresh root with the recorded
selection. Join its full split digest topic. Keep local authority on
the published domain until activation. Switch authority and retire
the old follower atomically on publication. Fail a recovered follower
from another domain with `wrong-branch`.

Refresh the published domain under the selection writer lock on
every selection, including a miner's found block and the single
reselection after a dispute batch. Use the actual winner even if the
found block is stale. Hold the journal with the writer and register
the new domain's approved training, service tab and wallet session
grants before releasing the lock. At startup register them before
releasing settled openings. A registration failure returns an error
but leaves the switch and retirement of old authority in force.
Refuse unregistered grants until restart
registers them. Keep the producer, miner, dispute worker and follower
running. The follower can accept later jobs after its old job retires.

### Policy 1 history for sync and rollback

Carry per-family levels, scale and schedule, two complete delivery windows and
pending observations through the finality lag. Retain the checked
first baseline counts by ID and their authentication inputs. Keep the
original rule definitions, generator versions, evidence pin, Plan,
trials, seeds, Views, model output histories, guard references,
proof readers and all historical dependencies under the existing
retention rules. For answer jobs store no generated instances, keys,
test sets or scripted replies. Derive them on demand. Bound sibling
acquisition and reconstruction separately.

The local archive rebuilds levels, scale, Plan, checked records,
comparability boundaries and frozen trials from authenticated genesis
history on cold open, snapshot import and read-only inspection. Start
active checkpoint lookback at genesis. No State leaf. The rebuilt
clock must end at the branch tip. Never infer a level from a suffix.
Restore all levels atomically with the original
capacity windows, plans, grant locks, filings and awards. Rebuild on
restart. Retain proven faults even on a losing branch.

In addition to §3 retain inputs from the earliest of the baseline
undo start, the first record for the next update at X
(X − 24 − 287, bounded below by the comparability boundary) and
each live anchor A. Keep the boundary's rules. Wait at a missing
update input. A missing journal, committed catalog, output or baseline
record blocks writer open and any later head. Readers may publish
only below the hole. A known side-branch gap also holds new heads
but permits staging on intact branches. Require exact repair. A
committed catalog with missing or short local contents waits even
during bootstrap measurement. Verify individual objects by digest.

### 4.1 Proof paths

```text
BalanceProof = v2, block_id:Hash, state:State, leaf:LedgerProof
TxProof = v2, block_id:Hash, tx:SignedTx, tx_path:ListProof, witness_path:ListProof
ReceiptProof = v2, inclusion:TxProof, receipt:Receipt, receipt_path:ListProof
Ancestry = v6, ancestor:Hash, headers:list<BlockHeader,128>
```

For policy 1 use TxProof 3 and ReceiptProof 3 including TxProof 3
inside ReceiptProof, with SignedTx 2. Keep Receipt, WitnessBundle
and BalanceProof forms. Use Ancestry 7 for a page ending under active
rules. Check each header in its own historical version even across
activation. Check public ItemDispute 3 with the full row. A compact
filing in a proved Tx alone establishes no scoring verdict.

For policy 2 use TxProof 4 with SignedTx and Tx 3, WitnessBundle 1,
ReceiptProof 4 with that TxProof and Receipt 2 including the safety
option, BalanceProof 2 and Ancestry 8. Check 1..128 headers under
their origin selectors. Apply the same three paths and counts below
including failed transactions. For a compact Filing 1 use the
procedure below with ItemDispute 4, 1552 positions per comparison
and exam-result version 4. Only the authenticated full row permits
replay. Verify receipt outcomes under [16 Evidence](16-safety.md#records).

Use 00 ListProof including v in every path, with bottom-up siblings. Require 0≤index<count,
authenticated count and no extra steps. While count>1 consume exactly one sibling
unless index is the final unpaired item. Order children by parity, promote an unpaired
item unchanged, halve index by floor and count by ceiling. Apply 00 leaf hash once.
Require block_id equal to the checked header ID (Genesis ID for BalanceProof
at height 0). Verify the complete v2 State against state or initial_state,
then 08 LedgerProof for the requested derived key. Use the sparse path
order of 08.

For TxProof require Tx.Net equal to the settling domain. Recompute the raw
Tx ID and tx-witness ID from the exact SignedTx and its WitnessBundle.
Verify tx_path to tx_root and witness_path to witness_root. For ReceiptProof
require matching receipt.tx_id and prove full NBE Receipt to receipt_root.
All paths use the same zero-based index and authenticated tx_count. Apply
even to a first-position 08 §6.5 filing. Check 06 ItemDispute separately
against its target, item_root and historical inputs. Index equality alone
does not authenticate a verdict. For 05 check action, status and event.

Ancestry gives 1–128 consecutive forward headers after ancestor. Verify
complete IDs, links, domains, work and retargets with authenticated context
for verified ancestry. A path-only check must report skipped work.
Chain pages by last ID. No proof page alone selects a branch. Keep within
06.ObjectLimit and fetch through 11 parts.

For direct proof imports resolve the named block on the selected
history captured at admission. Use the last header for Ancestry,
the inclusion block for a transaction or receipt and the block in
the 34-byte BalanceProof prefix for state. An absent endpoint fails
as `unverified`. Check the entire object with that endpoint's replay
context. Bind the prepared record, descriptor and principal's reference
to that point through completion. Open the reference at the supplied
checked `At` for verification.

For a policy 1 compact filing verify the full public proof at the
active target. Recompute `H("exam-result", NBE(3, draw, before, after, ItemResult))`
with the checked draw and endpoint manifest IDs and verify against
item_root. Derive `Filing = 1:u16, block, result, path` using the
unchanged path. For s siblings and a row of L bytes the public proof
uses 34 + L + 19 + 32s bytes and the filing uses 85 + 32s bytes.
Never accept a filing
as public evidence. Apply 13's proof store limits to both import copies.

### 4.2 Snapshots

```text
SnapshotIndex = v2, Net, height:u64, block_id:Hash, state:State, model:Hash, rules:Hash,
                parts_root:Hash, part_count:u64
PartRef = stream:u8, index:u64, length:u32, digest:Hash
SnapshotPage = v, snapshot:Hash, start:u64, entries:list<(PartRef,ListProof),128>
Leaf = space:u8, id:bytes<64>, value:bytes<1048576>
```

ID `H("snapshot-index", NBE(SnapshotIndex))`. There is **no** snapshot file digest
in a header. part_count is positive. Each leaf in parts_root is NBE(PartRef) under
00 with `digest=H("snapshot-part", raw_part)`. Authenticate each consecutive page by
snapshot ID, ordinal start+i and index part_count as proof count. Require nonempty
pages, no omissions, repetitions, padding or excess. Treat part_count as a claim
until the checked stream lengths reproduce it and all three streams verify. Order by
numeric stream then zero-based consecutive part index within stream. Offset=index×1048576, checked in
u128. Length 1–1048576, all except each final part full. Concatenate before parsing,
allow records across boundaries and enforce each field bound before allocation.

| Stream | Exact bytes |
|---:|---|
| 0 | v, count:u64, then count Leaf records in strictly increasing derived state-key byte order |
| 1 | NBE(10 UpgradeState) |
| 2 | NBE(02 Manifest) |

Require all three exactly once as streams. Leaf.id contains the exact tuple bytes in
08 §2.1, with no extra inner count. Check space, typed id, canonical value, deposits,
balances, positive and derived indexes, unique keys and live references.
Rebuild the sparse tree and upgrade commitment. Check the complete v2 State
including minimum, supply, epoch_supply, tail and base_rate. Compare its
hash, Net, height, block_id, rules and model with the authenticated header
(Genesis fields at zero). Reconcile 07 supply with seal escrow after the
history checks below. Count 17 once, including all immature block and
author awards. Reconcile 26 free and locked once, validate owner,
epoch status and original grant, and match locked to event 1 amounts. Check matching 21 entries without adding those amounts.
Verify the active RuleSet, catalogs, live proposals and 02 manifest. Fetch all required nonzero
chunks, verify expected lengths and raw hashes, synthesize zeros.

For policy 2 keep SnapshotIndex 2, count 27.unpaid, 28.balance
and 29 and 30 principal separately from 17 and verify events 5..7.
Cross-check the ledger and derived history under 16 before use.
The 98-byte space 34 identity exceeds this Leaf.id bound. Never
truncate, substitute a digest or omit a required leaf. If a snapshot
cannot represent the checked state, reconstruct it from validated
history.

Separately fetch §3 lookback against ancestor commitments. Check work,
I, Q, L, r, all current anchors, their registrations and snapshots,
due events, unlocks and undo. Recompute delivery observations from
authenticated bodies and history. All four exponents and pending point sums
are derived, absent from State. Either replay them from genesis or
explicitly authenticate that additional context from the trusted
checkpoint source. Never assume all multipliers one at import.
Fetch original provider and tab proofs, service and bounty model prefixes
and past rules. Require complete transaction and receipt coverage including
failures, checking counts and all three roots. Replay 05 base history,
56 successes, group boundaries, counts, escrow, assignments, 57 verdicts,
scheduled burns, locked returns, retirement, novelty and Views. Derive
escrow outside the tree and count principal once. Rebuild provider
component history from every successful 51/52 in execution order since
genesis with authenticated transactions and receipts. Rebuild proposal
first-seen history from
authenticated successful tag 50 receipts and transactions, checking complete counts
against headers. An implementation may restrict that scan to submission heights still
capable of yielding an identical admissible proposal under 10's start/timeout inequalities.
Authenticate auxiliary records against their own ancestor commitments. If full undo or
prefix history is unavailable, import an earlier checked snapshot and replay through
the required interval. Until complete report pending. Install atomically.
File hashes alone grant no trust.

For archive promotion require the complete journal and agreement
with independent genesis replay at the checked head. At archive
startup publish the finalized snapshot in the recorded score mode.
Atomically install a durable private container named by height and
block ID, with PartRefs and raw parts followed by SnapshotIndex.
On reopen compare the entire container through EOF with replay.
A mismatch gives `unverified`. The journal remains authoritative.

At full-node startup under the writer lease reclaim only local
snapshots on the checked branch strictly below its pin. Skip reader
pins and defer pruning during a conflict or pending local edit or exam
obligation. Preserve the journal, models, rules, witnesses and liability
evidence for genesis replay.

## 5. Model operations and exports

Resolve every height, head or range once to Net, block ID and 02 Release. Pin it for
the job, even at consecutive heights with the same model. Each has a
distinct Release. Reconstruct from retained chunks, 02 patches or replay from Genesis
or a snapshot. Older versions can require archives. Verify the manifest and fields
against that exact header. Even with an unchanged model a Patch binds
both Releases and includes the target manifest with an empty missing
list. Store derivative metadata separately.

Read Status.installed_model and Status.installed_at together from
the installed store's small, atomically published Release pointer.
Keep the model digest paired with its full block coordinate across
updates, including successive versions with unchanged weights and
an installed Release from a replaced branch. If the pointer is
missing or unreadable return null for both fields.

For private completion pin the chosen checked Release and verified
01 tokenizer. Use the normal thinking boundary, requested 03 mode
and CPU reference generator. Apply the same checks to 13's optional
loopback chat listener.

On Windows settle pending model pointer intent under the writer
before checking the stamp for activation. Replay the pointer journal
on sync. Settle a pending update before publishing another update
marker.

For export require the [02 parent directory checks](02-manifest.md#local-f32-exports-and-slices).
Refuse a Unix symlink or Windows reparse point in any destination
component as `invalid-argument`. On Windows verify trusted ownership
and no untrusted write or delete access on every ancestor. Verify
that the native parent path still opens the same directory. Apply
13 §3 to input and approved-root refusals and to Windows error 448.
Reclaim abandoned stages under the staging lock
and admit the volume before creating a stage or reporting progress.
Keep the Windows volume reservation through rename and sync.

After an interrupted release or patch publication check the length
and ID at `model-publications/<object-id>` before reclamation. Complete
only if the host copy and both local result objects verify. Fail and
reclaim only for an absent or different destination. On an unreadable
destination, missing or damaged local result with matching destination,
or failed completion save, keep the prepared record and pause. If
saving the pause fails, report paused across index reloads. Retry at
intervals of 1, 2, 4, … worker passes up to 12 failed saves including
the initial attempt. Keep the mark until another save, removal,
inactivation or restart.
```text
ExportIndex = v, release:Release, codec:u8, codec_version:string<128>, settings:bytes<65536>,
              slice:Slice, mapping:list<LayerMap>, files:list<File>
Slice = 0 Full | 1 Fit{bytes:u64} | 2 Experts{count:u32} | 3 Domain{name:string<128>}
LayerMap = layer:u32, bypass:bool, rows:list<Row>
Row = slot:u32, enabled:bool
File = path:string<512>, length:u64, digest:Hash
```

ID `H("export-index", NBE(ExportIndex))`. Stream the index with u64 length and list counts. Derive layer and
row counts from the selected layout and slice. File count cannot
exceed the encoded length divided by the minimum file record size.
Use the following codec table for ExportIndex v1. Reject unlisted codes and
unsupported versions or settings. A prototype converter alone does
not enable a published format.

| codec | Format | Version and settings |
|---:|---|---|
| 0 | F32 safetensors | codec_version is the one-byte string `2` for Manifest 2 and `1` for Manifest 1. Settings empty. Use 02 disk keys and configuration projection. |
| 1 | FP8 | Reserved and disabled pending block shape, dtype, padding, rounding and weight_scale_inv encoding with 02 parity vectors. |
| 2 | GGUF | Reserved and disabled pending the pinned 02 converter, tensor mapping, quantization and loader vectors. |

Record each layer in numeric order, MTP last at N. Include
bypass, physical-row to logical-slot inverse and enabled mask, excluding trailing padding
derived by 02. Empty rows for dense. Require distinct allocated slots and consistent
shapes. Require exactly N+1 LayerMaps. For Full require the exact 02 Config
rows. For a slice the explicit mapping fixes the retained rows and masks for
reproduction. Verify at least eight enabled per MoE and no newly enabled slot.
Sort files by UTF-8 path bytes, unique safe relative components, no symlinks,
traversal or absolute paths. Hash exact raw files with `H("export-file", raw)`. Stream
nonempty files up to 17592186044416 bytes each. Include config, index, manifest, tokenizer,
template and all shards, excluding ExportIndex itself. File checksums verify a published
derivative. Only inverse mapping back to canonical fp32 and manifest proves losslessness.

- Export with 02's checkpoint names, loader transformations, masks, true dimensions,
  MTP and padding rules. Bind the exact Config, column-band tile order,
  global and local widths, attention sizes, 01 scales, grouped key norm,
  full residual and draft rules through the included manifest and adapter
  version. Reassemble H/256 segments per row from 256×256 tiles. Other tensors and tiny stay linear. Use compatible adapters or
  report unsupported. Check nonzero tiny and production shapes in
  Transformers, vLLM, llama.cpp and Ollama, including tool parsing and
  separate MTP checks.
- Slices are labeled local derivatives. Select enabled experts by descending measured
  routing count, stable slot ID on ties, preserving at least eight enabled per MoE
  including MTP. Experts uses count per MoE. Fit caps the sum of File lengths
  in bytes. Domain uses a nonempty local routing sample name. Require positive
  count or bytes as applicable. Reject infeasible budgets. Selection is local.
  Never infer the mapping from a sample name, size or count. Mask omitted
  experts and record inverse maps.
  A local score compares both endpoints on one pinned sample. Never advertise a slice
  as a full paid 14 Release. Label unverified derivatives explicitly.
- Pull/update use 02 digest set difference and reverify the final canonical model.
  Key 03 caches by source digest and length, tensor role, logical layout and group
  phase, all contributing fields, masks and quantizer version. Rebuild affected scales,
  groups, permutations, fused tensors, metadata and downstream caches. Require byte
  equality of files and index with a clean conversion by the same writer
  and version at identical settings. Apply 02 cross-reader F32 parity
  independently. No common index hash across writers before a writer
  profile is pinned. Measure numerical
  drift independently. Follow head every positive N work blocks or at a
  positive threshold of accumulated 04 net gain from the installed ancestor.
  Neither changes branch choice. On reorg recompute from the common ancestor. Hot-swap
  only coherent versions between requests, reload changed shapes and pin model, tokenizer,
  export, attention, prefix and draft state until old requests finish.
- Diff reports blocks, authors, edits, net gain in raw ticks, regions and tensors on the chosen
  branch. Separate accumulated net gains by policy and pool version from
  endpoint comparisons recomputed on one common panel. Report unavailable history or
  incomparable units explicitly.

## 6. Capacity planning

Declare buffers before allocation by use, size, count and inclusive
range of sequential phases. Charge the largest sum live in any phase
plus request state and report workspace. Check each size, product and
concurrent sum in u128. Disjoint phases need no combined sum. Sample
memory once per admission, subtract held work memory and other live
reservations and admit the peak and planned disk writes together.
Avoid charging a borrowed input already resident at measurement twice.
Report short, unknown or contended capacity as `CapacityPending` with
no partial effect. Wait in admission only for competing reservations
when the host otherwise suffices. Cancellation returns `Pending`.

On Linux, Android and FreeBSD plan and admit each heap backing block
by the largest 64-bit glibc usable size for its layout. Include the
chunk and possible unsplit remainder on reuse, allowing a minimum
chunk beyond an aligned request. From the initial 128 KiB mapping
threshold also take the maximum with the page-rounded mapping.
Charge the reported allocation when larger. Release the same amount
charged for that block. Use published size classes on macOS and
page-rounded planning where no such bound exists, including aligned
macOS blocks and Windows.

Run phases in order under live reservations. Plan carried buffers in
every phase of use. Release them at last use. Unplanned or excessive
debits are local `StagingCapacity` faults. Nested reservations draw from
the current planned use without resampling. Size worker batches from
remaining bytes. Return capacity after the reservation and last debit
end.

For a dispute use one shared ledger reservation sized to the largest
of selection, checking and recording, including the first verdict
write. Selection holds the proof buffers. For an unstaged sibling
reserve its retained input before reading it. Grow the same
reservation before each use for the history copy, manifest read and
the larger of replay and sibling decoding workspaces. Keep the claim
live while adding endpoint loads for checking. Admit each increase
against the same host sample less other live reservations. Release
models before the exclusion walk.

Before every verdict write retry from any path reserve the proof
buffers, two journal record buffers and verdict disk space in the
shared ledger. On a wait write nothing and keep the verdict cached
with its original score and charge. A write retry never repeats
scoring or debits.

Use private per-attempt scratch for Windows production and release
spools after their last row reader.
On native Windows reserve a loss row's logical stream length and its physical
extent rounded to the scratch volume's measured cluster size. After
admission preallocate the extent and set EOF to the logical length
before writing. Use the actual allocation measured on the open file
after writing for the receipt and overage check.

On Windows the Python reference instead uses available physical
memory, a limit of 8192 files and free disk bytes in one-byte units.
Measure scratch allocation by logical file length in that reference.

On startup measure the local genesis inputs, rules, committed prefix,
catalog and recovery writes. For public startup reserve installation
of a missing genesis RuleSet under `StagedPools` (291 bytes in this
layout). Apply the writer preflight rule in §2. Before authentication
size the canonical model from the last Head whose tip names a block
recorded before that Head. Skip an unknown tip for sizing without
returning `Pending` for it. Authenticated replay still reports the
damaged slot as missing data and serves the earlier checked publication.
Recheck the approved root before reporting.
Meter all inspection reads including identity, inventory, each captured
row and catalog objects. Count reuse only after verification. Charge
retained disk inputs on demand against the same allowance as pins,
copies, replay, proofs and scoring. Admit both switch estimates and
the measured retained-input and proposal plan before switching. Include
pin refresh, commit metadata and two extra record buffers (16 KiB)
for a pending Stop. An unplanned identity read first needs six times
its length in measured memory. Bound local record offsets by the host
signed seek range. A staged kind 17 Manifest retains the 02 u64 length
limit and the applicable per-height staging limits.

Round each file's logical length to filesystem allocation units.
Reserve a file slot and space on the destination volume for trusted
repair. Count one physical allocation across a same-volume rename but
charge each distinct quota for its phase. Budget the record, inventory
row and committed end on Unix. On Windows include two full index copies,
index and end redo slots and the end for each commit. Use the largest
possible slot for each batch. Include revalidation of each pinned model
on Windows (eight manifest lengths plus two chunks).

Sample disk per volume. On Linux read the mount table before opening
and after closing the path. Get volume, mount ID and space from the
same handle. A changed table leaves capacity unknown. Allow one free
descriptor for disk on Linux, two without statx mount IDs and none
on macOS. Preserve probe errors.

For memory sampling on Linux hold the cgroup parent directory,
its child and one controller file. After reading the controllers
recheck the child's name in the still-open parent. A step sampling
memory alongside its own work needs three additional free descriptors
on Linux, four without statx mount IDs, one on Android and zero
elsewhere. On shortage refuse the step with EMFILE. Report
`limit-exceeded` with `too few free file descriptors` under 13 §1.
Never panic on descriptor exhaustion.

Report current resident memory, occupied data-volume bytes and process
Metal allocations on the default device by bounded queries, with null
for an unavailable measurement.

For [live edit capacity](13-interfaces.md#live-edit-capacity) sample
headroom under the admission lock without acquiring a reservation.
Use the approved roots, device and limits for the attached training
grant. `TrainingRoom` supplies tighter service budgets only. For each
resource take the least remaining amount across the request, applicable
operator, grant and job ceilings and measured capacity. Account for
consumption and outstanding holds once in each applicable budget,
including other jobs, replay, serving, evaluation and opening duties.
Subtract only commitments still to be met from a free-space sample.
Floor exhausted remainders at zero.

* `memory_remaining` bounds peak live bytes. Use available host memory
  under process and system limits less held work memory and unbacked
  reservations. Include device headroom when required and charge a
  shared pool once.
* `storage_remaining` bounds additional bytes. Take the minimum across
  the approved staging, export, scratch and output volumes after quotas,
  allocation rounding and pending writes. Check the actual per-volume
  peaks again under 13 Local edit size.
* For `device_millis_remaining` use the work grant's lifetime or current
  period allowance net of journal usage and holds. Separately take the
  lesser of `room.device_millis` and time available on the device schedule
  from now to the job deadline after other duties. Preserve one new
  `opening_millis` on the filing grant and in that shared time in
  addition to outstanding openings. Intersect the remaining time with
  the net work allowance, then subtract `room.evaluation_millis`.
  Keep the two grant ledgers separate. Never convert scoring work or
  expected block intervals into available device time.

Unknown measurements give `unavailable`. Report an uncovered mandatory
reserve as `limit-exceeded`. A read cannot replace actual admission or
renew any budget.

For a supervised 13 agent run hold its slot and resource reservations
until the entire process group drains. Sample running groups about
every 100 ms independently of client reads. On exit, failure, timeout,
stop or shutdown kill the group, reap its leader only during drain
and confirm the group is empty. Allow the profile's drain time,
at least two seconds. If still occupied keep the job running with
both reservations and retry in the background. Return a job ID even after spawn or initial
drain failure. Record failure once the group empties, retrying a failed
save. A cancellation during drain changes the job state and leaves
the reservations with the drain.

Record group ID and leader kernel start time in the private run's
`group.json` after spawn. Before serving on reopen drain recorded
groups with an absent or matching leader. Leave a reused ID alone.
Remove recovered run directories. Keep unreadable records and unemptied
groups for retry by the watcher and on new starts. Until accounted for,
refuse new process runs as `unavailable` without charge. A missing or
truncated record cannot identify a group, including after a crash
between spawn and recording. Interrupted jobs remain paused without
automatic resumption and may be stopped.

Before import, activation or export report measured bytes for canonical model, cache
and scales, live and staged pools, ledger, permanent facts, lookback, work history,
seals, novelty, historical Views and dispute inputs,
prepared migration, temporary staging, serving copies and exports separately. Preflight
free space including atomic installation and reader pins. At launch
the 366742-byte zero manifest needs no weight transfer. A populated copy
uses 2199653888 fp32 bytes and a packed scorer adds 607627264 bytes
before padding and scratch. Test a pruned node with 64 GiB free SSD,
including cold installs, a rolling journal and RandomX initialization
overlapping scoring. Budget for two keys on change or switch to light
verification during preparation. At the 02 10B shape fp32 alone
is about 40 GB. Across 100 rowless blocks headers take 59100 bytes.
Four maximum 57 attempts at each height occupy up to 12.5 MiB
inside bodies including failures. At most four successful seals
belong to one trial. A dense change can now land at each height.

| Layout | Canonical GB | Packed GB | 100 dense payloads, values alone | Dense values per nominal day |
|---|---:|---:|---:|---:|
| Start | 2.200 | 0.608 | 220 GB | 317 GB |
| 10B | 40.092 | 11.148 | 4.01 TB | 5.77 TB |
| 320B | 1283.038 | 360.387 | 128.30 TB | 184.76 TB |

Figures assume populated independent fp32 replacements, 144 daily
successes, no compression. Add metadata, registration and other body
traffic, staging, all pins and replicas. Journal old fields or rebuild
from checkpoints and authenticated deltas within measured deadlines.
Even the launch SSD test cannot retain 100 distinct dense replacements
on 64 GiB. Measure separately a launch workload that fits, the larger
validating configuration for saturation and the bounded sampler.
At 16 MiB/s the 8 GiB staging limit takes 512 s. Pre-stage and test
interrupted recovery. One 128 GB machine cannot hold even a packed
320B copy. Stream or shard activations, layers and experts with global
routing and exact reductions. Two cold packed passes at 1 GB/s take
about 721 seconds at 320B before scoring. Report lag, throughput and
proof failures without dropping checks.

At 191 launch dense replacements values alone take 420133892608
bytes. At 320B a single 1283039656447-byte payload per nominal
interval takes 2138399428 bytes/s rounded up, before metadata or
replicas. The 11 defaults of 64 peers at 16 MiB/s each give at most
1 GiB/s aggregate if every peer fills its allowance. One sampled pair
there costs 1094192613478384 local check units. Add a maximum retrieval
proof pair of 651204928722160 to reach 1745397542200544 against
1120000000000000. A full validator needs extra capacity or must wait.
Keep the fixed-price sampler separate. Publish the exact sustained
load and post-exit capacity per role.

For 05 generated jobs meter construction and checking separately.
Every implementation must report identical logical swap-key, cell
and visit counts for the same job and supplied turns under this
schedule. Only physical storage may differ.
Count the maximum occupied keys of any one sparse shuffle. Start empty
with missing keys equal to their ordinals. Check the projected count
before each swap. Retain both keys of a non-self swap through the
shuffle, including consumed slots and restored identities. A self-swap
adds none. Release the map before the next shuffle. Checking makes no
draws or swaps.

An arithmetic cell holds a sign and up to 128 magnitude bits. Count
each charged index, flag and parsed scalar as one cell. Take the peak
simultaneous slots, using full capacities for fixed buffers. A visit
is one charged iteration or bulk element. Add the entire reserved pass
when reached and a conditional pass only on its condition. Check both
limits before recording either charge and before the work. Start a
fresh check meter per endpoint and carry it through all turns. Framing
failure before dispatch carries no family charge. Meter draws, linear
ID, byte and history scans and implementation storage separately.

For rational reduction add five cells to the stated base and one visit
per Euclidean remainder, at most 256. A zero numerator takes only base
cells and no visits. Refuse a zero denominator. The table gives
(live cells, additional visits) in execution order, independent of
storage representation. Use p = 3 + level, t = 4f, I = p(p+1)/2 and
S = p(p−1)(p+1)/6. Other variables are local to the row. Scan the
arity required by the job or expected result. Charges after a scan
require valid syntax unless specified earlier. Apply checks per answer
turn except for calls as shown.

| Family | Build | Check |
| --- | --- | --- |
| 0 | `(2t+2,t)` | `(1,1)` before scanning the scalar, then `(2t+5,t)` for the dot product. |
| 1 | `(0,(2p+11)(2p-1))` | `(257,0)` before parsing and one visit per attempted instruction in the first 256 tokens. Reject extra tokens. Execute at most 7,936 instructions over all tests, charging each attempted instruction and stopping at the first mismatch or invalid instruction. Observe `256+depth` after a successful push, with depth at most 64. |
| 2 | `(0,2p)` | `(0,1)` per call with a single lowercase function letter and the sole integer field `x` equal to the current ticket, even if the lookup then fails. Up to `p` lookups. |
| 3 | `(0,0)` | `(0,0)`. The prompt and answer scans are linear ID or byte work. |
| 4 | `(61,4p+5)` | `(92,0)` before scanning `n=2p+1` fields, then `(92,n)` for their range check. Charge `(92,p)` when forming a derivative. For each point reached, charge `(92,1+n+(p+1)+A)`, where `A=p` for the derivative and `p+1` otherwise. Stop at the first mismatch. |
| 5 | `(246,I+13p)` | `(130,0)` to scan. Charge `(186,p²+p)` to prepare pivots and common denominator, `(186,1+i)` for pivot `i=0..p-1`, and `(186,p)` before reducing all coordinates. Reduce at base 186, then charge `(130,2p)` for comparison. |
| 6, 31 | `(4p+1,4p)` | Observe `C=4p+25` before scanning. Charge `(C,2p)` for moments or `(C,2p+101(1+2p)+4)` for classification. Reduce at base `C`. |
| 7 | `(0,2p+3)` | `(21,1+2p)` before scanning. `(66,p)` for the geometry and reductions at base 66. |
| 8 | `(73,4p+2)` | On assignment prefix `1,`, reserve `(52,p+3(p+1))` before scanning. On refutation prefix `0,`, reserve `(72,0)` before scanning. Once all `q` steps parse, charge `(72,q)` before semantic checking. Unknown prefixes have zero work. |
| 9 | `(30,4p)` | `(195,0)` before scanning, then `(195,q+p)` once all `q` steps parse. |
| 10, 11 | `(F+1,F)`, `F=p(p+1)` | Before scanning, reserve `(F+p+13,p+I+2^(p-1)(1+p+I)+2)` for paths and flows. For matching and scheduling with `n=2^p`, reserve `(F+n+12,2(n-1)+pn/2+p+2)`. |
| 12 | `(76,4p)` | `(56,0)` before scanning, `(56,p)` for the digit-range pass, then `(56,p)` when all digits fit. |
| 13 | `(97,8p+1)` | `(137,0)` before scanning, then `(137,2p²+3p)` for the join and comparison. |
| 14, 15 | `(F+8,2F)` with `F=4` or `p+10` | `(C,0)` before scanning, with `C=F+77`. Then `(C,8)` for chemistry or `(C,22+p)` for physics. Reduce at base `C`. |
| 16 | `(0,2p)` | `(44,p)` before scanning. Reduce at base 32 when the fields parse. |
| 17 | `(0,6p)` | `(4,2p)` if the answer is exactly `2p` decoded bytes. |
| 18 | `(8p+4,8p+2)` | `(C,0)` followed by `(C+82,(4p+1)²+2(4p-1))` before computing the expected answer, with `C=8p+142`. Charge `(C,3)` after a successful scan. |
| 19 | `(p+3,p+2)` | `(p+14,4)` before scanning, then `(p+46,p+8)`. |
| 20 | `(6p+4,6p)` | `(6p+12,p+2)` before scanning, then `(6p+42,4p+4)`. |
| 21 | `(F+4,F)`, `F=p²+p` | `(F+p,p)` before scanning, then `(F+p+pI+12,pI+p-1+I+S(1+p+p²)+p)`. |
| 22 | `(6p+2,6p)` | Observe `C=6p+140` before solving. Charge `(3p+1)(1+p)+p` for the pattern and scalar scans, then one per emitted UTF-8 byte in the expected answer. After scanning the submitted fields charge their arity. |
| 23 | `(10,7)` | `(13,5)` before scanning. With offset magnitude `n`, charge `(25,n+5)` and reduce at base 25. |
| 24 | `(2p+5,4p+1)` | `(C,A)` before scanning, with `n` the pile, `A=n+2` and `C=2p+1+A`. Then `(C+n+1+p+1+12,n+1+p+1+n(1+p)+p+I+A)`. |
| 25 | `(F,F)`, `F=2p+1` | `(F+21,F)` before scanning and `(F+42,F)` on success. With `L=F(limit+1)`, charge `(F+42+2L+1,FL)` for the two layers and final cardinality scan. |
| 26, 27 | `(F+20,F)`, `F=7p` for gates or `p²+9` for convolution | `(F+108,A)` before scanning, `A=3p` for gates or `p²` for convolution. Then `(F+256,4p+A)` for gates or `(F+216,F+11A)` for convolution. |
| 28 | `(0,3p+2)` | `(21,6)` before scanning. Charge `(82,n+n(n-1)/2)` for `n=p+2` boundaries. For each nonparallel pair with a nonnegative intersection, charge `(82,p)` to check all rows. Charge `(82,3)` to prepare the final reductions at base 82. |
| 29 | `(F,F)`, `F=2p+p²` | `(F+21,A)` before scanning, `A=p+2`. Then `(F+42,A)` and `(F+44,p(p-1)+p+1+p²)`, including both insertion-sort comparison bounds. |
| 30 | `(2p+14,p)` | `(2p+74,p)` for solving and `(0,2p+1)` before scanning the answer. |

## Parameters

| Setting | Value | Scope |
|---|---:|---|
| SnapshotPartBytes | 1048576 | fixed wire bytes |
| Sampler parts, comparisons | 16, 1 | per candidate, local default |
| Archive replicas | 3 | deployment target, independent |
| HistoryPage | 128 | fixed wire entries |
| 00.ListDepth | 64 | maximum siblings for u64 count |
| ExportFileBytes | 17592186044416 | derivative only |
| Baseline retention | max(Retain,Maturity,Finality+1,TrialBlocks+Finality) | 06/07 plus all §3 extensions |

These are storage and transport formats. No independent finality, dispute or reorg knob.

## Open

- Runtime mappings, patch reproducibility, storage and latency bounds
  need measurement under archive loss, missing lookback, long stalls,
  interrupted snapshots and checkpoint conflicts.
