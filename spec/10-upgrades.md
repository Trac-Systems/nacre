# 10 Upgrades

Status: v9 (conditional exam profile inactive)

## 1. Scope

Software releases alone change no rule. Use one on-chain proposal process for Rules (0,
validity, parameters, formats or cryptography), RuleData (1, including base Pool or
suite changes) and Migration (2, a model architecture switch). 05 seals and openings
are transactions. Their one-trial View changes no rule. The 07 reward table, issuance
constants including BlockPay and ProducerDivisor, split and reward function are outside this process. Reject attempts to replace them,
including indirect changes. No admin key, remote switch or off-chain signal has weight.

Use 00 NBE, v=1:u16 except Transition in §4, 00 Net, raw 32-byte Hash and zero Hash Z.
Heights count work blocks. H takes NBE of the named record unless explicitly raw.
Use 06's P, A, I, Q and success heights L[i].
Ordinary 04 growth, all four 06 multiplier changes and overlapping starts are automatic.
They require no proposal, staging inventory or upgrade vote. Only
changes to the rules, codecs or policy themselves follow this file.
Use checked u128 arithmetic and require representable stored fields.

The original selectors below remain the legacy contract. Apply
[answer credit activation](#answer-credit-activation) only under
its prepared definition pins. An unprepared predecessor cannot
stage the new policy.

The [founding safety profile](16-safety.md#founding-catalog) is a
separate genesis revision. No activation, tag 50, override or delayed
reservation introduces it on an existing network. Under this profile
all founding safety monetary terms including eligibility, attribution, rounding,
percentages, amounts, dates and queue order are immutable. Preserve
proof access, filing capacity and historical contracts. Refuse direct
or indirect suspension, replacement, retroactive charge, alternate
mint, withdrawal or redirection.

## 2. Commitments and publication

```text
RuleSet = v, predecessor:Hash, spec_hash:Hash, formats:Hash, parameters:Hash,
          tokenizer:Hash, scorer:Hash, pool:Hash, guards:Hash, reward_table:Hash, bridge:option<Hash>
Formats = v, catalog:list<Format,256>, vm:option<Hash>, retirement:option<Retirement>
Format = file:u8, version:u16, definition:Hash
Retirement = key_tag:u8, notice:u64, retire:u64, treatment:Hash
Proposal = v, kind:u8, title:string<120>, spec_hash:Hash, base_rules:Hash, next_rules:Hash,
           artifact:option<Hash>, data_hashes:list<Hash,64>, bit:u8, start_height:u64,
           timeout_height:u64, activation_delay:u32
UpgradeState = v, active:Hash, proposals:list<ProposalState,32>
ProposalState = id:Hash, bit:u8, status:u8, window_start:u64, yes:u128, total:u128,
                streak:u8, lock:option<u64>, activation:option<u64>, refunded:bool
```

IDs are `H("rules", RuleSet)`, `H("formats", Formats)`, `H("proposal", Proposal)` and
`H("upgrade-state", UpgradeState)`. Commit the last in 06 State.upgrade. Genesis uses
active=Genesis.rules, predecessor Z, bridge=None, no proposals and no migration. Initial active fields
must reproduce Genesis parameters, tokenizer, pool, guards and reward_table. Subsequent
predecessor must equal base_rules, the active ID at submission. Require a distinct
next_rules ID and identical Proposal and successor spec_hash. The title may be empty.

At genesis the network definition MUST pin one immutable source revision
and name the spec document (including the 05 report for a published pool)
and all sixteen definition files at that revision. Hash their complete raw
UTF-8 bytes, including line endings and any final newline, without rendering,
normalization or concatenation. For the disposable tiny replay use
its published founding document and the `spec/00` through `spec/15`
Markdown files listed in 00, respectively. Its source revision is the
SHA-256 of those 17 files in that order, each prefixed by its byte length
as u64 LE. Set Format.version to 3 for 01, 5 for 02, 03 and 14, 8 for 10
and 7 for every other file in 00–15.
Use 04 payload and declaration 2, 05 result preimage 2, 06 block and
training records, registration order, hiding and delegation preimages 6,
ItemDispute 2, 08 spaces 7 and 22 version 2, space 26 version 1,
11 data protocol and Hello 6, and 12 Ancestry 6.
Use 08 Tx 1 with the action tags of the 08 definition in this catalog. Keep the four records
covered by 06.Version together. The changed Commitment and Reveal change
body decoding, signed IDs and their uses. Require this complete
catalog on new networks. No mixing with prior genesis
fixtures or reinterpretation of their records. These rules alone
provide no in-place conversion of earlier live networks.
These are file selectors. Use the individual versions in each definition.
Set both Formats.vm and Formats.retirement to None for this replay.
Recompute the pin with all files together. Publish it alongside the
trace checksums, outside Genesis and RuleSet. For the prepared answer-credit replay
use the retained original 05, 10 and 15 definitions under `spec/frozen/` and the
prepared selectors under [answer credit activation](#answer-credit-activation).

The production founding uses Pool policy 3, the 05 text founding
base. The tiny and test profiles use policy 2. Policy 3 follows every
policy 2 rule in this chapter with 1008 logical rows and 1000 stored
rows in place of 1552 and 1544.

For founding policies 2 and 3 use one founding document and sixteen complete
definitions 00..15. The founding document contains verbatim the Pool
report, the complete safety chapter and its required conformance
vectors. A link from a definition to a safety rule binds no target
bytes, so every rule or vector a definition imports by link is bound
through these founding bytes. Each of the seventeen inputs is
1..1048576 raw UTF-8 bytes including final newlines. Publish each exact
file with its byte length, and externally the SHA-256 of their
concatenation, founding document first then numeric order, prefixing
each with its u64 LE length. Use the individual raw hashes below. Set
Format.version to 10 on exactly those sixteen catalog entries. There
is no Format 16. A change to any binding safety rule or vector changes
the founding bytes, spec_hash and source revision, never the catalog
size, and adds no seventeenth Format.
Require fork zero, predecessor Z, no bridge, VM or retirement and
empty proposals. Use Genesis 1, RuleSet 1, Formats 1, UpgradeState 1
and State 2. Require the 01 zero model and its 04 size as minimum,
ledger Z, zero balances, supply, epoch opening and tail, initial
base rate and no migration. Verify every typed edge, tokenizer and
repeated root even on equal digests.

Bind the 193-row 06 table, Pool 4 policy 3 (policy 2 in the tiny and
test profiles), Draw and Scores 3,
exam-result and ItemDispute 4, Filing 1, ComparisonProof 3, 06
block and training version 8, Tx and SignedTx 3, Receipt 2, both
direct transaction proofs 4 and Ancestry 8. Keep the work algorithm,
tokenizer, RewardTable and formula 2, EditPayload and Declaration 2,
Problem, Shard and Suites 2, Chunk and Release 1, spaces 7 and 22
version 2, BalanceProof, SnapshotIndex and Transition 2. Production
profile 0 uses Manifest, Patch, arithmetic, cost and InverseRoot 2.
Tiny profile 1 uses those five selectors at 1. Recompute all pins
for each network. File versions do not select object versions.
AuthorVesting and the other sixteen fixed founding rows of 06 occur
only in this 193-row table, never as an optional row. The optional 175-row AuthorVesting
variant and its `author_vesting` definition flag are superseded by
founding safety and retired. No prepared or earlier table carries the
row, and no upgrade adds, drops or changes it.

- spec_hash is `H("upgrade-spec", raw)` over the exact published nonempty UTF-8 document (≤1048576
  bytes). Formats.catalog is strictly increasing by file with exactly one entry per file
  00–15. Each definition is `H("format-definition", raw)` over that file's exact published
  versioned codec and algorithm document (same bounds). Bind canonical bytes, Unicode profile,
  fixed tables, domains, validation semantics and implementation vectors by this catalog.
  Selectors name exact known semantics. Prose never executes. vm absent disables 08 tags
  40/41. In v1 reserve and disable vm tag 1 until a Rules upgrade pins the ABI and prices.
  Treatment is `H("retirement", raw)` on the published unmigrated-account policy under
  the same document bounds. Retirement requires predecessor-defined
  treatment semantics as well as successor implementation. There is no
  such treatment in this profile. Require retirement=None until a prior
  staging upgrade defines the treatment and its validation.
- parameters is 06 `parameters` (complete ParameterTable). Bind both
  fixed 04 growth rows and CellsPerTick in that table. Apply each
  price under the rules in force for the edit. tokenizer is 01 `tokenizer`
  (v, profile:u8, three fixed (length:u64,sha256:Hash) pairs in pin order). scorer is
  03 `scorer` (v, coefficients:Hash, inverse_root:Hash, arithmetic_version:u16,
  cost_version:u16). Verify the coefficient and inverse-root tables. Require exact 05
  base Pool ID, Pool.suites as guards, Pool.tokenizer and Pool.policy compatible with the
  selected tokenizer, scoring contract, units and formats. Require Manifest/Patch 2 profile 0 with
  03 arithmetic and cost 2 and InverseRoot 2 on production, Manifest/Patch
  1 profile 1 with all three 03 selectors 1 on tiny. Keep the network pair
  on mapping 0. Check 07 RewardTable 2, formula 2, all immutable rows,
  rates, checks and digest unchanged. Bind the 06 RandomX source, settings,
  flags, key derivation and target interpretation by its definition hash.
  The source is implementation material. No new staged kind or data edge.
- artifact is present exactly for Migration and names §6 Migration. Membership-only
  RuleData preserves all other semantics including policy, uses 05's 1:1 unit and
  bridge=None. A change to units, weights, tokenizer or simultaneous architecture and
  measurement requires a measured 05 common bridge with conversion, rounding, floor,
  target, guard and signal rules committed before lock. No such conversion is defined
  here. Reserve and disable bridge tag 1 until a prior Rules upgrade defines its typed format.
- data_hashes is exactly the sorted unique set of **direct** successor roots next_rules,
  spec_hash, formats, parameters, tokenizer, scorer, pool, guards, reward_table and any
  present bridge or artifact. Validate every typed edge, including both roles when an ID
  repeats. No missing or unrelated root. Treat predecessor, old_rules and comparison
  references to the already active RuleSet as checked history links. Do not recursively
  charge the entire rule history. Follow other nested references under their own formats,
  including all 05 publication and provenance inputs and 02 manifests and nonzero chunks.
  For base publication include 05's report in the bounded spec document and its
  evidence in the catalog. Review during the public interval from submission
  through lock. No optional training input is a dependency.

### Base Pool review

Before freezing genesis for a public Pool and before supporting or
signaling for a replacement Pool or suite, require the existing
[05 publication report](05-exam.md#base-upgrades-and-comparability)
for that exact candidate. Include exposure, scored-position overlap,
reuse and the [15 fitting test](15-incentives.md#public-pool-fitting)
with preregistered criteria, measured compute range, evidence for each
paid component and review outcome. Withhold support on failure or pending
evidence. Broaden or replace failing material and repeat the test before
reconsideration. This review cannot substitute for the answer credit pilot
or authorize a policy change.

Track measured compute against the reported range in the same units
and over the same horizon. When it exceeds that range, repeat the test
at the higher budgets. Publish the findings without rewriting the active
report. Seek any replacement through the ordinary proposal process.

A network founded under policy 3 reaches policy 2 only by an ordinary
base change under this chapter. Its Proposal names a new Pool with
policy 2 and a new Suites ID, with kind 5 and suite material written
independently of the existing catalog and reviewed as above. It is
subject to UpgradeBootstrap, UpgradeStreak, availability, admission,
activation and migration like any other upgrade. No activation,
exception, override or delayed reservation shortens that path.

Review stays outside block validation. It adds no staging edge or
admission test, imposes no automatic cap on compute, growth or scale
and requires no human approval per block. It cannot change a draw,
reverse a payout or alter rollback. The private 05 fixture exception
still applies.

### 2.1 Availability before voting

Publish pending inventories under 11 before inclusion. Pre-stage and verify the transitive
closure, including replacement pools and migration artifacts, before admitting tag 50.
Use bounded requests and durable checked staging outside Tx execution. Charge
each distinct (kind,id) once at its actual encoded length and ceil(length/1048576) parts,
even on a cache hit. Enforce each owner cap and StageBytes, StageObjects, StageParts for
one proposal, and the same aggregate caps on the union of **new** objects across live
proposals relative to active data. Charge old and proposed objects separately if IDs differ.
Limit the administrative check to one canonical traversal per candidate catalog, in increasing
(kind,id) order within each frontier, rejecting cycles and inconsistent lengths. Include
05's 2^44-byte base Pool cap. On a base change check 05 family continuity
and historical equivalences using the committed roster, typed provenance
links and exact novelty index. Semantic family joins, rights and clean-room
review are 05 publication checks. Require format 2 for Problem, Shard
and Suites. For Pool use 2 on original networks and 4 for policies 2
and 3. For both validate generator 1, quota 8 and the complete 05 derived
grammar, bounds and reference paths, with no transfer of generated
instances, Plan or bridge. Stage every 05 Reference, path and graded distractor
before drawing, even in the offline replay. Use 11 §6 kind numbers.
The Proposal itself is metered in SignedTx. Count each verified
Chunk including its wrapper, omit synthesized fields, and use raw lengths for
tokenizer files and documents. The derived 05 difference and §6 inventory
are recomputed, with no transfer or second charge. Stream large objects.
Never fetch unbounded data in an action or
charge staging as 03 scoring. Completion is committed by successful storage of the exact
proposal and Defined state, which require this check. On restart or reorg recover verified
bytes or repeat verification. Keep through decision, activation and 12 replay.

Use **only** the predecessor's staging grammar and predicates, even on a
node implementing later rules. In this profile the typed closure kinds are
11 numbers 16–17 (candidate and chunks), 24–30 (catalog), 32–38 (bundles,
files and tables) and 41–47 (rules and documents). Apply §2 edges, including
the scorer's two tables, tokenizer's three raw files, all sixteen definitions
and any treatment. Treat raw documents as bounded bytes with the specified
encoding. Text inside them cannot add edges. Check each declared selector,
version, field, enum, kind, bound, cross-reference and fixed invariant
under that grammar, including nested objects. Accept only meanings
defined by the predecessor. Here the Format file/version and definition
pins must match its catalog, with §2's separately typed retirement option,
existing profile and mapping selectors, and the same ParameterTable keys,
units, ranges and fixed rows. Validate all changeable values and joint
constraints. No opaque fallback or scanning a newer software registry.
Shapes outside 01, definition selectors or predicates require **prior** activation
of a staging upgrade that already defines how to check them. No such
extension is encoded here. A new spec_hash alone enables no features.
This also bars an unrecognized work function or pin. A work replacement
requires a 10 Rules upgrade with prior staging support for the exact
successor definition and transition. No alternate work selector is
enabled here. Never infer a switch from a model, pool or binary change.

A malformed Proposal encoding fails 08 inclusion. At dispatch, if a
complete object authenticated to its committed ID violates an owner
bound or other predicate (including an unknown nested selector), fail
tag 50 with status 1 at that charged visit. Stop before following edges
or waiting for later data, even if local intake refused the object.
Discard wrong copies, including unreadable Chunk wrappers, before
charging a visit. Inventory length alone cannot prove a violation.
Missing required data leaves validation pending. Lack of local predecessor
support stops validation, never changes the verdict. Recheck the exact
selected semantics under §4.
Review rights, provenance and
semantic suitability before signaling. A proposal posting confers no license.

**Attempt accounting.** In addition to per-proposal and live-union caps,
bound the union of **all** (kind,id) reached for staging in one work
block by StageBytes, StageObjects and StageParts, including active data,
shared data once, failed dispatches and reverted lists. Start empty at
the height, keep charges across Tx rollback and reset for a different
block. Skip unattempted actions. Check inexpensive local
predicates first under 08 §5.2. The first frontier contains only
next_rules (kind 41). Authenticate that RuleSet to assign types to the untyped
data_hashes and check the exact root set in §2. Start the next frontier
with the remaining direct roots. Traverse breadth first, sorting each
frontier by numeric kind then ID bytes, deduplicating after checking
each incoming edge. Each visit is a dependency step under 08 §5.2.
There is no per-visit Tx fee under 08 §7. Check the per-proposal
limits as each object is reached, then the block union, before decoding
its contents or following edges. At the charged RuleSet visit check the
predecessor and direct root bindings, including Suites for an unchanged
Pool. Reject an invalid parameter table at its own visit.
Stop before admitting an object that would exceed a per-proposal
staging cap and fail the action. Every object admitted for checking
counts in the block union even if its own contents fail. For example,
a matching 1048577-byte spec document within staging caps costs two
parts and fails DocumentBytes at that visit. Exceeding the
aggregate bound invalidates the block. Never truncate a traversal into
a successful posting. Check the new live
union on the action copy before posting. Revert removes its live entry
only. A cache or separate prefetch does not waive these checks. Bound
unsolicited, incomplete or incorrect transfers locally under 11.

For example, two attempted catalogs both
reach the same 1048577-byte Blob and each reaches a distinct 100-byte
Blob. These three objects contribute 1048777 bytes and four parts to
the attempt union even if the first posting rolls back on the next action.
Only the second proposal can remain live. A closure reaching exactly
StageBytes fits that test. One more byte fails it. With two individually
fitting closures whose union exceeds StageBytes, a producer must omit
at least one such attempt. Both old and newer readers reject a format-1
Problem inside a format-2 Shard and a mapping byte 01 even if the newer
reader has a private decoder. With an absent required Shard both wait.

### 2.2 Admission and state

08 tag 50 stores proposer, full Proposal and remaining proposal principal in space 15
by proposal ID. Charge ordinary fees, storage deposit and exactly 10000000000 base units
of proposal principal once. Require first appearance on this branch, checking past
successful postings as well as current records. 12 retains the branch history for this
check. Require one unused bit 0–31, no locked successor and active base. Keep proposal
states in increasing numeric bit order. Defined=0, Started=1, LockedIn=2. Initialize
window_start=start_height, yes=total=streak=0, lock and activation absent, refunded=false.
On terminal transition remove live state, free the bit and retain a replay receipt
`UpgradeReceipt = v, height:u64, proposal:Hash, outcome:u8` where 0 Active, 1 Failed,
2 Superseded, 3 Rejected. These are derived history, authenticated by replay of the
committed height. Use the height of removal, including for timeout (Failed) and
supersession at window close, neither of which sets BlockBody.transition. Retain the
activated rule chain. Keep a retiring space 15 leaf until
its last scheduled payment, then refund its storage deposit on deletion.

At dispatch use the baseline and active staging grammar and limits
after resolving any transition at h. Preflight §4 on that layout with
liabilities on the action copy through this step and the proposed mapping.
Keep B=P.base_rate, Q=P.last_target, frozen capacity inputs, historical
service and ordinary call facts from P. Use §6's admission bounds for Migration.
Failure is an unmet action predicate, with no proposal, bit or principal posted.

## 3. Windows and settlement

W=upgrade_window=2016. Boundaries are 1+kW, k≥0. Use half-open windows [start,start+W).
Both start_height and exclusive timeout_height must be boundaries. At submission h require
`h+W ≤ start_height < timeout_height ≤ h+27W` and `timeout_height−start_height ≤ 26W`.
Compare in u128 even when h+27W exceeds u64. Require the stored dates
and every possible posting, lock and activation height through
timeout_height+W to fit u64. activation_delay=1 window.

A table with the 10 rows UpgradeBootstrap and UpgradeStreak sets a
bootstrap period and the number of consecutive windows of sustained
support needed to lock. A table without them, and the tiny founding
profile for test networks, uses UpgradeBootstrap=0 and UpgradeStreak=1. At submission h require `h ≥ UpgradeBootstrap+1`,
so no proposal is posted or started during the bootstrap period, and
`timeout_height−start_height ≥ UpgradeStreak×W`, so the proposal can
complete UpgradeStreak windows before timeout. Either failure is an
unmet action predicate, with no proposal, bit or principal posted.

1. Count every work block. Snapshot P.supply for 07 before events.
   Resolve any transition, run 08 due entries including 10 postings,
   burn unresolved 05 deposits due at h and start Defined proposals with
   start_height=h. Remember this Started set for h before registrations,
   registration debits and transactions. A proposal posted at h cannot vote yet.
2. 06 Reveal has signals:u32 **after length and before author_auth**, covered by
   reveal-sign. Bit i is 1 shifted left by i. Permit a set bit only for the
   **same proposal ID** Started on that bit in A and still Started at h.
   Reject a stale mask even on bit reuse. The author may sign a fresh zero
   mask. No BlockBody signals field. After 06 Settlement step 6 postings
   add each accepted ordinary net G=D+C−K under 04 once to total of
   each proposal Started at h and to yes iff its bit is set. Use exact
   u128 sums. Standalone repairs have no vote. Abstention
   adds only to denominators. Work, registrations, omitted or failed edits,
   transactions, BlockPay, producer cuts and migrations add no votes.
3. Earlier private computation of votes or close must preserve all
   observable effects of this order. At the end of h after awards,
   if L=h+1 is a boundary evaluate the complete window
   for each Started proposal with window_start=L−W. Require total>0 for thresholds.
   First `10 × yes ≥ total` schedules one refund for L. A window with
   `100 × yes ≥ 90 × total` adds one to streak and any other complete
   window sets streak to zero. Lock qualification is streak ≥ UpgradeStreak,
   sustained support in that many consecutive complete windows of the
   proposal. Evaluate this final window **before** timeout.
4. If any qualify choose highest yes, then least proposal ID bytes. Record LockedIn
   now with lock=L, activation=L+W. Reserve this one successor. Close all other live
   proposals on that base (even Defined) as Superseded in bit order and schedule
   refunds for L unless already refunded. Include postings in this block.
   Otherwise fail each proposal reaching timeout at L, forfeiting any principal
   without a qualifying refund. Advance remaining Started window_start to L. Clear
   yes and total including the winner's and keep streak. A locked proposal retains the
   deciding window_start and streak and no longer votes.
5. Record each posting decision once in closing State. Set refunded=true on scheduling
   a refund, not again on payment. Schedule 08 event 3 or 4 for L, amount equal to
   remaining principal. At L pay proposer or burn via 07 and zero remaining principal.
   Do not delete a live leaf on early refund. A terminal proposal with no pending
   payment releases its storage deposit immediately. An activation consumes the locked
   state before new proposals can reuse the bit. Never process a boundary twice.

Take a funded posting at 3000 with start=6049 and timeout=8065.
Count accepted gains at 6049..8064 inclusive. At 8064 a result of
90000/100000 records lock=8065 and activation=10081. Pay the refund
at 8065. With 10000/100000 refund without lock and fail at timeout.
With 9000/100000 burn at 8065. With no improvements total=0. Neither
threshold passes and the same forfeiture applies if still outstanding.

Under UpgradeBootstrap=52560 and UpgradeStreak=3 the earliest posting
is at 52561, with earliest start 56449 and earliest timeout 62497.
With 90000/100000 in the windows from 56449, 58465 and 60481 it records
lock=62497 and activation=64513. With 90000/100000, 90000/100000 and
then 89999/100000 streak returns to zero at 62497 and three further
windows must qualify. A posting at 52561 with start=56449 and
timeout=60481 is refused, as is any posting at 52560 or earlier.

### Local signal preferences

A node keeps one local signal preference per principal and account
(`upgrade/set-signals`, stored in `governance/signals.json`). Each set
bit binds the proposal ID that held it, Defined or Started, at the
checked point the request names. The same ID must still hold the bit
on the pinned head. A reused bit with a different ID is stale-reference.
A bit with no votable proposal is invalid-argument. A zero mask clears
the preference. The effective preference (`upgrade/my-signals`) is the
set of recorded bits whose ID still holds a votable bit on the checked
head. A client votes by proposal ID, never by bit alone, and sends the
checked point of the list it showed. Locked proposals take no signal.

A preference is never a vote. A local reveal sets only bits Started
in its checked anchor and live map and present in the author account's
effective preference. Only the window close above counts accepted
gain, with the same refund, lock and zero-total rules.

`upgrade/signal-window(id, source)` reads one proposal at a selected
checked point. It returns that point and the voting bit for the exact
proposal ID, or not-found if the ID is unknown there. `live` holds the
consensus status, current counters and the lock and activation
schedule. `last_closed` holds the most recent completed window: its
accepted yes and total gain as decimal strings, its exclusive end, the
actual outcome and any principal refund or burn scheduled for that end.
`receipt` holds the removal height and terminal outcome and
distinguishes a timeout from an activation failure. A proposal
superseded before it starts has no completed window. Select an earlier
checked point to read an earlier tally or close. Replay derives these
records on each branch, including for a retired proposal after its bit
is reassigned.

## 4. Activation and fail-stop

Resolve explicit rejection under §5 first at activation. For the accepting path,
warn immediately on CLI, dashboard and MCP at lock if implementation support for
**any** selected semantics is missing. If support is still missing at activation,
stop before processing the block, serve the last checked state read-only
and report missing rules until upgraded. Never
infer support from the software version or silently keep old rules. Check data again
and re-evaluate compatibility against the actual parent. Known invalid definitions
cannot activate. Enforce 06 capacity. Verify this block under P's work definition in every outcome.
Keep difficulty history, work bounds, timing and 06 delivery settings
fixed through activation. Carry all four delivery exponents and unfinished
windows through all outcomes. Evaluate each observation under its origin
rules. The activation contributes one idle height. After a successful
migration derive 06 C(X) from the installed weights and masks.
Never reset capacity or treat a migration as a delivered regular
improvement. Only a successful Rules activation with a supported work
change can switch the function, from its first child under 06.
Rebuild key bindings on rollback. Retain original keys,
rates, claims, proof limits, deadlines, assigned credits, grants,
score locks, 08 event 1 returns and
dispute windows. Preserve seal counts, terms, old base periods, dispositions
and novelty history under 05 and 08. The incoming 07 transaction base rate B must be valid in the
successor. No implicit clamp. Every new format bumps its own version and
explicitly lists any accepted legacy objects. Honor 09 retirement only after
published notice and at least 52560 blocks of continued rotation under the
old rule. For a newly scheduled retirement require at submission
`notice ≥ timeout_height+W` (latest possible activation), `retire ≥ notice+52560`
and a recognized key_tag. This permits any qualifying window to lock the same bytes.
Announce at lock and again at notice. Preserve pending schedules and the published
treatment on later upgrades. Do not retire a key used for historical evidence verification.

#### Parent preflight

After the support and availability checks, recheck the selected contract,
the §2.1 commitments and all joint predicates against the **actual**
parent P, before due events or transactions. A bad copy
needs recovery. A provably invalid original posting invalidates that
history. Neither is parent drift. On a base change recheck 05 against
history through P. No retired post may return via the new base. Primes
denote successor values. For **every** proposal kind require

* active base and the permitted work continuity above, representable state and deadlines,
  preserved origin terms and executable historical claims (including
  08 §6.2, §6.5, §6.6, §6.7 and 14 §5), signing, storage and proof bounds,
* `BaseMin' ≤ P.base_rate ≤ BaseMax'` and
  `Floor' ≤ P.last_target ≤ TargetMax'`, even after retries or with short
  history. At P.improvements=0 check InitialTarget' against that demand
  range too.
* 06 Forward capacity on the resulting layout and for Migration both
  paths in §6, including accumulated growth since posting.

At each preflight height h check the successor trial starting at h+1.
It lands at h+TrialBlocks'. Require `h+TrialBlocks'+Maturity' ≤ 2^64−1`.
Check each retained deadline under its origin terms, including each
seal's original b and b+Maturity even on interruption. For policy 2
also require h+TrialBlocks′+28315 representable. At posting and
actual-parent preflight preserve every original pledge, lot, event,
reservation, order and service obligation. Check the immutable
allocation, permanent tests, interpreters, tokenizers and scorers,
both outcomes, and independent room for 53, 55, 58 and 59 including
proofs, authorities, deadlines, bytes, bills and 06 forward capacity.
Insufficiency at posting refuses admission. Missing data waits and
missing mandatory support stops read-only. Add no extra margin.

A known failure of any of these parent-dependent checks records Failed
**without** a comparison or migration charge. This includes ordinary
Rules and RuleData. Continue in the accepting domain with the old rules,
model, minimum and incoming B, I, Q and L of 06. For example posting BaseMax'=1
at B=1 fits this check. Activation at B=2 fails. P.last_target=20000 fails
TargetMax'=17180 even though a retry could halve demand. Equality at
either endpoint passes. Never clamp the incoming value.

For 14 keep the complete historical evidence and challenge path usable
through each original filing interval. Under policy 2 at h consider
anchors s in [max(0,h−16),h). For each S include its eligible stable
choices through s+16, even an arbitrarily old fallback, and recent
choices only through r+16. Use eligibility as known at S, with at
most 16×(2017+16) pairs. A uniform bound covering this superset and
the evidence grammar suffices. For earlier profiles at h enumerate
ancestor pairs R,S with R.height ≤ S.height < h ≤ R.height+16.
Include R if it satisfies 14 §3 at S and S's settled state has at least
one funded unexpired tab for an active provider with its then-bound
stake still live and unslashed in the preflight snapshot. Match the
original stake ID, owner and principal. A pending exit qualifies while
that principal remains intact. Use P at activation and the action
copy at posting. For ordinary growth check at registration with h=a
and the frozen 06 snapshot. Recheck each
growing prefix after transactions at its inclusion height. Ignore later
tab closure, rotation, exit or freeze.
Do not depend on observing an off-chain quote.

For each protected right, including bounty reveals and settlements,
preserve the standalone filing envelope. Check the action copy at
posting and P at activation, separately for each outcome. Cover every
single-action filing that fits at origin, including undisclosed inputs
up to the origin bounds. Let n be the full SignedTx length including
any sponsor and proofs. Preserve the signed byte cap (65536, or 196608
for 53 and 55) and room for one such transaction with enclosing framing
under BlockTx, BodyBytes and BlockBytes.

Under each applicable 08 §7 schedule require the maximum complete bill
`1000 + 16 × n + 1000 + e ≤ min(08.TxUnits, 07.FeeLimit)`.
Here e includes all units after intrinsic and dispatch. Use the larger
write bill where both verdicts must fit. Never sum alternative filings
or outcomes.

Preserve S's verification and cost version, 1:1 work, byte, Tx and
proof capacity. Under policy 2 use the 06 all-history V and resulting
layout price for the forward test. On earlier networks every
protected R is already inside 06's last 16
heights ending at P. With the same causal price contract here, reuse
that service maximum and the candidate price in 06 Forward capacity
including each §6 migration path with its work and applicable ceilings.
Keep the historical eligibility and proof checks above. Count this reserve
once. At posting and activation require each still exercisable 08
bounty ceiling to fit separately under its historical terms on either
outcome, even after decay. The one-tenth test applies only at opening.
Judge compatibility from committed terms independently of local support. Preflight
historical proof work, bytes and deadlines at origin prices. The
ordinary 03 check price determines local roles, never the reach of
a protected claim. At settlement count actual jobs instead. Competing transactions
can still crowd out a filing. No change may extinguish a prior window
or silently convert work.

All scheduled outcomes consume LockedIn, emit §2.2's receipt at the
activation height, release the bit for reuse in that block and delete
the terminal 15 leaf, returning its storage deposit. Lock qualification
already scheduled any principal refund, paid by activation. Require zero
remaining. Never duplicate, reclaim or burn it again. Revert all of these
effects with the height. Missing support or data produces **no** outcome.

On success install next_rules atomically. At **every** scheduled outcome
including Failed and Rejected require empty registrations and no ordinary
improvement. Expire every unfinished start. Keep registration burns.
Under policy 2 preserve pledge return dates and allow no repair or
coverage page at this height. Preserve 06 I, Q and success heights L.
Set r=h and start j=0 on the child. Keep each
assigned seal's scheduled b even on interruption. Apply 05 eligibility and
retirement. Settle transactions, BlockPay and tips as usual. No R, cut or signal.
On rollback restore upgrade state, deposits, history, catalog, domain,
trial, post indexes and any prepared transition.

```text
Transition = version:u16=2, proposal:Hash, artifact:option<Hash>, outcome:u8, rules:Hash, model:Hash,
             minimum:u128
```

06 BlockBody.transition is Some(`H("transition", NBE(Transition))`) exactly at a scheduled
activation, including preflight failure, failed migration or explicit rejection.
Use §2.2 codes 0 Active, 1 Failed (known drift of **any** kind or scored
migration loss) or 3 Rejected only. Reject version 1 and outcome 2.
For an ordinary failure with proposal, retained rules and retained model
respectively 32 copies of 01, 03 and 04, minimum 11, concatenate hex
`0200`, 01×32, `0001`, 03×32, 04×32, `0b`, 00×15 (116 bytes).
For a migration replace the absent artifact byte 00 with 01 and the
32-byte artifact, then encode the outcome (148 bytes in total). Comparison 0
occurs exactly when scoring ran. Use the proposal artifact unchanged and the
resulting rules ID, manifest ID and 04 minimum. Outside scheduled activation
require transition=None. Recompute from parent, catalog and branch.
No block ID enters its own preimage.

#### Scheduled outcome blocks

A follower assembles the child of a parent that schedules an outcome
(a configured rejection or the activation of a locked proposal) from
peer copies like any other block: header and body, with no detached
payloads, since a transition carries no registrations or improvement.
Replay then checks it fully and selection runs as usual. Resolve the
domain first under §5. The old domain's child of the activation parent
is another branch. The parent's schedule fixes the reading. A configured
rejection and a failure keep the prior rules. A header naming the locked
successor is read under the successor's checked rules. A failed
migration still carries its comparison rows, so a nonzero item count
under the prior rules takes the migration shape. Other rules,
parameters, pool or guards are invalid at that height. Bound the body
by the parent's transition replay bounds. Replay alone decides which
outcome applies and confirms the commitment. A node reports an outcome
it does not support, and a transition commitment where none is
scheduled, as unsupported and accepts neither child.

A retained sibling for 08 §6.5 resolves its grammar from the named
parent and any checked activation before its body is decoded.
Retention prepares a scheduled activation the same way replay does
and charges its memory and catalog writes in the same plan. Validate
the mined header with receipt checks disabled and identify the sibling
by its framed header ID. For an active regular sibling derive the
comparison count and row span from the frozen landing schedule. A body
that matches the header body ID but exceeds the selected body limit is
invalid. When a filing uses the retained input, the compact filing
verifier opens and authenticates the named active row.

#### Node handling of missing support

Treat a switch in either direction between a plain table and the
founding table as an unsupported parameter change. Apply the same
rule to any change of founding terms. Require all seventeen fixed
rows and 07 Maturity to remain identical between founding tables
and preserve the required filing capacity.

Keep all §2.1 admission checks. For an unsupported parameter change
retain the predecessor's settlement terms, including vesting, during
staging. On the accepting path refuse activation as `Unsupported`
before parent preflight.

At lock, node status, start information and the startup report name
the activation and any unsupported selected parameters. The retired
AuthorVesting variant (§2) has no deferred-support path here. Interfaces show
an accepted upgrade and a selected split in every node state, including
next to a finality conflict and in the read-only stop. With the tip at
the activation parent and support still missing, the node keeps checked
reads and stop. It refuses local, training and preference effects as
unsupported, and its producer prepares no block.

A follower decides this from its own checked state. When the checked
parent of the next block schedules an outcome this software does not
support and the selected history does not reject it, no child of that
parent can be checked locally, whatever a peer sends. End the candidate
at that parent as if no peer advertised more. Its checked prefix goes
through the usual selection and finality checks, so a follower that
starts two blocks before the activation publishes the activation parent
and the node stops read-only for missing rules. A peer's claim alone
ends nothing. Any other unsupported child keeps the candidate waiting
for another source.

## 5. Splits

Explicit human rejection selects another network definition at the activation boundary.
The accepting branch keeps its fork ID. For rejection compute
`H("fork-id", NBE(v, network:u32, old_fork:u32, activation:u64, proposal:Hash, counter:u32))`.
Use the first four digest bytes LE from the least counter starting at zero yielding a
nonzero ID distinct from all ancestor IDs. Fail on exhaustion. Pin the full digest in
configuration, reject ambiguous assignments and keep unknown configurations separate.
Record outcome Rejected, retain prior rules and free the bit. No vote on that branch is
needed. Resolve Net before checking signatures. On rejection discard pending
old-domain transactions and training. Re-sign open off-chain tab totals on
the rejecting fork. Warn before the split about unpaid service. Original
totals remain valid in their original domain. Only historical evidence
under its ancestor rules, such as a 14 receipt, can accompany a fresh
branch submission. It never authorizes a new old-domain debit.

For the tiny Net `4e54310000000000`, activation 10081 and proposal
01×32, counter zero gives
`b6a6182fc1fb0c429fdffff49778f898564ffcfb0f6bb3a84c9ef3b091030a6c`.
With only fork zero in history, use wire Net `4e543100b6a6182f`.
Use the selected domain from 10081, including for 10082 registrations
and any retries. Check the full split digest under 11. Apply 06 work
choice separately within each selected history. Never rank one split
against the other.

### Local rejection

`nacre upgrade reject <proposal> --at <At>` runs with the node
stopped, on a private terminal, at the activation parent of the
scheduled successor. It derives the split digest from the network,
current fork, activation and proposal and checks the whole selection
as the archive would. It shows the parent, the old and new domain, the
discarded old-domain work, unpaid service and the open tab totals that
need new signatures. Only the complete lowercase digest confirms. The
decision makes no ledger debit.

Save the archive's earlier splits followed by the new rejection in
`governance/splits.json`. That is the selection just checked. A fresh
replay derives every split digest from fork zero, so the file must hold
the whole selection. A saved decisions file must be a prefix of that
selection, else refuse the rejection as stale-reference. An archive
that selected a split before any local decision was saved gets its
first decisions file this way. A different decision for the same
activation is stale. Recording the same selection again only finishes
an interrupted cleanup. Write and sync the decision before removing the
stopped archive's queued old-domain governance and wallet submissions.
Keep protected training material and retained job records for recovery
and inspection under their existing branch bindings.

A split selection covers the whole history from genesis. A new archive
adopts the pinned decisions. The archive's selected history must agree
with the recorded selection before the node or a stopped-node signing
command can use it. An existing archive with a different selection
refuses to start, so its old-domain jobs and training never resume.
The operator replays into a fresh data directory with the same genesis
inputs and the recorded `governance/splits.json`. On startup mark an
active follower from another domain failed with wrong-branch, so it
cannot run or block a follower in the selected domain.

Fresh replay joins the topic of the configured history from genesis,
identified by the full split digest. Common-prefix blocks and local
handles use the domain of the checked publication until activation.
Publication across the boundary switches local authority and retires
the prior domain's active follower before another request can use it.
Tab owners refuse a total signed in another domain.

## 6. Migration

Contributors may use recipe replay and distillation off chain. Bind **one** exact candidate
before lock. There is one consensus model, no parallel edits, migration subsidy or second
source of gain. Validators never train.

```text
Migration = v, old_rules:Hash, candidate:Hash, transform:Hash, comparison:Hash,
            inventory:Hash, staging_bytes:u64, staging_parts:u64, mapping:u8
```

ID `H("migration", Migration)`. old_rules must match base_rules. candidate is the complete
02 Manifest ID. transform names `H("migration-transform", raw)` of the exact transformation
description under §2's document bounds. comparison is the predecessor RuleSet ID fixing one
05 base Pool, tokenizer, policy, gain unit and 03 contract usable on both layouts. Require
supported comparison and 02 address mappings before lock. inventory is the 00 Merkle
root over NBE (chunk_hash:Hash,raw_length:u32) in strictly increasing digest order for
all distinct nonsynthesized candidate chunks. Derive lengths from manifest, reject
ambiguous lengths. Stage the manifest then chunks in inventory order under §2.1 before
submission. Require staging_bytes and staging_parts exactly their aggregate encoded lengths
and part counts for the Manifest and inventoried Chunk records under §2.1,
excluding the Migration and transform themselves. Those objects and all
other dependencies still enter the §2.1 closure. Use the same verified
inventory at posting and activation. No PayloadUnit bound applies to
staging_bytes. Check the original staging verdict on its own history,
without posting or charging the objects a second time.
mapping=0 replaces the full model, preserves ledger, supply, monetary state,
I, Q, L, work history and locks, and sets minimum=min(old minimum,new 04 size). No other
state transformation or training dependency is allowed. Reserve and disable
mapping 1 for oversized staged migrations pending the phase 9 checkpoint format.
Reject every nonzero mapping.

For policy 2 at posting and actual-parent preflight require at most
four uncovered permanent tests for the exact candidate under 06.
Use the predecessor base and migration seed for the 1552-row pair.
Check every guard, D≥8×se without shrink credit or growth charge,
and complete permanent coverage. Charge the full measured attempt even on failure. Only
success installs the model, lowers the minimum where applicable,
records passing coverage and clears prior findings. Process later
findings on that resolved baseline. No repair payment for migration.

For policy 2 in the checks below use w=M, the position cost plus both panels
including loads and the candidate test tail. Price worst panels and
four candidate A at posting, actual prescribed panels and uncovered
tests at measurement. Require M≤UnbondedBudget even when backed and
retain d+1, the one-unit raw and position limits, and staging with
no vocabulary exemption. For each outcome X separately require
`M+2p(X)+4A(X)+1073741824+max(V,L(X)+J_X(32767))` within the
applicable parent ceiling, using the 06 prices in place of the
original forward sum. Use predecessor limits on failure and both
on success. Preserve standalone 3B′ and all other forward guarantees.

Let O be §2.2's installed baseline at posting and P.model at activation.
Require the exact old rules, compatible parent and a representable transition
within 02/06. Use the same position accounting as a structural replacement, including
all changed, added, removed, reshaped or remapped positions, config differences and old
plus new bytes. Apply no vocabulary exemption on migration. No implicit copy reads. Charge positions even on failed comparison.
For both possible measured outcomes apply these checks at posting
and again before attempting the comparison at activation. Keep the
checked parent's frozen capacity inputs and service history. Use predecessor
ceilings for failure, both predecessor and successor ceilings for success.

1. For the mandatory job alone require 06's one-unit migration test
   even if a signer is available. Count d=|D|+Cfg from 02 (R empty)
   and b the sum of both raw lengths in D, absent side zero. Require
   d ≤ 32768 and b ≤ 17179869184. Detached edit bytes are zero.
   There is no 04 operation, destination, declaration, factor, product,
   structural-cell or payload test on this replacement. Require
   `w = 1073741824 × d + price(O) + price(candidate) ≤ 300000000000000`.
   Include loads and manifest hashing on both sides under the common
   comparison contract. Use 06 worst panels at posting and exact
   prescribed draw charges including generation reserves at activation.
2. Separately test forward room on **each** outcome L (O or candidate)
   under the applicable live ceilings computed from the parent.
   Require d+1 positions, b plus both lengths of the shortest field
   in 06 Forward capacity, room for its minimal edit including the
   76-byte payload and all framing, and
   `w + 2×panel(L) + 1073741824 + max(service(P),job(L)) ≤ ScoreBudget`.
   Here panel is worst, job is the same 32767-input service on L.
   Keep the other 06 forward and §4 historical checks. Do not apply
   UnbondedBudget to this sum or add the two paths together.
3. At settlement charge only the actual attempt and performed jobs
   including bounty and dispute evaluations. Even a measured loss
   consumes d, b and w and requires the rows. A failed posting check
   prevents admission. Known drift under §4 gives Failed at activation
   without attempting the job. Missing bytes stay pending.

At launch d=4095 and two initial worst panels charge 267271338457088
on either result. Including a minimal comparison and a protected
16339945549728 job reserves 546486723436448 against 720000000000000.
Also leave 24 field bytes and 76 payload bytes. At d=32768, even
when w fits, a live one-unit position budget fails d+1.

For a boundary test start at launch, unchanged for 16 heights, one
unit throughout. Replace every field with distinct nonsynthesized
chunks and change only MTP F from 512 to 11264 in Config. This gives
1094910848 cells, 16982 fields, d=16983, b=6579297280, a 632854-byte
manifest and 84616 bytes of Chunk framing. The inventory including
manifest is 4380360862 bytes in 16983 parts, above 4 GiB. Require
the complete closure to fit 8 GiB, 2000000 objects and 2100000 parts.
With worst panels 131437182843904 and 140367509847040, w=290040050087936.
With service prices 16339945549728 and 25270272552864 the forward
sums are 569255435067296 on loss and 596046416076704 on success.
Both fit. Test each counter at equality and one over in isolation,
both measured outcomes, a smaller actual draw and parent drift.

Draw on the pinned predecessor base Pool alone with
`H("migration-draw", NBE(v, Net, proposal_id:Hash, parent_id:Hash))`
using P.id. Require every guard and `D ≥ 8 × se` under 05 paired rounding
without floor, shrink credit or growth charge, even on a larger
approved replacement. Exact equality at se=0 qualifies. Missing
bytes are pending. A measured loss records Failed with old rules, layout
and minimum. Success records Active and installs mapping 0. Both require
the comparison rows, 06 keyless full checks or mining proof, liability and private checks.
Apply the same one-item dispute and rollback rules. Recompute on every
branch and bind by §4.

## Answer credit activation

**Off by rule.** This draft supplies no activation approval or
measurement result. Run the 15 private pilot in shadow with no payment or effect
on the active ledger, capacity, demand or votes. Repeat under
independent load without project operators. Require the complete 15 gate and existing
03 and 06 gates, including the comparison below. Publish the
preregistered criteria, raw measurement references, failures, costs,
uncertainty and independent review. Test the complete registry
together. Hold each family failing its own gate at share zero.
Require a nonempty passing set and every joint gate for the
exact proposed set under 15. Passing tests alone cannot activate payment.

### Prepared profile and selectors (§2)

For a new network prepare support only after those checks. Pin the
accepted measurement report as a nonempty raw UTF-8 document under
DocumentBytes with ID H("upgrade-spec", raw). Name that exact ID
in the prepared 10 definition at freeze. **There is no approved ID
in this draft.** Without that pin no enabling bridge is admissible.
Do not include the resulting rule or definition IDs in the report.
The report records the pilot inputs independently of the later
network's IDs. Nodes check its pinned bytes. Empirical judgments
belong to review before freeze and signaling, never to a local
validator's clock, machine or interpretation of results.

Use the following complete selector set for both prepared and
active rules. Hash all definition files afresh under §2. Keep
the same prepared pins through enablement. The definition of each
changed file covers both modes. Keep §§2–2.1 predecessor-only checks.

| File numbers | Format.version |
|---|---:|
| 01 | 3 |
| 02, 14 | 5 |
| 03 | 6 |
| 04 | 7 |
| 00, 05, 06, 07, 08, 09, 11, 12, 13, 15 | 8 |
| 10 | 9 |

| Selected objects | Prepared, disabled | Active |
|---|---|---|
| 06 registry, OutcomeEnabled, 05 policy | 176 rows, 0, 0 | 176 rows, 1, 1 |
| Problem, Shard, Suites / Pool | 2 / 2 | 2 / 3 |
| Draw, Scores / exam-result, ItemDispute | 1 / 2 | 2 / 3 |
| Registry profile / Plan | absent | 2 / 2 |
| BlockHeader, BlockBody, Commitment, Reveal and their versioned preimages | 6 | 7 |
| Tx, SignedTx / action 55 payload | 1 / ItemDispute 2 | 2 / Filing 1 |
| TxProof, ReceiptProof / Ancestry | 2 / 6 | 3 / 7 |
| 11 data protocol and Hello / ComparisonProof | 7 / 1 | 7 / 2 |

The base 162-row table of Version 6 has no OutcomeEnabled row.
Its authority policy reads that row as 0. Settlement proofs bound to
that table select SignedTx 1 and proof version 2 with the table's own
caps. Both 176-row profiles keep their explicit rows and checks.

Require prepared genesis with OutcomeEnabled=0, policy 0 and
bridge=None. No enabled genesis. Retain all other versions, including
RuleSet and Formats 1, Transition 2, the 01–04 profile pairs, 03
arithmetic and cost selectors, 07 RewardTable 2, ledger spaces,
State, work and parameter codecs. The 06 construction and checker charge is
external to the scorer bundle. A reader must distinguish legacy
and prepared by authenticated rules even where object versions
agree. Recompute the 06 tables, both network source pins, format
and rule roots, genesis records and replay vectors together under
§2 before freeze. Include prepared, active, failed and rejected
paths and reorgs across enablement. Do not edit historical fixtures
into apparent evidence or use them as current pins.

### Enabling Rules proposal (§§2–4)

Only the prepared predecessor can admit this specific change of
measurement. Use Rules, artifact=None, one successor with the
active column above, no change to architecture, tokenizer, scorer
bundle, work, monetary rules or other parameters. In §2.1 the
prepared grammar admits exactly the two 06.Version triples under
their respective columns. Change only that triple and OutcomeEnabled
in the table. Reject a mixed profile at the charged visit. In particular
preserve the old families, keys and quotas on first enablement.
Require exact loss buckets and Suites ID. Select Pool 3
with the fixed 05 profile. The approved report and prepared
definition must identify the exact predecessor and successor
Pool IDs, tokenizer, scorer, ordered registry including disabled
families, generator versions, fixed tables, weights, difficulty
and cost settings tested. Pin these values alongside
the evidence digest and require equality. No stored paid tasks
or keys and no new staged edge to generated material.

Keep membership-only RuleData within one column, bridge=None.
Preserve the registry, streams, rendering, tests, bounds,
weights and level rule byte for byte. No policy downgrade or
other measurement conversion.

### Registry growth and comparison

Use an ordinary Rules proposal with artifact=None also for
active-to-active registry changes. Preserve the active column,
parameter table, loss buckets, Suites and all unrelated rules.
Require a new 15 report, the exact approved successor roster
and weights, and predecessor staging support under §2.1 for
those pins, the definitions and each (ID,version,class).
For new semantics require the corresponding staging support
upgrade first. No execution of proposal text or late binding
to local generators. Recheck registration, replay, work, byte,
filing and migration limits on the proposed mix before voting.

Keep existing IDs in order, even while disabled. Append new
IDs in numeric order with positive generator versions. Require
a strictly higher version on any change to construction,
reference tables, challenge, class, rendering or checking for
an existing ID. Require 05 normalization across all enabled
entries on every addition, version or enablement change.
An unchanged share flag may therefore get a different fraction.
Test the full proposed registry together, including held-off
families. Enable only the exact independently confirmed set.
No admission by membership change, pilot result alone or local
allowlist.

On both enablement and a registry change require RuleSet.bridge=Some of
`H("exam-bridge", NBE(ExamBridge))`, a 100-byte object of 11
kind 73. Authorize this exact selector and edge for both
changes under the prepared staging grammar. No other Some value is enabled.

```text
ExamBridge = 1:u16, prior:Hash, pool:Hash, evidence:Hash,
             numerator:u8=1, denominator:u8=1
```

Require prior=base_rules (history link), pool=successor Pool ID,
evidence=the report ID pinned for this change (kind 43). Include the
bridge among the §2 direct roots. Visit its pool and evidence
as typed edges, charging each distinct (kind,id) once. Include
the 05 difference, rights and sourcing report in the successor
spec document. Require the complete 05 staging review, including
clean-room provenance for generator and audit sources. Verify
the approved formal profile, definition hashes, tokenizer mapping,
bounds and stored guard paths. For Pool 3 follow only its existing
catalog edges. Generate no paid instance at staging. Apply all
§2.1 object, byte, part, proposal, attempted block and live-union
limits. Verify the approved report covers the proposed policy,
complete registry and level settings before signaling. Require availability
through activation and archive all inputs for replay.

Compare frozen checkpoints on common sources under both schedules
before lock-in. Publish changed gain and acceptance rates, transfer
and the effect on demand and signals. Convert raw ticks 1:1 with
05 endpoint rounding. Preserve Floor, shrink credit, growth charge,
demand history, existing vetoes and signaling treatment. No retroactive adjustment
or gain on switching. Require normal admission, public review,
gain signaling, lock and delay under §3. Only a successful scheduled
transition selects the active column, including for its block and
transactions. No runtime switch, pool swap or passing pilot alone
turns payments on. No regular draw at transition. On Failed or
Rejected keep the predecessor column. Apply §5 domain selection.

The legacy §2.1 predecessor matches its own exact pins and cannot
stage this Pool, parameter change or bridge. A running network
needs previously authorized staging support for the exact prepared
grammar and evidence pin before the enabling proposal. This draft
does not manufacture such a path on an unprepared chain.

### Compatibility and migration (§§4 and 6)

At posting and activation check the actual parent and **each**
resulting path as above. Require support for outstanding policy,
registry, levels, scale, bands, original proofs and claims. On
membership changes preserve the Plan and evidence clock. On
first enablement start all levels and scale at zero. On a
successful registry change carry levels by ID even through
disablement and version changes. Start new IDs at zero. Clear
answer observations and use scale zero until the next ordinary
06 update. At posting and activation preflight this successor
Plan and retain the old schedule on any unsuccessful path. Preserve all
delivery windows and multipliers, including the finality lag.
Expire outstanding attempts on every scheduled outcome. Apply
§4 drift, missing-data and unsupported-rule handling unchanged.

The four ordinary delivery updates always run at the 06 update
height X, with or without a transition. The Plan update follows them
on X's installed layout, rules, service history and updated k_S(X).
A successful enablement or registry change at h installs the
prescribed Plan and clears the answer records. If h is itself an
update height X, that update is consumed and the next Plan update is
the following window's X. A transition at X−1 still has its update at
X, on the new terms. One at X+1 follows the update at X. Every other
scheduled outcome leaves the clock exactly as it was: membership-only
RuleData, a failed or rejected activation, a failed preflight and a
lost migration. A due update at X then runs once, on the installed
path. A successful migration that changes the layout keeps the clock
and its evidence. Only the price of a later update reads the new
layout. Refuse a policy downgrade. Policy 0 has no clock and records
nothing.

The parent used at posting and at activation supplies its checked
Plan from its outcome clock. An active parent without a checked Plan
for the same registry leaves the preflight pending. Never infer a
failed preflight from missing local state. Price both layouts under
the predecessor rules on the parent's checked schedule. Price the
candidate under the successor rules, and a rules change without a
candidate, on the schedule a successful outcome would install: the
same Plan for an unchanged registry, levels carried by ID at scale
zero after a registry change and the initial Plan at first
enablement. Check the candidate under the predecessor terms first,
with the same two measured small panels. An over-budget candidate
fails there. Policy 0 keeps the small panel.

An ordinary policy-1 landing selects its decoding first, then stages
its header under the schedule frozen at its trial's anchor, including
the comparison count, bond rule and versioned work. A rowless block
keeps the zero-row path.

Keep migration separate. Use the predecessor small panel on both
sides, including all guards and the one-unit test, even under active
policy 1. In the §6 forward sum use the worst scheduled Pᵣ on the
resulting layout on each path, plus the same migration work and
higher protected service. Check the scheduled comparison bytes
and forward position too. Retain the separate P₀ post-decay check.
Require corresponding forward room on ordinary Rules and RuleData
changes. No qualifying difficulty observation or regular reward on either path.

## Parameters

| Name | Value | Range | Unit |
|---|---:|---|---|
| upgrade_window | 2016 | fixed | blocks |
| lock_in_threshold | 90 | fixed | percent |
| refund_threshold | 10 | fixed | percent |
| max_timeout | 26 | fixed | windows |
| activation_delay | 1 | fixed | windows |
| proposal_deposit | 10000000000 | fixed | units |
| min_rotation_window | 52560 | fixed | blocks |
| DocumentBytes | 1048576 | fixed | bytes |
| StageBytes | 8589934592 | 8589934592–35184372088832 | bytes |
| StageObjects | 2000000 | 2000000–536870912 | objects |
| StageParts | 2100000 | 2100000–570425344 | parts |

The founding table fixes UpgradeBootstrap=52560 blocks and
UpgradeStreak=3 windows among the fixed rows of the 16 Founding catalog.
Its tiny profile, for test networks only, fixes 0 and 1 instead.
No other table carries them and no upgrade adds, drops or changes them.

Each network fixes its stage limits at genesis within these ranges. Require the
actual genesis inventory and a populated start candidate with active
dependencies to fit together. Test live and reverted unions. Raise limits
through a measured 10 upgrade before a larger closure needs them.

## Open

- Measure staging, replay and rollback under publisher loss on the running network. Test first-seen
  indexing, simultaneous windows, reorgs across lock and rejection, and terminal deposits.
- Larger migrations are deferred to phase 9. They require a prior Rules upgrade with
  authenticated checkpoints, per-block work and byte caps, rollback and atomic switch.
  A measurement bridge likewise requires a prior typed profile and 05 evidence.
