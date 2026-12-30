# 15 Incentive analysis

Status: v8 (conditional exam profile inactive)

## 1. Scope and evidence

This register defines tests and measurements. It grants no validation exceptions.
U denotes deterministic vectors, I an integration rehearsal, S a simulation or measured
scenario. Each row has an owner in the cited spec and a proposed test family
`inc_<row>_<slug>`. Keep deterministic outcomes separate from distributions and unknowns.
An economic conclusion holds only under its reported assumptions. A simulation cannot
establish an unconditional safety, profitability, inclusion or liveness guarantee.

Use only permitted disposable software fixtures and aggregate measurement records here.
The 13 clean-room boundary also applies to audits, agent experiments and bounty tests.
Report trials by Net, branch, catalog, hardware, software version, horizon and observed
coverage. Preserve failures, denominators, censoring, missing data and uncertainty.

## 2. Test register

| # | Exposure | Predicate or limitation | Required check |
|---:|---|---|---|
| 1 | Tailoring to a known draw | 06 commits at a..c. The block ID at s fixes the delay input. Authors can know the base, and posters can share text early. | U/I verify A, a, j, stamps, c, View, delay ends, seed, K descendants, publication from f and landing only at b. Reject late registrations. Measure disclosure before c, private training and collusion. |
| 2 | Seed or same-block priority selection | Registration height precedes seeded ties. A producer may withhold a solution at s. The draw takes the block ID, never the RandomX output. | U reproduce deduplication and core order with alternative signatures. I/S vary competing inputs, reorgs at s, delay, private leads and best-of-k. Report admission, gain and payment deltas for null and useful cases. |
| 3 | Many attempts, selective openings | 05 uncertainty is conditional. Stamps cost work on every attempt. Each registered attempt consumes one live author turn plus any burn at enrollment. | S record attempted, committed, admitted, opened, included and unobserved counts, rare effects, correlated families, actual fees and outcomes on independent panels. |
| 4 | In-pool fitting and poisoning | 05 additions can affect one trial only. Exact novelty and deposits cannot establish rights or held-out transfer. | U/I test seal attempt counts, digest, tokenizer, open windows, duplicates, retirement and novelty rollback below. S audit provenance, copying, withheld opens, poisoning, leakage and forfeiture. Run [public pool fitting](#public-pool-fitting) on the proposed base. |
| 5 | Abstention, refusal, short or canned behavior | 05 has graded outcomes and relative per-kind guards. Some safety and long-horizon behavior is audit only. | U exercise the exact inequalities below including answerable coverage and accuracy, clean recovery and generation boundaries. I audit both unsafe action and over-refusal. |
| 6 | Double counting | 05 assigns one family weight across related checks. Guards add no points. | U verify family grouping, fixed quotas, alternative valid paths, zero observations, covariance handling and one paid contribution per family. |
| 7 | Quantization divergence | 03 integer scoring governs edits. FP8 and 4-bit serving quality is audited. | I compare clean and patched exports, fixed divisors and grouped keys after growth, routing and MTP verification. Publish drift and 14 mismatch rates separately from acceptance. |
| 8 | Damage then repair | Each gain compares adjacent accepted prefixes on one 05 panel. Outside policy 2 there is no historical-best veto or clawback. Under founding safety there is no general historical-best veto, but a first verified positive association seizes the edit's unpaid 27 lots and any still-held 29 pledge under [16 collection](16-safety.md#collection-and-funding). | U/I check every guard at both steps. Audit durability against earlier checkpoints and report both payments even when a regression escaped detection. Under policy 2 run the seizure cases of [16 Money vectors](16-safety-vectors.md#money). |
| 9 | Padding followed by pruning | 04 charges all net additions, including idle slots, on the preceding prefix. Only a new low earns shrink credit. Regrowth leaves the low in place. | U test every prefix, split additions, first release, sub-unit remainder, regrowth, repeated shrink, new low, exempt 10 migration and rollback. Check 07 payouts and 10 weight from removable capacity, including draft and disabled rows. |
| 10 | Split or merge | Fixed-panel endpoint quality telescopes. Floors, guards, reservation conflicts, size truncation, stamps and 07 rounding affect eligibility and proceeds. | U/S compare only legal trajectories. Check one cut per block regardless of edit count. Hold endpoints and panel fixed first, then vary order ties, selection, fees, cross-height timing and panels. Record net proceeds and rejection counts. |
| 11 | Copying an opening | 06 binds original author and admitted signed commit. 04 excludes conflicts and unchanged models. Later independent recommitment has no general ownership guarantee. | U/I check copied opening cannot redirect reward, mismatched author fails, only a selected opening can exclude a conflicting one, unchanged state fails. Separately observe later eligible commitments. |
| 12 | Reservation withholding | Only listed openings conflict. Burn at registration. | U/I spend, rotate, revoke and exhaust a session between a and b. Skip unfunded entries at enrollment. Keep prior burns even on None. Omit a stale, silent or revoked earlier entry and land a later one. Verify exact root, order, expiry, cancellation and reorg. |
| 13 | Multiple identities | 07 splits R less one cut by ordered G with integer remainders. 10 sums accepted G per mask. | U/S compare equal total G and identical masks for equal signal weight. Measure per-author caps, simultaneous tie order, rounding and fees separately. Test the residual example below. |
| 14 | Misstated gains | Validators recompute statistics, credit, growth charge, guards, demand, net block gain, last_target and improvement count. Cumulative gain is derived. | U/I change each reported field independently, check flat-size gains and any intermediate regression, verify rejection and compare cold replay to cached results. Light and trusted history disclose skipped checks. |
| 15 | Backend disagreement | 03 and 04 fix rounding, overflow, numerical validity and ties. Device failure alone cannot decide validity. | U/I require CPU, CUDA and Metal equality including exact group accumulation, one rounding per output, ties and invalid inputs. Check all 32 RandomX bytes across engines. Fall back to the reference on backend error or disagreement and report it. |
| 16 | Verification burden | 02/03/06 bound positions, bytes, products and raw work. 08 meters transaction work separately. | U/I test each cap and one over. Check n=0, isolated migration on either result, forward reserve, loads, full guards, cold replay, reverted bounty scoring, adverse disputes and attempted staging. Verify no cache discount. Test every Grow axis, global tile exemption, staged h, narrow high channels and simultaneous dataset builds. |
| 17 | Withheld bytes or censored reveals | Missing data stays pending without work credit. A producer can omit an improvement through b. | I withhold then restore bodies, seals, payloads and rows. Distinguish bad copies from committed defects. Rebuild on advancing P. Measure omission of more expensive qualifying packages. Test omitted winners, competing successes and orphaned draw inputs. |
| 18 | Transaction selection and diversion | 06 and 08 fix order and three roots. The producer gets BlockPay, one cut and all tips. Outside policy 2 awards use 17. Under founding safety producer, reporter and finder credits use 17 and author awards use separate revocable 27 lots with event 5. Mining principal uses 26. Each has 21 events. | U/I test optional first filing, sender order, numeric lane and nonce, Tx ID ties, sponsor depletion, duplicates, reverts, empty lists and wrong paths. Check dual roles, award coalescing, separate grant returns, unlock and undo. Under policy 2 check that no author lot coalesces with a 17 credit. |
| 19 | History replacement | Greatest checked chainwork wins within the selected split, least tip ID on ties. Local finality pins payments and edits together. | I/S partition and heal. Test shorter heavier chains, greater gain with less work, equal work, replacement of high-cut blocks, competing key ancestors, replay from genesis and trusted anchors, proof at descendant 24 and pinned conflicts. Stop on conflict. Verify exact undo and maturity on reversible forks. |
| 20 | Provider output or billing mismatch | 14 checks authenticated claims at a position under the historical key and profile. It cannot prove engine identity. | U/I test both hashes, complete output, stop and billing contradictions, greedy ties, seeded interval edges, zero mass, expired evidence, rotation, unbonding, repeat position, consumed stake and rollback. Measure false positives by codec, including a narrower historical Release after growth. |
| 21 | Client nonpayment or duplicate redemption | 14 serializes responses, delegates a fixed tab key and permits one redemption of a submitted signed total. | I exercise lost acknowledgment, concurrent clients, restart, top-up, account rotation, stale total, one redemption, grace boundary, split, censorship and reorg. Report exposed service and lost payment separately. |
| 22 | Sponsor selection or withholding | 08 commits one bounded objective test. A hash cannot establish fairness or timely availability. | U/I exercise invalid tests, ineligible or third tags, deadline collision, late inclusion, work overflow, reveal revert, gain ties, no qualifiers, equal no-reveal shares and empty refund. Report sponsor-selection and censorship risk. |
| 23 | Coordinated signaling | Every work block advances 10 windows. Only accepted G counts. Neither payment nor producer share gives signals. A set bit requires the same proposal Started at A and h. | U/I/S check abstention, bit reuse, zero masks, simultaneous successors, no-gain timeout, refunds, unknown rules, explicit rejection, historical claims and replay protection. Measure coordination and delegation. |
| 24 | Producer absence or selective inclusion | Every block settles. A producer skipping costly improvements retains BlockPay and tips but forgoes the cut. | I/S measure independent work and inclusion by class during zero-tip start-up, low demand and long improvement droughts. Compare omitted improvements, withheld proofs, cut capture, side payments, delay, stale blocks, revenue and costs. |
| 25 | Publisher or archive exit | Replay needs authenticated work, trials, bodies, receipts, novelty history, catalogs and migration inputs. Relay offers no persistence guarantee. | I/S remove original publishers, seeds, relays and archives. Resume parts and rebuild a snapshot from independent peers. Replay failed receipts, seal counts, dispositions, work keys and dispute lookback. Report missing objects, storage growth, bandwidth and costs. |
| 26 | Exhaustion or non-durable gain | 06 retry demand stops at Floor. A rotating draw can show gains while unseen quality stays flat. | U/I/S test separate work and gain adjustments, short history, drought, retry floor, work-only fallback, exhausted headroom, automatic adjustment before growth, one-trial additions and base activation. Compare accumulated gains to common-panel endpoint scores. |
| 27 | False item or private sample leakage | 06 requires a mining proof only for positive collateral. A private sample can miss a lie. | U/I corrupt either endpoint of each row type, including changes invisible to gain. Check shared endpoints, path, count, position and draw. Vary parent and post-Tx free principal independently around 07 required = max(ScoreBond, BondFactor × (BlockPay + R + tips)). Compare positive-lock samples with all-item audit. With rows and zero lock check all 1544 pairs per comparison without randomness including migration loss. Corrupt an unsampled guard of the bonded control. Require detection at zero, no forfeiture or share. Reject and relay mismatches. |
| 28 | Dispute suppression or profitable fraud | A timely proof invalidates the block and suffix. Only a surviving same-parent replacement can collect. | U/I undo the original lock, intervening payments and edits. Check last reversible tip, late proof, sibling RandomX and mining grant, gross liability without duplicating the cut, backing, copied claims, wrong position, duplicates, orphaned filings, both verdict costs, missing inputs, zero bond and origin terms. S measure relay, replacement censorship, collection, net loss and independent coverage. |
| 29 | Dependence on a provisional result | 06 requires the exact final model on P, first child position and all 04 checks. A producer may omit or displace either. | U/I run all 06 Chaining vectors, including a sibling filing through the child. S measure copied work, withholding, deliberate wrong predictions, competing children, censorship and correlated losses by controller. |
| 30 | Pool capture and unpaid work | 07 pays a group's one author. Private allocation, provenance and common control are unverifiable. | U/I test sponsorship, fees, turn expiry, bounty, signals, lost payouts and reversal. S compare payout promises to receipts, shared operators, concentration, side payments and access to early models. |

### Generated answer risks

| Exposure | Required check |
|---|---|
| Fitting the generator | Train only on each public algorithm. Test repeats, collisions, narrow arithmetic, lookup and partial programs, ticket copying, early scans and transfer to unrelated real examples. |
| Registry selection | Try duplicate families, split one field across IDs, exploit a favorable pilot subset and change an opcode without a version. Require fixed pins, joins, new evidence and the measured comparison. |
| Steering the step | Split contributors, suppress a scarce field, front-load temporary success, withhold around both window ends and omit strong baselines. Compare common control with independent release. |
| Steering capacity | Try unused context, repeated data, withheld wins, alternating growth and cuts. Measure the actual retained gain and missed landings. |
| False history | Change an unsampled ID with unchanged verdict. Withhold a page, sibling suffix or last-descendant proof. Test independent replay, timely exclusion and separate collection. |

**Step choice.** A common level with a three-quarter quorum
would allow progress despite a minority of stalled fields.
With 32 families, suppressing the 24th qualifying family could
keep all 32 easy. Rushing the same vote could move eight weak
fields to harder jobs without evidence. A holdout outside the
pivotal set would have no direct effect. Test that alternative
using ceil(3M/4) qualifying families under the same evidence
windows and capacity test.

Use per-family steps. A withheld result cannot directly deny
another field its success count. A weak field can remain easy
indefinitely. Unlike a quorum, even a lone specialist can have
reason to delay its own step. Capacity is shared. Rushing an
expensive step can reduce other samples or deny room for their
steps. Rotating the visit order cannot ensure room. Omitting
a whole landing can still affect all families.

**Withholding can pay.** Keeping a family weak never raises
its weight. Later losses cannot undo a step. At 95 qualifying
heights in the second window a producer can omit the last
qualifying landing. A group can keep baseline success below
12 of 16 by delaying an edit. Either may preserve profitable
easy-only improvements or allow demand to fall. A specialist
can instead accelerate a step by front-loading temporary gains.

For example take all 32 enabled, r=8, all other scores flat,
C=K=0, guards passing and demand at Floor. Take 24 wins
among the first 64 jobs of a class 0 family and 24 among the
next 64, no losses. At level zero D=3145728 exceeds 2887223.
After the step only the first 64 remain at factor 1. With no
change on factor 2, D=1572864 misses 2050911. Alone the first
result takes the entire author pool and the second cannot land.
Measure the frequency of these counts and net profit after costs.

Only the first checked baseline counts, once per surviving height,
with two windows, a checking lag, fixed thresholds and no
per-contributor state. A later disclosure cannot improve the
committed edit for the known seed. A registered omission forfeits
the attempt and any burn. A withheld private edit may cost no burn.
Lost cuts, competition and decay can outweigh the advantage. None
guarantees that. Compare total net proceeds over the withheld and
subsequent windows, including lost opportunities, control of
inclusion, orphaned work and payouts on both sides of the step.

## 3. Deterministic reference checks

- For 06 use identical parent ancestry and W across full and light runs.
  Check the key at 2048, 2049, 4096 and 4097, and histories differing
  at 1984 or only after it. Use a changed nonce and a changed authority.
  For W=8 a low LE word of 2^61−1 passes and 2^61 fails, regardless
  of the remaining bytes. A low block ID alone never suffices.
- For 01–04 verify the preservation map before writes on every supported
  axis. Check a useful fixed-size edit, growth with an independent
  useful write and a guard-only edit at D=0. Run the
  [04 size examples](04-edits.md#size-examples). Test S one below,
  at and one above GrowthCells, both ceilings, exact cubes and adjacent
  integers, and D just below, equal to and one above K on growth.
  At launch 5124 added cells cost one tick and 5125 cost two.
  Reprice later edits after omission, including disjoint additions.
  Under 16 reject standalone growth even at high D. Check unchanged
  size at D=0 and a record reduction with zero credit and gain in the
  [16 landing vectors](16-safety-vectors.md#landing).
- One tick is the raw 05 Q32.32 unit. Require 05 upward-rounded stratum variances and
  ceiling root. On each matched panel require `sum_child+n×margin ≥ sum_parent` for
  each guard separately in higher-is-better units. Margins are 42949673 for each loss
  kind 0–6, 21474836 for each graded kind 7–16 and zero for clean recovery, forced
  calibration accuracy, answerable coverage and accuracy separately, and each generation
  kind 17–24. Require numerical validity and exact accelerated draft verification.
  Use 04 D≥0 and its strict shrink/positive credit condition at D=0. Require
  a positive u64 `G=D+C−K ≥ 4295+8×se` and all guards. Keep both
  size terms outside uncertainty. At se=2 the boundary is 4311 net
  ticks. No guard borrows another's slack. No extra quality-only
  floor for credited pruning.
- The first launch slot release saves 786945 cells and earns 614 ticks.
  At se=0 even one record release still needs D≥3681. Before the first success, demands at
  d=0..3 are 17180, 8590, 4295, 4295. Work-only retry at 07.FreeTrial=3
  is independent of reaching Floor. Failed trials keep registration burns but have no gain or R. BlockPay, fees, tips, due events and settlements continue.
- For rows 1 and 4 take four seals at 499 and four at 500. Check
  groups a=500 and 501, four total opens at 503 from either group,
  reuse, failed attempts, duplicate novelty, mismatch and non-opening
  burns, returns at 617 and 618, activation, reorg and retry. A fifth
  attempt at 500 is invalid even after a failure. The later draw at
  505 cannot replace 504. Check settlements at 517 and 518 only.
- Exercise 06 on branch replacements at registration, draw, delivery
  boundaries and pinning. With the window ending at 144 verify the
  old multipliers through 167, eight synthetic unit observations
  doubling only the observed resource at 168, first new start 169,
  landing 186. Seven units hold, three halve above one. Use all 06
  Delivery vectors. Test a zero-effect repair extension and a positive
  change lost to rounding. Compare the 06 keyless and funded windows
  for identical points. Never credit idle, late, size-only, auxiliary
  or migration work. Check all-zero gain vectors, active and inactive
  low-rank updates, productive Copy and Zero, split registrations,
  actual encoded value bounds and large sparse recovery per 06. Test a cut after
  registration, protected obligations and a switch without reset.
  These are controller inputs in isolation. For a funded history first
  establish mature funding. Start the keyless case without a grant. Open a bounty at 500, reject a tag
  deadline of 517, accept 518 with reveal by 534, test both through
  decay, old rules and rollback.
- For rows 9–12 combine global and local width, depth, attention and
  slots with activations and a useful write. Compare direct tuple maps
  with every neutral intermediate. Test independent layer winners,
  overlapping reservations, stale Copy, opted-in Replace after a
  write, overwritten progress and rescore after omission. Never let a
  later win substitute a different draw or mutate a sealed payload.
- Arithmetic-only payout check for rows 10 and 13. For five author units and qualifying
  gains in ratio 1:1:2, 07 pays 1,1,3. Splitting the last weight into two equal
  qualifying records in positions three and four gives 2,1,1,1. The last two together
  get two. Hold masks fixed to reproduce identical signal totals. Do not infer equal
  net income from equal gain.
- For row 18 the 08 transfer at B=1 with tip 11 bills 346128,
  burns ceil(346128/1000000) = 1 and with R=0 credits 25000011 to the producer for unlock
  at h+100. A block without rows locks zero. For a funded scored migration without tips
  at 10081 lock 1000000. Pin after checking 10105 and return at 10106.
  Separately, a 14 violation on a 100000000001-unit provider stake pays
  50000000000 and burns 50000000001. Escrow return and fees are separate.
- For earlier profiles, on the first no-burn, no-tip landing at 18 pay 25048225 to the
  producer and 337577 to the single author. Check supply 450385802
  and unlock at 118. At larger capacity use the two-author arithmetic
  vector of 07 and check coalescing after division, including a pool
  author who is also producer. Under founding safety work-only
  enrollment needs funded AuthorPledge principal even at genesis,
  which has no funds, so no paid landing occurs at 18. Use the
  [16 Money vectors](16-safety-vectors.md#money) instead: the split at
  R=385802 with the fund levy, the genesis funding case, enrollment and
  acceptance at b=200 with the pledge return at 2217, and the seven-part
  schedule of the 27 lot.
- For row 28 at Peak without tips, 10050000000 posted minus 2512500000
  paid to the reporter leaves 7537500000 burned. With 11 units in tips lock
  10050000022, pay 2512500005 and burn 7537500017. Test the rising
  tail, copied and self-reported claims, separate fee reserve, loss
  of 100000 on equality and one-unit funding shortfalls. Undo orphaned
  awards. Only the forfeiture net of reporter payment burns on mismatch.

- Test 08 §6.7 and 13 unattended mining. Refuse signing with the
  wallet, under a changed payout, over remaining principal or after
  revocation. Exercise one and 25 concurrent locks, the extra parent
  balance for continuous wins, the last funded scorer departing and
  recapitalization from matured payments. Test a stolen mining key
  across competing siblings, an owner also reporting and an exhausted
  grant. Sum forfeitures on the surviving branch, never beyond limit.
  Check 06 recovery vectors including first-use exhaustion and
  distinguish missed awards from principal. Replay 13's close at 509,
  replacement before pinning with 533 and a subsequent grant. Compare
  the exposure history against checked 42, 43 and 55 effects, including
  a filing absent from the miner's log.
- Run the 06 backlog matrix including overlapping registration groups,
  rowless load, cuts, delayed events and proofs, two packages and loss
  of the oldest required input. Record exact load and independent
  operators per role, including 12 archive/check failure cases.

### Selection across starts

Run 06 Registration vectors including 100/118/136 in 04. With delays
complete, starts 1..11 can know their draws through height 17. Try the
same author and identical payload separately across all eleven. Permit
only the first live turn per author. Distinct authors may use identical
payloads, subject to all limits and stamps. Compare with recipe variants.
Test a first silent copy of the hidden field. It blocks no other author
and cannot open under another author's salt and context. At 19 on seed
input 6 test inclusion and omission at 18 and multiple compatible subsets
there. Recompute all affected baselines even for strict disjoint edits.
Replay a changed View, a replacement seed and a poster withholding text.
Check fresh author permission on a changed draw.

Before examining outcomes freeze matched policies and independent
unseen loss, graded and guard panels under 05. Compare first eligible
opening to best of 2..11, later retries, producer omissions and alternate
live parents, at equal total attempted compute and elapsed time. Include
fees, stamps, idle turns, failed and censored attempts. Record paired
selected-minus-control differences in public and unseen gain, their
gap, payout net of costs, inclusion and guard failures. Cluster uncertainty
by controller and related edit family. Report unobserved attempts and
unknown control separately and bound sensitivity to both. Measure copying and timing of early disclosure, including on replacement forks.

### Shared results and failure costs

Count a provisional handoff once when another contributor verifies
and uses a distinct result for the next change. Record dependency
hashes and acknowledgments in the experiment. Exclude private steps,
parallel proposals and duplicate recipients. Count a settled dependent
round when the next group's edit lands on the required result.
Record actual use separately. Consensus can check a match without
proving who trained on what. Count retained rounds on the surviving
branch after the dispute window. Report fresh starts trained after
observing settlement separately from predictions confirmed later.

For 86400/600=144 nominal work intervals, one success each, default
18-height trials, no interruptions and a filled pipeline, use this
arithmetic. Assume the launch layout, useful fixed-layout changes,
enough distinct authors, funds, bandwidth, checking and audits. Set
all four multipliers equal to k for comparison only. The last two
columns **assume** k serial handoffs per interval, including across
groups. A handoff time includes training, transfer, verification and
use. No rule derives that speed from k.

| k | Wait for landing before next start, rounds/day | Chained settled rounds/day | Seconds per example handoff | Provisional handoffs/day |
|---:|---:|---:|---:|---:|
| 1 | 8 | 144 | 600 | 144 |
| 64 | 8 | 144 | 9.375 | 9216 |
| 4096 | 8 | 144 | 0.146484375 | 589824 |

One previous result can be confirmed per block on a path. There
are still at most 144 regular draws per nominal day at target.
From genesis through 144 at most 127 landings include the root,
so at most 126 consecutive links. Pinning follows each landing by
24 checked descendants. Waiting for pinning before each
new start would take 24+18 heights per round. Use actual gaps in
measurements. At one second per handoff the serial path permits
at most 86400 per day. At the fastest example rate even 1 MiB per
handoff takes about 6.83 MiB/s before overhead. The 06 single-group
cost and competing-load cases apply independently of these handoffs.

Fail the oldest outstanding group as in 07. With one group per start, at most
18k example handoffs are exposed including the root (18, 1152,
73728 respectively). This is scenario arithmetic. Private work
has no protocol bound. With competing children at steady k_R=k
the count bound including the origin is 133, 8449 and 540673.
At 1100 each that would burn at most 146300, 9293900 and 594740300
units respectively. Distinguish burns already paid, wasted compute,
missed awards, lost mining time, restored balances and actual grant
collection. Report honest and deliberately withheld parents separately.
An independent 0.99 probability of success conditional on an intact
input gives 0.99^18 ≈ 0.8345 for 18 in sequence. Do not extrapolate
that assumption to correlated failures or steady throughput.

Test a late contradiction separately. Process a proof of a bad
parent at t with descendant 24 before pinning. In the single-path
example up to 25 landed blocks from t through t+24 are removed,
and up to 17 further starts through t+24 may have work in flight.
Replay the surviving history. Burns originating on the removed
suffix disappear there. Earlier enrollments can survive and lose
their attempts. Only a valid 08 replacement filing can collect.
The 17-start figure alone does not bound reorganization costs.

Before the run record the pool's proposed division, controller
overlap and access to provisional data. Compare this policy, waiting
for landing and a matched synchronous training run at equal attempted
compute, data access, hardware and elapsed time. Include missed
cutoffs, grants, failures, retries, unused work, publisher exits,
private forks, structural pauses and changes in every allowance.
Measure retained gain on independent unseen loss and graded panels
per day and per attempted unit, guards, dependency depth, tail
latency, bytes, stale rates, audit coverage, concentration of pay and
signals and actual collection. Faster exchange alone proves no gain.

### Minority omissions and recovery

At fixed launch size take the 06 fully populated single-comparison
arithmetic case. Keep u_S constant within the window, use 404352
positions per draw, no other work unless specified. For B=2^32 points the two thresholds
are 34359738368 and 17179869184 points. Round at each height first.

| u_S | Points per win | 144 wins | 143 wins | 126 wins |
|---:|---:|---:|---:|---:|
| 4 | 238670082 | 34368491808 | 34129821726 | 30072430332 |
| 8 | 119335041 | 17184245904 | 17064910863 | 15036215166 |

At four, one omission changes a rise to a hold. At eight it changes a
hold to a cut. A miss at the first opportunity with no matching carry
or alternative, 17 failed predictions and a fresh landing at t+18
gives the last column. Eight omissions spaced every 18 heights from
window start can leave zero in this scenario. With 144 independent
full B observations it takes 141 omissions to force a cut. A work
share of 1/18 does not guarantee control of those heights.

Repeat at (u_S,u_D,u_P,u_R)=(4,8,2,1) and (8,8,2,1) using one dense
Replace per win. With 143 wins D,P,R total 37363266512, 77175521280,
153545080832. With 126 wins they total 32921479584, 68000808960,
135291469824. D now holds in the longer interruption while P and R
still rise. Test shorter graded draws, cuts between start and landing,
unequal author and producer shares and a timely reversal of the miss.
Apply only after the 06 lag. Verify exponents and pending observations.

Register a separate None fallback on a free author turn before each
cutoff, or start a fresh independent path periodically. Compare with
the same budget spent on one path. For a missed root replaced by an
equal model and equal counted work, expect the full column. If only
the next result restores the predicted path, test one lost observation.
Recompute every actual fallback's score and points. No credit for the
omitted attempt, no assumed inclusion, no automatic change of terms.
Before signing display the number of attempts and burns at risk per 13. Measure losses
by controller including random and targeted omissions, displacement
by competing first edits and extra edits changing P.model. A producer
omitting all success loses the cut (48225 on the first win, 625000000
at Peak) but keeps BlockPay and included tips. A different success
at the same ordinal can leave the cut unchanged, with zero extra
protocol penalty. Track costs, fees and personal shares separately.

### Limits on delivery

* Some adds 32 bytes over None. At most one conditional edit fits
  per block because it must run first. A prediction of the first
  edit's result fails if later edits change the final model. A child
  can predict the combined result instead. Test both at higher slot
  counts. Equal results from another source and unchanged carries
  match. No condition proves which author supplied a training input.
* No maximum run or recursive enrollment check applies. Registration
  needs no earlier submission. Competing attempts consume scaled counts
  and bytes. Occupied authors, deadlines, growth flushes and transitions
  can break a run. Subsequent attempts can still pay after a known miss.
* Capacity measures qualifying net delivery. For example, take one
  qualifying registration per block, one productive destination
  and no others. At constant k_R each height gives the larger of
  1/(4k_R) and 1/(65536k_R) registration units before rounding.
  At 1, 64 and 4096 this yields exactly 36, 0.5625 and 0.0087890625
  equivalent heights in 144. Only the first doubles. The other two
  halve. The daily examples compare settings without asserting that
  this workload earns them. Each other resource has its own test.
* No new fixed cap on net model size or score work replaces 06's
  delivery rules. The 01 axes, 00 field widths, 04 operation and
  byte limits at actual multipliers, one 05 panel and finite evidence,
  06 budgets, 07 funding and 24-descendant dispute window remain.
  Full checking, custody and timely independent coverage must scale.
  Local relay, API and sampler limits confer no right to skip them.
  Report actual limiting resources, even on runs with no missed links.

### Generated answer reference checks

* Rebuild single jobs and full expansions in different orders from
  the same delayed seed. Require identical inputs, unshown tests,
  replies, verdicts and draw commitments. Test each domain field,
  the grid ends, last sparse swap, signed extremes, maximum factor
  and a substituted generator. Reject paid inventory, supplied keys
  and a changed Plan. A changed View changes Draw even when seed
  and generated inputs agree.
* Construct successes directly from the formal rules. Require zero
  for a table of shown outputs with one fallback, overflow on an
  unchosen arm, wrong source ticket, protected write, copied query
  without value, duplicate key, wrong stop or one excess decoded
  byte. Change only a stored guard failure to success. Require zero
  gain and no change in uncertainty. Reverse it and require a veto.
* For 4..31 exercise every 05 field with extreme inputs,
  shortest witnesses and single errors in each part. Include a
  false polynomial agreeing at all but one point, a forged proof
  parent, a reversed directed step, a feasible suboptimum, a
  nonprimitive balance, a bad dimension, a stop symbol in the
  middle, tied alignments, half-unit interest, duplicate rows,
  ambiguous parses, century dates and a wrong optimal tie.
* Reproduce 05's single-family, two-length and combined cases. Include
  half ticks of both signs, zero variance and marginal telescoping.
  Lose one net success among 64 and then two. Equality passes the
  first veto boundary. The second fails even with a compensating win
  in another length. Reproduce the 07 remainder and 08 bills.
* Exercise all 32, a single enabled family, retrieval off, mixed
  levels and supported additions across a count-prefix boundary.
  At constant success fractions require unchanged total utility.
  Reject empty enablement, duplicate or reused IDs, unsupported
  versions, substitutions at a valid position and wrong class
  quotas. Restore suspended levels after re-enablement.
* Test 11 and 12 successes in just one family. Compare 95 and 96
  heights in each window, unrelated extra edits, an old start at
  the new step, missing history, a measurement break, no capacity
  for the next step, saturation at 7, a cut to zero and recovery.
  Demand byte-identical weights throughout. Undo the update on an
  alternative branch and reproduce it only from that branch's inputs.
  Test simultaneous eligibility when only one step fits, cyclic
  order, a skipped costly step and a later cheaper step.
* Reproduce 06's packing, delivery and timing cases. Compare exact
  and one-short limits on score, bytes, positions and grants. Recheck
  the growing prefix after a cut. Reject a substituted scale at
  landing. Test chained predictions, migration loss and reserve on
  every transition path.

## 4. Measurements and open gates

An eight-SE threshold is a consensus predicate. It supplies no distribution-free false-pass
rate or lower bound on attempts. For a statistical check on aggregate differences alone,
take a stratum of 3000 families with 2999 differences of +20000 raw and one of −59980000.
The sum is zero. A uniform 300-family sample omits the outlier with probability 0.9
before finite-grid effects. With other strata unchanged that draw gives D=6000 and se=0
and meets the loss guard. This calculation illustrates sampling uncertainty only.
Selection can also increase a genuinely positive candidate's margin or payout.

For positive score locks consider lies fixed before private draws. In a group of N with b
bad positions and s distinct uniform checks, a checker misses all with
probability C(N−b,s)/C(N,s), zero for s>N−b. Multiply within each
sampled comparison across independent strata, average the products over
all q-subsets of the n comparisons, then multiply across independent
timely checkers. With 30/940, 2/60, 16/512 and 1/32, one lie in a
fixed regular package escapes c identical checkers with probability
at most (1−q/(32n))^c. Count a shared lie only once. The following
examples assume no other jobs reducing q.

| n | q | Escape with 32 | c for ≤10^−6 per fixed false block |
|---:|---:|---:|---:|
| 1 | 1 | 0.362 | 436 |
| 8 | 4 | 0.604 | 878 |
| 23 | 1 | 0.957 | 10162 |
| 389 | 1 | 0.997 | 171969 |

Test an additional 96 independent audit operators, each privately
checking **every comparison** with 235 short, 15 long, 128 graded,
seven ordinary generation and one retrieval, without replacement
within each set. Reproduce histories and inject wrong IDs with correct
verdict. This covers one quarter of each class. Escape of a particular
lie is at most 0.75^96 ≈ 1.014×10^−12, or 5.33×10^−8 by union bound
for 52560 fixed candidates. For some unvisited pair-position in one
block use min(1,1544n × 0.75^96). For risk ε over D tested positions
or attempts require at least ceil(log(ε/D)/log(0.75)) such independent
audits, or measure stronger coverage. Count orphan and private attempts.
Replication of hardware under one controller adds no independence.
Neither k, bonds nor sample paths prove this coverage.

Use 2400 s as a reaction test (120 receipt, 1200 audit, 120 relay,
480 proof, 480 spare). With independent exponential 600 s gaps the
chance of 24 descendants in that time is about 9.88×10^−12 from
Poisson mean four. This ignores private leads. Test surprise
publication, censorship, partitions, selective part service, demand
padding, operator exit, queue flooding and burst recovery. A miss or
loss of auditors is a safety risk even while k rises. A full operator
can require complete replay or wait. Samplers must disclose trust and
halt on disagreement. No coverage oracle adjusts chain validity.

Vary c and the fraction, correlate seeds and outages, vary attempts,
stall and partition peers, withhold data, copy claims and censor proof or
filing separately. Count effective checkers, successful propagation,
replacement, collection and costs. Let p be escape through finality, V
the realizable false gain, q conditional collection given rejection and
L the net loss after any recovered reporter share. Test whether
`p × V < (1−p) × q × L` before costs, including external gains. No deterrence from
collateral is possible at L=0. Sample misses alone cannot estimate p.
With rows and zero collateral s=N. One completing honest validator
detects any lie. Test full-load sync and denial of service through
repeated zero-lock scoring, including after start-up.

### Production and participation

At zero tips 120 drought blocks pay 30 NACRE gross and 52560 pay
13140. At Peak and one improvement per 12 blocks producers average
about 0.77083 NACRE per block before tips. For a price p per coin
and cost c per retained block at independent honest work above credible
opposing capacity, require `p × (BlockPay + reliable tips)/100000000 ≥ c`
for drought break-even. Include stale work, energy, hardware, capital
and validation costs. The cut is unreliable. Measure the value at risk
before finality separately. BlockPay is fixed at genesis with no 10
upgrade path. No market price or honest majority is assured.

Compare the probability of winning and retaining a carrying block times
its producer award, less incremental scoring cost and lock risk, with
the same measure for omitting the improvement. At first success with
zero tips and extra costs set to zero the probability ratio must exceed
25000000/25048225 (about 99.81%) for inclusion to pay more. At Peak the
producer gets 26 times the empty payment. Test deliberate replacement,
private mining, combined author and producer roles, rebates and selection
of the cheapest qualifying subset. Compare simulated cuts of 0, 1/16,
1/8 and 1/4 at equal tips and draws. Record omitted registrations,
packages, actual sizes, delay, inclusion, cost and concentration.

Apply the 06 network measurements to actual independent control, outside dedicated
work share and switchable capacity, sustained laptop versus desktop rates
and costs in both modes. The altered salt and program schedule require
adaptation. They cannot exclude specialized hardware or pooled mining.
Test hot and cold key changes, header floods and full sync alongside
03 on ordinary machines. Track full-check participation as storage and
score work grow. Test simultaneous 144 draws/day, low utilization
and adversarial increases through multiple delivery windows. Publish
actual inclusion and audit shortfalls. No upgrade gates automatic k.

Before a run publish scenarios, sample sizes, stopping rules, acceptable failure and
delay limits, hardware and network assumptions, baseline and uncertainty method.
Use paired conditions where possible. Publish empirical distributions including tails,
rates per attempt and per group, best-of-k curves, payment changes, costs and missing
observations. Treat unobserved attempts as unknown. Report public and unseen results
separately. Never extrapolate zero observed failures to universal success.

| Gate | Evidence before passing |
|---|---|
| Deterministic U/I checks | Exact prescribed bits, decisions, roots, burns and transfers on all supported targets. Any unresolved mismatch blocks that feature. |
| Phase 2 measurement | Predeclare 05 transfer criterion and run selective-opening and rare-effect comparisons. Proposed minimum is gain above two SE separately on unseen loss and graded panels with no observed aggregate tool-guard decline. Disclose overlap and uncertainty. |
| Work and inclusion on the running network | With project operators absent measure independent RandomX participation, convergence, settlement, censorship and profitability through droughts. Compare attempts with inclusions for payments, proofs, registrations, reveals, improvements, seals and opens. Test crowded windows and withheld solutions. |
| Delay and recovery on the running network | Require convergence at s before credible private delay completion after a head start. Require the slower of K burial and honest delay plus scoring, assembly, propagation, retries and mining to fit through b with measured margin. Test b−s=13 intervals, cold verification and distinct sibling costs, private leads, replay, partitions and storage under 06. |
| Score checks on the running network | Predeclare tolerable escape, time to reorg, minimum independent coverage and loss relative to fraud value. Measure producer, sample, full, audit, dispute and zero-lock paths. Require the inequality above for reliance on collateral. Change settings only through 10 within their ranges. |
| Phases 5–7 | Predeclare acceptable codec mismatch, service exposure, delivery, capacity, retention and economic limits. Compare results and uncertainty to those limits. Report overshoot and residual risk. Repeat after any relevant change. Independent review and fuzzing were not done before the founding network started and remain open. |

The founding network started without devnet or public testnet results.
A failed or unmeasured 06 measurement is an open risk. No timing, adoption or
economic threshold changes block validity. Measurement on the running network
must precede reliance. Record unresolved coverage and risks in the paper. Revisit the
register at every milestone and add a rule, owner and test for each new exposure.
Run the phase 7 public bounty program on the running network.

### Public pool fitting

For each proposed base Pool test whether deliberate fitting can repeatedly
earn material author awards without improving the same skill on unseen
projects. Run this review under 10 in addition to the phase 2 measurements
and the separate [answer credit pilot](#answer-credit-pilot).

1. **Register the experiment before training.** Publish the exact Pool,
   checkpoints, strategies, independent replications, attempt and group
   counts, stopping rules and rising compute budgets per controller over
   a fixed horizon. Preregister the work unit, material author payout
   threshold per attempted unit, repeatability across runs, required
   power for both payout and transfer tests, and simultaneous uncertainty
   limits across comparisons. Account for rare wins and selective openings.
2. **Match the work.** From identical checkpoints compare ordinary training
   on independent eligible data with deliberate fitting of public loss
   windows, graded prompts and labels, and both together. Match total
   attempted compute at each budget, including search, discarded candidates
   and previews. Use the same trial opportunities and competition. Exercise
   first eligible and [selective openings](#selection-across-starts).
   Test the original exam and policy 1 at zero and positive scales as
   delivered compute rises. Use shadow histories for inactive rules.
   Apply the actual registration, draw, inclusion, scoring and settlement
   rules in each history. Count attempted, committed, admitted, opened,
   withheld and included edits. Report unknown attempts, total work,
   awards, burns, fees, costs and net proceeds per attempt and per group.
   Include attempts earning zero.
3. **Keep the test unseen.** Before training have independent reviewers
   commit digests and scoring plans for fresh, sealed, project-disjoint
   loss, graded and guard panels. Exclude these projects, related families,
   variants and templates from the public Pool, training, selection,
   generators and guards. Check provenance and overlap under 05. Before
   opening any panel freeze the adjacent models for every paid edit, from
   its actual accepted prefix to the result of that edit alone. Score both
   endpoints on identical unseen inputs and retire disclosed panels.
   Publish paired public and unseen effects for each arm and their differences.
4. **Separate the paid gains.** Group paid edits with positive public
   loss reduction and those with positive graded gain separately, using
   the 05 components before combined rounding. Include mixed wins in
   each applicable group. Within each, separately test edits needing no
   answer credit. These pass the original 05 per-edit test on the same
   base rows with unchanged C and K. This includes every paid edit
   at zero scale. Test public-only wins separately for loss and for graded
   behavior, including positive scale with all generated answers tied.
   Count an award once in totals and disclose group overlap. This grouping
   never reprices an edit. Keep strategies, compute budgets, scales and
   opening policies separate so unrelated gains cannot offset a failure.
5. **Decide for each fitting group.** For repeatable material payouts
   require paired mean improvement **greater than two clustered standard
   errors** on the matching unseen component, with no observed aggregate
   tool-guard decline. Use the 05 mix and average edit pairs equally.
   Measure parent minus child mean token loss for prediction and child
   minus parent graded score for behavior. Report unseen tool success
   for kinds 19 and 20 separately and together.
   Cluster by source project and independent training run, preserving
   shared endpoints, inputs and controller dependence. Use the registered
   simultaneous limits as well. A powered, replicated failure rejects
   the Pool even if ordinary training or generated answers improve.
   A group can also pass if adequately powered replications put the
   upper confidence bound for fitting payouts below the material threshold.
   A zero observed count alone cannot establish that bound. Hold missing,
   underpowered, inconclusive or contaminated evidence for retest on fresh
   panels. Require every fitting group to pass.

**Review checks.** With other conditions met, repeatable loss-only awards
with flat unseen loss fail even alongside large generated gains elsewhere.
Repeat for graded-only awards. A matched transferable control at three
clustered standard errors with flat tool guards passes the transfer check.
Equality at two or a tool decline fails it. A powered run excluding material
fitting payouts can pass with no paid pairs. An empty underpowered run or
a leaked panel requires retest. Replay historical draws, awards and fork
rollback byte for byte with the review outside validation.

### Generated answer coverage

For active panels replace 1544 by the actual R in the position
union bound. Add every (family, e) to the within-comparison
hypergeometric product. Sample at least 1/32 in each, so the
fixed-lie upper bound (1−q/(32n))^c still applies for equal q.
For n=q=1 and 32 independent timely operators this is about 0.362.
Use actual q by operator when budgets differ. Count a shared lie
once. Include a separate private audit by each of 96 independent
timely operators of every comparison, adding ceil(z/4) positions
without replacement in each new stratum of size z to the original
quarter checks. The fixed-lie miss bound is 0.75^96, about
1.014×10^−12. Multiply by actual opportunities, including orphans
and private attempts, and cap at one. Test correlated control and
data access. Sampling saves forward work only. Every full validator
still consumes all bytes, regenerates all answer jobs, checks
every history and recomputes all statistics.

### Answer credit pilot

Run first on a private pilot network in shadow, without live
payments. Repeat under independent load without project
operators. Keep a separate simulated history for each condition.
Require all gates below on both runs, in addition to the existing
03 and 06 gates. Preregister hypotheses, sample sizes, stopping
rules, hardware, controller and source grouping, costs, tolerances,
multiplicity treatment and uncertainty method. Publish all
denominators, missing outcomes, failures, uncertainty, costs and
independent review. Use one joint pilot with all 32 families
at equal shares in shadow from the outset. Repeat with the whole
candidate registry at each change. Exercise every family and
each 05 shortcut in the same histories. No sequential field
rollout.

Require a family to pass its own transfer tests on both networks.
A failed, missing or inconclusive result holds that family at
share zero. Freeze the intersection of passing IDs. Publish
the all-family results including aggregate failures. Confirm
the exact nonempty set and its renormalized shares on independent
runs and fresh panels under all gates below on both networks.
Keep excluded fields under unpaid observation. Any further
exclusion needs fresh confirmation of the resulting set.
No search for a favorable subset. Failed common checks or
missing joint evidence for the proposed profile keep payment
off. A report never changes a live share. Use 10.

1. **Reproduction.** Require bit agreement across independent
   implementations and all supported backends for every input,
   model output ID, typed verdict, late failure, statistic, step,
   payout, root, proof and rollback. Include activation, rejection,
   migration, changed Views, invented same-verdict tokens, full
   and sampled paths, both filing results and evidence through
   descendant 24. Any unresolved mismatch fails.
2. **Power and selection.** Use ≥10000 attempts per condition,
   groups of ≤100. Match initial checkpoints and attempted compute
   across the original exam, fixed levels, the quorum alternative
   and the proposed per-family rule. Use the same fixed shares
   on all answer arms. Include null, rare damage, ties,
   correlated projects, reversals and small durable effects. Compare
   first eligible with best of 2..11 starts, withheld openings,
   competing seed blocks and parent subsets. Report acceptance,
   power, damage, gain and payment per attempt and per group.
   Require the preregistered power and false-acceptance limits.
3. **Transfer.** Use at least three disjoint 2016-height intervals
   with positive-scale landings. At each boundary compare frozen
   checkpoints with the preceding checkpoint on fresh, independently
   sealed panels. Commit source digests and scoring plans before
   training. Withhold whole projects, templates and related families
   from training, selection, generators and guards until models
   freeze. Check provenance and overlap by 05. Retire on disclosure.
   Include the 05 unseen audit, fresh seeds outside the paid draws
   and ≥64 unseen **stored** real tasks in each registered field
   per interval (≥2048 for the initial registry). Match the actual
   operation, including each subtask. Require independent human
   or eligible public originals outside the generator construction.
   Score one exact bit per stored family under preregistered checks.
   Include unseen kind 0 text, both general and field-specific.
   No audit item enters consensus.

   Test separately all accepted edits that need answer credit.
   Require positive net weighted answer change and failure of
   the original 05 per-edit test on the same base rows with the
   same C and K. Freeze adjacent endpoints. For each enabled k
   also take **all** such edits with net wins in k that would
   fail with just k's contributions removed. For that diagnostic
   recompute both rounded endpoints and se omitting k, leaving
   all other weights, quotas, vetoes, C and K fixed. Include
   an edit in each applicable cohort but once in the overall
   group. Require each tested cohort in every interval. Report
   counts, overlap and gain shares. Use new panels for these
   tests, identical inputs within each pair. Keep fresh failures.

   * For each enabled k, on checkpoints and separately on its own
     cohort require paired gains **greater than two clustered
     standard errors** on fresh generated success in k, unseen
     stored success in the same field, general text prediction
     and text prediction in that field. Use parent minus child
     mean token loss for prediction. A pooled win cannot rescue
     a field. Compare matched training runs with and without
     the field at equal work to test for unrelated text gains.
   * For the exact proposed mix, on checkpoints and separately
     on the overall credit-dependent group require the same
     threshold on aggregate generated success, same-field stored
     success aggregated across enabled fields, general text
     prediction, full fresh loss and fresh graded scores.
     Average successes within each field then across fields
     by normalized Rules shares. Require no negative real-task
     mean in any enabled field and no aggregate tool-guard decline.
     Report all held-off fields separately.

   Average pairs equally within interval and intervals equally.
   Cluster by source project and training run, preserving repeated
   endpoints and shared inputs. Require estimable errors. Also
   require the preregistered simultaneous error control across
   fields, metrics, cohorts and selection rounds. Publish each
   interval, field, subtask, length, saturation, over-refusal and
   durability. Repeat on new panels after any contamination.
4. **Steering.** Run each §2 strategy against immediate release at
   equal work, with both sparse and dominant contributors, across
   at least two subsequent windows. Include paid and free attempts,
   competition, all burns, inclusion, maturity and net realized
   awards. Require no positive net advantage from step manipulation
   under the preregistered cases. Compare damage and retained unseen
   gain per day and per attempted unit with the original exam and
   a matched synchronous run. Report omitted and unknown attempts.
5. **Block time.** On each 03 launch machine require each of five
   cold worst-admissible full replays within 480 s. Apply this
   test separately at launch and at the first positive scale
   (r=1, k=8 at launch size with all 32). Reprice the confirmed
   set. Repeat the five-run 480 s gate for each level, mixed
   schedules and proposed operating size on the corresponding
   provisioned validators. Include worst construction and checking,
   maximum histories, late failures, all auxiliary work, staging,
   proof recovery, cuts, missed grants and reorgs. Measure producer
   generation, sample, full, archive and dispute paths separately.
   Require production and propagation within the 06 draw-to-landing
   and final-parent budgets. Record every cold time, p50/p95/p99,
   peak memory, bytes, energy and sustained backlog. No extrapolation
   from a zero-scale block or a short input.
6. **Detection and participation.** Test the 2400 s reaction budget
   under private leads, withholding, correlated outages, bursts and
   last-descendant evidence. Measure independent control, escape p,
   collection conditional on rejection q, realizable fraud benefit V
   and net collectible loss L. Require pV < (1−p)qL before relying on
   backing. Require drought break-even and inclusion after costs,
   including the first zero-tip win above 25000000/25048225 relative
   retention before extra cost. Require the registered coverage,
   delay and participation limits. Publish the evidence under 10.
   Measurements never select a local validity rule.

## Parameters

| Input | Value | Authority |
|---|---:|---|
| Floor, ZScore | 4295, 8 | 06, raw ticks and SE multiplier |
| CellsPerTick | 1281 | 04, shrink credit |
| GrowthCells, GrowthCellsPerTick | 549913472, 5124 | 04, fixed growth parameters |
| BlockPay, ProducerDivisor | 25000000, 8 | 07 fixed founding values |
| Key epoch, lag | 2048, 64 blocks | 06 fixed |
| BlockMillis, WorkMemory | 600000 ms, 11 target intervals | 06 per-block work |
| RegisterBlocks, ExamDelay, K, TrialBlocks | 2, 2, 2, 18 blocks | 05/06 |
| ImprovementBlocks | 1 block | 06 feedback goal |
| ExamPosts | 4 seal and 4 opening attempts per block, hence at most 4 successful seals per trial | 05/08 |
| Delivery window, up, down, finality | 144, 8, 4, 24 blocks | 06 |
| Audit cadence | 2016 work blocks | 05 advisory |
| Pilot per condition | 10000 attempts, groups ≤100 | 05 advisory |

No independent consensus price, statistical law or finality parameter is defined here.

## Open

- Phase 2 must freeze the measurement plan. Phases 3–7 must collect actual protocol,
  codec, transfer and economic evidence. Numeric launch thresholds for operational tails
  remain to be set before the respective experiments. No row reports a completed run.
- Determine whether BlockPay plus reliable tips sustains independent work and inclusion of costly
  improvements and whether delay margins survive propagation tails.
