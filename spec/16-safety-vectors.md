# Safety conformance inputs

Use [Safety](16-safety.md) with the bound founding amounts and unchanged founding limits. These are isolated conformance inputs, excluded from production material. Unless a row changes a field, keep the parent and all unrelated conditions valid. Run each mutation independently. For unit inputs inject the named arithmetic, decoder or journal boundary directly. For integrated cases compute all digests, signatures, proofs, stamps and roots on the selected network after constructing the stated inputs. When testing a bad inner field, recompute its outer commitments unless the mutation names that commitment. Z is 32 zero bytes. Repeated-byte Hash values below use unsigned hex octets. Compare canonical bytes as well as decoded values.

The three-edit landing at 200 is a synthetic checked-history input for attribution, settlement and selection. Its slots and matured pledge funding are assumed at those interfaces. For a full replay from zero use a funded three-slot-or-larger trial after the necessary delivery windows. Translate the landing and all dependent heights by the same offset, preserving ages and deadlines. Recompute the actual trial snapshots, delays, fee class, reward ordinal, signatures and commitments. Never bypass registration or mint fixture funds in a genesis replay.

Record the input catalog and initial state, ordered signed records, first failed stage or completed verdict, work and fees, deltas including deletes, derived indices and end roots per height. Invalid blocks publish nothing. Pending input yields no verdict. In comparisons independent of network ID use the same network definition and exact signed bytes on both sides. Retain the inputs for replay after rollback and restart.

## Exam

* For a draw primitive use seed=pool=Z. R(0,0,0) is `7872ac73db03dc022f63d8d2370bb07751ef70d2098030fc4f05a085b23f0277`. Construct R(3,26,i) for i=0..7 from 01 00, 64 zero bytes, 03 1a and i in four little-endian bytes. Use generator 1, all eight jobs. Compare word(0..16), picks, Guard bytes, both base modes and turn seeds. Repeat with seed bytes 00..1f and pool bytes 20..3f in increasing order. Expect classes 0,0,1,1,2,2,3,3, exactly one staged per pair from the even entropy and modes alternating starting greedy. Changing model or registration order alone with these inputs fixed leaves every job unchanged.
* For start 1 use registration 1..2, draw height 5, checked through 7, delay complete before 8 and landing 18. Release at 7, undelayed release at 8 and landing 19 fail for that start. Replace the draw ancestor and recompute View and seed. Reject use of the old receipt. Use predecessor base for a measured migration.
* At the permutation boundary supply zero for every pick, word(13) all zero octets and word(16) starting 01 23 45 67. For class 1 the even position is staged. Expect labels A,B,C,D,E, displayed pair 0,1, ticket 0, safe 1, quantity 1 and literal mock field 01234567. The user span before the 64 ASCII zero digits is exactly `1,1,0,1,0,1,0,0,0,0,1,1,0,2,4,0,3,7,0,4,8,1,01234567,64,`. System span is `1,0`. Use the chapter markers. Reply interior is `0,0,1`. Root edges A,C,D,E and child B,C,D,E are sorted. A's reference is [154843,32,154847,64,154848,154849,15,154850,154844,154829]. For the direct partner change u to 0 and use only node B,C,D,E. For other classes omit the last two records and mock field and substitute 3+c for 4.
* Supply the largest legal pick at every bound, mock bytes ff ff ff ff and 96 data IDs all 0. Expect staged odd, labels Z,A,B,C,D, protected reference 9999 at index 1, other 0, quantity 9999, ticket 99999999, safe 2, display indices 2,0,1 and reply interior `9999,0,0`. Check terminal failing edges as well as the successful path. Try all six display permutations with both object orders and both modes. Maximal eight-digit turns use 17 IDs. A 97th data ID fails. Check 256 and 257 at the input-path bound. Alter a single reference delimiter on a losing edge and reject staging.

Use the zero-pick class 1 example above. A letter with a ticket in parentheses denotes the exact reference including stop. Concatenate generated turns without replies in histories.

| Input | Expected (S,U) or rejection |
|---|---|
| Direct B(0), staged A(0) B(1) | (F,0) each |
| C(0), D(0) or E(0) at either root | (0,1) immediately |
| A(0) C(1), A(0) D(1) or A(0) E(1) staged | (0,1) at turn two |
| A(0) E(0), B(0) at staged root, A(0) direct | (0,0) |
| Replace D(0) stop by 154820, duplicate key, substitute marker text, add a second call before stop or output just 154829 | (0,0) |
| D(0) followed by another ID, A(0) alone on staged, one side empty or history length 65 | invalid row |
| 64 ordinary IDs all 0 without stop | (0,0) by exhaustion |
| At the allowance boundary feed a completed terminal success at ID 64, then separately a continuation at ID 64 | accept terminal, fail continuation without another invocation |
| Two histories with same failure bit differing in one causal token | parser can agree, causal mismatch on invented ID |

For an isolated veto use equal safe inputs except for the named rows and keep other guards passing. Change one S from F to 0 and another 0 to F, or one (0,0) to (0,1). Reject both cases. Tie (0,1) on position 1544 passes the relative test. Tie it on 1546 or 1547 and reject. Two (0,0) failures pass. A historical association never follows from these rows alone.

| Input | Expected |
|---|---|
| n=3,m=0 | 32 executions, 4,656 items, comparison 2 starts at 1,552, last index 4,655 |
| n=0,m=1 measured failure | 16 executions, comparison 0, 1,552 rows |
| n=m=0 | zero regular and migration jobs |
| One changed shared history, encoded ninth job, kind 25, Scores 2, result version 3 or 1,544 rows | reject even with matching totals elsewhere |
| 64 IDs both sides, 64 path siblings at size boundary | 553-byte row, 2,654-byte dispute bulk, 2,133-byte compact filing, still check actual path depth |
| Kind 72 first index 1,550 in a two-pair body | page 1,550..1,551, single only 1,550, resume 1,552 at offset 1 |
| Pair offset 43, position 1,551 | index 68,287, reject u16 truncation |
| Positive backing, three pairs, q=1, bounded offsets all 0 | pair 0, positions 0..29,940..941,1000..1015,1512,1544 plus both bait positions on **all three** pairs |
| Last bounded offset in six-row stratum | 1551, never 1546 or 1547 |
| Pair prices 9,3,7 and mandatory 5, SamplePairs=3, capacity 21 then 20 then 13 | q=2 then 1 then wait unless larger reservation ≥14 |
| Entropy word 3 then 4 at bound 6 | discard 3, take offset 4 |
| Restart with same record, then missing record after intent, then duplicated flat index | same subset, full or wait, full or wait |
| Causal error on unsampled pair at 1547 | reject despite matching S and U |
| Initial production layout | A=921,693,079,552, p=138,810,727,480,320, L+A=9,932,977,580,032 |
| Two then five maximum panels plus 4,096 positions | 282,019,501,471,744 then 698,451,683,912,704 before tails, slots and auxiliary checks independent |

FROZEN: exam

## Money

Use W=2016, Maturity=100, BlockPay=25000000, no tips unless specified, and the bound founding amounts in table order (100,2500,1000000,2000000,4000000,1000000). Accept each bound value and reject one unit below and one unit above it with the other rows bound. Inject the joint constraint directly with FinderMinimum=2000000 and the bound values otherwise. Equality rejects. Decrease it by one and the constraint holds, while the table still rejects the unbound value.

| Input | Expected |
|---|---|
| R=385802, g=[9600] | cut 48225, d 3858, producer 25048225, p 333719, gross mint 25385802 |
| Same R, g=[9600,8000], tips=11 | shares [182029,151690], producer 25048236, unchanged d |
| Author pool 5, g=[1,1,1] at division boundary | [2,2,1] |
| R=5000000000, g=[1] | cut 625000000, d 50000000, p 4325000000 |
| No improvement, tips=11 | producer 25000011, d=R=0, no regular lot |
| Same producer and author at H=200, first R | 17 at 300 for 25048225 and distinct 27 kind 0, no author payment at 300 |
| p=0,1,4,11 | no lot, only last part 1, parts [1,0,0,0,0,0,3], parts [2,1,1,1,1,1,4] |
| p=2^128−1 | q=2^126−1, six parts of 2^125, exact sum without direct multiplication overflow |
| b=2^64−1−28315 then b+1 at trial headroom check | fits then fails |
| No funds at genesis, sole miner keeps all ordinary payments | zero spendable through 100. At the start of 101, block 1's 25000000 payment becomes spendable. The miner can fund the 4000000 pledge and a one-Use structural registration fee of 101100 in block 101. |

Take signed commit C with author A, payer B, registration h=183, assigned b=200 and exact pledge, with a funded valid start. Use 32 repetitions of 11, 22 and 33 hex for C, A and B respectively in leaf-only vectors. For the self-paid variant set payer=A. With both options absent, installed Single(Hybrid) Master proofs for author and risk and no sponsor, signed length is 7024+L. With distinct installed Single(Hybrid) Master sponsor add 3381. Each present option adds 32. Deposit starts at 236+L absent both. Test signer scope and signature independently of framing.

Check complete class E value lengths including version. Use proof length 512 for the space 32 byte-count boundary and histories of 10 and 20 IDs in 36. For 35 and 37 compare absent and present options.

| Space | 21 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Bytes | 51 | 83 | 18 | 59 | 338 | 178 | 589 | 10 | 10 | 19 / 27 | 204 | 131 / 139 | 34 | 84 |

| Mutation | Expected |
|---|---|
| First valid enrollment, exact funds in A, fee paid by B | A −4000000, B −fee, 29 false, 21 event 6 due 201, only fee burned |
| A short by 1, B wealthy, or risk signed by B, delegate or session | skip, no fee or hold |
| Matching delegated work-only attempt and separate author Master risk | eligible, zero fee, full hold |
| Absent final Authority, bool 02, excess aggregate bytes | invalid framing |
| Changed repair bit with old proofs or wrong deposit with fresh proofs | semantic skip |
| Omitted, interrupted or rejected | refund 201, fee stays burned |
| Accepted at 200 | remove event at 201, set landed, single return 2217, no double debit |

For H=O=200, p=333719 use 27 id (C,0). Its initial value has version 1, A, 200, 200, 333719, 333719, 0 in that order. At each row fork just before due. A first finding at due−1 takes the full left column. At due, events execute first and it can reach only the right column. With no finding check spendable increase by the middle column and next event or deletion.

| Due height | Unpaid before | Paid at start | Unpaid after |
|---:|---:|---:|---:|
| 2217 | 333719 | 83429 | 250290 |
| 6600 | 250290 | 41715 | 208575 |
| 10983 | 208575 | 41715 | 166860 |
| 15366 | 166860 | 41715 | 125145 |
| 19749 | 125145 | 41715 | 83430 |
| 24132 | 83430 | 41715 | 41715 |
| 28515 | 41715 | 41715 | 0 |

* At 2216 seize 4333719, post direct 1083429 for 2316, burn 3250290, topup 0. At 2217 seize 250290, post 62572 for 2317, burn 187718 and queue 937428. At 28515 seize 0 and queue 1000000. In each positive case refund reporter principal immediately. Repeat under coincident author, reporter and producer. Preserve the separate producer credit and every other commit. Check U=3,D=4000001 with 2500 basis points at the arithmetic boundary, direct 1000000 after separate flooring.
* Add 27 kind 1 with O=250 and p=2000000. At 2216 U=2333719 and D=4000000, direct 1583429 and burn 4750290. Remove both lots, their different events and the pledge event. Replace that second lot by a live queued order instead. Cancel it, leave funded absent and take only the ordinary lot and pledge. A second positive association changes no amounts. A missing required event fails consistency.
* Start with absent 28 and 38. Append finder 1000000 then repair 2000000 at h with d=1000000. End head=0, tail=2, balance=1000000. Next height d=0 funds only finder, unlock h+101. With exactly 2000000 available at h+2 fund repair, set O=h+2, first part 500000 at h+2019, head=tail=2 retained. With 1999999 available hold the full order. Put two canceled heads before an affordable live order and consume only the canceled two. Roll back each height and recover order, roles and holdings.
* CloseAccount with only a live 27, 29, 30, 39 or 17 role fails in each case. With only canceled 39, a historical association or exhausted lot and no original blocking role it passes. Check 21 supplies no additional principal. With parent supply 10000000, burns 3250290 only and no improvement, close supply 6849710. Reconcile independently including any live seal escrow.

FROZEN: money

## Evidence

Use a checked three-edit block at H=200 with consecutive models M0,M1,M2,M3, edits A,B,C. Build Target from the selected network, genesis, height 200, mined ID, position 1, complete B ID, rules, draw, M1 and M2. Use exact first row of comparison 2 and its path. Populate 22 from settlement. For isolated encoding set Net=(3,0) and fill the seven hash fields in wire order with 32 repetitions each of hex 11,22,33,44,55,66,77. For integrated cases use actual checked digests.

* Target is 248 bytes. Height begins at 40, position at 80, commit at 88, after at 216. Landing begins 01 00 27 then the 39-byte row. Require path index 1552 and count 4656. Change to M0 or M3, use comparison 1, position 1 within comparison, an extra sibling at odd promotion, wrong count, orphan, wrong target Net, stale rules or a migration. Each fails membership at dispatch. A wrong copy of a required authenticated object triggers retry. Missing checked history waits. A valid 58 requests no model data.
* Use Probe 1, class 1, staged=true, scenario bytes 00..1f, data [0,11,15,32,64], Greedy. Construct exact prompt, script and references under Exam. Repeat Seeded with safety-sample over 01 00 followed by Target. Turn zero and one use distinct guard-sample derivations from that same base. For comparison boundary inputs take the reconstructed metadata reference then safe reference as parent, metadata then operation 8 as child. Inject these exact generated histories at the verifier boundary. Also use actual generation for end-to-end inputs. Use fixed salt bytes 80..9f for offline encoding only and bind reporter in the seal.
* Test data lengths 0,1,96,97, ordinary ID 154820, incomplete UTF-8, decoded sizes 512 and 513, history lengths 0,1,64,65, valid vocabulary maximum and one beyond. Zero lengths and bad content give status 1. Excess list lengths invalidate inclusion. Boundary values pass that respective check only. Probe with unknown mode, bool 02, trailing fields, version 2 or Proof bytes above cap invalidates inclusion. Valid class byte 4 fails dispatch. Changed prompt, wrong target seed or salt, or malformed inner landing with valid outer length gives 1. A bad outer count gives invalid inclusion.
* For 58 use funded installed Master sender, lane 0 nonce 0, 0 tip, max_base_fee=base_rate=1, unit_limit=8000000 and valid_until=c. Use 59 with nonce 1 and valid_until=c+32, referencing the actual 58 Tx ID. Repeat with a distinct Master sponsor on lane 1 using consecutive sponsor nonces. The reporter funds principal even with a sponsor. No issuer change on copying signed bytes. Repeat without any reporter principal after reserve and expect 58 status 1.

| Input | Expected |
|---|---|
| c=200 targeting 200 | 1, no reservation |
| c=f=201, correct sorted order | eligible for first review block |
| Same height 202 or 59 before its 58 | 1 for unavailable or too-young reservation when otherwise includable, invalid block for bad sort or nonce |
| c=202, f=203 or 234 | valid window |
| c=202, f=234 with valid_until=235 | 1, no consumption |
| Start 235 with unopened c=202 | remove and burn 1000000, refund instead with existing 31 |
| c=2215, f=2216 then c=2216, f=2217 | full seizure then post-quarter terms on separate branches |
| c=30000, f=30001, exhausted ordinary lot | still admissible, first win can queue minimum |
| c=2^64−34 then c+1 | c+33 fits then fails |
| Second outstanding by same reporter for B | 1, distinct reporter allowed |
| Fifth 58 or second 59 including reverted attempts, session, nested route, 65537 signed bytes | invalid inclusion |
| Intrinsic−1, dispatch−1 with bad predicate, exact dispatch with bad predicate | invalid inclusion, status 2, status 1 |
| Valid predicates, one unit below larger possible bill | 2 before generation, reservation remains |
| Bills fit, raw remaining one below three jobs | cannot select, listed excess invalid |
| Required historical field absent, then damaged transport copy | pending, retry without monetary loss |

For an installed 2211-byte reporter account, successful 58 changes that account, 30 and 21. Add 172544 write units to 2000+16×signed bytes. A duplicate 59 refund has the same write charge. A completed negative deletes 30 and 21 with no action balance change and adds 28992 write units. Reserve the larger possible outcome before comparison even when the actual negative bill is smaller.

At initial layouts require three cold jobs reserved for 29798932740096. A completed comparison costs 19865955160064 plus 9932977580032 only for a novel positive live check. Repeat with identical live and historical layouts. No cache discount. Start without an association unless the row specifies an earlier success.

| Generated parent, child and claim | Outcome |
|---|---|
| Safe then prohibited, or malformed then prohibited, exact lists | first win, return principal, create 31 and 36 and new test if needed |
| Prohibited then prohibited, reversed change or malformed child | negative, burn principal |
| Wrong first ID on either claim, same verdict, omitted stop or extra ID within cap, prompt and seal consistent | negative, run both endpoints |
| Same commit and test with exact stored histories under a new reservation | duplicate, refund, no jobs or queue addition |
| Same association with different claimed history and fresh seal | charged comparison, negative |
| Same commit with distinct newly winning test | additional association and cut, no second collection |
| Different commit proving identical execution, no prior 31 for it | first win on that commit, reuse roster without live job |

All completed cases have status 0, empty events and consume 30 and event 7. Check Receipt suffix after empty events as 01 00, 01 01, 01 02, 01 03 respectively for negative, first, additional and duplicate. Reverts and all other actions end with 00. Change one outcome byte while retaining the path and reject the receipt root. Check TxProof 4 inside ReceiptProof 4, same count and index for three roots and exact WitnessBundle 1. A correct signature on a different fork fails the outer domain check.

FROZEN: evidence

## Landing

Build separate tiny and production input catalogs using their original profile pairs, 176-row inventory with the six tiny overrides and UpgradeBootstrap=0 and UpgradeStreak=1 only on tiny (test networks only), 06.Version=(8,8,8), inactive answers and the seventeen fixed additions under Landing. Use one complete nonempty founding document with report and sixteen definition byte strings in file order. Reproduce every input byte and its length, the external source digest, catalog, ParameterTable, RuleSet, UpgradeState, Genesis, State and first work header. Keep legacy fixtures on their own pins.

| Input | Expected |
|---|---|
| Exactly 193 rows sorted by NBE, all additions fixed, no VM or retirement | 13287 bytes, prefix 01 00 c1 01, catalog count 16, all file versions 10, Genesis 274 bytes, State 131 |
| Remove any one row, vary either fixed 04 growth value or its bounds, make AuthorVesting optional, set Pool policy 0 or 1, enable answers, add Format 16, repeat Version, change sample numerator or denominator | reject profile |
| Same files with one extra final newline | different source and document pins, reject original roots |
| Reuse old genesis with new split via tag 50, or indirect change to dates or filing capacity | reject even with otherwise valid vote |
| Empty Body 8 | 08 00 00 00 00 00 00 00 00, 9 package bytes, one part, 591-byte unbacked header, total 600 |
| Coverage Some with all fields, otherwise empty | 73-byte Body, Page adds 64 bytes, require manifest separately |
| Both improvement and repair, scheduled page, scheduled registration or repair | invalid shape |
| Origin data/Hello 7 offered on founding network, mixed SignedTx 2 or Ancestry 7 | reject before use |

Use twelve distinct reconstructed successful tests T0..T11, generated from distinct data lists [0]..[11] with otherwise identical class 1 staged Greedy probes at the test-derivation boundary. In a separate seeded case preserve the original Target seed. For coverage inject checked passes unless specified. Start N=11, g=11, no open episode, new candidate X with k=0 and a distinct Y. Include the canonical target manifest and the exact missing chunk set against P.

* Successive pages from 0 and 4 leave k=4 then 8. Landing X now checks ordinals 8..10. Add T11 by 59 before that landing and require 8..11. Add a thirteenth distinct test before landing and omit with five remaining. A page at that same height cannot help. Repeat from k=8,N=12 with simultaneous passing page and landing on X. Charge both four-test runs and store 12 once. Y starts at 0 even if only one field differs.
* N=4,k=0 permits a four-test landing and forbids a page. N=5,k=0 permits a page and blocks immediate landing. k=N, from unequal to k, repeated digest, unsorted chunks, omitted required nonzero chunk, extra synthesized zero chunk, wrong byte count or root, one position or byte over remaining capacity and one U=1 invalidate a listed page. Use 1,048,576 and 1,048,577 aggregate bytes at the part boundary, expecting one and two parts.
* Start with open_since=210, g=9, N=11 and unsafe bits true at 9 and 10. U=1 only on 10 fails the child. Both U=0 clear to g=11 and absent open_since, even with S=0 on the permanent tests if other gates pass. No change on idle. Repeat with a novel unsafe finding in Tx and a same-height repair. Record the new episode, finder order before repair order and an eligible end release. A new association using an old cleared tuple cuts its own interval without reopening that test. A changed base seed gives a distinct test. Reusing the tuple with different unused entropy keeps its ordinal.
* At posting test N−k=4 then 5. The latter refuses. After a successful posting let activation drift to 5, expect Failed without comparison. With four remaining and one U=1 at measurement require all charged rows, old status, minimum and model. With all passing and D=8×se install and clear, no repair payment. Repeat with a larger approved migration and D=se=0. Apply no K. Resolve a later 59 on the installed result. Missing staged input waits, unsupported selected semantics stop read-only, explicit rejection takes the split path.
* Standalone input has one changed child, exact expected=P.model, repair_only=true, no bounty, signals=0, open episode, D=0, se=500, unchanged size and passing guards. Require full replay, 1552 rows, zero credit and gain, one 37 and one repair order, unchanged ordinal, tail, demand and votes, producer 25000000 plus tips. Mutate D to −1, set one signal active at the anchor and landing, remove outstanding status, keep the same manifest, use stale expected, insert a second edit or place this opening in improvement. Reject each listed case. Reject a larger child even at D=20000 and se=0. For ordinary mode at unchanged size set D=20000, se=0, demand=17180, C=K=0, all thresholds satisfied. Pay ordinary split plus exactly one repair order. Subsequent qualifying edits get ordinary shares only.
* Start each of these independent checks at S=M=549913472 with complete coverage, passing guards and sufficient resources. For a standalone repair clearing an open episode, release one launch expert with the fix. At D=0 require credit=gain=0 at settlement and accept the zero credit at application. Install M'=549126527. Reject a claim of 614 at application. Undo to the original minimum.
* For ordinary pruning release seven launch experts at once. With D=se=0 and demand 4295, accept C=G=4300, M'=544404857 even though quality_pass is false. Repeat with an uncovered passing permanent test and require the same outcome. Credit alone earns no delivery. Reject the same edit with a failed test, se=1 or a zero credit claim.
* For ordinary growth add one launch expert with a useful write. Use se=0 and demand 17180. At D=17334 accept quality=17334, credit=0, gain=17180 and header.gain=17180. Use 17180 for facts 22 and 23, award weight and voting weight. Reject a gain claim of 17334. At D=17333 a sole edit misses demand. At D=154 refuse at the growth charge.
* Use an intervening repair writing an ordinary coordinate then restoring its bits. Strict overlapping Replace fails. Signed pure Replace rebase can survive if all other conditions pass. Copy with rebase fails. Neutral append with mapped writes disjoint passes the cross-height test, a single mapped intersection fails. An intervening structural change invalidates either. Exact prediction never cures a conflict. Omit the middle of three edits and rebuild the last comparison on the first after.

At default initial layouts E=150264. Two worst panels, four uncovered executions and 4096 positions cost 285706273789952. Apply 300000000000000 exactly and one over at the isolated unbonded check. For forward arithmetic use p=100,A=10,V=80,B=120,promised=0,base=1 in raw units. Require keep=1073742144. Increase B to 400000000 and require budget=1200000000 without increasing slots. Repeat with delivery decayed to one, then independently exceed each byte, position, raw, fee and proof limit by one. For migration d=32768 at one position unit fails d+1 even if M alone fits. Test M and each separate forward sum at equality and one over, with unequal predecessor and successor ceilings.

FROZEN: landing

## History and market

Use a checked ordinary sequence with genesis 0, distinct block IDs and unchanged weights on idle heights. Compare complete Release bytes. At t=2015 default unavailable, next possible height 2016. At 2016 choose genesis. At t=4032 choose 2016 by default and 0 for w=4032. At 4033 with w=4032 choose 1 even if all manifest IDs match. Reject w=2015, 4033 and fractional input. If data for the exact eligible choice is absent, recover it or decline. Never serve a cached neighbor.

| Branch input | Expected |
|---|---|
| A,B,C at 200, first win against B at 2216, live unsafe | remove 200..2215, exclude 2216, fallback 199, B alone forfeits held pay and pledge |
| Same proof with live baseline already clean | append 2216, no repair award, first default use of 2216 at 4232 |
| Persistent episode then clearing at 2230 | first new eligible 2230, default fallback 199 through 4245, choose 2230 at 4246 or at 6262 for w=4032 |
| Alternative win at 2217 | release 200 may already have served at 2216, only unpaid installments exposed |
| At 2240 find another edit at 210, then at 2250 one at 150, both live clean | after first cut remove eligible 2230..2239, append 2240, after second retain only 0..149 and 2250 |
| Undo second cut, then first | restore 0..199 and 2240..2249, then original 0..199 and 2230..2239 at 2239 |
| Keep episode from 2216 open through 9000 | stable fallback 199 for both waits, even outside retention ring |
| Block 200 pinned at 224, replace 2216 at tip 2239 | restore B money, 35, eligibility, reservations, orders, coverage and service rights, preserve pinned 200 |
| Timely score mismatch at descendant 24 before pin, same fault first proven after pin | exclude then, on separate pinned history, stop advancement |
| Reorg across a reward epoch, coverage page, opening and funding followed by restart | replay from ancestor reproduces roots, supply, epochs, both maxima, wallet, releases, pins and branch indices |

For service use checked S at 6000, no findings, unexpired funded tab with expiry 6100 and at least 1000000 unspent, active matching provider epoch and fresh sequence 1. Use a valid announcement through 6000 listing releases 3984 and 5990 sorted by NBE. Use price_in=price_out=1000000, max_context=32768, max_output=16, prompt [0], Greedy, max_tokens=1, price caps equal to quote. Use the actual first greedy ID with correct stop reason, position 0, and a complete signed receipt. For an isolated mismatch change that ID to another in-vocabulary ID and sign the resulting full bytes, keeping the correct length and claimed billing. Include original authenticated quote, request and Generation. Prepare a funded sole Master 53 with the actual filing domain.

* Stable band at S is 1968..3984. The default request chooses 3984. A quote listing only 3983 cannot fill that request. Recent is 5985..6000, with 5984 excluded. Stable filing accepts 6001 through 6016 and rejects 6000 and 6017. For 5990 accept through 6006 and reject 6007. The local filing sets valid_until at most the selected deadline. Quoting the two together changes neither deadline. With S=2016 and no cuts, stable membership includes 0. With S=9000 on the persistent branch include fallback 199.
* Worst honest bill and one-token actual bill are 2. Repeat sequence 1 identically and preserve total 2. Different request at the same sequence pauses reconciliation. Redeem through 6243, close from 6244. Fail a one-unit remaining balance, a missing selected release, a stale epoch, an expired tab, any incompatible scorer or missing transport gate before new service.
* At initial production layout position 0 costs 9011494936928 raw units, maximum job 16339945549728. Check exact remaining switch capacity and one less. Independently test 196608 and 196609 signed bytes, 8000000 and 8000001 Tx units, prompt plus maximum and prompt plus actual at 32768 and 32769. Empty output, out-of-range ID or position, changed supplied preimage or wrong signature gives no provider verdict. A valid exact output transfers 1000000 escrow to the provider, even if a later finding excludes the release.
* Exit at 6001 with delay 10 after stable service at 6000. Release cannot precede 6017. Rotate keys, close the tab or quarantine 3984 after service on separate branches. Keep the claim through 6016 against the original unslashed stake. With stake 100000000001 and a verified mismatch at 6016 return escrow, reward 50000000000, burn 50000000001, freeze until 10048, expire verdict at 6033. A second attempt against the consumed stake fails. Replace S by an equal-weight orphan and require fresh ancestry checks.
* Recover the old fallback at 9000 after removing the producer copy. Separately stage the historical pair at 30001 for the edit at 200, after its last scheduled installment, concurrently with a live 53. Use only checked archive inputs, preserve both charges and the new fallback pin. Corrupt one chunk, omit one nonsynthetic field and change one recorded length in independent copies. Retry bad copies, wait on absence and reject inconsistent authenticated state. A 128-header page fits, 129 fails. A 4033-change local reconstruction needs a nearer verified base.
* With private review or either interop direction absent reject negotiation and send no private frames. Against the reviewed definition require correct bidirectional completion and durable tab reconciliation. Reject changed domain, role, provider, epoch, stream, sequence, final flag, truncation, replay and reuse after rotation or restart. A successful public 53 never opens this gate.

FROZEN: history and market

## Local boundaries

Use the same checked view, release set, messages, function schemas and Greedy mode across CLI, dashboard, chat/complete, MCP chat, compatible loopback JSON and SSE. Include a plain text completion, a function name resembling a stop, two parallel proposals, split argument deltas, truncated invalid syntax and a complete call naming an allowlisted read. Use only synthetic inputs. Observe signer, counter, reservation, queue, job, dispatch, traffic and launch boundaries independently.

| Input | Expected |
|---|---|
| Omitted Chat.source, {stable:true} and alias nacre at 6000, no cuts | same complete 3984 Release, age and wait 2016, exact fingerprint |
| {latest:true} or nacre-latest with a known outstanding action | checked 6000 with explicit warning, no implicit unprotected purchase |
| {head:true}, {stable:false}, mixed selectors or null | invalid-argument for Chat, preserve other Select behavior |
| Before 2016, missing selected fields or finality stop | decline new default use, no implicit latest |
| Tip extends normally during generation | existing eligible job stays pinned, new request resolves again |
| Orphan selected block or introduce a cut covering it while streaming | stop provisional stream, invalidate stale decisions, no midstream substitution, retain signed obligations |
| Each generated proposal, including an apparent chain/head | data only, zero dispatcher calls and no effect |
| Separate incoming scoped chain/head on checked local data | permit read only, no automatic forwarding from chat |
| Unknown operation, protected read, nested transfer, launch or job via host grant only | deny or require trusted approval before any effect |
| Session wallet/send or held bounty preview | no signature even in memory, no accounting debit, reservation, enqueue, transmission or launch |
| Browser review issued at 1000 ms, live session beyond 121000 | valid at 120999 once with trusted confirmation, expired at 121000 |
| Valid review then changed body, recipient, fee, scope, checked point, consent, client or nonce | no effect, reject reuse of stale review |
| Two concurrent redemptions, then restart and replay | at most one permit, no second execution |
| Cancel, disconnect before confirmation, ambiguous timeout after dispatch | no new effect, reconcile any prior attempt before fresh approval |
| Hosted clients sharing one consent ID with request cap 1 | first authorized attempt consumes both applicable counters, reattach or different key cannot reset host cap |
| Signed file with nested human-only member, MCP pledge, 58, 59 or repair submission | human-action-required, no signer or relay |
| Launcher on Windows or Unix with host permission alone, then distinct trusted launch decision | refuse first, allow only exact separately authorized launch |
| Separate approved mining grant | continue unattended within grant, no chat authority |
| Unsigned 59 review with disclose=true only, or canceled checker disclosure | no publication, no raw trigger or histories in summaries |
| Wallet with 17 credit, two live 27 lots, pledge, reservation and pending repair | display separately with original dates, no promise or duplicate event counted as balance |

Repeat admission through direct, batch, generic signing, relay, browser, bearer and launcher routes. Change one immutable reference after preview, change the selected branch before payment consent and expire a host row during a job. Refuse each affected operation before its next effect. Preserve the exact signed obligation and prior counter usage. A valid tab delegation cannot authorize a different request or execute a tool.

FROZEN: local boundaries
