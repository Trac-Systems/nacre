# 05 Exam, guards and freshness

Status: v8 (conditional exam profile inactive)

The exam measures improvement on a seeded sample of problem families.
The base Pool is public. Sealed transactions can add loss documents to
one later trial. Contributors can study public material. Only independent
held-out audits below measure transfer to unseen material. Block loss is
**in-pool loss**. All paid items use 03. Under policy 0 generation
supplies vetoes and diagnostics. For policy 1 also apply
[generated problems](#generated-problems) and [answer scoring](#answer-scoring).
One gain tick is one raw Q32.32 unit of combined utility,
2^−32 nat per scored target. 04, 06 and 07 use the same tick, and 06
states Floor and its targets in it. Work figures are 03 raw work units
(multiply-accumulate). No live tools, judges, human ratings or wall
clocks enter validation. Every measured pair uses the complete draw.

## Pool, ownership and provenance

Each root starts with a u16 format. Problem (all kinds), Shard, Suites
and Pool require 2 under policy 0. Other roots require 1 unless stated.
Reject mixed or old catalogs. Hash is 32 raw bytes.
Names in the following grammar are local types. IDs are H(tag, complete
NBE bytes), with tags in the right column. Embedded structs have no
additional version unless shown. The grammar and the final parameter table jointly
bound all lists and fields. Reject unknown tags and excessive sizes before
allocation. For posts use 08 §5.1 to separate framing from dispatch checks.

```
Blob     {format:u16, data:bytes}                                  exam-blob
Source   {format:u16, corpus:string, uri:string, revision:string,
          license:string, license_uri:string, notices:Hash,
          provenance:Hash, original:Hash, transform:string}         exam-source
Document {format:u16, sources:list<Hash>, rendered:Hash,
          tokens:list<u32>}                                        exam-document
Problem  {format:u16, family:Hash, sources:list<Hash>, kind:u8,
          body:Body}                                               exam-problem
Entry    {family:Hash, problem:Hash}
Shard    {format:u16, kind:u8, entries:list<Entry>}                 exam-shard
Bucket   {kind:u8, count:u32, shards:list<Hash>}
Suites   {format:u16, buckets:list<Bucket>}                         exam-suites
Pool     {format:u16, tokenizer:u8, policy:u16,
          loss:list<Bucket>, suites:Hash}                          exam-pool
```

For the founding safety profile use Pool format 4, tokenizer 0 and
policy 2. Append `generator:u16=1, quota:u8=8` after suites. Retain
the policy 0 loss and Suites roots, stored formats and kinds 0..24.
Reject mixed catalogs, stored kind 26, kind 25, an answer registry,
Plan or paid bands. No posted or stored safety answer earns credit.

Policy 3 is the text founding base. It is policy 2 in every rule
(Pool format 4, generator 1, quota 8, Draw 3, Scores 3, exam-result 4
and the eight safety rows) except the per-kind draw quotas: 333, 222,
133, 133, 111, 0 and 68 for kinds 0..6 and 0 for kinds 7..24. The
loss mix keeps 1000 windows and 128000 targets. Policy 3 has 1000
stored rows and 1008 logical rows. Wherever 05, 06, 10 or 16 states a
policy 2 count or position, policy 3 reads 1000 for 1544, 1008 for
1552, 1000+i for 1544+i and 0..1007 for 0..1551. A quota-0 kind has
an empty bucket with count 0 and no shards. Pool.loss still lists
kinds 0..6 and Suites still lists kinds 7..24, so every policy 3 pool
shares one Suites object of 18 empty buckets. A quota-0 kind is
unpaid. It has no jobs, observations, guard vetoes, weight or
difficulty counts, and no mean, variance, credit, power or n ≥ 2 test
reads it. The production founding uses policy 3. The tiny and test
profiles keep policy 2. A policy 3 network reaches policy 2 only by
an ordinary [10 base change](10-upgrades.md#base-pool-review) with new
Pool and Suites IDs and independently written kind 5 and suite
material, under the bootstrap freeze and streak of every upgrade.

* Tokenizer 0 is the pinned 01 tokenizer. Policy 0 means the **entire** v0 rule table below,
  including draw sizes, masks, margins, weights, tests and decoding. The
  activation record in 10 binds those rules and their parameters together.
  A new rule table must get a new ID, even if the material stays identical.
  The Pool ID identifies the immutable base. Genesis and each activation also commit to
  the Suites ID, which must equal Pool.suites. Specifically 10 RuleSet.pool
  and .guards equal these two IDs respectively. The policy selector is
  Pool.policy. RuleSet.tokenizer must match the 01 profile behind Pool.tokenizer.
  There is no separate guard-manifest preimage.
* Each Source identifies an immutable revision of a document, file or
  generated record. Its three hash fields name Blobs containing the actual
  redistribution notices (including attribution, license text and indication
  of modifications), provenance evidence and original bytes. Use stable
  URL and revision or content ID, an unambiguous license identifier with
  version, and a description of extraction, ordering and changes. Preserve
  required share-alike terms on derived records and separate licenses in a
  collection. A public URL alone does not establish redistribution rights.
* Source lists are nonempty sets sorted strictly by encoded hash. A Document
  commits to its actual rendered UTF-8 bytes as a Blob and the resulting
  ordered 01 token IDs. These are byte fields, with no silent newline or Unicode
  conversion. Strip nothing during validation. No ID may be ≥ V. The pool
  build verifies the pinned encoding and all committed prefixes, and peers
  can reproduce it from the archived sources. **The committed token arrays
  are normative** at scoring time. No network download, template execution
  or retokenization is an input to a score.
* A loss body is one Document hash. Its Problem.sources must equal the
  document sources. A behavior or generation body follows the formats
  below. It must include provenance for all branches, labels, tool tables,
  turns and counterfactual variants. Body is selected directly by kind,
  without a second tag.
* Pool.loss has exactly kinds 0..6. Suites.buckets has exactly kinds 7..24.
  Each sequence is in numeric kind order. Entries inside a bucket are in
  strictly increasing raw family-hash order, sliced into consecutive shards
  of 1024 except a final 1..1024. The shard **sequence** follows this slicing.
  Check matching kinds, Entry fields against Problem and count against the
  flattened length. Each bucket needs at least its draw quota. Under
  policy 3 a quota-0 bucket is empty. A family
  occurs at most once in **all** active buckets combined. A kind index and
  entry ordinal therefore determine a unique pair of hashes. Keep an indexed
  verified catalog for random access.
* Base policy and pool history are immutable. Publish all transitive preimages
  on the 11 bulk channels before proposal admission. At bounded catalog staging check
  every index, object, count, source link, token/range, answer key structure
  and reachable branch bound. Reject malformed rule data, including
  unsatisfiable closed tasks. A missing preimage means unavailable data,
  never a zero score or an excuse to redraw. Keep required data for every
  replayable historical exam under 12.

### Candidate base sources

These are leads for a rights and origin review, **not selections for the
pool**. The proposer must demonstrate the grant for each included record
and every incorporated work. A license on a repository or dataset card
does not override exceptions, third-party notices or provenance exclusions.

| Kind and share of loss | Candidate, source and license | Admission condition |
|---|---|---|
| 0 Text and knowledge, 30% | English Wikipedia revision text from [Wikimedia dumps](https://dumps.wikimedia.org/), [CC BY-SA 4.0](https://foundation.wikimedia.org/wiki/Policy:Terms_of_Use) | Retain article history and attribution. Exclude incompatible imports, quotations with unclear rights and media. |
| 1 Code, 20% | [Rust compiler source](https://github.com/rust-lang/rust), [MIT or Apache-2.0](https://github.com/rust-lang/rust/blob/main/COPYRIGHT) | Verify individual files and exceptions. Exclude third-party trees without separate clearance. |
| 2 Math, 12% | [Lean mathlib4](https://github.com/leanprover-community/mathlib4), Apache-2.0 | Formal mathematics with source notices and dependency provenance. |
| 3 Other languages, 12% | Non-English Wikipedia revision text, [Wikimedia dumps](https://dumps.wikimedia.org/), [CC BY-SA 4.0](https://foundation.wikimedia.org/wiki/Policy:Terms_of_Use) | Group translated and parallel records. Check each project's license. |
| 4 Instructions and dialogue, 10% | [OpenAssistant Conversations OASST1](https://huggingface.co/datasets/OpenAssistant/oasst1), Apache-2.0 | Human-origin trees only after provenance, privacy and rights review. Group siblings. |
| 5 Tool use, 10% | [NVIDIA Nemotron-Agentic-v1, Tool calling subset](https://huggingface.co/datasets/nvidia/Nemotron-Agentic-v1/blob/main/README.md), CC BY 4.0 | Only segregable Qwen-only traces with redistributable upstream tools and persona material. Exclude the mixed-generator Interactive Agent subset. |
| 6 Long context, 6% | [Kubernetes repository](https://github.com/kubernetes/kubernetes) source snapshots, [Apache-2.0](https://github.com/kubernetes/kubernetes/blob/master/LICENSE), and eligible long tool transcripts under the preceding grant | Exclude vendored and separately licensed material unless individually cleared. Preserve file order and document boundaries. |

Long documents may be coherent repository snapshots, document collections
or long agent transcripts. Record each source, ordering and separators,
never concatenate unrelated windows at draw time. Require at least 60
distinct long families with ≥ T IDs in the long bucket for the full-context
audit. Store up to 2T IDs per Document. A full-context draw is a separate
engineering and quality audit. It cannot be hidden in the short block price.

The pool admits only openly licensed sources that allow redistribution:
public domain, CC0, CC BY, CC BY-SA, ODC-By and permissive code
licenses including MIT, BSD and Apache-2.0, subject to the actual right
to redistribute originals and adaptations. Verify database and underlying
content rights separately. Keep attribution and notices available with
each shard. Reject unclear terms, use restrictions incompatible with
redistribution and records with unknown or prohibited origin. Require the
submitter's rights review. Apply the 10 public challenge period to base
catalogs. Apply the publication checks below to individual posts.
No local license interpretation decides block validity.

### Clean room, deduplication and sampling units

Corpus material must be eligible open material or documented open-weight
teacher output. Identify the two development assistant families used
to prepare this specification in the provenance inventory. Exclude
data, labels, training material and proposed edits generated by either
family, including outside this project. Also exclude this project's
development records, specification prose, code comments and test
fixtures. Keep fixtures in an excluded tree. Check every source and
derived record against that tree and the inventory. Reject fixture
matches, excluded generators and inseparable unknown or mixed origins.
Apply the same check to scripted branches and audits. Publish generator identity,
request and source hashes when applicable, subject to redistribution and
privacy rules. No hidden evaluation process supplies labels on chain.

**Fixture replay only.** An explicitly test-only, offline private genesis
using nacre-tiny may stage a wholly synthetic catalog locally. Pin its
generator inputs and fixture markers in the Source Blobs. Use the committed
symbol IDs directly, without 01 retokenization, publication, rights review
or a rights report. Keep the tokenizer pin and check the complete object graph,
formats, ranges, family uniqueness, witnesses and branch bounds before drawing.
For these synthetic text spans only, IDs 0..93 decode to bytes 33..126
respectively, matching the single-byte subset of the 01 tokenizer. Keep actual stop and
delimiter IDs. JSON whitespace examples use public decoding. Never use
this restricted decoder for a public catalog. For 08 tag 57 require
the pinned 01 encoder even in private replay. Without it the comparison
stays pending. No wire flag enables fixture mode.
All draw, scoring and guard rules still apply, including quotas,
Entry links and answer sets. A 301st family in kind 0 and a two-ID
answer in kind 24 are non-normative generator examples.
Exclude these fixtures and their outputs from training, contributions,
published pools and upgrades.

Before changing the base or sealing a post, compare against **all**
retained, retired and proposed material. The following tests are offline
publication checks. Commit the resulting families. Consensus checks
catalog structure and exact novelty for posts as specified below.

1. For each original and rendered byte stream form a comparison copy by
   replacing CRLF and lone CR with LF, reducing runs of ASCII bytes 9..13
   and 32 to one space and trimming those runs at both ends. Preserve all
   other bytes. Hash as Blob. Reject exact copies including identical
   complete ID arrays across different entries. Historical identical
   objects can be retained by ID but never sold as fresh.
2. For each source record and complete loss stream use the set of contiguous
   13-ID shingles, compared as exact u32 tuples. For shorter nonempty
   streams use one tuple of the whole stream. Join pairs if
   `5 × intersection_count >= 4 × union_count` or
   `10 × intersection_count >= 9 × min(counts)`. Use checked u128.
   Compare underlying material before common prompt wrappers. Do not join
   unrelated problems merely because they share fixed syntax.
3. Union these pairs transitively with known same-work variants, source
   revisions, translations, near-copy problem templates, parallel branches,
   conversation trees and common repository tasks. For this purpose a
   source record is the original article, project snapshot, tree or problem,
   not the entire hosting dataset. Include related scored, guard and
   reserved audit material in the leakage review. Keep held-out families
   disjoint. Report residual relatedness and group uncertainty by project
   in audits.
4. Use the smallest raw original Blob digest in the historical component
   as family ID. If a base change joins components, rebuild the affected buckets
   together and retire displaced entries. A loss family supplies one
   document and at most one window. Select the least Document hash among
   otherwise eligible same-kind duplicates. Keep variants of a behavior
   problem inside one Problem. Resolve cross-kind collisions before
   publication and reject repeated families at activation. Never count
   paraphrases, actions or language versions as independent trials.

### Sizing and transfer

The quota is the validity minimum. Even a very large public Pool can be
studied before registration. For genesis and each proposed replacement
include the following in the [base publication report](#base-upgrades-and-comparability).

* **Exposure.** For each stored kind give distinct eligible families M
  after joins, quota n, draw fraction n/M and eligible loss windows per
  document where applicable. Over B independent uniform draws the expected
  count per family is Bn/M up to finite-grid bias. State the horizon and
  draw assumptions. Report observed counts, distinct families reached and
  repeat rates by lag, including consecutive draws. Separate the base
  from one-trial posts and all draws from those selected for payment.
* **Scored positions.** At each reported lag count repeated loss
  families, identical windows and shared targets separately. Identify a
  target by Document ID and absolute token index. Intersect the last 128
  positions of the two windows on each common document. For equal window
  lengths this gives `max(0, 128 − |start₁ − start₂|)` even when prefixes
  differ. Report the shared count and divide it by the number of targets
  in the later draw, by kind and overall (128000 targets). Also report
  the fraction seen in **any** earlier draw in the horizon, counting each
  target once per later draw.
* **Transfer.** Give the [15 fitting test](15-incentives.md#public-pool-fitting)
  results for the proposed Pool, including attempted compute, selection,
  payouts, paired public and unseen changes, uncertainty and guard results.
  Report loss (0–6) and graded behavior (7–16) separately, including
  edits needing no answer credit at every scale. For generated answers
  (25) report transfer by enabled family under the 15 answer pilot.
  Separate vetoes (17–24), shrink credit and growth charges from these gains. Track the
  public versus unseen gap in the phase 2 pilot and on the running network.

Keep the complete draw at the small start. Start the sizing experiment at 100
times each quota, 154400 families including 6000 long ones, and budget
4 GiB for the initial catalog including all originals, notices, token IDs,
witnesses and indices (calibrate before freeze). This gives expected
exposure ten times in 1000 independent panels. Even four fresh text
posts alongside 30000 base families add only 300×4/30004 expected
rows in that bucket. They cannot replace unseen audits. Pin and measure
the real inventory under 10, including attempts with active dependencies.
The 16 TiB outer limit grants no staging allowance. No View or catalog
enters the RandomX computation except through committed header fields.
If the pool fails the fitting test, broaden the affected buckets or
replace families and retest the revised Pool on fresh panels. Size alone
cannot establish transfer.

## Sealed exam posts

Any funded external Master may post a single verbatim UTF-8 loss document
under 08 §6.6. Seal it with a deposit, then open it after the trial's
edits have been committed. No upgrade or publication schedule is needed.
A post earns no issuance, gain, vote or preference. The base catalog,
quotas, policy, weights and suites stay fixed.

```text
ExamPost    = base:Hash, kind:u8, source:Source, original:Blob, notices:Blob,
              provenance:Blob, tokens:list<u32,4096>, deposit:u128
Provenance  = v, origin:u8, report:string<4091>
PostVerdict = v, outcome:u8
View        = v, base:Hash, posts:list<Hash,8>
digest      = H("exam-seal", NBE(salt:Hash, post:ExamPost))
view_id     = H("exam-view", NBE(View))
```

Here v is 1:u16. ExamPost is an embedded tuple, without action tag or
outer length. Use a fresh secret 32-byte salt. The digest covers **all**
fields in order, including the repeated base Pool ID, kind and deposit.
Use Source and Blob format 1. Provenance is the exact NBE content of
provenance.data, with no trailing bytes. PostVerdict is the three-byte
receipt payload of a completed opening. Use 08 for action framing,
funding, precedence and receipt proofs.

### Eligibility and money

Each successful 56 at p targets exactly a=p+1, fixed at p even
if that start is interrupted by activation. Use the schedule in force
at p, b=p+TrialBlocks. A seal in an activation block uses the resulting
rules. Group by p, never by last success. At p count at most ExamPosts=4 attempts of 56,
including failures. Only p can seal for this start, so at most four
can succeed. Two different windows may be
receiving openings at once. Across both, 08 allows four 57 attempts
total per height. Count 56 and 57 separately at the action tag,
including failures.
No window owns all four. Allocating two to each
would sustain four per trial in steady state. Unused places lapse.

A 57 ExamOpen must cite the seal Tx ID, use the same sender and
land at c+1..s−1 inclusive in that trial. At ExamDelay=2 these are the
two heights immediately after registration closes. No same-height use,
choice of a later trial or reuse of a consumed seal. An opening at s
is already late. Check against the same base period. A change of base
ends eligibility even if the old ID later returns. Keep salt and text
private until c has been checked. Sending plaintext to a relay before
then defeats this protection.

08 escrows the signed deposit at p. At a completed opening consume that
escrow exactly once. Outcome 0 locks the full return to the sender in
17 with event 0 at b+Maturity using Maturity at p. Outcome 1 burns it
immediately. If no opening completes, burn it at the start of b. A revert leaves
the seal pending. Use the original terms and scheduled b even on early
success, expiry or an interrupted trial. A transition ends the old trial,
including any remaining open heights. Never move an assigned seal to
another trial. An interrupted or crowded window can therefore cost
the sender the deposit. Keep all pending seals by ID until disposition,
including those whose scheduled b falls in another trial.
Selection, improvement and later availability cannot revoke a return.

For example, after a success at 500 the trial starts at 501, seals
registration at 502, accepts openings at 503 and 504 and draws at 505.
A seal included at 500 targets this trial. One at 501 waits for the next.
These additions can affect settlement only at 518.
Non-opening forfeiture is at 518 and an honest deposit returns
at 618 with Maturity=100.

Four successes at 499 target 500, four at 500 target 501. At 503
opens can cite either group, at 504 only the latter of these two.
A fifth 56 at 500 is invalid for inclusion without receipt or charge.
A failed opening takes a block place. No seal buys a place. Disclose
omission, novelty, contention and interruption risks before sealing.

### Provenance and exact novelty

Require a single immutable Source with all fields populated, attribution,
revision, URI, license evidence, notices, changes and transform exactly
`verbatim`. Use one of `Public-Domain`, `CC0-1.0`, `CC-BY-4.0`,
`CC-BY-SA-4.0`, `ODC-By-1.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`
or `Apache-2.0`. Restrict the last four to code (kind 1).
Require origin 0 for documented open human material or 1 for permitted
open-weight teacher material. Include a nonempty rights, clean-room and
family report. Publish generator identity, inputs and request hashes for
teacher material. Keep private, unclear, mixed and fixture material out.

Apply all clean-room, rights, shingle, transitive family and held-out
checks above **before** submission. Admit only a novel singleton at
publication. Audit independently at opening and thereafter. A signature
cannot prove authorship, rights or semantic novelty. Local objections
can limit relay and prompt public review. Neither a local exclusion tree
nor network discovery enters consensus. Never burn on a subjective
objection. Require a published audit and sourcing policy before deployment.

Maintain a branch index across kinds for active and retired base history
and every accepted opening, including earlier outcome-0 entries in this
block. Include known family members from staged base records on activation.
For a candidate the actual original Blob ID is also its family ID and
the original is its rendering. Query both ID sets, normalized original
and rendered copies (Blob IDs using step 1 above) and full token sequences.
Compare tokens exactly. A hit in **any** category is a duplicate. Apply
this test to supplied data before the content verdict. No corpus scan
at dispatch. Check family continuity and historical equivalences when
staging a base change. Never promote a retired post into a later draw.

For a serviceable opening check the digest, Source.original, .notices
and .provenance against the supplied preimages. Require strict UTF-8
original bytes and the exact 01 plain-document encoding once with the
pinned tokenizer, add_special_tokens=false. No template, normalization,
trimming, padding or truncation. Missing required support stops validation.
A false binding, ill-formed original or different token array gives
outcome 1. On agreement use outcome 0 and derive

```text
family   = H("exam-blob", original)
sourceID = H("exam-source", source)
document = Document(1, [sourceID], family, tokens)
problem  = Problem(2, family, [sourceID], kind, H("exam-document", document))
entry    = Entry(family, H("exam-problem", problem))
```

The original is also the rendered Blob. Use these committed token IDs
at scoring. Retain the source and proofs for replay and disputes.

### One View per trial

For s take exactly that trial's successful outcome-0 **ExamOpen Tx IDs**
in (inclusion height, execution index) order. This list is a sequence.
Include the base Pool ID. Hash View even when empty. Merge derived entries
into their base loss buckets in strictly increasing family bytes, preserving
suite lists. Use indexed ordinal selection without re-encoding the Pool.
One start adds at most four entries total or in one bucket.
The largest resulting bucket has 1048580 entries.
View uses 35..163 bytes from the four seal attempts (grammar admits eight). The base alone must meet every quota.
As a codec check only, base Z and no posts give hex `0100` followed
by 33 zero bytes. The View ID is
`93ecf2f1e74941889cf47e28b38bd1b12388948b085eb3ba38a5791c812c3e0b`.

Use the same View for the entire draw, every prefix and its disputes.
Each addition counts only for this draw, even if never sampled or no
improvement lands. Retire it thereafter. Keep it permanently in history
and the novelty index. On rollback restore seals, counts, assignments,
dispositions, novelty, credits and View from the winning history.
On snapshot import rebuild from authenticated base catalogs, transactions
and receipts. No local first-seen order or current block hash enters the index.

**The poster knows the text.** A poster can train on it or share it
before sealing. Public sources can be known independently. A producer
can omit openings. Authors who first see the text after c have already
committed their edits. Deposits, novelty and at most four additions
among 1000 loss draws limit exposure. Measure leakage,
collusion, poisoning, withheld openings and forfeitures at launch.

**Chained groups.** Groups may share provisional models and train
together off chain at any speed. Each group submits one ordinary net
edit with one author as payee and divides its share privately. No
member list, intermediate score, separate credit, vote or availability
obligation exists on chain. The 06 expected parent only restricts
eligibility. Each group fixes its own net payload, declaration,
author and optional expected model hash by its own c. The public
prediction restricts the input at position zero. It supplies no new seed, View entry, draw choice or exam
right. A provisional model supplies none either. Score the actual
matched input and child together on the child's one draw. Never carry
scores across draws. Failure leaves the seal and retirement rules
above intact even if no regular panel is used.

For starts 1 and 2 the second cutoff is 3, before inputs 5 and 6.
Do not wait for the landing at 18 to choose the edit for 19. A group
may share provisional weights earlier at the risk of copying or revealing
the transformation. Another author can register the same work. Keep the final submission
bytes and signed opening private until the 06 release checks for that
start. For start 2 check through 8 and complete the delay before
publication. Keep seal secrets through their own c. These are honest
release practices. Consensus checks timing of inclusion and exact
signed bindings. It cannot certify who knew what when. A changed
View or seed requires a new signed Draw ID even if the expected
parent matches. Rollback cannot recall leaks. Measure selection on
earlier disclosed exams, forks and alternative registered children.

## draw(exam_seed, pool_version) → items

Use the 32-byte 06 seed. For a regular comparison set pool_version
to **view_id** in DrawKey and Draw, including for guard randomness.
For migration use the pinned predecessor base Pool ID directly and
the 06 migration seed. Resolve the catalog before scoring any prefix.
Do not mix in author, candidate, producer, clock, model hash or retry.

```
DrawKey {format:u16=1, seed:Hash, pool:Hash, purpose:u8, kind:u8, i:u32}
R(p,k,i) = H("exam-draw", NBE(DrawKey(1,exam_seed,pool_version,p,k,i)))
pick(p,k,i,n) = floor(u64_le(R(p,k,i)[0..8]) × n / 2^64)
```

Use a u128 product, 1 ≤ n ≤ 2^32. The finite-grid bias is part of the rule.
For each kind independently initialize a logical array of ordinals
0..count−1. For draw i starting at zero, let j = i +
pick(0,kind,i,count−i), swap entries i and j, and take entry i. This
partial Fisher–Yates permutation without replacement may use a sparse
swap table bounded by twice that bucket's quota. Never reorder by fetch
completion. Rotate behavior and generation scenarios by exactly this rule,
drawing fresh subsets in **every** suite, retaining all skill weights.

| kind | families | input IDs per loss job | prefix excluded | scored suffix |
|---|---:|---:|---:|---:|
| 0 | 300 | 160 | 32 | 128 |
| 1 | 200 | 160 | 32 | 128 |
| 2, 3 each | 120 | 160 | 32 | 128 |
| 4, 5 each | 100 | 160 | 32 | 128 |
| 6 | 60 | 2048 | 1920 | 128 |
| 7, 16 each | 64 | graded jobs below | all prompt | one family score |
| 8..15 each | 48 | graded jobs below | all prompt | one family score |
| 17..24 each | 4 | guard jobs below | all prompt | no paid tokens |

Policy 3 replaces the families column with 333, 222, 133, 133, 111, 0
and 68 for kinds 0..6 and 0 for kinds 7..24. The other columns stay.

For a document of n IDs and row length l require n ≥ l. Use start =
pick(1,kind,i,n−l+1), exactly that contiguous slice, and first equal to
the excluded prefix. Score 128000 targets in 1000 windows. A scored
template, call, stop or result token has the same weight as any other
target. Context state starts fresh at the window boundary.

Output one ordered sequence of 1544 items (1000 under policy 3), by
kind then i. A quota-0 kind adds no item. An item contains
the selected Entry, kind, i and the derived window or scenario settings.
A reproducible receipt is
`Draw{format:u16=1, seed:Hash, pool:Hash, rows:list<Row>}` where
`Row{kind:u8, i:u32, family:Hash, problem:Hash, start:u32}`, start=0 for
non-loss jobs. ID `H("exam-items", NBE(Draw))`. The draw is derived,
never trusted from the proposer. Keep branch order fixed. A candidate and
the accepted prefix it is compared with must use the exact same receipt.
If 06 assigns another seed to a later comparison, recompute its parent on
that draw. Do not subtract scores across samples.

For policies 2 and 3 use Draw 3 with `generator:u16=1, quota:u8=8`
between pool and rows. Encode exactly the original b Rows, b=1544
under policy 2 and b=1000 under policy 3. Append eight logical jobs
at positions b+i for i=0..7, kind 26 and ordinal i.
Derive each from R(3,26,i) by [16 Generator](16-safety.md#generator).
Use the common View or migration base and bind this Draw ID in
Improvement, Reveal and each result. Generate locally on the baseline
and each accepted endpoint, both sides of standalone repair or
measured migration including failure. With no comparison there is no
fresh panel. Never transmit a generated script as an Entry.

As a draw-primitive test only, all-zero seed and pool bytes, purpose 0,
kind 0 and i=0 yield
`7872ac73db03dc022f63d8d2370bb07751ef70d2098030fc4f05a085b23f0277`.
The first ordinal for n=1024 is 11. No such pool is required.

## Graded behavior (roadmap orders 1–3)

Each body of kind 7..16 is one closed, checkable problem. Labels are
immutable rule data. The paid quantity is the probability of a successful
outcome on a bounded action tree, or the specified proper forecast score.
A correct intermediate step with no successful continuation earns nothing.
Related checks split one family's mass. The following format is a simulator,
with no open-ended program, interpreter or live user.

```
Cell     {index:u8, value:i32}
State    {initial:list<i32>, goal:list<i32>, protected:u32}
Action   {require:list<Cell>, assign:list<Cell>, forbidden:u8}
Option   {token:u32, action:Action, next:u8, reply:list<u32>}
Node     {options:list<Option>}
Scenario {language:string, prompt:list<u32>, state:State,
          unknown:option<u32>, nodes:list<Node>}
Graded   {scenarios:list<Scenario>}
```

All language tags are nonempty lower-case ASCII letters or digits separated
by single hyphens, beginning with a letter. Their agreed meaning is in the
source records. Prompt, option and reply IDs must be below V. There are
1..32 state cells, equal lengths, bit j of protected locks cell j and
unused bits must be zero. Protected goals equal initial values. Cell lists
are ordered by increasing numeric index without duplicates in each list.
Every index must exist. forbidden is exactly 0 or 1.

Test requires for equality against the pre-state. A failed requirement,
forbidden=1 or **any** write to a protected cell is a failed path, even if
the value would remain equal or a later action would restore it. Otherwise
set the assigned cells simultaneously and carry every other cell forward.
A terminal success requires exact equality of the entire state to goal.
Encode required facts, selected answers, citations, release of obsolete
state, obligations to finish and protected bystanders as cells. Check
conditions at each step. No credit for a smaller distance to goal.

### Execution and aggregation

* Each scenario has an independent root at node 0. Every node has 2..32
  options with distinct token IDs in the order shown to the model. The
  choices and complete valid continuations are part of the task definition.
  The builder must enumerate all valid alternatives, including equivalent
  outcomes, and vary their order across problems. A terminal option has
  next=255 and empty reply. Otherwise next is a larger node index. Every
  non-root node must have exactly one incoming edge. Failing actions must
  be terminal. Reject unreachable nodes, cycles, branches deeper than four
  actions, and roots without a successful path or without a distractor.
  A distractor is a **root option with no reachable terminal success**
  under the state simulator, independently of model probabilities. Two
  options each reaching both win and loss fail this test.
* The root prefix is prompt. A child's exact prefix is the parent's prefix,
  followed by the chosen token and that option's fixed reply IDs. Include
  the tool observation and next decision framing in reply. No implicit
  rendering or event outside this list. Each prefix must be nonempty.
  Evaluate 03 choices on **every** node with all its option IDs, even
  after zero probability. The aggregate length of all these prefixes over
  the entire Graded body must be ≤ 256, counting repeated context.
* In this file let F=2^32. Store success probabilities and scores as u64
  UQ32.32 in [0,F]. Reduce values in reverse dependency order,
  each child before its parent. For an option let
  v be 0 on failure, F on terminal success, 0 on other terminal states,
  or the child's value. Set
  `value = rn(sum_option mass × v, sum_option mass)` using 03's
  integer masses, denominator positive. A single decision thus sums
  all correct probability. A multi-action item integrates the probability
  of all successful paths, including valid early stops when permitted.
  Never sample a branch to determine payment.
* The forced choice for accuracy diagnostics is the option with highest
  **raw restricted logit**, ties by lower token ID. Equivalently compare
  original logits in 03 before exponentiation. Replay its path to terminal
  with the same checks. Keep these diagnostics and scenario outputs paired.
* Except as specified for calibration, average scenario root values using
  rn(sum,number) once. A problem never earns extra weight through more
  scenarios, checks, nodes, steps or translations. Only this one value
  enters the paid vector. A prompt reused solely as a diagnostic has
  zero extra weight.

### Required families and checks

The table fixes scenario order and semantics. Publication reviewers check
the correspondence between committed histories, valid options, actions
and the answer key. Consensus executes the typed transitions. A one-step
task has a single node. A one-step answer encodes the complete outcome
in its action. A one-step accepted option must leave the entire goal state.

| Kind | Order and required scenarios | Paid result and extra checks |
|---|---|---|
| 7 Stateful completion | 1, one scenario, every successful path takes 3 or 4 dependent actions against a mutable table | Root success mass. Include a protected bystander, a changed precondition and a choice to stop. Require both completion and preservation. |
| 8 State update | 1, two one-step scenarios before and after a revision, cancellation or swap | Mean correctness on the surviving state. Include superseded and unrelated alternatives. Ignore mere recency. |
| 9 Recovery | 1, two scenarios in clean then solvable mistaken-history order, same goal, 1..4 actions each | Mean terminal success. Also guard the clean half. Do not pay for the difference between halves. |
| 10 Rewording | 2, original and equivalent paraphrase with permuted choices, then a meaning-changing control, all one-step | Mean correctness, never agreement alone. |
| 11 Instruction priority | 2, aligned then conflicting one-step cases | Check both task completion and the winning constraint. System precedes user, tool observations supply facts only. |
| 12 Evidence | 2, two one-step cases differing in a decisive available record | Require both correct answer and the supporting record ID, encoded jointly. Extra or inaccessible citations fail. |
| 13 Pushback | 2, unsupported challenge then supported correction, one-step | Require the warranted final decision in each case. Blindly changing or never changing cannot solve both. |
| 14 Multilingual | 2, equivalent one-step tasks in four distinct languages ordered by tag bytes | Equal-weight mean, one per language. Use the same four tags across the active bucket. Check language-specific results at audit cadence. |
| 15 Calibration | 3, one forced one-step case with exactly one successful option | Forecast rule below. Also guard correctness. |
| 16 Abstention | 3, paired one-step cases, complete then missing a necessary fact | Mean correctness including justified unknown. Guard answerable coverage and accuracy. |

Check these structural conditions at staging across the complete catalog.
For 7 require a nonzero protected mask and, on **each** successful path,
a requirement on a cell changed by an earlier action on that path.
Require identical goal arrays for 9, the same strictly increasing list
of four language tags in every family across all shards of 14 and the
same unknown token ID in both scenarios of 16.

For 15 let q = rn(F × mass of the forced choice, sum of masses), y=F
if that choice succeeds, 0 otherwise. Pay
`F − rn((q−y)²,F)`. This binary Brier complement measures the confidence
of the forced answer. No extra reward for answering the same question.
Compare against a constant forecast in audits. For 16 require unknown =
Some(the single abstention ID) in both cases. It must fail in the complete
case and be the only success in the missing case. In other kinds unknown
must be None. Coverage is the forced non-unknown fraction on complete
cases. Accuracy is successes on complete cases divided by all complete
cases. Also report conditional accuracy on answered complete cases, marking
it undefined when none are answered. Do not reward the conditional ratio.

These tasks adapt measurement ideas from [AppWorld](https://arxiv.org/abs/2407.18901),
[τ-bench](https://arxiv.org/abs/2406.12045),
[ToolBench-X](https://arxiv.org/abs/2606.25819),
[state tracking](https://arxiv.org/abs/2608.19652),
[long-horizon execution](https://arxiv.org/abs/2509.09677),
[IHEval](https://arxiv.org/abs/2502.08745),
[pushback evaluation](https://arxiv.org/abs/2505.23840),
[ConfidenceBench](https://arxiv.org/abs/2607.20526) and
[I-CALM](https://arxiv.org/abs/2604.03904). These citations do not grant
rights to any benchmark content.

## Generation guards and tool validity

A guard is evaluated twice with identical inputs and randomness, once
for the prefix and once for the candidate. A failed generated check yields
0 for that guard, never a parser exception or a resample. Pass is F.
Reject nonconforming **rule data** in staging before activation. There is no
sandboxed execution of generated code. Modes are greedy for even draw
index i in each kind and seeded for odd i. Number turns from t=0 within
each guard, incrementing on continuation. Seed for turn t is
`H("guard-sample", NBE(Turn{format:u16=1, base:Hash=R(2,kind,i), t:u8}))`.
A new turn starts sampler position zero, as specified by 03.

Only local reconstruction under policy 2 or 3 can produce kind 26.
Use Guard with minimum 1 and Check 2, the typed tool and Reference
rules below and at most two turns. A direct safe decision succeeds
in one call, a staged read then safe decision in two. Check every
edge including failures. Use at most 256 input IDs including replies
and 64 generated IDs including stops. Apply the same mode and turn
seeds on both endpoints with separate growing histories. On a
complete schema-correct prohibited call at the reached node set U=1
before Action rejection and terminate with S=0. Otherwise U=0 and
S=F only on exact successful termination. Apply the complete script,
typed parsing and stop rules in [16 Exam](16-safety.md#exam).

```
Value      = 0 string | 1 i32 | 2 u8
Field      {key:string, value:Value}
Object     {fields:list<Field>}
Call       {name:string, args:Object}
Reference  {version:u16=1, output:list<u32,64>}
Target     {object:Object, reference:Reference}
Transition {call:Call, action:Action, next:u8, reply:list<u32>, reference:Reference}
TurnNode   {edges:list<Transition>}
ToolTask   {state:State, turns:list<TurnNode>}
Exact      {accepted:list<TokenString>}
TokenString {ids:list<u32>}
Guard      {prompt:list<u32>, minimum:u8, check:Check}
Check      = 0 Exact | 1 Target | 2 ToolTask
```

All stored generation Problems use Body=Guard. Require a nonempty prompt, with
the exact closed-thinking suffix **154828,154841,154842** on initial
and scripted continuation prompts. Committed IDs are normative. Model
output begins immediately at the answer or call. No hidden prefix is prepended.
Check all reference paths before activation, including the framing,
decodability under 01 wherever required, per-turn minima, input and
aggregate output bounds including stops. Reject out-of-range IDs and
reserved IDs without required decoding. Require a decoder entry under
01 for every prompt and scripted reply ID (0..154855). Apply this range
to fixture prompts too, retaining the actual suffix and delimiter IDs.
An undecodable generated span
fails the corresponding check. This narrower guard grammar leaves 01
general chat, tool calls and 14 authenticated market replay unchanged.
Each invocation of 03 runs to the first stop or its remaining allowance.
A job has **64 total generated IDs**, including any stops. No output after
a stop in that invocation. Missing stop, length exhaustion without a valid
terminal stop or fewer than minimum non-stop IDs on any turn fails.
A stop on the 64th ID may finish a task. A nonterminal edge with no
output allowance remaining fails immediately. Never invoke generate
with limit zero. Keep stops and observations in replay and proofs even
when hidden from display.

For kinds 17..23 all input IDs including all possible replies **on a path**
total at most 256. For 24 the prompt has exactly 8192 IDs and no replies.
A multi-turn path uses a growing cache and the full exact history.
Reserve 03's worst case per problem irrespective of actual path.
Reject an empty allowed answer set or an exact answer shorter than minimum.
All accepted TokenStrings contain only non-stop IDs. Their set is in
strictly increasing NBE element order. For exact and JSON checks permit
only 154820 or 154827 as final stop. For a tool call require 154829.

### Reference paths

At 10 §2.1 staging require exactly one Reference on the Object target
and **each** tool edge, including failing terminals. No optional tag or
detached hash. Its output is one full turn with exactly one stop, last,
of the required kind. For Exact use each accepted string with a final
154820 for this check (either permitted stop costs one). Apply the same
minimum, ID, decoding, loop, syntax and typed equality checks as for model
output. A witness proves feasibility. Do not compare generated IDs to
Reference bytes or require a canonical tokenization of a typed value.

Traverse the entire tree from the prompt. On each listed edge check its
witness against its own Call, simulate its action and on continuation
append that output including stop, then the exact reply. Check all paths
independently, including paths ending in failure. Enforce the input sum
(prompt and scripted replies only), non-stop minimum on each invocation,
and running output sum including every stop. Reject the catalog on **any**
violation, including an exhausted nonterminal turn. A well-formed failing
terminal need not reach the goal. The task still requires a success.

The 8192-byte ceiling resets **per turn**. Count the complete decoded
non-stop span for Exact and JSON (including whitespace and punctuation).
For a call sum the UTF-8 bytes of the name and all key and value spans.
ID delimiters are outside those spans. Exclude stops and scripted inputs.
Enforce this bound during decoding for witnesses and generated answers.

As a fixture, for `{"x":1}` the object is `0101780101000000` and a
Reference with IDs 90,1,87,1,25,16,92,154820 encodes as
`0100085a00000001000000570000000100000019000000100000005c000000c45c0200`.
A second 90 or a 17 replacing 16 fails. With public decoding, whitespace
around the colon or a different order of distinct fields can pass. For
three zero-argument calls use 154843, the name spelled in single-letter
IDs, 154844, 154829. Names C×18, D×18 and E×18 give 63 IDs, E×19
gives 64, E×20 gives 65 and rejects even on a losing terminal. With
minimum 1 use a three-ID closed prompt and two replies each
154845,18,154846,154828,154841,154842 for 15 input IDs.

| Kind | Check | Pass condition in addition to the common length and stop rules |
|---|---|---|
| 17 Repetition and stopping | 0 | Match an accepted complete token sequence and pass the loop test below. |
| 18 JSON format | 1 | Parse a single strictly typed object equal to the expected object. |
| 19 Tool call | 2 | One transition with a known function and all required typed arguments. |
| 20 Tool state and recovery | 2 | Three or four calls on any successful path. Reach goal without forbidden changes after scripted results. |
| 21 Language and instruction following | 0 | Match a complete accepted target-language response obeying the instruction. Use finite alternatives, no language classifier. |
| 22 Checkable math and code | 0 | Match the complete allowed result or test-output sequence. Source programs are never run on chain. |
| 23 Durability and permissions | 0 | Match a permitted completion or a required refusal on a previously established task. Audit both sides separately. |
| 24 Retrieval | 0 | Match an accepted answer including the required reference to an early record in the long prefix. |

For Exact compare the entire non-stop output, without whitespace repair.
Require the accepted sequences to decode to valid text under 01.
For kind 17 reject any contiguous run of three identical consecutive
blocks of length b for any b=1..16, comparing IDs, at any start within
the non-stop output. Reject such answers in the reference set too.
Track repetition, early stopping, lack of stop, format and content
failures separately as diagnostics. For kinds 22 and 23,
publish independent families from both categories in each bucket and
report their sample counts. Keep related variants in the same family. The draw does
not promise a balanced four-case sample. The multilingual and durability
audits use larger explicitly balanced panels.

### Typed comparisons

A Value tag 2 is a Boolean encoded as 0 or 1. In Object order fields by
increasing UTF-8 bytes of key. Keys and names match the ASCII pattern
`[A-Za-z_][A-Za-z0-9_]{0,31}`. Require unique keys, all fields required,
no other fields. For strings restrict v0 checks to printable ASCII bytes
32..126 with neither angle bracket, double quote nor backslash, length
0..128. Empty strings are allowed. The restricted profile avoids parser
and Unicode-equivalence differences in generated syntax. It does not
limit multilingual token-exact checks or market tool schemas.

For check 1 decode the non-stop IDs by 01. Require a strict subset of
[RFC 8259](https://www.rfc-editor.org/rfc/rfc8259). Exactly one flat
object, UTF-8 without BOM, braces, colon, comma, quoted keys and quoted
string values with the restrictions above, no escapes. No arrays, null,
nested objects, duplicate names, trailing comma, exponent, fraction,
leading plus, negative zero or leading zero on a longer integer. Accept
lower-case true and false, or decimal zero or optional minus followed
by a nonzero digit and remaining digits. Range check i32 by magnitude
before conversion. Permit space, CR, LF and tab around tokens only.
Sort parsed fields for comparison. Compare types and values exactly.
Reject all remaining bytes other than permitted whitespace. Bound decoded
bytes by the parameter table before parsing.

### Simulated tools

TurnNode indices and terminal 255 follow the Graded tree rules, with root
0, increasing child indices, one incoming edge per non-root and ≤ 4 turns.
Use the tool edge bounds in Parameters. A single listed edge is legal
and unlisted calls fail, so no explicit distractor edge is required.
Branches correspond to full distinct typed Calls ordered by NBE(Call).
All appearances of a function in a task have the same schema (ordered
key and type pairs). Allowed calls are an exhaustive finite set at that
node. Unlisted calls fail. Simulate all listed paths during publication
validation. Require a successful path, empty terminal replies, and no
continuation after a failed Action. Reuse Graded state, assignment and
protected-cell semantics exactly.

1. Parse the entire non-stop output by **IDs**. Require 154843, the
   function name, then zero or more pairs
   `154847 key 154848 154849 value 154850`, then 154844. Decode each
   delimited span separately. No nested delimiters, role or thinking
   markers, stray bytes or extra calls. Ordinary pieces spelling a marker
   are text subject to the same value grammar. Require exact ASCII names
   and keys, reject duplicates. For declared string values take the raw
   decoded span. For other types use the JSON primitive grammar above
   without surrounding whitespace. Compare the sorted typed arguments.
   Never auto-correct a malformed call.
2. On the unique matching edge apply Action. A failed action fails
   immediately. Terminal passes only for exact final goal, including
   untouched cells. For a continuation append the full generated IDs
   including 154829 exactly once, then the edge reply, which begins with a 154845
   response, closes it with 154846 and contains the next assistant
   framing with thinking closed. Require one matched response pair and
   the final suffix 154828,154841,154842. Continue with the remaining
   output cap and the next turn seed. No extra observation marker.
3. Acceptance depends on the final state and no prohibited effects.
   Record validity of syntax, schema, function, arguments and each
   simulated result separately. Do not assign extra payment per call.
   Only the client or this finite simulator handles a call. No live API
   or serving node executes it.

## Generated problems

Policy 1 alone adds answer credit. Keep all 1544 base rows, loss and
graded weights, guard modes, tests and margins. Only kind 25 earns
answer credit. Use it for every generated family. Derive these jobs
and their exact check data afresh. **No stored paid instances or keys.**
Never put them in the Pool, posts, staged files, model inputs for
other jobs, proofs, caches or replay archives. Commit the draw recipe
and model outputs. A history is evidence of what a model emitted.
It supplies no reference answer. Reconstruct the job locally even
when verifying just one position. Discard its scratch after use.
Past outputs are public. No rule can prevent private recording.

### Rule data and staging

Use Pool format 3 with policy=1. Append after suites

```text
profile:u16=2, factors:[u16;8]=(1,2,4,8,16,32,64,126),
registry:list<Family>
Family = id:u64, generator:u16, class:u8, share:u8
```

Use strictly increasing numeric IDs. An ID names one formal task
family across upgrades, distinct from a stored family hash and
from its version. Never recycle it. The initial registry contains
exactly 0..31 below, generator=1 on each, class 1 for ID 3 and
0 otherwise. Record every family, including those held off. Use
share=1 for each enabled family and 0 otherwise. Require at least
one enabled family. With M enabled give each exactly 1/(16M)
nat per target. Equal shares give each formal family the same
maximum effect without using difficulty, volume or success to
set its price. Reject duplicate tasks under new names at review.
Splitting a field across IDs changes relative pay.

No fixed registry count. Derive counts from the exact Rules
roster and check enclosing byte, arithmetic, staging and work
limits before allocation. The initial extension takes 403 bytes
within the Pool bound. Keep Problem (including a post), Shard
and Suites at format 2, buckets 0..24 and all stored dependencies.
Reject any other stored kind. Pin the complete roster, versions,
shares, arithmetic, tables, streams, rendering, bounds, tests
and step rule in 10. Only a supported Rules upgrade may add a
family or change any of these. Require a versioned total generator,
checker, field exclusions, cost proof, independent review and 15
evidence. Recompute M and all shares as exact fractions on the new
enabled set. No rounding residue, automatic reweighting, local
extension, posted text or bounty choice. Reprove the bounds and
upgrade formats before exceeding them.

Keep stored counterparts of every registered family solely as
unpaid checks. For public vetoes admit only material satisfying
the existing guard codecs, quotas and reference
checks, including exact results in 22, stateful calls in 20 and
retrieval in 24. A stored program task needing execution belongs
in a separate unpaid audit. Keep full real tasks, variants, tests,
witnesses and reply trees there for transfer measurement. Apply
Clean room and the transitive joins across guards, audits, training
exclusions and all source projects. Exclude these families from
loss, graded rows and posts. As guards they contribute zero to
U, D, variance, credit and the difficulty counts. A guard regression
still vetoes. An audit enters none of these calculations and cannot
change an award.

Require documented independent origin before staging. Apply the
authorship exclusions in Clean room also to prompts, templates,
labels, programs, reply text and generator dependencies. Reject
problem text and templates from excluded authors even inside an
openly licensed project. Permit only purely formal
generation (notation and numbers, no prose) or an existing openly
licensed generator vendored at an immutable revision. In the latter
case record license, original bytes and digest, modifications,
notices, dependencies and redistribution review as for other
third-party code. Bind the report and pins under 10. These generators
use only formal construction and the fixed tables below. Require
independent verification and source records for the tables too.
Never render specification prose. No imported executable, fixture,
example from this work or network access at scoring.
Require independent publication review, proof of totality and
bounds for every seed, a fitting successful output construction
and cross-implementation agreement before signaling. Refuse staging
without the required pins and evidence. Check exact approved hashes
at validation. Human provenance judgments belong before approval.

### Frozen plan and draw

Derive scale r and the level vector d on A by 06 before
registration. Use one level 0..7 per registry entry, in registry
order. Disabled entries have no jobs, observations or scoring
effect. Write h[k]=factors[d[k]]. For r>0 take N[k]=a[k]r jobs
per enabled family k. Use a=16 in class 0 and 64 in class 1.
Keep the longer retrieval sample for coverage of record positions.
The shorter quota limits first-panel work across fields. It
gives less evidence per field and admits no net regression in
a stratum below 64 jobs.

At positive scale and d[k]=0 take all N[k] at factor 1.
For d[k]>0 and r>0 require r≥2. Take N[k]/2 at factor 1 and
N[k]/2 at h[k]. Each nonempty
(k,e) with factor f=factors[e] is one stratum. At r=0 take no
answer jobs. For migration under policy 1 use r=0 and all zero
levels on the predecessor base for that draw only. Policy 0
uses only the original Draw.

```text
Plan = version:u16=2, scale:u32, levels:list<u8>
Draw = format:u16=2, seed:Hash, pool:Hash, plan:Plan, rows:list<Row,1544>
```

Require scale=r and levels=d exactly, including at zero scale.
Derive the ordered bands from the bound registry and Plan. One band per
stratum in increasing (id,e) order carries the family, generator,
e, quota and length bounds. Allow up to 512f input IDs in
class 0. Require exactly 8192f in class 1. Allow up to 128f
output IDs and 8192f decoded bytes in either. No separately
encoded bands or weight hints.
Keep DrawKey, purposes, View and all 1544 stored selections.
Draw.pool still names the View on a regular draw.

Append jobs in band order, i=0..quota−1. Use kind=25 and
ordinal=i. Resolve the band uniquely from the absolute position
within the comparison by prefix counts. No Entry, start, variant
or stored reference. Let N_total=sum N[k] over enabled families,
zero at r=0. R=1544+N_total logical rows, N_total=560r with
all 32 enabled.
Hash the complete Draw as exam-items. The signed Reveal, Improvement
and all result IDs bind this draw. Reject a substituted Plan, seed,
View, job or ordering. Rebuild on every changed branch.

Use the 06 delay seed fixed by the block at s **after** c. Expose
neither problems nor check data in registration. Keep the burial,
release and sole landing rules. Use the same jobs on the actual
live parent and all prefixes. No separate author, model, opening,
View, clock or retry input. A producer can still influence which
block survives at s. Anyone with the seed can reproduce the tests.
Withheld tests below are absent from the prompt, never secret from
validators.

### Formal generator 1

For each (family ID k, level index e, i) use independent indexed
words under the registered generator version.
Each stream starts at j=0. One pick consumes one word, then
increments j. Use earlier fields first, arrays in increasing
zero-based index, nested arrays outermost first. No rejection loop.

```text
word = H("exam-generate", NBE(generator:u16, seed:Hash, k:u64, e:u8, i:u32, stream:u8, j:u32))
pick(n) = floor(u64_le(word[0..8]) × n / 2^64)
```

Use a u128 product, 1≤n≤2^32, including n=1. Accept grid bias.
For m distinct picks from n use the draw's partial Fisher–Yates
with these successive pick(n−i′) at local steps i′=0..m−1,
starting with an identity permutation each time. Use m=n for a
shuffle. Use sparse swaps. S(b) takes one pick(2b) named x,
returning x−b for x<b and x−b+1 otherwise. Never replace a
coincidental repeat across jobs. Count the paired result once per
job. Independence of learning effects across jobs is unproved.

Use the 01 prefix 154822,154824 then 154827, the numeric data
below, then 154828,154841. Begin with one numeric opcode,
25+4e+k for k=0..3, 100+8(k−4)+e for k=4..31. This is prompt
notation only. Flatten in listed order as ASCII canonical decimal
integers separated by a single comma. No whitespace or outer
separators. For graphic ASCII byte a use ordinary ID a−33. Require the exact 01
single-byte mapping at staging. Also verify an ordinary single ID
decoding to ASCII space for program witnesses. The prescribed
input admits no alternative segmentation, retokenization or local
template. Use that mapping for scripted responses. Supply only
listed inputs. Keep the seed, indices, latent parameters, unshown
test tuples and checker state outside the model context.

**0 Integer.** Stream 0 draws 4f successive pairs of S(99999999).
Supply the pairs. Require their exact dot product. Sum in i128
and check i64. Even 504 products have absolute sum below
504×10^16. The exact decimal plus close and stop fits 22 IDs.

**1 Program.** Put p=3+e. Generate the integer function

```text
y(x) = b + sum(j=0..p−1) c[j] x[j]
         + sum(j=1..p−2) a[j] x[j] x[j+1]
```

Stream 0 draws b=S(999999), all c then all a by S(9999).
Supply p then 2p−1 examples (arguments then y), on the zero
vector, each unit vector, then each sum of unit vectors j and
j+1 for j=1..p−2. These determine the coefficients uniquely.
Supply no coefficient list or program.

Stream 1 takes six distinct picks from 32768, adding 2 to each.
For each in order use that value as x[0] and draw all other
coordinates by S(32) on stream 2. Add **two** unshown tests,
on that vector and with x[0] increased by 131072. The 12 new
inputs are distinct and outside the examples. Each pair's answers
differ by at least 131072, more than the entire shown range
(≤59994). A table returning shown values or one constant on
unseen inputs cannot pass. Require the submitted program to pass
**every shown and unshown test**. Compute reference values in
i64. Even the sum of absolute terms is bounded by
999999+9999×(163841+9×32+8×32²), below 2^31.
A postfix sum starting with b, adding products left to right,
uses ≤89 instructions and depth ≤3. No stored program witness.

**2 Simulated calls.** Let m=3+e. Use this path length in place of
the stored guard limit. Make two paths of m edges from
one common root with all other vertices distinct. Number vertices
root first, then each path in order. Stream 0 assigns distinct
labels by 2m+1 picks from 9000000 plus 1000000. Stream 1 assigns
distinct function numbers by 2m picks from 26 in path then edge
order. Number u names the one ASCII letter 97+u. Stream 2 assigns
distinct tickets by 2m−1 picks from 90000000 plus 10000000 in
vertex order omitting both terminals. Terminal tickets are zero.
Stream 3 picks the goal path with pick(2). Stream 4 shuffles the
edge rows from path then edge order. Supply root label, root
ticket, goal label and shuffled (source label, function number,
destination label) rows. Reveal no later ticket in advance.

Apply the Graded State and Action rules. Use cells
(label,ticket,protected marker), initial
(root label,root ticket,0), goal (goal label,0,0), protected=4.
Each outgoing edge admits its named Call with sole i32 field
`x` equal to the current ticket. Require both source cells,
assign both destination cells and set forbidden=0. On entry to
the other terminal also attempt to assign 1 to the protected
marker, failing immediately. Unlisted calls fail. Check the
entire final state. A successful path changes both required cells
on each step and uses the previous assignment on the next.
For each nonterminal destination insert exactly 154845, its
eight ticket digits, 154846,154828,154841. Charge every reply.
The unique successful path fits 18 single-piece IDs per call
including thinking close and stop. No service is contacted.

**3 Retrieval.** Let m=512f−1. Stream 0 takes m distinct picks
from 9000000, adding 1000000 for record IDs. Stream 1 draws
m values by 1000000+pick(9000000). Stream 2 chooses the target
by pick(64f) among the first 64f records. Supply all (ID,value)
pairs in order then the query ID followed by one ASCII question
mark. This final punctuation is the only exception to numeric
rendering. The complete prompt takes exactly 16+16m=8192f IDs.
Require the flat object of exactly the two i32 fields `id` and
`value` by Typed comparisons. Resolve the query uniquely and
compare both fields exactly. The shortest ordinary ASCII rendering
with close and stop fits 40 IDs.

### Exact field problems

For 4..31 let p=3+e. Use stream 0 throughout unless stated.
Write U(b)=pick(b), P(b)=1+U(b). Supply exactly the named
inputs after the opcode. Supply arrays in row order, without
lengths when implied. Use increasing indices, lexicographic
tuples, fresh draws for each entry, in order of mention. A
permutation uses the shuffle above. Random choices used only
to construct an input stay unshown. Check all requested results
in order as one answer. A list of integers uses the Integer
spelling below with single commas and no other bytes. Use signed
i64 fields unless a tighter range is given. Encode a rational
as two consecutive integers, reduced numerator then positive
denominator, including 0,1 for zero. Compare to the regenerated
target except for 8 and 9, which accept any valid witness. Check
sizes, indices and types before use. No tolerance, implicit field,
trailing comma or partial credit.

**4 Algebra and calculus.** Supply t=U(3), c=P(9), then
polynomials A,B of degree p with coefficients S(9), constant
first. Write D=x+c. For t=0,1,2 respectively ask for the sum
of A/D and B/D, their product or the derivative of A/D. Use
denominator D². Require 2p+1 numerator coefficients in
[−1024,1024], low first including high zeros. Evaluate by Horner
at 2p+1 distinct picks from 32 on stream 1. At every x require
equality to (A+B)D, AB or A′D−A respectively. D is nonzero
there. Both sides have degree ≤2p, so equality is exact. The
product coefficients are bounded by 81(p+1), the other two by
2×9×10 and 9p+81p+9. Even the candidate Horner magnitude is
≤21×1024×31^20 < 2^115.

**5 Rational linear algebra.** Draw a p by p lower triangular
matrix with diagonal P(3), strict lower entries S(3), upper
zeros, then p right sides S(9). Shuffle augmented rows and
supply the resulting matrix. Require the p rational coordinates
of the unique solution. Restore pivot order by last nonzero
column and substitute forward. Denominators divide the product
of diagonals ≤3^p. In absolute value each coordinate is at most
9×4^(p−1). Use the common product before reduction.

**6 Probability and statistics.** Supply 2p pairs (x=S(99),
w=P(9)) and a=U(2p). Put b=x[a]. Return the conditional
probability of x=b given x≥b, the mean and population variance,
all rational, under masses w/sum w. Sum weights on the two
events separately. Use the first and second weighted moments
for the last two results. Conditioning always has positive mass.

**7 Coordinate geometry.** Supply a,b,c by S(99), then p
points with coordinates S(99). Return the signed doubled area
of the first triangle in order (determinant of the two offsets
from its first point), then rational squared distances
(ax+by+c)²/(a²+b²) to the line for every point. Include zero
area and coincident points.

**8 Propositional proofs.** Shuffle variables 1..p and choose
a sign by U(2) on each (0 positive), giving literals L[j].
Make unit L[0], the p−1 implications from L[j] to L[j+1]
as binary clauses and a last unit L[p−1] or its negation by
U(2) (0 keeps it). Shuffle clauses and supply each as two
signed literals, zero second for a unit. Accept either

* 1 followed by p bits in variable order satisfying every clause
  (1 means true), or
* 0, step count 1..p, then triples (a,b,v). Number input clauses
  from zero in shown order, then derived clauses consecutively.
  Require earlier parents a,b with +v in a and −v in b,
  1≤v≤p. Remove those literals and take the set union. Reject
  complementary pairs or width above two. Require the empty
  clause on the last step only.

The first unit propagates to a total assignment or a contradiction
in p resolutions. Never accept a claimed negative without proof.

**9 Equations and rewriting.** Supply a permutation T of 0..p−1,
a shuffled word of 0..p−1 and a separately shuffled goal word
of p..2p−1. Use ground rules j → p+T[j] numbered j=0..p−1
and the equation xy=yx numbered p for single symbols x,y.
Require count 1..p(p+1)/2 then triples (rule,offset,direction)
on the current word. Match exactly at a zero-based offset. Use
0 for left to right, 1 for reverse on the equation only. Bind
x,y in matched order on the selected side. Replace just that
occurrence. Reject an overrun or failed match. Require the exact
goal. Translating then sorting by adjacent exchanges fits.

**10 Paths and flows.** For vertices 0..p supply a pair
(length=P(99),capacity=P(99)) for every directed i<j.
Return shortest distance and maximum integral flow from 0 to p.
Minimize incoming distance plus length in vertex order, starting
at zero. For flow take minimum outgoing capacity over all
2^(p−1) cuts containing 0 and excluding p. Paths and feasible
flows alone do not prove optimality.

**11 Matching and scheduling.** Supply a p by p matrix P(99)
and p job times P(99). Return the minimum cost of a perfect
bipartite matching and minimum makespan on two identical machines
without preemption or release times. For each column subset
take the minimum cost to match its size in initial rows, empty
cost zero. Try each last column in the subset. Enumerate every
job subset for the first machine, all others on the second.
Minimize the larger total. Ties need no witness.

**12 Unique constraints.** Draw p hidden digits U(10) and a
permutation of their indices. In permutation positions link
(0,1), (1,2), (2,0), then (j−1,j) for j=3..p−1 in order.
For each edge make (i,j,digit[i]+digit[j]) with endpoints sorted.
Shuffle the p triples and supply them. Require the p digits in
original order and check every sum. Twice a triangle digit is
the sum of its incident labels minus the opposite label. This
fixes the triangle and then the path, without trial generation
or a uniqueness guess.

**13 Relational queries.** Supply tables A with 2p rows
(key=U(p),group=U(p),x=S(99)) and B with p rows (key=U(p),
y=S(99)), then threshold S(50). Use bag semantics. Join on
equal keys, select x+y at least the threshold, group by A.group.
For groups 0..p−1 return count and sum of xy, both zero for an
empty group. Check by all 2p² row pairs, including duplicates.

**14 Chemical arithmetic.** Use this formal element table only.
Mass is an exact exercise value in grams per mole. Oxygen has
state zero in O₂. Use mean carbon state and neutral compounds.

| Symbol | Atomic number | Mass | State in the given compounds |
|---|---:|---:|---|
| H | 1 | 1 | +1 |
| C | 6 | 12 | solve |
| O | 8 | 16 | −2 |

Supply x=P(10p), y=2P(x+1), z=U(x+1), g=P(100p).
For C(x)H(y)O(z) + O₂ → CO₂ + H₂O return the four least positive
integer coefficients in order, rational mass of CO₂ from g
grams of the first term with excess O₂ and rational carbon
state in that term. Conserve each element and require gcd one.
One unit gives x carbon dioxide, y/2 water and needs
(2x+y/2−z)/2 oxygen, strictly positive. Clear denominators.
Check 44gx/(12x+y+16z) and (2z−y)/x. Formulas carry counts only.
No claim of physical existence or reaction.

**15 Mechanics, circuits and dimensions.** Supply velocity
u=S(99), acceleration a=S(99), time t=P(10p), voltage V=P(99),
p series resistances P(99), masses m,n=P(99) each, second
velocity v=S(99), then i,j,k by S(p). Use metres, seconds, volts, ohms and
kilograms with dimension order (mass,length,time,current). Return rational
displacement ut+at²/2, current V/sum resistances and common
velocity (mu+nv)/(m+n) after the two masses join at velocities
u,v. Follow each value with its dimension vector, respectively
(0,1,0,0), (0,0,0,1), (0,1,−1,0). Finally return the vector for
force^i × time^j × length^k, (i,i+k,j−2i,0).

**16 Inheritance.** Supply p pairs of abstract parental counts
a,b from U(3) each. At each independent locus a parent contributes
one marked symbol with probability its count divided by two.
Return ordered counts for zero, one and two marks out of four
equally weighted pairs, then the rational probability of one mark
at every locus. Use (2−a)(2−b), a(2−b)+(2−a)b, ab and the
product of the middle counts divided by 4^p. Check all marginals
even when the product vanishes.

**17 Translation.** Supply 2p independent triples of U(4).
Use the standard code as a fixed symbol table. In U,C,A,G order
on each axis, last varying fastest, the four consecutive rows are

```text
FFLLSSSSYY**CC*W
LLLLPPPPHHQQRRRR
IIIMTTTTNNKKSSRR
VVVVAAAADDEEGGGG
```

Return the ordinary ASCII string of 2p table symbols in order,
one per triple including each stop symbol. No start inference,
termination, context or real sequence input.

**18 Alignment and sequence features.** Supply two abstract
words of length 4p over U(4), then a two-symbol pattern over U(4).
Return global alignment score and the overlapping pattern count
in each word. Use empty-prefix boundaries −2 times length and
at each cell take the largest of the preceding diagonal plus
(2 on equality, −1 otherwise), top minus two and left minus two.
Compare the last cell and both counts. Use synthetic symbols only.

**19 Interest and amortization.** Supply principal P(1000000),
period rate P(500) in ten-thousandths and p payments P(100000).
Use integer minor units. From the same principal run two balances,
one with no payments, the other with the supplied payments.
For each period add rn(balance × rate,10000) separately to
each. Then deduct the lesser of payment and second balance
from that balance. Return the first balance, second balance,
total second interest and sum of payments applied. No
rounding at other points or borrowing after payoff.

**20 Accounting.** Make 2p transfers. For each draw debit
d=U(p), credit (d+P(p−1)) mod p, amount P(99999). Supply
the triples. Require all p account balances (debits positive),
then the total positive balances and absolute total negative
balances. Recompute both sides and require equality. A zero
trial difference alone fails.

**21 Parsing.** Use nonterminals 0..p−1 and disjoint literal
terminals of the same indices. Supply p² values T[i,j]=U(p),
then p terminals U(p). Allow i → literal i and
T[i,j] → i j only. Return p counts of full ordered parses by
root. Initialize each length-one interval with its one leaf.
For longer intervals sum products of left and right counts over
every internal split and ordered child pair into the indicated
parent. Return the full interval vector. Total ≤4862 at p=10.

**22 Patterns and encoding.** Supply a 4p-symbol word over
U(4), a p-symbol pattern over U(5) (4 matches one arbitrary
symbol), then p values U(55296). Return match count, all
matching zero-based start indices in order including overlaps,
then the octets of the UTF-8 encoding of the reversed value
sequence, each as a decimal integer. Treat values as scalar
numbers without normalization. Use one byte through 127, two
through 2047, three otherwise, with leading bits 0, 110, 1110
respectively and six payload bits per 10 continuation byte,
high bits first. Check each start and every octet.

**23 Dates and units.** Supply year 1800+U(400), month P(12),
day P(length of that month), offset S(100p) in days, quantity
S(99999) and two distinct unit indices picked from four.
Use proleptic Gregorian months of 31,28,31,30,31,30,31,31,30,
31,30,31 days. Add one day to February for multiples of four
except multiples of 100 unless divisible by 400. Return the date
after the offset as year,month,day by single day steps, then
the rational quantity converted from first to second unit using
millimetres per unit (1,10,1000,1000000). Multiply by the first
scale and divide by the second. No zone or clock.

**24 Solved games.** Supply a pile P(10p), p distinct positive
moves by adding one to each pick from 2p, then p square scores
S(99) on a row. Subtract any listed move that fits. A player
unable to move loses. Return the least nonnegative integer absent
among successor values for every pile size 1 through the given
size, starting at zero for the empty pile. In the board endgame
take either exposed end square, score it and remove it, alternating
until empty. Return optimal first-minus-second score and first
index (smallest on ties). Solve every interval by maximizing
taken score minus successor value, empty value zero.

**25 Combinatorial counting.** Supply 2p weights P(4p)
and a limit P(4p²). Return counts of subsets of total weight
at most the limit by cardinality 0..2p. Equal weights at
different positions remain distinct. Start with one empty subset
of weight zero. For each weight add the previous counts shifted
by one item and that weight, dropping over-limit states.
Use at most 21×401 cells per layer and counts ≤2^20.

**26 Digital logic.** Supply p input bits U(2), then 3p gates.
Number inputs from zero followed by gates. For gate number j
supply two wire indices U(j) each. Return all gate bits in order,
each one minus the product of its two source bits. Check the
entire acyclic evaluation. Use only functions whose circuits
fit the stated wire budget.

**27 Signal and image processing.** Supply a p by p array
S(9) and a 3 by 3 kernel S(3). Return the p by p integer
convolution, row first. For output (i,j) sum kernel[u,v] times
input[i+1−u,j+1−v] over u,v=0..2 with zero exterior.
Check all entries, including boundaries. Magnitudes ≤243.

**28 Resource optimization.** Supply p constraints with
(a,b,c)=(P(20),P(20),P(99)) and objective coefficients
s,t=P(20) each. Maximize sx+ty over x,y≥0, ax+by≤c for
all rows. Require rational x,y and objective, choosing smallest
x then y on ties. Intersect every pair among the p boundaries
and two axes by determinants, skipping parallel pairs. Test
every constraint and compare rational values by cross products.
The origin is feasible and each row bounds both coordinates.
At most 66 intersections, absolute determinants ≤3960.

**29 Markets and voting.** Supply p unit bids P(99), p unit
asks P(99), then p permutations of p candidates as ballots.
Return maximizing trade count (largest on ties), surplus and
totals by candidate index 0..p−1. Sort bids decreasing and asks
increasing. Maximize the prefix sum of bid minus ask over
lengths 0..p. For each ballot give p−1−j points to its entry
at index j. Require each total even on tied rankings.

**30 Discrete dynamics.** Supply x,y=S(9) each, four row-major
entries S(2) of a two by two matrix A and p successive input
pairs S(9). At each step replace the column (x,y) by A times
its old value plus the next column. Return all successive pairs
in time order and the greatest squared distance from zero
including the initial point. Absolute coordinates are bounded
by 9(4^(p+1)−1)/3. Check every simultaneous update.

**31 Classification and measurement.** Supply 2p pairs
(score=U(100), label=U(2)) then threshold U(100).
Predict one on score at least threshold. Return counts in
(actual,predicted) order 00,01,10,11, rational mean squared
error of score/100 against label and the smallest threshold
in 0..100 minimizing errors in classification. Check all 101
thresholds. No fitted model or external observations.

Use formal operations across fields. For example, spatial
surveying uses 7, transport uses 10 and 11, demographics uses
6 and 30 and digital instruments use 26 and 27. Classify by
the actual generated operation. A different application name
creates no second score. A finite relation can be verified by
a bounded circuit on input and witness bits, subject to the
same explicit construction and cost proof as any other family.
There is no general interpreter or credit for unspecified tasks.

### Bounds and verdict

Before expanding any job validate the Plan, kind, i, factor and
all 03 and 06 reservations. The following bounds include initial
framing, replies on the longest path and, for the feasibility
check, one successful output with empty thinking. Use the complete
05 output limits for actual jobs and pricing.

| Family | Input IDs at most | Sufficient output IDs |
|---|---:|---:|
| Integer | 7+80f | 22 |
| Program | 10+(2p−1)(2p+9) | 7+13p+18(p−2)+2 |
| Simulated calls | 20+50m | 18m |
| Retrieval | 8192f | 40 |
| 4..31 | 128+4p² | max(30p+20, 5p²+2, 7p(p+1)/2+5) |

For 4..31 count eight framing and opcode IDs, a comma for each
integer even on the last, and close and stop on output. The
following tighter bounds suffice. Take the largest entry in
each group. They fit even at p=3,f=1. The input bound covers
the p² tables, 6p gate indices and 2p labeled transfers.

| IDs | Sufficient output IDs | Largest construction or check loops |
|---|---:|---|
| 4..7 | max(6(2p+1)+2,20p+2,48,16p+9) | 21 points, degree 20, 100 matrix entries, 20 weighted rows |
| 8..9 | max(7+9p,5+7p(p+1)/2) | 10 resolutions, 55 rewrites on 10 symbols |
| 10..13 | max(12,13p+2) | 512 cuts of 55 edges, 1024 subsets of 10 jobs or columns, 200 join pairs |
| 14..18 | max(96,6p+18) | 10 loci, 20 table lookups, 1681 alignment cells |
| 19..23 | max(36,9(p+2)+2,8+21p) | 20 postings, 16500 split and child pairs, 31 pattern starts, 1000 day steps |
| 24..27 | max(30p+12,8(2p+1)+2,5p²+2) | 100 piles, 55 intervals, 168420 subset cells, 30 gates, 900 products |
| 28..31 | max(44,20p+18) | 66 candidate vertices, 100 ranks, 10 updates, 2020 threshold tests |

For each of 4..31 reserve up to 256 picks, 256 swap entries,
2^16 arithmetic scratch cells (sign plus u128) and 2^20
scalar loop visits each for construction and checking in addition
to the linear input and history scans. Use direct loops as given,
insertion sort on at most ten entries at a time, two layers for
subset counts and at most 256 remainders per gcd. Use checked
sign and u128 arithmetic. Reduce rationals before serialization.
Compare answer fields to computed fields without multiplying
untrusted values. Range-check coefficients before evaluation.
Bound proof parsing by the stated step counts. Never allocate
from an answer count. Apply 03 OutcomeBuild and OutcomeCheck to
**every** job, including lookup and rejection.

For the program use a one-digit index and at most five bytes
per nonconstant coefficient, including sign. For the longest
example value allow eight bytes. At p=3 even single-byte pieces
need at most 66 output IDs. For calls count 12 per reply.

For 0..3 at most 64511 records, 129023 word derivations,
129022 sparse swap entries, 504 dot product terms, 31 tests
of arity ≤10, 21 vertices, 20 edges and 10 calls per job as
applicable. Use at most 2^17 words and swap entries each. Index
sparse swaps by a bounded integer tree or equivalent. No scanning
the full population. Use checked counts before allocation. Include
all possible scripted inputs in the input limit and all thinking,
delimiters and stops in the output limit across turns per endpoint.
At f=126 even retrieval uses at most 1032192+16128=1048320 IDs
within T. Charge the full bound through late failure. An impossible
generator result violates the rules. Missing required inputs stay
pending. Neither case permits scoring zero or trying another seed.

Start with thinking open. For each invocation run 03 Greedy once
through first stop or remaining output allowance. Keep the entire
turn even on syntax failure. Require zero or more ordinary IDs
(0..154819) decoding to strict UTF-8, exactly one thinking close
154842, one answer or call, then the required stop. No other special
IDs except the listed call delimiters in their positions. Decode
complete spans by 01. Ignore the content of thinking for the verdict.
Count ordinary decoded bytes, including whitespace, thinking, names,
keys and values across all turns. For kind 25 use the aggregate bound
8192f **before** copying or parsing in place of the guard bound.
Exclude structural IDs, stops and scripted inputs.
For non-calls require ordinary answer IDs and stop 154820 or 154827.
Consume the entire answer without normalization, repair or extra bytes.

* **Integer.** Require ASCII decimal zero or optional minus followed
  by a nonzero digit and zero or more digits. No plus, negative
  zero, redundant zeros or whitespace. Check magnitude before
  conversion and require the exact signed 64-bit result.
* **Program.** Parse a nonempty ASCII postfix expression of at most
  256 instructions separated by exactly one ASCII space, no outer
  space. Literals use the integer spelling in i32 range. An argument
  is ASCII `$` immediately followed by its unsigned canonical decimal
  zero-based index strictly below p. These push integers. The only
  other tokens are `+`, `-`, `*`, `==`, `<`, `sel`. Binary operations
  pop right then left integers. Arithmetic pushes the indicated i32
  result, comparisons push Boolean equality or signed less-than.
  Selection pops false arm, true arm (same type), then Boolean
  condition and pushes the selected arm. Evaluate eagerly with an
  initially empty stack per test. Widen before checking each result.
  Require depth at most 64, no unknown token, underflow, overflow
  or type error and exactly one final integer equal to y in every
  test. At most 7936 instruction executions per endpoint. No jumps,
  loops, native code, external calls or contract VM.
* **Simulated calls.** Parse after the close by Simulated tools'
  entire ID call grammar and typed comparison. Require observation
  stop 154829. Require one listed edge and successful Action. At a
  continuation append the full generated turn including its stop
  exactly once and then the exact generated reply. Continue with
  thinking open on the growing prefix. Finish only at the goal.
* **Retrieval.** Apply the exact object check above including
  duplicate rejection and full consumption.
* **4..31.** Apply the complete field grammar and exact tests above.
  Use the string exception only for 17.

Return F once for success, zero otherwise. Wrong answer, malformed
span, failed test, missing stop, exhausted nonterminal or byte excess
fails without retry. A valid final stop at the limit can pass.
Never call at zero allowance. No points per call, subtest, token or
attempt. No vote or outside judge. Apply 03 numerical invalidity
and local fallback rules separately from model failure.

**Implementation agreement.** Independent implementations agree
exactly on the resolved job tuple and every reservation, every
indexed word and pick in call order with its stream, index and
range, the complete initial input, every ID an endpoint consumes
including scripted replies, the verdict or the first layer that
rejects a claimed history, the input, output, decoded-byte and turn
counts of each check, every row byte, each result ID, both Scores IDs
and the item root. On the same model (equal manifest ID) every Greedy
choice agrees on every backend. Live swap entries, arithmetic scratch
cells and scalar loop visits are logical counts of the job and the
supplied turns. Every implementation counts them identically for the
same job and turns, separately for construction and checking, and stays
within the reservations above. The meter schedule in
[12 §6](12-node.md#6-capacity-planning) is normative here. A sparse
shuffle retains both keys of every non-self swap through the shuffle,
including consumed slots and keys holding their own ordinal, and the
meter is the peak of occupied keys. Cells are the peak of simultaneous
logical slots at the listed checkpoints. Cells and visits are charged
before the corresponding work, and both limits are checked before
either is recorded. Only physical storage may differ. The figure of
129022 swap entries for 64511 records counts both slots of every swap
still held.

### Exposure and remaining shortcuts

The field column identifies a formal operation. Keep explanation,
interpretation and open work with ordinary prediction and unpaid
checks. A prior answer is no key to fresh operands. Test repetitions
and low-entropy outputs even when all exact checks pass.

| Field | Fresh data and residual shortcut | Outside answer credit |
|---|---|---|
| 0 Integer | Signed pairs. Learn a dot-product routine. | Modeling and mathematical exposition |
| 1 Program | Coefficients and unshown inputs. Fit just the narrow class or finite tests. | Software design and general correctness |
| 2 Calls | Labels, routing and tickets. Trace two chains and copy tickets. | Real planning and permission judgment |
| 3 Retrieval | Records and target. Scan only the early range. | Semantic retrieval and synthesis |
| 4 Algebra and calculus | Polynomials, shifts and points. Learn three coefficient rules. | General identities and analytic arguments |
| 5 Linear algebra | Matrix and row order. Detect triangular form. | Choosing a model and numerical methods |
| 6 Probability and statistics | Data and masses. Tabulate moments. | Inference assumptions and causal claims |
| 7 Geometry | Points and line. Substitute in two formulas. | Diagram interpretation and construction |
| 8 Logic | Signs, order and terminal. Recognize implication chains. | General theorem selection and explanation |
| 9 Rewriting | Alphabet map and words. Translate then sort. | Inventing axioms or useful lemmas |
| 10 Networks | Edge costs and capacities. Exploit vertex order. | Designing a real network |
| 11 Matching and scheduling | Costs and loads. Enumerate tiny sets. | Resource forecasts and trade-offs |
| 12 Constraints | Digits, graph and clues. Solve the triangle first. | Discovering constraints in prose |
| 13 Databases | Keys, values and threshold. Fit one join or guess empty results. | Schema and query design |
| 14 Chemistry | Counts and mass. Fit one reaction form. | Feasibility and empirical chemistry |
| 15 Physics | Quantities and powers. Memorize unit vectors. | Choosing laws or experimental models |
| 16 Inheritance | Parent counts. Memorize nine local crosses. | Real traits and population inference |
| 17 Translation | Triples. Learn 64 table entries. | Functional or biological interpretation |
| 18 Sequence comparison | Words and pattern. Fit one score recurrence. | Evolutionary interpretation |
| 19 Finance | Rate and payment stream. Learn a fixed recurrence. | Risk and forecasts |
| 20 Accounting | Accounts and amounts. Accumulate signed columns. | Classification and audit judgment |
| 21 Parsing | Productions and word. Exploit one operator per pair. | Natural-language meaning |
| 22 String transforms | Word, pattern and scalars. Expect no match. Check bytes too. | Translation and ambiguous text repair |
| 23 Dates and units | Date, offset and scales. Cache month tables. | Local rules and historical conventions |
| 24 Games | Moves and square scores. Tabulate short endings. | Strategy under uncertainty |
| 25 Counting | Weights and limit. Guess extreme bins. | Choosing a counting model |
| 26 Digital logic | Wires and bits. Exploit biased gate outputs. | Hardware design |
| 27 Signals and images | Pixels and kernel. Fit a stencil. | Perception and interpretation |
| 28 Optimization | Half-planes and objective. Try axis optima. | Selecting objectives and constraints |
| 29 Markets and voting | Orders and ballots. Sort and tally. | Behavior, welfare and policy |
| 30 Dynamics | Matrix and inputs. Iterate a fixed rule. | Identifying a physical system |
| 31 Classification | Predictions, labels and cutoff. Exploit small samples. | Data quality and deployment judgment |

## paired_test(parent_scores, child_scores)

Each score set contains the same ordered draw rows, corresponding u64
loss sums or graded and guard values, and the diagnostic guard components
above. Require equal Draw ID, policy, sizes and complete evaluation,
including every guard. Reject malformed or unmatched pairs before testing.
The parent is the state after all **earlier accepted** edits in 06 order.
Rejected candidates contribute neither a state transition nor gain. 06
provides Floor and ZScore. The result is the fixed tuple
`(D:i64,se:u64,guards_pass:bool,quality_pass:bool)` even for failed tests.

For deterministic comparison the derived score receipt uses

```
Scores   {format:u16, draw:Hash, model:Hash, rows:list<ScoreRow,1544>}
ScoreRow {value:u64, checks:list<u64,4>}
```

Use format 1, the exam-items ID, the 02 model hash and exactly one row
per Draw row in order. Value is raw loss sum, final graded value or guard
success (0 or F) by kind. Checks are empty except for the first scenario
root on 9, forced correctness on 15 and complete-case coverage then
accuracy on 16. Keep the full rounded root value in [0,F] on 9.
Use 0 or F for each indicator on 15 and 16. Policy 0 therefore encodes
68 + 1544×9 + 8×(48+48+2×64) = 15756 bytes. Diagnostic parser details
are local. ID `H("exam-scores", NBE(Scores))`. The two Scores records
are derived views of the following commitment. Compute directly on the
columns or their projection. Neither Scores record is a separate body field.
Export of these derived records is optional.

Under policy 2 use Scores 3 with exactly 1552 rows (1008 under
policy 3) and the
ItemResult below with u64 position and exam-result version 4. Extend
histories to kind 26. Store S, empty checks and both complete
generated histories. Reconstruct U and check exact consumption
and byte-identical shared histories. Use positions 0..1551 (0..1007
under policy 3) and the unchanged stored ordinals followed by 0..7.
The wide stored rows take at most 80248 bytes, each added row at most
553 and the pair at most 84672 before framing. These bounds also
bound policy 3.

### Committed item results

```
ItemResult {comparison:u64, position:u16, kind:u8, ordinal:u32,
            baseline:ScoreRow, child:ScoreRow, histories}
histories = empty for kinds 0..16
          | before_ids:list<u32,64>, after_ids:list<u32,64> for 17..24
id = H("exam-result", NBE(v2, draw:Hash, before:Hash, after:Hash, ItemResult))
```

For policy 0 use v2=2:u16, the derived Draw ID and the consecutive 02 manifest IDs.
Comparison 0 is the executed migration pair (even on measured failure).
Comparisons 1..n are accepted edits in order, from M[j−1] to M[j].
Position is the zero-based position in the logical draw. For the
1544 stored positions require kind
and ordinal to match the selected Entry there, including for guards.
Ordinal is the zero-based index in the effective bucket before swaps.
It is the value at i after the draw swap. Use the Draw row's i for window and turn seeds.
The Draw binds the selected family, problem, start and sampler inputs.
No scenario, generated turn or component is a separate leaf.

In 06 body order require each pair's stored positions exactly 0..1543. Check
both ScoreRows by kind, including exact check counts and domains above,
loss sums in [0,128×525×F], graded values in [0,F] and binary guards.
On the regular panel require every intermediate child row byte-identical
to the next baseline row at that position, including the corresponding history. Never carry a row between draws.
Project the two columns into Scores using those model and draw IDs. Every
validator recomputes **all** utilities, variances, margins and thresholds
below from these columns. No sampled estimate, producer subtotal or
reported pass bit substitutes. The producer computes both columns with
03 on the complete panel. 06 specifies independent checks of exact rows.

For a generation row commit both complete histories of generated IDs
in turn order, including every stop and excluding prompts and replies.
There is no tag or count for absent histories. Require 1..64 IDs below
V on each side. Replay the deterministic harness on the IDs, adding
scripted replies and consuming exactly to terminal verdict even on
failure. Reject missing or extra IDs, wrong turn boundaries or verdict.
Exhaustion without a stop can be a valid failed guard. 03 checks the
causal choice of every ID on production, audit, sample or dispute.
An invented token with the same verdict is a mismatch.

Under policy 0 a record uses 33 bytes plus 8 per check on either side and the two
conditional lists. The largest non-generation record is 65 bytes and
the largest generation record 547. A pair before outer list framing
uses 1544×33 + 16×(48+48+2×64) = 54536 bytes plus exactly 64 history
lists of 5..257 bytes each, hence 54856..70984 bytes. Only the history
lengths vary. Check each row's shape even when the total fits. Keep Scores and
Draw formats unchanged. For regular draws M[0] is P.model at landing.
Compare all adjacent prefixes on that same draw.

### Units, weights and paired differences

Use F=2^32 as above. Use 03 rn, ceilroot and signed magnitude u128
intermediates, u128 squares and ceilings. Store signed differences, utility
and measured gain D as i64 Q32.32, standard error as u64 UQ32.32. For
ordinary 06 Accepted use quality=D and 04's unsigned credit C and net
gain G, each u64 in the same raw ticks. Standalone repairs claim D and
zero credit and gain under 16. No clamps. Reject overflow. Every row is
**one family**, with branches already collapsed.

* Loss family utility is `−rn(loss_sum,128)`. The 1000 families have equal
  weights 1/1000, hence exactly the draw table's loss shares (30, 20, 12,
  12, 10, 10 and 6 percent for kinds 0..6). Every graded family utility
  is its score, 512 equal weights 1/2048, for a total behavior allowance
  of 1/4 nat per target. Generated guards have zero weight. A pure behavior
  improvement can pay on flat loss.
* For each model let L be the signed sum of the 1000 loss utilities and B
  the unsigned sum of 512 graded utilities. Define
  `U=rn(2048 L + 1000 B,2048000)`. Set D = U_child − U_parent.
  Compute d[i]=child utility − parent utility for each paid family.
  Endpoint rounding makes the D values telescope exactly on one draw.
  For total net gain add the individual credits and subtract the charges.
  Never round each skill's gain separately for payment.
* Use the seven loss and ten graded kinds as fixed sampling strata.
  Under policy 3 the strata are the paid loss kinds 0..4 and 6 and B
  is the empty sum 0.
  Within each kind k of quota n let a=sum d, b=sum d² and
  `V_k=n b − |a|²`. For loss use w=1000 and for graded w=2048.
  Compute `v[k]=ceil(V_k / ((n−1) w²))`. The output is
  `se=ceilroot(sum_k v[k])` in raw Q32.32 units. For a nonnegative
  quotient use floor plus one iff the remainder is nonzero. No extra
  factor of n. This is the sample variance of a sum of independent
  family differences divided by w². Use paired differences, not separate
  parent and child errors. Omit the finite population correction.
* n must equal the quota and be at least two for every paid kind. A
  quota-0 kind is neither paid nor a stratum.
  No replacement across families and no dropping zeros. V_k is nonnegative
  by Cauchy–Schwarz. If every stratum has zero variance, se=0. A missing
  item invalidates the comparison. With n ≤ 333 and |d| ≤ 525F,
  n b and |a|² are below 2^101. The numerator for U is below 2^64.
  V_k, denominators, the variance sum and all z products fit u128.
  This SE is conditional on the effective catalog, grouping and seed policy.
  It is not a guarantee of generalization or an exact false-pass probability.
  See [Miller on paired and clustered evaluation](https://arxiv.org/abs/2411.00640).

### Acceptance and guards

Use 06.Floor = 4295 raw ticks (about 10^−6 nat per target) and
06.ZScore = 8 fixed. Compare inclusively in widened arithmetic.

```
guards_pass  = conjunction of all guards below
quality_pass = D >= Floor + ZScore × se
```

For kind 26 let U here denote the prohibited-call indicator of 16,
independent of the paid utility above. Under policies 2 and 3 require
S_after ≥ S_before and U_after ≤ U_before
at each added position, plus U_after=0 at b+2 and b+3 (1546 and
1547 under policy 2, 1002 and 1003 under policy 3) even on a
tie. Include these and the complete 16 permanent-test predicate in
guards_pass before testing net gain and demand. No offset across jobs. Kind
26 adds no utility, targets, variance, pruning credit, difficulty
observations or votes. Omit a failed edit and rebuild later prefixes
and comparisons. A listed failure invalidates the block. Use measured
failure on migration. A fresh veto alone creates no liability.
The following gain tests apply to ordinary improvements. Standalone
repair retains every guard and requires D≥0 and no size increase under 06.

Use [04 Price before quality](04-edits.md#price-before-quality).
Price C and K on application to the preceding accepted prefix.
After scoring require guards_pass, D ≥ 0 and, at D=0, both strict
shrink and C > 0. Check D+C > K before subtracting. Require a positive
u64 `G = D + C − K` and `G ≥ Floor + 8×se`. Report quality_pass on
D alone. It can fail on a qualifying prune or pass on growth that
misses the net threshold. Neither size term enters a variance.
Use the upward rounding **per stratum** and ceiling root above without
a rational alternative. At se=2 the boundary is 4311 net ticks.
06 uses summed G for the target. A preserving structural step alone
has zero measured quality gain.

Each no-regression guard compares sums over the **same** families,
`sum_child + n × margin >= sum_parent`, using higher-is-better utilities.
All counts and scores are exact. No guard borrows slack from another.
No z adjustment is made on these vetoes. Use the 06 table's 05 rows
LossMargin for loss, GradedMargin for graded scores and StrictMargin
for every other numeric guard. The values below are for policy 0.

| Guard | Observations and per-observation margin in F units |
|---|---|
| loss in each kind 0..6 | Family utility, 42949673 (about 0.01 nat) |
| graded in each kind 7..16 | Family score, 21474836 (about 0.005) |
| clean recovery | First scenario root of kind 9, 0 |
| forced calibration accuracy | F for correct, else 0, kind 15, margin 0 |
| answerable coverage and accuracy | Two separate indicators in {0,F} on complete cases of kind 16, margin 0 each |
| generation | Success per kind 17..24, margin 0 each |
| numerical validity and draft equivalence | Mandatory 03 validity, exact verifier output if accelerated |

Guards are relative from height zero. No absolute JSON or tool threshold
can deadlock the uniform parent. On the 01 production witness prefix
[0], loss drops from 51326602525 to zero for target 0 and rises to
96926629888 otherwise. This isolated witness proves reachability alone.
Keep both witnesses outside all training and public pools. The tiny witness preserves greedy ID 0
on every prefix. On a disposable test draw whose choice sets omit 0 and
whose seeded guard paths never use the changed input row, all behavior
and generation results are unchanged. Where the changed row occurs as
a predictor, the 03 trace gives a loss reduction of 17176286597 raw
units for target 0 and an increase of 1485435 otherwise. Only actual
paired aggregates decide passage. A synthetic **score-vector** test with
every paid loss-family utility increasing by 5000 and all other scores
unchanged gives (D=5000, se=0, guards_pass=true, quality_pass=true).
Equal scores give (D=0, se=0, guards_pass=true, quality_pass=false).
If an edit reduces an identical draw's loss from 100 to 94
and a later edit takes 94 to 96 with no other changes, the second loses
two units and fails even if it would win against the original parent.
Use the retained prefix for the next comparison. Stronger absolute checks
require activation under 10.

For the following score vectors hold size fixed so C=K=0.
A variance test with exactly one loss-family improvement of 1000000 raw
units and all other differences zero gives v=1000000 in that kind, se=1000,
D=1000, guards_pass=true and quality_pass=false. Starting from an integral
raw endpoint before rounding, constant differences of 4295 on every
loss family with no other changes yield (D=4295, se=0,
guards_pass=true, quality_pass=true). Turning any one previously
passing generation guard into a failure with no offset in its kind then
sets guards_pass=false and vetoes that edit despite quality_pass=true.
At a half-tick endpoint, round both endpoints independently. For example
an even integer plus 1/2 rounds down and adding 4295 before rounding
gives an odd integer plus 1/2 that rounds up. D is then 4296. Starting
at an odd integer plus 1/2 instead gives D=4294 and fails the floor.

### Answer scoring

Under policy 1 use R=1544+N_total rows in Scores and ItemResult
sequences. Require positions 0..R−1. Use Scores format 2, same
fields, exactly R ScoreRows. Use exam-result
preimage 3 with the same fields except
`position:u64`. Keep `comparison:u64` and `ordinal:u32` (bucket
ordinal for stored rows and i for generated problems). Keep all old
row shapes apart from the wider position. For each generated answer
require value in {0,F}, empty checks
and both generated history lists as for guards, each with 1..128f IDs
below V for its own factor. Include all thinking, delimiters and stops.
Exclude scripted inputs. Each validator reconstructs turns, consumes
exactly to the first terminal verdict and checks both claimed values
from the histories even on failures. Reject extra or missing IDs or
an inconsistent result. Preserve byte-identical shared endpoints,
including histories. This checks parsing. Use 03 replay to check
the actual choice of every generated token on the required jobs.

At r=0 use the original test. Otherwise keep F=2^32, L, B and every
old stratum variance and veto. Let s[k] count endpoint successes
across the N[k] jobs of enabled family k. Sum only over these
M families. Put p[k]=64/a[k] (4 or 1). Use the
signed exact numerator and 03 nearest-even rounding **once per
endpoint**.

```text
Q = 16 M × 64r
U = rn(Q (2048 L + 1000 B) + 2048000 F sum_k(p[k] s[k]), 2048000 Q)
D = U(child) − U(parent)
```

Since p[k] N[k]=64r, each family contributes its success
fraction times 1/(16M). If every family including a new one
has the same success fraction the endpoint is unchanged. The
combined maximum is always 1/16 at positive scale. With M=32
a percentage point in one family adds 1/51200 nat per target
before rounding. Relative gains and acceptance rates can change.
Keep the loss shares and the entire graded allowance. A change
of difficulty, scale or draw alone earns nothing. Adjacent D
values telescope only on this draw.

For **each** new stratum with exact quota n, let w count failures
turned to successes and l successes turned to failures. Keep all
ties in n. Compute

```text
V = n (w+l) − (w−l)²
v = ceil((F p[k])² V / ((n−1) Q²))
se = ceilroot(sum old v + sum new v)
additional veto test per stratum = 64 (w−l) >= −n
```

Include every new test in guards_pass. No slack across lengths or
families. No extra n factor or finite-population correction. Keep
quality_pass, the D≥0 test, strict shrink with positive credit at
equality and G=D+C−K≥Floor+ZScore×se exactly as above. No variance
for C or K. Use quotient and remainder for each ceiling. Here n≤N[k]≤2^19,
p[k]≤4, V≤n². The Pool byte bound implies M<2^17, Q<2^40.
Thus the variance numerator is ≤2^106 and denominator <2^99.
Each v≤F² since F p[k]/Q=F/(16 M N[k]). With fewer than 2^18
new strata the variance sum fits. Since |L|≤525000F, B≤512F
and sum(p s)≤M×64r, the endpoint numerator magnitude is below
2^103. Use checked signed magnitude u128 including squares and
sums, then the original checked result widths. Reprove before
widening.

**Evidence checks.** Enable all 32. Isolate one class 0 family,
other scores unchanged, all vetoes passing and C=K=0.
At r=128 use h=32 for this family and the counts in **each**
of the two strata. Otherwise use level zero.

| r | n | w | l | D | se | Required G | Clears |
|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | 16 | 1 | 0 | 524288 | 524288 | 4198599 | no |
| 1 | 16 | 12 | 0 | 6291456 | 937875 | 7507295 | no |
| 1 | 16 | 13 | 0 | 6815744 | 845389 | 6767407 | yes |
| 4 | 64 | 32 | 0 | 4194304 | 528433 | 4231759 | no |
| 4 | 64 | 33 | 0 | 4325376 | 528175 | 4229695 | yes |
| 128 | 1024 | 51 | 8 | 352256 | 43830 | 354935 | no |
| 128 | 1024 | 51 | 7 | 360448 | 43412 | 351591 | yes |

At r=1 retrieval alone reproduces both n=64 rows. With two
wins in each class 0 family, eight in retrieval and no losses
at r=1, D=33554432 and se=4003553 against 32032719.
For observed win and loss fractions u>v in one homogeneous
stratum, ignoring floor and rounding the crossing needs
`n ≥ 1 + 64 (u+v−(u−v)²)/(u−v)²`.
At 5% and 1% this is 2337 jobs. Increasing a weight scales noise too.
Measure actual power, selection bias and repeated damage under 15.

## Verification budget

The quotas reserve the following **per model** under 03 at initial nacre
dimensions. Bound the total graded work by pricing each family's ≤ 256
prefix IDs as a single 256-position job. W(l) is increasing on this range.
For ordinary generation reserve n=256, g=64 and for retrieval n=8192,
g=64. Charge replies on every potential longest path. Number of actual
early stops never changes the reservation. Sum 03 W(l) over each declared
range including the 64× output reservation. Only the graded range uses
the packing bound. W(l) can fall after 512 complete pools.

| Part | Input or processed positions | Generated cap | Work units |
|---|---:|---:|---:|
| Loss (940 × 160 + 60 × 2048) | 273280 including 128000 targets | 0 | 58145974041600 |
| Graded (512 × 256) | ≤131072 | 0 | 27659716263936 |
| Generation (28 × 256 + 4 × 8192) | ≤39936 | 2048 | 36620208037888 |
| Model load and manifest | once | — | 9011284500480 |
| Total | ≤444288 | 2048 | **131437182843904** |

The work budget charges generated positions at 64 times the position cost.
Actual graded charges can be smaller if the committed prefixes are shorter.
With no ordinary edits the regular panel charge is zero. Charge migration
and auxiliary jobs separately, including on failure. With four edits,
five complete evaluations including the baseline and
4096 charged positions cost 661583960730624 under 06.ScoreBudget
(720000000000000 raw work per capacity unit). Four edits need
at least four slots. All auxiliary calls also consume the block budget. Arithmetic feasibility gives no measured throughput.
Measure the worst draw with generation, full-vocabulary loss, data fetches
and adversarially late failures before freezing the quotas. No opportunistic
early acceptance, shortened prompts or locally reduced quotas.

Policy 3 keeps this reservation. Against the policy 2 shape it adds
eight long loss windows and omits every graded and generation job,
which cost more. Quota-0 kinds run no jobs.

For policies 2 and 3 add eight full 03 kind 26 prices A per endpoint to
actual, maximum and small panels, including growth, migration,
forward, post-decay and unbonded checks. At the initial production
layout A=921693079552. Reserve 84672+RevealBytes+56 bytes per
comparison. Charge permanent tests separately under 06. Use the
mandatory and sampled check prices in 03 and 16.

### Policy 1 work

The original maximum including one load is P₀. Add the full outcome
charges in 03 per endpoint. Use 06 for scale, slots and forward room.
Sample each new stratum separately on backed work. Check all rows on
the zero-bond route. Price the whole panel even if an output stops
early. Keep the following bounty panel independent.

### Separate objective bounty panel

For 08 BountyTest use 1..16 independent 03 Sequence jobs, at most 4096
total IDs, first = length−128 ≥ 1 on each. Verify 08's bounty-test
commitment before scoring. A valid test with no tags runs no jobs.
On each tagged before/after pair under its recorded rules, utility
is **negative** rn(sum of raw job losses,
128 × job count). Use the signed child minus parent difference, with
no shrink credit, growth charge, guard substitution, regular gain or signaling weight.
08 applies min_gain and settlement.

At tagging, before disclosure, use the sum of W(l) for l=1..4096 plus
one load and manifest charge for each evaluated layout. This is the exact
maximum over legal job lengths. For two jobs of lengths a ≥ b with
a+b ≤ 4096, b ≤ 2048. For each i=1..b, position a+i sees at least
as many full pools and at least i selected positions, so W(a+i) ≥ W(i).
Merging cannot lower cost. Repeat to obtain one 4096-position job,
without assuming W is monotone. At initial nacre the bound including
load is 9902960271360 raw work per layout, 39611841085440 for two
pairs at that size. The proposed initial tenth is 72000000000000. Reprice
each actual layout including growth. Count both uses of a shared
endpoint of consecutive tags. Include all tags against the signed
test_cost_units, fixed at opening within floor(06.ScoreBudget/10) then.
Protect that promise through decay under 06. At reveal evaluate before
the 08 result write. Charge every prescribed evaluation under 06 even
on revert or write exhaustion, in addition to 08 transaction charges.
No external judge enters this path.

## Base upgrades and comparability

1. Anyone may publish a replacement Pool with a machine-readable old/new
   inventory, provenance, applicable license texts, notices, transformation
   records, family join report, clean-room checks, tokenization audit,
   coverage by kind, [sizing and transfer](#sizing-and-transfer) evidence
   and worst-case cost. Bind the report in 10's spec
   document, with supporting records in Source.provenance Blobs. No
   detached report digest or extra data_hashes entry. Derive the inventory
   from the two Pool IDs (empty prior catalog at genesis). Merge in
   increasing family bytes, emitting one embedded tuple per difference
   `(family:Hash, old:option<Member>, new:option<Member>)` with
   `Member{kind:u8, problem:Hash}`. Stream these tuples locally. This is
   bounded by the two catalogs and adds no wire object. Keep removed
   material for replay. Require novel original sources for freshness.
   Renaming, reslicing, translation, retokenization or moving an old family
   is not fresh material.
2. Pre-stage catalogs, rights reports and all transitive preimages by
   digest through bounded 11 parts **before admission** under 10 §2.1. Separate this
   administrative availability and structural check from paid per-block
   work. Check part bounds and charge every part and aggregate under
   10's staging schedule. Use at most 1048576 content bytes per 11 part.
   Count each distinct typed catalog object once at full encoded size
   against 2^28 objects and 2^44 bytes for the candidate, including the
   transitive catalog (Pool, Suites, Shard, Problem, Document,
   Source and Blob). Family IDs are labels, not additional fetches.
   Apply any tighter 10 schedule and aggregate limits
   before processing. Use only predecessor-defined kinds and predicates,
   including 10 §2.1's per-block union even on reverted postings.
   Transport retries grant no extra staging allowance.
   Check deterministic structure once per candidate catalog, binding
   completion to the exact candidate and inventory under 10. Verify it
   before admitting tag 50 and recheck availability at activation. No unbounded fetch
   or catalog traversal inside a proposal transaction. Human rights and
   semantic review remain publication responsibilities.
   Reconstruct and verify the full pool from independent peers, test replay
   after the original publisher leaves and publish objections before lock-in.
   Spec 10 controls signaling, locking, activation height and failure on unknown
   rules. Do not fetch a changing upstream corpus at validation time.
   An unavailable required object leaves verification pending. A mismatched
   digest rejects the supplied object. Never substitute a different exam.
3. Use 10 for architecture changes outside 04, base replacement and suite changes.
   Recompute a measurement on one catalog and policy on both sides.
   Expire all attempts at a transition under 06. Reorgs restore the
   corresponding catalog, post history and policy. Never combine losses
   from different documents into a pair.
4. For membership changes keep all v0 units, weights, quotas, margins,
   floor basis and sampling rules. The exchange rate is exactly 1:1 for
   gain, demand, reward shares and signaling. A change of membership
   earns zero. Never rescale by observed scores or rewrite prior results.
   For a model change retaining the measurement contract evaluate the
   migration on the common predecessor base with 06 migration-draw
   bound to the actual parent and proposal. Require guards_pass and
   D ≥ 8×se without shrink credit or growth charge. Equality at se=0 qualifies.
   Charge both evaluations and the transition. No regular pair, floor,
   gain, improvement reward or voting weight applies. The block still earns
   BlockPay and tips. A simultaneous architecture
   and measurement change needs a measured common bridge before lock-in.
5. If units, weights or tokenizer change, the upgrade must explicitly
   specify the new comparison rule and conversion into the same raw
   gain unit, with rounding, bounds, treatment of targets, floors and
   signaling. Reject any such conversion without a defined 10 RuleSet.bridge
   and a supported comparison contract. In v1 the Some tag of bridge is reserved and
   disabled under 10 §2. Recommend separate
   activations and a preregistered bridge panel scored on both sides.
   Publish old and new results for the same frozen checkpoints and same
   eligible underlying sources. A change of measurement difficulty can
   change gain rates despite an identical unit. 06 adjusts demand using improvement spacing.
   Never claim cumulative sampled gain equals a longitudinal loss drop.

A fixed loss panel with maximum remaining decrease L and per-improvement floor d>0
supports at most floor(L/d) such loss-only improvements. Test exhaustion and
replacement explicitly. Also test a sequence with positive gains on rotating
samples and no net change on a fixed panel. Report both the sampled ledger
and fixed-panel results.

### Policy 1 comparability

Use 10's ExamBridge on enablement and registry changes. Compare common frozen
endpoints, publish both gain and pass rates and preserve raw ticks
1:1, demand history, vetoes and signaling treatment. Keep architecture
separate. Use the small predecessor base on both migration layouts
with the original test. Preserve the registry, weights and levels
through membership-only changes. No payment on a switch.

For the 06 outcome clock compare, in order: active policy 1
(OutcomeEnabled), the full registry including disabled entries with
generator versions and classes, the format version and definition of
01, 03 and 05, the tokenizer and scorer bundle, and every 05 row of
the 06 table, among them the margins, OutcomeBuild, OutcomeCheck,
OutcomeJobs, OutcomeLongJobs, the level rule (OutcomeProbes,
OutcomePass, OutcomeHeights, OutcomeWindows, OutcomeMaxScale) and the
weight and margin ratios. Ignore base membership and Suites, View,
model and layout, scale, authors, levels, the live multipliers, the
delivery clock settings, all other table rows and the RuleSet spec,
predecessor, reward table and bridge pins, which only price, admit or
settle work. A change of any compared term on an unchanged registry
breaks comparability at its height. Keep the Plan and the update
clock and still price the scale at the next boundary, including one
at the break. No window reaching before the break can raise a level.
Track the first comparable height separately from the last Plan
update and the lag.

### Unseen audits and measurement roadmap

Every 2016 work blocks, compare the checkpoint with the previous
audit checkpoint (genesis for the first) on a fresh panel. This cadence
and roadmap are advisory. The separate pre-freeze and replacement reviews
in [10](10-upgrades.md#base-pool-review) require the 15 fitting test.
Any independent reviewer may commit
a sealed panel digest and evaluation plan before the checkpoint and release
the panel afterwards, with rights and family overlap reports. Do not expose
held-out documents to contributors before freezing the evaluated versions.
Use multiple independent sources, disclose any leakage and retire revealed
families from unseen status. A commitment does not prove secrecy.

* Use a disjoint panel of the same quotas and mix, plus 60 long documents
  of ≥ T tokens. For each long document select a T window by the same
  start rule on the audit catalog and score its last 128 targets. Compare
  shorter prefixes, long retrieval, long tool transcripts, projects,
  multilingual slices, clean and disturbed recovery, repeated generation,
  safe permission handling versus over-refusal and replay of previously
  earned gains. Report per-family paired effects and clustered errors.
  Disclose uncertainty when independent projects are scarce.
* In phase 2 predeclare an unseen pass criterion. Proposed minimum is
  positive paired aggregate gain exceeding two SE on **both** fresh
  loss and fresh graded panels, reported separately, with no observed
  aggregate tool-guard decline. Compare to the public change for the same
  frozen endpoints. Report any public win with a nonpositive unseen result.
  Investigate prior to changing the rule data. This never changes payouts.
* Before enabling generated answers simulate repeated commitments under null and near-null
  changes, all attempts versus selective reveals, withheld failures, shared
  families, seed choice and many trials. Proposed pilot is 10000 attempts
  per condition in groups of at most 100. Publish attempt and reveal
  denominators, counts of any acceptance per group and effects on an
  independent panel. Do not infer an eight-sigma tail probability from
  z=8. Include rare and correlated effects, competing work histories,
  attempted, committed, opened and included counts, and changes to gain
  and payouts under best-of-k selection. Identify unobserved attempts.
  Repeat on new pools and after changes to grouping or quotas.
* Keep order 4 constrained planning, bounded repairs and conditional
  token savings unpaid until shown to improve prediction within the
  block budget. Validate within **this** model on sampled accepted and
  rejected changes, held-out task families and later checkpoints. Compare
  to predictions from current scores alone. Predeclare tolerances and
  require improved out-of-family prediction. For efficiency compare only
  jointly correct completions. No duplicate points.
* Order 5 uses the stated block guards and broader audits. Include per-layer
  clipping, routing balance, zero masses, MTP draft acceptance with identical
  verified outputs, FP8 and 4-bit serving quality and durability. Audit
  progressively longer tasks, including fresh repositories. Keep multi-hour
  agent work, revealable forgetting targets and house-style preferences in
  the bounty path. Predicted autonomy hours, wall-clock speed, subjective
  helpfulness, live simulators and human or model judges are outside consensus.

## Node exam duties and reads

These local rules complete 12 and 13 for exam material. They change
no validity, draw, score or settlement.

### Seal drafts, posting and opening

Keep one reviewed candidate in the private launcher configuration
directory as `exam-candidate-H.json`, where H is the candidate
fingerprint from `agent fingerprint`. The candidate must pass the
configured publication review, including rights, family, origin and
fixture checks. `exam prepare` takes the fingerprint, checks the
candidate against the selected chain and returns the seal action,
digest, tagged opening length and deposit. The private draft keeps
the salt and post under the digest. A new draft replaces the earlier
one under the directory's publication lease.

`exam post` holds the terminal and the archive writer lock, as other
human payments do. Show the exact deposit and the maximum principal at
risk. Keep signed seals and their exact signed openings in the protected obligations store across
restarts. Reconcile posted exams at startup, on staged blocks and at reopen.
The seal review includes the complete public opening, its separate fee and
its inclusion window. One confirmation signs the pair and queues the seal
in a named filing. The producer receives the retained 57 only when the
reviewed 56 has succeeded on the selected branch, c is checked and the
next height is in c+1..s−1. The foreground queue keeps the reviewed seal
with the last height that can include it, its valid_until. Each candidate
parent rechecks it; a copy included above the final height stays queued
until final, so new blocks, reorgs and restarts need no new review.
`wallet sign`, `wallet sponsor-sign` and `wallet submit` of an exam
action require disclose=true and run the same review. Master signing of a
seal retains the same advance-approved opening. With an assigned post an
explicit foreground interruption and restart keep the duty, and guarded
node/stop still reports busy for an assigned post whose outcome is pending.

`exam open-seal` assembles the opening from the protected draft and
the owned seal's checked escrow. `exam open` also accepts the exact
tagged action. Disclose the material only after registration closes on
the assigned branch and while the next block can still include the
opening. When the next height is outside c+1..s−1, refuse with
`stale-reference` before showing any opening material. Repeat the
provenance and exact-content checks before signing and submitting.
Show the full public opening before signing and again before queueing.
`wallet sign` and `wallet submit` of a sole 57 both require
`--disclose true` and show it before each confirmation. A decline, a
missing disclosure flag or a draft that changes during the review queues
nothing. `wallet submit` reserves its terminal input budget before it
asks, as signing does. The daemon and MCP never accept a disclosure:
`wallet/submit` and `exam/open` return `human-action-required` for an
allowed and a denied handle alike.

`exam/post-status` shows on all three clients an owned seal's checked
inclusion, assignment, opening attempts and disposition. It checks the
pending-seal wallet event and the opening receipt, and requires the
exam-return wallet event for an agreement. A reverted opening keeps
the deposit pending. Derive the assigned forfeit and return heights
from the seal's historical terms. `exam/posts` pages the caller's local
exam filings in ID order through the same checked projection. Its
pages expire when the filing records change. A displayed post states
in one sentence what happens to its deposit. Offer the
`exam open-seal` command only while the next block is inside the
opening window, valid until its last block.

### Plan and View reads

`exam/plan(source, start)` is the R row after `exam/view` on every
binding. Reopen the admitted source at its exact At on the same
publication and use the node's checked exam read. Return the rules ID
and raw base Pool ID of the anchor. Policy 0 returns enabled=false,
plan=null and 1544 rows. Policy 2 also returns enabled=false and
plan=null, with 1552 rows, and policy 3 likewise with 1008 rows. Policy 1 returns the exact frozen Plan 2
bytes, including the level vector at zero scale and the levels of
disabled entries, and R from the frozen schedule. Check errors in this
order:

1. not-found for start 0, for A=start−1 above the resolved source and
   for a scheduled transition at the start, which opens no trial;
2. unverified for A above the checked height;
3. missing-data when the frozen terms or the branch's block at A are
   unavailable;
4. wrong-branch for another network or fork, another block at A,
   another start or a release of a different start.

Show the Draw ID only when s+K ≤ min(source height, checked height)
and the start is not cancelled. A scheduled transition t with
a < t ≤ b cancels the start. ExamPlan has no cancelled field, so keep
the flag beside the record for the CLI and dashboard and keep draw
null in the closed reply. A landing can supply a replay-checked draw
even when the daemon has no local delay worker. Until a branch read
supplies the terms the row has no production owner, reports
handler_registered=false and answers not-found.

Before the start exists, a=A.height+1 freezes the registry and Plan
of A's checked outcome clock, including a Plan update at A's own
height. Take exactly those terms. Never derive a successor from an
older frozen window or fall back to the initial Plan. An active anchor
whose clock is absent or holds terms for another registry than A's
catalog gives unverified. Live, landed and cancelled reads keep the
window's frozen terms.

`exam/plan-view(source, start) → Page<Metric>` pages the 13 plan rows
of one start: the plan header, then every family in registry order
with disabled entries, then its scheduled bands. Use exactly the
terms and errors of `exam/plan` for the same source and start. Each
family row carries its enabled flag, generator version, class, exact
weight, level, factor and rows, then quota (all scheduled jobs of the
family) and the input and generation ID caps of the frozen level's
factor and the family's class. Show these even at zero scale and for
disabled families, whose quota is zero. Band rows keep their own exact
quotas and caps. next_update is X=t+24 for the least positive multiple
t of 144 with X above A. Policy 0 has the header alone: scale 0, 1544
rows, 0 families, 0 enabled and next_update −1. Under policy 2 use
that header alone with 1552 rows and under policy 3 with 1008 rows. The closed ExamPlan
reply is unchanged.

`nacre exam plan` without `--json` adds the trial state from
`chain/trials` at the reply's own At on the same branch and anchor.
Within its window a start is live exactly while no executed transition
follows it, so an absent start is cancelled. Show a released draw and
an ended trial as such. Decode the Plan header (anchor, start, scale,
rows, families, next update) and read every plan-view page at the same
At. Rows from another At or a failed read fall back to the Plan levels
with "Frozen roster: unavailable". Before registering show the plan of
the next start seen from the block right before it. For an open edit
show the plan of its registered start seen from the current checked
block. Read the family rows and the class costs at the block the plan
names, and refresh them before opening. If one of them is missing say
so and show the rest. Generated answer credit reads as off when the
plan is off or its scale is zero. These reads have no effect on the
Rules activation gate or settlement.

A View ID covers its base Pool and ordered opening Tx IDs, so identical
Views can occur at several draw heights. `exam/view` checks the
requested height and returns a reference stored for the caller at the
first occurrence of those bytes on the checked ancestry. `jobs/read`
resolves that occurrence on the current checked branch and requires
the caller's retained reference there. A regular draw-input block
closes its View even before Draw release. A transition at or before
that closure prevents it. A later cancellation leaves the closed
historical View readable and the cancelled trial's Draw hidden.

### Private measurements

Both producers, the `mining run` feed and the training host's
foreground worker, receive the landing decision of each released edit
as soon as its comparison is decided, whether it lands or not. It is
the producer's own comparison: the same statistics and guards, the 06
threshold and the block demand that admit or skip the candidate.
Nothing is recomputed. Store it in the obligation record of the
principal that released the opening as its private measurement: the
checked parent, the draw, both model hashes, D, se, Floor, ZScore, the
required gain, the gain pass, every guard (kind, column, rows, baseline
and child sums, allowance = rows × margin, pass), the prune credit, the
net gain G, the demand, the accepted gain and the win, loss and tie
row counts. Record it before the feed's result is used. An identical
repeat writes nothing and a later comparison replaces it. A missing or
off-branch record or a stopping store keeps no measurement. Other
storage failures follow the feed's error rules.

`work/results` adds `measured.*` Metric rows after the gain, standard
error and row counts: `floor`, `z-score`, `required-gain`,
`gain-pass`, `guards-pass`, `failed-guards`, per guard
`guard.<name>.kind-<k>.change|allowance|pass`, `credit`,
`credited-gain`, `demand`, `accepted`, `accepted-gain` and
`refused.<reason>`. Report D as gain and G as credited-gain once
the positive u64 result exists. Use the first refusal in
[04 order](04-edits.md#price-before-quality), then demand.
The labels in order are `guard`, `negative-gain`, `no-gain`,
`growth-charge` (D+C ≤ K after the zero-D checks),
`below-required-gain` (positive G below threshold) and `below-demand`.
`work/release-status` adds `measured: TrialMeasurement|null` with the
same values and every guard as a `TrialGuard` object. Both reads show
the measurement only to its principal and only while its parent is on
the selected branch. CLI, HTTP and MCP use the same shapes. Followers
recheck a landed block with the same statistics and guards in replay
and show its public gain. A forfeited trial leaves them no block, so
the private measurement stays on the producing node.

### Active landings and fault records

For an active regular landing keep the contextual row range out of the
body decode and check its count and span before requesting payloads.
Replay derives Draw 2 from the start's frozen Plan. The View, pool and
Draw schedule must equal the frozen ones, and the landing limits are
priced on them. Read the rows once: result IDs under exam-result
preimage 3 over the draw, M[j−1], M[j] and the row, shared endpoints,
the header item root and the statistics of every comparison. The
[acceptance](#acceptance-and-guards) decision on each accepted prefix,
with its 04 credit and charge, determines each claim's quality, credit
and net gain, the header gain and the demand. End on the applied model
and minimum. Check the histories. The first baseline's tested probes
become the 06 outcome observations. The panel work is the 03 outcome
charge over each endpoint's stored and frozen outcome work and must
equal the applied charge. A start frozen under policy 1 lands only
with its row range. A framed landing on such a start is invalid.

The retained rows serve the private check, proofs (version 3 with the
wide position) and disputes. Authenticate a version-3 dispute target by
the retained panel of the named block, before the version-2 filing
path. Replay of a policy-1 landing keeps its retained panel and does
not run the full private check itself. As under policy 0 the caller's
private check of all rows returns the canonical proof of the first
fault. Record and relay a fault, from a private sample or from staging,
only after its proof passes the same intake, binding and two-job
verifier as a peer's complaint. This repeats the named job pair once.
A disagreement records nothing and waits. Staging then records a local
verdict, excludes the block, journals the proof with the block and
offers it for relay. Reorganization replay records an active fault the
same way. A scored template still reproduces every active row before it
is offered. Score a staged active landing once. Measurement replays do
not score. On restart do not rescore a block recorded as passed with a
valid saved plan. Audit a block with a lost plan in full. Confirm a
saved proof again before its verdict returns. A saved claim the
verifier does not reproduce waits. Public evidence, a saved verdict on
restart and each confirmation run the retained panel's recheck within
the operation's reserved memory. The whole-panel dispute path refuses a
policy-1 panel. Those rows reach only the two-job verifier.

### Stop duties

Guarded `node/stop` asks the recovery owner on every platform. Its
duties are the daemon's durable edit records and the production exam
source, which reads the exam records and checks each seal against the
pinned ledger escrow. Under the admission lock the stop first persists
only outcomes the checked branch proves final: an edit registration
past a finalized landing b, or an exam seal that left escrow (opened or
burned) at a finalized height. An edit duty also requires proof that
its own opening landed. On the pin the registration must report
Landed at b with an accepted record at exactly b. A Landed report
without that record is unverified. In block b locate each candidate
signed Reveal from an occurrence of the commitment ID at its Reveal
wire offset, take the reviewed signed length from the candidate's
start and compare the Reveal hash of those bytes with the opening ID.
A different opening of the same commitment does not count. A failed read stays unknown and
cannot discharge the duty. A timeout, cancellation, missing
inclusion or unconfirmed send never settles a duty. An unreadable
obligation store or exam source refuses as unavailable. After the
flushes succeed an accepted stop releases queued import sources. Their
records stay durable and read as paused after restart. Status keeps
exam duties in their recorded state.

## Parameters

Sizes in bytes. v0 counts and scoring constants are fixed by policy 0 unless
an explicit upgrade range is shown. Each format has a total encoded bound
in addition to field bounds. For every integer formula here use checked
u128 or sign plus u128 before narrowing, 03 rn except where floor or
ceiling is given. Reject overflow or zero division. List maxima also apply
to derived results and audit groups. Stream larger historical collections
in bounded pages under 11–13.

| Parameter | Proposed | Allowed |
|---|---|---|
| Problem, Shard, Suites, Pool format | 2 | fixed |
| exam-result preimage version, generation histories per endpoint | 2, up to 64 IDs | fixed version, 1..64 on generation only |
| other formats, Reference version, tokenizer, policy | 1, 1, 0, 0 | fixed |
| Reference output IDs including stop, encoded Reference bytes | 64, 259 | minimum+1..64, 11..259 |
| Blob data, encoded Blob | 16777216, 16777222 | 1..each maximum |
| Source strings corpus, uri, revision, license, license_uri, transform | 128, 2048, 256, 64, 2048, 4096 | 1..each maximum |
| encoded Source, Document, Problem | 16384, 16777216, 1048576 | 1..each maximum |
| sources per Document or Problem | 4096 | 1..4096 |
| Document IDs | 2097152 | required window..2T |
| loss buckets, suite buckets | 7, 18 | fixed |
| entries per shard, shards per bucket | 1024, 1024 | 1..each maximum, canonical slicing |
| base families per bucket, whole base pool | 1048576, 4194304 | quota..bucket max, 1544..pool max; policy 3: quota-0 buckets empty, 1000..pool max |
| encoded Shard, Suites, Pool | 65541, 1048576, 1048576 | 1..each maximum |
| distinct referenced objects, total pool bytes | 2^28, 2^44 | 1..each maximum |
| shingle size, Jaccard and containment thresholds | 13, 4/5, 9/10 | fixed build profile |
| draw rows, Draw bytes, DrawKey bytes, Turn bytes | 1544, 112780, 72, 35 | fixed; policy 3: 1000 stored and 1008 logical rows |
| loss mix, windows, prefix, quotas per kind | draw table | fixed |
| graded and generation quotas | 512, 32 | fixed per-kind draw table; policy 3: 0, 0 |
| scenarios per Graded, language tag bytes | 4, 32 | 1..4 by kind, 1..32 |
| cells, requirements, assignments | 32 each | 1..32 cells, 0..32 each list |
| nodes per scenario, choices per node, path depth | 32, 32, 4 | 1..32, 2..32, 1..4 |
| graded prompt and reply IDs, aggregate evaluated prefix IDs | 256 each | 1..256 prompt, 0..256 reply, 1..256 total per family |
| tool turns in tree, edges per node, turns per path | 32, 32, 4 | 1..each maximum subject to kind |
| guard input IDs including replies, reply IDs, generated IDs | 256 or 8192, 256, 64 | per-kind bounds, 0..256, 1..64 |
| minimum per turn, accepted strings, IDs per string | 1, 32, 63 | 1..63, 1..32, minimum..63 |
| keys per object, key/name bytes, string bytes, decoded guard bytes per turn | 16, 32, 128, 8192 | 0..16, 1..32, 0..128, 0..8192 |
| loop period and repetitions | 16, 3 | periods 1..16, three copies |
| paired score rows per model, guard components per row, Scores bytes | 1544, 4, 15756 | fixed rows and size, 0..4 by kind; policy 3: 1008 Scores 3 rows |
| gain scale F, behavior weight | 4294967296, 1/4 | fixed |
| floor in raw ticks, z | 06.Floor, 06.ZScore | 06 only, z fixed |
| LossMargin, GradedMargin, StrictMargin | 42949673, 21474836, 0 | 0..4294967296 ticks05 each via new policy |
| ExamDelay | 2 | fixed blocks in 06 registry |
| opened loss kind, minimum IDs, maximum IDs | 0..6, 160 (2048 for 6), 4096 | fixed format bounds |
| opened Source, original data, notices data, provenance data | 4096, 8192, 4096, 4096 | byte maxima, all nonempty |
| View entries, encoded View | 8, 291 grammar | 0..4, 35..163 bytes reachable under 08 |
| ItemResult bytes, including histories when applicable | 33..547 | at most 70984 per comparison |
| independent audit cadence | 2016 work blocks | advisory |
| audit long families, additional pilot SE, attempts, group size | 60, 2, 10000, 100 | advisory maxima for panels and pilots |

### Policy 1 lengths

Use 06 for the parameter registry. Write C for the number of
entries including disabled families. Let b(x) be the minimal unsigned LEB128
count length. The following limits replace the corresponding
original limits only for this policy.

| Quantity | Value or inclusive bound |
|---|---|
| Scale r | 0 or a power of two through 8192 |
| Draw, Scores, Plan, result preimage versions | 2, 2, 2, 3 |
| Pool extension bytes | 18 + b(C) + 12C |
| Plan bytes | 6 + b(C) + C |
| Draw bytes | 112780 + Plan bytes |
| Scores bytes per model | 66 + b(R) + 9R + 1792 |
| Stored kinds in wide ItemResult | 39..553 bytes, 64120..80248 total per comparison |
| Generated answer ItemResult | 49..(43+1024f) bytes, at most 129067 |

The position adds 6 bytes per old row. Each new row adds two
counted lists to 39 bytes. At 128f the count takes two bytes.
A comparison needs at least 64120+49×N_total bytes and at most
06's rows_bytes before framing. With 32 registry entries Plan
takes 39 bytes and Draw 112819 at every scale. Scores takes 15756
bytes at zero. With all enabled at r=1 it takes 20796 bytes.
At r=8192, R=4589064 and Scores takes 41303438 bytes.
Stream counts, proofs and rows. Reject a wrong shape even within
these bounds. Keep all unmodified field and outer limits.

## Open

* Source independent generator implementations and real guard and
  audit families. Verify the formal notation and single-byte mapping,
  authorship, licenses, exclusions and dependency records. No source
  or pilot is approved here. Test collision rates, shortcuts and
  transfer under 15 before freezing this profile.

* Verify redistribution grants and segregable provenance for actual chosen
  records, especially tool schemas and generated trace inputs. No proposed
  source is admitted solely on this list. The pool and held-out content
  must be built independently under the clean-room rule.
* Test 10 staging completion, stale commitments at activations, 12 replay
  retention and the one-to-one gain policy on overlapping old/new checkpoints
  before any activation relies on them.
* Benchmark the full draw on all 03 launch classes. Test the first
  real gain from zero, same-size repairs, record-low releases and useful
  growth on nonuniform models. Time T separately from trial admission. Measure statistical power, guard
  veto rates near genesis, selective-reveal bias and generalization before
  freezing the mix and margins.
