# 04 Edits

Status: v7

The input to verification is an exact transformation of the canonical
model. A recipe describes how the contributor arrived at it. Replaying a block
requires only the transformation, the committed recipe bytes and the other
consensus inputs in 06. It never requires access to a trainer.

## Edit payload

Use 00 throughout. In the schemas below a line gives fields in wire order.
`Hash` is exactly 32 raw bytes. `F` is a `u32` containing the bit pattern of
an IEEE 754 binary32 value. Arrays of values are NBE lists, including their
counts. `v` is 1:u16 (Recipe and recipe digests), `v2` is 2:u16. Embedded objects retain all their fields.
The payload ID is `H("edit-payload", NBE(EditPayload))`. The author signs a
salted commitment to this ID through 06. Changing the recipe, operation order or kind
changes that commitment. Both manifest profiles use EditPayload and
Declaration v2. Decoding alone need not establish applicability.
An inapplicable selected edit invalidates the block.

```text
EditPayload = v2, kind:u8, rebase:bool, operations:list<Op>, recipe:Recipe

LayerRef = 0 Main(index:u32) | 1 Mtp

Op =
  0 Replace      dst:Region, values:list<F>
  1 LowRankAdd   dst:Region, rank:u32, left:list<F>, right:list<F>, scale:F
  2 Copy         src:Region, dst:Region
  3 Zero         target:ZeroTarget
  4 Allocate     layer:LayerRef, slot:u32
  5 Widen        layer:LayerRef, new_intermediate:u32
  6 AddLayer
  7 Enable       layer:LayerRef, slot:u32
  8 ClearBypass  index:u32
  9 Grow         axis:u8, layer:option<LayerRef>, to:u32

ZeroTarget =
  0 Cells        dst:Region
  1 Release      layer:LayerRef, slot:u32
```

All actual counts, byte lengths and shape arithmetic (including products,
offsets, work charges and aggregate usage) use checked `u128` after
zero extension. Compare derived limits as in 00. Tensor ordinals and heights
are u64. Other wire indices are u32. Test bounds before
allocation, decoding large arrays or materializing growth. Every malformed
field, invalid conversion, integer overflow, out-of-bounds result, excess or
unrecognized variant fails the edit. There is no truncation. All integer
division here is unsigned floor division unless a ceiling is specified.
Limits below apply **together**.

## Region

Import 02 Span and Region unchanged. The physical tensor ordinal, slot and
1..3 half-open u32 spans must select an allocated owner of the exact rank
(18..38 bytes). Some(e) is required on a routed matrix or the one packed
router row for e, None elsewhere. There is no implicit expert axis or scalar
tensor. Reject holes, constants, padding, aliases and unallocated cells
even on a read. Disabled allocated weights are mutable.

Compute cells as the product of hi−lo. Traverse local coordinates in
lexicographic numerical order, last axis fastest, adding the lower bounds.
There are no storage skips in a value array. For the two tiled nacre
vocabulary matrices traverse logical rows across tile columns in order.
A tile row contains four intact 03 groups. Use 02's actual tile and local
offset for physical charges. Tiny and every other tensor remain linear.

Resolve **every** explicit region including both ends of a Copy against the
06 trial anchor A's layout after this declaration's complete structural list,
before ordinary writes. Bind logical tensor name, dimensions, stable slot
and row correspondence, and coordinate ranges. Two regions intersect when
they address the same logical owner and the greater lower bound on every
axis is below the smaller upper bound. Sharing a chunk, digest or quantizer
group alone creates no dependency.

### Region versions

For the exact 06 anchor A and its rules the base version of every layout
and region is A.height. New addresses use that same base with their own
declared transform. At inclusion check A.id, rules, start and trial,
then re-resolve by logical binding on the live prefix after its own list.
Never carry a physical ordinal into a changed sequence. The signed
ordinal always indexes the transformed A. Find that logical name on
the transformed live layout, including complete dimensions, stable ID,
row and interpretation. Fail if missing or changed. Re-encode with the
original A ordinals. Check all intervening accepted edits, including
earlier positions at this height. Reconstruct their logical accesses
on rollback and replay. No per-cell heights persist.

* Across heights require A on P's ancestry and identical rules and Net.
  An intervening structural edit makes every older attempt stale.
  For rebase=false, reject a conflict under the rule below with any
  accepted edit from a through P, even a no-op touch or restoration.
* On a purely ordinary list rebase=true permits intervening ordinary
  overlaps across heights only. Require a nonempty list of Replace
  and/or LowRankAdd, no Copy, release or source reservation. Replace
  supplies absolute bits and can erase later work. LowRankAdd uses
  the live B below.
* With structure rebase=true has a narrower meaning. Require one or
  more neutral Allocate, Widen, AddLayer or Grow steps, **no** Enable,
  ClearBypass or Release, then one or more Replace or LowRankAdd.
  Require the layout including all flags unchanged since A. For this
  cross-height test disregard the append's implicit reservations and
  earlier reads. Map every intervening ordinary destination (including
  a Copy's destination, excluding its source) through the composed 01
  embedding into this initialized layout. Reject intersection with any
  explicit Use, even on equal bits or restoration. Map by coordinates,
  splitting spans as needed, never by ordinal or a flat offset. New
  coordinates have no old writes. Reprove preservation on live values,
  initialize from P with all newer words, and repeat preflight, actual
  footprint, forward checks and full scoring. No other structural
  rebase is legal.
* Both modes keep the signed list, destinations, factors and payload
  bytes fixed. Rescore against the live prefix. No prediction of this
  edit's gain binds it. A later registration may condition **its own**
  eligibility on the preceding block's final model under 06.
* Inside one trial always enforce the full conflict test even with
  permission. Across trials never migrate a signature, change its
  anchor or substitute another draw. A stale entry cannot land. Bind the 05 Draw ID in the signed 06 Reveal.
  A producer must recompute every dependent suffix after any omission.

An expected parent adds a condition outside the payload and declaration.
It never changes the A against which ordinals, layout_version and
Use.expected are checked. Take the live input from the checked P
after 06 verifies position zero and the expected manifest hash. Do not start
from an intermediate model or replay a private path. For example,
a child overwriting an intervening ordinary destination must
still sign rebase=true and satisfy the ordinary list restriction.
With false even exact agreement on bits cannot clear that conflict.
Two dependent openings cannot share position zero. Other selected
openings still undergo every pairwise check below.

## Declared regions, conflicts and expiry

The following object is public at commitment. It suffices to check reservations
without seeing any fp32 values. Its stand-alone digest, if needed, is
`H("edit-declaration", NBE(Declaration))`.

```text
Declaration = v2, rebase:bool, layout_version:u64, changes:list<Change>, uses:list<Use>
Change      = 0 Release(layer:LayerRef, slot:u32)
            | 1 Allocate(layer:LayerRef, slot:u32)
            | 2 Widen(layer:LayerRef, new_intermediate:u32)
            | 3 AddLayer
            | 4 Enable(layer:LayerRef, slot:u32)
            | 5 ClearBypass(index:u32)
            | 6 Grow(axis:u8, layer:option<LayerRef>, to:u32)
Use         = mode:u8, region:Region, expected:u64
```

1. Structure is a possibly empty contiguous prefix of operations. Map
   each by variant name to Change in exactly that order (Release is
   Zero with target 1). Require layout_version=A.height even if empty.
   Reject any structural operation after an ordinary one. Check each
   step on its predecessor. Use one of these sequences, without mixing
   the two. The first is zero or more neutral Allocate, Widen, AddLayer
   or Grow steps followed by zero or more Enable or ClearBypass steps.
   The second is one or more Release steps. No duplicate or ineffective
   flag flip. Require the exact rebase flag in both objects.
   Compute all shapes without weights. Reserve every affected layer's
   full logical contents, flags, config and old, intermediate and new
   bindings as writes. A global H step or AddLayer reserves the whole
   model. Otherwise different layers can have different structural
   winners, including MTP. Remapping an unrelated tensor ordinal alone
   is not a write. Steps of the same declaration can consume the results
   of earlier steps, including a newly appended layer or allocated slot.
2. On the resulting layout, collect mode 0 for each explicit Copy source and
   mode 1 for each ordinary destination, including Cells. The implicit read
   of a LowRankAdd destination is covered by mode 1. Collapse identical
   `(mode, region)` pairs, never merge adjacent rectangles. Distinct operations
   MUST have disjoint ordinary destinations. Repeated or overlapping reads,
   including a read overlapping a destination in this edit, are legal.
3. For each pair require `Use.expected = A.height`. Sort the resulting
   set strictly by complete NBE bytes. Reject unused reservations, extra
   reads or undeclared operations at reveal. Empty uses require a nonempty list made solely of Release
   or solely of Enable and/or ClearBypass.
4. For registration framing check only NBE version, widths, lengths,
   encoded counts (changes ≤ Operations, uses ≤ Uses, axes ≤ Axes),
   Boolean, option, Change and LayerRef tags and strict Use byte order.
   Use.mode and Grow.axis are raw u8 fields. Preflight every value
   predicate against A, including heights, axis and layer combinations,
   spans and bindings. Reject modes other than 0 and 1, intersecting
   destinations, excess total destination cells, or more destinations
   plus structural operations than Operations. This sum is inferred.
   Every declared source must have Cells or fewer cells and fit at least
   one destination of the same axis lengths. At least one destination is
   required except in those same empty-use cases. Reject any source
   when rebase=true and check its permitted sequence above. Any such
   preflight failure skips the candidate under 06. Check
   StructuralCells, 02 position and byte charges, and 06 forward capacity
   and 10 historical service capacity for growth on the shape map
   without initializing weights. Repeat the checks at the actual prefix,
   with all declared and realized touches and cumulative block charges.
   Reconstruct the declaration byte for byte from the payload and A at
   inclusion, including repeated step arguments in sequence. Recheck every height and layout dependency against the live
   prefix before applying. Check implicit locks against both sides of each
   transform. A changed interpretation makes the edit stale.

Between commitments two reads may coexist. Any write intersecting
another read or write conflicts, including an implicit reservation
except for the explicit cross-height permissions above. Only **listed
openings at b** must be mutually compatible in 06 priority order.
A registration locks no region or block resource. A silent, omitted,
conflicting or stale entry can leave a later compatible opening room.
Preflight each registration alone on A. Charge all 04 cumulative
limits only across the selected sequence, never possible winners.
06 reserves the author through b and burns the signed registration fee
immediately, including for unsuccessful trials. Under policy 2 also
hold the author pledge. Replay on reorg. Expiry or interruption
requires a fresh attempt.

Under policy 2 include every installed repair's structural and
ordinary writes in the same version and intervening-touch history
as an improvement, even at zero gain or on restoration of prior
bytes. Apply the same structural staleness, rebase restrictions,
implicit accesses and live preservation checks to both modes.
A coverage page or behavior finding contributes no model writes.
See [16 Edit and repair acceptance](16-safety.md#edit-and-repair-acceptance).

### Conflict vectors

At A.height=100 land strict Grow H or AddLayer with a useful write
at 118. Require no writes in 101..117, including a one-cell change
later restored. For the signed neutral rebase repeat with unrelated
writes at 101 and 117. Preserve them bit for bit through the map and
permit 118 subject to live checks. Permit a Copy at 117 whose mapped
source alone overlaps the append's write. Reject if its mapped destination
overlaps instead, if a flag changed, or if the append itself includes
Copy or a non-neutral step. Test a moved
packed row, new coordinates, a stale physical ordinal and a same-block
competitor. On either successful structural path all anchors below
118 become unusable. Reject 119..135 from those anchors. The next
possible landing is 136 on anchor 118. Check undo through 118 and
through 100 separately.

Repeat 118 with the final model hash at 117 signed as the expected
input. A disjoint ordinary write there still bars strict AddLayer.
Signed neutral AddLayer may land first across that write, provided
all other intervening writes also pass. Reject an overlap at 117,
a manifest differing by one bit, or an older start at 119 naming
the exact grown result. Start afresh on the new layout. No structural
exception for a prediction.

## `apply(model, edit) -> model'`

This is a partial, atomic function. Here `model` includes the layout and
current prefix. `edit` supplies the payload, checked declaration and exact
anchor, trial and inclusion context. Block validation additionally
checks authorship, scoring, credit and cumulative budgets. Keep all
effects private until the block commits.

A local prediction of a later landing applies the edit as a disposable
prefix at the next height of the live head, exactly as the landing would.
Keep the anchor, live parent, intervening touches, limits, registered
declaration and edit engine. Move only the inclusion height and skip
admission and opening checks. With a frozen policy 1 start take the
limits and envelope from the start's schedule on the parent model, with
the promised bounty work at the next height, and apply the scheduled
growth check. Write the child's fields and manifest to scratch storage
only after the edit applies. The prediction holds only if no other edit
lands first. It needs a live registration with a checked draw.

### Structural step

Resolve Main against 0..N−1 and Mtp to the stable 01 MTP owner. Follow
01 bounds, initializers, routing and numeric slot order exactly.

- Allocate names **any** unallocated u32 ID in one MoE, within count
  bounds. Insert in numeric order with enabled=0, +0 matrices, +0 packed
  router row and +0 correction bias. Preserve all old row associations.
- Widen sets the new absolute intermediate width in **one** layer.
  Infer the network set from LayerRef and 01. Increase D for a dense
  layer, or F for every network in one MoE including the shared and
  disabled networks, by a positive multiple of 16. Append +0 gate and
  up rows and down columns. H and normalization divisors stay fixed.
- AddLayer takes no arguments. Append exactly one main layer at N,
  sparse iff N mod 4 = 3, with h=current H, profile-initial attention
  sizes for that kind, profile-initial F and E, slots 0 through
  E−1 enabled, +0 weights and bypass=1. Never insert or rename main
  layers. MTP keeps its logical name when its export index moves.
- Grow uses Op 9 and Change 6 only under file 04 selector 7 with
  Manifest 2 profile 0. Use v2 for payload and declaration, v for Recipe. Use 01's Grow table and coordinate map. Axis 0 requires None.
  All others require Some of exactly the indicated layer kind. Reject
  unknown axes, wrong or absent owners, excess or missing layer fields,
  nonincreases, wrong strides and sizes above the maximum. Set only that
  axis to `to` and derive dependent extents. Grow h only up to the
  existing H. Leave all flags, masks and old words intact. New cells
  start at positive zero. Do not copy packed arrays as flat prefixes.
- Enable changes only a disabled allocated slot to enabled. ClearBypass
  clears only a set bypass bit on an existing main layer.
- Zero with Release deletes one allocated routed expert's matrices, packed
  router row and correction bias. Compact remaining rows in numeric slot
  order, preserving IDs and enabled bits. Leave at least eight enabled.
  No other shape shrinks. Never release a shared expert.

Reject any transition outside 01. Each Allocate, Widen, AddLayer and Grow MUST
preserve function. If any occur, require at least one ordinary write
in the edit that changes bits relative to the initialized snapshot.
One such write suffices for the entire neutral list. An independent
write in this ordinary improvement can supply the gain needed to pay
for growth. Release, Enable and ClearBypass can change function.
Score the entire final transformation as one comparison, including
where there are zero ordinary destinations. Only the neutral prefix
is claimed equivalent. Prove it by composing 01's exact embeddings.
Perform the flag operations explicitly after this prefix. Compare
ordinary writes with this initialized state. No intermediate model pays. No inactive
or preserving change qualifies without the measured result required below.
Do not establish equivalence by sampling the exam. For StructuralCells use
the composed 01 input-to-final coordinate map and 02 storage addresses (logical tensor,
linear or tiled chunk index and in-chunk offset, including moved rows).
An unchanged parameter carried through by identity at the same address
costs zero. Charge each remaining input
and output cell once. Thus a deletion costs one, a new cell costs one even
for a synthesized stored zero, and a move or recomputation costs two including
both sides. A mere change of tensor extent leaves the identity exemption
intact where addresses survive. A content hash shared with an unrelated
cell gives no exemption. Derive these counts before materialization. Implement the direct map,
without charging a moved cell once per intermediate size. Check the
sequence symbolically, including all strides, offsets and allocation
counts, then materialize once. Never cancel across edits. For instance
two Allocate steps followed by two Enable steps and a useful Replace
can form one Add. Require the two newly allocated rows to be disabled
until the corresponding Enable. Enable before Allocate fails.
Independently charge all touched, reshaped and remapped addresses under
02 even if cells were exempt here. A flag-only step charges zero cells
and one BlockCfg. At initial nacre an appended linear layer adds
27258526 cells. A global H step adds 79298816 cells without moving
an old word. Unstored padding contributes zero. Charge all moved words
on both sides, including shifts inside packed streams, heads and MTP halves. All 02 position and byte limits and 06 budgets still apply.

### Ordinary operations

Freeze the post-structural, pre-write copy `B` for all source and destination
reads. Compute outputs in operation order, each in region traversal order.
Even overlapping Copy reads are from B. Install the disjoint writes, then derive
the new canonical 02 state. No ordinary write changes either flag and
there is no automatic activation. A builder needing a second
dependent computation must supply the final values explicitly.

For a group, derive one legal transformation on the intended input.
Check the resulting 02 manifest locally against the intended net
result. For repeated rounded updates use final absolute Replace bits
where necessary. Adding already rounded deltas or concatenating
overlapping writes need not reproduce the transformation. If it cannot
be represented within the ordinary rules, change the submission.
The group's private steps receive no separate credit or replay.

| Operation | Exact result and required sizes |
|---|---|
| Replace | Values length equals destination cell count. Store their exact bits. |
| Copy | Equal ranks and per-axis lengths. Store the corresponding source bits without conversion. |
| Zero, Cells | Set every destination bit pattern to `0x00000000`. Leaves allocation intact. |
| LowRankAdd | Exactly two destination axes of lengths `m,n`. Rank `r` is positive. Left and right have lengths `m*r` and `r*n`, row major. Charge `m*n*r` products. |

For LowRankAdd, for each local zero-based `i,j`, use the following order.
`wide` is exact binary32 to binary64 conversion. `RN64` and `RN32` round
the single indicated operation to the named precision, nearest with ties
to even per [IEEE 754-2019](https://standards.ieee.org/ieee/754/6210/)
(`ieee754s2`).

```text
s = binary64 positive zero
for k = 0 through r-1 in increasing order:
    p = RN64(wide(left[i*r+k]) * wide(right[k*n+j]))
    s = RN64(s + p)
d = RN64(wide(scale) * s)
t = RN64(wide(B[dst,i,j]) + d)
out[i,j] = RN32(t)
```

There is no implicit division by rank. No contraction, reassociation, extended
register precision across steps, flush to zero or intermediate binary32
rounding is permitted. Preserve signed zero as produced, including on exact
copies. Check every F input (including factors and scale), intermediate and
output. Any NaN or infinity, even multiplied by zero or later overwritten,
invalidates the edit. Subnormals are legal subject to 03. Apply 00's CPU
execution requirement. An implementation may parallelize independent cells.

Validate the entire result under 01–03, including newly initialized values,
quantizer groups spanning a write boundary and all induced changes to scorer
bounds. Reject any stored binary32 weight with exact magnitude > 16,
even if disabled or rounding would hide it. The prescribed 03 activation
saturation at ±256 applies during evaluation only. Any weight, dimension
or accumulator outside 03's legal domain invalidates the edit. Never clip to rescue it. Unchanged previously validated
parts may reuse proof of the same checks. Reject an unchanged canonical model.
A later error, including actual scorer overflow, invalidates the containing
work block. Discard its writes, minimum, model, reservations, receipts
and ledger changes together.

## Recipe

```text
Recipe      = v, method:string, probes:list<Probe>, data:list<DataRef>,
              optimizer:string, settings:bytes, seed:Hash, contributor:Origin
Probe       = name:string, config:bytes, result_hash:Hash
DataRef     = content_hash:Hash, license:string, locator:option<string>
Origin      = 0 Script(builder_id:string)
            | 1 Model(model_id:string, requests:list<string>)
```

All strings are nonempty NFC as in 00. Lists retain execution or input order.
A pool may run arbitrarily many off-chain steps, distill or select
candidates privately and submit just its final transformation. Record
large run logs, settings and ordered provenance in external streams
with method-defined digest references and bounded descriptive fields.
When the full record would exceed any inline limit, commit a log
index instead. Use method prefix `log/` and the first 32 settings
bytes for H under recipe-input of a bounded method-defined index
(RefBytes per object, recursively partition larger records in order).
Include just the first probe, data reference and request ID respectively
when present. A short probe config may itself reference its log entry. Keep exact contributor and request
records in the workbench. Validator checks for this form require the
digest field and nonempty method suffix. No consensus step counter.
Method `log/nacre-run-v1` is the public record layout for indexed script
and model recipes. It stores settings and probe configuration as digests,
including the first probe's inline config. Data records carry content
hashes and licenses. Private settings, locators and raw data stay outside
the log. The workbench verifies the origin against independent run evidence.
Probes and data may be empty only as a record of no such inputs. Settings
and config are opaque deterministic records in the named method's format,
possibly empty. Use the string `none` for no optimizer and 32 zero bytes for
no random seed. For a referenced byte stream use
`H("recipe-input", NBE(v, raw:bytes))` for data and
`H("probe-result", NBE(v, raw:bytes))` for a probe result, each bounded
by RefBytes. Split larger data into ordered references. Only hashes, license
identifiers and optional public locators travel for data. Do not include
credentials, private requests, prompts or raw datasets.

Script records an unassisted builder. Any model-assisted run records the
contributor's exact model ID and nonempty ordered provider request IDs.
[13 §7](13-interfaces.md#7-development-clean-room) defines the approved
provider policy. The workbench enforces
the contributor policy and retains audit records. Validators check only
encoding, variant, required fields and bounds. They never fetch inputs,
authenticate the provenance claim, interpret settings, execute probes or
rerun optimization. The recipe is inside the payload hash and availability
requirement. Its inputs may be unavailable or lack redistribution rights.
Successor training needs independent lawful access. Migration verifies one
agreed result under 10, never a validator-specific reconstruction from recipes.

11 transports the complete EditPayload and 12 archives it. RefBytes is
an off-chain input cap even where it exceeds 06.ObjectLimit. During
development 13 records exact origin and enforces separate contributor
processes and keys. No output, session, specification text or test
fixture of the AI assistants used in development may supply edits,
training or exam content. Enforce this boundary
in the workbench and publishing process. Scripted arithmetic writes in
05's isolated fixture replay are test vectors only. Never submit them as contributions.

## Kinds and size pricing

The author chooses an applicable kind. Validators MUST enforce that kind's
predicate against the actual pre/post states. Kind gives no additional
weight, skips no guard and leaves the exam draw unchanged.

| Tag | Kind | Constraint |
|---|---|---|
| 0 | Add | Allocate, Widen, AddLayer, Grow, Enable, ClearBypass, or at least one previously zero cell becomes nonzero. |
| 1 | Refine | Fixed layout, at least one LowRankAdd or Replace. |
| 2 | Replace | Fixed layout, at least one Replace, Copy or Zero of cells. |
| 3 | Merge | Combines work in at least two ordinary operations, or a Release with at least one ordinary operation. |
| 4 | Prune | Strictly smaller allocated size via Release. |

Every non-release structural list requires Add or Merge. A Grow with
only one ordinary operation requires Add. Merge still requires two
ordinary operations with Grow. Release requires
Merge or Prune. Zero of either sign compares as zero for the Add test. Kinds can describe overlapping intents.
Payment depends only on the following measured quantities.

### Size

Size is the checked `u128` sum of independently stored, allocated
model parameter cells in 01, each counted once, including zeros, frozen
parameter values, allocated masked slots and retained router entries. Count
tied owners once and independent equal tensors separately. Exclude absent
slots, implicit coordinates outside h, alignment bytes, derived constants, masks, caches and export copies.
A Release removes 3hF + h + 1 cells including the router row and bias.
Clearing a cell without releasing storage saves nothing.
The genesis minimum is the genesis size, 549913472 on production even at zero.

Let `S` and `M` be the size and historical minimum of the actual
preceding accepted prefix, starting with the parent of the block.
Let `S'` be the size after the entire candidate edit. Price once per
edit, including a Merge, regardless of the number of operations or
how many new cells affect scoring. Use the activated 04 parameters
bound by 06. Neither the trial anchor nor the block's initial size
fixes the price of a later edit.

For an ordinary improvement compute the shrink credit `C`, growth
charge `K` and next minimum `M'` in checked unsigned `u128`.
Here K and R are local to the size calculation, independent of the
06 delay and 07 reward. No capacity multiplier scales these prices.

```text
M'    = min(M, S')
saved = M - M'
C     = saved div CellsPerTick

added = S' - min(S, S')
m     = max(S, GrowthCells)
A1    = ceil(added × GrowthCells / m)
R     = icbrt((2^90 × GrowthCells) div m)
K     = ceil(A1 × R / (2^30 × GrowthCellsPerTick))
```

Here `div` rounds down. For each ceiling take the quotient plus one
iff the remainder is nonzero. Keep both ceilings in order. For integer
x, `icbrt(x)` is the unique integer R with R³ ≤ x < (R+1)³. Use exact
integer operations. The 02 manifest holds a 32-byte digest for every
field of at most 65536 cells in fewer than 2^64 bytes, so each size is
below 2^75. Thus the first numerator for growth is below 2^105, the
cube-root input numerator below 2^120 and 1 ≤ R ≤ 2^30.

One tick is one 05 raw Q32.32 unit (2^−32 nat per scored target).
Require C to fit u64. Discard each remainder after pricing. Install M'
on acceptance even if C rounds to zero or quality alone would suffice.
Commit the resulting minimum in 06.
Growth has C=0, shrink has K=0 and unchanged size has both zero.
Every positive addition costs at least one tick, including regrowth
below a previous size. Existing reservation, storage, verification
and delivery rules still apply.

At S ≤ GrowthCells, A1=added and R=2^30. The charge is one tick per
started 5124 added cells, a quarter of the default shrink-credit rate
before rounding. Above that size, for a given fractional expansion,
the unrounded charge falls with the inverse cube root of S. This
approximates diminishing quality returns. It gives no guarantee that
a useful edit clears the gain threshold.

### Price before quality

Apply each listed edit to the actual preceding accepted prefix.
Check the claimed after hash and credit at application. For an
improvement compare credit with C. Keep S, M, S', C, K and M' for
the comparison and install the candidate and M' provisionally. K is
derived locally and adds no field to the claim. After scoring, test
each ordinary improvement in order.

1. Require all guards to pass.
2. Require the signed 05 paired quality gain `D:i64` to be nonnegative.
3. At D=0 require both S' < S and C > 0. There is no separate cleanup
   route for a prune.
4. Form `u128(D) + C` and compare with K **before** subtracting.
   If the sum is at most K, refuse with the reason
   “the gain does not pay for the added size”. Otherwise require the
   difference `G = D + C − K` to fit a positive u64. Keep K wide
   through this comparison.
5. Require `G ≥ Floor + 8×se` inclusively in widened arithmetic.
   Neither C nor K enters the paired uncertainty. Report 05
   quality_pass on D alone. Never require that flag separately, even
   when checking a credited prune under the permanent tests.
6. Match the claims exactly to quality=D, credit=C and gain=G.

Use net G for the 06 header and improvement demand, 07 author
shares and 10 gain votes. Sum the accepted G values in u128 and
narrow once to u64. Require equality with header.gain and meet P's
live retry-adjusted demand. A pure behavior improvement can earn
on unchanged text loss. Useful delivery still tests positive D under
06 and only work counts for branch weight.

For a [16 standalone repair](16-safety.md#edit-and-repair-acceptance)
refuse S' > S at application. Compare the claimed credit with **zero**
at application, including on a new low that would earn C as an
improvement. Install M'=min(M,S') on acceptance. Require full replay,
all guards, D ≥ 0, then quality=D and credit=gain=0. Allow unchanged
size and D=0 together. Waive the ordinary strict shrink, positive
credit and gain, floor and demand tests. Require header.gain=0.
An ordinary edit clearing the same tests uses ordinary pricing.
A migration approved under 10 incurs no K and earns no C. Only on
success set the minimum to the lesser of M and the installed size.

A wrong claim or a listed refusal invalidates the block. When omitting
a candidate leave the minimum and gain sum unchanged and rebuild
every dependent prefix, price and comparison. Policy 0 rows carry no
record minimum. Validate S and S' of the consecutive panel models
and use the price checked at application. A policy 1 landing likewise
uses each price on the record the previous accepted edit left.

### Size examples

Use the proposed values below. Fractional examples round the number
of added cells down before pricing.

| S | Expansion | Added cells | A1 | R | K (ticks) |
|---:|---|---:|---:|---:|---:|
| 549913472 | 1% | 5499134 | 5499134 | 1073741824 | 1074 |
| 549913472 | 10% | 54991347 | 54991347 | 1073741824 | 10733 |
| 549913472 | Double | 549913472 | 549913472 | 1073741824 | 107322 |
| 549913472 | 2^31 cells | 2147483648 | 2147483648 | 1073741824 | 419103 |
| 549913472 | One launch expert | 786945 | 786945 | 1073741824 | 154 |
| 5499134720 | 10% | 549913472 | 54991348 | 498386806 | 4982 |
| 1000000000000 | 10% | 100000000000 | 54991348 | 87969337 | 880 |

Check rounding separately from shape legality. At S=5499134720,
110390 added cells give A1=11039 and K=1. One more cell gives
A1=11040 and K=2. Combining the ceilings would incorrectly charge
one tick. At S=8×GrowthCells, R=536870912 exactly. Increasing S
by one gives R=536870911.

For one launch expert, D=154 fails before subtraction. D=4448
gives G=4294 and misses Floor=4295 at se=0. D=4449 gives G=4295,
enough at floor demand with all other tests passing. A sole edit at
demand 17180 needs D≥17334. A disabled or MTP-only addition costs
the same as an equal active addition and supplies no main gain by
itself. If that first expert lands, a disjoint 811008-cell widening
on S=550700417 costs 158 ticks. Omit the first edit and the same
widening costs 159.

A first record-low release saves 786432 + 513 = 786945 cells.
At CellsPerTick=1281, C=614 with remainder 411. At se=0 it needs
D≥3681 to clear Floor. As a standalone repair the same reduction
must claim zero credit and gain and lowers M by 786945.
Seven such releases in one legal ordinary list save 5508615 cells
for C=4300 on the starting minimum. At D=se=0 and demand 4295
accept G=4300 with passing guards and all other checks satisfied,
even though quality_pass is false. Test the final state once.
An equal-size ordinary repair earns on D alone. A guard-only change
at D=0 cannot qualify as an improvement. See the
[16 landing vectors](16-safety-vectors.md#landing).

Returning to a previous low earns zero credit. Even a 5507073-cell
release at h=2048, F=896 earns no credit while S' stays above M.
Tiny gives floor(785/1281)=0. In units of 1281 cells, start at
S=M=100. Expanding to 120 costs five ticks and leaves M at 100.
Returning to 100 earns zero. Going to 97 earns three, including if
done directly from 120. Restoring 120 from 97 costs six. Shrinking
to 97 again earns zero. Total credited cells cannot exceed the fall
in the minimum.

## Parameters

06 uses file number 4. The prefix `04.` in references is never encoded.
Byte limits on strings and byte strings count
content. Encoded object limits include counts, tags and versions. Inclusive
ranges apply to rule sets. A fixed value is its own range.

| Name | Proposed value | Allowed range | Unit and application |
|---|---:|---:|---|
| Version | 2 | 2 | payload and declaration format |
| Operations | 65536 | fixed | Ops per unit, including changes |
| Axes | 3 | 3 | maximum 02 spans per region, actual rank 1..3 |
| Uses | 131072 | fixed | Use records per unit |
| DeclarationBytes | 8388608 | fixed | early wire bound on encoded declaration bytes per unit |
| Cells | 1073741824 | fixed | ordinary source or destination cells and total destination cells per unit |
| Rank | 64 | fixed | rank per unit, subject to u32 |
| StructuralCells | 2147483648 | fixed | charged input and output cells per unit |
| RecipeBytes | 65536 | 1024–262144 | bytes per Recipe including children |
| Probes | 64 | 1–256 | Probe per recipe |
| Data | 128 | 1–1024 | DataRef per recipe |
| Requests | 256 | 1–1024 | IDs per Model, minimum one |
| TextBytes | 256 | 1–1024 | bytes per string except locator |
| LocatorBytes | 1024 | 1–4096 | bytes per locator |
| ConfigBytes | 4096 | 1–16384 | bytes per config |
| SettingsBytes | 16384 | 1–65536 | bytes per settings |
| RefBytes | 1073741824 | 1–4294967296 | bytes per external digest input |
| CellsPerTick | 1281 | 1–4294967296 | new historical minimum cells per gain tick |
| GrowthCells | 549913472 | fixed | cells at or below which the growth rate is constant |
| GrowthCellsPerTick | 5124 | fixed | added cells per tick at or below GrowthCells |

Per-unit settings are proposed fixed **coefficients**. Multiply by 06's
x_D for Cells, StructuralCells and Rank, x_R for Operations, Uses
and DeclarationBytes, without a per-author fraction. At registration
use the corresponding frozen multipliers on A. Derive the inclusive
PayloadBytes and Products limits from 06.PayloadUnit and 06.ProductUnit
times x_D, and Values from PayloadBytes div 4. Apply the first to
each encoded payload and Op, the second to LowRankAdd products and
the third to all F including factors and scales. Keep early rejection
and full byte accounting with framing. None of these aliases adds a row. Enforce each on the edited
object and cumulatively on accepted edits (for Rank use maximum rather
than sum, for source size use maximum, count destination volumes in full).
Compute Values before limiting PayloadBytes to the width of the charge.
At e_D=96 the mathematical payload limit is 2^128 bytes and Values is 2^126.
Keep aggregate counts in u128. The u64 count limit applies per NBE
list and each encoded rank must fit u32.
Registration also uses 06's separate group and Winners bounds.
Operations, changes, uses, values and factor arrays stream under those
derived bounds, overriding 06.ListLimit and ObjectLimit. Buffering is
local and cannot lower the accepted limits. A single payload
can spend the entire improvement allowance. At launch a full replacement
needs 549913472 values plus framing, one region per tensor except router
and bias (one per row), 2678 destinations. All fit one unit. At 320B
there are 38423 + 2×43×287 = 63105 destinations and 320759404382
values. At all multipliers 512 those fit too. Neither example promises a gain.

DeclarationBytes is a loose parser bound. A Use takes at most
1+38+8=47 bytes and a Change at most 12. Even allowing both maxima
at once and 11 fixed bytes plus two ten-byte counts gives
31+(47×131072+12×65536)×x_R, only 6946847 at one.
For an accepted aggregate charge at most 31
framing bytes per operation (each edit has at least one), then at most
two Uses **or** one Change per operation. Even (31+94)×65536=8192000
bytes per unit fits. Test the wire cutoff separately from legal records.

For a fixed-layout single-author Replace in each destination with
the 47-byte minimum Recipe, no reads, no changes and rebase=false,
the following lengths include all counts. A routed matrix uses a slot
and so does each router or correction row. All other regions use None.
For region length r and volume m, add 9+r bytes per Use and
1+r+varint_length(m)+4m per Replace. Add 12+varint_length(count)
to the declaration and 51+varint_length(count) to the payload.

| Layout | Destinations | Declaration bytes | Payload bytes |
|---|---:|---:|---:|
| Start | 2678 | 98144 | 2199737025 |
| 10B | 8065 | 296209 | 40091805241 |
| 320B | 63105 | 2354706 | 1283039656447 |

For a 4096×2048 matrix rank two uses 12288 factors plus a scale,
49156 value bytes against 33554432 with Replace. Charge 16777216
products, every affected cell and all 128 fields in either representation
(products only for LowRankAdd). Test retained gain after compression.

Use 06 Useful delivery independently of gross charges. Supply the mapped
parent words, final group codes and scales, effective norm gains,
per-operation value lengths, traversal order and stable field map
for the effective-change tests. Do not infer changes from a write
rectangle or quantizer ripple. Streaming comparison is sufficient.

## Open

- Test each Grow axis before writes and with writes, including Copy on
  newly exposed coordinates, wrong kind, stale anchor, zero-only payload,
  bypass, conflicts, cap boundaries and exact rollback of mappings and locks.
- Test admissible width, slot and layer batches at several k values,
  including the largest that can fit each envelope. Check symbolic
  footprints, memory, application time and terminal overflow separately.
- On the running network measure the reward and signaling weight of removable inactive
  capacity at the CellsPerTick price and of additions under the growth charge.
  Keep the historical minimum and reject quality loss.
