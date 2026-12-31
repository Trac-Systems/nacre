# Weight-space programming from a zero parent

This is a local trainer specification for the [contributor loop](contributor-loop.md).
It defines version 1 of the unattended analytic method. It adds no network
selector, operation, initialization, score or acceptance exception. The input
is a verified 02 export of the actual parent, including flags and slots.
A program produces one ordinary 04 edit or no candidate. Run it on any
supported host without an optimizer, backpropagation, random weights or an
earlier training run.

## Inputs and ordering

* Use the main embedding E, final RMS gain g and untied output W in
  [01](01-model.md#genesis-and-first-legal-write). Check V = 154880,
  the profile and dimensions from the export. E and W are V by H, g has
  H entries. Use logical coordinates even across vocabulary tiles. Keep the
  draft and every unselected bit unchanged.
* The plan supplies an ordered list of 1..16 distinct prepared sources,
  positive weights at most 1000, and a u32 seed. Require the exact approved
  bytes and record indices. Each token is a little-endian u32 below V.
  Exclude the entire independent held-out set before any sampling.
* Within each source of n tokens reserve its final
  `max(2,ceil(n/20))` tokens for validation. Split at this boundary even
  inside a record. In each part enumerate adjacent pairs in file order,
  omitting pairs across records or the split. Require at least L training
  pairs and one validation pair per source. Skip too-short shards before
  planning and report the shortage. Never borrow a training pair to fill
  validation.
* For each split separately, assign window i, starting at zero, to the
  source minimizing `(1 + windows already assigned to it) / weight`, ties
  by plan order. Compare as exact rationals. For p pairs in that source
  take m = min(L,p) consecutive pairs starting at
  `u mod (p-m+1)`. Let u be the first eight SHA-256 digest bytes read
  little-endian on the concatenation of the seed as u32 LE, split as
  one byte (0 train, 1 validation), i as u32 LE and the zero-based
  source index as u32 LE. Count every occurrence in training. Each
  window starts with its first input as context, and each record fragment
  starts afresh. No end token, padding, cross-record target or carried state.
  Both endpoints and all scale trials use identical validation windows.

The unattended `weight-space` bounds are inclusive. Require finite values,
exact integers for counts and no Boolean in a numeric field. Read real
parameters as correctly rounded binary64 and use their exact rational
values thereafter. Deployment limits can narrow these bounds.

| Field | Range | Default |
|---|---|---|
| `seq_len` L | 2..2048 targets | 128 |
| `windows` | 1..128 training windows | 16 |
| `validation_windows` | 1..128 | 8 |
| `rank` r | 1..8 columns | 8 |
| `ridge` λ | 0..1000, used only in the later fit | 0.01 |
| `scales` | 1..32 distinct numbers in [0.000001,100] | [0.25,0.5,1,2,4] |
| `quant` | true, use 03 throughout | true |
| `device` | cpu, cuda or mps with exact results | cpu |

The device selects execution only. Fall back to the CPU reference within
budget if parity is unavailable. Omit `init_std`, structure, learning rates
and optimizer fields. The existing general projection solver is a separate
implementation for other plans. Never dispatch to it from this program.

## Choosing the write

Report `zero_model` only if all stored scalars in the checked export are
zero, including disabled and draft owners. Either sign counts. Report the
count too (1810 zero tensors at the production start). Never infer this
from height, a missing inspection or a sample.

For a nonzero export call a vocabulary row active if its largest absolute
stored value exceeds 2^-12. Report `near_zero` if either table has at most
floor(V/64) active rows or no gain exceeds 2^-12 in magnitude. This is a
local routing heuristic. For a further check, classify the sampled path as
flat if at least three quarters of its training positions have
`max(logits)-min(logits) <= 256` in raw 03 units (1/256 nat).
Use the actual prefix at each position. On an all-zero parent this follows
without a forward pass. `near_zero` is available at inspection. Flatness
is computed by the trainer after sampling, before trial selection.

Offer the three complete names `embed_tokens.weight`, `norm.weight`,
`lm_head.weight` together by default. This is permission to select narrow
spans within them. A head-only plan may request only the later fit on a
nonzero parent. Reject other selections, patterns, partial rows and missing
names for the first write. Never widen a submitted selection implicitly.

1. At zero use the first program at column 0. For a near-zero or flat
   nonzero parent with the three permissions, look first for r consecutive
   columns where **every** E, g and W entry in the span is zero. Keep the
   span inside one 03 vocabulary group and choose its lowest start. Try
   decreasing lengths down to one. If none exists repeat allowing absolute
   values up to 2^-12. Record the actual start and width. Only this last
   case can replace small nonzero values in the three tensors.
2. On a nonzero parent also offer the later fit if there are usable features.
   If no safe span exists, use only that fit. Recompute groups, RMS and all
   outputs on the complete parent. Even a write into zero coordinates can
   change neighboring quantized values. Never reset a partially trained
   parent. If neither candidate exists report no gain.

## First program

Let k be the selected width and a its first column. Use only the training
pairs (x,y) above, at most 262144. Give the k−1 most frequent distinct
observed x, or all if fewer, separate classes 1 through k−1 in descending
input count, smaller token ID first on ties. Class 0 contains every other
input including unseen IDs. At k=1 it contains the whole vocabulary.
Write c(x) for this map. Let n[y] count targets and n[j,y] count pairs
with class j and target y. Zero-fill missing counts. Use
`b(t) = bit_length(t+1) - 1` on unsigned integers. For each scale s form

```text
E[x,a+j] = 1 if c(x) = j else +0
g[a+j]   = 1
q[j,y]   = b(n[y]) + min(4,b(n[j,y]))
W[y,a+j] = RN32(s * q[j,y] / d)
d        = 64 on production, 8 on tiny
```

This factors a table of target counts into a one-hot input map and a
class-dependent score, with a shared frequency term. There is no V by V
array. Each q is in 0..22. At zero the unmodified blocks have zero module
outputs. The four equal streams preserve the unit coordinate through all
mixes. The unit gain yields one raw hidden component 1478983 on production
or 262112 on tiny ([03](03-scorer.md)). Thus the head receives a signal
on the very first comparison. A zero gain vector would erase it.

For this all-zero start only, compute once per input class and scale
using the full 03 weight grouping, including the other columns in the
row maximum. Let Z be the maximum raw logit and z[y] the raw logits.
Count identical logits by multiplicity in the exact sum
`S = sum_y Exp(16384 × (z[y] − Z))` over **all** V targets, including
the zero rows. Cache `rn(Log(S),256)`. For a target y the loss in ticks
is that offset plus `65536 × (Z − z[y])`. Apply this identity to
validation and held-out windows without exposing them to the fitter.
Do not infer identical contexts on a nonzero parent.

Emit three Replace operations, in E, g, W order, with axes
`[0,V) × [a,a+k)`, `[a,a+k)`, `[0,V) × [a,a+k)` respectively.
Use slot None and row-major values. No full-width row export. At founding
k=8 this is 2478088 destination cells, 9912352 value bytes, three uses,
zero low-rank products and zero structural cells. At a=0 it touches 605
tiles per table and one gain field, 1211 positions and 634392576 old plus
new raw bytes. Price whole touched fields even for one changed column.
The size is unchanged, so C=K=0. Use Add at zero. For a first-program
trial on a nonzero parent use Add if any zero becomes nonzero and
Refine otherwise.

## Later head fit

Freeze the checked parent. For training position i take its actual final
hidden vector h[i] and logits z[i] in raw 03 units, A=65536. Rank columns
by descending sum of squared h, breaking ties by lower column. Keep at most
r with positive sum. Use the same input classes as above with k=r.
For class j with m[j] pairs define a target table in raw units

```text
T[j,y] = 45056 * b(floor(V * n[j,y] / m[j]))       when m[j] > 0
T[j,y] = 0                                         otherwise
```

This is a fixed approximation to a log frequency relative to uniform.
For each chosen column l independently fit the residual with all other
columns fixed. For N sampled positions compute

```text
B[l]   = sum_i h[i,l]^2 + λ * N * A^2
D[y,l] = sum_i h[i,l] * (T[c(x_i),y] - z[i,y]) / B[l]
W'[y,l] = RN32(W[y,l] + s * D[y,l])
```

The division is on the complete sum. B is strictly positive even at λ=0.
Use the same original residual for every column. Combine the fits once,
then evaluate the combined write. Emit one Replace per changed column in
ascending column order on `[0,V) × [l,l+1)`. No embedding or gain changes.
This is a set of one-variable ridge regressions, with no descent steps.
At most 1239040 values are supplied. Choose Add if any zero becomes
nonzero, Refine otherwise. No changed bits means no candidate.

## Arithmetic and selection

Accumulate counts and products exactly with checked integers (at least
u64 for counts and i128 for raw sums). Use exact rational operations for
parameters and conversions, widening before products, and round once at
RN32 to binary32, nearest ties to even, exact zero to +0. No floating
logarithm, unordered reduction, stochastic rounding, fused approximation
or factorization library choice enters the result. Reject an invalid
parent. Discard a trial with nonfinite values, absolute weight over 16,
invalid 03 execution, unchanged result or exceeded edit limits. Never clip.

Use v2, rebase=false, no structure. Resolve ordinals from the actual
layout. Reproduce the signed uses at the anchor as in 04. Check encoded
payload including recipe against the [live network and operator
limits](13-interfaces.md#local-edit-size). Check all 02, 04 and 06
charges. Apply each candidate in isolation and compare summed integer
03 target losses. Minimize over
the parent first, then first-program trials in scale list order, then
later fits in that order. Keep the earlier entry on a tie. Require strict
validation improvement before writing any payload. A matched parent,
empty candidate set or flat result is exit 4. Invalid plans are exit 2.
Inability to complete the planned comparison within budget is exit 3.
Never export partial sums or a timing-dependent winning prefix.

Record version, branch, effective bounds and plan, start, actual columns,
scale index, ordered source and index digests, seed, parent and comparison
totals privately. Replaying a completed plan on identical inputs must
yield identical operation and recipe bytes. A validation win still needs
the independent held-out gate, exact local check and ordinary trial.

## Conformance

On a disposable sequence of training IDs `2 3 2 3 2`, k=2, s=1 and a=0,
class 1 is input 2. In column order the only nonzero head rows are
`W[2]=[2,1]/d` and `W[3]=[1,2]/d`. For prefix 2 the raw target-3 logit
is 46218 on production or 65528 on tiny. For prefix 3 swap the targets.
The smaller coefficient in each row has code 64. Unseen inputs use class
0. For prefix 2 check these single-target 03 losses in 2^-32 nat ticks.

| Profile | Uniform | Target 3 after write | Unseen target after write |
|---|---:|---:|---:|
| Production | 51326602525 | 48297699914 | 51326642762 |
| Tiny | 51326602525 | 47032225326 | 51326668334 |

As an isolated arithmetic check on the later fit, supply one residual
of 45056 with h=A in the chosen column and λ=1. Then D=11/32 there.
These arithmetic vectors confer no right to train or file fixture text.
