# 03 Integer scorer

Status: v6 (conditional exam profile inactive)

This contract, including all rounding points, defines
scoring, debugging vectors and the sampler. It consumes 01 and 02. The
software applying fp32 edits obeys 04 separately. Scoring never converts
through the host floating-point environment.

## Arithmetic and failure rules

Use the following raw integer scales. In Qm.n, m includes the sign where
applicable. These letters stand for scales only in this section and in
arithmetic expressions below. Subscripted model dimensions have their 01
meanings.

| Quantity | Format and storage | One |
|---|---|---:|
| activation, logit, decoded scalar parameter | Q16.16 i32 | A = 65536 |
| weight group maximum | UQ8.24 u32 | M = 16777216 |
| probability and sigmoid | UQ2.30 u32 | P = 1073741824 |
| signed gates, multipliers, recurrent state | Q34.30 i64 | P |
| polynomial temporaries | Q24.40 i64 | L = 1099511627776 |
| NLL and summed loss | UQ32.32 u64 | F = 4294967296 |

`rn(n,d)` is nearest integer to n/d, ties to even, d positive. On the
magnitude divide to quotient q and remainder r, increment if r > d−r or
r = d−r and q odd, then restore sign. `tz` truncates toward zero.
`ceilroot(n)` is the least unsigned integer whose square is at least n.
Use integer square root and an exact square comparison. All divisions below
name rounding, or are exact changes of scale. Powers of two denoting
division never mean implementation-dependent signed shifts.

Unless narrowed explicitly, evaluate signed expressions as a sign and u128
magnitude (positive zero), unsigned ones as u128. Accumulate exact sums,
round once where written. A checked narrower implementation is equivalent
if **all** partial sums and products fit. All persisted non-activation
results must fit their stated types. `sat(x)` alone clamps to [−256A,256A]
and returns i32. `mul(x,y)=sat(rn(x y,A))` on activations,
`gate(x,w)=sat(rn(x w,P))` for a scaled coefficient w. Apply sat to each
activation output as specified, never to an accumulator. Retain saturation
counts by module for diagnostics. A prescribed clamp is defined behavior.

A nonfinite or out-of-range weight anywhere, even in disabled storage,
malformed shape, excessive length, invalid probability domain, zero divisor
outside an explicit branch, or mathematical result outside a required
unsaturated width invalidates the candidate and any block including it.
Check dimensions before reading weights. A kernel that cannot represent a
legal result must fall back, never cast a local backend failure as evidence
against a block. Unsupported locked-in rules follow 10.

## Quantization and dot products

Use the same quantizer at genesis, after replay and after patch verification.

1. Decode a binary32 with sign s, biased exponent b and fraction f. Reject
   b=255. For b=0 take magnitude `f × 2^-149`, otherwise
   `(2^23+f) × 2^(b−150)`. Compare the exact magnitude to 16 **before**
   rounding. Reject larger values. Set x = round_even(signed value × M)
   as i32, canonicalizing both zeros to 0. Inspect
   exponent and discarded bits directly. If a right shift discards more
   than 24 significant bits the result is zero. No 149-bit divisor is needed.
2. Within each matrix row partition input columns into consecutive groups
   of 64 (16 for down_proj as specified below), starting at column 0.
   Use logical row columns. No group straddles a field boundary in 02.
   On each profile 0 vocabulary matrix a tile row holds four complete
   64-wide groups. Reassemble all H/256 segments in column order for direct
   lookup and full vocabulary projection. Never restart activation scaling
   at a different logical column or treat adjacent physical runs as a row.
   Three-dimensional convolution kernels use one group per four-tap channel. Vectors including gains, biases and
   A_log use **one group per scalar**, so a slot insertion never changes a
   neighboring bias. For the [4,I] compression offsets also use scalar groups.
   Store `s = max |x|` (u32). If zero all codes are 0. Otherwise
   `q = clamp(rn(127 x,s),−127,127)` (i8). Effective scale is the exact
   rational s/(127 M). −128 is forbidden.
3. For direct reads (embedding, gains, biases, offsets, mHC scales, A_log)
   use `sat(rn(q s,127 × 256))`. Every learned matrix-vector projection,
   including the router, mHC fn, compression gate, MTP and vocabulary head,
   and each depthwise convolution uses the following dot rule. For a
   convolution the four inputs are the projected channels at t−3 through
   t in that order, with absent history filled with zeros. Bias addition
   is separate. Split the input identically to that weight row. For each
   group let m be the largest absolute raw activation. Use
   `a = rn(127 input,m)` (i8), all zero if m=0. Form
   `d = sum_i q[i] a[i]` in i32. For **one output** start S at zero
   and add each exact signed `d × m × s` in i128. Widen before
   multiplication. After the last group return

   ```
   sat(rn(S, 127² × A × 256))
   ```

   Use exactly one rounding of the sum, including for a one-group
   convolution. No per-group division, saturation or rescaling of these
   products. The denominator is 127² M = 270599716864. This is the only
   activation compression to int8.
   Runtime attention dots, mixtures and state operations below use the
   indicated fixed-point values directly.
4. Quantization depends only on canonical bytes, group geometry and rule
   version. Recompute just changed chunks in unchanged layouts. Include
   format, profile, layout, tile or linear coordinates, shape, logical
   row phase, tensor role, packed segment starts, group boundaries and
   quantizer version in the cache key as well as digest. Bind views to
   the exact model, Config and scoring rules. Never reuse an activation or recurrent
   cache across model, prefix or scoring-rule changes. Apply 02 reshape
   charges independently of cache hits. Even for a vocabulary tile exempt
   from that charge require identical group geometry and bytes for reuse.
   Rebuild every changed group. Full replay must agree with this path.

### Row alignment for width growth

Use the greatest power of two at most 64 dividing the **initial** width
and the growth stride for any growable input axis. For down_proj this is
16 on both profiles. Use fixed groups of 16 instead of 64 there for every
version, from genesis. For all other matrix inputs use min(64,row length),
including MTP eh_proj on tiny (32), except the scalar table above.
All such widths are multiples of their group size for these profiles.
Chunk boundaries are aligned. Old dot terms survive a width extension
without any regrouping. For production keep each mHC stream, MTP
half, KDA head and MLA value head aligned independently under the 01
map. Remap complete groups. Never concatenate unpadded live fragments
from different groups. Validate changed groups against a clean pack.

For 64 entries, |d| ≤ 1,032,256, m ≤ 2^24, s ≤ 2^28. A product magnitude
is below 2^72. For n < 2^32 columns the sum of absolute products is at
most n × 127² × 2^52 < 2^98. This covers every partial sum, so reordering
exact terms in signed i128 is safe. All 01 shapes fit. Quantization loss is
intentional. A changed canonical scalar can yield unchanged integer scores.

## Nonlinearities and norms

The following two ascending-order arrays are the **exact** coefficients,
including their signs, in units of L. No library tables, fast math or native
transcendentals enter consensus.

```
ln2 = 762123384786
exp_c = [1099511627776,1099511627776,549755813888,183251937963,
         45812984491,9162596898,1527099483,218157069,27269634,
         3029959,302996,27545,2295]
log_c = [2199023255552,733007751851,439804651110,314146179365,
         244335917284,199911205050,169155635042,146601550370,
         129354309150,115738066082,104715393122,95609706763,87960930222]
```

`Coefficients{format:u16=1, ln2:u64, exp_c:u64[13], log_c:u64[13]}`
is 218 bytes, arrays without counts. Its `H("coefficients", NBE(Coefficients))`
is `c881be4b3fab29112e955f54fc5e7a69c9974445a7414898a928371e04a47342`.
For either array evaluate `poly(c,t)` starting at c[12] then for i = 11
down through 0 replace y by `c[i]+rn(y t,L)`. Each y fits i64, the
pre-division products use u128 magnitudes.

* **Exp** E(x) takes signed Q34.30 x ≤ 16P and returns a nonnegative i64
  in units P. Below −32P return 0. Write `1024 x = b ln2 + t` by Euclidean
  division, 0 ≤ t < ln2 even for negative x. Let y = poly(exp_c,t).
  If b ≤ 10 take `rn(y,2^(10−b))`, otherwise `y × 2^(b−10)`.
  For x ≤ 0 clamp to [0,P]. Here −47 ≤ b ≤ 23, y < 3L and the result
  fits 55 bits. E(0)=P, E(−P)=395007542, E(−5P/2)=88138096.
* **Sigmoid** sig(x) on signed Q34.30 uses
  `z=rn(P²,P+E(−abs(x)))`. Return z for x ≥ 0 and P−z otherwise.
  For an activation x write `sigA(x)=sig(16384 x)`.
  SiLU(x) = gate(x,sigA(x)).
* **Softmax** on a nonempty vector of raw activations computes
  `m=max x`, `e[i]=E(16384 (x[i]−m))`, `s=sum e[i]` in u64.
  These exact masses and denominator are authoritative. For a rounded
  component use `rn(P e[i],s)`. Use direct divisions by s in weighted
  means where specified. No correction of rounded components. With ≤ V
  terms, P ≤ s ≤ VP < 2^48. Excluded elements do not enter any reduction.
* **Log** of s/P in the preceding range returns Q24.40. Find
  `b=floor(log2(s))−30` from the highest set bit and `u=P × 2^b`.
  Let `z=rn((s−u)L,s+u)`, `t=rn(z²,L)`. Return
  `b ln2 + rn(z poly(log_c,t),L)`. This evaluates the odd series in z
  with z/L ≤ 1/3 up to rounding. These integer functions define the score
  exactly, including their approximation and underflow behavior.
* **RMS** on n activations x uses `D=ceilroot(rn(sum x²,d)+42950)`.
  Sum all n terms. In production use d=512 for residual norms including
  MTP and the final norm, 2048 for unweighted flattened mHC, 64 for
  KDA o_norm, 256 for query rank and 128 for KV rank. Use d=n on tiny.
  Return `sat(rn(x[i] w[i],D))` per gain, w=A if unweighted.
  For index **LayerNorm** use successive independent groups of 64
  (8 on tiny). In each group of size g use x minus `rn(sum x,g)`
  without clipping as input to numerator and denominator, d=g, replace
  42950 by 4295 and add decoded bias after division before final sat.
  At 4H < 2^34 the uncentered squares sum to less than 2^82.
  A centered group has at most 64 terms with squares ≤ 2^50. Use u128
  magnitudes and check before narrowing.
* For **unit** return Q34.30 `tz(x[i] P,ceilroot(sum x²+4295))`.
  In particular the norm of the result in real units is ≤ 1. Multiply by
  inverse square roots using exactly this table of Q34.30 multipliers.

| n | 2 | 4 | 8 | 16 | 32 | 64 | 128 | 256 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| inv[n] | 759250125 | 536870912 | 379625062 | 268435456 | 189812531 | 134217728 | 94906266 | 67108864 |

The table entries are uniquely `round_even(P/sqrt(n))`. Verify with
integer comparisons of 4P² against n times the neighboring odd squares.
Rounding per component matters even for uniform inputs.

Production uses `InverseRoot{format:u16=2, values:u32[8]}` in table
order, 34 bytes, with `H("inverse-root", NBE(InverseRoot))` equal to
`7d855b2f4272f416ccd5ce338552a8b987e86c73d30cc3b31284c9f44088d8ff`.
For tiny and historical v1 use `InverseRoot{format:u16=1, values:u32[6]}`
omitting 4 and 64, in remaining order. Its
`H("inverse-root", NBE(InverseRoot))` is
`12f0d71a0b30d22dd65fd17b8300d0a9d13300c7b957883f8ba9aeb0d2da1e61`.

The 10 RuleSet.scorer commitment is
`H("scorer", NBE(v:u16, coefficients:Hash, inverse_root:Hash, arithmetic_version:u16, cost_version:u16))`.
Use v=1 and the unchanged coefficient digest. For Manifest 2 profile 0
use InverseRoot 2, arithmetic_version=2 and cost_version=2. The 70 bytes
give `d31780313d50887a8d548025c54e073dcf69203149cab47113df7ce5322638cd`.
For tiny keep InverseRoot 1 and both versions 1, giving
`c3fb1c73ce71ddfc556ec997c20e45e8d600bc2d9942ec607b59d199c8bca845`.
Use the original contracts on historical models under their own rules.
The per-job arithmetic, cost preimage and profile digests above stay
unchanged. File selector 5 retains the extended admissible dimensions, checks the
05 histories and specifies a separate local check price under 06.
Keep 01–02 file selectors in cache keys. Per-invocation limits permit
streaming all endpoints in successive calls with fresh independent contexts.

File selector 6 inherits these and adds 05's policy 1 harness and
reservations. Bind exam receipt caches to the rules, policy and
Draw ID. Never cache generated problems or check data.

## Integer forward pass

Use precisely the sequence scope, tensor order, head splits, projection
arguments and axes in 01. The following replaces **all** real operations.
Use the activation format for vectors between modules and for projection
outputs unless another scale is explicit. Concatenation, replication, slicing
and transpose preserve bits. A plain activation residual addition takes
sat of the sum. Dot products between two activation vectors use the sum
of raw products with no activation compression. In scaled attention dots
write `dot_n(x,y)=sat(rn((sum x[i] y[i]) inv[n], A P))`. The
subscript selects a scale. Sum every current channel. C0, U0, I0, J0
are 64, 128, 64, 4 on production and 8, 8, 8, 2 on tiny.
Use the actual block-local dimensions for every projection and split.

### mHC, input and output

Read the decoded embedding row, replicate it four times. For each enabled
main block apply 01's two transformations in order. Normalize all 4H inputs by unweighted RMS.
Gather the first h channels per stream, project, then for each component compute
`sat(rn(projected × scale,A) + base)`. All three scale values and base
entries are decoded parameters. Use e = 1074 in units P. Compute pre =
sigA(p)+e, post = 2 sigA(q), and Cmix = rounded row softmax + e.
For each column replace c by `rn(c P,sum_column + e)` simultaneously.
Repeat 19 times the same rule by row then by column. All these coefficients
fit i64. Never transpose the row/column order.

Use `sat(rn(sum_i pre[i] X[i],P))` per channel before the learned module
RMS. Normalize over all H with zero gains beyond h. Feed the first h
coordinates to the module and extend its output y to H with zeros.
For every channel including those beyond h, stream j is
`sat(rn(post[j] y + sum_i Cmix[i,j] X[i],P))` per channel.
Bypass returns X untouched. The head takes `rn(sum_stream X,4)`, learned
RMS, then the untied vocabulary projection. At genesis pre=536871986,
post=P, final Cmix entries=268435188. This preserves a raw coordinate
65536 across equal streams after rounding.

### KDA and long recurrence

Apply the 01 linear projections, causal four-tap dots and SiLU in order.
Use Q34.30 k = unit(key) and `q[i]=rn(unit(query)[i] inv[C0],P)`;
v is the convolved SiLU activation in units A. The following raw integer
steps are per head. f is `sat(f_b(f_a(x)) + dt_bias)`. E uses the decoded
A_log multiplied by 16384. With c indexing key rows, compute

```
rate     = E(16384 A_log)
g[c]     = −5 sig(rn(rate f[c], A))
decay[c] = E(g[c])
beta     = sigA(b_proj(x))
D[c,j]   = rn(S[c,j] decay[c], P)
m[j]     = rn(sum_c k[c] D[c,j], P)
delta[j] = rn((16384 v[j] − m[j]) beta, P)
S[c,j]   = D[c,j] + rn(k[c] delta[j], P)
o[j]     = sat(rn(sum_c q[c] S[c,j], P × 16384))
```

Here the read product has scale P² and must return units A. Equivalently
the read divisor is P²/A. Use that single conversion. The state starts at
zero and D, m, delta and S remain signed i64 at scale P, without saturation.
Use the new S in o. Apply learned o_norm RMS across C channels of each
head and gate each result with sigA of the corresponding g_b(g_a(x))
entry. Concatenate and project with o_proj. Preserve convolution history
and state exactly across a prefill boundary. Never parallel-scan the time
axis by reassociating rounded transitions.

**State bound.** For one value column and the same quantized operands,
the exact real linear part of a step is
`(Id − beta k kᵀ) diag(decay)` after decoding the P units. Its Euclidean
operator norm is ≤ 1 since both gates lie in [0,1] and the integer unit
rule ensures ||k|| ≤ 1. The input adds norm at most 256. The errors in
decaying C entries, reading one memory, computing one delta and adding
one C-vector are together at most
`(2 sqrt(C)+2)/(2P)` in column norm, by the triangle inequality and
nonexpansion. Thus for t ≤ 1048576 updates the state differs from the
unrounded recurrence **with these same inputs and gates** by at most 0.0322265625
for C ≤ 1024 and less than 65 for all C < 2^32
per column in Euclidean norm. This is not a bound against a different
fp32 trajectory or changed routing. The raw state magnitude is below
`(256 × 1048576 + 65)P < 2^59`. D, m and delta are below 2^60 in
magnitude. With C < 2^32 the sum of absolute Q30 products in a read is
below 2^122. Signed magnitude u128 suffices. The largest positive rate at 16
is 9541388518514688 in P units, so its scaled product with f fits i64
after division. No hidden state reset or decay floor is allowed.

### Indexer and MLA

Project and RMS the query and KV latents exactly as in 01. Project their
head matrices and split. Apply indexer projections and the specified
biased LayerNorm. For each complete pool, each channel separately, add
the decoded offset to the projected compression logit with sat, then use
the four softmax masses. A weighted activation mean is always
`sat(rn(sum e[i] value[i],s))`, **without** intermediate rounded
probabilities. This gives the pooled index key.

Compute `w[j]=gate(weights_proj(x)[j],inv[J0])`. Compare pool scores
using `sat(rn(sum_j w[j] max(0,dot_I0(query[j],pool_key)),A))`.
Select the best complete pools and append the tail by 01. Use the same
positions for all MLA heads. Within each head take dot_U0 for the original
keys, then the exact softmax masses and weighted activation mean of the
original values. Concatenate and apply o_proj. There are at most 262144
pool candidates and 2051 attended positions. Ties use lower pool ID.
A dot has fewer than 2^32 terms of magnitude ≤ 2^48 and its scaled numerator
is below 2^110. Sum fewer than 2^32 index head contributions after the
specified dot rounding and saturation, below 2^80 in absolute sum. A weighted-value sum uses at most 2051 terms of
magnitude 2^54. Use the wide arithmetic above. Caches may store latents
or expanded projections only if reads agree with this rounding order.

### Feed-forward, router and draft head

For each FF use gate_proj clipped above at 10A and up_proj clipped to
[−10A,10A]. Apply SiLU to the former, mul with the latter and project
down. Dense returns this output. Compute router scores in P units via
sigA, then for choice only add `16384 × correction_bias` in i64. Ignore
unallocated and disabled slots. Take the eight largest corrected values,
lower slot ID first. For the uncorrected selected sum s use
`w[i]=rn(5 P score[i],2s)` in i64 for positive s. The fp32 epsilon
rounds to zero here. If s=0 set all selected weights to 0. Return per
channel `sat(rn(sum_i w[i] FF[i],P)+shared)`. At zero each weight is
335544320. A sum of eight absolute terms is below 2^59.

For MTP use h[t] and the decoded embedding for t+1, replacing only the
embedding by zero at t=0 as in 01.
Use the separate enorm and hnorm RMS, concatenation, eh_proj, learned
input RMS, sparse attention and residual add, then post-attention RMS,
MoE and residual add, shared_head.norm RMS and the main vocabulary head.
Normalize at full H before gathering h per input, keep the two fusion
segments separate and zero-extend each output as in 01. Use full H for
residual adds and the draft head. The 01 shift and boundary rule applies. MTP evaluation is optional for
audits and acceleration only. It never substitutes draft probabilities
in the following interfaces.

## score(model_version, items) → per-item integer losses

Model_version resolves to an authenticated 02 manifest and bytes. For a
tentative intra-block state use the manifest after the indicated accepted
prefix, with the candidate applied only for the child call. Authenticate
the 05 draw from the trial View at s for regular edits and use P.model
for the first baseline. A fixes the registered delta and View context. A migration compares P.model and its candidate
on the predecessor base alone under 10. Bind each item to its draw and
both endpoint IDs. Never reuse stale cache state across a changed prefix.
Items is an ordered list of at most 65536 independent jobs per invocation.
Use the same order on output.
Total token IDs per invocation ≤ 4194304. An embedded loss job is
`Sequence{ids:list<u32>, first:u32}`, 2..T IDs each below V,
1 ≤ first < length. Return one u64 loss per Sequence, exactly the sum,
with no averaging or per-item floor.

At input t predict target y=ids[t+1]. Score exactly target indices
first..length−1. Process earlier context for state, never as targets.
Ignore the unneeded prediction beyond the end. Include every template,
role, thinking, stop and call token **inside** a scored suffix. No added
BOS, padding, hidden prompt or automatic end token. Do not mix state
between sequences. When the prefix length is one the first ID is still
context. For raw logits x on all V entries compute the softmax maximum
m, masses and s above and return

```
token_loss = ((m − x[y]) × 65536) + rn(Log(s),256)
```

This is integer log-sum-exp in nats at scale F. Use the logit difference
even when e[y]=0. No floor probability, log of a zero mass or sum of
rounded probabilities. The difference is at most 512 nats, Log(s) at
most 13 nats, and the sum of T losses is below 2^62. Validation rejects
an empty scored suffix. The uniform result is s=166301133701120,
loss=51326602525 per target.

For 05 graded items expose the same forward pass as
`choices(model_version, prefix, alternatives)`. A prefix is 1..T−1 IDs.
Alternatives is a list of 2..32 distinct single token IDs in problem order.
Restrict the final logits to those IDs **before** computing m, e and s.
Return the ordered u32 masses and u64 s. Also expose the original raw
logits to the harness for forced-choice ties. Never renormalize an already
rounded full-vocabulary softmax. This is a closed-choice task. Unrestricted
correct syntax and stopping are tested by generation. Charge every such
prefix. Apply the same job, ID and aggregate input bounds as score.
For choice batches count **prefix IDs only** toward 4194304. Bound
alternatives separately on every job. For example 65536 jobs of 64
prefix IDs each with 32 alternatives fit exactly. Adding one prefix
ID to one job exceeds the aggregate. Adding a 33rd alternative to just
one list fails even with a one-ID prefix.

## generate(model_version, prompt, limit, mode) → tokens

Prompt is an ordered list of 1..T−1 IDs below V. Limit is u32, 1..T−length.
Use embedded `Mode03 = 0 Greedy | 1 Seeded{seed:Hash}` (32 raw seed bytes). Each
turn starts at output position 0. No temperature adjustment (temperature 1),
penalty, top-p filtering, banned tokens or prompt rewriting. For each
position take the last prefix logits. Greedy picks the largest raw logit
with lowest ID on ties and goes directly to step 3. Seeded sampling starts at step 1.

1. Form the full vocabulary masses e and s. Take
   `h=H("sample", seed || u32(position))`, a fixed 36-byte embedded
   preimage with position little-endian. Position counts generated IDs
   in this invocation, excluding prompt and rejected speculative attempts.
2. Let r be the first eight bytes of h as little-endian u64. Set
   `b=floor(r s / 2^64)` using the full u128 product. This defines the
   64-bit sampling grid, including its rounding bias. Do not take a modulus
   or retry. Pick the smallest ID i with `sum_{j=0..i} e[j] > b`.
   The cumulative sum is u64. A zero mass cannot win.
3. Append the ID before checking stops. Return at the first 01 stop,
   otherwise at limit. Stop wins a tie with limit. Prompt stops never end
   a request. Continuing a partially verified response uses the original
   prompt boundary, seed and output index. A new tool turn starts a new
   invocation. Do not generate unseen future tokens to decide an earlier one.

Return `Generation{ids:list<u32>, reason:u8}`, count 1..limit, reason 0
for stop or 1 for length. Keep stops in signed and scored records even if
hidden from display. Section 14 binds the request and identifies the chosen
disputed position, including the exact earlier output. This function has
no tolerance parameter. A provider approximation or fraud threshold is
a separate 14 rule. Use 14's authenticated IDs, original position and
anchor profile for replay. A 05 guard turn begins after closed thinking
and consumes an observation stop once. A nonterminal continuation with
zero allowance fails without calling generate. Generation and Sequence
are embedded records with no implicit version.

### Generated answer jobs

For policy 1 paid outcomes use the same integer forward pass and
Mode03 tag 0 on the regenerated 05 input, with thinking open. Use the
entire vocabulary and lowest ID on a maximum tie. No masking, retries
or approximate judging. Feed the exact growing prefix, including all
previous generated IDs, the observation stop once and the exact
scripted response with the next thinking open. Start each invocation
at position zero with the remaining aggregate limit. Return through
the first stop or exhaustion even on a syntax failure. Apply the 05
parser at that boundary, never call at zero. Retain every generated
ID. The closed-thinking guard contract stays in force for kinds
17..24. Any acceleration must reproduce the same IDs and verdicts.

Return one 05 ScoreRow per outcome with value 0 or F and no
checks, plus the generated history for the commitment. Never put
the outcome through token loss. In 05 paired_test add each success
at weight 1/(16 M N[k]) to the same unrounded endpoint as L/1000
and B/2048, then round once. Include each new stratum's paired
variance and veto there. At zero scale omit the term entirely.
Use that one result for 06 settlement on the adjacent models.

## Determinism and test vectors

The integer kernels are functions of one immutable model, sequence and
position. Exact sums may be tiled or reordered within a reduction because
the absolute-sum bounds cover every partial sum. Do not move a rounding
point, merge two divisions, change a group boundary, change the logical
recurrence order or rely on unstable device top-k. All comparisons use raw
integers with a secondary ascending numeric key (token, slot, pool or
alternative token ID). CPU, CUDA and Metal must implement the full widths,
including explicit limbs for missing native operations. No architecture
specific reciprocal approximations, reduced-precision partials, data races
or batch-dependent padding. A fast path must reproduce the reference at
each requested intermediate. Run the same tests alone, batched, with cache
resume, streamed layers and non-multiple tile lengths.

The following NBE objects allow a test harness to exchange exact inputs,
selected intermediate raw integers and expected outputs. No training data
or model payload is in the record. Use only disposable test fixtures.
A referenced manifest and its chunks must be available to the verifier.

```
Probe {position:u32, layer:u32, path:string, coordinates:list<u32>,
       negative:u8, magnitude:u128}
Case  = 0 Sequence
      | 1 {prompt:list<u32>, limit:u32, mode:Mode03}
      | 2 {prefix:list<u32>, alternatives:list<u32>}
Answer = 0 {loss:u64} | 1 Generation | 2 {masses:list<u32>, sum:u64}
       | 3 {failure:u8}
Vector {format:u16=1, manifest:Hash, job:Case, probes:list<Probe>, answer:Answer}
```

ID `H("score-vector", NBE(Vector))`. Answer tags
0..2 match the job, 3 indicates failure (0 malformed input, 1 invalid
weight, 2 arithmetic or shape bound). A failing test has no probes. Invalid
NBE itself is a parser test outside Vector. Portable failure Vectors
must contain **one intentional defect** with one applicable class.
Reject all invalid jobs even with multiple defects, but no portable
diagnostic priority is defined for e.g. invalid weights plus bad IDs.

For parsing Case (including negative tests), allow 0..T IDs in
Sequence, prompt or prefix and 0..32 alternatives, still subject to
Vector bytes, enum shape, canonical framing and checked products before
allocation. Apply job semantics only after decoding. Larger counts go
in standalone rejection tests. For example `0200020000000001000000`
is Case 2 with an empty prefix and alternatives [0,1]. Encode no
probes and failure answer `0300`. Replacing the leading `0200` by
`020100000000` gives a valid job with prefix [0]. A count byte 21
hex for alternatives fails parsing even on a failure Vector. Success masses match the number
of alternatives. Probes are ordered by the test author, at most 4096,
coordinates at most four zero-based indices in logical axis order after
position and layer. Negative is 0 or 1, never 1 on zero. Layer N denotes
MTP, 4294967295 denotes model-wide. Paths are literal ASCII strings from
the table. Invalid probe addresses fail the test definition.

| Path | Coordinates and raw value |
|---|---|
| embedding, hidden, logit | channel, channel, token ID respectively, model-wide activation |
| attn.mix, ffn.mix | source, destination, final Cmix in P |
| kda.state | head, key, value, updated S in P |
| pool.score, pool.id | pool ID for score in A, or zero-based rank for selected ID |
| router.id, router.weight | zero-based choice rank, returns slot or weight in P |
| mass, sum, nll | model-wide token ID for full mass, empty for denominator or loss at prediction t |

Probe position is the zero-based **input** position t in the complete
sequence, including prompt and any earlier generated IDs. Probe only
evaluated positions. Hidden refers to the normalized h[t] in 01. For a
choice job, mass and sum probes use the full distribution before restriction.
Choice-job Answer contains the restricted masses. Use ASCII paths of up to
32 bytes and encode coordinates in the listed order.

Use the two genesis hashes from 02. On either genesis, any two valid IDs
with first=1 give the uniform loss above. Top slots are 0..7, the 513th
complete pool loses a tie against the first 512. The 2051-token prefix
admits all 2051 positions and at 2052 the last four are excluded on a
tie. A zero 32-byte seed at position 0 gives digest
`80648afb9a12ccb9d0b40215b2110add7e48abec79d84b6a8abec985b537e6a8`.
The first two uniform picks are 112407,119568. Greedy gives ID 0.

For 01's production witness the 32 equal-stream mixes preserve 65536.
The final divisor is ceilroot(65536²/512 + 42950) = 2904.
The hidden coordinate and sole nonzero logit for prefix [0] are
rn(65536²,2904) = 1478983. Nonmaximum masses vanish. The denominator
is P, loss for 0 is zero and every other target costs 96926629888.

For 01's nonzero tiny witness the three unit entries have s=M and code
127. The surviving stream coordinate is 65536. The RMS divisor is
ceilroot(268478406) = 16386. Hidden channel 0 is rn(65536²,16386)
= 262112. For the sole contributing output group d=16129, m=262112,
s=16777216, so S=70927432986656768. The single division is exact.
Logit 0 is 262112, all others zero. For prefix [0] under the post-write
02 fixture hash, each nonmaximum mass is 19675873, the denominator is
3048453276191 and Log(s)=8742480877636. Loss for target 0 is 34150315928,
for any other target 51328087960.

For a length-64 group of positive weight and activation maxima (16 and
256), d=1032256, S=4648867736950958718976, the rounded quotient is
17179869184 and the saturated activation is 16777216. To distinguish
rounding points use two arithmetic group triples each (d,m,s) =
(16129,1,4194305). S=135299890690 is just above half the divisor.
Return 1. Rounding each product first at 127² A would yield two 64s
and an incorrect final 0. With s=4194304 in both triples the exact
half rounds to 0. Reject a binary32 magnitude one ULP above
16 even when its quantized codes would tie. Test halfway divisions
`rn(−5,2)=−2` and `rn(−7,2)=−4`.

For a serialization check, use Case 0 with IDs [0,0], first=1, zero
probes and Answer 0 with the corresponding loss above. Each Vector is
58 bytes. Concatenate hex 0100, the 32-byte manifest digest, hex
`00020000000000000000010000000000`, then the u64 LE loss. The
`score-vector` IDs are

| State | ID |
|---|---|
| production genesis | `97d4362ac1e08377a00fe1caea3693d181ea09378dffbc60a0f61f74d8750183` |
| production after 02 fixture patch | `6842a24fc52e56dfe7d7279ccf30e4db4794c0ff7bf9f5640c2ead034540e965` |
| tiny genesis | `6a17302e401e42c04fff867c6e50baa0d233a8296f76a8561b6a7ae40ba2bcbe` |
| tiny after 02 fixture patch | `ddcc85e565adf3b2f11c0f7be1bcfa9641536239932d8ba71a9aa62f1064a87a` |

Before phase 1 exit add independently generated nonzero state, mask,
conv-tap, routing and long-sequence vectors, compare **all** selected
intermediates across backends and repeat after a 02 patch. Include a small
canonical change invisible at int8, every Grow initializer and its
scored writes, nonuniform streams, live high channels in narrow blocks,
disabled slots, bypass, packed segment boundaries, KDA channel growth
on a nonzero sequence, 2051/2052 ties, shifted MTP, rollback and
clean versus cached execution. Include comparison to fp32, FP8 and 4-bit
exports, and a decision boundary for 05. Never publish a timing result as
a substitute for bit equality.

A stand-alone KDA arithmetic vector has C=8, convolved q,k,v each equal
to the first unit basis vector at both steps, zero initial state,
g=−5P/2 and beta=P/2. Then the first normalized key and scaled query
are 1073725440 and 379619269. The only nonzero updated state cell [0,0]
is 536862720 then 558897580. The corresponding first o components before
RMS are 11585 and 12060. This tests that the state read uses the new S.

## cost(items, model_config) → work units

Cost is a deterministic admission charge, not elapsed time. One unit is
priced as one active multiply-accumulate for budgeting. All products and
sums are checked u128, integer and nonnegative. Use the exact config and
manifest length from 02. In this subsection letters for dimensions revert
to 01. Let Pstore be all allocated scalars. Pactive counts one input row,
full vocabulary head, main final gain and each main layer's common,
attention and feed-forward count as in 01, including **all allocated
router rows** and only 8 routed FFs plus shared. Count bypassed layers as
active and include every disabled row in router size. Exclude MTP from
Pactive. Use actual stored shapes even with implicit residual padding.

For an input position with visible length l=t+1, 1..T, set

```
p = floor(l/4)
s = 4 min(512,p) + (l mod 4)
W(l) = Pactive + 64 V + 65536 N + sum_main 194 (H−h)
       + sum_linear 4 B C²
       + sum_sparse [ p (J (I+2) + 16) + s A (U+W+16) ]
```

Sum over main layers only with each term evaluated locally. The
194 term prices full residual mixing and gains while h lags H. On tiny
it vanishes and each sum reduces to the v1 count times its uniform
term. Here W without an argument is the value width in 01. The terms price full
vocabulary reduction, per-layer normalization and mixing, recurrent state,
pool scoring and selected attention. The full index scan can grow quadratically
over a long prompt even though the attended set is bounded. An optimization
skipping irrelevant projections does not reduce the charge.

* Loss or graded prefix of length n costs `sum_{l=1..n} W(l)`, including
  unscored context, every replayed branch and a conservative final forward.
  Reset l per independent job. Include all branches even if an earlier answer
  fails. Cache hits or coincident prompts never reduce the budget.
* A generation item with total input allowance n (including simulated
  results) and output allowance g costs
  `sum_{l=1..n} W(l) + 64 sum_{l=n+1..n+g} W(l)`. Require 1 ≤ g ≤ T−n.
  Reserve the full maxima even on an early stop. For a stateful continuation
  use one growing cache. If the **specified** harness replays a prefix as
  a new job, charge it separately. The factor 64 prices serial decoding.
* `cost` sums those charges over the complete ordered exam including guards
  and adds once per evaluated model `16384 Pstore + 4096 manifest_bytes`
  for loading and hashing. Do not separately invoke cost for each list
  fragment to compute 06's total. The exam manifest prescribes the expansion
  of 05 items into these jobs, before observing any answers.

Do not replace a sum by a last-position estimate. W increases over the
graded range 1..256, so a packed 256-position job safely bounds a family's
shorter prefixes. W(2051)=219931488 but W(2052)=219919552 on initial
nacre as the tail disappears. Reserve full 05 per-kind guard allowances
even when an actual path is shorter.

### Single-item check

`score_item(model_version, draw, position) → ScoreRow` resolves one
authenticated 05 row. Resolve the original position, including any exam
opening and its receipt on that branch. Use the same comparison rules
and endpoints for production, private checks and disputes. Start fresh
and run the identical full-panel job for that family only. For loss use
the exact window and first index. For graded items evaluate every
scenario and branch and return all required checks. For a generation
guard use its original within-kind index, modes, turn seeds, replies,
stops and parser through the 05 terminal verdict.
Compare the exact integers before any utility conversion or averaging
across families. Preserve the same numerical invalidity and fallback rules.

For one dispute reserve `item_cost(before)+item_cost(after)` before either
call. Each term includes one load and manifest charge plus the loss prefix,
sum of actual graded prefixes or full per-kind generation reservation above.
Do both calls even on a first-side difference. Initial nacre per-side costs
are 9045013228800 (160), 9451967324160 (2048), at most 9065307383808
(graded), 9932709144576 (ordinary guard) and 11716364001280 (retrieval).
The largest pair on two such layouts costs 23432728002560 raw work.
Reprice different layouts separately. A local sample may share model loads.
It adds no consensus charge and never discounts the full block reservation.

### Generation replay and local work

Also reproduce every generated ID committed under 05. For a checker
the prefix of claimed history before each output can be supplied as
input. Starting from the original prompt, process the causal positions
in order, preserving KDA state, attention visibility and actual parser
boundaries. Check each next ID against greedy or seeded generation on
its preceding logits alone, including tie order, complete vocabulary,
stop, reply, reset of sample position and terminal outcome. The first
invented token therefore fails even if the same guard bit results.
A layer-wise pass can stream packed weights across all positions.
Producers must actually generate and pay full serial prices.

Let F(x) here denote the exact sum of W(1)..W(x), distinct from the
loss scale. Packed bytes B = Pstore + 4 per quantization group including
scalar groups, using actual logical row and segment boundaries. No
padding or activation bytes. For a sampled endpoint at default quotas
reserve in 06 check units

```
30 F(160) + 2 F(2048) + 16 F(256) + F(8256) + CheckLoad × B
```

Use the selected lengths' counts from 06 if quotas change. For each
generation sample reserve the maximum 8256 causal positions. For a
disputed row use its own maximum (320 or 8256 for generation), plus
one packed load per side. For service and bounty checks use the prescribed
causal sums plus one packed load per endpoint, including on revert.
Packed loads replace only the local load and hash charge. At CheckLoad=500
one comparison costs about 9.75, 186.4 and 1094.2 trillion check
units at start, 10B and 320B respectively. The largest item dispute
on two 320B endpoints costs about 651.2 trillion. Checked input access,
reconstruction, all statistics, hashing, delay and storage are additional.
A sample never reduces block charges.

**Policy 2.** For each actual layout let J=F above,
L=16384×Pstore+4096×manifest_bytes and K=CheckLoad×B. Price a derived
kind 26 execution at
`A=J(256)+64×(J(320)−J(256))+2×134217728`. The two allowances pay
for construction and checking. Add 8A to every stored panel price,
including the small and worst panels, with a single load. A single
dispute or behavior proof costs L+A per endpoint in production.
The local single-row check costs K+C where C=J(320)+2×134217728.
Reserve K+2C per side for the two mandatory rows on every backed
pair and add C to each sampled side above. Charge both sides without
discount for shared models, caches, early stops or failed comparisons.
Use [16 Work and private checks](16-safety.md#work-and-private-checks)
and 06 for full replay and additional permanent-test work.

### Policy 1 production, checks and disputes

Write J(x) for the exact sum of W(l) over l=1..x on the evaluated
layout. For each outcome of factor h use g=128h and n=512h for
class 0 or 8192h for class 1.
Here h is the job factor. Reserve fixed raw work per endpoint for
two separate operations. OutcomeBuild covers indexed draws, prompt
construction, exact targets, tests, state, tickets and replies.
OutcomeCheck covers all decoding, history checks, parsing, execution
and verdicts under 05, including the complete proof or exact
recomputation for the selected field. Each costs 134217728 times the factor,
in addition to model work. Charge each once per prescribed endpoint
even if the pair shares scratch. Keep the scorer bundle selectors.

```text
Extra(h) = (OutcomeBuild + OutcomeCheck) × h
A(n,h) = J(n) + 64 (J(n+g) − J(n)) + Extra(h)
Pᵣ     = P₀ + sum_b quota[b] A(n[b],f[b])
```

P₀ is the old worst panel including one load and manifest. Sum
the derived 05 bands b at their own input limits and factors.
At r=0 the sum is empty.
For actual block cost add the same increment to the actual small
draw charge. Use each endpoint's layout. Preflight full maxima even
on late failures or early stops. Use one growing cache per job and
charge an independently prescribed replay as another job. Individual
03 request caps do not bound the number of streamed exam jobs.

Before any generation bound the complete counts, ID and scratch
limits under 05 and all charges against 06. For regular work with
z>0 edits expand only the z+1 endpoint jobs per position. Verify a
shared history once and require byte equality. Do not generate any
job to compute its price. No regular work on an empty landing.

On a sample or dispute reconstruct the selected job. Compare every
ID to Greedy on the earlier causal prefix, every turn boundary,
simulated continuation, termination and ScoreRow on **both**
endpoints. A wrong ID fails even if the answer still passes.
For local forward checks reserve J(n+g)+Extra(h) per selected outcome
endpoint plus one packed load per endpoint shared across that
comparison's samples. As with statistics, the mandatory construction
and verdict checks on the complete panel are additional to the
local sample budget. They remain in the block price on **all**
rows. For settlement of a dispute regenerate only the named job.
Reserve and charge A plus the full production load and manifest
on each layout regardless of verdict. Finish both jobs even on a
first difference.
Missing input stays pending. Apply the existing numerical-invalidity
and backend failure rules.

| Launch h=1 | Model work | A with build and check | J(n+g) | Dispute pair including loads |
|---|---:|---:|---:|---:|
| Class 0 | 1854081110016 | 1854349545472 | 135626388480 | 21731268091904 |
| Retrieval | 3613047521280 | 3613315956736 | 1825557734400 | 25249200914432 |

At r=1 with all 32 enabled add 496 class 0 and 64 retrieval
jobs, 778240 input and 71680 output IDs per endpoint. The
increment is 1151009595785216 raw work, including 75161927680
each for construction and checking. At factor 126 the largest
launch dispute pair costs 1823336610578432. On two 320B layouts
it costs 120319951885410304. Local factor 1 retrieval replay with both
packed loads costs 4259279603712 check units. Neither price covers
acquisition or sibling reconstruction. Require cross-backend vectors
for tied maxima, unused IDs, first and last stops, bad UTF-8, missing
or repeated closes, exhausted continuations, failed preconditions,
protected writes, integer extremes, eager selection overflow, wrong
record pointers, duplicate keys, invalid proof steps, tied optima,
inexact rationals, every 05 field boundary and same-verdict history
changes.
Calibrate both reservations against worst construction, decoding,
tests and state work. Time serial production and causal checking separately under
Measurement gate and 15.

### Block cost

Sum raw work once per block in checked u128. Require the total to fit
06.ScoreBudget. On a switch check that same total against both the
predecessor and successor ceilings under 10.

For policy 0 and 1 use

```
regular = 0 if n=0 else sum_{i=0..n} cost(regular draw, M[i])
work = regular + 1073741824 × charged_positions_from_02
       + sum cost(each prescribed migration, bounty and dispute evaluation)
```

This display omits the policy 2 coverage and evidence jobs. For policies 2
and 3 use the sum in [06 Charges](06-consensus.md#charges) instead. Policy 3
runs 932 short and 68 long loss jobs and the eight kind 26 jobs per
endpoint, with no graded or stored generation jobs. Regular
work adds A(X) per uncovered permanent test on each accepted child X to
the common panels and regular positions. Total work also adds an
optional coverage page as one cold L plus A per executed test and its
replacement positions, each migration with its candidate tail, and for
each 59 comparison both historical jobs L+A on the before and after
layouts plus the live baseline job exactly when run. Reserve all three
59 jobs before either generation. Count simultaneous page and landing
work separately and each position charge once. Require regular work
within budget(x_S,P) and total work within ScoreBudget and the
applicable switch ceilings. A page-only block with n=0 still has
positive work.

Let n count accepted edits. Start at M[0]=P.model when n>0. Use each
accepted child as the next baseline on that same draw. With n=0 there
is no regular panel charge. At activation charge both migration sides
and attempted positions when scored, even on measured failure. Never
combine this pair with regular edits. In every case include loads and
manifest hashing once per evaluation. Charge every required 08 bounty
before/after panel. Charge each 14 dispute as a single causal prefix job
through the input predicting the disputed ID (no serial generation
multiplier). Include one single-item pair per adjudicated 08 score
dispute. Count reverted work.
Caches, early failures and coincident inputs do not discount prescribed
charges. Include 02 configuration, structural, source and migration
positions. Preflight before expensive work. No charge for scoring unused
reservations. Speculative checks outside a block require local limits.
Enforce transaction, byte, product, VM and delay limits independently.

At launch `W(l) = 210432096 + 4 (280p + 1088s)`, W(1)=210436448.
Load and manifest cost 9011284500480. The maximum panel is
131437182843904. With 4096 positions four passes cost 530146777886720
and five cost 661583960730624, leaving 58416039269376 against the single 720-trillion price unit
in the latter case. Five passes require at least four available slots. With 4095 positions and two migration evaluations the maximum
here is 267271338457088. All auxiliary jobs share the remaining budget.

After H alone grows to 768, Pactive increases by 39649792 and the
width difference adds 794624 per position. The maximum panel costs
156006672432128. With 1212 positions the parent and child cost
288745230366720 together. A 14 job at 32767 inputs on that child
costs 18964578127264. With that protected job the forward reserve
is 330978996733344. Five full passes at
the new layout exceed the launch budget. With all h at 768 and no
other growth S=824008064 and a panel costs 192232104852480.

Apply 06's forward capacity check at every growing prefix and proposed
profile. Two worst-panel passes plus one position and its bytes must fit.
Preserve 10's historical service allowance and check the separate
reserve on either activation outcome. Never bill reserved future work
as a performed job.
At the 02 intermediate example Pactive=669724240 and one panel
costs 431576870079744. Two panels exceed the initial budget even
before a changed position. At 10B Pactive=3946822654 and one panel
costs 2510962469018880. At 320B Pactive=16742337342 and one panel costs 15088062602465024.
At the three sizes the load alone costs 9011284500480, 164236235620352
and 5255972160524288. A fixed price would strand growth. Apply 06's
delivered allowance with the forward check and protected history.
Full audit and even one item can eventually require sharding. Split
work by item, layer, head or expert with exact global routing, ordered
state and reductions before rounding, or return no local verdict.

### Measurement gate

Phase 1 target on one [NVIDIA DGX Spark, GB10](https://www.nvidia.com/en-us/products/workstations/dgx-spark/)
with 128 GB unified memory is **1,000,000 scored targets in at most 120 s**.
Use 4000 independent sequences of length 251 with one context ID each,
a nonzero production launch model, full logits, routing and loss, no cross-sequence
prefix reuse. Report median and worst of five warm passes, require each
to meet target. Time from inputs ready through synchronized result check.
The warm charge is 211859367552000. Repeat separately at the 02 10B
shape. A packed launch copy uses 549913472 int8 codes and 14428448
four-byte scales, 607627264 bytes before padding and buffers. Stream
vocabulary tiles with exact global maximum and denominator. Report cold weight reads and initial quantization separately. Benchmark a
single T-length context separately with memory and indexing costs. Do not
extrapolate that latency from short sequences. Profile exact i128 group
products and the single output division, wide KDA decay/state products
in sequential time order, RMS and softmax mean divisions per component,
and cold requantization separately. Any alternative scale or state format
after a timing miss requires a new arithmetic contract and vectors.

At launch capacity time five cold, worst-admissible full block
replays on each of a 16 GB laptop with 8 GB consumer GPU, a 16 GB
Apple silicon machine and the GB10. Require each to fit 480 s. Separate manifest
checks, application, changed chunks, baseline and interacting prefixes,
behavior, guard generation, late failure and rollback. Include isolated
migration and maximal combined auxiliary work, unbonded scoring,
stage attempts, both delay proofs where applicable, sibling and current
RandomX checks including key changes, and concurrent search and edit
construction. Test staging recovery with missing and restored inputs. Measure producer scoring, private
samples, mandatory full checks and one-item proof checks separately.
Record machine, clocks, kernels, batching, bytes read, peak memory, tokens
by class, power, thermal limits, swap, SSD writes and output digests.
Report p50, p95 and p99 on longer runs and every cold result.

Treat the 06 backlog and recovery matrix as a separate pass/fail
gate, including maximum overlapping registration checks, cold recovery
of the oldest input, due events after contraction, both packages and
a proof arriving with the last descendant. Measure input validation,
signature and stamp checks, effective coefficient and changed-field
counts, ledger writes and scoring separately. Test distinct legal
maxima rather than combining incompatible jobs. In the 320B case even
one retrieval dispute plus one sample exceeds CheckBudget (12 §6).
Do not extrapolate a launch pass to that workload.

For higher delivered loads repeat the tests on scaled producers,
validating operators, proof relays and archives. Test the fixed 12 sampler
separately on both laptops, including its fallback at the check limit.
Never turn an elapsed-time miss or a laptop shortfall into a consensus
ceiling. Run the 06 launch tests. Measure delay generation and cold verification,
draw-block convergence, assembly, propagation, retries and mining through
b (b−s=13 intervals at defaults). Test proof relay and verification
before finality. Calibrate charges and 05 quotas before freezing.
Timings are engineering gates only.

## Backends and node scoring

The CPU reference implements this contract and is the only source of a
score. Every supported platform produces identical integers. Optional
device backends, CUDA on Linux and Metal on macOS, accelerate projections
with integer-only kernels equal to the CPU reference bit for bit,
including 128-bit sums as native integers or two u64 limbs. An input a
kernel cannot represent falls back to the CPU path. Exact group products,
the single rounding per output and backend parity apply to every group
and shape, including those created by growth.

Keep the workspace deny lint on unsafe code by default. Each device
scorer permits unsafe operations only within its one audited ffi module,
with a safety justification on every unsafe block. This boundary
governs the scorer backends only, not separate host exceptions.

Non-test builds exclude every test shader control, trace kernel and
probe pipeline, including their embedded source text. A residual test
control or an ambiguous conditional branch around a test section
(an alternative or else branch) fails the build. Production kernels
keep identical behavior, and a trace request in a non-test build finds
no pipeline.

A node reads `NACRE_SCORE_BACKEND` at open. `auto` (the default) and
`cpu` select the CPU on every platform. `metal` and `cuda` are explicit
choices. A missing or unusable device or an unknown name falls back to
the CPU and reports the reason. A checked device worker binds to the
immutable endpoint snapshot and compares a fixed benchmark sample to the
CPU before running jobs. It computes the CPU reference for every
projection, and only the reference enters a score. The worker compares
the device's full projection values and saturation counts with the
reference. On Metal it uses the device only when rows × columns × inputs
is at least 2^20, and computes the reference while the device call runs.
The reference runs exactly once, and a CPU failure is returned without
judging the device. CUDA checks every projection. A mismatch substitutes
the reference and latches CPU scoring for every scorer of that node,
including a job that names its own backend, until the node reopens. An
active policy 1 trial check scores row by row on the CPU only. A check
naming `metal` or `cuda` for it is refused as unsupported at enqueue and
again in the scorer.

A backend benchmark pins the selected release and scores one fixed public
two-token sequence. Model load and device setup are outside the timing.
An explicitly selected Metal benchmark sends every nonempty projection to
the device, below the threshold too, through the strict projector, so a
failed submission leaves throughput unmeasured. Use a device rate only
after its loss and saturation counts match the reference. The latest
result per backend is process-local and applies to its model and work
key. A missing measurement has its own metric. A measured zero keeps its
value.

Scoring splits nonempty, ordered row shards across the available CPUs.
One process scoring account admits worker stacks and workspace from
measured host headroom and shrinks prefill slabs before reducing the
worker count. Device residency has a separate measured allowance, and
unified memory counts against host headroom. A positive
`NACRE_SCORE_WORKERS` limits the worker grant. A busy answer from the
account (another reading in flight, or a reservation taken or released
during this reading) says nothing about supply. Measure the identical
request again every millisecond for up to one second per admission,
holding no reservation across a retry. One wait covers the worker and
row choices of an admission. Exhausted workers, a short host or a failed
reading return at once. An expired wait keeps the busy answer, and a
cancellation during the wait is reported as the cancellation. Local
status reports the backend, the admitted worker count and any fallback
reason. Zero workers means nothing was admitted yet. Light and sampler
nodes report no scoring.

Scoring may run outside the node's admission lock on an owned pin of the
checked head, with its order history, parent state, scoring environment
and catalog reader. Results enter node state only under the lock after a
recheck. Stage a checked block again from the start under the lock,
repeating every check including parent, exclusion, capacity, replay and
the saved plan. Its rows stand only if that pass reaches the identical
check (block, plan, panel root, models, auxiliary work and order rules).
Otherwise score the new check. A scoring failure is kept as the check's
result. Record a landing comparison under the lock that rechecks the head.
A moved head or a stop drops the scored template. A stop requested during
scoring takes effect when the scoring ends. Lock placement changes no
input, order, rule, threshold, sample, guard, score or staging result.

Private local completion pins the selected release, uses the node's
verified 01 tokenizer with the normal thinking boundary and generates on
the CPU reference with the requested Mode03.

## Parameters

Exact constants, tables and bounds above are fixed per scorer version.
Ranges for budgets are proposed upgrade ranges, never miner options.

| Parameter | Proposed | Allowed |
|---|---|---|
| A, M, P, L, F (arithmetic scales) | 2^16, 2^24, 2^30, 2^40, 2^32 | fixed |
| weight magnitude, code interval, activation magnitude | 16, [−127,127], 256 | fixed |
| group lengths | 64, 16, 4, 1 or shorter fixed row | fixed by geometry |
| RMS, other squared epsilon, mHC epsilon | 42950, 4295, 1074 | fixed |
| exp input interval, coefficient counts, inverse roots | [−32,16], 13+13, 8 (6 on tiny) | fixed, below interval returns zero |
| attention pools, selected pools, attended tokens, router winners | 262144, 512, 2051, 8 | maxima except winners fixed |
| input IDs per sequence, returned IDs | T, T−1 | 1..maximum subject to job rules |
| score or choice jobs, total input IDs | 65536, 4194304 | 1..each maximum |
| Case parser IDs per sequence, prompt or prefix, alternatives | T, 32 | 0..each maximum before job checks |
| alternatives, returned masses | 32 | 2..32 |
| seed bytes, position bytes | 32, 4 | fixed |
| vector probes, path bytes, coordinates, Vector bytes | 4096, 32, 4, 8388608 | 0..each maximum subject to grammar |
| cost coefficients (vocab, layer, state, pool/head extras, decode, load, hash) | 64, 65536, 4, 16/16, 64, 16384, 4096 | fixed |
| residual gap coefficient | 194 | fixed in cost 2 |
| arithmetic_version, cost_version | 2, 2 production, 1, 1 tiny | fixed per profile |
| dot accumulator, final divisor | i128, 270599716864 | fixed |
| raw work per charged position | 1073741824 | fixed |
| per-block raw work ceiling | 06.ScoreBudget | 06 |
| warm targets, warm seconds, cold replay seconds, repetitions | 1000000, 120, 480, 5 | fixed engineering gate |

## Open

* Measure the integer kernels on GB10 before freezing the proposed charges.
  In particular profile group rescaling, vocabulary polynomials, wide state
  products and serial guards. If necessary reduce the draw through 10.
* Measure clipping, zero masses, small changes invisible to quantization
  and agreement with serving precision before choosing final ranges.
  The drift proof concerns arithmetic inside KDA alone.
