# 01 Model

Status: draft v3

The tensor table, shapes, order, structural flags and tokenizer identity
are consensus data. Section 03 specifies the only consensus forward pass. The fp32
equations here define the workbench and the semantics an exporter must preserve.

## Reference and scope

The [Z.ai GLM-5.3-Flash config at 46a050b](https://huggingface.co/zai-org/GLM-5.3-Flash/blob/46a050bec13002ad29ee795c16e61cf4fa3c4a9c/config.json)
declares **Glm5NextForConditionalGeneration** with a vision tower. We take its
`glm5_next_text` decoder only. The reference for the main path is
[Transformers v5.17.0, modeling_glm5_next.py](https://github.com/huggingface/transformers/blob/v5.17.0/src/transformers/models/glm5_next/modeling_glm5_next.py)
(classes Glm5NextTextModel through the decoder components, eager attention,
recurrent KDA). That loader ignores layer 45. For the text-only class
`Glm5NextForCausalLM` and the extra prediction layer use vLLM v0.35.0
[model](https://github.com/vllm-project/vllm/blob/v0.35.0/vllm/models/glm5next/common/model.py)
and [MTP](https://github.com/vllm-project/vllm/blob/v0.35.0/vllm/models/glm5next/common/mtp.py).
Both codebases use Apache-2.0. Preserve applicable notices on redistribution.

The release has 45 main blocks, 34 KDA, 11 indexed MLA and KV rank 512.
The production profile starts smaller. It keeps four streams, context,
vocabulary and routing. Three details matter for interoperability.

* The first **three** feed-forwards are dense, including no router.
* The indexer selects 512 complete pools of four plus the visible incomplete
  tail. This can admit **2,051** positions. NoPE removes rotary features.
  Learned within-pool compression offsets remain.
* The main stream head is a mean. MTP uses ordinary residuals and its own
  sparse layer. It does not duplicate the main vocabulary matrices.

Use the graph below including the Nacre width and normalization rules. The public FP8 checkpoint, fused kernels,
training initializers, padding conventions and implementation-dependent ties
do not define Nacre weights or arithmetic.

## Configurations

All indices start at zero. Sizes and counts below are exact. Use checked u128
for shape products and totals, including bytes, then check destination limits
in 02 before allocation. Overflow or mismatch invalidates the configuration.
`nacre-tiny` is a disposable test profile, never a mainnet model.

| Symbol and meaning | release text | nacre | nacre-tiny |
|---|---:|---:|---:|
| V vocabulary rows (input and output) | 154880 | 154880 | 154880 |
| T maximum tokens including prompt | 1048576 | 1048576 | 1048576 |
| H residual width per stream | 4096 | 512 | 16 |
| N main layers | 45 | 16 | 4 |
| Z initial dense layers | 3 | 3 | 1 |
| D dense intermediate | 12288 | 1536 | 48 |
| F intermediate per routed or shared expert | 2048 | 512 | 16 |
| E allocated routed slots per MoE at start | 288 | 32 | 12 |
| B KDA heads, C channels per head | 64,128 | 8,64 | 2,8 |
| R = B C | 8192 | 512 | 16 |
| A MLA query heads = KV heads | 64 | 4 | 2 |
| U query and key channels, W value channels | 256,256 | 128,128 | 8,8 |
| Q query rank, K KV rank | 1536,512 | 256,128 | 8,8 |
| J index heads, I channels per head | 32,128 | 4,64 | 2,8 |

For both Nacre profiles, layer `l % 4 == 3` is sparse, all others linear.
Initial main sparse indices are 3,7,11,15 or just 3 on tiny.
All main layers from Z on use MoE. One additional sparse MoE layer is MTP.
Initial allocated and enabled identifiers in each MoE are 0 through E−1,
in the first address page of 288. The separate shared expert has no slot ID.

H is shared by the runtime streams, embedding, final main norm and head.
Each block including MTP has a stored width h, initially H, and its own
attention sizes, intermediate and slots as applicable. Derive R locally.
Tiny always has h=H. Here h[t] denotes a hidden vector, distinct from h.

## Tensor table and order

Names are ASCII. A dot joins prefix and suffix. Braces expand alternatives
left to right, each a separate tensor with the indicated count **each**.
Substitute ordinary unsigned decimal without leading zeroes for l and e.
Rows with `P` use the feed-forward prefix defined below. Ranges of layers and
slots in the table are **sequences in numeric order**. All entries, including
buffers such as correction biases, count once. Only allocated entries have addresses.

Logical order is last axis fastest for tensors and replacement arrays.
02 alone defines Region on allocated physical owners, using rank 1..3 and
stable routed IDs even when packed rows move. Only profile 0's two [V,H]
vocabulary matrices use 02's 256×256 storage tiles. A tile row holds four
whole logical 64-column groups. Restore all H/256 row segments in global
column order for lookup, projection and export. Never transpose. In 02's
release mapping the bare head is `lm_head.weight`, MTP initially uses
`model.language_model.layers.16.` on nacre, and the three convolution
tensors are separate on disk.

1. Emit `embed_tokens.weight` [V,H], VH.
2. For each main prefix `layers.l`, emit the common table, the applicable
   attention table under `self_attn`, then its feed-forward.
3. Emit `norm.weight` [H], H, then `lm_head.weight` [V,H], VH. They are the
   main final RMS gain and the untied linear vocabulary head.
4. Under literal prefix `mtp` emit `enorm.weight`, `hnorm.weight` [h], h
   each, then `eh_proj.weight` [h,2h], 2h². Emit only the two norm rows of
   the common table, the sparse table under `self_attn`, the MoE feed-forward,
   then `shared_head.norm.weight` [h], h.

| Common suffix | Shape | Count | Growable axes |
|---|---|---:|---|
| input_layernorm.weight | [h] | h | h |
| post_attention_layernorm.weight | [h] | h | h |
| hc_attn_fn | [24,4h] | 96h | h |
| hc_attn_base | [24] | 24 | — |
| hc_attn_scale | [3] | 3 | — |
| hc_ffn_fn | [24,4h] | 96h | h |
| hc_ffn_base | [24] | 24 | — |
| hc_ffn_scale | [3] | 3 | — |

| Linear attention suffix | Shape | Count | Growable axes |
|---|---|---:|---|
| {q,k,v}_proj.weight | [R,h] | Rh | h, B, C |
| {q,k,v}_conv1d.weight | [R,1,4] | 4R | B, C |
| f_a_proj.weight | [C,h] | Ch | h, C |
| f_b_proj.weight | [R,C] | RC | B, C |
| dt_bias | [R] | R | B, C |
| A_log | [B] | B | B |
| b_proj.weight | [B,h] | Bh | h, B |
| g_a_proj.weight | [C,h] | Ch | h, C |
| g_b_proj.weight | [R,C] | RC | B, C |
| o_norm.weight | [C] | C | C |
| o_proj.weight | [h,R] | hR | h, B, C |

| Sparse attention suffix | Shape | Count | Growable axes |
|---|---|---:|---|
| q_a_proj.weight | [Q,h] | Qh | h, Q |
| q_a_layernorm.weight | [Q] | Q | Q |
| q_b_proj.weight | [AU,Q] | AUQ | A, U, Q |
| kv_a_proj_with_mqa.weight | [K,h] | Kh | h, K |
| kv_a_layernorm.weight | [K] | K | K |
| kv_b_proj.weight | [A(U+W),K] | A(U+W)K | A, U, W, K |
| o_proj.weight | [h,AW] | hAW | h, A, W |
| indexer.wq_b.weight | [JI,Q] | JIQ | Q, J, I |
| indexer.wk.weight | [I,h] | Ih | h, I |
| indexer.k_norm.weight | [I] | I | I |
| indexer.k_norm.bias | [I] | I | I |
| indexer.weights_proj.weight | [J,h] | Jh | h, J |
| indexer.index_kpool_compress_ape | [4,I] | 4I | I |
| indexer.index_kpool_compress_gate | [I,h] | Ih | h, I |

A dense block emits just the last three rows with P = `mlp`, L = D.
An MoE emits the first two rows once (row r corresponds to the r-th allocated
slot), then the last three with P = `mlp.shared_experts` and again for each
allocated e with P = `mlp.experts.e`, L = F throughout that block.

| Feed-forward suffix | Shape | Count | Growable axes |
|---|---|---:|---|
| mlp.gate.weight | [E,h] | Eh | h, slot |
| mlp.gate.e_score_correction_bias | [E] | E | slot |
| P.gate_proj.weight | [L,h] | Lh | h, intermediate |
| P.up_proj.weight | [L,h] | Lh | h, intermediate |
| P.down_proj.weight | [h,L] | hL | h, intermediate |

Grow global H and the h axes of the MTP extras as described below.
Depth, slots and intermediate size have separate 04 operations.

### Parameter arithmetic

For each block use its local sizes.

```text
c      = 194h + 54
linear = 4Rh + 12R + 2C(h+R) + R + B + Bh + C
sparse = Qh + Q + AUQ + Kh + K + A(U+W)K + hAW + JIQ + 2Ih + 6I + Jh
expert = 3hF
dense  = 3hD
moe    = E(h+1) + (E+1)expert
MTP    = sparse + moe + 5h + 2h²
```

| Component | nacre | nacre-tiny |
|---|---:|---:|
| one embedding or output matrix | 79298560 | 2478080 |
| c per main block | 99382 | 3158 |
| linear | 1190472 | 1786 |
| sparse | 854784 | 1376 |
| dense | 2359296 | 2304 |
| expert | 786432 | 768 |
| moe | 25968672 | 10188 |
| main blocks + final norm | 363966048 | 52250 |
| MTP | 27350304 | 12156 |
| total | **549913472** | **5020566** |
| active, one input row and full output, no drafting | **197898336** | **2521130** |

Sum c, attention and feed-forward over main blocks and add H for
the final norm. At launch this is
`16c + 12 linear + 4 sparse + 3 dense + 13 moe + H`.
For total size add 2VH and MTP. For active size add H + VH to the main
subtotal and subtract (E−8)expert per main MoE, retaining full routers
and bypassed layers. The two vocabulary owners take 158597120 cells
at launch. Even one sequence at T can require 2 GiB for four layers of
i32 KV latents alone. See 03 for verification cost.

## Workbench forward

Use one unpadded sequence at a time, resetting all state. Position t sees 0..t.
No dropout, image input, positional rotation, learned absolute token position,
capacity drop, attention bias or linear bias except as shown. A suffix such as
q_a denotes its projection. Matrices multiply columns, head channels are
contiguous in increasing head order. A product between vectors is elementwise
unless a dot or matrix multiplication is specified.

For reproducible fp32 probes use binary32 throughout, constants and each
primitive rounded to nearest even, gradual underflow, no FMA. Reduce from +0
in index order, row-major when flattened. Use correctly rounded sqrt, reciprocal
sqrt (one rounding), exp and sigmoid, SiLU(x) = x sigmoid(x). Softmax subtracts
the row maximum, exponentiates and divides by the sum. Fail the probe on a
nonfinite intermediate. Tie-break decreasing scores by lower numeric ID, then
reduce selected positions or experts in increasing ID order. Batched and fused
workbenches may differ in rounding and must label approximate results.

Write `r(x) = x rsqrt(sum(x²)/d + 10^-5)`, `RMS_w(x) = w r(x)`.
A gain multiplies directly. Sum over **all current components** in order.
Use the following fixed production divisors and scale indices even
after growth. Tiny uses actual vector lengths and its own C,U,I,J.
A scale index n means multiplication by the rounded rsqrt(n).

| Operation | Production d or index |
|---|---:|
| residual RMS including final, both MTP inputs and draft output | 512 |
| unweighted flattened mHC RMS | 2048 |
| KDA o_norm, query-rank RMS, KV-rank RMS respectively | 64, 256, 128 |
| extra KDA q scale, MLA dot, index dot, index weight respectively | 64, 128, 64, 4 |

Use `unit(x) = x / sqrt(sum(x²) + 10^-6)` over all C without a mean.
For the index key LayerNorm partition channels consecutively into groups
of 64 (one group of 8 on tiny). In each group subtract its mean and use
the population mean squared deviation, epsilon 10^-6, then gain then bias.
Both means divide by group length. Never center across groups.

### Embedding, mHC and head

Read the token row, replicate it into four streams X[4,H]. At each layer apply
the following transform twice, first with the attn weights, input_layernorm
and attention function, then to that result with the ffn weights,
post_attention_layernorm and feed-forward function.

1. Normalize the full stream-major flattening of 4H entries by r.
   Gather the first h coordinates of **each** stream, in order, and
   project with fn. Split into sizes 4,4,16. Multiply each part
   by the corresponding scalar in scale, then add its slice of base. Call
   these p, q and M[4,4], with M indexed [source,destination].
2. With e = 10^-6, let pre = sigmoid(p)+e and post = 2 sigmoid(q).
   Set Cmix = row_softmax(M)+e. Divide each column by its sum plus e.
   Then repeat **19** times a row division and a column division, each with
   fresh sums plus e. This is the 20-step Sinkhorn operation. Do not remove
   the epsilons or stop on convergence.
3. Form the pre-mixture over all H channels. Compute
   `x = RMS_w(sum_i pre[i] X[i])`, treating gains beyond h as zero.
   Feed its first h entries to the module. Pad the h outputs with zeros
   on the right to obtain y of length H.
   Return `X'[j] = post[j] y + sum_i Cmix[i,j] X[i]`. All four outputs
   read the same old X. Mix all H residual channels even when h < H.

After N layers take `h[t] = RMS_norm(mean_streams(X))` and return
`lm_head h[t]` for token t+1. No logit scaling or masking of vocabulary rows.

### Kimi Delta Attention (KDA)

For each of q, k and v independently project x to R channels. For channel i
and projected sequence z apply
`SiLU(sum_{a=0..3} conv[i,0,a] z[t-3+a,i])`, zero for missing z.
Split each result into B heads. Within head b take q = unit(q) rsqrt(C0)
(C0 is the profile initial C), k = unit(k) and
the convolved v unchanged. Gates use the pre-convolution module input x.

```
f = f_b(f_a(x)) + dt_bias
g[b,i] = -5 sigmoid(exp(A_log[b]) f[b,i])
beta[b] = sigmoid(b_proj(x)[b])
gate = g_b(g_a(x))
```

Per layer and head, S[C,C] starts at zero with key rows and value columns.
At each step form all of D0 before reading memory, then update and read
the new state.

```
D0[i,j] = exp(g[b,i]) S[i,j]
m[j]    = sum_i k[i] D0[i,j]
delta   = (v - m) beta[b]
S[i,j]  = D0[i,j] + k[i] delta[j]
o[j]    = sum_i q[i] S[i,j]
out[b]  = RMS_o_norm(o) sigmoid(gate[b])
```

The RMS gain is shared across heads. Concatenate out and apply o_proj.
This is the recurrent definition even during prefill. Chunked algorithms
must respect causality and sequence boundaries.

### Sparse attention, indexer and MLA

At each such layer, including the MTP layer, compute the following fresh.
All indexing uses local sequence positions including any unscored prefix.
J0, I0 and U0 are the profile initial J, I and U. Sum all current terms.

* `a = RMS_q_a_layernorm(q_a(x))`, `z = RMS_kv_a_layernorm(kv_a_proj_with_mqa(x))`.
  Main queries are q_b(a) shaped [A,U]. Expand kv_b(z) to [A,U+W],
  splitting **inside** each head into key and value. The rotary width is zero.
* Index queries are wq_b(a) shaped [J,I]. The one index key per token is
  `k = LayerNorm_k_norm(wk(x))`. Compute `g = index_kpool_compress_gate x`.
  For each fully visible group p of four positions 4p..4p+3 and each channel i,
  take a four-way softmax over offsets b of
  `g[4p+b,i] + index_kpool_compress_ape[b,i]`. The pooled key component
  u[p,i] is the weighted sum of k[4p+b,i] with these probabilities.
* Let `w = weights_proj(x) rsqrt(J0)`. Rank pools by
  `sum_j w[j] max(0, dot(index_query[j],u[p]) rsqrt(I0))`.
  Keep the best min(512,floor((t+1)/4)) pools, breaking ties by lower p.
  Take their union of original positions plus **all** remaining tail positions
  from `4 floor((t+1)/4)` through t. No partial pool competes. The set is
  nonempty, shared across A heads, and has no duplicates.
* Each head takes softmax of `dot(query,key[s]) rsqrt(U0)` on just that set
  and sums the corresponding values with those weights. Concatenate heads and
  apply o_proj. DSA names this sparse selection and attention kernel, with
  MLA providing the projections. Compression for ranking never replaces
  the attended values.

### Feed-forward and routing

For each dense, shared or routed network use
`FF(x) = down(SiLU(min(gate_proj(x),10)) clamp(up(x),−10,10))`.
The gate clamp has only an upper bound. Dense returns FF directly.

In an MoE take sigmoid of the bias-free router dot products. There is one
group and it is always retained. Restrict to enabled rows and take the
eight highest `sigmoid_score + e_score_correction_bias`, lower slot first.
For the selected rows compute weights from **uncorrected** scores,
`w[e] = (score[e] / (sum_selected score + 10^-20)) × 2.5`.
Return the sum of weighted routed FF outputs plus the unweighted shared FF.
Never update the correction bias as a side effect of evaluation.

### Multi-token prediction

The single next-N layer has its own cache and shares the input embedding and
lm_head. Pair the main normalized h[t] with token t+1, keeping **position t**
in the MTP cache. This is vLLM's [shifted input convention](https://github.com/vllm-project/vllm/blob/v0.33.0/vllm/v1/spec_decode/llm_base_proposer.py#L759-L776).
Take e = the embedding of token t+1 except at t=0 where e is the zero vector,
as in the [MTP input fusion](https://github.com/vllm-project/vllm/blob/v0.33.0/vllm/models/glm5next/nvidia/ops/fused_eh_norm.py#L30-L46).
Keep that first row including h[0]. Pool indices start at 0. For a teacher-forced
sequence evaluate real pairs in order. Never shift across sequence boundaries.

```
x  = eh_proj(concat(RMS_enorm(e), RMS_hnorm(h[t])))
x1 = x + sparse(RMS_input_layernorm(x))
x2 = x1 + MoE(RMS_post_attention_layernorm(x1))
d  = RMS_shared_head.norm(x2)
draft_logits_for_t_plus_2 = lm_head d
```

For MTP normalize each H-vector at full width with implicit zero
gains beyond h. Gather the first h entries of each input separately
before concatenating. Zero-extend fusion and module outputs to H,
keeping H-wide residuals. The H-wide normalized draft uses the shared
untied head. Use one draft step. Reuse across speculative iterations is vacuous.
Export the head with the full model. It contributes no paid loss and cannot
choose any main token. A serving accelerator must recheck picks against the
main path, including the same sampler position, and roll back rejected cache
entries. Check draft acceptance in checkpoint audits (05). The block guard
is exact equality to drafting disabled if acceleration is used.

## Growable axes and preservation

Growth has no height schedule. Every intermediate layout is a complete
model. Preserve every old binary32 word including minus zero at its
mapped coordinates. Initialize each new stored word, including biases,
buffers and gains, to positive zero. Absent parameters outside h have no
storage, Region or size. A change to decoder class, vocabulary, context
or other fixed architecture semantics requires prior 10 support. Within
this architecture apply 04's ordered list of structural changes first.
A batch may combine any number of steps on all axes. Preserve the function
through the entire neutral prefix by composition of the following maps.
No flag changes automatically. The same payload supplies a bit-changing
write for a neutral expansion. Score the final edit including any explicit
activations. 06 meters the delivered transformation once per edit.

1. Allocate any specified unallocated u32 routed ID in one MoE. Insert
   its +0 matrices, gate row and bias in numeric ID order. It starts disabled. Address space
   extends in pages of 288 beyond ID 287. Do not materialize holes. An
   allocated disabled slot counts in size. At least eight enabled rows must
   remain. Enabling is an explicit scored operation, legal later in the same edit. Zero weights
   alone could displace a routed winner.
2. Choose D in one dense layer or F for **all** networks of one MoE
   (including shared and disabled). Increase it by a positive multiple
   of 16, appending +0 rows to gate and up and +0 columns to down. Old hidden coordinates and all normalization
   divisors stay fixed. New terms add zero. The fixed 03 down_proj groups
   of 16 stay aligned and unchanged. H is invariant.
3. Append exactly one complete main layer at index N per AddLayer.
   Use sparse attention iff N mod 4 = 3, otherwise linear, and MoE with
   h=current H, profile-initial attention dimensions, initial F and
   all initial slots enabled. Never insert or rename main
   layers. Set all weights to +0 and bypass=1. Bypass returns all four
   input streams identically, without updating state. Ordinary zero mHC
   would average unequal streams. Clearing bypass is an explicit scored operation, legal later in the same edit. MTP keeps its logical name when its export index moves.
4. Grow one axis in this table to an absolute size within its inclusive
   range. Require a positive multiple of stride. A multi-band H or h
   append is the composition of single bands. The table applies only to Manifest 2. Use the
   current H as the upper bound for h. Derive only dependent sizes.

Use M = 4294967295, the largest u32. Every physical shape dimension
including packed 4h, 2h, BC, A(U+W), AW and JI must fit M. Compute the
runtime 4H in u64. Check derived products, storage, work and all 02, 04,
06 envelopes separately. No independent layer, width or expert quota
by hardware class. Old narrower deployments retain their own rules.

| Axis code | Scope | Initial | Stride | Maximum |
|---|---|---:|---:|---:|
| 0 H | global | 512 | 256 | M |
| 1 h | one main or MTP block | 512 | 256 | H |
| 2 B | linear main | 8 | 1 | M |
| 3 C | linear main | 64 | 64 | M |
| 4 A | sparse main or MTP | 4 | 1 | M |
| 5 U, 6 W | sparse main or MTP | 128 each | 64 | M |
| 7 Q, 8 K | sparse main or MTP | 256, 128 | 64 | M |
| 9 J | sparse main or MTP | 4 | 1 | M |
| 10 I | sparse main or MTP | 64 | 64 | M |

Enable changes only a disabled allocated slot to enabled. ClearBypass
changes only a bypassed main layer to active. Release deletes one allocated
routed expert and its packed router row and bias, compacting in ID order
without changing surviving IDs. Leave at least eight enabled. Each of these
three operations can affect predictions and belongs to the scored portion of the edit. Slot operations and
MoE widening also apply to MTP under its stable name. MTP has no bypass.

### Grow coordinate map

Keep every independent coordinate. For a packed index unpack the old
tuple, keep its segment, head and channel, then flatten under the new
extents in the same order. Keep logical owners, masks and bypass bits.

* H appends columns to both vocabulary tables and entries to final norm.
  No BlockCfg changes. New runtime channels start at zero.
* h grows all indicated local axes. Map each mHC fn as [24,4,h] and
  eh_proj as [h,2,h]. Keep each stream or half separate. Extend local
  learned norms, all H-facing projection inputs, router and gate/up
  columns and output and down rows, including shared and disabled experts.
  Include both MTP input gains and its shared-head gain. Keep all old
  mixing coefficients and mix already live high channels at full H.
* B or C maps every R as [B,C], including q/k/v, each tap row, dt_bias,
  f_b and g_b rows and o_proj columns. B grows A_log and b_proj rows.
  C also grows both f_a and g_a outputs, both f_b and g_b inputs and
  the common o_norm gain. In the corresponding run from empty state
  each old head retains its convolution history and upper-left S square,
  padded by zeros. New heads have zero history and state.
* A, U or W maps q_b rows by [A,U], kv_b rows by head then key or
  value then channel, and o_proj columns by [A,W]. When U grows move
  every value offset U+v to U′+v within its head. New heads share the
  selected positions and have zero values and output columns.
* Q or K appends latent projection rows and matching gains. Q extends
  inputs of q_b and indexer.wq_b. K extends kv_b inputs.
* J or I maps indexer.wq_b rows by [J,I]. J appends weights_proj rows.
  I extends wk and compression-gate rows, k_norm gain and bias and
  the channels of all four compression offset rows. Appended LayerNorm
  groups operate independently. Preserve pool order, ties and tail.
* Apply the same sparse and feed-forward maps to MTP. Its shift, initial
  zero e, independent cache and stop checks stay fixed.

### Preservation check

In 03 the old quantizer groups remain intact and new groups add zero.
Unchanged reductions keep order, divisor, rounding and clipping points.
For h growth even exposed nonzero inputs have only zero new coefficients
or zero gains. A zero new KDA channel may have a nonzero sigmoid but
its key row is zero and its value, memory read and delta in a new column
are zero. Thus updates preserve the old state and leave extensions zero.
New index channels pool to zero and new index heads contribute zero.
All prior dots, ties, routes and selected positions survive. This gives
the same residual after each sublayer and the corresponding caches at
the next position by induction from empty state, also on the shifted
draft sequence. Recompute caches on a model change.

Neither mask nor bypass is learned. No floating sentinel encodes either one.
A preserving change leaves every logit, main and draft, identical for every
sequence (treat signed zeros as equal in workbench outputs). It has no
measurement gain by itself. Size accounting and prune eligibility belong
to 04. Test on nonuniform streams, ties and partially filled groups, including
an export round trip.

## Tokenizer, chat and tool calls

Nacre reuses the GLM-5.3 tokenizer, vocabulary 154880, with its chat
template and tool-call tokens.

Pin the **Flash** artifacts from
[Z.ai at eb9eb208eb0d988989d07a6a12d0fdeb5f52574a](https://huggingface.co/zai-org/GLM-5.3-Flash/tree/eb9eb208eb0d988989d07a6a12d0fdeb5f52574a).
The repository [MIT grant](https://huggingface.co/zai-org/GLM-5.3-Flash/blob/main/LICENSE)
covers the distributed files. Retain the 2026 Z.AI Co., Ltd copyright and
complete permission notice with copies. No separate tokenizer license is
indicated. Keep upstream notices separate from the Apache-2.0 Nacre sources.

| File in pin order | Bytes | Upstream SHA-256, hex |
|---|---:|---|
| tokenizer.json | 20217442 | `19e773648cb4e65de8660ea6365e10acca112d42a854923df93db4a6f333a82d` |
| tokenizer_config.json | 761 | `98b1271574f41abf89427ae2dda030d94dc9478f0edc5a8bd240db213c6fd5fc` |
| chat_template.jinja | 10950 | `0c4099f3382d6c92700dfb99725025360966fd73032f0ecf32377c0d9e6309c5` |

These are published [byte checksums](https://huggingface.co/nibor1896/GLM-5.3-Flash-MUL1K3)
with [independent parser notes and token IDs](https://github.com/nibor1896/crow-nest/issues/160)
and a [tokenizer mirror](https://ollama.com/dhiltgen/glm-5.3-flash%3A320b-a18b-nvfp4/blobs/19e773648cb4).
An independent checkout at the pinned tokenizer revision confirmed the
byte counts, checksums, special IDs and repository license metadata.
Preserve checksums and notices in distribution checks.
The 154820 base and 36 added entries end at ID 154855. Never infer a
decoding for the remaining 24 rows.

For both 02 profiles the 10 RuleSet.tokenizer is
`H("tokenizer", NBE(v:u16, profile:u8, files:[(length:u64,sha256:Hash);3]))`.
Use v=1, **tokenizer** profile 0 (pins and rendering below), table order,
raw SHA-256 digests, no array count. The 123-byte preimage gives
`f3f6ed0c91b5c129ec31d3541d758f19cd694a0e473a8eeff9c3ec1aed82c1dd`.

The SHA-256 pins identify external artifacts, never replace H in consensus. Verify raw
bytes before use, no newline conversion or JSON reserialization. A mismatch
is a missing required dependency. Recover identical bytes by hash from peers.
A node may instead install all three files from a local source together with
its other initial inputs. Authenticate them against these pins before use and
retain the upstream license with them.
No automatic fallback to a newer template, reduced vocabulary or alternate BPE.
A license or compatibility failure requires a new profile and refreshed pool.

Use the standalone template with Transformers 5.16.1 apply_chat_template
semantics (CPython 3.13.3, Jinja2 3.1.6, tokenizers 0.23.1). Text only,
UTF-8, strict input, no added normalization. Preserve message order, order
object keys by UTF-8 bytes recursively before rendering, supply tool calls in
order and arguments as typed objects. Use reasoning_effort=max,
clear_thinking=false, no clock, no continuation flag. Use add_generation_prompt
only when requesting a new assistant turn. Encode the entire rendered string
via the pinned tokenizer with add_special_tokens=false, no truncation, no
padding. Plain documents use this same encoder directly. Reject any template
error. At 05 ExamOpen check the plain document once against its supplied
token IDs with the pinned encoder. Scoring uses the committed IDs directly,
never a local Jinja installation.
Retain all V rows in sampling and loss, including unused rows. IDs without a
decoded entry stay in the token record and fail any text or syntax check.
Decode complete spans without cleanup or skipping special tokens. Require
strict UTF-8 for syntax. Preserve raw IDs for generation stops and delimiters.

The prefix is `[gMASK]<sop>` = 154822,154824. System, user, assistant and
observation role markers are 154826..154829 in order. A generation prompt
ends in 154828,154841. Stops are end-of-text 154820 (also pad metadata),
user 154827 and observation 154829. The paired open/close IDs are think
154841/154842, tool_call 154843/154844, tool_response 154845/154846,
arg_key 154847/154848 and arg_value 154849/154850. Match the actual added
token IDs even when the tokenizer does not flag them special.

A call contains a function name followed by zero or more key/value pairs,
each in its own matched tags. String arguments are raw, other values are
JSON. Reject duplicate or unknown keys and unmatched or embedded delimiters.
Only parse calls outside thinking spans. Never execute a call in the scorer.
The strict schema and generation checks are in 05. For a two-step **parser**
fixture, use these isolated frames with two zero-argument placeholder
functions A and B. These are frame IDs, excluding the enclosing chat prefix.

| Step | Call, including observation stop | Simulated response frame | Parsed name, arguments |
|---|---|---|---|
| 1 | 154843 32 154844 154829 | 154845 33 154846 | A, `{}` |
| 2 | 154843 33 154844 154829 | 154845 32 154846 | B, `{}` |

The client or harness alone executes calls. It consumes the observation
marker once and appends the response before the next assistant turn. These
parser fixtures MUST remain outside all pools. 05's guard protocol uses
explicit closed thinking (suffix 154828,154841,154842) on the initial prompt
and each scripted continuation. Guard IDs are authoritative. Outside those
fixtures keep the full chat and tool grammar. 14 proofs retain raw IDs
including stops and use the authenticated request.

## Genesis and first legal write

At height zero every stored scalar, including norm gains, biases and scales,
is binary32 bits 00000000. No pretrained tensor or random initialization is
used. No main layer is bypassed. All streams are zero. mHC gives pre =
0.5000010132789612 (shown to binary32 precision), post = 1, row softmax
1/4, and after the epsilon steps every mixing entry is 0.2499997615814209.
Every norm returns zero, including the biased index norm. KDA has beta
and output sigmoid 1/2, g = −2.5, decay about 0.082085, zero keys, values,
state and reads. Pool compression weights are 1/4, scores tie, the earliest
complete pools and the tail win, and attention is uniform on those positions.
Router scores are 1/2, slots 0..7 win with coefficient 5/16 each and all
expert outputs vanish. MTP likewise gives all zeros. Thus every next-token
probability is 1/154880, NLL = ln(154880) ≈ 11.95040590251 nats, greedy ID 0.
Section 03 gives the integer result.

Three tensors are necessary and sufficient from this state. With all embedding
rows zero no signal can enter the residual path, even via index biases or
gates (the values remain zero). With a zero final norm gain or a zero untied
head every logit vanishes. For a **disposable conformance witness** on either profile take
input row 0, channel 0 and output row 0. A single atomic 04 payload can
replace one scalar in that embedding row, the same coordinate of the final
gain and the matching head entry with the binary32 unit. Equivalently each
matrix change is rank one on a 1×1 region with unit factors, and the gain is
a replace. No intermediate state is scored. This is a reachability proof. Keep it out of training and exams.

All module outputs are still zero. The equal streams survive 32 mixes (eight on tiny) with
a positive coordinate (each fp32 column sums to about 0.99999905). The mean
has that positive coordinate a, the selected logit is
`a rsqrt(a²/d + 10^-5)`, with d=512 (16 on tiny), all others zero. Greedy generation is unchanged.
The post-write fixture hash is in 02 and its nonzero integer trace in 03.
Structural legality does not imply a positive measured gain. Relative guards in 05 make the zero parent admissible
without a special first-block exemption.

## Parameters

These are fixed format constants and admissible object ranges, including
the two complete profile columns above. Use the actual profile in traces.
Changing fixed rules requires 10. Limits count logical values,
including zero storage. Invalid sizes fail before evaluation.

| Parameter | Proposed | Allowed |
|---|---|---|
| V, T, Z | profile table | fixed per profile |
| H, h, B, C, A, U, W, Q, K, J, I | profile table | Grow table, fixed on tiny |
| N | 16 or 4 | initial..4294967295 |
| D, F per applicable block | profile table | initial..4294967295 in steps of 16 |
| routed address page, allocated E | 288, profile table | page fixed, 8..4294967295 allocated per block, u32 IDs |
| enabled, shared, selected | E, 1, 8 | 8..E, 1, 8 |
| streams, mix rows, Sinkhorn steps | 4, 24, 20 | fixed |
| RMS epsilon, mHC/L2/LayerNorm epsilon, router epsilon | 10^-5, 10^-6, 10^-20 | fixed |
| kernel, decay lower bound, SwiGLU limit, routing multiplier | 4, −5, 10, 5/2 | fixed |
| pool size, selected tokens before tail, MTP depth | 4, 2048, 1 | fixed |
| tokenizer profile and artifact sizes | tokenizer file table | exact |
| rendered or plain bytes, messages, tools, calls per turn, arguments per call | 16777216, 4096, 128, 128, 128 | 0..each maximum, also T tokens |
| input object/array fanout, nesting depth, input bytes | 4096, 16, 16777216 | 0..each maximum |

## Open

* Check MTP first-position parity, the text-only loader and tiny kernels
  in phase 1. Use the specified eager graph for unsupported fused shapes.
  Test high channels through narrow blocks, saturation as fixed divisors
  meet wider inputs, and grouped key centering before scaling up. Verify
  adapter parity even at the former large dimensions. The fixed scales
  differ from ordinary current-width normalization.
