# 02 Manifest and model versions

Status: draft v5

Use 00 and 01. Hash means exactly 32 raw bytes. Top-level
objects begin with format:u16, 1 except where specified. Structs used as fields have no implicit
version. Raw arrays have no length prefix. Use checked u128 for all count,
size and offset calculations including intermediate products. Require the
declared bounds before allocating, converting to a host index or iterating.
Reject overflow, unknown profiles, noncanonical encodings and trailing bytes.

## Canonical store and chunk hash

Use 01 tensor order. Logical coordinates are last index fastest. Each element
is four bytes, its IEEE binary32 bits as a little-endian u32. Both signs of
zero have distinct bytes. Preserve subnormals. Nonfinite bit patterns are
invalid. A file layout, compression method, quantized cache, dtype conversion
or device stride never affects the bytes. A model must also satisfy 03 before
use as a scored version.

For the linear layout start each tensor at local element 0. For a tensor of n > 0 elements and
C = 65536, chunk j covers `[j C, min(n,(j+1) C))` for
`0 <= j < 1 + floor((n-1)/C)`. Do not pad the last chunk or mix tensors.
Use this layout everywhere except the following two tensors.

In format 2, profile 0, tile only `embed_tokens.weight` and
`lm_head.weight`, both [154880,H]. List column bands first. Each column
band has 605 tiles of 256 rows each. For logical (row,col) use

```
j      = 605 floor(col/256) + floor(row/256)
offset = 256 (row mod 256) + col mod 256
row    = 256 (j mod 605) + floor(offset/256)
col    = 256 floor(j/605) + (offset mod 256)
```

A tile is one complete 65536-word field, rows then columns. List digests
in increasing j with no tile header, padding or extra count. Restore
each logical row in H/256 segments. The next 256 columns append 605
tiles without moving an old address. Tiny matrices remain linear. Only
for historical format 1 profile 0 use H=2048 and the old row-band order
`j = 8 floor(row/256) + floor(col/256)`, same offset. Resolve the
historical selector before decoding. Never reinterpret its bytes.

`chunk_hash = H("chunk", bytes)` where bytes is the raw contiguous fp32
field, a fixed array `u32[length]` of the implied length in the chunk record.
Like a Merkle node preimage in 00 this is an embedded value. No transport
version, count, name or offset enters H. The top-level transfer object
`Chunk{format:u16, data:bytes}` carries that field with an NBE byte count,
4..262144 divisible by four. Verify the count against the requested length
and hash the field only. Discard an unreadable wrapper as a bad copy
under 11. If one digest is referenced at incompatible lengths
or two different byte strings with one digest are found, reject the object.

Define Z(n) for 1..C as that hash of 4n zero bytes. Synthesize on demand,
including short tails. Never store, request or send an all-plus-zero field.
A negative zero prevents this shortcut. These BLAKE3 derive-key checks
use context `nacre/v1/chunk`.

| n | Z(n) |
|---:|---|
| 1 | `de7bd180117e30d09dfb397be9d1db715987138562af62b86cc7ae1a5354be07` |
| 16 | `48a86ffb46c8a1f1ddaef6e16c85444f41a1fcfecc2085f3aa90c2a8166633d5` |
| 65536 | `5789199d558fb37576dac60ea77235fcbadcefa21482fa5ad4b08bbbfb7ba543` |

## Manifest and model hash

The Manifest 2 grammar in transmission order is

```
Slot     {id:u32, enabled:u8}
BlockCfg {bypass:u8, intermediate:u32, slots:list<Slot>, h:u32, attention}
attention = B:u32, C:u32
          | A:u32, U:u32, W:u32, Q:u32, K:u32, J:u32, I:u32
Config   {profile:u8, tokenizer:u8, H:u32, layers:list<BlockCfg>, mtp:BlockCfg}
Tensor   {name:string, shape:list<u32>, chunks:list<Hash>}
Manifest {format:u16, config:Config, tensors:list<Tensor>}
```

Use the first attention case for linear main layers, the second for
sparse main layers and MTP. No tag. Derive attention kind from the
numeric layer index or MTP. Check 01 bounds and strides before deriving
R and the complete tensor list. Manifest 1 omits H and each h and
attention record, deriving them from its historical profile. Under
10 require (format,profile)=(2,0) on production and (1,1) on tiny.
All other pairs fail under these rules.

* Profile 0 means nacre, 1 means nacre-tiny, tokenizer 0 means precisely
  tokenizer profile 0 in 01. These tags commit to all fixed dimensions, constants, attention
  schedule, file pins and unshared norms in 01. Never reinterpret an old
  tag after an upgrade. N is the layer count. Entry l describes main layer
  l. MTP is always a separate final BlockCfg. Its bypass must be 0.
* Booleans are 0 or 1. Initial main layers have bypass 0. Dense blocks
  have intermediate D and no slots. MoE blocks have intermediate F and a
  **row sequence** of allocated slots with strictly increasing numeric IDs.
  Router tensors follow this order even across 255/256. Gaps are unallocated.
  Address page and offset are `floor(id/288)`, `id % 288`. The last u32 page
  is partial. No capacity field or allocation history is hashed. Check all
  shape, count and enabled constraints in 01. Require legal configuration
  transitions under 04 as well as a valid destination.
* Generate the unique expected tensor sequence from Config using 01, compare
  lengths, every name and every dimension exactly, including singletons.
  No aliases, extra state, empty dimensions, optional omissions or ordering
  by filename. For each shape, n is its product, and chunks is exactly the
  sequence of hashes in increasing local j, **including** repetitions and
  Z(n) references. Apply the total limits below even to repeated references.
* `model_hash = H("manifest", NBE(Manifest))`. The version bytes are included.
  The manifest alone binds structure and all positions. Reordering chunks,
  altering an enabled bit or moving a boundary can change the model with
  zero new content. The digest does not include chain height, author, optimizer,
  exam scores, active cache state or the export codec.

### Genesis vectors and sizes

Use the default dimensions, ascending IDs from 0, enabled = 1, bypass = 0,
all hashes Z. The manifest starts `02 00 00 00 00 02 00 00 10` on nacre or
`01 00 01 00 04` on tiny. The first dense layer then starts with 00,
the u32 D and count 00. Each production vocabulary matrix contributes 1210
copies of Z(65536). The exact model hashes are

| Profile | H("manifest", manifest) |
|---|---|
| nacre | `046941bc39e76d61c1ea2879d6c0afa04a71a82d04b19db05e50c30b384aede0` |
| nacre-tiny | `9e757cede46685c8a001911521088b92a4fddf5a99317fe211e17372ff5fa17f` |

Start has 14 MoEs including MTP and 2199653888 canonical field bytes,
all synthesized at genesis. Mixed changes only H to 768 before writes.
For the intermediate example set H=h=1024, N=24, D=3072, F=640,
B/C=16/64, A/U/W=8/192/192, Q/K=384/256 and J/I=6/128.
For the large examples set H=h=2048, N=45, D=6144, F=896,
B/C=32/128, A/U/W=16/256/256, Q/K=768/512, J/I=8/128 and vary E
uniformly in all 43 MoEs. Include MTP in each case with the same
sparse sizes. Use contiguous IDs. Sizes include NBE lengths and names. The same counts
apply to nonzero checkpoints with the same layout.

| Scale | E | Parameters | Tensors | Chunk references | Manifest bytes |
|---|---:|---:|---:|---:|---:|
| tiny | 12 | 5020566 | 281 | 355 | 24202 |
| start | 32 | 549913472 | 1810 | 8666 | 366742 |
| mixed | 32 | 629212288 | 1810 | 9876 | 405462 |
| intermediate | 32 | 1890409456 | 2800 | 29214 | 1074428 |
| 10B | 32 | 10022888478 | 5399 | 153498 | 5183300 |
| 320B (01 release text dimensions, Nacre rules) | 288 | 320759404382 | 38423 | 4894921 | 158710725 |
| 67B | 273 | 67092685977 | 36488 | 1024334 | 34710731 |
| 200B | 834 | 199939807956 | 108857 | 3051440 | 103464170 |
| 1T | 4213 | 1000100993637 | 544748 | 15260903 | 517987839 |

For verification let v(x) be minimal varint length in bytes. Format + Config
costs `4 + v(N) + sum_blocks(5 + v(E) + 5E)` with E=0 on dense
for format 1. In format 2 add 4 for H, 12 per linear block and 32
per sparse block including MTP (308 additional bytes at launch).
Add v(tensor count) and, for each tensor with name length b, rank r and m
chunks, `v(b)+b+v(r)+4r+v(m)+32m`. Number of distinct downloaded fields can
be much smaller. Fingerprint even an entirely virtual zero model.

### Production patch vector

In the isolated 01 witness set the first binary32 word of field 0 in
ordinals 0, 1687 and 1688 to 0x3f800000. Keep every other word positive
zero. Both 65536-word tiles have digest
`c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a`.
The 512-word gain field has digest
`41532410bc999c81a08230425558e8439a6730438e9554e0b5687d6a4c5ef508`.
The two missing fields total 264192 raw bytes. Charge three positions and
1052672 old plus new bytes. The manifest hash becomes
`60b8000e51fcc6dfbbca50640eb838e757f2e0d8e31d1bc6d8c497fdd5f0c092`.

### Tiny patch vector

For the isolated 01 witness on tiny, the only changed positions are local
chunk 0 of ordinals 0, 218 and 219. The leading binary32 word in each
is 0x3f800000 and all remaining bytes are 0. The destination still has
24202 manifest bytes. It references only **two** new fields, ordered here
as in the missing set.

| Positions | Elements per field | Digest |
|---|---:|---|
| 0 and 219 | 65536 | `c3a27df89e887998e73946aeea6d01236bab72e547e2c5bacfe2bd581988d69a` |
| 218 | 16 | `fe5c39b5b49c2addf66080dcec0e59a082418945928ba9abf0cc651314332a8f` |

The model hash becomes
`8fdf0cdc1fe71b4a66ce2941d45db5f23c9cfd0b776fbb6515b951fa7bee753a`.
The transfer needs 262208 raw bytes while the changed-position count is
three. The reverse patch needs zero raw bytes. These are fixture states,
with no assertion of block validity.

## Region addressing

Use the manifest-relative tensor ordinal (zero-based u64) and half-open
ranges in declared dimension order. A Region is an embedded struct.

```
Span   {lo:u32, hi:u32}
Region {tensor_id:u64, slot:option<u32>, axes:list<Span,3>}
```

02 alone defines Region. Require rank 1..3 and one span per dimension,
`lo < hi <= dim`. A routed expert matrix
requires Some(e) equal to its name component. A gate router weight or
correction region requires Some(e) and first span [r,r+1) at its row.
Use separate regions for separate rows. Every other tensor, including the
shared expert and a dense gate_proj, requires None. Reject references to
holes, alias tensors, rank zero or implicit expert axes. A valid Region
occupies 18..38 bytes. In 04 registration framing require at most three
encoded spans. Check rank, span values and bindings at preflight.

For **all** explicit regions including Copy sources and destinations, resolve
the signed ordinal on A after this declaration’s complete 04 structural
list, before value writes. Bind by logical name, dimensions, stable slot,
actual row and coordinate ranges. Resolve that binding again after the
same list on the live prefix. A disjoint earlier structural winner can
move a tensor ordinal. Use the live physical address for application and
charges and the original ordinal for declaration verification. Copy
reads the frozen post-structure, pre-write snapshot at its point of inclusion.

For linear storage map a coordinate to `offset = sum_i index[i] product_{k>i} dim[k]`.
For each prefix in the rectangle excluding the last axis, in row-major
order, compute a = offset at its last-axis lo, b = a + hi_last − lo_last.
Touch j = floor(a/C)..floor((b−1)/C), intersect [a,b) with chunk j and
subtract jC for local offsets. Multiply offsets by four for byte offsets.
Coalesce overlapping or adjacent ranges within a chunk. Enumerate at most
n elements and at most the tensor's chunk count distinct addresses. Stop
as soon as an edit bound would be exceeded. A rank-one region has one
empty prefix.

For a tiled rectangle enumerate column bands floor(lo_col/256) through
floor((hi_col−1)/256). In **each** band enumerate tile rows from
floor(lo_row/256) through floor((hi_row−1)/256). Intersect both axes
with each tile and emit row runs in local offsets. Merge contiguous runs
within a tile, counting each address once per charge set below. Reads and
replacement arrays always use global logical order. Examples for either
production vocabulary matrix at launch are

| Coordinate | j | Offset |
|---|---:|---:|
| (31,0) | 0 | 7936 |
| (32,0) | 0 | 8192 |
| (255,255) | 0 | 65535 |
| (255,256) | 605 | 65280 |
| (256,0) | 1 | 0 |
| (256,256) | 606 | 0 |
| (154879,511) | 1209 | 65535 |

Conflicts use logical names, slot IDs and intersection on **every** axis.
Different cells in one chunk are not a conflict. Apply accepted changes
against the current prefix, preserving bytes outside the region, including
earlier edits to the same chunk. Never substitute equal-content addresses.
Use the 04 v2 declaration and u64 tensor ordinal. Bind versions
to A.height and A.id. Carry logical coordinates through the complete
declared sequence. Recheck every dependency against the live prefix.
04 specifies the intervening-write test and explicit fixed-layout
permission. Reconstruct from history after rollback. Never infer
ownership from equal hashes.

### Changed-chunk budget (06)

For a batch within one edit compose the monotone neutral maps, charging
the net reshape from input to initialized layout. Union in explicit
touches and flag changes. A release-only structural list similarly uses
the direct compaction. No temporary allocation followed by deletion.
Check every intermediate configuration. Count a modified configuration
once per affected owner, even across many steps. Multiple separate
accepted edits still pay for repeated positions in full.

For each selected transition, including a migration, merge by **logical tensor
name and local j**. Compare like owners on the old and new sides. For a profile
switch charge both sides of any changed mapping. Define

* D as the union of declared destination addresses, every address of added,
  removed, reshaped or remapped tensors on either side, and every other
  changed address (presence, length or digest). Include zeros, repeated hashes,
  unchanged tails of reshapes and all declared touches even on a no-op. Reject
  undeclared ordinary changes.
* R as the distinct explicit Copy source addresses from the post-structure
  snapshot. Count each once, including addresses also in D.
* Cfg as the number of differing BlockCfg entries by stable layer including
  MTP, counting insertion or deletion once, plus one if global H differs.

Only for a format-2 Grow of global H, omit from the reshape union an
old vocabulary tile whose coordinates, address, length and digest all
remain identical. Prove this from the layout map and verified contents.
Always include new tiles even when Z, the whole resized final gain and
all explicit destinations including no-ops. Charge Copy reads separately.
No exception on migration or any other reshape. The exception changes
neither 04 locks nor logical dependencies.

Charge `|D| + |R| + Cfg` positions and the old **plus** new raw lengths in D
(absent side zero), one raw source length per R and zero bytes per Cfg.
Preflight the declared footprint per candidate before application or bulk
fetch and check the realized transition against it. Sum without cancellation
across accepted edits or charge the scored migration, even on a measured
loss. A failed migration preflight costs no positions. The 04 StructuralCells
exemption never reduces this charge. Enforce the derived 06 ChangedChunks and ChunkBytes on each edit and the sum,
plus 03 work and 04/06 limits. Each position costs at most two
262144-byte fields. Thus 32768 positions imply at most 17179869184
bytes per position unit. Still sum actual bytes and reject excess
early. Use the separate 06 useful word and position observations only
for future limits. No change to D, R, Cfg or patch membership.
Unused reservations need no evaluation. Replay derives the manifest.
Patch traffic uses actual digest difference below.

One column across both production vocabulary matrices touches 1210 positions
(605 each), at most 302.5 MiB new data and 605 MiB for both sides. A full
row touches H/256, initially two. At launch the final norm adds one
position and 2048 new bytes,
for 1211 positions across the two columns and norm. Reading
the same two column footprints for Copy adds 1210 source charges. For the
tiny patch D has three entries, R and Cfg are empty/zero and bytes = 1048704.
The two distinct new fields alone account for 262208 transfer bytes.

At launch adding a slot costs 12 matrix positions, one router, one
bias and one BlockCfg, 15 in total. Release also costs 15. A mask alone
costs one. Widening F from 512 to 528 costs 496 positions and D from
1536 to 1552 costs 40. The following structure charges precede any
extra ordinary touches, including the required bit-changing write.

| Step | Positions including Cfg | Old plus new bytes |
|---|---:|---:|
| H 512 to 768 | 1212 | 317199360 |
| Then h 512 to 768 in a linear MoE | 629 | 271861760 |
| Same local change in a sparse main MoE | 616 | 265943040 |
| Same local change in MTP | 633 | 271791104 |
| Append linear main layer at launch | 434 | 109034104 |
| Linear MoE at 10B settings, C 64 to 128 | 542 | 210035456 |
| Linear MoE at 10B settings, h 1792 to 2048 | 3303 | 1622046720 |
| Same settings, h 2048 to 2304 | 3769 | 1838319616 |
| Same settings, h 2304 to 2560 | 4130 | 2054592512 |

For each local h step take H at least as large as the destination.
The 4130-position step exceeds the former fixed limit of 4096 positions.
It fits one 06 PositionUnit on those counts. At E=273 even F 896 to 912 costs
23839 positions and 12174753792 bytes. Include explicit touches,
work, application and the forward reserve before admitting either.

A growth batch can widen H, update the existing blocks, append new ones,
bring all blocks including MTP to final sizes, allocate additional slots
then enable and clear bypasses explicitly. Use final packed offsets
and routed IDs. At 320B a full Replace without reshape touches
4894921 positions and 2566075235056 old plus new bytes. A new shaped
destination can include additional source, reshape and Config charges.
Only a protocol migration uses 10 staging. Mapping 1 stays reserved.

## Versions, releases and squashed patches

Model version h is the state after work block h on the chosen branch.
Use the zero model and Genesis ID at h=0. Issue a distinct Release at
every height, binding Net, block ID, height and resulting manifest ID.
Carry the manifest unchanged unless an improvement, policy 2 standalone
repair or successful migration changes it. Competing blocks at one height can have different models.
Check the 06 header including RandomX under the appropriate work
definition and re-resolve by block ID on reorg. Use the block ID in
Release. A puzzle output never identifies a model or release.

```
Point   {height:u64, model:Hash}
Release {format:u16, network:u32, fork:u32, block_id:Hash, point:Point}
Patch   {format:u16, source:Release, target:Release,
         manifest:Manifest, missing:list<Hash>}
```

Release and Chunk stay format 1. Patch.format must equal the target
Manifest.format, including on reverse patches. Resolve each endpoint's
manifest under its own checked rules. Nested objects keep their versions. IDs are
`H("release", NBE(Release))` and `H("patch", NBE(Patch))`. The latter
object is an index, sent with the referenced nonzero Chunk objects, one
per digest. Chunk bodies are outside the index. Use 11's bounded bulk
framing for large objects. An unordered transport may retry fields but
there is one logical field per missing entry. Do not put mutable labels,
publisher identities, compression headers or mirrors inside a Release.
Anyone can announce a release or a patch between releases.

**Policy 2 selection.** Training, registration, prediction, scoring
and replay use the current 06 model. For default use maintain an
ordered set of eligible Release heights on each checked branch,
initially {0}. Apply any migration clearance before new findings.
For each new space 36 association at f targeting H remove every
eligible height in [H,f), including the entire landing batch, idle
copies, fixes and migrations. Retain all earlier cuts. An existing
test with a new association also cuts. Duplicates and negatives do
nothing. Append the current height exactly when space 35 has no open
episode after settlement. An unchanged carry cannot clear an open
episode. A clean baseline or passing child can qualify f itself.
Clearance never restores deleted heights. A repeated manifest may
qualify at a later clean height.

At checked tip t and integer wait w in 2016..4032, default 2016,
stable(t,w) returns the complete Release at the greatest eligible
height ≤t−w. Before t=w report unavailable until at least w. Check
before subtraction. Do not bound the age of a fallback. Distinguish
no eligible height from missing authenticated data for the exact
selection. Recover that selection or decline. Never substitute by
digest, local cache, wall time or another branch. Resolve queries at
past anchors using eligibility then, new requests at the newest
checked view before finality. Preserve prior roots for rollback and
reconstruct from 36 in filing order, settled 35, headers and Releases.
An index alone is no ledger proof. See [16 Eligible releases](16-safety.md#eligible-releases).

For x → y let X,Y be the **sets** of digests in their verified manifests.
The logical difference is Y minus X. Missing is this difference with
synthesizable zero fields omitted, strictly sorted by the 32 digest bytes.
Always include the entire target manifest. Between Releases of the same
model, missing is empty. Source-only hashes need no delete instruction.
A receiver must do all of the following.

1. Check both endpoints against headers and the selected network and history,
   including fork changes authorized by 10. Normal forward updates require
   ancestry. For a branch switch authenticate each endpoint independently
   and explicitly select the new target branch. A patch alone establishes
   neither history nor verified gain.
2. Check local source manifest against source.point.model, and the complete
   target layout and hash against target.point.model. Recompute the exact
   sorted missing list and compare byte for byte. Enforce all counts, lengths,
   canonical forms and hash preimages, including checked aggregate bytes.
3. Reuse verified source fields by digest and expected length, synthesize
   zeros, fetch remaining ones, rehash every reused or new field before use
   unless covered by a still-valid verified immutable local handle. Check
   finiteness and 03 weight limits. Missing or corrupt local data requires
   recovery, not a verdict that the block is invalid. Reject malformed or
   inconsistent patch data. A field declared present at source but unavailable
   locally must be recovered by digest before installation.
4. Assemble by target position, recompute the model hash from verified
   fields, compare to the header again and publish atomically. Stage changed
   data and a journal or use copy-on-write. Persist data and manifest before
   switching the version pointer. Recovery must expose either verified
   endpoint. Reclaim unreferenced data only after rollback and active reader
   pins permit. Keep one current canonical copy plus the 12 retention window.
5. For each ongoing inference request pin model hash, tokenizer and derived
   export, including all attention and MTP state. New requests may switch
   after the coherent installation. Never resume a prefix cache under a
   different model hash.

An archive may recreate either endpoint by replaying edits and migrations from genesis
or a checked earlier snapshot. The current manifest cannot recover removed
fields, historical scores, authors or recipes. A historical diff requires
those records or a replay with historical rule data. Fast sync trust is in 12.

### Local publication

A node builds a Release or Patch for a caller on one checked branch
snapshot that resolves every selection. A Release job returns the
canonical Release at the selected point. Its optional earlier Release
must resolve at or before the selected one. A Patch may run in either
direction and uses its later endpoint as the job's checked position.
It always carries both Releases and the target manifest, with an empty
missing list for the same model. Without publication the operation
grant suffices and the result stays in the caller's job store.

The host names publishers in the private `<data>/model-publishers.json`.
Format 1 has a `publishers` array of rows with `principal`, `client`,
`network` and `fork`. Publication requires the operation grant and a
matching row for the authenticated caller, at admission and again
before publication. It writes the canonical Release or Patch index
atomically to `<data>/model-publications/<object-id>` before the job
completes. A repeated request publishes the same bytes at the same
path. This directory only hands artifacts to the host. An interrupted
job follows the job store's pause rules and is retried explicitly.

When a publishing job fails after its prepared record, read the
destination before reclaiming anything. If its length and object ID
match and the job's own result objects verify, complete the job. If
that completion cannot be saved, or the destination cannot be read,
keep the prepared record and pause. Fail the job and reclaim its result
only when the destination is missing or holds other bytes.

## Tensor mapping and export contract (12)

Use the [release text configuration](https://huggingface.co/zai-org/GLM-5.3-Flash/blob/46a050bec13002ad29ee795c16e61cf4fa3c4a9c/config.json),
[Transformers configuration](https://github.com/huggingface/transformers/blob/v5.17.0/src/transformers/models/glm5_next/configuration_glm5_next.py)
and its [checkpoint conversion mapping](https://github.com/huggingface/transformers/blob/v5.17.0/src/transformers/conversion_mapping.py)
under `glm5_next`. The following is exhaustive by prefix. Suffixes, shapes
and row order are those in 01. Use [safetensors](https://github.com/safetensors/safetensors)
F32, contiguous, no transpose. An external checkpoint name is never part of
the model hash.

| Canonical logical name | Release-style on-disk key |
|---|---|
| embed_tokens.weight | model.language_model.embed_tokens.weight |
| layers.l.suffix | model.language_model.layers.l.suffix |
| norm.weight | model.language_model.norm.weight |
| lm_head.weight | lm_head.weight |
| mtp.suffix | model.language_model.layers.N.suffix |

Replace l and N by decimal indices. Initially the production MTP prefix is
`model.language_model.layers.16.`. Keep q_conv1d, k_conv1d and v_conv1d
separate on disk. Interleave H/256 tile-row segments in increasing global
column order for each production vocabulary row. Never transpose. For the
vLLM text-only wrapper replace
`model.language_model.` by `model.`. Keep lm_head at root. Use no visual
tensors, FP8 scales or duplicate MTP embedding or vocabulary matrix in this
F32 mapping. The expert component e becomes the zero-based **allocated row**
r in the packed file. Retain the r→e mapping and masks from Config with the
export. It is the identity at genesis. A full export folder includes the
exact manifest, pinned tokenizer files, config and the tensor index. Require
a one-to-one inverse mapping before claiming a lossless export.

Distinguish these disk names from loaded Transformers module names.

* Concatenate q_conv1d, k_conv1d, v_conv1d weights along axis 0 to
  `self_attn.conv1d.weight`. Under self_attn insert `forget_gate.` before
  f_a_proj, f_b_proj, dt_bias and A_log.
* Rename `hc_attn_{fn,base,scale}` to `attn_hc.{fn,base,scale}`, and
  hc_ffn analogously to ffn_hc. Preserve the [source,destination] order.
* Stack experts by r. Concatenate gate then up on the intermediate axis to
  `mlp.experts.gate_up_proj` [E,2F,h] and stack `mlp.experts.down_proj`
  [E,h,F]. Never pack the shared expert into a routed slot.
* All remaining names map literally. Load MTP separately when the main
  loader ignores it. The draft block remains outside the main layer count.

### Configuration projection

Start with the reference text_config, drop quantization, vision and multimodal
token fields, set dtype float32 for F32 and substitute these fields. The
uniform case uses exact sizes. For heterogeneous production layouts
report H globally and the maximum of each other size over applicable
blocks including MTP in the summary below. The exact Config is mandatory.
Keep each on-disk tensor at its actual local shape. A runtime may pad
buffers with positive zero if it excludes padding before normalization,
selection and routing and restores the original shapes and slot IDs.
Use a versioned Manifest 2 adapter that reads h and all local attention
sizes, preserves packed segments, 01 fixed divisors and scale indices,
grouped key LayerNorm, full-width residual mixing, masks, bypass and
draft shift. Reject an unsupported engine. Even matching large tensor
shapes cannot substitute for these semantics.

| Fields | Values |
|---|---|
| model_type, vocab_size, hidden_size, max_position_embeddings | glm5_next_text, V, H, T |
| num_hidden_layers, first_k_dense_replace, num_nextn_predict_layers | N, Z, 1 |
| layer_types, mlp_layer_types, indexer_types | N entries from 01, respectively linear_attention/deepseek_sparse_attention, dense/sparse, all full |
| linear_attn_config | num_heads=B, head_dim=C, short_conv_kernel_size=4, gate_lower_bound=−5, kda_layers and full_attn_layers the increasing main index lists |
| num_attention_heads, num_key_value_heads, q_lora_rank, kv_lora_rank | A, A, Q, K |
| qk_nope_head_dim, qk_head_dim, v_head_dim, qk_rope_head_dim, head_dim, mla_use_nope | U, U, W, 0, 0, true |
| index_n_heads, index_head_dim, index_topk, index_kpool | J, I, 2048, 4 |
| index_kpool_compress, index_kpool_always_select_tail, index_share_for_mtp_iteration | true, true, true |
| mhc, hc_mult, hc_sinkhorn_iters, hc_eps, rms_norm_eps | true, 4, 20, 1e-6, 1e-5 |
| intermediate_size, moe_intermediate_size, n_routed_experts, n_shared_experts | D, F, E, 1 |
| num_experts_per_tok, n_group, topk_group, norm_topk_prob, routed_scaling_factor | 8, 1, 1, true, 2.5 |
| scoring_func, topk_method, moe_router_dtype, hidden_act, swiglu_limit | sigmoid, noaux_tc, float32, silu, 10 |
| tie_word_embeddings, attention_bias, attention_dropout, pad_token_id, eos_token_id | false, false, 0, 154820, [154820,154827,154829] |

Use architectures=[Glm5NextForCausalLM] for the vLLM text loader. For
Transformers v5.17.0 with the required adapter instantiate Glm5NextTextModel with this text config,
strip the language-model prefix for its state, use the conversion rules
above and apply the separate lm_head. A wrapper is needed for an automatic
text-only causal LM entry point. Do not declare the release's conditional
class and silently initialize a missing vision tower.

### Compatibility gate

The phase 1 gate requires a GLM5Next converter from the same named tensors to
[GGUF](https://github.com/ggml-org/ggml/blob/master/docs/gguf.md) for
llama.cpp and Ollama. A loader that lacks masks, bypass, stable ties or the
specified head shapes must use a compatible adapter or reject that export.
A slice may compact enabled experts and retain the inverse index as a
serving derivative. Never label that slice the canonical model.

Phase 1 must load a nonzero tiny export and a production-shape smoke fixture
in Transformers and vLLM (safetensors), llama.cpp and Ollama (GGUF), plus
FP8 on the intended engine. Before enabling the reserved 12 §5 tags,
pin the GGUF converter and the FP8 block shape, dtype, padding and scale
codec, including a `weight_scale_inv` companion for each quantized matrix. Keep derivative metadata separate
from Release and Patch. Compare the entire exported index including MTP.
Verify logits against the 01 path, greedy IDs,
tool parsing, and MTP separately where supported. Test patches with repeated
content, no new fields, resized rows, removed slots, interrupted installation
and a concurrent old-version request. Quantized formats get separate
checksums over exact exported files and codec settings. Rebuild all affected
scale groups, permutations, fused tensors and metadata when any input or
layout changes. Include layout and tile coordinates in affected cache keys.
Implementations must reproduce both zero manifests and both nonzero witness patches, then
exercise nonuniform bytes spanning both tile boundaries, inverse addressing
and clean export equality with the old reader still pinned. Require byte
agreement of the incremental output (index and every file) with a clean
conversion by the **same writer, version, settings and inputs**. For F32
also require independent readers to recover identical tensor names, logical
fp32 bits, maps, masks, tokenizer and canonical manifest including MTP.
Different writers may choose different shard boundaries, file names,
header key order or JSON whitespace. Verify each index against its own
files and compare semantics across writers. A universal index digest
requires a pinned writer profile first. A changed header space invalidates
the old file hash even when both readers load identical weights. Report
any numerical drift. Only a reconstructed
canonical F32 manifest can be checked directly against the header.

### Local F32 exports and slices

A node exports F32 from the canonical weights and pinned tokenizer files
in its checked data directory. Export writes an immutable folder under
the approved export root. The folder's parent must be an existing
directory with a stable writer path and with group and other write
permission disabled. The job result is the 12 ExportIndex. A slice stores
its compact inverse map in `local-export-index.nbe`, retains the source
manifest and marks the runtime config as a local derivative. Published
index admission remains F32 Full. A Full export restores the canonical
manifest through the F32 inverse.

Slice preview pins the selected checked Release and returns metrics
through the caller's job. Fit counts every file the export index lists,
including tokenizer files, metadata and safetensors headers. It selects
one common per-layer ceiling, starting at eight enabled experts, MTP
included. Rank experts by measured routing count, then stable slot ID.
Physical rows follow stable slot order, and the result carries an
explicit inverse mapping. Fit and Experts use routing counts only when
present, read from `routing/default.json` under the approved import root.
Domain reads `routing/<name>.json` there and requires counts for the
selected Release. A sample is a JSON object with the hexadecimal Release
ID in `release` and an array of `[layer, slot, count]` in `counts`.
Domain keeps the observed experts and fills to eight from the remaining
enabled ones. Preview reports whether routing was measured. A requested
score without a pinned scoring panel is reported as unmeasured.

File verification takes a path relative to the approved export root,
including the export folder and the selected member. It binds the
containing index to the caller's reference and the checked Release,
hashes the regular file opened through that root and returns a Verdict
stating whether the file matches the index.

## Parameters

All maxima apply jointly. These are fixed format bounds on objects for
06 and 11. Only 06 configures the position and byte budgets. Manifest
and Patch may exceed ObjectLimit and ListLimit under the explicit caps
below. Derive the exact list sizes from the allowed 01 configuration.
Stream the logical objects with u64 lengths and counts. Use u128 for
total raw data across objects. Refuse impossible counts before reading
fields. A large permitted shape does not authorize a large block. A bulk index can be
streamed in bounded pieces, never as an unbounded RPC result.

| Parameter | Proposed | Allowed in v0 |
|---|---:|---|
| Chunk and Release format, chunk elements | 1, 65536 | fixed |
| Manifest and target Patch format | 2 production, 1 tiny | fixed per profile |
| production tile rows, columns, tiles per column band | 256, 256, 605 | fixed |
| production column bands | H/256 | 2..floor((2^32−1)/256) under 01 |
| chunk body, Chunk object bytes | 262144, 262149 | 4..262144 by 4, 7..262149 |
| layers, slots per block | 2^32−1 each | 01 |
| name bytes, shape rank | 128, 3 | 1..128, 1..3 |
| tensor count, chunk references per tensor | derived from Config | 1..2^64−1 each |
| Manifest bytes | derived | 1..2^64−1 |
| spans per region, Region bytes | 3, 38 | 1..3, 18..38 |
| charged positions per edit and block, raw bytes per block | 06.ChangedChunks, 06.ChunkBytes | 06 |
| Release bytes | 82 | fixed |
| Patch missing count, Patch index bytes | derived from difference | 0..2^64−1, 1..2^64−1 |
| raw patch data bytes | sum lengths of missing fields | u128 |

## Open

* Time rehashing and cold patch installation on the phase 1 hardware.
* Verify all checkpoint names and conversion paths against an independently
  downloaded index and runtime smoke tests. File naming alone cannot ensure
  stock runtime support for smaller dimensions, structural masks or MTP.
