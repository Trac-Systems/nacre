# Contributor trainer

Trains the live network's model on a contributor machine and writes edit
payloads that the local node checks exactly before anything is submitted.
Python 3 with PyTorch and numpy, plus `blake3`; no other packages.

```
trainer.py inspect  --node DATA --rules HASH --limits CAPACITY.json
trainer.py attempt  --node DATA --inspection INSPECTION.json --plan PLAN.json --out DIR --sources SOURCES.json
trainer.py evaluate --node DATA --inspection INSPECTION.json --payload DIR/edit-payload.nbe --heldout HELDOUT
```

Exit codes: 0 ok, 2 plan refused, 3 out of budget, 4 no gain found, 1 any other
failure. Errors are one JSON line on stderr, results JSON on stdout. Progress
lines on stderr start with `[trainer`.

## Verified unattended profiles

The [contributor service](../../../spec/contributor-loop.md) supplies a checked
rules digest, active capacity and an approved source snapshot. Run
`inspect --rules HASH --limits CAPACITY.json` and save its JSON privately.
Both `attempt` and `evaluate` can reuse that export through
`--inspection FILE`. A live export is checked against the node's current
release at launch. A verified attempt retains its original inspection
through completion. After the service verifies disjoint ancestry, pass the
current checked inspection to `evaluate --application-inspection FILE`.
The original inspection remains the recipe's origin. The trainer applies
the same payload at the new point and repeats validation on the saved
positions, the held-out comparison and the size calculation.

A bound `weight-space` attempt uses the [analytic program](../../../spec/weight-space.md).
Use `--analytic` to require this path. At zero request `embed_tokens.weight`,
`norm.weight` and `lm_head.weight` together. The program writes matching
columns from next-token counts. On a near-zero or flat parent it can use a
safe span, and on a parent with usable final hidden features it can fit the
head. Comparisons use exact integer CPU scoring, including when a plan
requests a device without an exact backend. The program uses no optimizer.
Omit `init_std`. Gradient and growth accept finite values in (0, 1] and
default to 0.02 when the field is omitted.

The embedded recipe records a Model origin for assisted plans, ordered
request IDs and DataRefs for the selected training streams. Each DataRef uses
the hash of the prepared binary and the verified license. A verified run
requires the node's dedicated build and a local check on the same binding.
Use `evaluate --no-exact` for the private paired measurement when the service
owns that check. The measurement reports the check as skipped. The service
must associate a completed verified verdict before filing.

## Standalone node access

Every node interaction goes through the `nacre --json` CLI with the operator's
HOME (`--home`, default `NACRE_HOME` or `HOME`) and binary (`--nacre`,
default `NACRE_BIN` or `nacre` on PATH):

* The current canonical model comes from `model export --format safetensors`
  into the approved export root (`export` in `HOME/.nacre/approvals.json`).
  The loader checks the published F32 index, all listed files, the manifest,
  and the logical fields read from each weight shard. Inspection reports
  stored size, zero tensor count, near-zero state and the actual regions.
* Standalone legacy `evaluate` stages `training/build-<payload>.nbe` in the node's private
  training directory, runs `work build` (inert profile) and then
  `work check-local --source head`. `work build` only accepts the payload the
  principal's grant in `training/policy.json` names as `build_payload`;
  `--approve-build` sets that field for this payload (an operator action on
  the operator's own node). With a matching pin the flag is unnecessary.
  Without a match or the flag the trainer refuses with exit 2.
* The CLI principal (`cli.json`) needs `model/export`, `jobs/status`,
  `jobs/read`, `chain/head`, `model/info`, `work/build` and `work/check-local`.
  Live sizing also needs the scoped `compute/budget` read.

`--model-dir DIR` uses an already exported folder (or any folder with the
same checkpoint names) and skips the export, for example to reuse one export
across attempts. Bound attempts require the full published export. Use
`inspect --sources FILE --seq-len L` to report available training and
validation pairs before planning.

## Plan

```json
{"method": "gradient" | "grow" | "weight-space",
 "regions": ["lm_head.weight", "layers.*.mlp.*", {"tensor": "embed_tokens.weight", "rows": [0, 1000]}],
 "data": [{"source": "wiki-en", "weight": 2}, ["books", 1]],
 "budget": {"seconds": 3600, "steps": 1000, "memory_gb": 36},
 "hyper": {...}, "seed": 1, "rationale": "text",
 "assist": [{"model": "id", "request_ids": ["..."]}]}
```

Regions are globs over the logical tensor names of spec 01 (`layers.3.self_attn.q_a_proj.weight`,
`layers.5.mlp.experts.7.up_proj.weight`, `norm.weight`, ...), optionally with a row span.
A span includes the first row and excludes the end row. Select at most one
span per tensor. Conflicting matches, including a whole tensor and a partial
span, are refused. A tensor trained as new capacity needs its full range.
MTP tensors are never trained (MTP adds no paid loss). Unknown plan, budget, region or
hyper fields are refused, never guessed. At most one assisting model fits the recipe origin.

| hyper | methods | default | meaning |
|---|---|---|---|
| lr, batch, seq_len, warmup, clip, weight_decay | gradient, grow | 1e-3, 8, 128, 20, 1.0, 0 | AdamW with linear warmup and cosine decay to 10 % |
| quant | gradient, grow, projection | false | int8 emulation with straight-through gradients |
| quant | analytic weight-space | true | exact spec 03 scoring |
| init_std | gradient, grow | 0.02 | random start for all-zero trainable tensors (gains start at 1) |
| eval_every | gradient, grow | 50 | steps between validation checks, integer in 1..100000 |
| patience | gradient, grow | 6 | checks without sufficient improvement before stopping, integer in 1..100000 |
| min_delta | gradient, grow | 0.001 | validation loss drop in nats needed to reset patience, finite number in 0..1 |
| vocab_rows | gradient, grow | seen | `seen`: embedding and head rows of tokens in the data only; `all`: every row |
| export, rank | gradient, grow | replace, 8 | Encoding tie preference and maximum approved SVD rank, in 1..64 |
| structure | grow | required | steps: `widen` {layer, to}, `allocate`/`enable` {layer, slot}, `add_layer`, `clear_bypass` {index}, `grow` {axis 0..10, layer (null for H, index or "mtp"), to} |
| rank, ridge, windows, scales | weight-space | 8, 0.01, 16, [0.25, 0.5, 1, 2, 4] | compare scales on validation |
| seq_len, device, validation_windows | analytic weight-space | 128, cpu, 8 | see the analytic specification for bounds |
| device, validation_windows | gradient, grow, projection | auto (cuda, mps, cpu), 8 | |

An unbound `weight-space` attempt uses the general projection solver.
That solver needs usable activations. A head-only fit at zero returns exit 4. The standalone gradient path starts
all-zero trainable tensors from small random values and sets gains to one.
The first useful write must connect the embedding, final gain and head.

The network initializes new cells to positive zero. Allocate adds a disabled slot
and AddLayer appends a bypassed layer. Enable and ClearBypass can change predictions.
The trainer starts a widened layer with zero `down_proj` columns and random
`gate`/`up` rows. With ClearBypass the new layer starts with
mixing near the identity and its output gate near zero. Grow (production only) follows
the spec 01 coordinate map on all eleven axes (checked bit for bit against
`Weights::grow` in `tests/test_grow.py`); new coordinates that only read still-zero
channels start random (for example new input columns, new heads' query/key/value rows,
new key channels), the side that writes them stays zero, and new gains on exposed
channels stay zero. The exported edit must include a bit-changing ordinary write
after a neutral expansion. The network scores and prices the whole edit once.

## Data

`--sources` (or `NACRE_TRAINER_SOURCES`) names a JSON file

```json
{"version": 1, "sources": {"wiki-en": {"path": "wiki-en.u32", "license": "CC-BY-SA-4.0", "locator": "https://..."}}}
```

Each path is a flat little-endian u32 token stream. A sibling `.idx` file
holds strictly increasing little-endian u64 token offsets, starting at zero
and ending at the stream length. Unindexed legacy inputs are treated as a
single record. Training reserves the last `max(2, ceil(tokens / 20))` tokens
of each source for validation. Seeded weighted sampling counts only adjacent
pairs within records and within the applicable split. Each fragment starts
with fresh context. A short validation split uses a shorter window from
that split. It needs at least one pair, while training needs a full window.
The training vocabulary excludes the reserved tokens.

Gradient, growth and weight-space fitting sample training windows according
to the plan's source weights and seed. Validation keeps a fixed sampling order.

For a bound run, each prepared entry also supplies `sha256` and
`index_sha256`. The top-level `heldout` object supplies `path`, `sha256`,
`index_sha256` and `manifest_sha256` for the frozen generation. Its manifest
records the token and document counts under `heldout`. Evaluation takes
disjoint full windows in file order and counts the actual targets. Set
`--seq-len` and `--windows` to the service's gate settings. The standalone
16-window default is for small local comparisons.

A teacher snapshot adds top-level `mode: "teacher"` and `teacher_dir`. Each
selected entry has `kind: "teacher"`, `revision` and `sidecar_sha256`.
The verified prepared sidecar binds the license, revision,
`provenance_sha256`, stream and index digests, token and document
counts, and `heldout_generation`. The trainer reconstructs retained
request order from the pinned provenance and local request evidence. A
frozen teacher manifest uses `origin: "teacher"` and lists its source
pins. Supply its generation ID as `heldout.generation`. The trainer
checks current source approvals, shard bytes and provenance digests. A compatible accepted
steering envelope can supply top-level `steering` with `model` and
`request_ids`. The final plan's assist record must match the merged
evidence in execution order.

A fetched snapshot supplies top-level `mode: "fetched"`, `fetched_dir`
and `steering` with the exact `model` and ordered `request_ids` of the
checked contributor run. Each selected entry has `kind: "fetched"`,
`revision` and `sidecar_sha256` in addition to the prepared digests and
license. Supply `heldout.generation` from the frozen manifest. The trainer
checks the matching fetch evidence and standing approvals for both the
selected training streams and the benchmark's contributing sources.

## Live capacity

The service reads [`work/edit-capacity`](../../../spec/13-interfaces.md#live-edit-capacity)
once per live attempt with the scoped standalone CLI, the exact checked
At, both training grant IDs and the remaining operator budgets. See the
[loop invocation](../../../spec/contributor-loop.md#edit-size-and-delivery).
Save the successful `data` object alone in a private file and pass it to
`trainer.py inspect --rules HASH --limits FILE`. The `compute/budget`
pages are diagnostics. Never assemble the file from separate reads.

Require `version` 1, `phase` `"next"`, `point` equal to the export's At,
`rules` equal to HASH and `release` equal to the entire checked NBE
Release in lowercase hex. Check the manifest and current head. Refuse
missing, mixed or stale terms. On a moved head read again for the new
point and keep any older inspection with its original evidence.

`scales` contains `{coefficient, exponent}` for `score`, `data`,
`positions` and `registration`. `limits` has every [edit.py](edit.py)
limit, including the per-edit `payload_bytes`, shared
`block_payload_bytes` and `values` calculated before byte saturation.
At zero bond intersect with the complete `one_unit_limits` as well.
Otherwise `one_unit_limits` is null.

`prices` has every [sizing.py](sizing.py) price and resource term.
The node uses canonical decimal strings for wide integers. The trainer
also accepts unsigned JSON integers for the numeric terms. `zero_bond`
and `producer_direct` are Booleans. Price one prospective edit and
count the actual declaration and payload against the returned bounds.
Preserve the proof and uncovered-test reserves. Include checkpoint,
scratch and output in the remaining local budgets. The ordinary gain
demand and sole-author award assume the checked parent. Neither predicts
settlement. The node's `work/check-local` remains authoritative for
local size and cost. Filing and landing repeat their own checks.

## Export fitting

For `gradient` and `grow`, the trainer saves the parent bits and the best
completed training checkpoint before fitting. It counts exact changed
runs and mixed lists with shorter per-run binary64 SVD factors. It
compares feasible encodings on the same quantized validation targets
and uses the lower-priority row schedule if needed. Growth uses the
exact 04 post-structure base. The ordered structure and full growth
charge accompany every candidate. A candidate needs strict validation
gain that pays for its added cells. The encoder recounts the staged bytes,
decodes them and replays them before publishing the payload atomically.

The private result records `requested_plan`, `retained_count`,
`declaration` and `fit` alongside the effective hyperparameters. The
embedded settings include `fit.version` and `fit.selection`, the SHA-256
digest of the ordered ordinary NBE tag, destination and rank tuples.
Results list base units, gain ticks, raw work and bytes in separate fields.
The analytic weight-space program keeps its own search and operation
rules and uses the same counting and publication path.

## Compact re-export

After the service verifies an unsigned payload size refusal, it can call
`reexport` once for the saved checkpoint. Use the exact rejected payload
ID and length and the checkpoint reference returned by `attempt`.

```sh
trainer.py reexport --node DATA --checkpoint CHECKPOINT_DIR \
  --checkpoint-sha256 CHECKPOINT_HASH --original-sha256 ORIGINAL_BINDING_HASH \
  --rejected-id PAYLOAD_ID --rejected-bytes LENGTH \
  --application-inspection REFRESHED_INSPECTION.json --budget REMAINING.json \
  --seq-len 256 --windows 16 --out COMPACT_DIR
```

Supply `--max-bytes` when the service knows a tighter byte bound. The
trainer also applies the refreshed limit and requires a strictly shorter
payload. It uses the original pinned validation, provenance and frozen
held-out generation. Choose the independent measurement window settings
with the same options as `evaluate`.

For a moved head, provide `--activity FILE` with `origin` and
`application` point objects, `rules` and an ordered `blocks` list.
Each block contains its `point`, `parent` block ID, a `structural`
Boolean and every accepted `uses` entry. Each Use has `mode` (read or
write), the logical `tensor` name, its stable `slot` or null and
half-open `axes`. The service authenticates completeness against the
node, including repairs, no-op writes and restored coordinates. The
trainer checks the interval and conflicts for the refused declaration
and each proposed replacement. A change of domain, rules or layout
refuses the pass.

The trainer journals one compact request, keeps the rejected payload and
performs no optimizer steps. The new ID has fresh validation and paired
held-out results. A completed pass is reported again only for the same
application inspection and activity (`measured_at`); at another point it
exits 2 and keeps its bytes for fresh applicability and comparison checks. The service must build and check those exact bytes,
repeat its full independent gate and obtain fresh authorization before
preparation. Keep the prior reviewed or inert authority bound to its
original ID.

## Outputs

`attempt` writes `DIR/edit-payload.nbe` (EditPayload v2, kind chosen from the
operations: `add` with structure or a zero cell becoming nonzero, otherwise `refine`),
`DIR/recipe.json` (payload ID, method, hyper, regions, structure, seed, data references
with recipe input hashes and licenses, assist records, rationale, source model) and
`DIR/local-eval.json` (validation loss before and after, operation counts, time and
measured memory). The trainer embeds the method, settings, seed and
origin. Assisted plans also embed ordered DataRefs with hashes of the
prepared stream bytes. The analytic recipe records the branch, parent
manifest, effective sample settings, scale index and column and index
bindings. The private recipe records the input snapshot, approvals,
comparison totals and edit footprint. The standalone inert importer is
used for Script recipes.

`evaluate` prints `heldout` {loss_before, loss_after, tokens, gain_per_token} (int8
emulation) with `loss_sums`, one `[parent, child]` pair of integer tick sums per
window in file order (exact 03 integers on the analytic path, each float window sum
rounded to whole ticks otherwise). A bound evaluation also prints `validation` with
integer `loss_before_ticks` and `loss_after_ticks`. `check_local` {valid, detail, at, seconds} from the exact `work check-local`
(`{"valid": false, "skipped": true}` with `--no-exact`), `exact` (job IDs and the raw
verdict) and `gain` {estimated, floor, required, se}. One tick is 2⁻³² nat per
target. The trainer uses held-out windows in place of loss families to estimate
quality gain D. It divides each summed loss reduction by 128, expresses it in
ticks and takes the mean. It estimates `se` as the sample standard deviation
divided by √1000 and reports `required` from `4295 + 8 × se`. These estimates
exclude the size adjustment and the block's demand. The analytic path
also reports integer endpoint sums and exact mean and variance ratios.

For an ordinary improvement the network compares **net gain** `G = D + C − K`
with that threshold on the actual draw. Credit C is one tick per full 1,281 cells
saved below the previous record low. For `grow`, count all newly allocated cells,
even disabled slots, zeros and draft weights. At or below 549,913,472 cells,
`K = ceil(added / 5124)`. Above that size the charge for a fixed percentage
increase falls roughly with the inverse cube root of size. Use the
[integer rule in spec 04](../../../spec/04-edits.md) on the model immediately
before the edit. Adding one initial routed expert costs 154 ticks, so at zero
standard error the edit needs at least 4,449 quality ticks to clear the floor.
If the gain does not pay for the added size, reduce the expansion or train further.
Standalone safety repairs cannot add cells and receive zero credit and net gain.
An approved migration has no growth charge or shrink credit.

## Forward semantics and parity

The differentiable `forward.py` follows spec 01 and 03: fixed production divisors, mHC with 20 Sinkhorn
steps, recurrent KDA, MLA, sigmoid top-8 routing (lower slot first), SwiGLU clamps.
Sparse layers attend to every position up to 2051 positions, where the indexer selects
all pools; longer sequences are refused. With `quant=True` it emulates int8 weights and
activations per group, the Q16.16 activation grid and saturation, and the integer RMS and
unit divisors. Per-position parity against the CPU scorer and its tolerances are in
`tests/test_parity.py`. The analytic CPU adapter uses the integer
primitives and checks exact hidden states and target losses against the
same Rust oracle.

## Budgets

`memory_gb` (default 36) caps the process. A preflight estimate refuses with exit 3,
CUDA gets `set_per_process_memory_fraction`, and the measured device allocation
is checked after the first training step. For gradient and grow the estimate
includes one CPU copy of the trainable tensors. Validation uses the training
quantization setting, takes batches no larger than the fitted training batch
and checks the measured device allocation.

Gradient and grow reuse fixed, seeded windows from the training streams' validation
reserve every `eval_every` steps and at the final allowed step. Training and these
checks share the `seconds` budget. A timeout uses the best completed checkpoint
or exits 3 if no checkpoint completed. A device out-of-memory error exits 3.
Training token frequencies are counted before training, and the best completed
checkpoint is published within the memory and storage budget even after the
deadline, so a later timeout never loses it. Weight decay and the value clamp
apply only to the selected rows; every other row keeps its exact bits. The
validation schedule (`eval_every`, `patience`, `min_delta`) and the device stay
in the private record and are not part of a verified recipe's encoded settings.

After `patience` checks without a drop of at least `min_delta` from the last
patience reset, training stops. The lowest completed validation loss determines
which weights to export, with ties keeping the earlier checkpoint. The `run`
result records `steps`, `best_step`, `best_validation_loss`, `last_validation_loss`
and `stop_reason` (`plateau` or `budget`). The trainer applies the exported
operations and checks them against the parent on the validation reserve.

Analytic attempts size the complete comparison at 90% of the memory cap.
The planned windows, length and rank are used unchanged: a plan above that
bound exits 3 instead of encoding smaller counts than the review. Each scale and
branch uses one comparison step. A timeout produces no payload. Evaluation
accepts a separate budget JSON through `--budget`.

The network budgets scoring work separately from these local training costs.
Registration, landing, slot counts, score bonds and migrations use one scoring
price rule. Registration checks the declared layout alone. Landing checks the
live sequence and block totals. Recheck capacity if the parent changes.

## CUDA

For gradient, growth and projection, use the device setting to select CUDA: set `"device": "cuda"` in the plan's
`hyper` and pass `--device cuda` to `evaluate`. Both default to `cuda` whenever
`torch.cuda.is_available()` (then `mps`, then `cpu`), so omitting them on the target
machine selects CUDA. The trainer sets `CUBLAS_WORKSPACE_CONFIG=:4096:8` if absent,
enables deterministic kernels, disables TF32, and caps the process with
`torch.cuda.set_per_process_memory_fraction(memory_gb * 1e9 / device total)`.

Smoke check without a node (zero production model, synthetic tokens, one grow
attempt of 20 steps at 4 x 256 tokens, held-out evaluate, and tiny parity on the
device when the scorer example is built):

```
python tools/contributor/trainer/smoke.py --device cuda --profile nacre \
    --oracle target/release/examples/position_losses
```

It prints one JSON line with `"ok": true` and exits 0. Measured here: production on
MPS 70 s (held-out 11.95 -> 1.21 nats on the synthetic source, 13 GB device memory),
tiny on CPU 15 s; parity on the device mean |d| 1.1e-4 nats. `--profile tiny` needs
under a minute.

## Token files

`tokens.py --tokenizer DIR OUT.u32 DOC.txt ...` encodes UTF-8 documents with the
pinned `tokenizer.json` (checked against its SHA-256; no special tokens added) and
joins them with end-of-text 154820.

## Tests

```
python -m unittest discover -s tools/contributor/trainer/tests -p 'test_trainer.py'
cargo build --release -p nacre-scorer --example position_losses
python -m unittest discover -s tools/contributor/trainer/tests -p 'test_parity.py'
NACRE_BIN=target/debug/nacre NACRE_TEXT_TOKENIZER_DIR=... NACRE_TEST_SIDECAR_DEPS=... \
  NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f tools/macos-loopback-only.sb \
  python -m unittest discover -s tools/contributor/trainer/tests -p 'test_devnet.py'
```
