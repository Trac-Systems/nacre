# Contributor trainer

Trains the live network's model on a contributor machine and writes edit
payloads that the local node checks exactly before anything is submitted.
Python 3 with PyTorch and numpy, plus `blake3`; no other packages.

```
trainer.py inspect  --node DATA
trainer.py attempt  --node DATA --plan PLAN.json --out DIR [--sources SOURCES.json]
trainer.py evaluate --node DATA --payload DIR/edit-payload.nbe --heldout HELDOUT [--approve-build]
```

Exit codes: 0 ok, 2 plan refused, 3 out of budget, 4 no gain found, 1 any other
failure. Errors are one JSON line on stderr, results JSON on stdout. Progress
lines on stderr start with `[trainer`.

## Node access

Every node interaction goes through the `nacre --json` CLI with the operator's
HOME (`--home`, default `NACRE_HOME` or `HOME`) and binary (`--nacre`,
default `NACRE_BIN` or `nacre` on PATH):

* The current canonical model comes from `model export --format safetensors`
  into the approved export root (`export` in `HOME/.nacre/approvals.json`).
  The loader reads the checkpoint names and block-local shapes, and takes
  bypass flags, slot IDs and enabled masks from `export-index.nbe`. The zero
  model at genesis loads like any other.
* `evaluate` stages `training/build-<payload>.nbe` in the node's private
  training directory, runs `work build` (inert profile) and then
  `work check-local --source head`. `work build` only accepts the payload the
  principal's grant in `training/policy.json` names as `build_payload`;
  `--approve-build` sets that field for this payload (an operator action on
  the operator's own node). Without it the trainer refuses with exit 2.
* The CLI principal (`cli.json`) needs `model/export`, `jobs/status`,
  `jobs/read`, `chain/head`, `work/build` and `work/check-local`.

`--model-dir DIR` uses an already exported folder (or any folder with the
same checkpoint names) and skips the export, for example to reuse one export
across attempts.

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
| quant | all | false | train or fit through the int8 emulation (straight-through gradients) |
| init_std | gradient, grow | 0.02 | random start for all-zero trainable tensors (gains start at 1) |
| vocab_rows | gradient, grow | seen | `seen`: embedding and head rows of tokens in the data only; `all`: every row |
| export, rank | gradient, grow | replace, 8 | `replace` (changed row spans) or `low_rank` (truncated SVD, rank <= 64) |
| structure | grow | required | steps: `widen` {layer, to}, `allocate`/`enable` {layer, slot}, `add_layer`, `clear_bypass` {index}, `grow` {axis 0..10, layer (null for H, index or "mtp"), to} |
| rank, ridge, windows, scales | weight-space | 8, 0.01, 16, [0.25 .. 4] | ridge least squares per selected projection, step size chosen on validation |
| device, validation_windows | all | auto (cuda, mps, cpu), 8 | |

The zero model is a saddle point: every gradient vanishes. A first attempt must train
the embedding, the final norm and the head (and may add structure); the trainer starts
all-zero trainable tensors from small random values. Weight-space needs nonzero
activations and returns exit 4 on the zero model.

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

Each path is a flat little-endian u32 stream of token IDs from the pinned tokenizer
(documents joined by end-of-text 154820). Training windows of `seq_len + 1` tokens are
drawn from the first 95 % of each source, with the rest reserved for validation.
For short sources the split moves to leave at least one full window on each side.
Sources shorter than two windows are refused. The held-out file for
`evaluate` uses the same format and must be disjoint from training.

Gradient, growth and weight-space fitting sample training windows according
to the plan's source weights and seed. Validation keeps a fixed sampling order.

## Outputs

`attempt` writes `DIR/edit-payload.nbe` (EditPayload v2, kind chosen from the
operations: `add` with structure or a zero cell becoming nonzero, otherwise `refine`),
`DIR/recipe.json` (payload ID, method, hyper, regions, structure, seed, data references
with recipe input hashes and licenses, assist records, rationale, source model) and
`DIR/local-eval.json` (validation loss before and after, operation counts, time and
measured memory). The payload's embedded recipe is an inline script recipe (method
`trainer/<method>`, canonical JSON settings, seed hash, builder or assisting model) with
no data references, because `work build` refuses recipes with external data, probes or
logs; the data references travel in `recipe.json`.

`evaluate` prints `heldout` {loss_before, loss_after, tokens, gain_per_token} (int8
emulation), `check_local` {valid, detail, at, seconds} from the exact `work check-local`
(`{"valid": false, "skipped": true}` with `--no-exact`), `exact` (job IDs and the raw
verdict) and `gain` {estimated, floor, required, se}. One tick is 2⁻³² nat per
target. The trainer uses held-out windows in place of loss families to estimate
quality gain D. It divides each summed loss reduction by 128, expresses it in
ticks and takes the mean. It estimates `se` as the sample standard deviation
divided by √1000 and reports `required` from `4295 + 8 × se`. These estimates
exclude the size adjustment and the block's demand.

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

`forward.py` follows spec 01 and 03: fixed production divisors, mHC with 20 Sinkhorn
steps, recurrent KDA, MLA, sigmoid top-8 routing (lower slot first), SwiGLU clamps.
Sparse layers attend to every position up to 2051 positions, where the indexer selects
all pools; longer sequences are refused. With `quant=True` it emulates int8 weights and
activations per group, the Q16.16 activation grid and saturation, and the integer RMS and
unit divisors. Per-position parity against the CPU scorer and its tolerances are in
`tests/test_parity.py`.

## Budgets

`memory_gb` (default 36) caps the process: a preflight estimate refuses with exit 3,
CUDA gets `set_per_process_memory_fraction`, and the measured peak after the first step
is checked again. `seconds` and `steps` end training; the edit is built from the state
reached. A CUDA out-of-memory error also exits 3.

The network budgets scoring work separately from these local training costs.
Registration, landing, slot counts, score bonds and migrations use one scoring
price rule. Registration checks the declared layout alone. Landing checks the
live sequence and block totals. Recheck capacity if the parent changes.

## CUDA

The only switch from CPU to CUDA is the device: set `"device": "cuda"` in the plan's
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
