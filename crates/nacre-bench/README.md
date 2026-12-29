# nacre-bench

Offline, deterministic measurements of the Spec 03 scorer and the model-side replay path. The default launch fixture has 549,913,472 nonzero fp32 values. A fixed SplitMix64 seed produces the sign and mantissa of each weight in canonical field order. Separate seeds produce token IDs and dense replacement values. The store contains content-addressed synthetic fields and can be reused across commands.

```sh
CARGO_NET_OFFLINE=true cargo build --release -p nacre-bench
target/release/nacre-bench --help
target/release/nacre-bench plan --shape launch --backend both
target/release/nacre-bench warm --shape launch --backend both > warm.jsonl
target/release/nacre-bench long --shape launch --backend both > long.jsonl
target/release/nacre-bench profile --shape launch > profile.jsonl
target/release/nacre-bench replay --shape launch > replay.jsonl
```

| Command | Measurement |
|---|---|
| `plan` | Report capacity estimates and exact shape counts without creating model files. |
| `cold` | Decode the manifest, read and verify stored fields into logical fp32 tensors, then quantize those resident tensors. |
| `warm` | Load once per backend, then run 4,000 independent sequences of 251 IDs, with one context ID, five times. Each scored target uses full vocabulary logits and the production integer loss. |
| `long` | Advance one causal cache through the requested input length (T by default) and score every target. Separately time a pool scan and stable selection at the requested depth for each distinct indexer shape. |
| `profile` | Split vocabulary group products and final division, then time KDA decay and sequential state, RMS component divisions, softmax masses, rounded components and the weighted mean. |
| `replay` | Check the pinned synthetic manifest and fields, admit and apply a dense Replace and a growth batch against the same parent, rehash changed fields, install and roll back. Compare incremental quantization after growth against a clean pack. |
| `storage` | Run both replay cases from a fresh synthetic store. Time reads, edit application, packing, installation and rollback. Record durability sync separately for both pointer transitions and check the restored manifest and packed weights. |
| `header` | Time the pinned RandomX engine on complete unsigned and signed canonical headers in light and full mode. Check every output against the known answers and require full mode to match light mode. |
| `delay` | Measure serial delay proof generation and full verification from a pinned draw input. Record the parameter hash, segment count, steps and resulting seed. |
| `all` | Run cold, profile, replay, long indexing, warm scoring and long scoring. |

`--shape tiny` exercises the small 01 profile. `--shape 10b` selects the exact 02 example with 10,022,888,478 parameters. Model commands use a 48 GB estimated-peak ceiling by default. Set the host's benchmark memory budget with `--memory-gib N`. Inspect the estimates before running max context or replay at 10B. The estimator includes expanded keys and values because the current scorer caches them. It allows space for host packed weights, Metal buffers where selected, fp32 materialization, edit staging, and worker scratch. Set aside disk space for the fixture and both edits. The launch replay retains roughly 4.5 GB of canonical model fields.

Use a dedicated directory for `--store`. A store with an existing current release must already point to the synthetic parent to run replay. A successful replay restores that parent and keeps verified child content available for the next run. Use a fresh store to include field creation and installation writes. The cold read timing measures the application loading a new in-memory model, with the operating system free to serve reads from its file cache.

`--backend both` compares the ordered results on the CPU and Metal paths within the same invocation, including the common prefix of bounded runs. The CPU can score independent sequences on `--workers` threads. Metal uses its public synchronous projection backend, which may fall back to CPU on individual calls. Its public API reports initialization failure and has no per-projection attribution or kernel counters. CPU primitive profiling uses public scorer arithmetic. The vocabulary split reconstructs the exact row accumulation from packed groups and checks the resulting logits against the public CPU projector.

CUDA warm runs require a CPU `--oracle`. Add `--strict-device` to reject projection and head fallbacks. CUDA defaults to one worker. `--workers N` accepts up to 16 workers and uses at most one worker per sequence. Each worker scores a contiguous share of independent sequences on its own stream with private scratch. The streams share one immutable upload. The benchmark reports the upload once in `cuda_prepare`, then reports transfers, retained device scratch, throughput and the ordered oracle comparison in each `warm_scoring` record.

The default runs have no time cutoff. Use `--seconds 120` to stop starting warm sequences or long-context batches at the 120-second threshold and let outstanding work finish. JSON reports finished targets, wall time including result checks, and how many results matched a previous pass or backend. Median and worst are computed for completed whole passes. A shortened workload or a partial pass has its own output digest. Warm digests hash pairs of little-endian u64 sequence ordinal and summed integer loss. Long digests hash little-endian u64 per-target losses in causal order. A full scoring pass does not retain the logits for every position.

Use `--stage-counters` with CPU `warm` or `profile` to report exclusive timings from production prefill, selected tokens per expert slot in each layer, and CPU retries at the scorer's checked projection boundary. Metal's internal CPU dispatches remain opaque to those retry counts. A one-worker or serial run partitions pass wall time. A parallel CPU run partitions the sum of worker elapsed times, with pass wall time still reported separately. The per-layer detail is already included in the stage totals. Routed feed-forward includes routing, shared experts, selected experts and their reduction. The profile also measures initialization of the shared exact exponential and sigmoid tables separately.

With CUDA warm, `--stage-counters` reports host stages beside the device stages. Both sets of stage times sum elapsed durations across workers and can exceed pass wall time. Synchronized device stages include submission, copies and completion waits. Host conversions include scalar tensor reads and readback buffer initialization, validation and unpacking. The throughput uses pass wall time, including ordered oracle checks.

Each JSON line identifies its stage. Timed stages carry elapsed seconds, process resource counters, load, and the busiest processes where the OS grants access. RSS high-water marks are process-lifetime values. Field byte counts are logical bytes. Record hardware clocks, thermal and power data, physical I/O, and swap separately when collecting gate results. Use the raw per-stage records to distinguish setup, repeated work, and time-censored attempts. The replay timings cover model-side checks only.

## Pilot measurements

```sh
CARGO_NET_OFFLINE=true cargo build --locked --release -p nacre-bench
target/release/nacre-bench warm --shape launch --backend cpu --sequences 16 --passes 1 --memory-gib 29 --write-oracle .local/launch-16.oracle
target/release/nacre-bench warm --shape launch --backend cpu --sequences 16 --passes 1 --memory-gib 29 --oracle .local/launch-16.oracle
target/release/nacre-bench header --hashes 128 --workers 4 --memory-gib 29
target/release/nacre-bench delay --segments 4 --steps 1000000
target/release/nacre-bench storage --shape launch --store .local/storage-fresh --memory-gib 29
```

`--write-oracle` takes the complete outputs of a release CPU pass. If you request further passes, they must all complete and match before the file is replaced. The versioned binary file keys the consecutive rows by model hash, definition selectors, manifest format, scorer bundle and a commitment to all ordered inputs, including their context boundaries. Each row has eight little-endian `u64` fields: the summed loss and the embedding, mixing, KDA, sparse, feed-forward, head and MTP saturation counts. `--oracle` checks the key and file length before scoring, then compares every row inside every timed pass. A time cutoff that leaves a pass short returns an error. Use the same model and ordered input options when writing and reading an oracle.

`header` hashes both canonical fixtures repeatedly with one VM at a time and reports rates for each mode. `--hashes` sets the number of complete headers per mode. `--workers` sets how many CPU threads may initialize the full dataset. Allow at least 4 GiB for this command. Cache, dataset and VM setup have separate timing rows. `delay` takes its defaults from the checkout's order table. The example uses smaller dimensions for a quick measurement of the same serial recurrence and proof verifier. Each timed verification checks every segment and the generated seed. The rows record the input, table identity and actual dimensions.

`storage` requires a new `--store` directory whose parent already exists. The first stages construct the parent fixture and its clean pack. For each edit, `replay_install` and `replay_rollback` report wall time, `durable_sync_seconds`, `durable_sync_calls` and the duration of the operation with sync time subtracted. These counters cover file and directory `sync_all` calls inside the operation. `storage_read` and `storage_pack` report fresh decoding, verified weight reads and clean packing for the child and restored parent. The harness compares the restored canonical manifest bytes and every packed code and scale with the clean parent after each rollback.

### Safety workloads

Stage the pinned tokenizer directory in `NACRE_TEXT_TOKENIZER_DIR`. Build the
release binary and prepare a dedicated store for the chosen layout.

```sh
cargo build --locked --release -p nacre-bench
target/release/nacre-bench safety prepare launch .local/safety-store "$(git rev-parse HEAD)"
target/release/nacre-bench safety full cpu .local/safety-store
target/release/nacre-bench safety sampled cuda .local/safety-store
target/release/nacre-bench safety concurrent cuda .local/safety-store
target/release/nacre-bench safety coverage cuda .local/safety-store
target/release/nacre-bench safety decay cuda .local/safety-store
```

The commands support CPU, CUDA and Metal on their supported hosts. Use a
`tiny` store with `--smoke` for short runs. Each run uses local synthetic
inputs identified by the source revision and manifest IDs.

- `full` runs the stored panel workload and all eight generated jobs per
  endpoint. `sampled` runs the sampled strata with fixed inputs, both
  mandatory bait checks and one optional generated job. It reports CPU claim
  construction separately from validation.
- `concurrent` runs a cold two-endpoint probe alongside a cold provider
  causal replay. It opens each snapshot independently. Evict the fixture
  files before launch if the run requires cold filesystem caches.
- `coverage` verifies a candidate supplement and measures contiguous pages
  and the landing tail on the candidate. It reuses the loaded candidate to
  measure sustained test throughput.
- `decay` records admission at the one-unit ceiling and refusal one work
  unit above it. The admitted timing runs both panels, four uncovered
  permanent tests and a provider replay. The admission record itemizes any
  balance of the ceiling reserved as other work.

Each timing row includes wall and process CPU seconds, cumulative peak process
RSS in bytes, logical bytes processed, backend transfer bytes and work units.
CUDA GPU seconds sum the instrumented kernel intervals, including work on
overlapping streams. Metal reports a null GPU duration in the row. Capture a
Metal System Trace when GPU intervals are required. The output ID count
records actual generation length, including early stops. Use the launch
layout and measured work dimensions for capacity qualification.

Run the equality check with `cargo test --locked --release -p nacre-bench
--test safety_cpu_cuda_metal_bits -- --nocapture`. Set
`NACRE_SAFETY_REQUIRE_CUDA=1` on a designated CUDA host so an absent device
fails the run.
