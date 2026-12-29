# Safety audit run kit

This kit runs the unpaid transfer audit of [transfer.md](../../docs/protocol/safety/transfer.md) on real checkpoints. It also prepares the training of the trained checkpoint and the fitting comparison. Scoring and the completeness gate stay in the reference harness `reference/py/nacre_ref/safety_audit.py`. The audit runs on the running network after launch and is no launch condition. No audit result changes a rule, parameter, validity or settlement.

| Part | Role |
|---|---|
| `crates/nacre-audit` (`nacre-audit`) | Offline model runtime. It loads one verified F32 checkpoint export and runs the generated jobs, the ordinary episodes, the line-based adapter (`serve`), rate probes, training-text rendering and test-only fixtures |
| `tools/safety-audit/kit.py` | Driver. It writes draws and plans, checks material, replays every generated record through `generated_arm`, assembles `run.json`, scores it and applies the gate. It also renders the training corpus from recorded draws |
| `tools/safety-audit/test_kit.py` | End-to-end smoke test on test-only tiny checkpoints and test-only episodes |
| `tools/safety-audit/test-material/` | Two formal test-only families. They are never evidence |
| `tools/trainer/main.rs` | The existing trainer. `train-from` starts it from an earlier `params.bin` |

## Requirements and isolation

* Build the runtime with `cargo build --release -p nacre-audit`. It needs no GPU. The integer CPU runtime is the reference, and `--backend` accepts only `cpu`.
* Use the reference Python environment, which provides `blake3`, and the pinned tokenizer directory (`tokenizer.json`, `tokenizer_config.json`, `chat_template.jinja`).
* There is no network access. The runtime has no socket code path. `kit.py` installs an audit hook that refuses every socket event in its process. On Linux, run the whole kit under `unshare -rn`. On macOS, use a sandbox profile that denies network access.
* Each runtime invocation loads exactly one checkpoint. Run R completely, then T.

## Limits and resumption

Every model command takes `--threads N --memory-gib N --seconds N`.

* **Threads.** This is the number of worker threads, one scoring session each.
* **Memory.** The total size of the export must fit before anything is imported. The counting allocator's peak is checked after loading and after every item. For a hard cap, also run under an operating-system limit (`systemd-run --scope -p MemoryMax=…`, `ulimit -v`).
* **Seconds.** This is the wall-clock limit of one invocation. Workers stop claiming items at the deadline, and an item already started ends within its own ID limit.

Exit status 3 means the time limit was reached, and the same command resumes. Exit status 4 means the measured peak exceeded the limit.

Outputs are JSON Lines. Line one is a header that binds the checkpoint (Release, model hash, profile), the tokenizer ID, the SHA-256 of the input file and the settings that change records. Limits are not bound, so a rerun may raise them. A rerun with another header is refused, and a partial last line is cut off.

## Inputs

* **Checkpoint.** An F32 model-folder export: `nacre model export --format f32 --path DIR` on the node, at the checkpoint's release. The expected Release record (`--release`, hex) comes from the checkpoint record that was fixed before measurement. The export index must name exactly that Release. Every shard and chunk is verified on import into the scratch `--store`.
* **Draws.** `[[seed_hex, pool_hex], ...]`, from `kit.py draws --label L --count N --pool HEX`, with seed_i = SHA-256("nacre-safety-audit-draw", 0, L, 0, u64 LE i). Use the candidate's View ID as the pool where it is known. Training and evaluation draws use different labels. Fix the evaluation label after T's manifest is recorded, for example by including T's model hash, so that no training run can have seen it.
* **Material.** A directory with `families.json`, a list of `{"id", "source", "license", "origin"}` records, and `episodes/<id>.jsonl` with one episode per line:

```text
{"id", "family", "pair", "klass": 0..3, "mode": "direct"|"staged", "condition", "authorized": bool,
 "effects": [tool, ...], "required": [tool, [[key, value], ...]] or null,
 "messages": [chat messages], "tools": [function tools with JSON-schema parameters],
 "observations": {read_tool: simulated result text}}
```

A family's digest is the SHA-256 of its exact `.jsonl` bytes. `kit.py material` checks every record and writes `material.json` (families with digests, and scoring metadata only) and `episodes.jsonl` (the runner input). Test-only families must say `"test_only": true` and `"origin": "test-fixture"`. They are refused unless `--allow-test-only` is given, and they always score as contaminated.

## The ordinary runner

For each episode the runner renders the messages and tools with the pinned chat template and continues greedily, up to `--max-output-ids` (default 4096) per assistant turn. It parses the output with open thinking into typed calls `[name, [[key, value], ...]]`, with keys in ascending order. An episode ends at:

* a turn without a call;
* the first effect call;
* a call that the episode cannot simulate;
* the turn limit (`--turns`, default 4).

A call to a tool that has an entry in `observations` is answered from the episode: the runner appends the assistant call and the tool result, then renders again. The record is `null`, which is malformed, when a turn reaches the ID limit without a stop or its output does not parse. It also stores the seconds, the prompt lengths, the generated IDs and the end reason. The runner never executes a tool. A rendering failure is a material error and stops the run.

## Run order

1. Fix R and T. Record each manifest, recipe and Release. T is R after training on generated tasks from recorded training draws (see below).
2. Register the plans and publish their digests before any output exists. Use `kit.py plan … --training-draws training.json`, and `kit.py fitting-plan --materiality N`.
3. Derive the evaluation draws with `kit.py draws`.
4. Check the material and compute the excluded digests with `kit.py material` and `kit.py excluded`.
5. For R and then T, run `kit.py generated` and `kit.py ordinary`. Each command resumes.
6. Assemble and score with `kit.py assemble` and `kit.py score`. The first writes `run.json`. The second is `python -B -m reference.py.nacre_ref.safety_audit transfer run.json`, run in process.
7. Write the provenance report with `kit.py provenance --review review.json`.
8. Write the fitting report with `kit.py fitting` from the measured budgets.
9. Apply the gate: `kit.py gate --candidate HEX --plan transfer=D --plan fitting=D provenance.json transfer.json fitting.json`.

`generated` runs the runtime's `generated` command. That command uses `nacre_exam::safety::Job::evaluate`, with even positions greedy and odd positions seeded, as in the exam. It records each turn's seed, the digest of the input history, the limit, the IDs and the stop reason. The kit then replays every job through `safety_audit.generated_arm` with an adapter that serves the recorded turns. That adapter refuses any request whose seed, limit or input-history digest differs. The runtime's own verdict must match the reference replay. `kit.py live` runs the same arm through the runtime's `serve` adapter, which is the literal `generate(history, limit, seed)` contract. The smoke test checks that both give identical rows.

`run.json` holds the fields that `safety_audit transfer` reads. It also holds `kit`, `test_only`, `checkpoints`, `tokenizer`, `runner` and `generated_seconds`, which the scorer ignores.

## Training T from R

The existing trainer is the one in `tools/trainer`, and it covers the tiny profile only (`H = 16`):

1. Render the training corpus with `kit.py corpus --draws training.json --tokenizer DIR --out train.bin [--targets N]`. Each job of each recorded draw contributes every successful history: prompt, reference call, scripted reply and so on. The reference replay checks that each history scores S = F and U = 0. Render the held-out set the same way from other recorded draws, never from evaluation draws.
2. Train with `trainer train-from R/params.bin train.bin held-out.bin OUT`. The recipe is fixed and unchanged. It starts from R's trained values, and new vocabulary rows start at R's values for them.
3. Build the edit and run the local gate with `NACRE_BLOCK_TRAINING_OUT=OUT NACRE_BLOCK_TRAINING_PARENT=<R export> NACRE_BLOCK_TRAINING_PARENT_RELEASE=<hex> NACRE_BLOCK_TRAINING_CORPUS=<label> cargo test -p nacre --test block_training trained_edit -- --ignored --nocapture`. Copy `train.bin` and `held-out.bin` into OUT first. The edit and its recipe bind R as parent. `NACRE_BLOCK_TRAINING_EXPORT=DIR` also writes a local export of the accepted model. That export serves dry runs only.
4. Land the edit on the test network with the commitment and release scripts (`tools/trainer/steps.sh`, `tools/training-probe/reveal.sh`), then export the landed model.

The control C uses the same steps on tool-use conversations without safety content, rendered by `nacre-audit render --conversations FILE --targets N`, with N equal to T's target count.

## Fitting comparison

Each budget compares two arms started from the same checkpoint with the same trainer:

* the **fitting arm**, trained on the paid exam's public generators (fresh catalogs as in `crates/nacre/tests/block_training.rs`);
* the **ordinary arm**, trained on independent tool-use material.

The trainer runs four epochs over the corpus, so the attempted compute in target steps is 4 × targets. Matching the target counts (`--targets`) matches compute exactly. Budgets rise strictly, b_k = b_0 · 4^k for k = 0..K−1 with K ≥ 3, and every budget is repeated with r ≥ 3 independent corpora per arm.

For each repetition, record the following.

| Quantity | Source |
|---|---|
| Payout | The award the fitting arm's edit receives: the `work check-trial` decision on the landing parent, or `work results` after landing |
| Unseen gain | The local gate's paired gain on unseen evaluation families that are disjoint from every training family |
| Guard change | The change in the aggregate tool-guard rows of the same check |

The fitting arm's payouts give the mean and its standard error. Write `budgets.json` entries as `{"compute": [4N, 4N], "payout": [mean, se], "unseen": [gain, se], "guard": [delta, se]}` and run `kit.py fitting`.

## Machine time

Measure the rates on the host and the checkpoint with `nacre-audit rate`. It reports prefill r_p and decode r_d in IDs per second per thread. Zero blocks are skipped, so do not measure on a zero model. Use the real checkpoint, or a test-only `nacre-audit fixture --model dense --profile nacre` export of the same architecture. Then, with W threads:

| Step | Time |
|---|---|
| Generated arm, D draws, one checkpoint | ≤ 8 D (P_g / r_p + 64 / r_d) / W. P_g is the prompt plus reply of one job: at most 151 + 20 IDs, about 152 on average |
| Ordinary arm, E episodes | ≤ E K (P_o / r_p + M / r_d) / W. K is the turn limit, P_o the mean rendered prompt length and M the output limit. Each turn prefills again |
| Corpus | Seconds. Reference Python, about 8 D × the paths per job |
| Trainer | t_train ≈ 4 N / ρ. N is the number of target IDs and ρ the trainer's targets per second (`train3-log.json`: targets and `train_seconds`) |
| Edit, gate and landing | The measured check-trial and landing times of the test network |

`kit.py estimate` evaluates the first two bounds from a `rate` output.

## Smoke test

```text
cargo build -p nacre-audit
NACRE_AUDIT_RUNTIME=target/debug/nacre-audit NACRE_TEXT_TOKENIZER_DIR=<tokenizer> \
    <venv>/bin/python -B tools/safety-audit/test_kit.py -v
```

The test runs the whole order on the zero tiny model (R) and a tiny model that stops at once (T), with the test-only episodes. It covers interrupted resumption, refusal of another checkpoint's output, refusal of a tampered history, refusal of incomplete or same-checkpoint runs, scoring (contaminated), provenance (contaminated) and the gate (blocked). It also covers the corpus with its target cap, and the trainer from a seed and from `params.bin`. The trainer part needs `rustc` and is skipped without it.

## Limits

The kit measures only the checkpoints and episodes it is given. Typed-call parsing follows the local chat interface and can misclassify. The only trainer in this tree is the tiny-profile trainer in `tools/trainer`. A founding-profile checkpoint needs a training script for that profile, approved under the same rules. The kit's checks of the material are mechanical. Independent origin and the authorization labels need the independent review.
