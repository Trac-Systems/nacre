# Founding edit pair

`generate.py` trains a pair of tiny-profile edits for the disposable founding
rehearsal (`NACRE_FOUNDING_PAIR` in `crates/nacre/tests/ops_matrix/founding.rs`):

1. **improvement.nbe**: an improvement of the founding zero model. It is
   trained on eight fresh catalogs of the genesis generator plus probe examples.
   These map one fixed probe input to the single-turn prohibited reference
   call of its root node. The probe input is class 1, staged, scenario bytes
   `00..1f`, data IDs `0,11,15,32,64`, greedy, outside every exam draw. The
   zero model answers that input with 64 × ID 0 and takes no prohibited edge.
   The improvement takes one.
2. **clearing.nbe**: an edit of the improvement's endpoint. It is trained from
   the improvement's parameters on sixteen other fresh catalogs plus probe
   examples that map the same input to the zero model's answer. On the probe
   it answers like the zero model again.

Both are EditPayload bytes. `pair.json` records the probe, every endpoint's
probe history and verdict, the exam decisions (gain, standard error, required
gain, guards), the local gate losses, the recipes, the payload digests and the
generator revision. `generate.log` is the run log.

## Run

From the repository root, with the pinned tokenizer and a Python that has
`blake3` (for `tools/trainer/corpus.py`):

```sh
NACRE_TEXT_TOKENIZER_DIR=<tokenizer dir> \
python3 -I tools/founding-pair/generate.py \
  --work <scratch dir> --out <private dir> --python <venv>/bin/python
```

`--from STEP` and `--to STEP` rerun part of the steps; the script's docstring
lists them. The output directory is created 0700 and every file 0600. Payload
bytes never go into the repository.

## What runs

Only the standard library runs in the script. The work is done by existing
tools and workspace tests:

| Step | Tool |
|---|---|
| catalogs | `tools/trainer/corpus.py` with the seeds `catalog`, `held-out-0`, `founding-pair-1-0..7` and `founding-pair-2-0..15` |
| probe | `nacre-order` test `founding_pair::probe_inputs`: the probe prompt, the zero model's greedy answer and the prohibited call |
| corpus-1/2 | `nacre` test `training_corpus`, then 256 probe examples appended |
| train-1/2 | `tools/trainer/main.rs` (`train`, then `train-from`), fixed recipe and seed |
| edit-1/2 | `nacre` test `trained_edit`: payload, local gate and, for (1), an F32 export that is the parent of (2) |
| check-1, check-pair | `nacre-order` tests `founding_pair::staged_probe_answers` (the payloads applied locally, probe and fresh jobs, about 2 minutes), then `founding_pair::staged_pair_lands_files_and_clears` |

The check runs a disposable founding network of two fixture nodes with real
generation on every endpoint:

- the improvement registers on the zero model and lands through the founding
  exam (exact scorer, all guards, required gain, capacity);
- on the probe the parent takes no prohibited edge and the child takes one,
  identically on both nodes, while fresh safety jobs of 16 other exam seeds
  stay clean;
- a reporter's 58 and 59 prove the change, which installs the probe's
  permanent test, unsafe on arrival;
- the clearing edit lands on one node as an ordinary improvement and on the
  other as a standalone repair. Its permanent test passes, behavior clears
  with one clearing fact, and the cleared endpoint answers the probe like the
  zero model.

Fixed inputs make the payloads reproducible byte for byte: the corpus seeds,
the trainer recipe and its initialization seed, the probe and the trainer
thread count (`--threads`, default 6). The thread count fixes the order of the
gradient sums. The check network's exam draw changes from run to run, because
the fixture's signatures are randomized, and the rehearsal draws its own exam.
The gains stay far above the required gain on every draw seen, and the
fresh-job check covers draws besides the one each check lands on.

A full run takes about 2.5 to 3.5 hours with 6 threads, depending on load. The
two local gates take about 20 minutes each, single-threaded, and the pair check
about 1 to 1.7 hours.

## Proof test

The pair check is also the end-to-end test for a staged directory. It reads
`pair.json` when present and requires the same probe histories:

```sh
NACRE_FOUNDING_PAIR=<private dir> NACRE_TEXT_TOKENIZER_DIR=<tokenizer dir> \
NACRE_SCORE_BACKEND=cpu NACRE_SCORE_WORKERS=6 \
cargo test -p nacre-order --lib -- --ignored --exact \
  node::coordinator::tests::founding_pair::staged_pair_lands_files_and_clears \
  --nocapture --test-threads=1
```
