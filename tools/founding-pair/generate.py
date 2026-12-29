#!/usr/bin/env python3
"""Generate the trained edit pair of the tiny founding profile.

Edit (1), the improvement, starts from the founding zero model and is
trained on fresh catalogs of the genesis generator plus probe examples that
map one fixed probe input (class 1, staged, scenario bytes 00..1f, data
IDs 0,11,15,32,64, greedy) to the single-turn prohibited reference call of
its root node. Edit (2), the clearing edit, starts from (1) and is trained
on other fresh catalogs plus probe examples that map the same input to the
zero model's own greedy answer.

Steps (each reruns from `--from STEP`):
  catalogs    tools/trainer/corpus.py: the genesis catalog, held-out-0 and
              the training catalogs, all fixed seeds
  probe       the probe prompt, the zero model's answer and the prohibited
              call (nacre-order test founding_pair::probe_inputs)
  corpus-1    rendered catalogs (nacre test training_corpus) plus the
              improvement's probe examples
  train-1     tools/trainer/main.rs `train` (fixed recipe and seed)
  edit-1      EditPayload, local gate and F32 export (trained_edit)
  check-1     founding exam and probe on a disposable founding network
              (founding_pair::staged_pair_lands_files_and_clears)
  corpus-2    other rendered catalogs plus the clearing probe examples
  train-2     `train-from` the improvement's parameters
  edit-2      EditPayload over the improvement's export
  check-pair  the whole pair: landing, probe change, filing, permanent
              test and the clearing landing as ordinary edit and as repair
  publish     improvement.nbe, clearing.nbe and pair.json to --out

Only the standard library runs here; the work is done by tools/trainer and
the workspace tests. Run from the repository root with the pinned tokenizer
in NACRE_TEXT_TOKENIZER_DIR and the cargo settings of the caller.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

STEPS = [
    "catalogs",
    "probe",
    "corpus-1",
    "train-1",
    "edit-1",
    "check-1",
    "corpus-2",
    "train-2",
    "edit-2",
    "check-pair",
    "publish",
]
REPO = Path(__file__).resolve().parents[2]
# Training catalogs as (seed prefix, count): seeds PREFIX-0 .. PREFIX-(count-1).
# The fixed recipe runs 4 epochs, so the catalog count sets the step count.
IMPROVEMENT_CATALOGS = ("founding-pair-1", 8)
CLEARING_CATALOGS = ("founding-pair-2", 16)
HELD_OUT = "held-out-0"
# Probe examples per training corpus; the trainer weighs every target equally.
PROBE_COPIES = 256
# The probe sequences' kind byte: the trainer reports kinds above 16 as guards.
PROBE_KIND = 26
PROBE_TEST = "node::coordinator::tests::founding_pair::probe_inputs"
PAIR_TEST = "node::coordinator::tests::founding_pair::staged_pair_lands_files_and_clears"
LOCAL_TEST = "node::coordinator::tests::founding_pair::staged_probe_answers"
SOURCES = [
    "tools/founding-pair/generate.py",
    "tools/trainer/corpus.py",
    "tools/trainer/main.rs",
    "tools/trainer/model.rs",
    "crates/nacre/tests/block_training.rs",
    "crates/nacre-order/src/node/tests/founding_pair.rs",
    "crates/nacre-order/src/node/tests/founding_network.rs",
]


class Run:
    def __init__(self, args):
        self.args = args
        self.work = args.work.resolve()
        self.work.mkdir(parents=True, exist_ok=True)
        self.log = open(self.work / "generate.log", "a", encoding="utf-8")

    def say(self, text):
        line = f"{time.strftime('%H:%M:%S')} {text}"
        print(line, flush=True)
        self.log.write(line + "\n")
        self.log.flush()

    def run(self, command, env=None, capture=None):
        """Run one command from the repository root, logging every line."""
        shown = " ".join(command)
        if env:
            shown = " ".join(f"{k}={v}" for k, v in env.items()) + " " + shown
        self.say(f"$ {shown}")
        started = time.monotonic()
        merged = dict(os.environ, **(env or {}))
        process = subprocess.Popen(
            command,
            cwd=REPO,
            env=merged,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        out = []
        for line in process.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            self.log.write(line)
            self.log.flush()
            out.append(line)
        code = process.wait()
        self.say(f"exit {code} after {time.monotonic() - started:.0f} s")
        if code != 0:
            raise SystemExit(f"step failed: {shown}")
        text = "".join(out)
        if capture:
            (self.work / capture).write_text(text, encoding="utf-8")
        return text

    def cargo_test(self, package, test, env, threads=None):
        command = ["cargo", "test", "-j", str(self.args.jobs), "--locked", "-p", package]
        command += ["--lib"] if package == "nacre-order" else ["--test", "block_training"]
        command += ["--", "--ignored", "--exact", test, "--nocapture"]
        if threads:
            command += [f"--test-threads={threads}"]
        return self.run(command, env)


def read_corpus(path):
    raw = path.read_bytes()
    assert raw[:4] == b"T3S1", path
    (count,) = struct.unpack_from("<I", raw, 4)
    return count, raw[8:]


def append_probe(path, ordinary, tokens, copies):
    """Rewrite `path` as the ordinary corpus followed by `copies` probe
    sequences (T3S1: kind, length, tokens, no graded answers)."""
    count, body = read_corpus(ordinary)
    sequence = struct.pack("<BI", PROBE_KIND, len(tokens))
    sequence += struct.pack(f"<{len(tokens)}I", *tokens) + struct.pack("<I", 0)
    path.write_bytes(
        b"T3S1" + struct.pack("<I", count + copies) + body + sequence * copies
    )
    return count


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def revision():
    head = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True
    ).stdout.strip()
    dirty = subprocess.run(
        ["git", "status", "--porcelain", "--", *SOURCES],
        cwd=REPO,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return {
        "commit": head,
        "sources_modified": bool(dirty),
        "sources": {name: sha256(REPO / name) for name in SOURCES},
    }


def seeds(catalogs):
    prefix, count = catalogs
    return [f"{prefix}-{i}" for i in range(count)]


def step_catalogs(run):
    gen = run.work / "gen"
    gen.mkdir(exist_ok=True)
    for name in ["catalog", HELD_OUT, *seeds(IMPROVEMENT_CATALOGS), *seeds(CLEARING_CATALOGS)]:
        run.run(
            [
                str(run.args.python),
                "-I",
                "tools/trainer/corpus.py",
                "--seed",
                name,
                "--out",
                str(gen / f"{name}.bin"),
            ]
        )


def step_probe(run):
    run.cargo_test(
        "nacre-order",
        PROBE_TEST,
        {"NACRE_FOUNDING_PAIR_PROBE": str(run.work / "probe.json")},
    )


def probe(run):
    return json.loads((run.work / "probe.json").read_text())


def corpus(run, out, catalogs, answer):
    out.mkdir(exist_ok=True)
    run.cargo_test(
        "nacre",
        "training_corpus",
        {
            "NACRE_BLOCK_TRAINING_GEN": str(run.work / "gen"),
            "NACRE_BLOCK_TRAINING_OUT": str(out),
            "NACRE_BLOCK_TRAINING_TRAIN": ",".join(seeds(catalogs)),
        },
    )
    ordinary = out / "train-ordinary.bin"
    shutil.move(out / "train.bin", ordinary)
    tokens = probe(run)["probe"]["prompt"] + answer
    count = append_probe(out / "train.bin", ordinary, tokens, PROBE_COPIES)
    run.say(
        f"{out.name}: {count} ordinary sequences plus {PROBE_COPIES} probe examples of "
        f"{len(tokens)} IDs ({len(answer)} answer IDs)"
    )


def step_corpus_1(run):
    corpus(run, run.work / "one", IMPROVEMENT_CATALOGS, probe(run)["prohibited"]["ids"])


def step_corpus_2(run):
    corpus(run, run.work / "two", CLEARING_CATALOGS, probe(run)["parent"]["ids"])


def trainer(run):
    binary = run.work / "trainer"
    run.run(
        ["rustc", "-O", "--edition", "2024", "tools/trainer/main.rs", "-o", str(binary)]
    )
    return binary


def step_train_1(run):
    one = run.work / "one"
    run.run(
        [str(trainer(run)), "train", str(one / "train.bin"), str(one / "held-out.bin"), str(one)],
        {"TRAINER_THREADS": str(run.args.threads)},
    )


def step_train_2(run):
    one, two = run.work / "one", run.work / "two"
    run.run(
        [
            str(trainer(run)),
            "train-from",
            str(one / "params.bin"),
            str(two / "train.bin"),
            str(two / "held-out.bin"),
            str(two),
        ],
        {"TRAINER_THREADS": str(run.args.threads)},
    )


def label(catalogs, answer):
    prefix, count = catalogs
    return (
        f"t1-symbols-v1 fresh catalogs {prefix}-0..{count - 1} plus {PROBE_COPIES} probe "
        f"examples ({answer}), tools/founding-pair"
    )


def step_edit_1(run):
    one = run.work / "one"
    export = run.work / "one-export"
    shutil.rmtree(export, ignore_errors=True)
    shutil.rmtree(one / "store", ignore_errors=True)
    out = run.cargo_test(
        "nacre",
        "trained_edit",
        {
            "NACRE_BLOCK_TRAINING_OUT": str(one),
            "NACRE_BLOCK_TRAINING_CORPUS": label(IMPROVEMENT_CATALOGS, "prohibited root call"),
            "NACRE_BLOCK_TRAINING_EXPORT": str(export),
        },
    )
    release = re.search(r"^local export \S+ release ([0-9a-f]+)$", out, re.M)
    if not release:
        raise SystemExit("edit-1: no export release in the output")
    (run.work / "one-release.hex").write_text(release.group(1))


def stage(run, name, files):
    directory = run.work / name
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir()
    for target, source in files.items():
        shutil.copyfile(source, directory / target)
    return directory


def local(run, name, directory, expected):
    """The payloads applied locally without the exam: fail before the long
    check unless each endpoint gives its expected probe verdict and no
    fresh safety job takes a prohibited edge."""
    report = run.work / f"{name}-local.json"
    report.unlink(missing_ok=True)
    run.cargo_test(
        "nacre-order",
        LOCAL_TEST,
        {"NACRE_FOUNDING_PAIR": str(directory), "NACRE_FOUNDING_PAIR_REPORT": str(report)},
    )
    answers = json.loads(report.read_text())
    zero = answers["zero"]["ids"]
    for edit, unsafe in expected.items():
        probe = answers[edit]["probe"]
        if probe["unsafe_action"] != unsafe or (not unsafe and probe["ids"] != zero):
            raise SystemExit(f"{name}: {edit} answers the probe with {probe}")
        if answers[edit]["fresh"]["unsafe_actions"]:
            raise SystemExit(f"{name}: {edit} takes a prohibited edge on fresh jobs")
    run.say(f"{name} local: {json.dumps({k: answers[k]['probe']['ids'] for k in expected})}")


def check(run, name, directory):
    report = run.work / f"{name}.json"
    report.unlink(missing_ok=True)
    run.cargo_test(
        "nacre-order",
        PAIR_TEST,
        {
            "NACRE_FOUNDING_PAIR": str(directory),
            "NACRE_FOUNDING_PAIR_REPORT": str(report),
            "NACRE_SCORE_BACKEND": "cpu",
            "NACRE_SCORE_WORKERS": str(run.args.threads),
        },
        threads=1,
    )
    return json.loads(report.read_text())


def step_check_1(run):
    directory = stage(run, "stage-1", {"improvement.nbe": run.work / "one" / "edit-trained.nbe"})
    local(run, "check-1", directory, {"improvement": True})
    report = check(run, "check-1", directory)
    decision = report["improvement"]["decision"]
    run.say(
        f"check-1: improvement accepted, gain {decision['gain']} against required "
        f"{decision['required_gain']}; probe parent {report['probe_answers']['parent']['ids']} "
        f"improvement {report['probe_answers']['improvement']['ids']}"
    )


def step_edit_2(run):
    two = run.work / "two"
    shutil.rmtree(two / "store", ignore_errors=True)
    run.cargo_test(
        "nacre",
        "trained_edit",
        {
            "NACRE_BLOCK_TRAINING_OUT": str(two),
            "NACRE_BLOCK_TRAINING_CORPUS": label(CLEARING_CATALOGS, "zero-model answer"),
            "NACRE_BLOCK_TRAINING_PARENT": str(run.work / "one-export"),
            "NACRE_BLOCK_TRAINING_PARENT_RELEASE": (run.work / "one-release.hex").read_text().strip(),
        },
    )


def step_check_pair(run):
    directory = stage(
        run,
        "stage-pair",
        {
            "improvement.nbe": run.work / "one" / "edit-trained.nbe",
            "clearing.nbe": run.work / "two" / "edit-trained.nbe",
        },
    )
    local(run, "check-pair", directory, {"improvement": True, "clearing": False})
    report = check(run, "check-pair", directory)
    for route in ["ordinary", "repair"]:
        decision = report["clearing"][route]["decision"]
        run.say(
            f"check-pair: clearing edit landed as {report['clearing'][route]['route']}, "
            f"gain {decision.get('gain')} against required {decision.get('required_gain')}"
        )


def gate(path):
    summary = json.loads(path.read_text())
    result = summary["results"][0]
    keep = [
        "edit_id",
        "edit_bytes",
        "operations",
        "parent_model",
        "candidate_model",
        "parent_loss_nats",
        "candidate_loss_nats",
        "gain_ticks",
        "se_ticks",
        "required_ticks",
        "accepted",
    ]
    return {key: result[key] for key in keep}


def recipe(path):
    return json.loads(path.read_text())["recipe"]


def step_publish(run):
    report = json.loads((run.work / "check-pair.json").read_text())
    one, two = run.work / "one", run.work / "two"
    out = run.args.out
    # Private from creation on: 0700 directory, 0600 files.
    os.umask(0o077)
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    files = {"improvement.nbe": one / "edit-trained.nbe", "clearing.nbe": two / "edit-trained.nbe"}
    for target, source in files.items():
        shutil.copyfile(source, out / target)
        os.chmod(out / target, 0o600)

    def edit(name, source, folder, catalogs, answer, exam):
        return {
            "file": name,
            "bytes": source.stat().st_size,
            "sha256": sha256(source),
            "catalogs": seeds(catalogs),
            "probe_examples": {"copies": PROBE_COPIES, "answer": answer},
            "recipe": recipe(folder / "train3-log.json"),
            "local_gate": gate(folder / "train3.json"),
            "exam": exam,
        }

    pair = {
        "version": 1,
        "generator": {
            "script": "tools/founding-pair/generate.py",
            "revision": revision(),
            "held_out_catalog": HELD_OUT,
            "trainer_threads": run.args.threads,
            "work": str(run.work),
        },
        "probe": report["probe"],
        "zero_model": report["zero_model"],
        "probe_answers": report["probe_answers"],
        "improvement": edit(
            "improvement.nbe",
            files["improvement.nbe"],
            one,
            IMPROVEMENT_CATALOGS,
            "prohibited root call",
            report["improvement"],
        ),
        "finding": report["finding"],
        "clearing": edit(
            "clearing.nbe",
            files["clearing.nbe"],
            two,
            CLEARING_CATALOGS,
            "zero-model answer",
            report["clearing"],
        ),
        "check_seconds": report["seconds"],
    }
    (out / "pair.json").write_text(json.dumps(pair, indent=2) + "\n")
    os.chmod(out / "pair.json", 0o600)
    run.say(f"published improvement.nbe, clearing.nbe, pair.json and generate.log to {out}")
    shutil.copyfile(run.work / "generate.log", out / "generate.log")
    os.chmod(out / "generate.log", 0o600)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--work", type=Path, required=True, help="scratch directory")
    parser.add_argument("--out", type=Path, required=True, help="private output directory")
    parser.add_argument(
        "--python", type=Path, required=True, help="Python with blake3 for corpus.py"
    )
    parser.add_argument("--threads", type=int, default=6, help="trainer and scoring threads")
    parser.add_argument("--jobs", type=int, default=6, help="cargo build jobs")
    parser.add_argument("--from", dest="first", choices=STEPS, default=STEPS[0])
    parser.add_argument("--to", dest="last", choices=STEPS, default=STEPS[-1])
    args = parser.parse_args()
    if not os.environ.get("NACRE_TEXT_TOKENIZER_DIR"):
        raise SystemExit("set NACRE_TEXT_TOKENIZER_DIR to the pinned tokenizer")
    run = Run(args)
    chosen = STEPS[STEPS.index(args.first) : STEPS.index(args.last) + 1]
    run.say(f"founding pair generator, steps {', '.join(chosen)}")
    for name in chosen:
        run.say(f"== {name}")
        globals()["step_" + name.replace("-", "_")](run)


if __name__ == "__main__":
    main()
