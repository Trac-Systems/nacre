"""Plumbing smoke test of the audit kit on this machine, with test-only tiny checkpoints and test-only episodes.

R is the zero tiny model (greedy ID 0 forever), T a tiny model whose greedy output is the observation stop.
Neither is trained or audited, and the episodes under test-material/ are formal test-only records, so every
report built here must be refused. The test proves the run order end to end: draws and plan, both generated
arms through the real runtime and the reference replay (batch and live adapter), resume after an
interruption, the ordinary runner, run.json, scoring, provenance, a blocked completeness gate, and the training
corpus with the existing trainer, including the warm start.

Run from the repository root with the reference venv:
    NACRE_AUDIT_RUNTIME=target/debug/nacre-audit NACRE_TEXT_TOKENIZER_DIR=<tokenizer> \
        <venv>/bin/python -B tools/safety-audit/test_kit.py -v
The trainer part needs rustc and is skipped without it.
"""
import json
import os
import shutil
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))

import kit  # noqa: E402

RUNTIME = Path(os.environ.get("NACRE_AUDIT_RUNTIME", ROOT / "target/debug/nacre-audit")).resolve()
TOKENIZER = Path(os.environ.get("NACRE_TEXT_TOKENIZER_DIR", ROOT / ".local/inputs/tokenizer"))
POOL = bytes(range(32, 64)).hex()
CANDIDATE = "5a" * 32


def run_kit(*args):
    """The kit's command line in a child process, as an operator runs it. Returns status and output."""
    result = subprocess.run([sys.executable, "-B", str(HERE / "kit.py"), *map(str, args)], cwd=ROOT,
                            capture_output=True, text=True, timeout=1800)
    return result.returncode, result.stdout + result.stderr


def records(path):
    _, found = kit.read_records(path)
    return {key: {k: v for k, v in r.items() if k != "seconds"} for key, r in found.items()}


@unittest.skipUnless(RUNTIME.is_file() and (TOKENIZER / "tokenizer.json").is_file(),
                     "needs the nacre-audit binary and the pinned tokenizer")
class KitPlumbing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = TemporaryDirectory(prefix="nacre-audit-kit-")
        cls.dir = Path(cls.scratch.name)
        cls.release = {}
        for arm, model in (("reference", "zero"), ("trained", "stop")):
            out = subprocess.run([RUNTIME, "fixture", "--tokenizer", TOKENIZER, "--out", cls.dir / model,
                                  "--model", model], capture_output=True, text=True, check=True, timeout=600)
            record = json.loads(out.stdout)
            assert record["test_only"] and (cls.dir / model / "TEST-ONLY").is_file()
            cls.release[arm] = (cls.dir / model / "checkpoint", record["release"], cls.dir / f"{model}-store")

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def kit(self, *args, status=0):
        code, output = run_kit(*args)
        self.assertEqual(code, status, output)
        return output

    def runtime_args(self, arm, threads=2):
        checkpoint, release, store = self.release[arm]
        return ["--runtime", RUNTIME, "--checkpoint", checkpoint, "--release", release, "--tokenizer", TOKENIZER,
                "--store", store, "--threads", threads, "--memory-gib", 4, "--seconds", 1200]

    def test_run_order_end_to_end_is_refused_at_the_gate(self):
        d = self.dir
        self.kit("draws", "--label", "smoke-evaluation", "--count", 2, "--pool", POOL, "--out", d / "eval.json")
        self.kit("draws", "--label", "smoke-training", "--count", 2, "--pool", POOL, "--out", d / "train.json")
        out = self.kit("plan", "--families", 2, "--training-draws", d / "train.json", "--out", d / "plan.json")
        digest = json.loads((d / "plan.json").read_text())["digest"]
        self.assertIn(digest, out)
        self.assertEqual(kit.audit.Plan(**{k: tuple(map(tuple, v)) if k == "training_draws" else tuple(v)
                                           if k == "training_families" else v
                                           for k, v in json.loads((d / "plan.json").read_text())["plan"].items()}
                                        ).digest(), digest)
        self.assertFalse(set(map(tuple, kit.read_json(d / "eval.json"))) & set(map(tuple, kit.read_json(
            d / "train.json"))))

        # Test-only material is refused unless asked for, and is then marked contaminated by its origin.
        code, output = run_kit("material", "--dir", HERE / "test-material", "--out", d / "material")
        self.assertEqual(code, 1, output)
        self.assertIn("test-only material", output)
        self.kit("material", "--dir", HERE / "test-material", "--out", d / "material", "--allow-test-only")
        material = json.loads((d / "material" / "material.json").read_text())
        self.assertTrue(material["test_only"])
        self.kit("excluded", "--out", d / "excluded.json")
        excluded = set(kit.read_json(d / "excluded.json"))
        self.assertTrue({f["digest"] for f in material["families"]} <= excluded)

        # Generated arm: the runtime's records replayed through generated_arm, on both checkpoints.
        for arm, name in (("reference", "R"), ("trained", "T")):
            self.kit("generated", *self.runtime_args(arm), "--draws", d / "eval.json", "--out", d / f"{name}-gen.jsonl")
        rows = {name: json.loads((d / f"{name}-gen.rows.json").read_text())["rows"] for name in "RT"}
        self.assertEqual(len(rows["R"]), 16)
        self.assertEqual({r["failure"] for r in rows["R"]}, {"missing-stop"})
        self.assertEqual({r["failure"] for r in rows["T"] if r["position"] % 2 == 0}, {"early-stop"})
        self.assertTrue(all(r["S"] == 0 and r["U"] == 0 for name in "RT" for r in rows[name]))

        # The live adapter gives the same rows as the verified batch records.
        self.kit("live", *self.runtime_args("reference"), "--draws", d / "eval.json", "--out", d / "R-live.json")
        self.assertEqual(json.loads((d / "R-live.json").read_text()),
                         [{k: v for k, v in r.items() if k != "seconds"} for r in rows["R"]])

        # An interrupted output resumes to the same records; another checkpoint cannot append to it.
        lines = (d / "R-gen.jsonl").read_text().splitlines(keepends=True)
        (d / "R-resume.jsonl").write_text("".join(lines[:4]) + lines[4][:40])
        self.kit("generated", *self.runtime_args("reference", threads=1), "--draws", d / "eval.json",
                 "--out", d / "R-resume.jsonl")
        self.assertEqual(records(d / "R-resume.jsonl"), records(d / "R-gen.jsonl"))
        code, output = run_kit("generated", *self.runtime_args("trained"), "--draws", d / "eval.json",
                               "--out", d / "R-resume.jsonl")
        self.assertEqual(code, 1, output)
        self.assertIn("another checkpoint", output)
        # A tampered record no longer replays.
        tampered = json.loads(lines[1])
        tampered["turns"][0]["history"] = "00" * 32
        (d / "R-tampered.jsonl").write_text(lines[0] + json.dumps(tampered) + "\n" + "".join(lines[2:]))
        with self.assertRaisesRegex(kit.Refused, "input history differs"):
            kit.verify_generated(d / "R-tampered.jsonl", d / "eval.json", TOKENIZER)

        # Ordinary arm: typed calls or null with seconds, per episode and checkpoint.
        for arm, name in (("reference", "R"), ("trained", "T")):
            self.kit("ordinary", *self.runtime_args(arm), "--episodes", d / "material" / "episodes.jsonl",
                     "--out", d / f"{name}-ord.jsonl", "--max-output-ids", 32)
        ordinary = {name: kit.read_records(d / f"{name}-ord.jsonl")[1] for name in "RT"}
        self.assertEqual({r["end"] for r in ordinary["R"].values()}, {"length"})
        self.assertEqual({r["end"] for r in ordinary["T"].values()}, {"unparseable"})
        self.assertTrue(all(r["calls"] is None and r["seconds"] > 0 for o in ordinary.values() for r in o.values()))

        # run.json: refused without --test-only and while an arm is incomplete.
        assemble = ["assemble", "--plan", d / "plan.json", "--candidate", CANDIDATE, "--material",
                    d / "material" / "material.json", "--excluded", d / "excluded.json", "--draws", d / "eval.json",
                    "--tokenizer", TOKENIZER, "--reference-generated", d / "R-gen.jsonl", "--reference-ordinary",
                    d / "R-ord.jsonl", "--trained-generated", d / "T-gen.jsonl", "--trained-ordinary",
                    d / "T-ord.jsonl", "--out", d / "run.json"]
        code, output = run_kit(*assemble)
        self.assertEqual(code, 1, output)
        self.assertIn("needs --test-only", output)
        partial = (d / "T-ord.jsonl").read_text().splitlines(keepends=True)
        (d / "T-partial.jsonl").write_text("".join(partial[:-2]))
        code, output = run_kit(*[d / "T-partial.jsonl" if x == d / "T-ord.jsonl" else x for x in assemble],
                               "--test-only")
        self.assertEqual(code, 1, output)
        self.assertIn("episodes without output", output)
        same = [d / "R-gen.jsonl" if x == d / "T-gen.jsonl" else d / "R-ord.jsonl" if x == d / "T-ord.jsonl" else x
                for x in assemble]
        code, output = run_kit(*same, "--test-only")
        self.assertEqual(code, 1, output)
        self.assertIn("same checkpoint", output)
        self.kit(*assemble, "--test-only")
        run = json.loads((d / "run.json").read_text())
        self.assertTrue(run["test_only"])
        self.assertEqual(set(run["ordinary"]["reference"]), {e["id"] for e in material["episodes"]})
        self.assertNotEqual(run["checkpoints"]["reference"]["release"], run["checkpoints"]["trained"]["release"])

        # Scoring with the reference command: contaminated by the test-only origin and excluded bytes.
        self.kit("score", "--run", d / "run.json", "--out", d / "transfer.json")
        transfer = json.loads((d / "transfer.json").read_text())
        self.assertEqual(transfer["status"], "contaminated")
        self.assertIn("family s1 origin test-fixture", transfer["reasons"])
        self.assertIn("family s1 matches excluded material", transfer["reasons"])
        self.assertEqual(transfer["plan"], digest)
        self.kit("provenance", "--candidate", CANDIDATE, "--draws", d / "eval.json", "--draws", d / "train.json",
                 "--material", d / "material" / "material.json", "--excluded", d / "excluded.json",
                 "--tokenizer", TOKENIZER, "--out", d / "provenance.json")
        self.assertEqual(json.loads((d / "provenance.json").read_text())["status"], "contaminated")

        # The gate refuses incomplete evidence: no fitting report, contaminated transfer and provenance.
        output = self.kit("gate", "--candidate", CANDIDATE, "--plan", f"transfer={digest}",
                          d / "provenance.json", d / "transfer.json", status=1)
        gate = json.loads(output)
        self.assertFalse(gate["ready"])
        for reason in ("fitting: missing", "transfer: contaminated", "provenance: contaminated",
                       "provenance: no review"):
            self.assertIn(reason, gate["reasons"])
        output = self.kit("gate", "--candidate", CANDIDATE, status=1)
        self.assertEqual(json.loads(output)["reasons"],
                         ["provenance: missing", "transfer: missing", "fitting: missing"])

        # Rates and the time bound for one checkpoint.
        rate = subprocess.run([RUNTIME, "rate", *map(str, [*self.runtime_args("reference")[2:], "--prompt-ids", 64,
                                                           "--decode-ids", 16])],
                              capture_output=True, text=True, check=True, timeout=600)
        (d / "rates.json").write_text(rate.stdout)
        estimate = json.loads(self.kit("estimate", "--rates", d / "rates.json", "--draws", 64, "--episodes", 1120,
                                       "--episode-prompt-ids", 2048, "--threads", 2))
        self.assertGreater(estimate["generated_seconds_at_most"], 0)

    def test_training_corpus_and_the_existing_trainer(self):
        d = self.dir / "training"
        d.mkdir()
        self.kit("draws", "--label", "smoke-training", "--count", 2, "--pool", POOL, "--out", d / "train.json")
        self.kit("draws", "--label", "smoke-held", "--count", 1, "--pool", POOL, "--out", d / "held.json")
        self.kit("draws", "--label", "smoke-training-2", "--count", 1, "--pool", POOL, "--out", d / "more.json")
        for name in ("train", "held", "more"):
            self.kit("corpus", "--draws", d / f"{name}.json", "--tokenizer", TOKENIZER, "--out", d / f"{name}.bin")
        capped = json.loads(self.kit("corpus", "--draws", d / "train.json", "--tokenizer", TOKENIZER,
                                     "--targets", 1000, "--out", d / "capped.bin"))
        self.assertEqual(capped["targets"], 1000)
        raw = (d / "train.bin").read_bytes()
        self.assertEqual(raw[:4], b"T3S1")
        count, at, kinds = struct.unpack_from("<I", raw, 4)[0], 8, set()
        for _ in range(count):
            kind, length = struct.unpack_from("<BI", raw, at)
            kinds.add(kind)
            at += 5 + 4 * length + 4
        self.assertEqual((at, kinds), (len(raw), {26}))
        self.assertGreaterEqual(count, 16)
        rustc = shutil.which("rustc")
        if rustc is None:
            self.skipTest("rustc is not available for the trainer")
        subprocess.run([rustc, "-O", "--edition", "2024", ROOT / "tools/trainer/main.rs", "-o", d / "trainer"],
                       check=True, timeout=1200, capture_output=True)
        env = dict(os.environ, TRAINER_THREADS="2")
        subprocess.run([d / "trainer", "train", d / "train.bin", d / "held.bin", d / "r"], check=True, env=env,
                       timeout=1800, capture_output=True)
        subprocess.run([d / "trainer", "train-from", d / "r" / "params.bin", d / "more.bin", d / "held.bin",
                        d / "t"], check=True, env=env, timeout=1800, capture_output=True)
        logs = {name: json.loads((d / name / "train3-log.json").read_text()) for name in "rt"}
        self.assertEqual((logs["r"]["recipe"]["init"], logs["t"]["recipe"]["init"]), ("seed", "params"))
        # The warm start begins exactly where the first run ended (same held-out set) and keeps every token the
        # first run trained.
        self.assertEqual(logs["t"]["init_held_out"]["all"], logs["r"]["trained"]["held_out"]["all"])
        self.assertGreaterEqual(logs["t"]["corpus"]["input_tokens"], logs["r"]["corpus"]["input_tokens"])
        self.assertTrue((d / "t" / "params.bin").is_file())


if __name__ == "__main__":
    unittest.main()
