"""Self-teaching end to end on the real node built from this checkout.

A disposable test network from the pinned genesis, a deterministic loopback
stand-in for the teacher provider and the real trainer drive the daemon
from the all-zero parent: teacher shard, policy approval, preparation,
analytic weight-space edit, reviewed build, local check, gate, signed
filing, opening and landing. The preparer's output reaches the trainer
unchanged. The loop obtains live capacity from the checked node, and the
complete exam inventory of its chain, which has no additional openings, comes
from the node's exam/inventory read. Build the nacre unit tests for the
disposable chain setup, then run inside the loopback sandbox:

  NACRE_BIN=$PWD/target/debug/nacre NACRE_TEXT_TOKENIZER_DIR=... NACRE_TEST_SIDECAR_DEPS=... \\
  NACRE_TEST_OUTBOUND_SANDBOX=1 sandbox-exec -f tools/macos-loopback-only.sb \\
  .venv/bin/python -I -m unittest discover -s tools/contributor/loop/tests -t tools/contributor/loop -p test_node_e2e.py

Each stage prints one line, so a stop names the stage and the evidence.
"""

import json
import os
import re
import sys
import time
import unittest
from pathlib import Path

LOOP = Path(__file__).resolve().parents[1]
CONTRIBUTOR = LOOP.parent

from contributor_loop import daemon, self_teach, store  # noqa: E402
from tests import node_net, standin_provider  # noqa: E402

PRINCIPAL = "operator"
TEACHER = "standin-teacher"
OPERATIONS = ["node/principal", "node/sync", "chain/head", "chain/trials", "exam/inventory", "model/info", "model/export",
              "jobs/status", "jobs/read", "work/build", "work/check-local", "work/commit-prepare", "work/commit",
              "work/reveal", "work/release-status", "work/results", "work/edit-activity", "work/edit-capacity", "compute/budget", "node/stop", "node/status", "jobs/list",
              "wallet/balance", "chain/blocks", "node/peers", "node/peer-add"]
TOPICS = ["river crossings", "mountain weather", "garden soil", "harbor tides"]


def reply(messages):
    """Prompt batches as JSON lists, answers as deterministic prose."""
    system, user = messages[0]["content"], messages[-1]["content"]
    if system.startswith("You write PROMPTS"):
        count = int(re.search(r"PROMPTS:\S+ (\d+)", user).group(1))
        topic = next(item for item in TOPICS if item in user)
        seen = sum(1 for message in messages if message["role"] == "user")
        tag = standin_provider.text_for(user, words=3)
        return json.dumps([{"prompt": "Describe %s near %s, part %d." % (topic, tag.rstrip("."), seen * 100 + index)}
                           for index in range(count)])
    return standin_provider.text_for(user, words=64)


def category(ident, records):
    def template(marker, placeholders):
        return {"system": "You write %s." % marker, "user": "%s %s" % (marker, " ".join(placeholders))}
    return {"id": ident, "check": "none", "records": records, "batch": 8, "topics": TOPICS,
            "max_tokens": {"prompts": 1024, "answer": 1024}, "reasoning_effort": {"answer": "low"},
            "prompts": template("PROMPTS:%s" % ident, ("{count}", "{topic}", "{avoid}")),
            "answer": template("ANSWER:%s" % ident, ("{prompt}",))}


def private_json(path, value):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    store.write_json(path, value)


@unittest.skipUnless(node_net.available(), "needs the nacre binary, tokenizer, sidecar deps and the loopback sandbox")
class NodeEndToEnd(unittest.TestCase):
    def stage(self, text):
        print("[e2e %6.1fs] %s" % (time.monotonic() - self.started, text), flush=True)

    def setUp(self):
        self.started = time.monotonic()
        self.net = node_net.Net(PRINCIPAL, OPERATIONS)
        self.addCleanup(self.net.close, os.environ.get("NACRE_E2E_KEEP") == "1")
        info = self.net.prepare()
        self.root = Path(self.net.root)
        self.network = info["network"]
        self.provider = standin_provider.Provider(reply)
        self.provider.__enter__()
        self.addCleanup(self.provider.__exit__)
        private_json(os.path.join(self.net.config, "models.json"), {
            "version": 1, "endpoint": self.provider.endpoint, "models": [{"id": TEACHER, "roles": ["teacher"]}]})
        self.grant = {"principal": PRINCIPAL, "network": self.network, "fork": 0, "account": list(bytes.fromhex(node_net.PAYOUT)),
                      "work": [0x81] * 32, "filing": [0x82] * 32, "requests": 1000, "expiry": 100000,
                      "fees": 10 ** 9, "device_millis": 3_600_000, "opening_millis": 60_000,
                      "teacher_build": ["weight-space", "gradient"], "build_payload": None}
        private_json(os.path.join(self.net.data, "training", "policy.json"),
                     {"version": 1, "payout": self.grant["account"], "grants": [self.grant]})
        contributor = os.path.join(self.net.data, "contributor")
        private_json(os.path.join(contributor, "source-policy.json"),
                     {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        private_json(os.path.join(contributor, "control.json"), {"run": True, "steering": "off"})
        out = self.root / "out"
        work = self.root / "work"
        private_json(str(self.root / "categories.json"), {
            "version": 1, "license": "teacher-output", "license_note": "Deterministic stand-in output.",
            "max_requests": 40, "request_seconds": 60,
            "categories": [category("notes", 12), category("trails", 12)]})
        private_json(str(self.root / "steer.json"), {"state": str(work), "nacre": self.net.nacre,
                                                    "data": self.net.data, "contributor": contributor})
        env = self.net.env()
        self.raw_config = {
            "nacre": self.net.nacre, "data": self.net.data, "work": str(work), "principal": PRINCIPAL,
            "provision": "teacher", "search": False, "train": str(out / "train"),
            "heldout": str(out / "heldout" / "heldout.bin"), "teacher_dir": str(out / "shards"),
            "trainer": [sys.executable, "-I", str(CONTRIBUTOR / "trainer" / "trainer.py")],
            "env": env, "trainer_env": dict(env, NACRE_BIN=self.net.nacre, OMP_NUM_THREADS="4"),
            "caps": {"seconds": 600, "steps": 1000, "memory_gb": 8}, "min_attempt_seconds": 1,
            "evaluate_reserve_seconds": 600, "evaluate_seq_len": 4, "evaluate_windows": 8,
            "margin": {"heldout_min_tokens": 16}, "poll_seconds": 2,
            "self_teach": {"steer": str(self.root / "steer.json"), "categories": str(self.root / "categories.json"),
                           "tokenizer": self.net.tokenizer, "interval_seconds": 5, "heldout_fraction": "0.5",
                           "heldout_tokens": 4000},
        }
        self.config = daemon.make_config(self.raw_config)

    def journal(self, loop, lines=20):
        try:
            with open(loop.journal.path) as handle:
                return "".join(handle.readlines()[-lines:])
        except OSError:
            return ""

    def run_until(self, loop, condition, seconds, what):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            loop.step()
            if condition():
                return
            time.sleep(0.5)
        journal = self.journal(loop)
        self.fail("%s did not happen: %s / %s\n%s" % (what, loop.status_state, loop.paused_reason, journal))

    def test_teacher_text_lands_a_weight_space_edit_from_zero(self):
        self.teacher_edit("weight-space")

    def test_teacher_text_lands_a_gradient_edit_from_zero(self):
        # A planned step count beyond the time cap exhausts the attempt.
        self.teacher_edit("gradient", steps=60)

    def teacher_edit(self, method, steps=1000):
        self.net.provision_training_session()
        self.net.seed()
        self.stage("node: " + self.net.start(mining=False).strip()[:160])
        point = self.net.head()
        self.assertIsNotNone(point)
        point = dict(point, height=int(point["height"]))
        network, fork, pool = self_teach.exam.genesis(self.net.data)
        self.assertEqual((network, fork), (point["network"], point["fork"]))
        self.config = daemon.make_config(dict(self.raw_config, methods=[method],
                                              caps=dict(self.raw_config["caps"], steps=steps)))
        loop = daemon.Daemon(self.config)
        self.addCleanup(loop.stop_training, "test ended")
        producer = loop.producer
        original = self_teach.distill.run

        def logged(*args, **kwargs):
            kwargs["log"] = lambda text: print("[distill] %s" % text, flush=True)
            return original(*args, **kwargs)

        self_teach.distill.run = logged
        self.addCleanup(setattr, self_teach.distill, "run", original)
        producer.run()
        status = producer.status()
        self.stage("producer: %s; %d provider requests" % (json.dumps(status)[:300], len(self.provider.requests)))
        private = store.read_json(os.path.join(self.net.data, "contributor", "exam-catalog.json"))
        self.assertIsNotNone(private, status)
        self.assertEqual(private["point"]["block_id"], self.net.head()["block_id"])
        self.assertEqual({key: private[key] for key in ("version", "network", "fork", "pool", "tokenizer",
                                                        "additional_documents")},
                         {"version": 1, "network": network, "fork": fork, "pool": pool,
                          "tokenizer": self_teach.exam.TOKENIZER_ID, "additional_documents": []})
        with open(producer.log.path) as handle:
            inventory = [json.loads(line) for line in handle if '"event": "teacher-inventory"' in line]
        self.assertTrue(inventory, status)
        self.stage("self-teach verified node exam inventory: %d Documents at height %s, digest %s"
                   % (inventory[-1]["documents"], inventory[-1]["point"]["height"], inventory[-1]["digest"]))
        registry = store.read_json(os.path.join(self.net.data, "contributor", "sources.json"))
        approved = [entry["id"] for entry in registry["sources"] if entry.get("status") == "approved"]
        self.assertTrue(approved, registry)
        self.stage("policy approved teacher shards: %s" % ", ".join(approved))
        self.assertTrue(os.path.exists(self.config["heldout"]), status)
        self.stage("prepared: frozen held-out set and %d training streams"
                   % len([name for name in os.listdir(self.config["train"]) if name.endswith(".bin")]))
        self.run_until(loop, lambda: loop.state.get("submission") is not None or loop.history(), 900,
                       "a checked teacher candidate")
        history = loop.history()
        attempt = Path(self.config["work"]) / "attempts" / "000000"
        if (attempt / "out" / "edit-payload.nbe").exists():
            local = store.read_json(attempt / "out" / "local-eval.json") or {}
            self.stage("trained: %s payload %s, validation %s -> %s"
                       % (method, str(local.get("payload"))[:16], local.get("loss_before"), local.get("loss_after")))
        staged = [name for name in os.listdir(os.path.join(self.net.data, "training")) if name.startswith("teacher-")
                  and not name.startswith("teacher-grant-")]
        if staged:
            self.stage("staged review: %s" % ", ".join(sorted(staged)))
        builds = [json.loads(line) for line in self.journal(loop, 200).splitlines() if '"event": "build"' in line]
        build_state = None
        if builds:
            status = self.net.cli("jobs", "status", "--job-id", builds[-1]["job"])
            build_state = (status.get("data") or status).get("state")
            self.stage("reviewed build %s: %s" % (builds[-1]["job"][:16], build_state))
        checks = [item for item in (self.net.cli("jobs", "list").get("data") or {}).get("items", [])
                  if item.get("operation") == "work/check-local"]
        check_state = None
        if checks:
            check_state = checks[-1]["state"]
            self.stage("local check %s: %s" % (checks[-1]["job_id"][:16], check_state))
        if history:
            diagnostics = []
            for name in ("inspect", "attempt", "evaluate"):
                error_file = attempt / (name + ".err")
                if error_file.is_file():
                    diagnostics.append(error_file.read_text(errors="replace")[-2000:])
            self.fail("stopped after %s: %s\n%s" % ("staging" if staged else "training",
                                                       history[-1]["why"], "\n".join(diagnostics)))
        self.assertEqual(build_state, "complete")
        self.assertEqual(check_state, "complete")
        submission = loop.state["submission"]
        self.stage("gate passed: payload %s, build %s, check %s"
                   % (submission["payload"]["id"][:16], submission["build_job"][:16], submission["check_job"][:16]))
