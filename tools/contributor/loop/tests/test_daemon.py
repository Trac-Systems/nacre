"""The daemon against a mock node, a mock trainer and a mock signer.

Run: python3 -I -m unittest discover -s tools/contributor/loop/tests -t tools/contributor/loop
"""

import base64
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import daemon as daemons, sources, store  # noqa: E402

PASS = {"check_local": {"valid": True, "detail": "ok"},
        "gain": {"estimated": 9000, "floor": 4295, "required": 4295},
        "heldout": {"loss_before": 3.20, "loss_after": 3.18, "tokens": 200000}}


class Clock:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def release(block, height, model=b"\x07" * 32, network=1, fork=0):
    """A `model info` Release: format, network, fork, block ID, height, model ID."""
    raw = ((1).to_bytes(2, "little") + network.to_bytes(4, "little") + fork.to_bytes(4, "little")
           + bytes([block]) * 32 + height.to_bytes(8, "little") + model)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def approve_all(contributor):
    for entry in sources.load(contributor):
        sources.decide(contributor, entry["id"], "approved")


class Fixture:
    def __init__(self, test, trainer=None, height=100, steering="off", **overrides):
        self.root = tempfile.mkdtemp(prefix="loop-test-")
        test.addCleanup(shutil.rmtree, self.root, True)
        self.data = os.path.join(self.root, "data")
        os.makedirs(os.path.join(self.data, "training"), mode=0o700)
        store.write_json(os.path.join(self.data, "training", "policy.json"), {
            "version": 1, "payout": None, "grants": [{"principal": "contributor", "build_payload": None}]})
        self.node_state = os.path.join(self.root, "node.json")
        store.write_json(self.node_state, {"height": height, "model": "m1"})
        nacre = os.path.join(self.root, "nacre")
        with open(nacre, "w") as handle:
            handle.write('#!/bin/sh\nexec "%s" -I "%s" "$@"\n' % (sys.executable, os.path.join(HERE, "mock_nacre.py")))
        os.chmod(nacre, 0o700)
        self.trainer_file = os.path.join(self.root, "trainer.json")
        store.write_json(self.trainer_file, trainer or {"evaluate": PASS})
        env = dict(os.environ, MOCK_NACRE_STATE=self.node_state, MOCK_TRAINER=self.trainer_file)
        starter = os.path.join(self.root, "starter.json")
        store.write_json(starter, {"sources": [
            {"id": "wiki-en", "name": "Wikipedia (en)", "url": "https://example.org/wiki", "revision": "20261201",
             "license": "cc-by-sa-4.0", "license_evidence_url": "https://example.org/license", "size_bytes": 10},
            {"id": "code-a", "name": "Code A", "url": "https://example.org/code", "revision": "r1",
             "license": "mit", "license_evidence_url": "https://example.org/mit", "size_bytes": 10}]})
        train = os.path.join(self.root, "prepared", "train")
        os.makedirs(train)
        for ident in ("wiki-en", "code-a"):
            with open(os.path.join(train, ident + ".bin"), "wb") as handle:
                handle.write(b"\x01\0\0\0" * 2048)
        self.config = daemons.make_config({
            "nacre": nacre, "data": self.data, "work": os.path.join(self.root, "work"),
            "heldout": os.path.join(self.root, "heldout.bin"), "train": train,
            "trainer": [sys.executable, "-I", os.path.join(HERE, "mock_trainer.py")],
            "signer": {"commit": [sys.executable, "-I", os.path.join(HERE, "mock_signer.py"), "commit"],
                       "opening": [sys.executable, "-I", os.path.join(HERE, "mock_signer.py"), "opening"]},
            "env": env, "trainer_env": env, "starter": starter, "search": False, "machine": "test-machine",
            "provision": "builtin",
            "caps": {"seconds": 3600, "steps": 1000, "memory_gb": 30}, "evaluate_reserve_seconds": 600,
            "plan_wait_seconds": 300, "min_attempt_seconds": 60, **overrides})
        self.contributor = os.path.join(self.data, "contributor")
        os.makedirs(self.contributor, exist_ok=True)
        store.write_json(os.path.join(self.contributor, "control.json"),
                         {"run": True, "max_memory_gb": 24, "steering": steering})
        self.clock = Clock()
        self.daemon = None
        self.daemons = []
        test.addCleanup(self.end_trainers)

    def end_trainers(self):
        for daemon in self.daemons:
            for proc in list(daemon.procs.values()):
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()

    def start(self, approve=False):
        self.daemon = daemons.Daemon(self.config, clock=self.clock)
        self.daemons.append(self.daemon)
        if approve:
            approve_all(self.contributor)
        return self.daemon

    def node(self):
        return store.read_json(self.node_state)

    def set_node(self, **fields):
        state = self.node()
        state.update(fields)
        store.write_json(self.node_state, state)

    def operations(self):
        return ["/".join(call[:2]) for call in self.node().get("calls", [])]

    def history(self):
        path = os.path.join(self.contributor, "history.jsonl")
        if not os.path.exists(path):
            return []
        with open(path) as handle:
            return [json.loads(line) for line in handle]

    def status(self):
        return store.read_json(os.path.join(self.contributor, "status.json"))

    def journal(self):
        return [r["event"] for r in store.Journal(os.path.join(self.config["work"], "journal.jsonl")).lines()]

    def until(self, predicate, steps=200, advance=5):
        for _ in range(steps):
            self.daemon.step()
            if predicate():
                return True
            self.clock.advance(advance)
            time.sleep(0.02)
        return False

    def phase(self):
        training = self.daemon.state.get("training")
        return training and training["phase"]

    def submission_phase(self):
        submission = self.daemon.state.get("submission")
        return submission and submission["phase"]


class DaemonTest(unittest.TestCase):
    def test_starter_sources_enter_pending_and_no_training_without_approval(self):
        fixture = Fixture(self)
        daemon = fixture.start()
        entries = sources.load(fixture.contributor)
        self.assertEqual({e["id"] for e in entries}, {"wiki-en", "code-a"})
        self.assertTrue(all(e["status"] == "pending" and e["origin"] == "starter" and e["decided_by"] is None
                            for e in entries))
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        status = fixture.status()
        self.assertEqual(status["state"], "paused")
        self.assertIn("approved data source", status["paused_reason"])
        self.assertFalse(os.path.exists(fixture.trainer_file + ".calls"))

    def test_unprepared_approval_and_unapproved_shard_do_not_start_training(self):
        fixture = Fixture(self)
        daemon = fixture.start()
        sources.decide(fixture.contributor, "wiki-en", "approved")
        os.unlink(os.path.join(fixture.config["train"], "wiki-en.bin"))
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertIn("prepared training shard", fixture.status()["paused_reason"])

    def test_full_cycle_registers_reveals_and_records_the_verdict(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: daemon.state.get("submission") is not None))
        plan = store.read_json(os.path.join(daemon.state["submission"]["dir"], "plan.json"))
        self.assertEqual(plan["budget"]["memory_gb"], 24)
        self.assertLessEqual(plan["budget"]["seconds"], 3600)
        self.assertEqual({d["source"] for d in plan["data"]}, {"wiki-en", "code-a"})
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "filed", advance=1))
        payload = daemon.state["submission"]["payload"]
        # The build before evaluate and the build for the filing both name this payload.
        builds = [b["payload"] for b in fixture.node()["builds"]]
        self.assertGreaterEqual(builds.count(payload["id"]), 2)
        self.assertTrue(os.path.exists(os.path.join(fixture.data, "training", "build-%s.nbe" % payload["id"])))
        committed = fixture.node()["committed"]
        self.assertEqual(committed[committed.index("--prepared") + 1], "ee" * 32)
        self.assertEqual(committed[committed.index("--authority") + 1], "QUJD")
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "registered")
        start = int(daemon.state["submission"]["deadline"]["start"])
        fixture.set_node(height=start + 6)
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "revealed")
        revealed = fixture.node()["revealed"]
        self.assertEqual(json.loads(revealed[revealed.index("--opening") + 1])["id"], "0e" * 32)
        # The next cycle trains meanwhile; the status still names the pending trial.
        self.assertIn(fixture.status()["state"], ("submitted", "training", "evaluating", "waiting-window"))
        self.assertEqual(fixture.status()["trial"]["start"], start)
        state = fixture.node()
        state["release"]["c0" * 32]["measured"] = {"accepted": True, "gain": "9100", "accepted_gain": "9100",
                                                   "refusal": None, "required_gain": "4295", "demand": "4295"}
        state["release"]["c0" * 32]["phase"] = "landed"
        state["results"] = [{"name": "public.payment", "value": "337577", "unit": "base-units"},
                            {"name": "registration-burn", "value": "1100", "unit": "base-units"}]
        state["height"] = start + 17
        store.write_json(fixture.node_state, state)
        self.assertTrue(fixture.until(lambda: any(h.get("submitted") for h in fixture.history()), advance=1))
        landed = [h for h in fixture.history() if h.get("submitted")]
        self.assertEqual(len(landed), 1)
        entry = landed[0]
        self.assertEqual((entry["verdict"], entry["outcome"], entry["gain"], entry["award"], entry["burn"]),
                         ("accepted", "landed", "9100", "337577", "1100"))
        self.assertEqual(entry["exam_gain"], 9000)
        self.assertAlmostEqual(entry["heldout_change"], -0.02, places=6)
        self.assertEqual(entry["trial"]["start"], start)
        ops = fixture.operations()
        for operation in ("chain/head", "chain/trials", "model/info", "work/build", "jobs/status",
                          "work/commit-prepare", "work/commit", "work/release-status", "work/reveal", "work/results"):
            self.assertIn(operation, ops)
        self.assertLess(ops.index("work/commit-prepare"), ops.index("work/commit"))
        self.assertLess(ops.index("work/commit"), ops.index("work/reveal"))

    def test_status_file_matches_the_dashboard_contract(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.phase() == "training")
        status = fixture.status()
        self.assertEqual(set(status), {"version", "state", "since", "paused_reason", "trial", "plan", "local",
                                       "resources", "spend_today", "machine"})
        self.assertEqual(status["version"], 1)
        self.assertIn(status["state"], daemons.STATES)
        self.assertEqual(set(status["plan"]), {"method", "regions", "data", "rationale", "steering"})
        self.assertEqual(set(status["plan"]["steering"]), {"model", "request_ids"})
        self.assertEqual(set(status["local"]), {"exam_gain", "heldout_before", "heldout_after", "floor"})
        self.assertEqual(set(status["resources"]), {"memory_gb", "memory_cap_gb", "gpu"})
        self.assertEqual(status["resources"]["memory_cap_gb"], 24)
        self.assertEqual(set(status["spend_today"]), {"contributor_usd", "teacher_usd", "caps_usd"})
        self.assertEqual(status["machine"], "test-machine")
        self.assertEqual(oct(os.stat(os.path.join(fixture.contributor, "status.json")).st_mode & 0o777), "0o644")
        daemon.stop_training("test end")

    def test_gate_failure_records_and_never_registers(self):
        failing = json.loads(json.dumps(PASS))
        failing["heldout"]["loss_after"] = 3.2001
        fixture = Fixture(self, trainer={"evaluate": failing})
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: any(h["outcome"] == "gate-failed" for h in fixture.history())))
        entry = fixture.history()[0]
        self.assertFalse(entry["submitted"])
        self.assertIn("held-out loss", entry["why"])
        self.assertNotIn("work/commit-prepare", fixture.operations())
        self.assertIsNone(daemon.state["submission"])

    def test_trainer_exit_codes_are_recorded_and_the_loop_continues(self):
        fixture = Fixture(self, trainer={"attempt_exit": 4, "evaluate": PASS})
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: len(fixture.history()) >= 2))
        self.assertEqual([h["outcome"] for h in fixture.history()[:2]], ["no-gain", "no-gain"])
        self.assertGreaterEqual(daemon.state["cycle"], 2)

    def test_steering_plan_is_validated_and_used(self):
        fixture = Fixture(self, steering="auto")
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        self.assertEqual(training["phase"], "planning")
        request = store.read_json(os.path.join(fixture.config["steer"]["outbox"],
                                               "request-%s.json" % training["request"]))
        self.assertEqual(set(request["sources"]), {"wiki-en", "code-a"})
        self.assertEqual(request["regions"], ["layers.0.mlp", "layers.1.mlp", "layers.1.attn"])
        plan = {"method": "weight-space", "regions": ["layers.1.attn"], "data": [{"source": "code-a", "weight": 2}],
                "budget": {"seconds": 99999, "steps": 10, "memory_gb": 99}, "hyper": {"rank": 4}, "seed": 7,
                "rationale": "test", "assist": [{"model": "deepseek-ai/deepseek-v4.1-flash-1214",
                                                 "request_ids": ["req-1"]}]}
        store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % training["request"]),
                         {"request": training["request"], "plan": plan,
                          "steering": {"model": "deepseek-ai/deepseek-v4.1-flash-1214", "request_ids": ["req-1"]},
                          "spend_today": {"contributor_usd": 0.01, "teacher_usd": 0.0, "caps_usd": [4, 1]}})
        daemon.step()
        used = daemon.state["training"]["plan"]
        self.assertEqual((used["method"], used["seed"], used["budget"]["steps"]), ("weight-space", 7, 10))
        self.assertEqual(used["budget"]["memory_gb"], 24)
        self.assertLessEqual(used["budget"]["seconds"], 3600)
        self.assertEqual(used["assist"][0]["request_ids"], ["req-1"])
        self.assertEqual(used["data"], [{"source": "code-a", "weight": 2}])
        manifest = store.read_json(os.path.join(training["dir"], "sources.json"))
        self.assertEqual(manifest, {"version": 1, "sources": {
            "code-a": {"path": os.path.join(fixture.config["train"], "code-a.bin"),
                       "license": "mit", "locator": "https://example.org/code"},
        }})
        status = fixture.status()
        self.assertEqual(status["plan"]["steering"]["model"], "deepseek-ai/deepseek-v4.1-flash-1214")
        self.assertEqual(status["spend_today"]["contributor_usd"], 0.01)
        daemon.stop_training("test end")

    def test_bad_steering_plan_falls_back_to_the_default_plan(self):
        fixture = Fixture(self, steering="auto")
        daemon = fixture.start(approve=True)
        daemon.step()
        request = daemon.state["training"]["request"]
        bad = {"method": "gradient", "regions": ["layers.0.mlp"], "data": [{"source": "unapproved", "weight": 1}],
               "hyper": {}, "seed": 1, "rationale": "x", "assist": [], "shell": "rm -rf /"}
        store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % request),
                         {"request": request, "plan": bad})
        daemon.step()
        self.assertEqual(daemon.state["training"]["plan_source"], "default")
        self.assertIn("plan-refused", fixture.journal())
        daemon.stop_training("test end")

    def test_no_steering_reply_uses_the_default_plan_after_the_wait(self):
        fixture = Fixture(self, steering="auto")
        daemon = fixture.start(approve=True)
        daemon.step()
        daemon.step()
        self.assertEqual(fixture.phase(), "planning")
        fixture.clock.advance(301)
        daemon.step()
        self.assertEqual(fixture.phase(), "training")
        self.assertEqual(daemon.state["training"]["plan_source"], "default")
        daemon.stop_training("test end")

    def test_restart_during_an_attempt_ends_it_and_continues(self):
        fixture = Fixture(self, trainer={"attempt_sleep": 60, "evaluate": PASS})
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.phase() == "training")
        pid = daemon.state["training"]["pid"]
        proc = daemon.procs[pid]
        # A new process reads the same state: the old trainer is ended.
        restarted = daemons.Daemon(fixture.config, clock=fixture.clock)
        fixture.daemons.append(restarted)
        proc.wait(timeout=10)
        self.assertIsNone(restarted.state["training"])
        self.assertEqual(fixture.history()[-1]["outcome"], "interrupted")
        self.assertIn("recover", fixture.journal())

    def test_restart_during_evaluate_evaluates_again(self):
        fixture = Fixture(self, trainer={"evaluate_sleep": 60, "evaluate": PASS})
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.phase() == "evaluating")
        proc = daemon.procs[daemon.state["training"]["pid"]]
        restarted = daemons.Daemon(fixture.config, clock=fixture.clock)
        fixture.daemons.append(restarted)
        proc.wait(timeout=10)
        self.assertEqual(restarted.state["training"]["phase"], "trained")
        store.write_json(fixture.trainer_file, {"evaluate": PASS})
        fixture.daemon = restarted
        self.assertTrue(fixture.until(lambda: restarted.state.get("submission") is not None))

    def test_pause_when_busy_stops_and_resumes_the_trainer(self):
        busy = os.path.join(tempfile.mkdtemp(), "busy")
        self.addCleanup(shutil.rmtree, os.path.dirname(busy), True)
        fixture = Fixture(self, trainer={"attempt_sleep": 60, "evaluate": PASS},
                          pause_when=["/bin/sh", "-c", 'test -e "%s"' % busy])
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.phase() == "training")
        pid = daemon.state["training"]["pid"]
        open(busy, "w").close()
        daemon.step()
        self.assertTrue(daemon.state["training"]["paused"])
        self.assertEqual(fixture.status()["state"], "paused")
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True).stdout.decode()
        self.assertIn("T", state)
        os.remove(busy)
        daemon.step()
        self.assertFalse(daemon.state["training"]["paused"])
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True).stdout.decode()
        self.assertNotIn("T", state)
        self.assertIn("pause", fixture.journal())
        self.assertIn("resume", fixture.journal())
        daemon.stop_training("test end")

    def test_busy_service_delays_a_new_cycle(self):
        fixture = Fixture(self, pause_when=["/usr/bin/true"])
        daemon = fixture.start(approve=True)
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertEqual(fixture.status()["state"], "paused")

    def test_control_run_false_stops_training(self):
        fixture = Fixture(self, trainer={"attempt_sleep": 60, "evaluate": PASS})
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.phase() == "training")
        store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": False})
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertEqual(fixture.status()["state"], "stopped")
        self.assertEqual(fixture.history()[-1]["outcome"], "interrupted")

    def test_changed_model_makes_a_ready_attempt_stale(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.phase() == "evaluating")
        fixture.set_node(model="m2")
        self.assertTrue(fixture.until(lambda: any(h["outcome"] == "stale-base" for h in fixture.history())))
        self.assertNotIn("work/commit-prepare", fixture.operations())

    def test_window_passed_without_inclusion_is_not_registered(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.submission_phase() == "filed", advance=1)
        state = fixture.node()
        state["release"]["c0" * 32]["registration"]["registered"] = "0"
        state["height"] += 5
        store.write_json(fixture.node_state, state)
        self.assertTrue(fixture.until(lambda: any(h.get("verdict") for h in fixture.history()), advance=1))
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["verdict"], entry["outcome"]), ("missed-window", "not-registered"))

    def test_restart_after_an_unrecorded_filing_adopts_it(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.submission_phase() == "filed", advance=1)
        # The process stopped after `work commit` but before the state recorded it.
        state = store.read_json(daemon.state_path)
        state["submission"]["phase"] = "signed"
        store.write_json(daemon.state_path, state)
        fixture.set_node(fail={"work/commit": "conflict"})
        restarted = daemons.Daemon(fixture.config, clock=fixture.clock)
        fixture.daemons.append(restarted)
        fixture.daemon = restarted
        restarted.step()
        self.assertEqual(restarted.state["submission"]["phase"], "filed")
        restarted.step()
        self.assertEqual(restarted.state["submission"]["phase"], "registered")
        adopted = [r for r in restarted.journal.lines() if r["event"] == "filed" and r.get("adopted")]
        self.assertEqual(len(adopted), 1)
        self.assertEqual(restarted.state["submission"]["commit_attempts"], 0)

    def test_an_opening_refused_until_its_deadline_is_recorded_as_missed(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.submission_phase() == "registered", advance=1)
        start = int(daemon.state["submission"]["deadline"]["start"])
        fixture.set_node(height=start + 6, fail={"work/reveal": "unavailable"})
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "opened")
        state = fixture.node()
        state["height"] = start + 17
        state["release"]["c0" * 32]["phase"] = "opening-missing"
        store.write_json(fixture.node_state, state)
        self.assertTrue(fixture.until(lambda: any(h.get("verdict") for h in fixture.history()), advance=1))
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["verdict"], entry["outcome"], entry["submitted"]), ("missed-window", "missed", True))
        # The burn and fee saved at registration stay on the record.
        self.assertEqual((entry["burn"], entry["fees"]), ("1100", "1100"))
        self.assertIn("work/release-status", fixture.operations()[-3:])

    def test_journal_and_logs_stay_bounded(self):
        fixture = Fixture(self, limits={"log_bytes": 2000, "log_files": 2, "journal_lines": 20})
        daemon = fixture.start()
        for index in range(200):
            daemon.record("event", index=index, padding="x" * 50)
        self.assertLessEqual(len(daemon.journal.lines()), 20 * 2)
        work = fixture.config["work"]
        logs = [name for name in os.listdir(work) if name.startswith("daemon.log")]
        self.assertLessEqual(len(logs), 2)
        for name in logs:
            self.assertLessEqual(os.path.getsize(os.path.join(work, name)), 2000)

    def test_custom_provision_command_runs_before_evaluate(self):
        fixture = Fixture(self, trainer={"evaluate": PASS, "expect_approve_build": False})
        marker = os.path.join(fixture.root, "provision.json")
        fixture.config["provision"] = [
            sys.executable, "-I", "-c",
            "import json, sys; from pathlib import Path; Path(sys.argv[1]).write_text(json.dumps(sys.argv[2:]))",
            marker,
        ]
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: daemon.state["submission"] is not None))
        attempt = daemon.state["submission"]["dir"]
        path, ident = store.read_json(marker)
        self.assertEqual(path, os.path.join(attempt, "out", "edit-payload.nbe"))
        self.assertEqual(ident, daemons.payload_id(b"payload-0"))

    def test_provision_is_the_owners_explicit_choice(self):
        base = {"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "train": "/train", "work": "/w",
                "signer": {"commit": ["s"], "opening": ["s"]}}
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config(base)
        self.assertEqual(daemons.make_config(dict(base, provision="builtin"))["provision"], "builtin")
        self.assertEqual(daemons.make_config(dict(base, provision=["/x"]))["provision"], ["/x"])

    def test_unknown_config_field_is_refused(self):
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config({"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "train": "/train", "work": "/w",
                                 "signer": {"commit": ["s"], "opening": ["s"]}, "provision": "builtin",
                                 "endpoint": "https://x"})

    def reach_registered(self, **overrides):
        fixture = Fixture(self, **overrides)
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "registered", advance=1))
        return fixture, daemon, int(daemon.state["submission"]["deadline"]["start"])

    def test_the_payload_is_built_before_evaluate(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "evaluating"))
        events = fixture.journal()
        self.assertLess(events.index("build"), events.index("evaluate"))
        with open(os.path.join(daemon.state["training"]["dir"], "out", "edit-payload.nbe"), "rb") as handle:
            ident = daemons.payload_id(handle.read())
        self.assertIn(ident, [b["payload"] for b in fixture.node()["builds"]])

    def test_a_new_block_with_the_same_model_is_not_a_stale_base(self):
        fixture = Fixture(self)
        fixture.set_node(model=release(1, 100))
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "evaluating"))
        fixture.set_node(model=release(2, 101), height=101)
        self.assertTrue(fixture.until(lambda: daemon.state.get("submission") is not None))
        self.assertNotIn("stale-base", [h["outcome"] for h in fixture.history()])
        self.assertEqual(daemons.model_identity({"model": release(1, 100)}),
                         daemons.model_identity({"model": release(9, 555)}))
        self.assertNotEqual(daemons.model_identity({"model": release(1, 100)}),
                            daemons.model_identity({"model": release(1, 100, model=b"\x08" * 32)}))

    def test_a_stale_build_receipt_is_rebuilt_at_the_head(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "ready" or daemon.state.get("submission")))
        fixture.set_node(build_state="running")
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "building"))
        state = fixture.node()
        state["height"] += 1
        state["jobs"] = {k: "complete" for k in state["jobs"]}
        state["build_state"] = "complete"
        store.write_json(fixture.node_state, state)
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "filed", advance=1))
        self.assertIn("rebuild", fixture.journal())
        builds = fixture.node()["builds"]
        self.assertEqual(builds[-1]["height"], state["height"])

    def test_run_false_before_filing_files_nothing(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "ready" or daemon.state.get("submission")))
        fixture.set_node(build_state="running")
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "building"))
        store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": False})
        state = fixture.node()
        state["jobs"] = {k: "complete" for k in state["jobs"]}
        store.write_json(fixture.node_state, state)
        daemon.step()
        daemon.step()
        self.assertIsNone(daemon.state["submission"])
        self.assertNotIn("work/commit-prepare", fixture.operations())
        self.assertNotIn("work/commit", fixture.operations())
        self.assertEqual(fixture.status()["state"], "stopped")
        self.assertIn("interrupted", [h["outcome"] for h in fixture.history()])

    def test_canonical_landing_without_a_private_measurement_is_accepted(self):
        fixture, daemon, start = self.reach_registered()
        fixture.set_node(height=start + 6)
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "revealed")
        state = fixture.node()
        state["release"]["c0" * 32]["phase"] = "landed"
        state["results"] = [{"name": "public.gain", "value": "9100"}, {"name": "public.payment", "value": "5"}]
        state["height"] = start + 17
        store.write_json(fixture.node_state, state)
        self.assertTrue(fixture.until(lambda: any(h.get("verdict") for h in fixture.history()), advance=1))
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["verdict"], entry["outcome"], entry["gain"], entry["award"]),
                         ("accepted", "landed", "9100", "5"))

    def test_a_reveal_whose_reply_was_lost_is_reconciled(self):
        fixture, daemon, start = self.reach_registered()
        fixture.set_node(height=start + 16, fail={"work/reveal": "timeout"})
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "opened")
        state = fixture.node()
        state["fail"] = {}
        state["height"] = start + 17
        state["release"]["c0" * 32]["phase"] = "landed"
        store.write_json(fixture.node_state, state)
        self.assertTrue(fixture.until(lambda: any(h.get("verdict") for h in fixture.history()), advance=1))
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["verdict"], entry["outcome"]), ("accepted", "landed"))

    def test_a_missed_opening_keeps_the_saved_burn_and_fee(self):
        fixture, daemon, start = self.reach_registered()
        fixture.set_node(height=start + 17)
        daemon.step()
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["verdict"], entry["burn"], entry["fees"]), ("missed-window", "1100", "1100"))

    def test_an_opening_signer_timeout_is_caught(self):
        fixture = Fixture(self)
        real = subprocess.run
        opening = fixture.config["signer"]["opening"]

        def runner(command, **kwargs):
            if command == opening:
                raise subprocess.TimeoutExpired(command, kwargs.get("timeout"))
            return real(command, **kwargs)
        daemon = daemons.Daemon(fixture.config, clock=fixture.clock, runner=runner)
        fixture.daemons.append(daemon)
        fixture.daemon = daemon
        approve_all(fixture.contributor)
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "registered", advance=1))
        start = int(daemon.state["submission"]["deadline"]["start"])
        fixture.set_node(height=start + 6)
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "registered")
        self.assertIn("submission-error", fixture.journal())
        fixture.set_node(height=start + 17)
        daemon.step()
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["cycle"], entry["verdict"]), (0, "missed-window"))

    def test_restart_during_a_paused_evaluation_clears_the_pause(self):
        busy = os.path.join(tempfile.mkdtemp(), "busy")
        self.addCleanup(shutil.rmtree, os.path.dirname(busy), True)
        fixture = Fixture(self, trainer={"evaluate_sleep": 60, "evaluate": PASS},
                          pause_when=["/bin/sh", "-c", 'test -e "%s"' % busy])
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "evaluating"))
        open(busy, "w").close()
        daemon.step()
        self.assertTrue(daemon.state["training"]["paused"])
        proc = daemon.procs[daemon.state["training"]["pid"]]
        restarted = daemons.Daemon(fixture.config, clock=fixture.clock)
        fixture.daemons.append(restarted)
        proc.wait(timeout=10)
        self.assertEqual(restarted.state["training"]["phase"], "trained")
        self.assertFalse(restarted.state["training"]["paused"])
        os.remove(busy)
        store.write_json(fixture.trainer_file, {"evaluate": PASS})
        fixture.daemon = restarted
        self.assertTrue(fixture.until(lambda: restarted.state.get("submission") is not None))

    def test_pauses_do_not_count_against_the_running_time(self):
        fixture = Fixture(self)
        daemon = fixture.start()
        training = {"launched": fixture.clock() - 1000, "paused_seconds": 900.0, "paused_base": 100.0}
        self.assertEqual(daemon.running_seconds(training), 200)

    def test_withdrawn_approvals_end_the_cycle(self):
        fixture = Fixture(self, steering="auto")
        daemon = fixture.start(approve=True)
        daemon.step()
        self.assertEqual(fixture.phase(), "planning")
        for entry in sources.load(fixture.contributor):
            sources.decide(fixture.contributor, entry["id"], "rejected")
        fixture.clock.advance(301)
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertEqual(fixture.history()[-1]["outcome"], "refused")
        daemon.step()
        self.assertEqual(fixture.status()["state"], "paused")

    def test_a_refused_default_plan_is_recorded_and_the_loop_continues(self):
        fixture = Fixture(self, hyper_bounds={"gradient": {"lr": ["float", 1e-3, 1e-2]}})
        daemon = fixture.start(approve=True)
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertEqual(fixture.history()[-1]["outcome"], "refused")
        self.assertIn("plan-refused", fixture.journal())
        restarted = daemons.Daemon(fixture.config, clock=fixture.clock)
        fixture.daemons.append(restarted)
        restarted.step()

    def test_a_steering_reply_after_steering_off_or_the_deadline_is_not_used(self):
        for case in ("off", "late"):
            fixture = Fixture(self, steering="auto")
            daemon = fixture.start(approve=True)
            daemon.step()
            request = daemon.state["training"]["request"]
            plan = {"method": "weight-space", "regions": ["layers.1.attn"], "data": [{"source": "code-a", "weight": 2}],
                    "hyper": {"rank": 4}, "seed": 7, "rationale": "late", "assist": []}
            if case == "off":
                store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": True, "steering": "off"})
            else:
                fixture.clock.advance(301)
            store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % request),
                             {"request": request, "plan": plan})
            daemon.step()
            self.assertEqual(daemon.state["training"]["plan_source"], "default", case)
            self.assertFalse(os.path.exists(os.path.join(fixture.config["steer"]["outbox"],
                                                         "request-%s.json" % request)))
            daemon.stop_training("test end")

    def test_a_published_verdict_is_not_appended_again_after_a_failed_poll(self):
        fixture, daemon, start = self.reach_registered()
        fixture.set_node(height=start + 6)
        daemon.step()
        state = fixture.node()
        state["release"]["c0" * 32]["phase"] = "landed"
        state["height"] = start + 17
        state["fail"] = {"model/info": "unavailable"}
        store.write_json(fixture.node_state, state)
        daemon.stop_training("test")
        for _ in range(3):
            daemon.step()
        restarted = daemons.Daemon(fixture.config, clock=fixture.clock)
        fixture.daemons.append(restarted)
        restarted.step()
        self.assertEqual(len([h for h in fixture.history() if h.get("verdict") == "accepted"]), 1)
        cycle = [h for h in fixture.history() if h.get("verdict")][0]["cycle"]
        restarted.append_history({"cycle": cycle, "verdict": "accepted"})
        self.assertEqual(len([h for h in fixture.history() if h.get("cycle") == cycle]), 1)

    def test_supervision_runs_while_the_node_is_unavailable(self):
        fixture = Fixture(self, trainer={"attempt_sleep": 60, "evaluate": PASS})
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "training"))
        proc = daemon.procs[daemon.state["training"]["pid"]]
        fixture.set_node(fail={"chain/head": "unavailable"})
        store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": False})
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertIsNotNone(proc.poll())

    def test_a_lowered_memory_cap_ends_the_running_attempt(self):
        fixture = Fixture(self, trainer={"attempt_sleep": 60, "evaluate": PASS})
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "training"))
        proc = daemon.procs[daemon.state["training"]["pid"]]
        store.write_json(os.path.join(fixture.contributor, "control.json"),
                         {"run": True, "max_memory_gb": 8, "steering": "off"})
        daemon.step()
        self.assertIsNotNone(proc.poll())
        self.assertIn("memory cap", fixture.history()[0]["why"])
        self.assertTrue(fixture.until(lambda: fixture.phase() == "training"))
        self.assertEqual(daemon.state["training"]["plan"]["budget"]["memory_gb"], 8)
        daemon.stop_training("test end")

    def test_once_mode_supervises_its_trainer_to_the_end(self):
        fixture = Fixture(self, trainer={"attempt_sleep": 1, "evaluate": PASS}, poll_seconds=0.1)
        fixture.start(approve=True)
        path = os.path.join(fixture.root, "daemon.json")
        store.write_json(path, fixture.config)
        sys.path.insert(0, os.path.dirname(HERE))
        import loop as cli
        for sig in (signal.SIGTERM, signal.SIGINT):
            self.addCleanup(signal.signal, sig, signal.getsignal(sig))
        cli.main(["daemon", "--config", path, "--once"])
        events = [r["event"] for r in store.Journal(os.path.join(fixture.config["work"], "journal.jsonl")).lines()]
        self.assertIn("attempt", events)
        state = store.read_json(os.path.join(fixture.config["work"], "state.json"))
        training = state["training"]
        self.assertTrue(training is None or not training.get("pid") or training["phase"] != "training",
                        (events, training))

    def test_the_watcher_pauses_and_ends_the_trainer_without_the_main_loop(self):
        busy = os.path.join(tempfile.mkdtemp(), "busy")
        self.addCleanup(shutil.rmtree, os.path.dirname(busy), True)
        fixture = Fixture(self, trainer={"attempt_sleep": 60, "evaluate": PASS},
                          pause_when=["/bin/sh", "-c", 'test -e "%s"' % busy])
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "training"))
        pid = daemon.state["training"]["pid"]
        stat = lambda: subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True).stdout.decode()
        open(busy, "w").close()
        daemon.watch()
        self.assertIn("T", stat())
        os.remove(busy)
        daemon.watch()
        self.assertNotIn("T", stat())
        store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": False})
        daemon.watch()
        daemon.procs[pid].wait(timeout=10)
        daemon.step()
        self.assertIsNone(daemon.state["training"])


if __name__ == "__main__":
    unittest.main()
