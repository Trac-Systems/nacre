"""The daemon against a mock node, a mock trainer and a mock signer.

Run: python3 -I -m unittest discover -s tools/contributor/loop/tests -t tools/contributor/loop
"""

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
        self.config = daemons.make_config({
            "nacre": nacre, "data": self.data, "work": os.path.join(self.root, "work"),
            "heldout": os.path.join(self.root, "heldout"),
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
        policy = store.read_json(os.path.join(fixture.data, "training", "policy.json"))
        self.assertEqual(bytes(policy["grants"][0]["build_payload"]).hex(), payload["id"])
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
        fixture.set_node(height=start + 17)
        self.assertTrue(fixture.until(lambda: any(h.get("verdict") for h in fixture.history()), advance=1))
        entry = [h for h in fixture.history() if h.get("verdict")][0]
        self.assertEqual((entry["verdict"], entry["outcome"], entry["submitted"]), ("missed-window", "missed", True))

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

    def test_provision_is_the_owners_explicit_choice(self):
        base = {"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "work": "/w",
                "signer": {"commit": ["s"], "opening": ["s"]}}
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config(base)
        self.assertEqual(daemons.make_config(dict(base, provision="builtin"))["provision"], "builtin")
        self.assertEqual(daemons.make_config(dict(base, provision=["/x"]))["provision"], ["/x"])

    def test_unknown_config_field_is_refused(self):
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config({"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "work": "/w",
                                 "signer": {"commit": ["s"], "opening": ["s"]}, "provision": "builtin",
                                 "endpoint": "https://x"})


if __name__ == "__main__":
    unittest.main()
