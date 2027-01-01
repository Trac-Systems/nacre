"""The daemon against a mock node, a mock trainer and a mock signer.

Run: python3 -I -m unittest discover -s tools/contributor/loop/tests -t tools/contributor/loop
"""

import base64
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import call, patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import daemon as daemons, plan as plans, sources, store  # noqa: E402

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
            "version": 1, "payout": None,
            "grants": [{"principal": "contributor", "network": 1, "fork": 0, "account": "aa" * 32,
                        "work": "81" * 32, "filing": "82" * 32, "requests": 100, "expiry": 10000,
                        "fees": 0, "device_millis": 9_000_000, "opening_millis": 60_000, "build_payload": None}]})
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
                    proc.kill()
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
    def test_local_stream_and_index_are_streamed_without_a_reference_cap(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        path = os.path.join(fixture.config["train"], "wiki-en")
        raw = b"\x02\0\0\0" * 300000
        store.write_atomic(path + ".bin", raw)
        index = bytes(8) + (len(raw) // 4).to_bytes(8, "little")
        store.write_atomic(path + ".idx", index)
        with patch.object(daemons.inputs, "REF_BYTES", 8), patch.object(daemons.inputs, "MAX_INDEX_BYTES", 8):
            daemon.step()
        stream = daemon.state["training"]["inputs"]["wiki-en"]
        self.assertEqual(stream["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(stream["index_sha256"], hashlib.sha256(index).hexdigest())

    def test_one_unreadable_index_leaves_the_other_source_in_the_plan(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        index = os.path.join(fixture.config["train"], "wiki-en.idx")
        store.write_atomic(index, b"")
        daemon.step()
        training = daemon.state["training"]
        self.assertEqual(training["phase"], "training")
        self.assertIn("source-skipped", fixture.journal())
        self.assertEqual(list(training["inputs"]), ["code-a"])
        saved = store.read_json(os.path.join(training["dir"], "plan.json"))
        self.assertEqual(saved, training["plan"])
        self.assertEqual([row["source"] for row in saved["data"]], ["code-a"])
        store.write_atomic(os.path.join(fixture.config["train"], "code-a.bin"), b"")
        with self.assertRaises(daemons.ConfigError):
            daemon.write_trainer_sources(training)
        self.assertEqual(saved, training["plan"])

    def test_denied_node_operations_are_named_in_one_status_reason(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.set_node(fail={"node/sync": "permission-denied", "work/edit-capacity": "permission-denied"})
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertEqual(fixture.status()["paused_reason"],
                         "The training service's node permission is missing: node/sync, work/edit-capacity. "
                         "Add them to this service's grant.")
        self.assertEqual(fixture.status()["state"], "waiting")
        self.assertIn("work/edit-capacity", fixture.operations())
        self.assertFalse(os.path.exists(fixture.trainer_file + ".calls"))

    def test_denied_capacity_names_other_missing_permissions_in_the_standing_grant(self):
        fixture = Fixture(self)
        home = os.path.join(fixture.root, "home")
        fixture.config["env"]["HOME"] = home
        required = daemons.nodes.STANDING_OPERATIONS
        store.write_json(os.path.join(home, ".nacre", "grants.json"), {
            "version": 1, "grants": [{"principal": "contributor", "network": 1, "fork": 0, "client": "cli",
                                       "operations": sorted(required - {"exam/inventory", "compute/budget"})}]})
        fixture.set_node(fail={"work/edit-capacity": "permission-denied"})
        daemon = fixture.start(approve=True)
        daemon.step()
        self.assertEqual(fixture.status()["paused_reason"],
                         "The training service's node permission is missing: compute/budget, exam/inventory. "
                         "Add them to this service's grant.")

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
        self.assertEqual(status["state"], "waiting")
        self.assertIn("approved data source", status["paused_reason"])
        self.assertFalse(os.path.exists(fixture.trainer_file + ".calls"))

    def test_a_standing_source_policy_approves_matching_sources_and_others_wait(self):
        fixture = Fixture(self)
        store.write_json(sources.policy_path(fixture.contributor), {"version": 1, "licenses": ["MIT"]})
        daemon = fixture.start()
        entries = {e["id"]: e for e in sources.load(fixture.contributor)}
        self.assertEqual((entries["code-a"]["status"], entries["code-a"]["decided_by"]), ("approved", "policy"))
        self.assertIsInstance(entries["code-a"]["decided_at"], int)
        self.assertEqual((entries["wiki-en"]["status"], entries["wiki-en"]["decided_by"]), ("pending", None))
        self.assertEqual(set(sources.approved(list(entries.values()))), {"code-a"})
        # The approved source trains without a person.
        self.assertTrue(fixture.until(lambda: daemon.state.get("training") is not None))
        self.assertEqual({d["source"] for d in daemon.state["training"]["plan"]["data"]}, {"code-a"})

    def test_a_source_policy_with_limits_or_errors_approves_nothing_outside_them(self):
        fixture = Fixture(self)
        limited = {"version": 1, "licenses": ["mit", "cc-by-sa-4.0"], "origins": ["proposed-by-agent"]}
        store.write_json(sources.policy_path(fixture.contributor), limited)
        policy = sources.load_policy(fixture.contributor)
        entry = {"id": "x", "license": "mit", "origin": "starter", "revision": "r1", "size_bytes": 10}
        self.assertFalse(sources.policy_matches(policy, entry))
        self.assertTrue(sources.policy_matches(policy, {**entry, "origin": "proposed-by-agent"}))
        self.assertFalse(sources.policy_matches(policy, {**entry, "origin": "proposed-by-agent", "revision": ""}))
        sized = sources.load_policy(fixture.contributor) | {"max_bytes": 5}
        self.assertFalse(sources.policy_matches(sized, {**entry, "origin": "proposed-by-agent"}))
        self.assertFalse(sources.policy_matches(sized, {**entry, "origin": "proposed-by-agent", "size_bytes": None}))
        for broken in ({"version": 2, "licenses": ["mit"]}, {"version": 1, "licenses": []},
                       {"version": 1, "licenses": ["mit"], "origins": ["added-by-human"]},
                       {"version": 1, "licenses": ["mit"], "max_bytes": 0},
                       {"version": 1, "licenses": ["mit"], "origins": [{}]},
                       {"version": True, "licenses": ["mit"]}, {"version": 1, "licenses": ["mit"], "max_bytes": None}):
            store.write_json(sources.policy_path(fixture.contributor), broken)
            self.assertIsNone(sources.load_policy(fixture.contributor), broken)
        os.remove(sources.policy_path(fixture.contributor))
        self.assertIsNone(sources.load_policy(fixture.contributor))
        fixture.start()
        self.assertTrue(all(e["status"] == "pending" for e in sources.load(fixture.contributor)))

    def test_local_fetch_inventory_survives_registration_and_mirror_conflicts(self):
        fixture = Fixture(self)
        store.write_json(sources.policy_path(fixture.contributor),
                         {"version": 1, "licenses": ["MIT"], "max_bytes": 6})
        pin = {"version": 2, "files": [{"path": "a.txt.gz", "bytes": 6, "sha256": "a" * 64,
                                       "codec": "gzip-v1", "format": "text-v1"}]}
        entry = {"id": "pinned", "name": "Pinned text", "url": "https://example.org/a.txt.gz",
                 "revision": "r1", "license": "MIT", "license_evidence_url": "https://example.org/license",
                 "size_bytes": None, "origin": "starter", "fetch_pin": pin}
        self.assertEqual(sources.add_pending(fixture.contributor, [entry]), ["pinned"])
        local = sources.load(fixture.contributor)[0]
        self.assertEqual((local["fetch_pin"], local["status"]), (pin, "approved"))
        self.assertNotIn("fetch_pin", sources.public(local))
        changed = dict(pin, files=[dict(pin["files"][0], sha256="b" * 64)])
        self.assertEqual(sources.add_pending(fixture.contributor, [dict(entry, fetch_pin=changed)]), [])
        remote = dict(local, fetch_pin=changed, decided_at=local["decided_at"] + 1, decided_by="human")
        self.assertEqual(sources.merge([local], [remote]), [local])
        self.assertEqual(sources.merge([], [remote]), [])
        rejected = dict(sources.public(local), status="rejected", decided_by="human",
                        decided_at=local["decided_at"] + 2)
        self.assertEqual(sources.merge([local], [rejected])[0]["fetch_pin"], pin)
        self.assertEqual(sources.merge([local], [rejected])[0]["status"], "rejected")

    def test_at_start_a_legacy_shard_without_node_evidence_stays_pending(self):
        teacher_dir = tempfile.mkdtemp(prefix="loop-teacher-")
        self.addCleanup(shutil.rmtree, teacher_dir, True)
        fixture = Fixture(self, teacher_dir=teacher_dir)
        entries = []
        for ident in ("teacher-notes-1", "teacher-notes-2"):
            shard = os.path.join(teacher_dir, ident)
            os.makedirs(shard)
            with open(os.path.join(shard, "data.jsonl"), "w") as handle:
                handle.write(json.dumps({"text": "Text of %s." % ident, "model": "example-model-a",
                                         "request_ids": ["r1"]}) + "\n")
            store.write_json(os.path.join(shard, "provenance.json"), {
                "teacher": [{"model": "example-model-a", "request_ids": ["r1"]}], "records": 1,
                "license": "teacher-output"})
            # As an earlier version entered it: no origin of its own, no pin.
            entries.append({"id": ident, "name": "Teacher text %s" % ident, "url": "local:%s" % ident,
                            "revision": None, "license": "teacher-output", "license_evidence_url": None,
                            "size_bytes": 1, "origin": "added-by-human", "provenance_note": "",
                            "status": "pending", "decided_by": None, "decided_at": None})
        entries[1].update(status="rejected", decided_by="human", decided_at=7)
        sources.save(fixture.contributor, entries)
        store.write_json(sources.policy_path(fixture.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        fixture.start()
        found = {e["id"]: e for e in sources.load(fixture.contributor)}
        first = found["teacher-notes-1"]
        self.assertEqual((first["origin"], first["status"], first["decided_by"]), ("added-by-human", "pending", None))
        self.assertIsNone(first["revision"])
        self.assertEqual(found["teacher-notes-2"], entries[1])
        self.assertNotIn("sources-reconsidered", fixture.journal())
        # Starter sources keep the default origins: they still wait.
        self.assertEqual((found["wiki-en"]["status"], found["code-a"]["status"]), ("pending", "pending"))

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
        at = {"network": 1, "fork": 0, "height": "1", "block_id": "01" * 32}
        state["results"] = [{"at": at, "name": "public.payment", "value": "337577", "unit": "base-units"},
                            {"at": at, "name": "registration-burn", "value": "1100", "unit": "base-units"}]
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
                                       "resources", "machine"})
        self.assertEqual(status["version"], 1)
        self.assertIn(status["state"], daemons.STATES)
        self.assertEqual(set(status["plan"]), {"method", "regions", "data", "rationale", "steering"})
        self.assertEqual(set(status["plan"]["steering"]), {"model", "request_ids"})
        self.assertEqual(set(status["local"]), {"exam_gain", "heldout_before", "heldout_after", "floor"})
        self.assertEqual(set(status["resources"]), {"memory_gb", "memory_cap_gb", "gpu"})
        self.assertEqual(status["resources"]["memory_cap_gb"], 24)
        self.assertEqual(status["machine"], "test-machine")
        self.assertEqual(oct(os.stat(os.path.join(fixture.contributor, "status.json")).st_mode & 0o7777), "0o600")
        daemon.stop_training("test end")

    def test_status_files_stay_owner_only_for_a_network_switch(self):
        # A network switch keeps both files in place and refuses any mode but
        # 0600, so the loop narrows earlier copies and writes new ones so.
        fixture = Fixture(self)
        paths = [os.path.join(fixture.contributor, name) for name in ("status.json", "history.jsonl")]
        registry = os.path.join(fixture.contributor, "sources.json")
        for path in paths:
            with open(path, "w") as handle:
                handle.write("")
            os.chmod(path, 0o644)
        if not os.path.exists(registry):
            sources.save(fixture.contributor, [])
        self.assertEqual(oct(os.stat(registry).st_mode & 0o7777), "0o600")
        os.chmod(registry, 0o644)
        daemon = fixture.start(approve=True)
        for path in paths + [registry]:
            self.assertEqual(oct(os.stat(path).st_mode & 0o7777), "0o600", path)
        for path in paths:
            os.remove(path)
        daemon.write_status()
        daemon.append_history({"cycle": 1, "outcome": "test"})
        for path in paths:
            self.assertEqual(oct(os.stat(path).st_mode & 0o7777), "0o600", path)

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
        self.assertEqual(request["regions"], ["layers.0.mlp", "layers.1.mlp", "layers.1.attn", *plans.BOOTSTRAP_REGIONS])
        plan = {"method": "weight-space", "regions": ["lm_head.weight"], "data": [{"source": "code-a", "weight": 2}],
                "budget": {"seconds": 99999, "steps": 10, "memory_gb": 99}, "hyper": {"rank": 4}, "seed": 7,
                "rationale": "test", "assist": [{"model": "example-model-a", "request_ids": ["req-1"]}]}
        store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % training["request"]),
                         {"request": training["request"], "plan": plan,
                          "steering": {"model": "example-model-a", "request_ids": ["req-1"]}})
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
                       "license": "mit", "locator": "https://example.org/code",
                       "sha256": hashlib.sha256(b"\x01\0\0\0" * 2048).hexdigest()},
        }})
        status = fixture.status()
        self.assertEqual(status["plan"]["steering"]["model"], "example-model-a")
        self.assertNotIn("spend_today", status)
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

    def test_conflicting_steering_rows_fall_back_in_the_same_cycle(self):
        fixture = Fixture(self, steering="auto", methods=["gradient"])
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        cycle, request = training["cycle"], training["request"]
        plan = {"method": "gradient", "regions": [{"tensor": "lm_head.weight", "rows": [2, 5]}, "lm_head.*"],
                "data": [{"source": "code-a", "weight": 1}]}
        store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % request),
                         {"request": request, "plan": plan})
        daemon.step()
        self.assertIs(daemon.state["training"], training)
        self.assertEqual((training["phase"], training["cycle"], training["plan_source"]),
                         ("training", cycle, "default"))
        self.assertEqual(training["plan"]["method"], "gradient")
        refusals = [entry["reason"] for entry in daemon.journal.lines() if entry["event"] == "plan-refused"]
        self.assertEqual(refusals, ["conflicting row selections for lm_head.weight: select one row span per tensor"])
        self.assertEqual(fixture.history(), [])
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
        with patch.object(daemons, "group_signal", wraps=daemons.group_signal) as sent:
            open(busy, "w").close()
            daemon.step()
            self.assertTrue(daemon.state["training"]["paused"])
            self.assertEqual(fixture.status()["state"], "waiting")
            sent.assert_called_with(pid, signal.SIGSTOP)
            os.remove(busy)
            daemon.step()
            self.assertFalse(daemon.state["training"]["paused"])
            sent.assert_called_with(pid, signal.SIGCONT)
        self.assertIn("pause", fixture.journal())
        self.assertIn("resume", fixture.journal())
        daemon.stop_training("test end")

    def test_busy_service_delays_a_new_cycle(self):
        fixture = Fixture(self, pause_when=["/usr/bin/true"])
        daemon = fixture.start(approve=True)
        daemon.step()
        self.assertIsNone(daemon.state["training"])
        self.assertEqual(fixture.status()["state"], "waiting")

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

    def unconfirmed_commit(self, code):
        """A submission back at `signed` whose filing reply was lost, with no
        registration the node reports yet."""
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.submission_phase() == "filed", advance=1)
        daemon.state["submission"]["phase"] = "signed"
        state = fixture.node()
        state["release"] = {}
        state["fail"] = {"work/commit": code}
        store.write_json(fixture.node_state, state)
        return fixture, daemon

    def test_an_unconfirmed_commit_retries_the_same_signed_record(self):
        for code in ("filing-unconfirmed", "filing-in-progress", "timeout"):
            fixture, daemon = self.unconfirmed_commit(code)
            prepares = fixture.operations().count("work/commit-prepare")
            commits = fixture.operations().count("work/commit")
            for _ in range(3):
                daemon.step()
            self.assertEqual(fixture.submission_phase(), "signed", code)
            self.assertEqual(daemon.state["submission"]["commit_attempts"], 0, code)
            self.assertEqual(fixture.operations().count("work/commit-prepare"), prepares, code)
            self.assertEqual(fixture.operations().count("work/commit"), commits + 3, code)
            self.assertIn("commit-unconfirmed", fixture.journal())
            # Once the node answers, the identical record files.
            fixture.set_node(fail={})
            daemon.step()
            self.assertEqual(fixture.submission_phase(), "filed", code)
            filed = [call for call in fixture.node()["calls"] if call[:2] == ["work", "commit"]]
            self.assertEqual(len({json.dumps(call) for call in filed}), 1, code)

    def test_an_unconfirmed_commit_after_its_window_waits_for_release_status(self):
        fixture, daemon = self.unconfirmed_commit("filing-unconfirmed")
        fixture.set_node(height=daemon.state["submission"]["register_by"] + 1)
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "filed")
        self.assertNotIn("work/commit-prepare", fixture.operations()[-3:])

    def test_a_duplicate_reveal_is_held_by_the_node_and_never_sent_again(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        fixture.until(lambda: fixture.submission_phase() == "registered", advance=1)
        start = int(daemon.state["submission"]["deadline"]["start"])
        fixture.set_node(height=start + 6, fail={"work/reveal": "filing-in-progress"})
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "revealed")
        self.assertIn("reveal-unconfirmed", fixture.journal())
        reveals = fixture.operations().count("work/reveal")
        daemon.step()
        self.assertEqual(fixture.operations().count("work/reveal"), reveals)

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
                "signer": {"commit": ["s"], "opening": ["s"]}, "caps": {"memory_gb": 8}}
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config(base)
        self.assertEqual(daemons.make_config(dict(base, provision="builtin"))["provision"], "builtin")
        self.assertEqual(daemons.make_config(dict(base, provision=["/x"]))["provision"], ["/x"])

    def test_signer_session_names_the_automation_key(self):
        base = {"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "train": "/train", "work": "/w",
                "provision": "builtin", "caps": {"memory_gb": 8}}
        signer = {"commit": ["s"], "opening": ["s"]}
        config = daemons.make_config(dict(base, signer=dict(signer, session={"key_id": 2, "seed": "/k/seed"})))
        self.assertEqual(config["signer"]["session"], {"key_id": 2, "seed": "/k/seed"})
        self.assertNotIn("session", daemons.make_config(dict(base, signer=signer))["signer"])
        for bad in ({"key_id": -1, "seed": "/k"}, {"key_id": 1 << 32, "seed": "/k"}, {"key_id": "1", "seed": "/k"},
                    {"key_id": 1, "seed": "relative"}, {"key_id": 1}, {"key_id": 1, "seed": "/k", "x": 1}, "1:/k"):
            with self.assertRaises(daemons.ConfigError, msg=repr(bad)):
                daemons.make_config(dict(base, signer=dict(signer, session=bad)))
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config(dict(base, signer=dict(signer, pledge=["s"])))

    def test_the_signer_gets_the_automation_key(self):
        fixture = Fixture(self, signer={"commit": [sys.executable, "-I", os.path.join(HERE, "mock_signer.py"), "commit"],
                                        "opening": [sys.executable, "-I", os.path.join(HERE, "mock_signer.py"), "opening"],
                                        "session": {"key_id": 3, "seed": "/keys/automation.seed"}})
        real = subprocess.run
        seen = []

        def runner(command, **kwargs):
            if command in (fixture.config["signer"]["commit"], fixture.config["signer"]["opening"]):
                seen.append(kwargs["env"].get("NACRE_CONTRIBUTOR_SESSION"))
            return real(command, **kwargs)
        daemon = daemons.Daemon(fixture.config, clock=fixture.clock, runner=runner)
        fixture.daemons.append(daemon)
        fixture.daemon = daemon
        approve_all(fixture.contributor)
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "registered", advance=1))
        self.assertEqual(seen, ["3:/keys/automation.seed"])

    def test_without_signer_commands_the_node_signs(self):
        base = {"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "train": "/train", "work": "/w",
                "provision": "builtin", "caps": {"memory_gb": 8}}
        self.assertEqual(daemons.make_config(base)["signer"], {})
        self.assertEqual(daemons.make_config(dict(base, signer={}))["signer"], {})
        for bad in ({"commit": ["s"]}, {"opening": ["s"]}, {"session": {"key_id": 1, "seed": "/k"}}, ["s"]):
            with self.assertRaises(daemons.ConfigError, msg=repr(bad)):
                daemons.make_config(dict(base, signer=bad))

    def test_missing_key_before_inspection_backs_off_across_heads_and_restart(self):
        fixture = Fixture(self, signer={})
        service = fixture.start(approve=True)
        selector = {"account": "aa" * 32, "key_id": 0}
        fixture.set_node(fail={"work/edit-capacity": "human-action-required"}, sessions=[selector])
        service.step()
        self.assertEqual(fixture.status()["paused_reason"], daemons.KEY_WAIT)
        fixture.clock.advance(service.config["poll_seconds"])
        service.step()
        wait = service.state["capacity_wait"]
        self.assertEqual(wait["kept_until"] - fixture.clock(), 2 * service.config["poll_seconds"])
        service = fixture.start()
        fixture.set_node(height=101)
        fixture.clock.advance(service.config["poll_seconds"])
        service.step()
        self.assertEqual(fixture.operations().count("work/edit-capacity"), 2)
        self.assertEqual(fixture.history(), [])
        # The approval was present before the key landed on chain.
        fixture.set_node(fail={}, session=dict(selector, session_key_next_id=1))
        service.step()
        self.assertEqual(fixture.phase(), "training")
        self.assertNotIn("capacity_wait", service.state)
        self.assertEqual(service.state["training"]["cycle"], 0)

    def test_missing_node_signer_keeps_the_submission_and_backs_off(self):
        fixture = Fixture(self, signer={})
        service = fixture.start(approve=True)
        fixture.set_node(fail={"work/commit-prepare": "human-action-required"})
        self.assertTrue(fixture.until(lambda: (service.state["submission"] or {}).get("authority_wait"), advance=1))
        kept = service.state["submission"]
        first = kept["kept_until"]
        self.assertEqual(fixture.status()["state"], "waiting")
        for _ in range(3):
            service.step()
        self.assertEqual(fixture.operations().count("work/commit-prepare"), 1)
        fixture.clock.advance(first - fixture.clock())
        self.assertTrue(fixture.until(lambda: kept["kept"] == 2, advance=1))
        self.assertEqual(kept["kept_until"] - fixture.clock(), 2 * service.config["poll_seconds"])
        fixture.set_node(fail={})
        fixture.clock.advance(kept["kept_until"] - fixture.clock())
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "registered", advance=1))
        self.assertEqual(service.state["submission"]["cycle"], kept["cycle"])

    def test_the_node_signs_files_and_opens_without_an_outside_signer(self):
        fixture = Fixture(self, signer={})
        real = subprocess.run
        signers = []

        def runner(command, **kwargs):
            if "mock_signer.py" in " ".join(map(str, command)):
                signers.append(command)
            return real(command, **kwargs)
        daemon = daemons.Daemon(fixture.config, clock=fixture.clock, runner=runner)
        fixture.daemons.append(daemon)
        fixture.daemon = daemon
        approve_all(fixture.contributor)
        self.assertTrue(fixture.until(lambda: fixture.submission_phase() == "filed", advance=1))
        prepares = [call for call in fixture.node()["calls"] if call[:2] == ["work", "commit-prepare"]]
        self.assertTrue(prepares and all("--sign" in call for call in prepares))
        committed = fixture.node()["committed"]
        self.assertEqual(json.loads(committed[committed.index("--commit") + 1])["id"], "c0" * 32)
        self.assertEqual(committed[committed.index("--prepared") + 1], "ee" * 32)
        self.assertEqual(committed[committed.index("--authority") + 1], "Tk9ERQ")
        budget = json.loads(committed[committed.index("--budget") + 1])
        self.assertEqual((budget["account"], budget["key_id"], budget["spend_cap"]), ("aa" * 32, 0, "0"))
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "registered")
        start = int(daemon.state["submission"]["deadline"]["start"])
        # Before its draw is ready the node refuses, and the loop asks again.
        fixture.set_node(height=start + 6, fail={"work/reveal": "busy"})
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "opened")
        self.assertIn("node-error", fixture.journal())
        fixture.set_node(fail={})
        daemon.step()
        self.assertEqual(fixture.submission_phase(), "revealed")
        revealed = fixture.node()["revealed"]
        self.assertEqual(revealed[revealed.index("--commit") + 1], "c0" * 32)
        self.assertNotIn("--opening", revealed)
        self.assertEqual(json.loads(revealed[revealed.index("--budget") + 1]), budget)
        self.assertEqual(signers, [])
        self.assertFalse(os.path.exists(os.path.join(daemon.state["submission"]["dir"], "calls-opening.json")))

    def test_unknown_config_field_is_refused(self):
        with self.assertRaises(daemons.ConfigError):
            daemons.make_config({"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "train": "/train", "work": "/w",
                                 "signer": {"commit": ["s"], "opening": ["s"]}, "provision": "builtin",
                                 "caps": {"memory_gb": 8}, "endpoint": "https://x"})

    def test_the_memory_cap_is_the_persons_choice(self):
        base = {"nacre": "n", "data": "/d", "trainer": ["t"], "heldout": "/h", "train": "/train", "work": "/w",
                "signer": {"commit": ["s"], "opening": ["s"]}, "provision": "builtin"}
        for caps in (None, {}, {"memory_gb": 0}, {"memory_gb": True}, {"memory_gb": "<the trainer memory cap>"}):
            with self.assertRaises(daemons.ConfigError):
                daemons.make_config(dict(base, caps=caps) if caps is not None else base)
        config = daemons.make_config(dict(base, caps={"memory_gb": 12.5}))
        self.assertEqual(config["caps"], {"seconds": 4 * 3600, "steps": 200000, "memory_gb": 12.5})

    def test_steering_control_takes_auto_off_or_one_model_id(self):
        fixture = Fixture(self)
        daemon = fixture.start(approve=True)
        path = os.path.join(fixture.contributor, "control.json")
        for value, expected in (("auto", "auto"), ("off", "off"), ("example-model-b", "example-model-b"),
                                ("x" * 128, "x" * 128), ("x" * 129, "auto"), ("", "auto"), (7, "auto"),
                                (None, "auto"), ("a b", "auto"), ("auto\n", "auto")):
            store.write_json(path, {"run": True, "steering": value})
            self.assertEqual(daemon.control()["steering"], expected, value)
        store.write_json(path, {"run": True, "steering": "example-model-b"})
        daemon.step()
        request = store.read_json(os.path.join(fixture.config["steer"]["outbox"],
                                               "request-%s.json" % daemon.state["training"]["request"]))
        self.assertEqual(request["steering"], "example-model-b")
        self.assertNotIn("spend_today", request)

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
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "evaluating"))
        fixture.set_node(height=101)
        self.assertTrue(fixture.until(lambda: daemon.state.get("submission") is not None))
        self.assertNotIn("stale-base", [h["outcome"] for h in fixture.history()])
        self.assertEqual(daemons.model_identity({"model": release(1, 100)}),
                         daemons.model_identity({"model": release(9, 555)}))
        self.assertNotEqual(daemons.model_identity({"model": release(1, 100)}),
                            daemons.model_identity({"model": release(1, 100, model=b"\x08" * 32)}))

    def test_the_work_budget_follows_the_node_allowance_not_a_fixed_count(self):
        fixture = Fixture(self)
        fixture.set_node(work_approval={"height": "100", "expiry": "1000", "requests_remaining": 5,
                                        "device_millis_remaining": "1"})
        fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.node().get("budgets")))
        self.assertEqual(set(fixture.node()["budgets"]), {4294967295})
        self.assertIn("node/principal", fixture.operations())

    def test_a_used_up_work_allowance_files_no_build(self):
        fixture = Fixture(self)
        fixture.set_node(work_approval={"height": "100", "expiry": "1000", "requests_remaining": 0,
                                        "device_millis_remaining": "1"})
        fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.history()))
        self.assertIn("used up", json.dumps(fixture.history()[0]))
        self.assertNotIn("work/build", fixture.operations())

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
        at = {"network": 1, "fork": 0, "height": "1", "block_id": "01" * 32}
        state["results"] = [{"at": at, "name": "public.gain", "value": "9100", "unit": "ticks"},
                            {"at": at, "name": "public.payment", "value": "5", "unit": "base-units"}]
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
        self.assertEqual(fixture.status()["state"], "waiting")

    def test_a_refused_default_plan_is_recorded_and_the_loop_continues(self):
        fixture = Fixture(self, methods=["gradient"], hyper_bounds={"gradient": {"lr": ["float", 1e-3, 1e-2]}})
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
            plan = {"method": "weight-space", "regions": ["lm_head.weight"], "data": [{"source": "code-a", "weight": 2}],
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

    def steering_reply(self, fixture, daemon, steering_model, assist_model):
        request = daemon.state["training"]["request"]
        plan = {"method": "weight-space", "regions": ["lm_head.weight"], "data": [{"source": "code-a", "weight": 2}],
                "hyper": {"rank": 4}, "seed": 7, "rationale": "pinned",
                "assist": [{"model": assist_model, "request_ids": ["req-1"]}]}
        store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % request),
                         {"request": request, "plan": plan,
                          "steering": {"model": steering_model, "request_ids": ["req-1"]}})
        daemon.step()
        return daemon.state["training"]

    def test_a_plan_from_a_model_the_steering_choice_does_not_name_is_not_used(self):
        for pinned, model, assist, used in (
                ("example-model-b", "example-model-a", "example-model-a", "default"),
                ("example-model-b", "example-model-b", "example-model-b", "steering"),
                ("auto", "example-model-b", "example-model-a", "default"),
                ("auto", None, "example-model-a", "default")):
            fixture = Fixture(self, steering="auto")
            daemon = fixture.start(approve=True)
            daemon.step()
            # The person switches while the steering agent waits on the model.
            store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": True, "steering": pinned})
            training = self.steering_reply(fixture, daemon, model, assist)
            self.assertEqual(training["plan_source"], used, (pinned, model, assist))
            if used == "default":
                self.assertIn("plan-refused", fixture.journal())
            daemon.stop_training("test end")

    def test_an_unproved_local_teacher_shard_is_excluded_from_steering(self):
        teacher = tempfile.mkdtemp(prefix="teacher-")
        self.addCleanup(shutil.rmtree, teacher, True)
        os.makedirs(os.path.join(teacher, "code-a"), mode=0o700)
        store.write_json(os.path.join(teacher, "code-a", "provenance.json"), {
            "teacher": [{"model": "example-model-c", "request_ids": ["chatcmpl-1"]}], "records": 1})
        fixture = Fixture(self, steering="auto", teacher_dir=teacher)
        daemon = fixture.start(approve=True)
        daemon.step()
        training = self.steering_reply(fixture, daemon, "example-model-c", "example-model-c")
        self.assertEqual(training["plan_source"], "default")
        self.assertEqual(training["plan"]["data"], [{"source": "wiki-en", "weight": 1}])

    def prepared_teacher(self, fixture, ident, model="example-model-c", request_ids=None):
        record = {"version": 1, "kind": "teacher", "documents": 1, "tokens": 2048, "removed_exam": 0,
                  "removed_near_heldout": 0}
        if request_ids is not None:
            record["teacher"] = [{"model": model, "request_ids": list(request_ids)}]
        store.write_json(os.path.join(fixture.config["train"], ident + ".json"), record)

    def test_a_prepared_teacher_shard_needs_its_verified_origin(self):
        fixture = Fixture(self, steering="off")
        self.prepared_teacher(fixture, "code-a", request_ids=["chatcmpl-1", "chatcmpl-2"])
        daemon = fixture.start(approve=True)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "training"))
        plan = daemon.state["training"]["plan"]
        self.assertEqual(([d["source"] for d in plan["data"]], plan["assist"]), (["wiki-en"], []))

    def test_a_legacy_local_teacher_binary_cannot_lose_its_origin_when_metadata_is_missing(self):
        fixture = Fixture(self, steering="off")
        daemon = fixture.start(approve=True)
        entries = sources.load(fixture.contributor)
        for entry in entries:
            if entry["id"] == "code-a":
                entry.update(origin="added-by-human", url="local:code-a", license="teacher-output",
                             revision=None)
        sources.save(fixture.contributor, entries)
        self.assertTrue(fixture.until(lambda: fixture.phase() == "training"))
        self.assertEqual(daemon.state["training"]["plan"]["data"], [{"source": "wiki-en", "weight": 1.0}])

    def test_default_sources_rotate_and_keep_complete_compatible_recipes(self):
        fixture = Fixture(self)
        daemon = fixture.start()
        identifiers = ("teacher-a", "teacher-b", "teacher-c")
        approved = dict.fromkeys(identifiers, {})
        available = {ident: {"license": "teacher-output", "teacher": {"model": "example-model-c",
                     "request_ids": [ident + "-%d" % n for n in range(120)]}} for ident in identifiers}
        chosen = []
        for cycle in range(3):
            selected = daemon.default_sources(approved, {"cycle": cycle}, available)
            plan = {"data": [{"source": source} for source in selected], "assist": []}
            assist = daemon.with_teacher_assist(plan, available)
            self.assertEqual(len(assist[0]["request_ids"]), 240)
            chosen.append(list(selected))
        self.assertEqual(chosen, [["teacher-a", "teacher-b"], ["teacher-b", "teacher-c"], ["teacher-c", "teacher-a"]])

    def test_gradient_plans_fit_teacher_windows_before_rotating_sources(self):
        fixture = Fixture(self, methods=["gradient"])
        daemon = fixture.start()
        available = {
            name: {"train_pairs": train, "validation_pairs": valid, "license": "teacher-output",
                   "teacher": {"model": "example-model-c", "request_ids": [name]}}
            for name, train, valid in (("a", 59, 3), ("b", 128, 1), ("c", 242, 12), ("d", 300, 0))
        }
        with (patch.object(daemon, "training_sources", return_value=dict.fromkeys(available, {})),
              patch.object(daemon, "prepared_sources", return_value=available)):
            for cycle, expected in enumerate((["b", "c"], ["c", "b"], ["a"])):
                if cycle == 2:
                    del available["b"], available["c"]
                training = {"cycle": cycle, "dir": daemon.work, "window": fixture.clock() + 1200}
                self.assertTrue(daemon.take_plan(training))
                chosen = training["plan"]
                self.assertEqual([row["source"] for row in chosen["data"]], expected)
                self.assertEqual(chosen["assist"][0]["request_ids"], expected)
                self.assertEqual(chosen["hyper"]["seq_len"], 59 if cycle == 2 else 128)

    def test_default_plans_rotate_every_teacher_shard_at_each_limit(self):
        fixture = Fixture(self, methods=["gradient"])
        daemon = fixture.start()
        names = [f"teacher-{index:02d}" for index in range(17)]
        approved = dict.fromkeys(names, {})
        for ids_per_shard, cycles, source_limit in ((2, 34, 16), (16, 17, 16), (16, 17, 17)):
            available = {
                name: {"license": "teacher-output", "train_pairs": 128, "validation_pairs": 1, "teacher": {
                    "model": "example-model-c",
                    "request_ids": [f"{name}-{index}" for index in range(ids_per_shard)],
                }} for name in names
            }
            seen = set()
            # Raising the source cap in the final case isolates the request-ID limit.
            with (self.subTest(ids_per_shard=ids_per_shard, source_limit=source_limit),
                  patch.object(plans, "MAX_SOURCES", source_limit),
                  patch.object(daemon, "training_sources", return_value=approved),
                  patch.object(daemon, "prepared_sources", return_value=available)):
                for cycle in range(cycles):
                    training = {"cycle": cycle, "dir": daemon.work, "window": fixture.clock() + 1200}
                    self.assertTrue(daemon.take_plan(training))
                    chosen = training["plan"]
                    selected = [item["source"] for item in chosen["data"]]
                    turn = cycle % len(names)
                    self.assertEqual(selected, (names[turn:] + names[:turn])[:16])
                    self.assertEqual(chosen["assist"][0]["request_ids"],
                                     [rid for name in selected for rid in available[name]["teacher"]["request_ids"]])
                    seen.update(selected)
                self.assertEqual(seen, set(names))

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

    def test_group_rss_is_checked_before_rounding_to_decimal_gb(self):
        fixture = Fixture(self, caps={"memory_gb": 8})
        daemon = fixture.start()
        training = {"pid": 42, "phase": "training", "paused": False}
        daemon.state["training"] = training
        # The group total at 8 GB is 7,812,500 KiB. Ignore the unrelated process.
        for cap, kib, over, display in (
                (8, 7_812_499, False, 8.0), (8, 7_812_500, False, 8.0),
                (8, 7_812_501, True, 8.0), (8, 8_000_000, True, 8.192),
                (64.32, 62_812_500, False, 64.32), (64.32, 62_812_501, True, 64.32)):
            listing = f"42 {kib - 1000}\n42 1000\n43 9000000\n".encode()
            with (self.subTest(kib=kib),
                  patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, listing)),
                  patch.object(daemon, "memory_cap", return_value=cap),
                  patch.object(daemon, "end_process") as end,
                  patch.object(daemon, "finish_training") as finish,
                  patch.object(daemons, "group_signal") as send):
                self.assertEqual(daemon.memory_gb(), display)
                daemon.watch()
                self.assertEqual(call(42, signal.SIGTERM) in send.call_args_list, over)
                daemon.supervise()
                self.assertEqual(end.called, over)
                if over:
                    finish.assert_called_once_with(training, "interrupted",
                                                   "the process group exceeded the memory cap of %.1f GB" % cap)

        daemon.teacher = True
        daemon.config["limits"]["keep_attempts"] = 0
        attempt = os.path.join(daemon.work, "attempts", "000001")
        raw = b'{"version":1}'
        digest = hashlib.sha256(raw).hexdigest()
        checkpoint = os.path.join(attempt, "out", "checkpoint-" + digest)
        os.makedirs(checkpoint)
        manifest = os.path.join(checkpoint, "checkpoint.json")
        store.write_atomic(manifest, raw)
        training.update(dir=attempt, cycle=1)
        rss = subprocess.CompletedProcess([], 0, b"42 8000000\n")
        with patch.object(subprocess, "run", return_value=rss), patch.object(daemons, "group_signal"):
            daemon.supervise()
        daemon.prune()
        self.assertIs(daemon.state["training"], training)
        self.assertEqual(training["phase"], "kept")
        self.assertEqual(training["checkpoint"], {"path": os.path.realpath(checkpoint), "sha256": digest})
        self.assertTrue(os.path.isfile(manifest))

    def test_failed_rss_query_leaves_usage_unknown(self):
        daemon = Fixture(self).start()
        daemon.state["training"] = {"pid": 42}
        failed = subprocess.CompletedProcess([], 1, b"42 9000000\n")
        with patch.object(subprocess, "run", return_value=failed):
            self.assertIsNone(daemon.memory_gb())
            self.assertFalse(daemon.over_memory_cap(8))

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
        with patch.object(daemons, "group_signal", wraps=daemons.group_signal) as sent:
            open(busy, "w").close()
            daemon.watch()
            sent.assert_called_with(pid, signal.SIGSTOP)
            self.assertIn(pid, daemon.watch_stopped)
            os.remove(busy)
            daemon.watch()
            sent.assert_called_with(pid, signal.SIGCONT)
            self.assertNotIn(pid, daemon.watch_stopped)
            store.write_json(os.path.join(fixture.contributor, "control.json"), {"run": False})
            daemon.watch()
            sent.assert_called_with(pid, signal.SIGTERM)
        daemon.procs[pid].wait(timeout=10)
        daemon.step()
        self.assertIsNone(daemon.state["training"])


class MethodsTest(unittest.TestCase):
    """The machine's allowed methods and the method mix."""

    def request(self, fixture, training):
        return store.read_json(os.path.join(fixture.config["steer"]["outbox"],
                                            "request-%s.json" % training["request"]))

    def reply(self, fixture, training, plan):
        store.write_json(os.path.join(fixture.config["steer"]["inbox"], "plan-%s.json" % training["request"]),
                         {"request": training["request"], "plan": plan,
                          "steering": {"model": "example-model-a", "request_ids": ["req-1"]}})

    def plan(self, method, **hyper):
        return {"method": method, "regions": ["lm_head.weight" if method == "weight-space" else "layers.1.attn"],
                "data": [{"source": "code-a", "weight": 1}],
                "hyper": hyper, "seed": 5, "rationale": "test"}

    def history(self, fixture, methods):
        with open(os.path.join(fixture.contributor, "history.jsonl"), "w") as handle:
            for cycle, method in enumerate(methods):
                handle.write(json.dumps({"cycle": 1000 + cycle, "method": method, "outcome": "gate-failed"}) + "\n")

    def test_config_refuses_unknown_methods_and_a_mix_outside_them(self):
        fixture = Fixture(self)
        base = {k: fixture.config[k] for k in ("nacre", "data", "work", "heldout", "train", "trainer", "caps",
                                               "provision")}
        for fields, words in (
                ({"grow_min_attempts": 0}, "grow_min_attempts"),
                ({"grow_min_attempts": 51}, "grow_min_attempts"),
                ({"grow_min_attempts": True}, "grow_min_attempts"),
                ({"methods": []}, "methods lists"),
                ({"methods": ["gradient", "gradient"]}, "methods lists"),
                ({"methods": ["sampling"]}, "methods lists"),
                ({"methods": ["weight-space"], "method_mix": {"window": 4, "groups": [
                    {"methods": ["gradient"], "min_share": 0.5}]}}, "only the allowed methods"),
                ({"method_mix": {"window": 0, "groups": [{"methods": ["gradient"], "min_share": 0.5}]}},
                 "window"),
                ({"method_mix": {"window": 4, "groups": [{"methods": ["gradient"], "min_share": 0.7},
                                                         {"methods": ["grow"], "min_share": 0.4}]}}, "add up"),
                ({"method_mix": {"window": 4, "groups": [{"methods": ["gradient"], "min_share": 0.2},
                                                         {"methods": ["gradient", "grow"], "min_share": 0.2}]}},
                 "disjoint"),
                ({"method_mix": {"window": 4, "groups": [{"methods": ["gradient"], "min_share": 0}]}},
                 "min_share")):
            with self.assertRaises(daemons.ConfigError) as caught:
                daemons.make_config(dict(base, **fields))
            self.assertIn(words, str(caught.exception), fields)
        config = daemons.make_config(dict(base, methods=["weight-space", "gradient"]))
        self.assertEqual(config["methods"], ["gradient", "weight-space"])
        self.assertEqual(daemons.make_config(base)["methods"], ["gradient", "grow", "weight-space"])

    def test_bounds_named_for_one_method_keep_the_built_in_bounds_of_the_others(self):
        fixture = Fixture(self)
        base = {k: fixture.config[k] for k in ("nacre", "data", "work", "heldout", "train", "trainer", "caps",
                                               "provision")}
        own = {"rank": ("int", 1, 8), "seq_len": ("int", 2, 2048)}
        config = daemons.make_config(dict(base, methods=["gradient", "weight-space"],
                                          hyper_bounds={"weight-space": own}))
        self.assertEqual(config["hyper_bounds"]["weight-space"], own)
        self.assertEqual(config["hyper_bounds"]["gradient"], plans.HYPER_BOUNDS["gradient"])
        hyper = plans.check_hyper("gradient", dict(plans.DEFAULT_HYPER["gradient"]), config["hyper_bounds"])
        self.assertEqual(hyper["lr"], plans.DEFAULT_HYPER["gradient"]["lr"])

    def test_a_weight_space_only_machine_refuses_other_plans_before_any_run(self):
        fixture = Fixture(self, steering="auto", methods=["weight-space"])
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        request = self.request(fixture, training)
        self.assertEqual(request["methods"], ["weight-space"])
        self.assertEqual(set(request["hyper_bounds"]), {"weight-space"})
        self.assertIsNone(request["method_mix"])
        self.reply(fixture, training, self.plan("gradient", lr=1e-5))
        daemon.step()
        self.assertIn("plan-refused", fixture.journal())
        used = daemon.state["training"]
        self.assertEqual((used["plan_source"], used["plan"]["method"]), ("default", "weight-space"))
        daemon.stop_training("test end")
        # Every trainer attempt the daemon started ran weight-space.
        plans_run = [store.read_json(os.path.join(fixture.config["work"], "attempts", name, "plan.json"))
                     for name in os.listdir(os.path.join(fixture.config["work"], "attempts"))
                     if os.path.exists(os.path.join(fixture.config["work"], "attempts", name, "plan.json"))]
        self.assertTrue(plans_run)
        self.assertEqual({p["method"] for p in plans_run}, {"weight-space"})

    def test_a_weight_space_plan_is_used_on_a_weight_space_only_machine(self):
        fixture = Fixture(self, steering="auto", methods=["weight-space"])
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        self.reply(fixture, training, self.plan("weight-space", rank=4))
        daemon.step()
        used = daemon.state["training"]
        self.assertEqual((used["plan_source"], used["plan"]["method"]), ("steering", "weight-space"))
        self.assertEqual(used["phase"], "training")
        daemon.stop_training("test end")

    def test_an_allowed_method_is_refused_when_the_config_no_longer_allows_it(self):
        fixture = Fixture(self, steering="auto")
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        self.assertEqual(training["methods"], ["gradient", "weight-space"])
        # The machine is narrowed to weight-space while the cycle plans; a
        # plan chosen under the old list never reaches the trainer.
        daemon.config["methods"] = ["weight-space"]
        self.assertEqual(daemon.round_methods(training), ["weight-space"])

        def take(current):
            current["plan"] = plans.default_plan(0, [], {"code-a": {}}, {}, daemon.config["caps"], ["gradient"])
            return True
        daemon.take_plan = take
        daemon.step()
        self.assertEqual(fixture.history()[-1]["outcome"], "refused")
        self.assertIn("not allowed on this machine", fixture.history()[-1]["why"])
        self.assertFalse(os.path.exists(os.path.join(training["dir"], "attempt.out")))
        self.assertNotIn("attempt", fixture.journal())

    def test_the_mix_makes_the_due_group_the_only_choice_of_the_round(self):
        mix = {"window": 6, "groups": [{"methods": ["weight-space"], "min_share": 0.4},
                                       {"methods": ["gradient", "grow"], "min_share": 0.4}]}
        fixture = Fixture(self, steering="auto", method_mix=mix)
        self.history(fixture, ["weight-space", "weight-space", "gradient"])
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        request = self.request(fixture, training)
        self.assertEqual(request["methods"], ["gradient"])
        self.assertEqual(set(request["hyper_bounds"]), {"gradient"})
        self.assertEqual(request["method_mix"]["due"], ["gradient", "grow"])
        self.assertEqual([g["used"] for g in request["method_mix"]["groups"]], [2, 1])
        # A weight-space plan does not fit this round; the default plan does.
        self.reply(fixture, training, self.plan("weight-space", rank=4))
        daemon.step()
        used = daemon.state["training"]
        self.assertEqual(used["plan_source"], "default")
        self.assertEqual(used["plan"]["method"], "gradient")
        daemon.stop_training("test end")

    def test_the_mix_counts_its_whole_window(self):
        mix = {"window": 300, "groups": [{"methods": ["grow"], "min_share": 0.4}]}
        fixture = Fixture(self, steering="auto", methods=["gradient", "grow"], method_mix=mix)
        self.history(fixture, ["gradient"] * 100 + ["grow"] * 100 + ["gradient"] * 100)
        daemon = fixture.start(approve=True)
        daemon.step()
        request = self.request(fixture, daemon.state["training"])
        self.assertEqual((request["method_mix"]["attempts"], request["method_mix"]["groups"][0]["used"]), (300, 100))
        self.assertEqual((request["method_mix"]["due"], request["methods"]), (["grow"], ["gradient"]))
        daemon.stop_training("test end")

    def test_without_a_due_group_the_steering_model_picks_any_allowed_method(self):
        mix = {"window": 6, "groups": [{"methods": ["weight-space"], "min_share": 0.4},
                                       {"methods": ["gradient", "grow"], "min_share": 0.4}]}
        fixture = Fixture(self, steering="auto", method_mix=mix)
        self.history(fixture, ["weight-space", "gradient", "grow", "weight-space"])
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        request = self.request(fixture, training)
        self.assertEqual(request["methods"], ["gradient", "weight-space"])
        self.assertIsNone(request["method_mix"]["due"])
        self.reply(fixture, training, self.plan("weight-space", rank=4))
        daemon.step()
        self.assertEqual(daemon.state["training"]["plan"]["method"], "weight-space")
        daemon.stop_training("test end")

    def test_a_steered_grow_uses_gradient_until_the_growth_share_can_run(self):
        mix = {"window": 4, "groups": [{"methods": ["grow"], "min_share": 0.5}]}
        fitted = {"structure": [{"op": "widen", "layer": 0, "to": 64}],
                  "added_cells": 10248, "charge": 2, "minimum_scale": 0.25}
        fixture = Fixture(self, steering="auto", methods=["gradient", "grow"], method_mix=mix,
                          grow_min_attempts=1, trainer={"attempt_exit": 4, "growth_fit_by_scale": {"0.5": fitted}})
        self.history(fixture, ["gradient"])
        daemon = fixture.start(approve=True)
        daemon.state["growth_scale"] = 0.5
        daemon.step()
        training = daemon.state["training"]
        self.assertEqual(self.request(fixture, training)["methods"], ["gradient"])
        grow = self.plan("grow", structure=[{"op": "add_layer"}])
        self.reply(fixture, training, grow)
        daemon.step()
        self.assertEqual((training["plan_source"], training["plan"]["method"]), ("default", "gradient"))
        self.assertTrue(any(event["event"] == "plan-refused" and "finished gradient attempts" in event["reason"]
                            for event in daemon.journal.lines()))
        self.assertTrue(fixture.until(lambda: fixture.history()[-1].get("model_size") == 100))
        entry = fixture.history()[-1]
        self.assertEqual((entry["method"], entry["mix_method"], entry["outcome"]), ("gradient", "grow", "no-gain"))
        daemon.step()
        training = daemon.state["training"]
        self.assertEqual(self.request(fixture, training)["methods"], ["grow"])
        self.reply(fixture, training, grow)
        daemon.step()
        self.assertEqual((training["plan_source"], training["plan"]["method"]), ("steering", "grow"))
        self.assertEqual(training["plan"]["growth"], {"added_cells": 10248, "charge": 2})
        self.assertEqual(training["plan"]["hyper"]["structure"], fitted["structure"])
        with open(fixture.trainer_file + ".calls") as handle:
            call = next(json.loads(line) for line in handle if line.startswith('["fit-growth"'))
        self.assertEqual(call[call.index("--scale") + 1], "0.5")
        self.assertEqual(json.loads(call[call.index("--structure") + 1]), grow["hyper"]["structure"])
        daemon.stop_training("test end")

    def test_growth_resizes_after_refusal_and_local_pass_with_no_prior_gains(self):
        mix = {"window": 8, "groups": [{"methods": ["grow"], "min_share": 1.0}]}
        failed = {**PASS, "check_local": {"valid": False, "detail": "Refused: " + plans.GROW_CHARGE_REFUSAL}}
        fitted = {
            "1.0": {"structure": [{"op": "add_layer"}], "added_cells": 16384, "charge": 4},
            "0.5": {"structure": [{"op": "widen", "layer": 0, "to": 80}], "added_cells": 8192, "charge": 2},
            "0.3": {"structure": [{"op": "widen", "layer": 0, "to": 64}], "added_cells": 4915, "charge": 1},
            "0.6": {"structure": [{"op": "widen", "layer": 0, "to": 96}], "added_cells": 9830, "charge": 2},
        }
        trainer = {"growth_fit_by_scale": {scale: {**fit, "minimum_scale": 0.3} for scale, fit in fitted.items()}}
        fixture = Fixture(self, methods=["gradient", "grow"], method_mix=mix, grow_min_attempts=1,
                          trainer={"attempt_exit": 4})
        daemon = fixture.start(approve=True)
        self.assertEqual(fixture.history(), [])
        self.assertTrue(fixture.until(lambda: len(fixture.history()) == 1))
        self.assertEqual((fixture.history()[0]["method"], fixture.history()[0]["outcome"]), ("gradient", "no-gain"))
        store.write_json(fixture.trainer_file, {**trainer, "evaluate": failed})

        for count, (scale, next_scale) in enumerate(((1.0, 0.5), (0.5, 0.3), (0.3, 0.3)), 2):
            daemon.step()
            training = daemon.state["training"]
            written = store.read_json(os.path.join(training["dir"], "plan.json"))
            expected = fitted[str(scale)]
            growth = {key: expected[key] for key in ("added_cells", "charge")}
            self.assertEqual((training["plan_source"], written["method"], written["hyper"]["structure"], written["growth"]),
                             ("default", "grow", expected["structure"], growth))
            event = [event for event in daemon.journal.lines() if event["event"] == "plan"][-1]
            self.assertEqual(event["growth"], growth)
            self.assertTrue(fixture.until(lambda: len(fixture.history()) == count))
            entry = fixture.history()[-1]
            self.assertEqual((entry["method"], entry["outcome"], entry["why"], entry["growth"]),
                             ("grow", "no-gain", plans.GROW_CHARGE_REFUSAL, growth))
            self.assertIsNone(plans.grow_block_reason([entry], {"parameters": 100}, 1))
            self.assertEqual(daemon.state["growth_scale"], next_scale)
            daemon = fixture.start()
            self.assertEqual(daemon.state["growth_scale"], next_scale)

        self.assertNotIn("submit", fixture.journal())
        self.assertNotIn("method-skipped", fixture.journal())
        store.write_json(fixture.trainer_file, {**trainer, "evaluate": PASS})
        self.assertTrue(fixture.until(lambda: daemon.state["submission"] is not None))
        self.assertEqual(daemon.state["growth_scale"], 0.6)
        submission = daemon.state["submission"]
        self.assertEqual(submission["plan"]["growth"]["added_cells"], fitted["0.3"]["added_cells"])
        daemon.finish_submission(submission, True, "accepted", outcome="landed")
        self.assertEqual(daemon.state["growth_scale"], 0.6)
        # A later growth comparison first needs another finished gradient failure at this size.
        daemon.append_history({"cycle": daemon.state["cycle"], "method": "gradient", "model_size": 100,
                               "comparison_valid": True, "outcome": "no-gain"})
        daemon.state["cycle"] += 1
        weak = {**PASS, "heldout": {**PASS["heldout"], "loss_after": PASS["heldout"]["loss_before"]}}
        store.write_json(fixture.trainer_file, {**trainer, "evaluate": weak})
        daemon.step()
        self.assertEqual(daemon.state["training"]["plan"]["growth"]["added_cells"], fitted["0.6"]["added_cells"])
        self.assertTrue(fixture.until(lambda: fixture.history()[-1]["outcome"] == "gate-failed"))
        self.assertEqual(daemon.state["growth_scale"], 0.6)
        events = [event for event in daemon.journal.lines() if event["event"] == "growth-scale"]
        self.assertEqual([(event["previous"], event["scale"]) for event in events],
                         [(1.0, 0.5), (0.5, 0.3), (0.3, 0.6)])
        self.assertTrue(all(plans.GROW_CHARGE_REFUSAL in event["reason"] for event in events[:2]))
        self.assertTrue(all("passed the gate" in event["reason"] for event in events[2:]))

    def test_an_all_zero_model_starts_with_the_built_in_plan_without_steering(self):
        inspection = {"parameters": 100, "zero_model": True}
        fixture = Fixture(self, steering="auto", methods=["gradient", "weight-space"],
                          trainer={"inspect": inspection, "attempt_exit": 4})
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        self.assertIsNone(training["request"])
        self.assertTrue(fixture.until(lambda: daemon.state["training"] and daemon.state["training"]["phase"] == "training"))
        training = daemon.state["training"]
        self.assertEqual(training["plan_source"], "default")
        plan = store.read_json(os.path.join(training["dir"], "plan.json"))
        self.assertEqual(plan["method"], "gradient")
        self.assertEqual(plan["regions"], list(plans.BOOTSTRAP_REGIONS))
        self.assertTrue(any(event["event"] == "steering-skipped" for event in daemon.journal.lines()))

    def test_weight_space_is_shrunk_at_a_twenty_gigabyte_cap(self):
        memory = {"model_bytes": 8_000_000_000, "token_bytes": 8_000_000, "position_bytes": 50,
                  "rank_bytes": 10_000_000}
        inspection = {"parameters": 100, "near_zero": False,
                      "regions": ["layers.1.attn", "lm_head.weight"], "weight_space_memory": memory}
        for steering in ("auto", "off"):
            with self.subTest(steering=steering):
                fixture = Fixture(self, steering=steering, methods=["weight-space"],
                                  caps={"memory_gb": 20}, trainer={"inspect": inspection, "attempt_exit": 4})
                daemon = fixture.start(approve=True)
                daemon.step()
                training = daemon.state["training"]
                if steering == "auto":
                    self.reply(fixture, training, self.plan("weight-space"))
                    daemon.step()
                plan = store.read_json(os.path.join(training["dir"], "plan.json"))
                self.assertEqual(training["phase"], "training")
                self.assertEqual(training["plan_source"], "steering" if steering == "auto" else "default")
                self.assertEqual(plan["budget"]["memory_gb"], 20)
                self.assertEqual(plan["hyper"]["windows"], 9)
                event = next(event for event in daemon.journal.lines() if event["event"] == "plan-shrunk")
                self.assertEqual(event["changes"], {"windows": {"from": 16, "to": 9}})
                self.assertTrue(fixture.until(lambda: fixture.history()))
                self.assertEqual(fixture.history()[0]["outcome"], "no-gain")

    def test_infeasible_weight_space_uses_another_allowed_method_in_the_same_cycle(self):
        memory = {"model_bytes": 21_000_000_000, "token_bytes": 8_000_000, "position_bytes": 50,
                  "rank_bytes": 10_000_000}
        inspection = {"parameters": 100, "near_zero": False,
                      "regions": ["layers.1.attn", "lm_head.weight"], "weight_space_memory": memory}
        mix = {"window": 4, "groups": [{"methods": ["weight-space"], "min_share": 0.5}]}
        fixture = Fixture(self, steering="auto", method_mix=mix, caps={"memory_gb": 20},
                          trainer={"inspect": inspection, "attempt_exit": 4})
        self.history(fixture, ["gradient"])
        daemon = fixture.start(approve=True)
        daemon.step()
        training = daemon.state["training"]
        self.assertEqual(self.request(fixture, training)["methods"], ["weight-space"])
        self.reply(fixture, training, self.plan("weight-space", rank=4))
        daemon.step()
        plan = store.read_json(os.path.join(training["dir"], "plan.json"))
        self.assertEqual((training["cycle"], training["plan_source"], plan["method"]), (0, "default", "gradient"))
        event = next(event for event in daemon.journal.lines() if event["event"] == "method-skipped")
        self.assertIn("smallest allowed weight-space plan", event["reason"])
        self.assertTrue(fixture.until(lambda: len(fixture.history()) == 2))
        self.assertEqual(fixture.history()[-1]["outcome"], "no-gain")

    def test_infeasible_weight_space_without_an_alternative_starts_no_trainer(self):
        memory = {"model_bytes": 21_000_000_000, "token_bytes": 8_000_000, "position_bytes": 50,
                  "rank_bytes": 10_000_000}
        fixture = Fixture(self, methods=["weight-space"], caps={"memory_gb": 20},
                          trainer={"inspect": {"near_zero": False, "weight_space_memory": memory}})
        daemon = fixture.start(approve=True)
        daemon.step()
        self.assertIn("method-skipped", fixture.journal())
        self.assertNotIn("attempt", fixture.journal())
        self.assertEqual(fixture.history()[-1]["outcome"], "out-of-budget")
        self.assertIn("No other eligible method", fixture.history()[-1]["why"])


if __name__ == "__main__":
    unittest.main()
