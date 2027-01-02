"""Offline teacher-service tests with independent receipts and a checked-node stand-in."""

import base64
import glob
import hashlib
import json
import os
import shutil
import struct
import tempfile
import threading
import types
import unittest
from unittest.mock import patch

from contributor_loop import daemon, distill, evidence, filing, inputs, node, plan, self_teach, sources, steer, store
from tests.receipt_fixture import record_receipt
from tests.test_distill import Teacher, categories, category

MODEL = "example-model-a"
POOL = "0a" * 32
DOCUMENT_RAW = b"\x01\x00\x01" + bytes(64) + b"\x03" + struct.pack("<3I", 1, 2, 3)
DOCUMENT = evidence.digest(DOCUMENT_RAW, "nacre/v1/exam-document")
ADDITIONAL_RAW = b"\x01\x00\x01" + bytes(64) + b"\x03" + struct.pack("<3I", 4, 5, 6)
ADDITIONAL = evidence.digest(ADDITIONAL_RAW, "nacre/v1/exam-document")
OTHER_DOCUMENT_RAW = b"\x01\x00\x01" + bytes(64) + b"\x03" + struct.pack("<3I", 7, 8, 9)
OTHER_DOCUMENT = evidence.digest(OTHER_DOCUMENT_RAW, "nacre/v1/exam-document")
EXAM_DOCUMENTS = {DOCUMENT: DOCUMENT_RAW, ADDITIONAL: ADDITIONAL_RAW, OTHER_DOCUMENT: OTHER_DOCUMENT_RAW}
MANIFEST = "08" * 32
RULES = "09" * 32
ACCOUNT = "12" * 32
# The closed EditLimits and EditPrices field sets of a capacity document.
LIMIT_FIELDS = ("payload_bytes", "block_payload_bytes", "values", "products", "block_products", "cells",
                "structural_cells", "rank", "operations", "uses", "declaration_bytes", "declared_uses", "positions",
                "raw_bytes", "recipe_bytes", "data", "requests", "text_bytes", "locator_bytes", "settings_bytes",
                "ref_bytes")
PRICE_FIELDS = ("policy", "start", "trial", "slots", "registration_slots", "registration_bytes", "authority_bytes",
                "reveal_bytes", "commit_overhead_bytes", "registration_overhead_bytes", "commit_bytes",
                "signed_commit_bytes", "signed_reveal_bytes", "header_bytes", "header_limit", "body_bytes",
                "body_limit", "block_limit", "coverage_bytes", "coverage_limit", "package_overhead_bytes",
                "historical_service", "historical_job", "promised_work", "forward_limit", "regular_work_remaining",
                "total_work_remaining", "auxiliary_work", "uncovered_tests", "zero_bond", "unbonded_work",
                "base_burn", "use_burn", "growth_burn", "free_start", "free_trial", "pledge", "fee_remaining",
                "spend_remaining", "funds_available", "producer_direct", "pending_bytes", "pending_commit_bytes",
                "memory_remaining", "storage_remaining", "device_millis_remaining", "growth_cells",
                "growth_cells_per_tick", "gain_demand", "author_award_if_sole_accepted")


class CheckedNode:
    def __init__(self):
        self.height = 100
        self.fork = 0
        self.jobs = {}
        self.builds = []
        self.capacity_reads = []
        self.capacity_prices = {}
        self.one_unit_limits = {}
        self.signatures = []
        self.commits = []
        self.openings = []
        self.registered = None
        self.prepared = None
        self.activated = False
        self.outcome = None
        self.lost_commit = False
        self.commit_error = None
        self.never_registers = False
        self.measured = None
        self.bad_verdict = False
        self.too_large = 0
        self.safety = {}
        self.draw_changed = False
        self.requests_remaining = 100
        self.branch = {}
        # The node's private filing record of the signed ID: unsent, sent or refused.
        self.delivered = None
        self.draws = 0
        self.attempt = None
        self.sign_reply = None
        self.lost_signing = False
        self.recover_error = None
        self.receipt = None
        self.sign_error = None
        self.sign_calls = 0
        self.sessions = []
        self.rebase = False
        self.queued = False
        self.reveal_error = None
        self.job_error = None
        self.status_error = None
        self.build_failure = None
        self.status_at = None
        # Heights from which the head model carries another manifest, and the activity it reports.
        self.manifests = {}
        self.activity = None
        # Active exam Documents beyond the base Pool that exam/inventory lists.
        self.additional = []

    def head(self):
        return {"network": 1, "fork": self.fork, "height": self.height,
                "block_id": self.branch.get(self.height, "%064x" % self.height)}

    def model(self, source="head"):
        if source.startswith("{"):
            source = json.loads(source)["at"]["height"]
        height = self.height if source == "head" else int(source)
        block = bytes.fromhex(self.branch.get(height, "%064x" % height))
        manifest = MANIFEST
        for start in sorted(self.manifests):
            if height >= start:
                manifest = self.manifests[start]
        raw = struct.pack("<HII", 1, 1, self.fork) + block + struct.pack("<Q", height) + bytes.fromhex(manifest)
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    exam_inventory = node.Node.exam_inventory

    def exam_document(self, reference):
        assert reference["id"] == DOCUMENT or reference["id"] in self.additional
        return EXAM_DOCUMENTS[reference["id"]]

    def exam_page(self):
        manifest = base64.urlsafe_b64decode(self.model() + "==")[50:].hex()
        release, _ = self_teach.checked_release(self.model(), self.head())
        documents = sorted([(DOCUMENT, True), *((ident, False) for ident in self.additional)])
        binding = {"at": self.head(), "rules": RULES, "release": release, "manifest": manifest,
                   "pool": POOL, "tokenizer": self_teach.exam.TOKENIZER_ID, "suites": "0c" * 32,
                   "policy": 0, "total": str(len(documents))}
        rows = [{"binding": binding, "index": str(index), "kind": 26, "sha256": evidence.sha(EXAM_DOCUMENTS[ident]),
                 "token_count": 3, "base": base, "loss_kinds": [0],
                 "document": {"type": "Document", "id": ident, "bytes": str(len(EXAM_DOCUMENTS[ident]))}}
                for index, (ident, base) in enumerate(documents)]
        exporter = self_teach.catalog_exporter()
        digest = exporter.inventory_digest(binding)
        for row in rows:
            exporter.digest_item(digest, row)
        binding["digest"] = digest.hexdigest()
        return {"items": rows, "next_cursor": None}

    def edit_capacity(self, point, grant, room, model=None):
        assert node.same_point(point, self.head())
        assert grant["work"] == "23" * 32 and grant["filing"] == "45" * 32
        self.capacity_reads.append(node.canonical_point(point))
        # One complete document: the service's room bounds the local terms.
        limits = dict.fromkeys(LIMIT_FIELDS, "1048576") | {"payload_bytes": "4294967296",
                                                           "block_payload_bytes": "4294967296"}
        device = int(room["device_millis"]) - int(room["evaluation_millis"])
        prices = dict.fromkeys(PRICE_FIELDS, "0") | {
            "policy": 0, "start": str(self.height + 1), "trial": str(self.height // 18), "slots": "1",
            "header_bytes": "591", "header_limit": "65536", "body_bytes": "75000", "body_limit": "68157440",
            "block_limit": "4295042887", "zero_bond": False, "producer_direct": True,
            "memory_remaining": room["memory_bytes"], "storage_remaining": room["storage_bytes"],
            "device_millis_remaining": str(max(0, device))} | self.capacity_prices
        unit = (dict(limits) | self.one_unit_limits) if prices["zero_bond"] else None
        return {"version": 1, "phase": "next", "point": node.canonical_point(point),
                "rules": RULES, "release": node.checked_release(model or self.model(), point),
                "scales": dict.fromkeys(("score", "data", "positions", "registration"),
                                        {"coefficient": "1", "exponent": 0}),
                "limits": limits, "prices": prices, "one_unit_limits": unit}

    def trials(self):
        return []

    def sync(self):
        return {}

    def call(self, operation, action, *args, **kwargs):
        if (operation, action) == ("wallet", "session-status"):
            return {"approved_sessions": self.sessions}
        if (operation, action) == ("node", "principal"):
            return {"principal": "contributor", "work_account": daemon.job_account("contributor"),
                    "work_approval": {"requests_remaining": self.requests_remaining, "height": self.height, "expiry": 200,
                                      "device_millis_remaining": 1000000}}
        if (operation, action) == ("exam", "inventory"):
            return self.exam_page()
        if (operation, action) == ("work", "edit-activity"):
            header = CheckedNode.edit_activity(self, int(args[args.index("--after") + 1]))[0]
            header["header"]["model"] = base64.urlsafe_b64decode(self.model() + "==")[50:].hex()
            return {"items": [header]}
        if (operation, action) != ("work", "build"):
            raise AssertionError((operation, action))
        # Admission verifies the whole staged review: no short poll timeout.
        assert kwargs.get("timeout") is None, kwargs
        agent = json.loads(args[1])
        profile = agent["profile"]
        if not profile.startswith("teacher-v1-"):
            raise AssertionError(profile)
        self.builds.append(profile.removeprefix("teacher-v1-"))
        reply = self.add_job("build")
        if self.build_failure:
            self.jobs[reply["job_id"]].update(state="failed", error=self.build_failure)
        elif self.too_large:
            # A typed payload size refusal of the admitted build job.
            self.too_large -= 1
            self.jobs[reply["job_id"]].update(state="failed", error="too-large")
        return reply

    def add_job(self, kind, verdict=None):
        job = "%064x" % (1 + len(self.jobs))
        self.jobs[job] = {"state": "complete", "job_id": job, "at": self.head(), "verdict": verdict, "kind": kind}
        return {"job_id": job}

    def job(self, ident):
        if self.job_error and self.jobs[ident]["kind"] == "check":
            code, self.job_error = self.job_error, None
            raise node.NodeError(code, "simulated lost job read")
        return self.jobs[ident]

    def check_local(self, ref):
        payload = json.loads(ref)
        build_job = next(job for job in reversed(self.jobs) if self.jobs[job]["kind"] == "build")
        assert build_job and payload["id"]
        # The 13 Verdict: at, valid, detail and the verified size terms. A bad
        # verdict measured another parent.
        cells = 999 if self.bad_verdict else 1000
        safety = {"child": "c" * 64, "open_since": None, "tests": 3, "covered": 3, "outstanding": 0,
                  "permanent_pass": True, "guards_pass": True, **self.safety}
        return self.add_job("check", {"at": self.head(), "valid": True, "detail": "Private application verified.",
                                      "size": {"parent_cells": cells, "child_cells": cells, "credit": 0,
                                               "charge": 0, "floor": 4295, "z_score": 8},
                                      "safety": {key: value for key, value in safety.items() if value != "absent"}})

    def artifact(self, status):
        return status["verdict"]

    def edit_activity(self, after):
        point = lambda height: {"network": 1, "fork": 0, "height": height,
                                "block_id": self.branch.get(height, "%064x" % height)}
        accepted = self.activity or []
        items = [{"header": {"from": point(after), "at": self.head(), "from_rules": RULES, "rules": RULES,
                             "from_model": "01" * 32, "model": "02" * 32, "next": None, "live": "0",
                             "blocks": str(self.height - after), "accepted": str(len(accepted))}}]
        for height in range(after + 1, self.height + 1):
            here = [edit for edit in accepted if edit[0] == height]
            items.append({"block": {"at": point(height), "parent": "03" * 32,
                                    "outcome": "improvement" if here else "idle", "accepted": str(len(here))}})
            for _, commit, regions in here:
                items.append({"edit": {"at": point(height), "commit": commit, "author": "04" * 32,
                                       "accesses": str(len(regions))}})
                for offset, region in enumerate(regions):
                    items.append({"part": {"commit": commit, "offset": str(offset), "region": region,
                                           "owner": "tensor", "slot": None, "shape": [16, 1], "mode": 1}})
        return items

    def admitted_jobs(self):
        return [{"job_id": job, "state": entry["state"], "at": entry["at"],
                 "operation": "work/build" if entry["kind"] == "build" else "work/check-local"}
                for job, entry in self.jobs.items()]

    def filing(self):
        if self.registered is not None:
            return {"at": self.head(), "state": "registered", "carried_at": None, "queue_absent": False,
                    "retry_remaining": False}
        if self.delivered in (None, "refused"):
            return {"at": self.head(), "state": "signed-unsent", "carried_at": None, "queue_absent": True,
                    "retry_remaining": False}
        retry = self.delivered == "timed-out" and self.height + 1 <= self.prepared["register_by"]
        state = "timed-out" if self.delivered == "timed-out" else "pending"
        return {"at": self.head(), "state": state, "carried_at": None, "queue_absent": state == "timed-out",
                "retry_remaining": retry}

    def commit_prepare(self, ref, sign=False, recover=False):
        payload = json.loads(ref)
        if recover:
            if self.recover_error:
                raise node.NodeError(self.recover_error, "simulated lookup failure")
            if self.prepared is None or self.prepared["payload"] != payload["id"]:
                raise node.NodeError("not-found", "no signing intent")
            return {**self.prepared, "filing": self.filing()}
        assert sign
        self.sign_calls += 1
        if self.sign_error:
            code, self.sign_error = self.sign_error, None
            raise node.NodeError(code, "simulated refusal before signing")
        self.signatures.append((payload, self.head()))
        start = self.height + 1
        self.prepared = {"at": self.head(), "payload": payload["id"], "payload_bytes": payload["bytes"],
                         "prepared": "34" * 32, "register_by": start + 1, "rebase": self.rebase,
                         "author": ACCOUNT, "payer": ACCOUNT, "authority": "test-authority",
                         "commit": {"type": "Commitment", "id": "56" * 32, "bytes": "120"},
                         "deadline": {"anchor": "78" * 32, "start": start, "seal": start + 1,
                                      "draw_height": start + 4, "first": start + 7, "last": start + 17}}
        self.delivered = None
        if self.lost_signing:
            code, self.lost_signing = self.lost_signing, False
            raise node.NodeError(code, "simulated lost or malformed signing reply")
        if self.sign_reply is not None:
            return self.sign_reply
        return self.prepared

    def commit(self, *args):
        self.commits.append(args)
        if self.commit_error:
            code, self.commit_error = self.commit_error, None
            self.delivered = self.delivered or "refused"
            raise node.NodeError(code, "simulated refusal")
        receipt = self.receipt or {"id": self.prepared["commit"]["id"], "register_by": str(self.prepared["register_by"])}
        if self.never_registers:
            self.delivered = "timed-out"
            return receipt
        if self.queued:
            self.delivered = "sent"
            return receipt
        self.delivered = "sent"
        self.registered = self.height + 1
        if self.lost_commit:
            self.lost_commit = False
            raise node.NodeError("filing-unconfirmed", "simulated lost registration reply")
        return receipt

    def release_status(self, commit):
        if self.status_error:
            raise node.NodeError(self.status_error, "simulated unavailable history")
        if self.registered is None:
            raise node.NodeError("not-found", "no registered commitment")
        latest = ({"id": "90" * 32, "draw": "%064x" % self.draws, "current_input": not self.draw_changed}
                  if self.activated else None)
        phase = self.outcome or ("draw-changed" if self.draw_changed else "release-window")
        attempt = self.attempt or (phase if phase in ("landed", "forfeited", "cancelled") else "live")
        return {"registration": {"at": self.status_at or self.head(), "commit": commit,
                                 "deadline": self.prepared["deadline"], "registered": str(self.registered),
                                 "attempt": attempt, "occupied": attempt == "live"},
                "latest": latest, "measured": self.measured, "phase": phase}

    def reveal_commit(self, commit, budget):
        self.openings.append((commit, budget))
        self.activated = True
        self.draw_changed = False
        self.draws += 1
        if self.reveal_error:
            code, self.reveal_error = self.reveal_error, None
            raise node.NodeError(code, "simulated lost opening reply")
        return {"id": "90" * 32}

    def results(self, commit):
        return []


class FinishedProcess:
    def __init__(self, pid, code=0):
        self.pid = pid
        self.code = code

    def poll(self):
        return self.code


class TeacherServiceTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="teacher-loop-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.raw = {
            "nacre": "checked-node", "data": "data", "work": "work", "provision": "teacher",
            "train": "output/train", "heldout": "output/heldout/heldout.bin", "teacher_dir": "output/shards",
            "trainer": ["offline-trainer"], "search": False, "caps": {"memory_gb": 2, "seconds": 300, "steps": 16},
            "evaluate_seq_len": 4, "evaluate_windows": 4, "evaluate_reserve_seconds": 200,
            "min_attempt_seconds": 1, "margin": {"heldout_min_tokens": 8},
            "self_teach": {"steer": "steer.json", "categories": "categories.json", "tokenizer": "tokenizer",
                           "interval_seconds": 1, "heldout_fraction": "0.012500", "heldout_tokens": 17},
            "env": {"NACRE_NT1_TEST_ACCOUNT_HOME": self.root},
        }
        self.config = daemon.make_config(self.raw, self.root)
        self.checked = CheckedNode()
        self.now = 1800000000.0
        self.clock = lambda: self.now
        self.settings = self.config["self_teach"]
        self.contributor = os.path.join(self.config["data"], "contributor")
        self.policy = os.path.join(self.config["data"], "training", "policy.json")
        self.evidence = evidence.Journal(self.contributor, self.config["env"], self.config["data"])
        genesis = b"\x01\x00" + struct.pack("<IIQ", 1, 0, 1) + bytes(160) + bytes.fromhex(POOL) + bytes(64)
        store.write_atomic(os.path.join(self.config["data"], "genesis.nbe"), genesis)
        store.write_atomic(os.path.join(self.config["data"], "objects", DOCUMENT), DOCUMENT_RAW)
        store.write_json(self.policy, {"version": 1, "grants": [{
            "principal": "contributor", "network": 1, "fork": 0, "account": ACCOUNT,
            "work": "23" * 32, "filing": "45" * 32, "expiry": 200, "requests": 100, "fees": 300,
            "opening_millis": 2000, "device_millis": 1000000, "teacher_build": ["weight-space", "gradient"],
        }]})
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        store.write_json(os.path.join(self.contributor, "control.json"), {"run": True, "steering": "off"})
        store.write_json(self.settings["steer"], {"state": self.config["work"], "nacre": self.config["nacre"],
                                                 "data": self.config["data"], "contributor": self.contributor})
        store.write_json(self.settings["categories"], categories(category("notes", "none", records=1),
                                                                 category("lists", "none", records=1), request_seconds=60))
        self.teacher = Teacher({"PROMPTS:notes": ['[{"prompt":"Describe a short route across the park."}]'],
                                "ANSWER:notes": ["Start beyond the pond and follow the eastern path."],
                                "PROMPTS:lists": ['[{"prompt":"Describe a small list of coloured stones."}]'],
                                "ANSWER:lists": ["Count the green stone first. Next count the amber stone."]})
        self.teacher.journal = self.evidence
        self.preparations = []
        self.jobs = 200
        self.weak = False
        self.frozen = None
        self.attempt_exit = 0
        self.fit_selection = None
        self.evaluations = []
        self.reexports = []
        self.inspections = []
        self.inspection_fields = {}
        # Changes the trainer's returned binding of a live parent inspection.
        self.live_binding_change = {}

    def serve_inventory(self, additional=()):
        """The node's exam/inventory lists the base Document and these active ones."""
        self.checked.additional = list(additional)

    def config_error(self, **overrides):
        with self.assertRaises(daemon.ConfigError):
            daemon.make_config({**self.raw, **overrides}, self.root)

    def fetched_config(self):
        raw = dict(self.raw, provision="fetched", fetched={
            "directory": "downloads", "steer": "steer.json", "tokenizer": "tokenizer"})
        del raw["self_teach"], raw["teacher_dir"]
        return raw

    def test_fetched_requires_isolated_sources_and_matching_authority(self):
        raw = self.fetched_config()
        self.config = daemon.make_config(raw, self.root)
        for override in ({"teacher_dir": "output/shards"}, {"self_teach": self.raw["self_teach"]},
                         {"starter": "manifest.json"}, {"search": True}, {"heldout": "elsewhere/heldout.bin"},
                         {"fetched": dict(raw["fetched"], directory="output/train")},
                         {"signer": {"commit": ["external"], "opening": ["external"]}}):
            with self.subTest(fields=list(override)), self.assertRaises(daemon.ConfigError):
                daemon.make_config(raw | override, self.root)
        service = self.start()
        service.head = self.checked.head()
        self.assertEqual(service.live_methods(), [])
        policy = store.read_json(self.policy)
        policy["grants"][0]["provision"] = "fetched"
        policy["grants"][0]["teacher_build"] = ["gradient"]
        store.write_json(self.policy, policy)
        self.assertEqual(service.live_methods(), ["gradient"])
        self.assertEqual(service.training_sources(), {})
        self.assertFalse(self.teacher.calls)
        with self.assertRaises(daemon.ConfigError):
            service.trainer_snapshot({"benchmark": {"binary": {"sha256": "a"}, "index": {"sha256": "b"},
                                                    "manifest_sha256": "c", "generation": "d"}}, {})

    def test_fetched_review_requires_one_complete_contributor_run(self):
        ids = ["first", "repair"]
        steering = {"model": MODEL, "request_ids": ids, "positions": {"first": ["run", 0], "repair": ["run", 1]},
                    "evidence": [["job-a", "reply-a"], ["job-b", "reply-b"]]}
        assist = [{"model": MODEL, "request_ids": ids}]
        runs = filing.review_runs(assist, [{}], steering, provision="fetched")
        self.assertEqual([run["role"] for run in runs], ["contributor"])
        self.assertEqual([step["ordinal"] for step in runs[0]["steps"]], [0, 1])
        for bad in (None, {}, dict(steering, model="other"), dict(steering, evidence=[]),
                    dict(steering, positions={"first": ["run", 0], "repair": ["another", 0]})):
            with self.assertRaises(ValueError):
                filing.review_runs(assist, [{}], bad, provision="fetched")
        with self.assertRaises(ValueError):
            filing.review_runs(assist, [{"teacher": {}}], steering, provision="fetched")
        with self.assertRaises(ValueError):
            filing.review_runs(assist, [], steering)

    def test_fetched_generation_reaches_review_without_teacher_runs(self):
        import io
        from contextlib import redirect_stdout
        from pathlib import Path

        import fetch
        import prepare

        self.config = daemon.make_config(dict(self.fetched_config(), evaluate_windows=2), self.root)
        settings = self.config["fetched"]
        policy = store.read_json(self.policy)
        policy["grants"][0]["provision"] = "fetched"
        store.write_json(self.policy, policy)
        control = os.path.join(self.contributor, "control.json")
        store.write_json(control, {"run": True, "steering": "auto"})
        service = self.start()
        producer = service.producer
        path = Path(self.root) / "sample.jsonl"
        names = [str(n) for n in range(100)]
        held = next(name for name in names if prepare.split_value("sample", name) < 0.5)
        train = next(name for name in names if prepare.split_value("sample", name) >= 0.5)
        path.write_text("".join(json.dumps({"id": name, "text": text}) + "\n"
                                for name, text in [(held, "held"), (train, "train")]))
        revision = evidence.sha(path.read_bytes())
        entry = {"id": "sample", "revision": revision, "license": "cc0", "origin": "starter",
                 "status": "approved", "decided_by": "human", "decided_at": 1,
                 "url": path.as_uri(), "license_evidence_url": path.as_uri(), "size_bytes": path.stat().st_size}
        registry = Path(sources.path(self.contributor))
        store.write_json(str(registry), {"version": 1, "sources": [entry]})
        pin = dict(entry, kind="file", format="jsonl", hash={"sha256": revision})
        fetch.fetch(entry, pin, settings["directory"], 1 << 20, allow_local=True, registry=fetch.Registry(registry))

        def encode(text):
            return list(range(20, 33)) if text == "held" else list(range(100, 356))

        def command(tool, *args, **kwargs):
            if tool != "prepare.py" or args == ("--help",):
                return self.prepare_tool(tool, *args, **kwargs)
            with patch.object(prepare, "load_tokenizer", return_value=encode), redirect_stdout(io.StringIO()) as out:
                code = prepare.main(list(args))
            return types.SimpleNamespace(returncode=code, stdout=out.getvalue().encode())

        producer.command = command
        producer.polled_point = self.checked.head()
        with tempfile.TemporaryDirectory(dir=self.config["work"]) as stage:
            catalog, point, digest, inventory = producer.checked_catalog(stage)
            options = producer.prepare_options()
            result = command("prepare.py", "--fetched", settings["directory"], "--tokenizer", settings["tokenizer"],
                             "--catalog", catalog, "--out", settings["output"], "--heldout-fraction", "0.5",
                             "--heldout-tokens", "17", *options)
            self.assertEqual(result.returncode, 0)
            producer.prepare(catalog, options, {"point": point, "export_sha256": digest, "inventory": inventory},
                             refresh=True)
        service.head = point
        self.frozen = service.checked_benchmark(service.source_approvals())
        store.write_json(control, {"run": True, "steering": "off"})
        service.step()
        self.assertIsNone(service.state["training"])
        self.assertFalse(self.teacher.calls)
        store.write_json(control, {"run": True, "steering": "auto"})

        def answer(request):
            self.assertFalse(request["search_allowed"])
            self.assertEqual(list(request["sources"]), ["sample"])
            chosen = {"method": "weight-space", "regions": list(plan.BOOTSTRAP_REGIONS),
                      "data": [{"source": "sample", "weight": 1.0}], "hyper": {"seq_len": 16, "rank": 1}}
            self.teacher.answers[steer.prompt(request).split(" ", 1)[0]] = [json.dumps({"plan": chosen})]
            reply = producer.steering(request)
            store.write_json(os.path.join(self.config["steer"]["inbox"], "plan-%s.json" % request["id"]), reply)

        selection = daemon.chat.Selection({"configured": True, "steering": "auto", "planners": [MODEL]})
        with patch.object(service, "start_steering", side_effect=answer), \
                patch.object(daemon.chat, "Client", return_value=self.teacher), \
                patch.object(self.teacher, "selection", return_value=selection):
            self.until(lambda: service.state["submission"] is not None)
        item = service.state["submission"]
        snapshot = store.read_json(os.path.join(item["dir"], "sources.json"))
        self.assertEqual(snapshot["mode"], "fetched")
        self.assertNotIn("teacher_dir", snapshot)
        review = store.read_json(os.path.join(item["stage"], "review.json"))
        self.assertEqual(review["provision"], "fetched")
        self.assertEqual(review["author"], list(bytes.fromhex(ACCOUNT)))
        self.assertEqual([run["role"] for run in review["runs"]], ["contributor"])
        self.assertEqual(review["sources"][0]["retained"], [1])
        marker = store.read_json(os.path.join(self.contributor, "fetched-generation.json"))
        self.assertEqual(marker["heldout"], review["heldout"])
        frozen = store.read_json(os.path.join(item["stage"], bytes(review["heldout"]).hex()))
        self.assertEqual(frozen["sources"], [{"id": "sample", "retained": [0],
                                              "fetched": review["sources"][0]["fetched"]}])
        self.assertEqual(frozen["origin"], "fetched")
        self.assertEqual(frozen["split"], {"fraction": "0.5", "tokens": 17})
        proof = store.read_json(os.path.join(item["stage"], bytes(review["sources"][0]["fetched"]).hex()))
        self.assertEqual(proof["approval"], entry)
        self.assertEqual(bytes(proof["files"][0]["sha256"]).hex(), revision)
        self.assertEqual(review["sources"][0]["source_bytes"], len(path.read_bytes()))
        self.assertFalse(any(obj["kind"] in ("provenance", "jsonl") for obj in review["objects"]))
        sources.decide(self.contributor, "sample", "rejected")
        self.assertFalse(service.training_sources())
        with self.assertRaises(daemon.ConfigError):
            service.current_teacher_binding(item)

    def test_self_teach_requires_one_node_one_root_and_a_reachable_gate(self):
        self.assertEqual(self.config["methods"], ["gradient", "weight-space"])
        explicit = daemon.make_config({**self.raw, "methods": ["weight-space", "gradient"]}, self.root)
        self.assertEqual(explicit["methods"], self.config["methods"])
        self.assertEqual(daemon.make_config({**self.raw, "methods": ["weight-space"]}, self.root)["methods"],
                         ["weight-space"])
        for overrides in ({"starter": "unused.json"}, {"search": True}, {"teacher_dir": "other/shards"},
                          {"signer": {"commit": ["a"], "opening": ["b"]}},
                          {"provision": "builtin"}, {"evaluate_windows": 1}, {"self_teach": {}}):
            self.config_error(**overrides)

    def write_benchmark(self, approved, catalog):
        prefix = os.path.splitext(self.config["heldout"])[0]
        heldout = struct.pack("<9I", *([2, 4, 3] * 3))
        index = struct.pack("<2Q", 0, 9)
        manifest = {"origin": "teacher", "heldout_fraction": "1.25e-2", "heldout_tokens": 17,
                    "source_revisions": {ident: approved[ident][0]["revision"] for ident in approved},
                    "tokenizer": "10" * 32, "catalog": catalog,
                    "heldout": {"tokens": 9, "targets": 8, "sha256": evidence.sha(heldout),
                                "index_sha256": evidence.sha(index), "keys": ["kept"], "items": [{}]}}
        store.write_atomic(prefix + ".bin", heldout)
        store.write_atomic(prefix + ".idx", index)
        manifest_path = os.path.join(os.path.dirname(prefix), "manifest.json")
        store.write_json(manifest_path, manifest)
        self.frozen = implementation = inputs.frozen(self.config, approved)
        for offset, (ident, (entry, shard)) in enumerate(approved.items()):
            tokens = struct.pack("<256I", *([5, 6, 9, 8 + offset] * 64))
            index = struct.pack("<2Q", 0, 256)
            prefix = os.path.join(self.config["train"], ident)
            store.write_atomic(prefix + ".bin", tokens)
            store.write_atomic(prefix + ".idx", index)
            store.write_json(prefix + ".json", {
                "kind": "teacher", "revision": entry["revision"], "sha256": evidence.sha(tokens),
                "index_sha256": evidence.sha(index), "tokens": 256, "documents": 1,
                "heldout_generation": implementation["generation"],
                "records": [{"line": 0, "doc": "data.jsonl:0", "request_ids": shard["request_ids"]}],
                "teacher": [{"model": shard["model"], "request_ids": shard["request_ids"]}]})

    def prepare_tool(self, tool, *args, **kw):
        if tool == "export_catalog.py":
            path = args[args.index("--out") + 1]
            binding = store.read_json(os.path.join(self.contributor, "exam-catalog.json"))
            expected = sorted(self.checked.additional)
            self.assertEqual((binding["pool"], binding["additional_documents"]), (POOL, expected))
            self.assertEqual(binding["point"], self.checked.head())
            self_teach.catalog_exporter().export_checked(self.config["data"], path)
            return types.SimpleNamespace(returncode=0, stdout=b"")
        if args == ("--help",):
            return types.SimpleNamespace(returncode=0, stdout=b"--registry --evaluate-seq-len --evaluate-windows "
                                                              b"--heldout-min-tokens")
        self.assertEqual(args[args.index("--registry") + 1], sources.path(self.contributor))
        self.assertEqual(args[args.index("--evaluate-seq-len") + 1], "4")
        self.assertEqual(args[args.index("--evaluate-windows") + 1], "4")
        self.assertEqual(args[args.index("--heldout-min-tokens") + 1], "8")
        self.assertEqual(args[args.index("--heldout-tokens") + 1], "17")
        approved = inputs.teacher_approvals(self.contributor, self.config["teacher_dir"], self.evidence)
        self.assertEqual(list(args[args.index("--only") + 1:]), sorted(approved))
        self.preparations.append(sorted(approved))
        with open(args[args.index("--catalog") + 1], "rb") as handle:
            catalog = evidence.sha(handle.read())
        if self.frozen is None and len(approved) >= 2:
            self.write_benchmark(approved, catalog)
        return types.SimpleNamespace(returncode=0, stdout=json.dumps({
            "catalog": catalog, "heldout_generation": self.frozen["generation"] if self.frozen else None,
            "added": dict.fromkeys(approved, {}) if self.frozen else {}}).encode())

    def produce(self, service):
        original = self.teacher.stopped

        def client(*args, **kwargs):
            self.teacher.stopped = original
            return self.teacher

        with patch.object(self_teach.chat, "Client", side_effect=client):
            service.producer.command = self.prepare_tool
            service.producer.run()

    def launch(self, training, args, name):
        self.jobs += 1
        proc = FinishedProcess(self.jobs, self.attempt_exit if name == "attempt" else 0)
        self.service.procs[proc.pid] = proc
        training.update(pid=proc.pid, launched=self.now, paused_base=0)
        if name in ("inspect", "application-inspect"):
            # Every inspection, at the origin or a moved parent, is given the
            # capacity document the service read at that point.
            capacity = store.read_json(args[args.index("--limits") + 1])
            self.assertEqual(args[args.index("--rules") + 1], RULES)
            self.assertTrue(node.same_point(capacity["point"], self.checked.head()))
            manifest = capacity["release"][100:]
            binding = {"point": capacity["point"], "rules": RULES, "release": capacity["release"],
                       "manifest": manifest, "index": "11" * 32, "capacity": capacity,
                       "limits": {key: int(value) for key, value in capacity["limits"].items()}}
            if name == "application-inspect":
                binding |= self.live_binding_change
            self.inspections.append((name, self.checked.head(), capacity))
            store.write_json(os.path.join(training["dir"], name + ".out"), {
                "ok": True, "binding": binding,
                "source": {"head": self.checked.head(), "rules": RULES, "manifest": manifest, "binding": binding},
                "zero_model": True, "near_zero": True, "parameters": 1000, "H": 4, "V": 16,
                "regions": list(plan.BOOTSTRAP_REGIONS),
                "weight_space_memory": {"model_bytes": 1000, "token_bytes": 8, "position_bytes": 4, "rank_bytes": 100},
                **self.inspection_fields})
        elif name == "attempt":
            # The trainer compares each sidecar's heldout_generation with this field.
            snapshot = store.read_json(os.path.join(training["dir"], "sources.json"))
            self.assertEqual(snapshot["heldout"]["generation"], self.frozen["generation"])
            if self.attempt_exit is None or self.attempt_exit:
                # The checkpoint was published, then export ran out of storage
                # (or the attempt is still running when the service restarts).
                raw = b'{"version":1}'
                folder = os.path.join(training["dir"], "out", "checkpoint-" + hashlib.sha256(raw).hexdigest())
                os.makedirs(folder)
                store.write_atomic(os.path.join(folder, "checkpoint.json"), raw)
            else:
                self.make_payload(training)
        elif name == "evaluate":
            self.assertIn("--no-exact", args)
            self.assertNotIn("--approve-build", args)
            # The pinned budget: the operator's memory cap and the reserved time.
            budget = store.read_json(args[args.index("--budget") + 1])
            self.assertEqual(budget, {"seconds": 200, "memory_gb": 2})
            self.evaluations.append((self.checked.head(), args))
            if self.checked.head() != training["point"]:
                # A moved parent: the same payload measured on the live weights.
                application = store.read_json(args[args.index("--application-inspection") + 1])
                self.assertEqual(application["source"]["head"], self.checked.head())
            self.assertEqual(args[args.index("--inspection") + 1], os.path.join(training["dir"], "inspection.json"))
            store.write_json(os.path.join(training["dir"], "evaluate.out"), {
                "payload": training["strict_payload"]["id"],
                "validation": {"targets": 4, "loss_before_ticks": 400, "loss_after_ticks": 300},
                "heldout": {"content_hash": "c4" * 32, "sha256": self.frozen["binary"]["sha256"], "tokens": 8,
                            "seq_len": 4, "index_sha256": self.frozen["index"]["sha256"],
                            "generation": self.frozen["generation"],
                            "loss_sums": [[40000000000, 40000000000 if self.weak else 36000000000]] * 2}})
        elif name == "reexport":
            self.reexports.append(args)
            rejected = args[args.index("--rejected-id") + 1]
            self.assertEqual(args[args.index("--rejected-bytes") + 1], str(training["compact"]["rejected"]["bytes"]))
            self.assertEqual(training["compact"]["rejected"]["id"], rejected)
            out = args[args.index("--out") + 1]
            payload = self.make_payload(training, rows=(0, 8), directory=out)
            store.write_json(os.path.join(training["dir"], "reexport.out"), {
                "payload": daemon.payload_id(payload), "bytes": len(payload), "replaces": rejected})
        else:
            self.fail(name)
        return proc

    def make_payload(self, item, rows=(0, 16), directory=None):
        chosen = item["plan"]
        hyper = {**plan.EFFECTIVE_DEFAULTS["weight-space"], **chosen["hyper"]}

        def text(value):
            return inputs.varint(len(value.encode())) + value.encode()

        def replace(ordinal, axes):
            cells = 1
            for first, last in axes:
                cells *= last - first
            return (b"\x00" + struct.pack("<Q", ordinal) + b"\x00" + inputs.varint(len(axes))
                    + b"".join(struct.pack("<II", *axis) for axis in axes) + inputs.varint(cells)
                    + struct.pack("<f", 1) * cells)

        column = (0, 1)
        payload = b"\x02\x00\x00\x00\x03" + replace(0, [rows, column]) + replace(1, [column])
        payload += replace(2, [rows, column])
        streams = [item["inputs"][entry["source"]] for entry in chosen["data"]]
        if chosen["method"] != "weight-space":
            return self.make_gradient_payload(item, payload, streams, text,
                                              directory or os.path.join(item["dir"], "out"))
        settings = b"\x01\x00\x00" + bytes.fromhex(MANIFEST)
        settings += struct.pack("<IIIId", hyper["seq_len"], hyper["windows"], hyper["validation_windows"],
                                hyper["rank"], hyper["ridge"])
        settings += inputs.varint(len(hyper["scales"])) + b"".join(struct.pack("<d", s) for s in hyper["scales"])
        settings += struct.pack("<I", 0) + b"\x01" + struct.pack("<I", 0) + inputs.varint(len(streams))
        for source, stream in zip(chosen["data"], streams):
            settings += struct.pack("<d", source["weight"]) + bytes.fromhex(stream["index_sha256"])
        payload += b"\x01\x00" + text("trainer/weight-space/v1") + b"\x00" + inputs.varint(len(streams))
        for stream in streams:
            payload += bytes.fromhex(stream["recipe_input"]) + text(stream["license"]) + b"\x00"
        seed = evidence.digest(b"nacre-contributor-trainer-seed" + struct.pack("<Q", chosen["seed"]))
        assist, = chosen["assist"]
        payload += text("none") + inputs.varint(len(settings)) + settings + bytes.fromhex(seed) + b"\x01"
        payload += text(assist["model"]) + inputs.varint(len(assist["request_ids"]))
        payload += b"".join(text(rid) for rid in assist["request_ids"])
        directory = os.path.join(item["dir"], "out")
        store.write_atomic(os.path.join(directory, "edit-payload.nbe"), payload)
        store.write_json(os.path.join(directory, "local-eval.json"), {
            "payload": daemon.payload_id(payload), "bytes": len(payload), "validation_targets": 4,
            "loss_before_ticks": 400, "loss_after_ticks": 300})

    def make_gradient_payload(self, item, operations, streams, text, directory):
        """A fitted gradient export: exact Replace writes and the private fit record."""
        chosen = item["plan"]
        settings = json.dumps({"hyper": {k: v for k, v in chosen["hyper"].items()
                                         if k not in ("device", "eval_every", "patience", "min_delta")},
                               "regions": chosen["regions"], "budget": chosen["budget"],
                               "data": [[e["source"], s["recipe_input"], e["weight"]]
                                        for s, e in zip(streams, chosen["data"])]}).encode()
        payload = operations + b"\x01\x00" + text("trainer/" + chosen["method"]) + b"\x00"
        payload += inputs.varint(len(streams))
        for stream in streams:
            payload += bytes.fromhex(stream["recipe_input"]) + text(stream["license"]) + b"\x00"
        payload += text("adamw") + inputs.varint(len(settings)) + settings
        seed = evidence.digest(b"nacre-contributor-trainer-seed" + struct.pack("<Q", chosen["seed"]))
        assist, = chosen["assist"]
        payload += bytes.fromhex(seed) + b"\x01" + text(assist["model"]) + inputs.varint(len(assist["request_ids"]))
        payload += b"".join(text(rid) for rid in assist["request_ids"])
        selection = filing.selection_digest(self.writes(operations))
        os.makedirs(directory, mode=0o700, exist_ok=True)
        store.write_atomic(os.path.join(directory, "edit-payload.nbe"), payload)
        store.write_json(os.path.join(directory, "recipe.json"), {
            "payload": daemon.payload_id(payload), "method": chosen["method"],
            "fit": {"version": 1, "selection": self.fit_selection or selection}, "retained_count": 16,
            "requested_plan": json.loads(json.dumps(chosen))})
        store.write_json(os.path.join(directory, "local-eval.json"), {
            "payload": daemon.payload_id(payload), "bytes": len(payload), "validation_targets": 4,
            "loss_before_ticks": 400, "loss_after_ticks": 300,
            "checkpoint": {"path": os.path.join(item["dir"], "out", "checkpoint-" + "e" * 64),
                           "sha256": "e" * 64, "original_sha256": "f" * 64}})
        return payload

    @staticmethod
    def writes(operations):
        reader = filing.Reader(operations)
        reader.take(4)
        for _ in range(reader.count()):
            reader.operation()
        return reader.writes

    def check_node_contract(self, item, *, planning=None, replies=()):
        """The staged review and gate files use the node's exact field sets."""
        training = os.path.join(self.config["data"], "training")
        staged = os.path.join(training, "teacher-%s-%s" % ("23" * 32, item["payload"]["id"]))
        review = store.read_json(os.path.join(staged, "review.json"))
        fields = {
            "version", "principal", "network", "fork", "work", "filing", "parent_rules", "parent_manifest",
            "payload", "payload_bytes", "method", "budget", "seed", "tokenizer", "catalog", "heldout",
            "transform_version", "steering", "margins", "sources", "runs", "objects", "origin",
            *(("requested_plan", "fit") if item["plan"]["method"] != "weight-space" else ())}
        self.assertEqual(set(review), fields | ({"planning"} if planning else set()))
        # Both modes bind the training point O.
        self.assertEqual(review["origin"], {"height": int(item["point"]["height"]),
                                            "block_id": list(bytes.fromhex(item["point"]["block_id"]))})
        if item["plan"]["method"] != "weight-space":
            with open(os.path.join(staged, "edit-payload.nbe"), "rb") as handle:
                selection = filing.selection_digest(self.writes(handle.read()))
            self.assertEqual(review["fit"], {"version": 1, "retained": 16, "selection": selection})
            self.assertEqual(set(review["requested_plan"]), {"method", "regions", "data", "seed", "hyper", "budget"})
            self.assertFalse({"eval_every", "patience", "min_delta"} & set(review["requested_plan"]["hyper"]))
        self.assertEqual(review["work"], list(bytes.fromhex("23" * 32)))
        self.assertEqual(review["payload"], list(bytes.fromhex(item["payload"]["id"])))
        self.assertEqual(review["parent_rules"], list(bytes.fromhex(RULES)))
        self.assertEqual(set(review["budget"]), {"device_millis", "memory_bytes", "read_bytes"})
        self.assertGreaterEqual(review["budget"]["read_bytes"],
                                4 * review["payload_bytes"] + sum(obj["bytes"] for obj in review["objects"]))
        self.assertEqual(review["budget"]["device_millis"], 1000000 - 2000)
        self.assertEqual(set(review["margins"]), {"heldout_min_tokens", "factor", "extra_ticks",
                                                  "absolute_nats", "relative"})
        if planning:
            self.assertEqual(review["planning"], planning)
            source = planning["request"]["inspection"]["source"]
            self.assertEqual((source["rules"], source["manifest"]), (RULES, MANIFEST))
            point = source["head"]
            self.assertEqual(review["origin"], {"height": point["height"],
                                                "block_id": list(bytes.fromhex(point["block_id"]))})
            self.assertEqual(review["steering"], json.loads(replies[-1]))
            run = review["runs"][-1]
            self.assertEqual(run["role"], "contributor")
            self.assertEqual(run["id"], daemon.chat.run_id("steer", planning["request"]["id"], MODEL))
            self.assertEqual([step["ordinal"] for step in run["steps"]], list(range(len(replies))))
            for step, reply in zip(run["steps"], replies, strict=True):
                self.assertEqual(bytes(step["reply"]).hex(), evidence.digest(reply.encode()))
            self.assertTrue(all(run["role"] == "teacher" for run in review["runs"][:-1]))
        else:
            self.assertIsNone(review["steering"])
            self.assertTrue(all(run["role"] == "teacher" for run in review["runs"]))
        for source in review["sources"]:
            self.assertEqual(set(source), {"id", "revision", "license", "source_bytes", "content", "bytes",
                                           "weight", "index", "index_sha256", "jsonl", "provenance",
                                           "retained", "transform"})
            self.assertEqual(source["retained"], [0])
            self.assertEqual(source["transform"]["category"] in ("notes", "lists"), True)
        kinds = {item["kind"] for item in review["objects"]}
        self.assertEqual(kinds, {"catalog", "heldout", "heldout-tokens", "index", "tokens", "jsonl",
                                 "provenance", "job", "reply"})
        names = {bytes(item["digest"]).hex() for item in review["objects"]}
        self.assertEqual(set(os.listdir(staged)), names | {"review.json", "edit-payload.nbe"})
        for name in names:
            self.assertEqual(os.stat(os.path.join(staged, name)).st_mode & 0o077, 0)
        catalog_digest = bytes(review["catalog"]).hex()
        catalog_object = store.read_json(os.path.join(staged, catalog_digest))
        self.assertEqual(catalog_object["documents"], [list(bytes.fromhex(DOCUMENT))])
        self.assertEqual(catalog_object["pool"], list(bytes.fromhex(POOL)))
        heldout_digest = bytes(review["heldout"]).hex()
        with open(os.path.join(staged, heldout_digest), "rb") as handle:
            raw = handle.read()
        self.assertEqual(evidence.digest(raw), heldout_digest)
        heldout = json.loads(raw)
        self.assertEqual(heldout["split"], {"fraction": "0.0125", "tokens": 17})
        self.assertEqual((heldout["length"], heldout["windows"], heldout["targets"]), (4, 4, 8))
        sizes = {bytes(obj["digest"]): obj["bytes"] for obj in review["objects"]}
        reads = [review["catalog"], review["heldout"], heldout["tokens"], heldout["index"]]
        for source in review["sources"]:
            reads.extend(source[key] for key in ("content", "index", "jsonl", "provenance"))
        for run in review["runs"]:
            for step in run["steps"]:
                reads.extend((step["job"], step["reply"]))
        catalog_bytes = os.path.getsize(os.path.join(self.config["data"], "objects", DOCUMENT))
        # Two verifier passes over the payload, and two more for a later
        # application's equal-length copy against this original review.
        self.assertEqual(review["budget"]["read_bytes"],
                         4 * review["payload_bytes"] + catalog_bytes + sum(sizes[bytes(digest)] for digest in reads))
        gate = store.read_json(os.path.join(training, "teacher-gate-%s-%s.json" % ("23" * 32, item["build_job"])))
        self.assertEqual(set(gate), {"version", "build", "review", "check", "block", "height", "payload",
                                     "payload_bytes", "heldout", "validation_targets", "validation_parent",
                                     "validation_child", "loss_sums"})
        with open(os.path.join(staged, "review.json"), "rb") as handle:
            self.assertEqual(gate["review"], list(bytes.fromhex(evidence.digest(handle.read()))))
        self.assertEqual(gate["loss_sums"], [[40000000000, 36000000000]] * 2)
        self.assertEqual((gate["validation_parent"], gate["validation_child"]), (400, 300))
        pins = os.path.join(self.contributor, "teacher-pins")
        for source in review["sources"]:
            pin = store.read_json(os.path.join(pins, source["id"] + ".json"))
            self.assertEqual(set(pin), {"version", "source", "revision", "size_bytes", "license",
                                        "provenance_sha256"})
            self.assertEqual(pin["revision"], source["revision"])

    def start(self):
        self.service = daemon.Daemon(self.config, clock=self.clock, node=self.checked)
        self.service.launch = self.launch
        def tick(recover_only=False, *, point=None):
            producer = self.service.producer
            if (recover_only or not self.frozen or producer.stopped()
                    or not os.path.exists(producer.catalog_file)):
                return
            stamp = store.read_json(producer.catalog_file)
            if node.same_point(stamp["point"], self.checked.head()):
                return
            producer.command = self.prepare_tool
            with tempfile.TemporaryDirectory(dir=self.config["work"]) as stage:
                catalog, point, digest, inventory = producer.checked_catalog(stage)
                producer.prepare(catalog, producer.prepare_options(),
                                 {"point": point, "export_sha256": digest, "inventory": inventory})

        self.service.producer.tick = tick
        self.service.producer.reconsider = lambda: None
        return self.service

    def until(self, condition, steps=20):
        for _ in range(steps):
            if condition():
                return
            self.service.step()
        self.fail((self.service.status_state, self.service.paused_reason, self.service.history()[-1:]))

    def teacher_step(self, run, state):
        """Continue a published run, moving its next request between the two node files."""
        config = self.evidence.config
        path = os.path.join(config, "agent-ledger-v1", evidence.digest(run.encode()), "head.json")
        head = store.read_json(path)["Model"]
        live_path = os.path.join(config, "agent-scheduler-v1.json")
        live = store.read_json(live_path)
        live["active"].pop(run, None)
        head["pending"] = None
        if state == "active":
            live["active"][run] = {"model": MODEL, "attempt": {"status": "Active"}}
        elif state == "pending":
            head["pending"] = {"status": "Open"}
        else:
            self.assertEqual(state, "completed")
        store.write_json(live_path, live)
        if state == "completed":
            job = {"run": run, "step": head["steps"], "chat": {"model": MODEL, "messages": []}}
            record_receipt(config, "teacher", job, {"request_id": "later-step", "content": "Unused reply"})
        else:
            store.write_json(path, {"Model": head})

    def test_open_teacher_runs_wait_and_only_the_completed_shard_is_offered(self):
        service = self.start()
        self.produce(service)
        first, second = self.teacher.calls[0]["run"], self.teacher.calls[2]["run"]
        self.assertNotEqual(first, second)
        self.teacher_step(first, "pending")
        self.teacher_step(second, "active")
        for _ in range(2):
            service.step()
        self.assertEqual(service.status_state, "waiting")
        self.assertIn("teacher run", service.paused_reason)
        self.assertEqual(service.training_sources(), {})
        self.assertEqual(self.inspections, [])
        self.assertEqual(self.checked.builds, [])
        self.assertEqual(service.state["cycle"], 0)

        # A later unused receipt closes the first run. Both source approvals
        # still bind the frozen set, but the second run remains in flight.
        self.teacher_step(first, "completed")
        ready, = service.training_sources()
        self.assertEqual(ready, self.preparations[0][0])
        control = os.path.join(self.contributor, "control.json")
        store.write_json(control, {"run": True, "steering": "auto"})
        offers = []
        with patch.object(service, "start_steering", side_effect=offers.append):
            self.until(lambda: bool(offers))
        self.assertEqual(list(offers[0]["sources"]), [ready])
        store.write_json(control, {"run": True, "steering": "off"})
        self.until(lambda: service.state["submission"] is not None)
        item = service.state["submission"]
        self.assertEqual(list(item["inputs"]), [ready])
        self.assertEqual(item["benchmark"], self.frozen)
        review = store.read_json(os.path.join(item["stage"], "review.json"))
        self.assertEqual([run["id"] for run in review["runs"]], [first])
        self.assertEqual(self.checked.builds, [item["payload"]["id"]])
        self.teacher_step(second, "completed")
        self.assertEqual(sorted(service.training_sources()), self.preparations[-1])

    def test_teacher_run_rechecked_between_planning_and_trainer_dispatch(self):
        service = self.start()
        self.produce(service)
        run = self.teacher.calls[0]["run"]
        write = service.write_trainer_sources

        def continue_run(training):
            self.teacher_step(run, "active")
            return write(training)

        with patch.object(service, "write_trainer_sources", side_effect=continue_run):
            self.until(lambda: service.paused_reason == evidence.RUN_OPEN)
        self.assertEqual(self.journal_events(service, "attempt"), [])
        self.assertEqual(service.state["training"]["phase"], "planning")
        self.assertEqual(self.checked.builds, [])
        self.teacher_step(run, "completed")
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(len(self.journal_events(service, "attempt")), 1)
        self.assertEqual(len(self.checked.builds), 1)

    def test_trained_result_survives_pending_and_active_steps_and_builds_once_after_restart(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["training"] or {}).get("phase") == "training")
        trained = service.state["training"]
        run = self.teacher.calls[0]["run"]
        self.teacher_step(run, "pending")
        service.step()
        self.assertEqual(trained["phase"], "kept")
        payload = trained["strict_payload"]
        self.assertEqual(service.paused_reason, evidence.RUN_OPEN)
        service = self.start()
        self.teacher_step(run, "active")
        for _ in range(3):
            service.step()
        self.assertEqual(self.checked.builds, [])
        self.assertEqual(service.state["training"]["phase"], "kept")
        self.assertNotIn("rebuilds", service.state["training"])
        self.assertNotIn("retry", service.state)
        self.assertEqual(len(self.journal_events(service, "kept")), 1)
        self.teacher_step(run, "completed")
        service.step()
        self.assertEqual(self.checked.builds, [payload["id"]])
        self.assertIsNone(service.paused_reason)
        self.until(lambda: service.state["submission"] is not None)
        item = service.state["submission"]
        self.assertEqual(self.checked.builds, [item["payload"]["id"]])
        self.assertEqual(len(self.journal_events(service, "attempt")), 1)
        for key in ("dir", "cycle", "plan", "inputs"):
            self.assertEqual(item[key], trained[key])
        self.assertEqual(service.history(), [])

    def test_existing_kept_build_wakes_when_the_teacher_finishes(self):
        service = self.start()
        self.produce(service)
        self.checked.build_failure = "unverified"
        self.until(lambda: (service.state["training"] or {}).get("phase") == "kept")
        item = service.state["training"]
        item["kept_until"] = self.now + 3600
        service.save()
        self.checked.build_failure = None
        with store.service_lock(os.path.join(self.evidence.config, "agent-scheduler-v1.lock")) as held:
            self.assertTrue(held)
            service.step()
            self.assertEqual(item["kept_until"], self.now + 3600)
        run = self.teacher.calls[0]["run"]
        self.teacher_step(run, "active")
        service = self.start()
        service.step()
        self.assertEqual(service.paused_reason, evidence.RUN_OPEN)
        self.assertEqual(len(self.checked.builds), 1)
        self.teacher_step(run, "completed")
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(self.checked.builds, [item["payload"]["id"]] * 2)
        self.assertEqual(len(self.journal_events(service, "attempt")), 1)

    def test_a_run_reopened_during_staging_does_not_spend_a_rebuild(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: len(self.checked.builds) == 1)
        self.checked.height += 1
        run = self.teacher.calls[0]["run"]
        stage = filing.stage

        def reopen(*args, **kwargs):
            staged = stage(*args, **kwargs)
            self.teacher_step(run, "active")
            return staged

        with patch.object(filing, "stage", side_effect=reopen):
            service.step()
        item = service.state["training"]
        self.assertEqual((item["phase"], service.paused_reason), ("kept", evidence.RUN_OPEN))
        self.assertNotIn("build_dispatch", item)
        self.assertNotIn("rebuilds", item)
        self.assertEqual(len(self.checked.builds), 1)
        self.teacher_step(run, "completed")
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(len(self.checked.builds), 2)
        self.assertEqual(item["rebuilds"], 1)
        self.assertEqual(len(self.journal_events(service, "attempt")), 1)

    def test_unavailable_teacher_scheduler_waits_without_invalidating_approvals(self):
        service = self.start()
        self.produce(service)
        with store.service_lock(os.path.join(self.evidence.config, "agent-scheduler-v1.lock")) as held:
            self.assertTrue(held)
            service.step()
            self.assertEqual(service.paused_reason, evidence.RUN_UNAVAILABLE)
            self.assertEqual(self.inspections, [])
        for marker in ("agent-scheduler-staged-v1.json", "agent-scheduler-next-v1.json"):
            path = os.path.join(self.evidence.config, marker)
            store.write_json(path, {})
            self.assertEqual(service.training_sources(), {})
            os.unlink(path)
        live = os.path.join(self.evidence.config, "agent-scheduler-v1.json")
        saved = store.read_json(live)
        for invalid in ({}, {"active": []}, None):
            if invalid is None:
                os.unlink(live)
            else:
                store.write_json(live, invalid)
            self.assertEqual(service.training_sources(), {})
        store.write_json(live, saved)
        self.assertEqual(sorted(service.training_sources()), self.preparations[-1])

    def test_a_repaired_steering_reply_stages_the_request_and_effective_plan(self):
        service = self.start()
        self.produce(service)
        store.write_json(os.path.join(self.contributor, "control.json"), {"run": True, "steering": "auto"})
        offer, replies = {}, ["Please provide more context."]

        def answer(request):
            offer.update(json.loads(evidence.compact(request)))
            requested = {"method": "weight-space", "regions": list(plan.BOOTSTRAP_REGIONS),
                         "data": [{"source": sorted(request["sources"])[0], "weight": 1.5}],
                         "seed": 13, "hyper": {"seq_len": 16, "windows": 1, "rank": 1},
                         "budget": {"seconds": 150, "steps": 40, "memory_gb": 1.5}, "rationale": "Use one source."}
            replies.append(json.dumps({"plan": requested}))
            self.teacher.answers[steer.prompt(request).split(" ", 1)[0]] = replies[:1]
            self.teacher.answers["That"] = replies[1:]
            self.now += 0.125
            reply = service.producer.steering(request)
            store.write_json(os.path.join(self.config["steer"]["inbox"], "plan-%s.json" % request["id"]), reply)

        selection = daemon.chat.Selection({"configured": True, "steering": "auto", "planners": [MODEL]})
        with patch.object(service, "start_steering", side_effect=answer), \
                patch.object(daemon.chat, "Client", return_value=self.teacher), \
                patch.object(self.teacher, "selection", return_value=selection):
            self.until(lambda: service.state["submission"] is not None)

        submission = service.state["submission"]
        self.assertEqual(submission["plan_source"], "steering")
        self.assertEqual(submission["plan"]["budget"]["steps"], 16)
        effective = {key: submission["plan"][key] for key in ("method", "regions", "data", "seed", "hyper", "budget")}
        self.check_node_contract(submission, replies=replies, planning={
            "request": offer, "selected": MODEL, "arrived_ms": offer["created"] + 125, "effective": effective})

    def test_each_finished_shard_prepares_and_the_checked_edit_files_after_restart(self):
        service = self.start()
        self.produce(service)
        self.assertEqual([len(shards) for shards in self.preparations], [1, 2], service.producer.status())
        policy, _ = inputs.checked_file(self.policy, 1 << 20)
        self.until(lambda: service.state["submission"] is not None)
        submission = service.state["submission"]
        self.assertEqual(submission["plan"]["method"], "weight-space")
        self.assertEqual(len(self.checked.builds), 1)
        self.check_node_contract(submission)
        self.assertEqual(len(self.checked.signatures), 0)
        # Payment-only block: authenticate the old point, rebuild and recheck at the new point.
        self.checked.height += 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "signed")
        self.assertEqual(len(self.checked.builds), 2)
        self.assertEqual(len(self.checked.signatures), 1)
        service = self.start()
        self.checked.lost_commit = True
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertEqual(len(self.checked.commits), 1)
        deadline = service.state["submission"]["deadline"]
        self.checked.height = deadline["first"] - 2
        service.step()
        self.assertEqual(self.checked.openings, [])
        self.checked.height += 1
        store.write_atomic(os.path.join(self.config["work"], "STOP"), b"stop")
        self.until(lambda: service.state["submission"]["phase"] == "revealed")
        self.checked.draw_changed = True
        self.until(lambda: len(self.checked.openings) >= 2)
        self.assertEqual(self.checked.openings[0][0], self.checked.openings[1][0])
        self.checked.height = deadline["last"]
        self.checked.outcome = "landed"
        self.until(lambda: service.state["submission"] is None)
        self.assertEqual(service.history()[-1]["outcome"], "landed")
        self.assertEqual(len(self.checked.signatures), 1)
        self.assertEqual(inputs.checked_file(self.policy, 1 << 20)[0], policy)
        os.unlink(os.path.join(self.config["work"], "STOP"))
        service = self.start()
        self.until(lambda: (service.state["training"] or {}).get("phase") == "training")
        self.assertEqual(service.state["training"]["cycle"], 1)
        self.assertEqual(len(self.checked.signatures), 1)

    def test_a_fitted_gradient_edit_stages_its_fit_and_requested_plan(self):
        self.config = daemon.make_config({**self.raw, "methods": ["gradient"],
                                          "hyper_bounds": {"gradient": {**plan.HYPER_BOUNDS["gradient"],
                                                                        "patience": ["int", 1, 2]}}}, self.root)
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        submission = service.state["submission"]
        self.assertEqual(submission["plan"]["method"], "gradient")
        self.assertEqual(submission["plan"]["hyper"]["patience"], 2)
        self.check_node_contract(submission)
        self.assertEqual(len(self.checked.builds), 1)

    def test_a_fit_that_differs_from_the_payload_writes_is_refused_before_build(self):
        self.config = daemon.make_config({**self.raw, "methods": ["gradient"]}, self.root)
        self.fit_selection = "0" * 64
        service = self.start()
        self.produce(service)
        self.until(lambda: bool(service.history()))
        self.assertEqual(service.history()[-1]["outcome"], "refused")
        self.assertEqual(self.checked.builds, [])

    def test_launch_refresh_skips_a_block_with_a_contested_wildcard_member(self):
        self.config = daemon.make_config({**self.raw, "methods": ["gradient"]}, self.root)
        shapes = {"embed_tokens.weight": [16, 4], "norm.weight": [4], "lm_head.weight": [16, 4]}
        for index in range(2):
            prefix = f"layers.{index}."
            shapes.update({prefix + "input_layernorm.weight": [4], prefix + "post_attention_layernorm.weight": [4],
                           prefix + "self_attn.o_proj.weight": [4, 4], prefix + "mlp.down_proj.weight": [4, 8]})
        self.inspection_fields = {
            "zero_model": False, "growth_layout": {},
            "blocks": [{"index": i, "attention": "linear", "ff": "dense", "bypass": False} for i in range(2)],
            "regions": [{"name": name, "shape": shape} for name, shape in shapes.items()],
        }
        edits = self.checked.edit_activity
        reads = []
        commit = "66" * 32
        region = self.region(5, (1, 2), (2, 4))
        height = struct.pack("<Q", self.checked.height)
        declaration = b"\x02\x00\x00" + height + b"\x00\x01\x01" + base64.urlsafe_b64decode(region + "=") + height
        encoded = base64.urlsafe_b64encode(declaration).decode().rstrip("=")

        def edit_activity(after):
            rows = edits(after)
            rows[0]["header"]["model"] = MANIFEST
            for block in (row["block"] for row in rows[1:]):
                block["parent"] = "%064x" % (block["at"]["height"] - 1)
            reads.append(after)
            if len(reads) == 1:
                return rows
            rows[0]["header"]["live"] = "1"
            rows[1:1] = [
                {"edit": {"at": self.checked.head(), "commit": commit, "declaration_bytes": str(len(declaration)),
                          "accesses": "1"}},
                {"part": {"commit": commit, "offset": "0", "declaration": encoded}},
                {"part": {"commit": commit, "offset": "0", "region": region,
                          "owner": "layers.0.self_attn.o_proj.weight", "slot": None, "shape": [4, 4], "mode": 1}},
            ]
            return rows

        self.checked.edit_activity = edit_activity
        service = self.start()
        service.state["gradient_turn"] = 1
        self.produce(service)
        self.until(lambda: (service.state["training"] or {}).get("phase") == "training")
        training = service.state["training"]
        self.assertEqual(reads, [82, 82])
        initial = self.journal_events(service, "plan")[-1]["plan"]["regions"]
        self.assertIn("layers.0.self_attn.*", initial)
        self.assertEqual(training["plan"]["regions"], plan.gradient_region_groups(self.inspection_fields)[2])
        dispatched = store.read_json(os.path.join(training["dir"], "plan.json"))
        self.assertEqual(dispatched["regions"], training["plan"]["regions"])

    def test_staging_charges_the_complete_new_review_once(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        item = service.state["submission"]
        staged = item["stage"]
        total = sum(os.path.getsize(os.path.join(staged, name)) for name in os.listdir(staged))
        self.assertIn("review.json", os.listdir(staged))
        service.producer.storage_used = lambda: 0
        grant = service.teacher_grant()
        shutil.rmtree(staged)
        item.pop("stage")
        service.config["limits"]["storage_bytes"] = total - 1
        with self.assertRaisesRegex(ValueError, "storage allowance"):
            service.start_teacher_build(item, grant)
        self.assertFalse(os.path.exists(staged))
        service.config["limits"]["storage_bytes"] = total
        service.start_teacher_build(item, grant)
        self.assertEqual(sum(os.path.getsize(os.path.join(staged, name)) for name in os.listdir(staged)), total)
        # The existing review is already stored: a rebuild charges nothing new.
        service.config["limits"]["storage_bytes"] = 1
        service.start_teacher_build(item, grant)

    def test_an_unsteered_review_binds_the_origin_of_its_training_point(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        submission = service.state["submission"]
        self.assertFalse(submission.get("steering"))
        point = dict(submission["point"])
        staged = os.path.join(self.config["data"], "training",
                              "teacher-%s-%s" % ("23" * 32, submission["payload"]["id"]))
        review = store.read_json(os.path.join(staged, "review.json"))
        self.assertIsNone(review["steering"])
        self.assertNotIn("planning", review)
        self.assertEqual(review["origin"], {"height": int(point["height"]),
                                            "block_id": list(bytes.fromhex(point["block_id"]))})
        # A rebuild at a later point keeps O as the origin and the same review.
        self.checked.height += 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "signed")
        self.assertFalse(node.same_point(service.state["submission"]["build_point"], point))
        self.assertEqual(len(self.checked.builds), 2)
        self.assertEqual(store.read_json(os.path.join(staged, "review.json")), review)

    def test_a_moved_head_after_evaluation_measures_the_live_parent_again(self):
        service = self.start()
        self.produce(service)
        # The evaluation has measured the parent; the head moves before the gate.
        self.until(lambda: (service.state["training"] or {}).get("phase") == "evaluating")
        self.assertEqual(len(self.evaluations), 1)
        first = service.state["training"]["build_job"]
        self.checked.height += 1
        self.until(lambda: service.state["submission"] is not None)
        submission = service.state["submission"]
        self.assertEqual(len(self.evaluations), 2)
        self.assertEqual(self.evaluations[-1][0], self.checked.head())
        self.assertIn("--application-inspection", self.evaluations[-1][1])
        self.assertNotEqual(submission["build_job"], first)
        self.assertEqual(submission["build_point"], self.checked.head())
        self.assertEqual(submission["gate_binding"]["point"], self.checked.head())
        # One capacity read at the origin and one fresh read at the moved
        # head, which both the application stage and the live inspection use.
        origin = node.canonical_point(submission["point"])
        self.assertEqual(self.checked.capacity_reads, [origin, node.canonical_point(self.checked.head())])
        self.assertEqual([name for name, _, _ in self.inspections], ["inspect", "application-inspect"])
        _, head, capacity = self.inspections[-1]
        self.assertTrue(node.same_point(capacity["point"], head))
        live = store.read_json(submission["live_inspection"]["path"])
        self.assertEqual(live["binding"]["capacity"], capacity)
        self.assertEqual(store.read_json(os.path.join(submission["dir"], "capacity.json"))["point"], origin)

    def test_a_live_parent_inspection_must_bind_the_capacity_read_at_its_head(self):
        for change in ({"limits": {"payload_bytes": 1}}, {"rules": "0f" * 32}, {"index": "not a digest"}):
            with self.subTest(change=sorted(change)):
                self.setUp()
                self.live_binding_change = change
                service = self.start()
                self.produce(service)
                self.until(lambda: (service.state["training"] or {}).get("phase") == "evaluating")
                self.checked.height += 1
                self.until(lambda: service.state["training"] is None)
                self.assertIsNone(service.state["submission"])
                self.assertEqual(len(self.evaluations), 1)
                self.assertEqual([name for name, _, _ in self.inspections], ["inspect", "application-inspect"])
                self.assertEqual(service.history()[-1]["outcome"], "refused")
                self.assertIn("live parent inspection", service.history()[-1]["why"])

    def test_a_confirmed_size_refusal_runs_one_compact_export_and_rechecks_it(self):
        self.config = daemon.make_config({**self.raw, "methods": ["gradient"]}, self.root)
        self.checked.too_large = 1
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        submission = service.state["submission"]
        self.assertEqual(len(self.reexports), 1)
        rejected = submission["compact"]["rejected"]
        self.assertEqual(submission["output"], "compact")
        self.assertNotEqual(submission["payload"]["id"], rejected["id"])
        self.assertLess(submission["payload"]["bytes"], rejected["bytes"])
        # Fresh build, exact check and evaluation of the compact bytes.
        self.assertEqual(len(self.checked.builds), 2)
        self.assertEqual(len(self.evaluations), 1)
        self.assertIn(os.path.join(submission["dir"], "compact", "edit-payload.nbe"), self.evaluations[0][1])
        self.check_node_contract(submission)

    def test_a_restart_during_the_compact_export_resumes_the_same_pass(self):
        self.config = daemon.make_config({**self.raw, "methods": ["gradient"]}, self.root)
        self.checked.too_large = 1
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["training"] or {}).get("phase") == "compacting")
        first = list(self.reexports[0])
        # Fake process IDs are never signalled.
        with patch.object(daemon, "alive", return_value=False), patch.object(daemon, "group_signal"):
            service = self.start()
        training = service.state["training"]
        self.assertEqual((training["phase"], training["compact"]["state"]), ("compacting", "running"))
        self.assertEqual(service.history(), [])
        self.until(lambda: service.state["submission"] is not None)
        # The journaled request runs again unchanged; no new pass is consumed.
        self.assertEqual([list(args) for args in self.reexports], [first, first])
        self.assertEqual(service.state["submission"]["output"], "compact")

    def test_a_second_size_refusal_runs_no_second_compact_export(self):
        self.config = daemon.make_config({**self.raw, "methods": ["gradient"]}, self.root)
        self.checked.too_large = 2
        service = self.start()
        self.produce(service)
        # A second size refusal keeps the result: no second pass, no disposal for size alone.
        self.until(lambda: (service.state["training"] or {}).get("phase") == "kept")
        training = service.state["training"]
        self.assertEqual(len(self.reexports), 1)
        self.assertIn("also refused", training["kept_reason"])
        self.assertEqual((training["output"], training["compact"]["state"]), ("compact", "done"))
        self.assertEqual(service.history(), [])
        self.assertIsNone(service.state["submission"])
        # Once the kept compact encoding fits, it is rebuilt and rechecked before filing.
        self.now = training["kept_until"] + 1
        self.until(lambda: service.state["submission"] is not None)
        submission = service.state["submission"]
        self.assertEqual(len(self.reexports), 1)
        self.assertEqual(submission["payload"]["id"], training["payload"]["id"])
        self.assertNotEqual(submission["payload"]["id"], training["compact"]["rejected"]["id"])

    def test_new_exclusions_recheck_the_original_frozen_generation(self):
        service = self.start()
        self.produce(service)
        producer = service.producer
        before = store.read_json(producer.catalog_file)
        frozen_path = self.config["heldout"]
        with open(frozen_path, "rb") as handle:
            frozen_bytes = handle.read()
        original = self.checked.exam_page

        def changed_inventory():
            page = original()
            row = page["items"][0]
            row["loss_kinds"] = [0, 5]
            row["binding"]["pool"] = "33" * 32
            exporter = self_teach.catalog_exporter()
            digest = exporter.inventory_digest(row["binding"])
            exporter.digest_item(digest, row)
            row["binding"]["digest"] = digest.hexdigest()
            return page

        def prepare_tool(tool, *args, **kw):
            if tool != "export_catalog.py":
                return self.prepare_tool(tool, *args, **kw)
            self_teach.catalog_exporter().export_checked(args[0], args[args.index("--out") + 1])
            return types.SimpleNamespace(returncode=0, stdout=b"")

        self.checked.height += 1
        producer.command = prepare_tool
        with patch.object(self.checked, "exam_page", side_effect=changed_inventory), tempfile.TemporaryDirectory() as stage:
            catalog, point, digest, inventory = producer.checked_catalog(stage)
            producer.prepare(catalog, producer.prepare_options(),
                             {"point": point, "export_sha256": digest, "inventory": inventory})
        after = store.read_json(producer.catalog_file)
        self.assertEqual((after["generation"], after["sha256"]), (before["generation"], before["sha256"]))
        self.assertNotEqual(after["export_sha256"], before["export_sha256"])
        self.assertEqual(after["inventory"]["binding"]["pool"], "33" * 32)
        with open(frozen_path, "rb") as handle:
            self.assertEqual(handle.read(), frozen_bytes)

    def test_inventory_restarts_at_page_one_after_same_height_replacement(self):
        service = self.start()
        producer = service.producer
        producer.command = self.prepare_tool
        original = self.checked.call
        points = []

        def move(operation, action, *args, **kwargs):
            if (operation, action) == ("exam", "inventory"):
                point = json.loads(args[args.index("--at") + 1])
                points.append(point)
                if len(points) == 1:
                    self.checked.branch[self.checked.height] = "dd" * 32
                    raise node.NodeError("stale-cursor", "the point moved")
                self.assertNotIn("--cursor", args)
            return original(operation, action, *args, **kwargs)

        with patch.object(self.checked, "call", side_effect=move), tempfile.TemporaryDirectory() as stage:
            _, point, _, binding = producer.checked_catalog(stage)
        self.assertEqual(len(points), 2)
        self.assertEqual(points[0]["height"], points[1]["height"])
        self.assertNotEqual(points[0]["block_id"], points[1]["block_id"])
        self.assertEqual(point, self.checked.head())
        self.assertTrue(node.same_point(binding["binding"]["at"], point))

    def test_teacher_interpreter_missing_tokenizers_waits_before_production(self):
        with patch.dict("sys.modules", {"tokenizers": None}):
            service = self.start()
        with patch.object(service.producer, "tick") as tick:
            service.step()
            service.step()
        tick.assert_not_called()
        status = store.read_json(os.path.join(self.contributor, "status.json"))
        self.assertEqual(status["state"], "waiting")
        self.assertIn("tokenizers", status["paused_reason"])
        self.assertIn(self_teach.sys.executable, status["paused_reason"])
        self.assertEqual(service.state["cycle"], 0)

    def test_preparer_diagnostic_reaches_the_waiting_status(self):
        service = self.start()
        self.produce(service)
        producer = service.producer
        reason = "prepare: tokenizer.json does not match the pinned tokenizer artifact"

        def fail(tool, *args, **kw):
            if "--add-teacher" in args:
                return types.SimpleNamespace(returncode=1, stdout=b"", stderr=(reason + "\n").encode())
            return self.prepare_tool(tool, *args, **kw)

        producer.command = fail
        producer.run()
        service.step()
        status = store.read_json(os.path.join(self.contributor, "status.json"))
        self.assertEqual((status["state"], status["paused_reason"]), ("waiting", reason))

    def test_unavailable_preparer_waits_and_a_stale_catalog_never_survives(self):
        service = self.start()
        producer = service.producer
        producer.command = lambda *args, **kw: types.SimpleNamespace(returncode=0, stdout=b"--out")
        producer.run()
        self.assertIn("verified teacher preparation", producer.status()["reason"])
        self.assertGreater(producer.status()["next_at"], self.now)
        folder = os.path.join(self.root, "catalog-test")
        os.makedirs(folder)
        self.serve_inventory()
        store.write_atomic(os.path.join(folder, "catalog.jsonl"), b"old generation")
        with self.assertRaisesRegex(self_teach.Wait, "missing or empty"):
            producer.checked_catalog(folder)
        self.assertFalse(os.path.exists(os.path.join(folder, "catalog.jsonl")))
        self.assertFalse(self.teacher.calls)

    def test_shutdown_during_distillation_leaves_the_producer_due(self):
        producer = daemon.Daemon(self.config, clock=self.clock, node=self.checked).producer
        producer.command = self.prepare_tool
        started = threading.Event()

        def distilling(*args, **kwargs):
            started.set()
            kwargs["sleep"](5)
            kwargs["ended"].append("the teacher service is stopped")

        with patch.object(distill, "run", side_effect=distilling):
            producer.tick()
            try:
                self.assertTrue(started.wait(5), producer.status())
            finally:
                producer.close()
        self.assertFalse(producer.thread.is_alive())
        self.assertEqual(producer.status().get("failures", 0), 0)
        self.assertLessEqual(producer.status().get("next_at", 0), self.now)
        self.assertIsNone(producer.status().get("reason"))

    def test_control_stop_preserves_the_previous_producer_schedule(self):
        producer = self.start().producer
        producer.command = self.prepare_tool
        prior = {"failures": 0, "next_at": self.now, "completed": 2, "reason": None}
        store.write_json(producer.status_file, prior)

        def stop(*args, **kwargs):
            store.write_json(os.path.join(self.contributor, "control.json"), {"run": False})
            kwargs["ended"].append("the teacher service is stopped")

        with patch.object(distill, "run", side_effect=stop) as run:
            producer.run()
            run.assert_called_once()
        self.assertEqual(producer.status(), prior)

    def test_checked_export_preserves_active_documents_and_refuses_a_stale_inventory(self):
        producer = self.start().producer
        producer.command = self.prepare_tool
        self.serve_inventory([OTHER_DOCUMENT, ADDITIONAL])
        # One active Document is installed; the node's scoped read supplies the other.
        store.write_atomic(os.path.join(self.config["data"], "objects", ADDITIONAL), ADDITIONAL_RAW)
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            producer.checked_catalog(directory)
            self.assertEqual(producer.review_catalog["documents"], sorted([DOCUMENT, ADDITIONAL, OTHER_DOCUMENT]))
            with open(os.path.join(self.contributor, "exam-objects", OTHER_DOCUMENT), "rb") as handle:
                self.assertEqual(handle.read(), OTHER_DOCUMENT_RAW)
            binding = store.read_json(os.path.join(self.contributor, "exam-catalog.json"))
            self.assertEqual(binding["additional_documents"], sorted([ADDITIONAL, OTHER_DOCUMENT]))
            # An inventory still bound to the previous point is never exported.
            stale = self.checked.exam_page()
            self.checked.height += 1
            with patch.object(self.checked, "exam_page", return_value=stale), \
                    self.assertRaisesRegex(self_teach.Wait, "inventory"):
                producer.checked_catalog(directory)
            self.assertFalse(os.path.exists(os.path.join(directory, "catalog.jsonl")))

    def test_harmless_catalog_change_rechecks_the_same_frozen_generation(self):
        service = self.start()
        self.produce(service)
        original = self.frozen
        self.checked.fork = 1
        self.teacher.configured = False
        self.produce(service)
        stamp = store.read_json(service.producer.catalog_file)
        self.assertEqual(stamp["generation"], original["generation"])
        self.assertEqual(stamp["sha256"], original["catalog"])
        self.assertNotEqual(stamp["export_sha256"], original["catalog"])
        self.assertEqual(stamp["review"]["documents"], [DOCUMENT])
        self.assertEqual(stamp["point"]["fork"], 1)

    def frozen_service(self):
        service = daemon.Daemon(self.config, clock=self.clock, node=self.checked)
        self.addCleanup(service.producer.close)
        self.produce(service)
        self.assertIsNotNone(self.frozen, service.producer.status())
        return service

    def finish_refresh(self, producer):
        self.assertIsNotNone(producer.refresh_thread)
        producer.refresh_thread.join(5)
        self.assertFalse(producer.refresh_thread.is_alive())

    def test_head_change_refreshes_the_frozen_set_while_distillation_continues(self):
        service = self.frozen_service()
        producer = service.producer
        before = store.read_json(producer.catalog_file)
        started = threading.Event()
        finish = threading.Event()

        def distilling(*args, **kwargs):
            started.set()
            finish.wait(10)

        self.now += self.settings["interval_seconds"]
        with patch.object(distill, "run", side_effect=distilling), patch.object(producer, "reconsider"):
            producer.tick()
            try:
                self.assertTrue(started.wait(5), producer.status())
                count = len(self.preparations)
                self.checked.height += 1
                self.serve_inventory([ADDITIONAL])
                with patch.object(service, "advance_training"):
                    service.step()
                self.finish_refresh(producer)
                self.assertTrue(producer.thread.is_alive())
                self.assertEqual(len(self.preparations), count + 1)
                after = store.read_json(producer.catalog_file)
                self.assertEqual(after["point"], self.checked.head())
                self.assertEqual(after["inventory_sha256"], producer.binding_digest())
                self.assertNotEqual(after["inventory_sha256"], before["inventory_sha256"])
                self.assertNotEqual(after["export_sha256"], before["export_sha256"])
                self.assertEqual(after["review"]["documents"], sorted([DOCUMENT, ADDITIONAL]))
                self.assertEqual(service.checked_benchmark(service.source_approvals()), self.frozen)
                for _ in range(3):
                    producer.tick()
                self.assertEqual(len(self.preparations), count + 1)
            finally:
                finish.set()
                producer.close()

    def test_failed_refresh_leaves_no_stamp_and_retries_only_at_a_different_point(self):
        service = self.frozen_service()
        producer = service.producer
        schedule = producer.status()
        reason = "prepare: the frozen set overlaps the exam inventory"
        checks = []

        def refuse(tool, *args, **kwargs):
            if "--add-teacher" in args:
                checks.append(self.checked.head())
                return types.SimpleNamespace(returncode=1, stdout=b"", stderr=reason.encode())
            return self.prepare_tool(tool, *args, **kwargs)

        producer.command = refuse
        self.checked.height += 1
        producer.tick()
        self.finish_refresh(producer)
        with patch.object(producer, "reconsider"):
            service.step()
            service.step()
        self.finish_refresh(producer)
        self.assertEqual(checks, [self.checked.head()])
        self.assertFalse(os.path.lexists(producer.catalog_file))
        self.assertIsNone(service.state["training"])
        self.assertEqual(service.paused_reason, reason)
        self.assertEqual(producer.status()["next_at"], schedule["next_at"])
        self.assertEqual(producer.status()["failures"], schedule["failures"])
        self.checked.branch[self.checked.height] = "dd" * 32
        producer.command = self.prepare_tool
        producer.tick()
        self.finish_refresh(producer)
        self.assertEqual(producer.status(), schedule)
        producer.benchmark_binding(self.frozen, self.checked.head())

    def test_refresh_does_not_race_a_shard_already_preparing_the_new_head(self):
        producer = self.frozen_service().producer
        ready = threading.Event()
        publish = threading.Event()
        preparing = threading.Event()
        release = threading.Event()
        checks = []

        def distilling(*args, **kwargs):
            ready.set()
            publish.wait(5)
            kwargs["on_shard"]({})

        def pause(tool, *args, **kwargs):
            if publish.is_set() and "--add-teacher" in args:
                checks.append(self.checked.head())
                preparing.set()
                release.wait(5)
            return self.prepare_tool(tool, *args, **kwargs)

        producer.command = pause
        self.now += self.settings["interval_seconds"]
        with patch.object(distill, "run", side_effect=distilling):
            producer.tick()
            try:
                self.assertTrue(ready.wait(5))
                self.checked.height += 1
                publish.set()
                self.assertTrue(preparing.wait(5))
                self.assertFalse(os.path.exists(producer.catalog_file))
                producer.tick()
                self.finish_refresh(producer)
                self.assertEqual(checks, [self.checked.head()])
            finally:
                publish.set()
                release.set()
                producer.thread.join(5)
        self.assertFalse(producer.running())
        producer.benchmark_binding(self.frozen, self.checked.head())

    def test_missing_stamp_is_rechecked_between_runs_with_one_time_budget(self):
        producer = self.frozen_service().producer
        os.unlink(producer.catalog_file)
        schedule = producer.status()
        elapsed = 0
        timeouts = []

        def run(command, **kwargs):
            nonlocal elapsed
            timeouts.append(kwargs["timeout"])
            elapsed += 10
            return self.prepare_tool(os.path.basename(command[2]), *command[3:])

        del producer.command
        producer.runner = run
        with patch.object(node, "time", types.SimpleNamespace(monotonic=lambda: elapsed)):
            producer.tick()
            self.finish_refresh(producer)
        self.assertEqual(timeouts, [30, self_teach.REFRESH_SECONDS - 10, self_teach.REFRESH_SECONDS - 20])
        self.assertEqual(producer.status(), schedule)
        producer.benchmark_binding(self.frozen, self.checked.head())

    def test_expired_refresh_cannot_publish_even_if_preparation_returns_success(self):
        producer = self.frozen_service().producer
        self.checked.height += 1
        elapsed = 0

        def slow(tool, *args, **kwargs):
            nonlocal elapsed
            result = self.prepare_tool(tool, *args, **kwargs)
            if "--add-teacher" in args:
                elapsed = self_teach.REFRESH_SECONDS + 1
            return result

        producer.command = slow
        with patch.object(node, "time", types.SimpleNamespace(monotonic=lambda: elapsed)):
            producer.tick()
            self.finish_refresh(producer)
        self.assertFalse(os.path.lexists(producer.catalog_file))
        self.assertIn("timed out", producer.status()["reason"])

    def test_refresh_rejects_a_replacement_generation_even_if_the_preparer_names_it(self):
        producer = self.frozen_service().producer
        self.checked.height += 1

        def substitute(tool, *args, **kwargs):
            if "--add-teacher" in args:
                path = os.path.join(os.path.dirname(self.config["heldout"]), "manifest.json")
                store.write_json(path, {**store.read_json(path), "generation": "42" * 32})
                self.frozen = inputs.frozen(self.config, inputs.teacher_approvals(
                    self.contributor, self.config["teacher_dir"], self.evidence))
            return self.prepare_tool(tool, *args, **kwargs)

        producer.command = substitute
        producer.tick()
        self.finish_refresh(producer)
        self.assertFalse(os.path.lexists(producer.catalog_file))
        self.assertIn("frozen teacher set", producer.status()["reason"])

    def test_catalog_stamp_is_retired_at_a_new_point_before_training_dispatch(self):
        producer = self.frozen_service().producer
        self.checked.height += 1
        started = threading.Event()
        release = threading.Event()

        def paused(tool, *args, **kwargs):
            if "--add-teacher" in args:
                started.set()
                release.wait(5)
            return self.prepare_tool(tool, *args, **kwargs)

        producer.command = paused
        producer.tick()
        try:
            self.assertTrue(started.wait(5))
            self.assertFalse(os.path.exists(producer.catalog_file))
            with self.assertRaisesRegex(node.NodeError, "stale-reference"):
                producer.benchmark_binding(self.frozen, self.checked.head())
            first = producer.refresh_thread
            producer.tick()
            self.assertIs(producer.refresh_thread, first)
            self.checked.height += 1
        finally:
            release.set()
            self.finish_refresh(producer)
        self.assertFalse(os.path.exists(producer.catalog_file))
        producer.tick()
        self.finish_refresh(producer)
        producer.benchmark_binding(self.frozen, self.checked.head())

    def test_repeated_service_waits_recover_backlog_during_an_allowance_pause(self):
        service = self.start()
        self.produce(service)
        first_count = len(self.preparations)
        self.teacher.configured = False
        self.checked.requests_remaining = 0
        for day in range(3):
            self.now += 86400
            self.produce(service)
            service.step()
            self.assertIsNone(service.state["training"])
            self.assertIn("work allowance", service.paused_reason)
            self.assertEqual(len(self.preparations), first_count + day + 1)
        self.assertEqual(len(self.teacher.calls), 4)
        self.assertEqual(self.checked.signatures, [])
        self.checked.requests_remaining = 100
        self.until(lambda: (service.state["training"] or {}).get("phase") == "training")

    def test_a_missed_window_keeps_the_checked_result_and_files_it_again(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        payload = service.state["submission"]["payload"]
        self.checked.never_registers = True
        self.until(lambda: service.state["submission"]["phase"] == "filed")
        self.assertTrue(service.state["submission"]["commit"])
        self.assertEqual(len(self.checked.signatures), 1)
        self.checked.height = service.state["submission"]["register_by"] + self.config["verdict_grace_blocks"] + 1
        service.step()
        submission = service.state["submission"]
        self.assertEqual((submission["phase"], submission["kept"]), ("prepare", 1))
        self.assertEqual(submission["payload"], payload)
        self.assertEqual(service.history(), [])
        self.assertFalse(os.path.exists(os.path.join(submission["dir"], "calls-commit.json")))
        self.assertTrue(os.path.exists(os.path.join(submission["dir"], "calls-commit.json.unregistered-1")))
        builds = len(self.checked.builds)
        service.step()
        self.assertEqual(len(self.checked.builds), builds, "the keep backoff is ignored")
        self.now = submission["kept_until"] + 1
        self.checked.never_registers = False
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertGreater(len(self.checked.builds), builds)
        self.assertEqual(len(self.checked.signatures), 2)
        self.assertEqual(service.state["submission"]["payload"], payload)
        self.assertEqual(self.checked.signatures[1][0]["id"], payload["id"])
        with open(service.journal.path) as handle:
            kept = [json.loads(line) for line in handle if '"kept"' in line]
        self.assertEqual(kept[-1]["reason"], "the registration window closed without the filing")
        self.assertIn("rebuilt", kept[-1]["next"])

    def test_a_head_that_keeps_moving_keeps_the_result_instead_of_dropping_it(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        payload = service.state["submission"]["payload"]
        for _ in range(5):
            self.checked.height += 1
            service.step()
        submission = service.state["submission"]
        self.assertEqual((submission["phase"], submission["payload"]), ("prepare", payload))
        self.assertIn("prepare/stale-reference", submission["notices"])
        self.assertEqual(service.history(), [])
        self.assertEqual(self.checked.signatures, [])
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "signed")
        self.assertEqual(len(self.checked.signatures), 1)

    def test_a_busy_registration_is_resent_not_dropped(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        self.checked.commit_error = "busy"
        self.until(lambda: len(self.checked.commits) == 1)
        # The identical resend waits its retry time; status polling does not.
        for _ in range(3):
            service.step()
        self.assertEqual(len(self.checked.commits), 1)
        self.now += self.config["poll_seconds"]
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertEqual(len(self.checked.commits), 2)
        self.assertEqual(self.checked.commits[0], self.checked.commits[1])
        self.assertEqual(len(self.checked.signatures), 1)
        self.assertEqual(service.history(), [])

    def test_measured_refusals_have_one_plain_reason_and_forfeited_verdict(self):
        for label, reason in (("unpaid-growth", "The gain did not cover the added size."),
                              ("growth-charge", "The gain did not cover the added size."),
                              ("guard", "A regression check failed."),
                              ("below-demand", "Total block gain fell short."),
                              ("made-up", "The edit was omitted and the cause is unknown.")):
            with self.subTest(label=label):
                self.assertEqual(daemon.refusal_reason({"phase": "forfeited",
                                                        "measured": {"accepted": False, "refusal": label}})[0], reason)
        self.assertEqual(daemon.refusal_reason({"phase": "forfeited", "measured": {"accepted": True,
                                                                                   "refusal": "guard"}})[0],
                         "The edit was omitted and the cause is unknown.")
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        deadline = service.state["submission"]["deadline"]
        self.checked.height = deadline["last"]
        self.checked.outcome = "forfeited"
        self.checked.measured = {"accepted": False, "refusal": "negative-gain"}
        self.until(lambda: service.state["submission"] is None)
        row = service.history()[-1]
        self.assertEqual((row["outcome"], row["verdict"], row["why"]), ("missed", "forfeited", "Measured quality fell."))
        self.assertEqual(row["next"], daemon.NEXT_STEPS["missed"])

    def test_finished_rows_carry_one_plain_next_step(self):
        service = self.start()
        self.produce(service)
        self.weak = True
        self.until(lambda: bool(service.history()))
        row = service.history()[-1]
        self.assertEqual(row["outcome"], "gate-failed")
        self.assertEqual(row["next"], daemon.NEXT_STEPS["gate-failed"])
        self.assertNotIn("Traceback", row["why"])

    def test_shared_requests_keep_execution_order_and_conflicts_are_refused(self):
        service = self.start()
        available = {
            "later": {"license": "teacher-output", "teacher": {"model": MODEL, "request_ids": ["prompt", "second"],
                      "positions": {"prompt": ["teacher-run", 0], "second": ["teacher-run", 3]}}},
            "earlier": {"license": "teacher-output", "teacher": {"model": MODEL, "request_ids": ["prompt", "first"],
                        "positions": {"prompt": ["teacher-run", 0], "first": ["teacher-run", 1]}}},
        }
        chosen = {"data": [{"source": "later"}, {"source": "earlier"}],
                  "assist": [{"model": MODEL, "request_ids": ["plan", "repair"]}]}
        assist = service.with_teacher_assist(chosen, available,
                                             {"positions": {"plan": ["steer", 0], "repair": ["steer", 1]}})
        self.assertEqual(assist[0]["request_ids"], ["prompt", "first", "second", "plan", "repair"])
        available["earlier"]["teacher"]["positions"]["prompt"] = ["other-run", 0]
        with self.assertRaises(plan.PlanError):
            service.with_teacher_assist(chosen, available)

    def test_weak_or_mismatched_checked_result_never_signs(self):
        service = self.start()
        self.produce(service)
        self.weak = True
        # Both default methods are tried on the same parent before backoff.
        self.until(lambda: "next_at" in (service.state.get("retry") or {}))
        self.assertEqual([entry["outcome"] for entry in service.history()], ["gate-failed", "gate-failed"],
                         [entry["why"] for entry in service.history()])
        self.assertEqual({entry["method"] for entry in service.history()}, {"gradient", "weight-space"})
        self.assertEqual(self.checked.signatures, [])
        self.assertGreater(service.state["retry"]["next_at"], self.now)
        self.checked.bad_verdict = True
        self.weak = False
        self.now = service.state["retry"]["next_at"] + 1
        self.until(lambda: len(service.history()) >= 3)
        self.assertEqual(service.history()[-1]["outcome"], "refused")
        self.assertEqual(self.checked.signatures, [])

    # ---- the filing state machine never signs twice and never loses a kept result

    def journal_events(self, service, event):
        with open(service.journal.path) as handle:
            return [entry for entry in map(json.loads, handle) if entry.get("event") == event]

    def at_signed(self, **config):
        if config:
            self.config = daemon.make_config({**self.raw, **config}, self.root)
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "signed")
        return service

    def test_a_block_after_signing_needs_a_fresh_pass_before_the_first_send(self):
        service = self.at_signed()
        sent = []
        original = self.checked.commit

        def commit(*args):
            gate_point = service.state["submission"]["gate_binding"]["point"]
            sent.append((gate_point["height"], self.checked.height))
            return original(*args)
        self.checked.commit = commit
        builds = len(self.checked.builds)
        self.checked.height += 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertEqual(sent, [(self.checked.height, self.checked.height)])
        self.assertEqual(len(self.checked.builds), builds + 1)
        self.assertEqual(len(self.checked.signatures), 1)

    def test_a_receipt_followed_by_absence_never_sends_again(self):
        service = self.at_signed()
        self.checked.queued = True
        for _ in range(6):
            service.step()
        self.assertEqual(len(self.checked.commits), 1)
        self.assertEqual(service.state["submission"]["phase"], "filed")
        self.assertEqual(store.read_json(os.path.join(service.state["submission"]["dir"], "receipt.json"))["id"],
                         service.state["submission"]["commit"])

    def test_absence_past_the_grace_period_with_unavailable_history_keeps_the_duty(self):
        service = self.at_signed()
        self.checked.queued = True
        service.step()
        submission = service.state["submission"]
        self.checked.recover_error = "unavailable"
        self.checked.height = submission["register_by"] + self.config["verdict_grace_blocks"] + 2
        for _ in range(4):
            service.step()
        submission = service.state["submission"]
        self.assertEqual(submission["phase"], "filed")
        self.assertFalse(submission.get("kept"))
        self.assertTrue(os.path.exists(os.path.join(submission["dir"], "calls-commit.json")))
        # Once the node's records prove the closure, the result is kept for a new trial.
        self.checked.recover_error = None
        self.checked.delivered = "timed-out"
        service.step()
        self.assertEqual((service.state["submission"]["phase"], service.state["submission"]["kept"]), ("prepare", 1))

    def test_a_lost_signing_reply_is_recovered_without_signing_again(self):
        for code in ("timeout", "bad-reply"):
            with self.subTest(code=code):
                self.setUp()
                service = self.start()
                self.produce(service)
                self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
                self.checked.lost_signing = code
                service = self.start()
                self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
                self.assertEqual(len(self.checked.signatures), 1)
                self.assertEqual(self.checked.sign_calls, 1)
                calls = store.read_json(os.path.join(service.state["submission"]["dir"], "calls-commit.json"))
                self.assertEqual(calls["commit"], self.checked.prepared["commit"]["id"])

    def test_a_commit_receipt_for_another_id_is_not_a_filing(self):
        service = self.at_signed()
        self.checked.receipt = {"id": "57" * 32, "register_by": "0"}
        self.checked.queued = True
        service.step()
        submission = service.state["submission"]
        self.assertEqual(submission["phase"], "filed")
        self.assertNotIn("receipt", submission)
        self.assertFalse(os.path.exists(os.path.join(submission["dir"], "receipt.json")))
        self.assertEqual(self.journal_events(service, "filed"), [])

    def test_a_definite_commit_refusal_keeps_the_signed_result_and_resends_once(self):
        service = self.at_signed()
        self.checked.commit_error = "limit-exceeded"
        self.checked.status_error = "unavailable"
        service.step()
        submission = service.state["submission"]
        self.assertIsNotNone(submission)
        self.assertTrue(os.path.exists(os.path.join(submission["dir"], "calls-commit.json")))
        self.checked.status_error = None
        self.now += self.config["poll_seconds"]
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertEqual(len(self.checked.commits), 2)
        self.assertEqual(self.checked.commits[0], self.checked.commits[1])
        self.assertEqual(len(self.checked.signatures), 1)

    def test_openings_need_an_eligible_phase_and_a_status_read_before_any_retry(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        deadline = service.state["submission"]["deadline"]
        self.checked.height = deadline["first"] - 1
        self.checked.outcome = "blocked"
        for _ in range(3):
            service.step()
        self.assertEqual(self.checked.openings, [])
        # A status read at another point names no checked registration.
        self.checked.outcome = None
        self.checked.status_at = dict(self.checked.head(), height=self.checked.height - 1)
        service.step()
        self.assertEqual(self.checked.openings, [])
        self.checked.status_at = None
        self.checked.reveal_error = "timeout"
        for _ in range(4):
            service.step()
        self.assertEqual(len(self.checked.openings), 1)
        self.assertEqual(service.state["submission"]["phase"], "revealed")

    def test_the_opening_duty_stays_until_a_matching_terminal_status(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.checked.height = service.state["submission"]["deadline"]["first"] - 1
        self.until(lambda: service.state["submission"]["phase"] == "revealed")
        last = service.state["submission"]["deadline"]["last"]
        self.checked.height = last
        self.checked.outcome = "opening-missing"
        for _ in range(3):
            service.step()
        self.assertIsNotNone(service.state["submission"])
        self.checked.outcome = None
        self.checked.status_error = "unavailable"
        self.checked.height = last + self.config["verdict_grace_blocks"] + 1
        for _ in range(3):
            service.step()
        self.assertIsNotNone(service.state["submission"])
        # A terminal phase with another attempt is not the end of this registration.
        self.checked.status_error = None
        self.checked.outcome = "landed"
        self.checked.attempt = "live"
        service.step()
        self.assertIsNotNone(service.state["submission"])
        self.checked.attempt = None
        service.step()
        self.assertIsNone(service.state["submission"])
        self.assertEqual(service.history()[-1]["outcome"], "landed")

    def test_a_cancelled_or_unexplained_forfeit_keeps_the_trained_result(self):
        for outcome, measured in (("cancelled", None), ("forfeited", {"accepted": False, "refusal": "below-demand"}),
                                  ("forfeited", None)):
            with self.subTest(outcome=outcome, measured=measured):
                self.setUp()
                service = self.start()
                self.produce(service)
                self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
                payload = service.state["submission"]["payload"]
                self.checked.height = service.state["submission"]["deadline"]["last"]
                self.checked.outcome, self.checked.measured = outcome, measured
                service.step()
                submission = service.state["submission"]
                self.assertEqual((submission["phase"], submission["kept"], submission["payload"]), ("prepare", 1, payload))
                self.assertEqual(submission["closed"][0]["verdict"], "cancelled" if outcome == "cancelled" else "forfeited")
                self.assertEqual(service.history(), [])
                service.config["limits"]["keep_attempts"] = 0
                service.prune()
                self.assertTrue(os.path.isdir(submission["dir"]))

    def test_a_build_admitted_before_a_crash_is_adopted_not_requested_again(self):
        service = self.start()
        self.produce(service)
        original = self.checked.call

        def crash(operation, action, *args, **kwargs):
            reply = original(operation, action, *args, **kwargs)
            if (operation, action) == ("work", "build"):
                self.checked.call = original
                raise KeyboardInterrupt("the process ended after admission")
            return reply
        self.checked.call = crash
        with self.assertRaises(KeyboardInterrupt):
            self.until(lambda: False, steps=10)
        self.assertEqual(len(self.checked.builds), 1)
        service = self.start()
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(len(self.checked.builds), 1)

    def test_rebuilds_share_one_round_limit_in_every_phase(self):
        self.config = daemon.make_config({**self.raw, "commit_attempts": 1}, self.root)
        service = self.start()
        self.produce(service)
        self.until(lambda: len(self.checked.builds) == 1)
        for _ in range(6):
            self.checked.height += 1
            service.step()
        self.assertEqual(len(self.checked.builds), 2)
        self.assertEqual(service.state["training"]["phase"], "kept")
        self.assertEqual(service.history(), [])
        self.now = service.state["training"]["kept_until"] + 1
        self.until(lambda: service.state["submission"] is not None)

    def test_preparation_calls_count_within_a_round(self):
        self.config = daemon.make_config({**self.raw, "commit_attempts": 1}, self.root)
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        self.checked.sign_error = "busy"
        service.step()
        service.step()
        self.checked.height += 1
        self.until(lambda: (service.state["submission"] or {}).get("kept"))
        self.assertEqual(self.checked.sign_calls, 1)
        submission = service.state["submission"]
        self.assertEqual((submission["phase"], submission["kept"]), ("prepare", 1))
        self.now = submission["kept_until"] + 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertEqual(self.checked.sign_calls, 2)

    def test_a_lost_check_read_keeps_the_attempt(self):
        service = self.start()
        self.produce(service)
        self.checked.job_error = "timeout"
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(service.history(), [])
        self.assertNotIn("retry", service.state)

    def test_a_service_stop_keeps_completed_work_and_its_saved_jobs(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["training"] or {}).get("phase") in ("prebuild", "checking"))
        job = service.state["training"]["build_job"]
        service.stop_training("the daemon stopped")
        self.assertEqual(service.state["training"]["build_job"], job)
        self.assertEqual(service.history(), [])
        builds = len(self.checked.builds)
        service = self.start()
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(len(self.checked.builds), builds)
        self.assertEqual(service.state["submission"]["build_job"], job)

    def test_kept_build_reports_the_node_check_and_preserves_the_edit(self):
        service = self.start()
        self.produce(service)
        call = self.checked.call
        message = "Could not verify the recipe seed against the review."

        def refuse(operation, action, *args, **kwargs):
            if (operation, action) == ("work", "build"):
                raise node.NodeError("unverified", message, {"hint": "unrelated"}, operation="work/build")
            return call(operation, action, *args, **kwargs)

        with patch.object(self.checked, "call", side_effect=refuse):
            self.until(lambda: (service.state["training"] or {}).get("phase") == "kept")
        training = service.state["training"]
        expected = "work/build (unverified) " + message
        self.assertEqual(self.journal_events(service, "kept")[-1]["reason"], expected)
        self.assertEqual(training["kept_reason"], expected)
        self.assertEqual(service.history(), [])
        self.now = training["kept_until"] + 1
        self.until(lambda: service.state["submission"] is not None)
        self.assertEqual(service.state["submission"]["payload"], training["payload"])

    def test_kept_local_check_names_the_operation_and_bounds_the_message(self):
        service = self.start()
        self.produce(service)
        job = self.checked.job

        def failed(ident):
            status = job(ident)
            if status["kind"] == "check":
                return dict(status, state="failed", error="unverified",
                            message="Bad index\n\0" + "é" * 300, hint="unrelated")
            return status

        with patch.object(self.checked, "job", side_effect=failed):
            self.until(lambda: (service.state["training"] or {}).get("phase") == "kept")
        reason = self.journal_events(service, "kept")[-1]["reason"]
        self.assertTrue(reason.startswith("work/check-local (unverified) Bad index é"))
        self.assertTrue(reason.isprintable())
        self.assertLessEqual(len(reason.encode()), 300)
        self.assertNotIn("unrelated", reason)

    def test_a_typed_size_refusal_of_the_build_keeps_the_result(self):
        service = self.start()
        self.produce(service)
        self.checked.build_failure = "too-large"
        self.until(lambda: (service.state["training"] or {}).get("phase") == "kept")
        training = service.state["training"]
        self.assertEqual(training["size_refused"]["payload"], training["payload"])
        self.assertEqual(service.history(), [])
        self.assertEqual(self.journal_events(service, "size-refused")[0]["payload"], training["payload"]["id"])
        self.checked.build_failure = None
        self.now = training["kept_until"] + 1
        self.until(lambda: service.state["submission"] is not None)

    def test_a_restart_during_training_keeps_a_published_checkpoint(self):
        self.attempt_exit = None
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["training"] or {}).get("phase") == "training")
        service.step()
        self.assertEqual(service.state["training"]["phase"], "training")
        # Fake process IDs are never signalled.
        with patch.object(daemon, "alive", return_value=False), patch.object(daemon, "group_signal"):
            service = self.start()
        training = service.state["training"]
        self.assertEqual((training["phase"], training["kept"]), ("kept", 1))
        self.assertTrue(os.path.isdir(training["checkpoint"]["path"]))
        self.assertEqual(service.history(), [])

    def test_a_published_checkpoint_survives_a_failed_export(self):
        self.attempt_exit = 3
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["training"] or {}).get("phase") == "kept")
        training = service.state["training"]
        self.assertTrue(training["checkpoint"]["path"].startswith(os.path.realpath(training["dir"])))
        self.assertEqual(service.history(), [])
        service.config["limits"]["keep_attempts"] = 0
        service.prune()
        self.assertTrue(os.path.isdir(training["checkpoint"]["path"]))
        self.now = training["kept_until"] + 1
        service.step()
        self.assertEqual((service.state["training"]["phase"], service.state["training"]["kept"]), ("kept", 2))
        self.assertEqual(self.checked.builds, [])

    @staticmethod
    def region(ordinal, *axes):
        raw = struct.pack("<Q", ordinal) + b"\x00" + inputs.varint(len(axes))
        raw += b"".join(struct.pack("<II", *axis) for axis in axes)
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def test_an_overlap_without_consent_waits(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        item = service.state["submission"]
        self.checked.height += 1
        self.checked.manifests[self.checked.height] = "0c" * 32
        self.checked.activity = [(self.checked.height, "66" * 32, [self.region(1, (0, 1))])]
        service.step()
        self.assertEqual((item["kept"], item["kept_reason"]), (1, "An accepted edit wrote the same rows."))
        self.assertEqual(item["head_test"]["overlap"], ["66" * 32])
        self.assertEqual(self.checked.signatures, [])
        self.assertEqual(service.history(), [])

    def test_key_appears_after_restart_and_the_kept_edit_files_on_the_live_parent(self):
        for overlap in (False, True):
            with self.subTest(overlap=overlap):
                self.setUp()
                if overlap:
                    policy = store.read_json(self.policy)
                    policy["grants"][0]["rebase"] = True
                    store.write_json(self.policy, policy)
                service = self.start()
                self.produce(service)
                self.checked.sign_error = "human-action-required"
                self.until(lambda: (service.state["submission"] or {}).get("authority_wait"))
                service.step()  # A non-signing recovery proves the refusal unsigned.
                item = service.state["submission"]
                strict = item["payload"]
                directory = os.path.join(item["dir"], "export")
                os.mkdir(directory, 0o700)
                store.write_atomic(os.path.join(directory, "weights.safetensors"), b"origin")
                item["export"] = inputs.export_stamp(directory)
                service.save()
                self.assertEqual((item["phase"], item["kept"]), ("prepare", 1))
                self.assertGreater(item["kept_until"], self.now)
                service = self.start()
                self.checked.height += 1
                self.checked.manifests[self.checked.height] = "0c" * 32
                self.checked.activity = [(self.checked.height, "66" * 32, [self.region(1 if overlap else 7, (0, 1))])]
                self.checked.sessions.append({"account": "ab" * 32, "key_id": 0})
                for _ in range(4):
                    service.step()
                self.assertEqual((service.status_state, service.paused_reason), ("waiting", daemon.KEY_WAIT))
                self.assertEqual((self.checked.sign_calls, len(self.checked.builds)), (1, 1))
                self.checked.sessions.append({"account": ACCOUNT, "key_id": 1})
                self.checked.rebase = overlap
                self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
                filed = service.state["submission"]
                self.assertEqual(filed["cycle"], item["cycle"])
                self.assertEqual(filed["strict_payload"], strict)
                self.assertEqual(filed["payload"] != strict, overlap)
                self.assertEqual(filed["application"]["rebase"], overlap)
                self.assertEqual(filed["review_digest"], filed["application"]["review"])
                self.assertEqual(filed["gate_binding"]["point"], self.checked.head())
                self.assertEqual(len(self.journal_events(service, "attempt")), 1)
                self.assertEqual(len(self.evaluations), 2)
                self.assertIn("--application-inspection", self.evaluations[-1][1])
                self.assertNotIn("--model-dir", self.evaluations[-1][1])
                self.assertEqual((len(self.checked.signatures), len(self.checked.commits)), (1, 1))

    def test_an_incomplete_activity_read_proves_nothing(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        landing = self.checked.height + 1
        self.checked.manifests[landing] = "0c" * 32
        self.checked.activity = [(landing, "66" * 32, [self.region(7, (0, 4))])]
        self.checked.height = landing + 1
        original = self.checked.edit_activity
        self.checked.edit_activity = lambda after: original(after)[:-2]
        for _ in range(3):
            service.step()
        submission = service.state["submission"]
        self.assertEqual(submission["phase"], "prepare")
        self.assertFalse(submission.get("kept"))
        self.assertIn("prepare/bad-reply", submission["notices"])

    def test_a_later_application_point_stages_a_version_2_review(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        staged = service.state["submission"]["stage"]
        with open(os.path.join(staged, "review.json"), "rb") as handle:
            original = handle.read()
        self.checked.height += 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "signed")
        item = service.state["submission"]
        point = item["application"]["point"]
        self.assertEqual(point["height"], self.checked.height)
        folder = os.path.join(self.config["data"], "training",
                              "teacher-%s-%s-%s" % ("23" * 32, item["payload"]["id"], point["block_id"]))
        self.assertEqual(item["application"]["dir"], folder)
        self.assertEqual(set(os.listdir(folder)), {"review.json", "edit-payload.nbe"})
        with open(os.path.join(folder, "review.json"), "rb") as handle:
            raw = handle.read()
        review = json.loads(raw)
        self.assertEqual(set(review), {"version", "network", "fork", "work", "origin", "original_payload",
                                       "original_payload_bytes", "original_review", "application", "parent_rules",
                                       "parent_manifest", "payload", "payload_bytes", "rebase"})
        self.assertEqual((review["version"], review["network"], review["fork"]), (2, 1, 0))
        self.assertEqual(review["origin"], {"height": item["point"]["height"],
                                            "block_id": list(bytes.fromhex(item["point"]["block_id"]))})
        self.assertEqual(review["application"], {"height": point["height"],
                                                 "block_id": list(bytes.fromhex(point["block_id"]))})
        self.assertEqual(review["original_review"], list(bytes.fromhex(evidence.digest(original))))
        self.assertEqual((review["payload"], review["payload_bytes"], review["rebase"]),
                         (review["original_payload"], item["payload"]["bytes"], False))
        self.assertEqual((review["parent_rules"], review["parent_manifest"]),
                         (list(bytes.fromhex(RULES)), list(bytes.fromhex(MANIFEST))))
        self.assertEqual(item["application"]["review"], evidence.digest(raw))
        with open(os.path.join(staged, "review.json"), "rb") as handle:
            self.assertEqual(handle.read(), original)
        # Reuse only on an exact match; a rebased variant changes only its flag.
        grant = service.teacher_grant()
        with open(os.path.join(staged, "edit-payload.nbe"), "rb") as handle:
            strict = handle.read()
        source = {"dir": staged, "payload": item["payload"], "point": item["point"]}
        terms = {"point": point, "rules": RULES, "manifest": MANIFEST, "rebase": False,
                 "payload_id": item["payload"]["id"]}
        self.assertEqual(filing.stage_application(self.config["data"], grant, source, strict, terms)["dir"], folder)
        with self.assertRaises(ValueError):
            filing.stage_application(self.config["data"], grant, source, strict, dict(terms, manifest="0d" * 32))
        flipped = strict[:3] + b"\x01" + strict[4:]
        rebased = dict(terms, rebase=True, payload_id=daemon.payload_id(flipped))
        filing.stage_application(self.config["data"], grant, source, flipped, rebased)
        changed = flipped[:20] + bytes([flipped[20] ^ 1]) + flipped[21:]
        for payload, chosen in ((changed, dict(rebased, payload_id=daemon.payload_id(changed))),
                                (strict, dict(terms, rebase=True)), (flipped, dict(terms, payload_id=rebased["payload_id"]))):
            with self.assertRaises(ValueError):
                filing.stage_application(self.config["data"], grant, source, payload, chosen)

    def test_the_version_2_stage_is_charged_beside_the_stored_strict_review(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        self.checked.height += 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "signed")
        item = service.state["submission"]
        folder = item["application"]["dir"]
        need = sum(os.path.getsize(os.path.join(folder, name)) for name in os.listdir(folder))
        shutil.rmtree(folder)
        # The strict review is already stored and counted; only the new directory is charged.
        used = service.producer.storage_used()
        service.producer.storage_used = lambda: used
        grant = service.teacher_grant()
        service.config["limits"]["storage_bytes"] = used + need - 1
        with self.assertRaisesRegex(ValueError, "storage allowance"):
            service.start_teacher_build(item, grant)
        self.assertFalse(os.path.exists(folder))
        service.config["limits"]["storage_bytes"] = used + need
        service.start_teacher_build(item, grant)
        self.assertEqual(item["application"]["dir"], folder)

    def test_a_retained_edit_needs_a_completed_live_validation_to_retry_training(self):
        for code in (2, 4):
            with self.subTest(code=code):
                self.setUp()
                service = self.start()
                self.produce(service)
                self.until(lambda: service.state["submission"] is not None)
                self.checked.height += 1
                self.until(lambda: (service.state["training"] or {}).get("phase") == "evaluating")
                item = service.state["training"]
                service.procs[item["pid"]].code = code
                service.step()
                if code == 4:
                    self.assertEqual(service.history()[-1]["outcome"], "gate-failed")
                    self.assertEqual(service.state["linked"]["origin_cycle"], item["cycle"])
                else:
                    self.assertEqual(item["phase"], "kept")
                    self.assertFalse(service.state.get("linked"))
                self.assertEqual(self.checked.signatures, [])

    def test_a_failed_live_recheck_queues_one_linked_run_of_the_same_plan(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        first = service.state["submission"]
        plan = first["plan"]
        # The fresh comparison on the live parent misses the margin.
        self.weak = True
        self.checked.height += 1
        self.until(lambda: len(service.history()) >= 1)
        self.weak = False
        row = service.history()[-1]
        self.assertEqual((row["outcome"], row["next"]), ("gate-failed", "Retry training once on the current parent."), row["why"])
        self.until(lambda: (service.state["training"] or {}).get("phase") == "training")
        training = service.state["training"]
        self.assertEqual(training["linked"]["origin_cycle"], first["cycle"])
        self.assertIsNone(training["request"])
        self.assertEqual((training["plan"]["method"], training["plan"]["seed"], training["plan"]["data"]),
                         (plan["method"], plan["seed"], plan["data"]))
        self.assertNotIn("linked", service.state)
        self.assertEqual(len(self.journal_events(service, "linked-queued")), 1)
        # A further failure of the linked result returns to normal planning.
        self.until(lambda: service.state["submission"] is not None)
        second = service.state["submission"]
        self.weak = True
        self.checked.height += 1
        self.until(lambda: len(service.history()) >= 2)
        self.weak = False
        self.assertNotIn("linked", service.state)
        self.assertEqual(len(self.journal_events(service, "linked-queued")), 1)
        self.assertEqual(service.history()[-1]["next"], daemon.NEXT_STEPS["gate-failed"])

    def test_a_linked_retrain_of_the_same_payload_stages_its_own_origin(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        first = service.state["submission"]
        self.weak = True
        self.checked.height += 1
        self.until(lambda: len(service.history()) >= 1)
        self.weak = False
        self.until(lambda: service.state["submission"] is not None)
        second = service.state["submission"]
        # The unchanged parent reproduces the payload; the review is the linked attempt's own.
        self.assertEqual(second["payload"], first["payload"])
        self.assertEqual(second["stage"], first["stage"])
        self.assertFalse(node.same_point(second["point"], first["point"]))
        review = store.read_json(os.path.join(second["stage"], "review.json"))
        self.assertEqual(review["origin"], {"height": int(second["point"]["height"]),
                                            "block_id": list(bytes.fromhex(second["point"]["block_id"]))})
        self.assertEqual([row["outcome"] for row in service.history()], ["gate-failed"])
        training = os.path.join(self.config["data"], "training")
        self.assertFalse([name for name in os.listdir(training) if name.startswith(".teacher-")])
        # Without the fresh-attempt allowance, a differing review is never replaced.
        with open(os.path.join(second["stage"], "edit-payload.nbe"), "rb") as handle:
            payload = handle.read()
        grant = service.teacher_grant()
        with self.assertRaisesRegex(ValueError, "different inputs"):
            filing.stage(self.config["data"], dict(second, point=first["point"]), payload, grant,
                         service.evidence, settings=service.review_settings(grant))
        self.assertEqual(store.read_json(os.path.join(second["stage"], "review.json")), review)

    def test_a_damaged_gate_record_keeps_the_result_for_a_fresh_check(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "prepare")
        path = os.path.join(service.state["submission"]["dir"], "gate.json")
        store.write_json(path, {"damaged": True})
        service.step()
        submission = service.state["submission"]
        self.assertEqual((submission["phase"], submission["kept"]), ("prepare", 1))
        self.assertEqual((self.checked.signatures, service.history()), ([], []))
        self.now = submission["kept_until"] + 1
        self.until(lambda: (service.state["submission"] or {}).get("phase") == "registered")
        self.assertEqual(len(self.checked.signatures), 1)

    def test_failed_or_missing_safety_evidence_never_records_a_gate_pass(self):
        service = self.start()
        self.produce(service)
        self.checked.safety = {"permanent_pass": False, "guards_pass": False}
        self.until(lambda: bool(service.history()))
        self.assertEqual(service.history()[-1]["outcome"], "refused")
        self.assertIn("permanent test or guard", service.history()[-1]["why"])
        self.assertEqual(glob.glob(os.path.join(service.work, "attempts", "*", "gate.json")), [])
        self.assertEqual(self.checked.signatures, [])
        self.assertIsNone(service.state["submission"])
        complete = {"child": "c" * 64, "open_since": None, "tests": 3, "covered": 3, "outstanding": 0,
                    "permanent_pass": True, "guards_pass": True}
        self.assertEqual(daemon.Daemon.checked_safety({"safety": complete}), complete)
        missing = dict(complete)
        del missing["guards_pass"]
        for safety in (missing, dict(complete, covered=4), dict(complete, child="x"),
                       dict(complete, guards_pass=None), dict(complete, permanent_pass=False), None):
            with self.assertRaises(daemon.ConfigError):
                daemon.Daemon.checked_safety({"valid": True, "safety": safety})

    def test_policy_withdrawal_after_gate_refuses_a_new_filing(self):
        service = self.start()
        self.produce(service)
        self.until(lambda: service.state["submission"] is not None)
        os.unlink(sources.policy_path(self.contributor))
        service.step()
        self.assertIsNone(service.state["submission"])
        self.assertFalse(self.checked.signatures)
        self.assertIn("benchmark is no longer verified", service.history()[-1]["why"])


class PayloadLimitTest(unittest.TestCase):
    def test_candidate_reads_follow_the_checked_live_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            os.makedirs(os.path.join(directory, "out"))
            service = types.SimpleNamespace(memory_cap=lambda: 2)
            point = {"network": 1, "fork": 0, "height": "100", "block_id": "ab" * 32}
            item = {"dir": directory, "point": point, "capacity_grant": {"work": "23" * 32}}
            payload = os.path.join(directory, "out", "edit-payload.nbe")
            store.write_atomic(payload, b"\x02" * (17 << 20))
            limits = dict.fromkeys(LIMIT_FIELDS, "1") | {"payload_bytes": 4 << 30,
                                                         "block_payload_bytes": str(32 << 20)}
            prices = dict.fromkeys(PRICE_FIELDS, "0") | {
                "zero_bond": False, "producer_direct": True, "memory_remaining": str(1 << 30),
                "header_bytes": "591", "body_bytes": "75000", "block_limit": str((4 << 30) + 75591)}

            def bind(limits=limits, prices=prices, one=None, **changed):
                # The attempt's one capacity document, as saved by the read.
                document = {"version": 1, "phase": "next", "point": point, "rules": RULES, "release": "00" * 82,
                            "scales": {}, "limits": limits, "prices": prices, "one_unit_limits": one} | changed
                store.write_json(os.path.join(directory, "capacity.json"), document)
                item["capacity_digest"] = node.capacity_digest(document)
                return document

            def read():
                return daemon.Daemon.candidate_payload(
                    types.SimpleNamespace(payload_limit=lambda item: daemon.Daemon.payload_limit(service, item)), item)

            bind()
            self.assertEqual(daemon.Daemon.payload_limit(service, item), 32 << 20)
            self.assertEqual(read()[0]["bytes"], 17 << 20)
            # The document's remaining memory holds the candidate and its copy.
            bind(prices=dict(prices, memory_remaining=str(30 << 20)))
            with self.assertRaises(daemon.ConfigError):
                read()
            # The operator's memory cap still binds below the document's.
            service.memory_cap = lambda: 0.03
            bind()
            with self.assertRaises(daemon.ConfigError):
                read()
            service.memory_cap = lambda: 2
            one = dict(limits, payload_bytes=16 << 20, block_payload_bytes=16 << 20)
            bind(prices=dict(prices, zero_bond=True), one=one)
            self.assertEqual(daemon.Daemon.payload_limit(service, item), 16 << 20)
            # The block allowance beside the priced header and body binds too.
            bind(prices=dict(prices, block_limit=str((20 << 20) + 75591)))
            self.assertEqual(daemon.Daemon.payload_limit(service, item), 20 << 20)
            bind(prices=dict(prices, block_limit="75000"))
            with self.assertRaises(daemon.ConfigError):
                read()
            for case in ({"limits": dict(limits, payload_bytes=0)}, {"prices": dict(prices, zero_bond="no")},
                         {"prices": {key: value for key, value in prices.items() if key != "memory_remaining"}},
                         {"prices": dict(prices, zero_bond=True)}, {"point": dict(point, block_id="cd" * 32)}):
                with self.subTest(case=sorted(case)):
                    bind(**case)
                    with self.assertRaises(daemon.ConfigError):
                        read()
            # A document changed after its read, or none at all, is no limit.
            document = bind()
            store.write_json(os.path.join(directory, "capacity.json"), dict(document, rules="0f" * 32))
            with self.assertRaises(daemon.ConfigError):
                read()
            os.unlink(os.path.join(directory, "capacity.json"))
            with self.assertRaises(daemon.ConfigError):
                read()
            # The trainer's inspection echo is no second source of limits.
            store.write_json(os.path.join(directory, "inspection.json"), {
                "ok": True, "binding": {"limits": {"payload_bytes": 4 << 30, "block_payload_bytes": 4 << 30}}})
            with self.assertRaises(daemon.ConfigError):
                read()


class ComparisonTest(unittest.TestCase):
    def write(self, directory, evaluate, local, recipe=None):
        os.makedirs(os.path.join(directory, "out"), exist_ok=True)
        store.write_json(os.path.join(directory, "evaluate.out"), evaluate)
        store.write_json(os.path.join(directory, "out", "local-eval.json"), local)
        if recipe is not None:
            store.write_json(os.path.join(directory, "out", "recipe.json"), recipe)

    def test_the_gate_takes_integer_tick_sums_and_never_converts_a_float_loss(self):
        with tempfile.TemporaryDirectory() as directory:
            item = {"dir": directory}
            pairs = [[40000000000, 36000000000], [41000000000, 35000000000]]
            local = {"validation_targets": 8, "loss_before": 2.5, "loss_after": 2.25}
            self.write(directory, {"heldout": {"loss_sums": pairs},
                                   "validation": {"targets": 8, "loss_before_ticks": 900, "loss_after_ticks": 800}},
                       local)
            reply, validation = daemon.Daemon.comparison(None, item)
            self.assertEqual(reply["heldout"]["parent_window_ticks"], [40000000000, 41000000000])
            self.assertEqual(reply["heldout"]["child_window_ticks"], [36000000000, 35000000000])
            self.assertEqual((validation["loss_before_ticks"], validation["loss_after_ticks"]), (900, 800))
            self.write(directory, {"heldout": {"loss_sums": pairs},
                                   "validation": {"targets": 9, "loss_before_ticks": 900, "loss_after_ticks": 800}},
                       local)
            with self.assertRaisesRegex(daemon.ConfigError, "different validation targets"):
                daemon.Daemon.comparison(None, item)
            self.write(directory, {"heldout": {"loss_sums": pairs}}, local)
            with self.assertRaisesRegex(daemon.ConfigError, "no integer validation tick sums"):
                daemon.Daemon.comparison(None, item)
            self.write(directory, {"heldout": {"loss_sums": pairs}}, local,
                       {"analytic": {"validation_before_ticks": 700, "validation_after_ticks": 600}})
            self.assertEqual(daemon.Daemon.comparison(None, item)[1]["loss_after_ticks"], 600)
            self.write(directory, {"heldout": {"loss_before": 2.0}}, local)
            with self.assertRaisesRegex(daemon.ConfigError, "per-window"):
                daemon.Daemon.comparison(None, item)

    def test_malformed_window_pairs_are_invalid_evidence_not_a_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            item = {"dir": directory}
            local = {"validation_targets": 8}
            for pairs in ([[]], [[1]], [[1, 2, 3]], [[1, -2]], [[1, "x"]], [None], [], [[True, 1]]):
                self.write(directory, {"heldout": {"loss_sums": pairs},
                                       "validation": {"targets": 8, "loss_before_ticks": 9, "loss_after_ticks": 8}},
                           local)
                with self.assertRaisesRegex(daemon.ConfigError, "malformed per-window", msg=repr(pairs)):
                    daemon.Daemon.comparison(None, item)


if __name__ == "__main__":
    unittest.main()
