"""Steering envelopes, the mirror and the one dataset search (loopback only)."""

import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import chat, distill, plan as plans, sources, steer, store  # noqa: E402

MODEL_A = "example-model-a"
MODEL_B = "example-model-b"

SOURCES = {"wiki-en": {"name": "Wikipedia (en)", "license": "cc-by-sa-4.0"},
           "code-a": {"name": "Code", "license": "mit"}}
REQUEST = {
    "version": 1, "id": "c000003-0123456789ab", "cycle": 3, "deadline": 10 ** 15, "steering": "auto",
    "inspection": {"profile": "tiny", "regions": ["layers.0.mlp", "layers.1.mlp"]},
    "history": [{"method": "gradient", "outcome": "gate-failed", "why": "held-out loss fell 0.0001"}],
    "budget": {"caps": {"seconds": 3600, "steps": 1000, "memory_gb": 30}, "memory_cap_gb": 24},
    "methods": list(plans.METHODS), "hyper_bounds": None, "regions": ["layers.0.mlp", "layers.1.mlp"],
    "sources": SOURCES, "search_results": [],
}
GOOD = {"plan": {"method": "gradient", "regions": ["layers.1.mlp"], "data": [{"source": "wiki-en", "weight": 1}],
                 "budget": {"seconds": 1800, "steps": 500, "memory_gb": 20},
                 "hyper": {"lr": 1e-5, "export": "low_rank", "rank": 8}, "seed": 11,
                 "rationale": "Broad text on the later MLP; the last attempt overfit."},
        "search": {"query": "multilingual encyclopedia text"}, "propose": []}


class FakeClient:
    """Answers from a queue. The node's selection is STEERING with its
    PLANNERS (an AccessError: the node refuses the list). An answer that is
    a function is called with the client first, to change the selection
    while the model answers."""

    def __init__(self, answers, steering="auto", planners=(MODEL_A, MODEL_B), refusal=None):
        self.answers = list(answers)
        self.calls = []
        self.steering = steering
        self.planners = planners
        self.refusal = refusal

    def select(self, steering, planners=None):
        self.steering = steering
        self.planners = (() if steering == "off" else (steering,) if steering != "auto" else (MODEL_A, MODEL_B)) \
            if planners is None else planners

    def selection(self):
        if self.refusal is not None:
            raise self.refusal
        return chat.Selection({"configured": True, "steering": self.steering,
                               "planners": [] if self.steering == "off" else list(self.planners), "teachers": []})

    def complete(self, role, model, run, step, messages, max_tokens=None, **options):
        self.calls.append((role, model, messages, {"max_tokens": max_tokens, **options}, run, step))
        answer = self.answers.pop(0)
        if callable(answer) and not isinstance(answer, Exception):
            answer = answer(self)
        if isinstance(answer, Exception):
            raise answer
        return {"content": answer, "model": model, "request_id": "r-%d" % len(self.calls)}


class NodeRuns(FakeClient):
    """A FakeClient that keeps the node's runs: a job's step must be the
    number of its run's completed steps, or the node refuses it."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.runs = {}

    def complete(self, role, model, run, step, messages, max_tokens=None, **options):
        if self.runs.get(run, 0) != step:
            self.calls.append((role, model, messages, {"max_tokens": max_tokens, **options}, run, step))
            raise chat.AccessError("unverified: The job names no model with the needed role in models.json, "
                                   "or breaks a job rule.")
        reply = super().complete(role, model, run, step, messages, max_tokens=max_tokens, **options)
        self.runs[run] = step + 1
        return reply


class SteeringTest(unittest.TestCase):
    def test_extract_json_from_fenced_text(self):
        self.assertEqual(steer.extract_json('```json\n{"a": {"b": "}"}}\n```'), {"a": {"b": "}"}})
        self.assertEqual(steer.extract_json('Here: {"x": 1} done'), {"x": 1})
        with self.assertRaises(ValueError):
            steer.extract_json("no object")

    def test_answer_records_model_request_ids_and_the_choice(self):
        client = FakeClient([json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["request"], REQUEST["id"])
        self.assertEqual(reply["plan"]["assist"], [{"model": MODEL_A, "request_ids": ["r-1"]}])
        self.assertEqual(reply["steering"], {"model": MODEL_A, "request_ids": ["r-1"], "choice": "auto"})
        self.assertEqual(set(reply), {"request", "plan", "search", "propose", "steering"})
        self.assertEqual(reply["search"], {"query": "multilingual encyclopedia text"})
        self.assertEqual(reply["plan"]["budget"]["memory_gb"], 20)
        role, model, messages, kwargs, run, step = client.calls[0]
        self.assertEqual((role, model, step), ("contributor", MODEL_A, 0))
        self.assertEqual(run, chat.run_id("steer", REQUEST["id"], MODEL_A))
        self.assertEqual(kwargs, {"max_tokens": None})
        self.assertIn("held-out", messages[0]["content"])

    def test_a_refusing_model_falls_through_the_preference_order(self):
        client = FakeClient([chat.AccessError("limit-exceeded: busy"), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual([call[1] for call in client.calls], [MODEL_A, MODEL_B])
        self.assertEqual(reply["steering"]["model"], MODEL_B)
        self.assertEqual(client.calls[1][4], chat.run_id("steer", REQUEST["id"], MODEL_B))

    def test_invalid_answer_gets_one_repair_turn_in_the_same_run(self):
        bad = json.loads(json.dumps(GOOD))
        bad["plan"]["data"] = [{"source": "unapproved", "weight": 1}]
        client = FakeClient([json.dumps(bad), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["steering"]["request_ids"], ["r-1", "r-2"])
        self.assertIn("refused", client.calls[1][2][-1]["content"])
        self.assertEqual([(call[4], call[5]) for call in client.calls],
                         [(chat.run_id("steer", REQUEST["id"], MODEL_A), 0),
                          (chat.run_id("steer", REQUEST["id"], MODEL_A), 1)])

    def test_answers_with_extra_fields_or_code_are_refused(self):
        bad = dict(GOOD, run="echo extra field")
        client = FakeClient([json.dumps(bad), json.dumps(bad)] + [chat.AccessError("x")] * 3)
        self.assertIsNone(steer.Steering(client).answer(REQUEST))

    def test_the_node_choice_picks_the_models_whatever_the_request_says(self):
        client = FakeClient([json.dumps(GOOD)], steering=MODEL_B, planners=(MODEL_B,))
        reply = steer.Steering(client).answer(dict(REQUEST, steering=MODEL_A))
        self.assertEqual([call[1] for call in client.calls], [MODEL_B])
        self.assertEqual(reply["steering"], {"model": MODEL_B, "request_ids": ["r-1"], "choice": MODEL_B})
        # The node resolves a removed pin to "auto", so the first contributor model plans.
        client = FakeClient([json.dumps(GOOD)], steering="auto", planners=(MODEL_B,))
        reply = steer.Steering(client).answer(dict(REQUEST, steering="example-model-gone"))
        self.assertEqual(reply["steering"]["model"], MODEL_B)
        for steering, planners in (("off", ()), ("auto", ())):
            client = FakeClient([json.dumps(GOOD)], steering=steering, planners=planners)
            self.assertIsNone(steer.Steering(client).answer(REQUEST))
            self.assertEqual(client.calls, [])

    def test_a_refused_model_list_asks_nobody(self):
        client = FakeClient([json.dumps(GOOD)], refusal=chat.AccessError("invalid-argument: models.json"))
        log = []

        class Log:
            def write(self, event, **fields):
                log.append((event, fields))
        self.assertIsNone(steer.Steering(client, log=Log()).answer(REQUEST))
        self.assertEqual(client.calls, [])
        self.assertEqual(log[0][0], "steer-refused")

    def test_a_switch_during_a_reply_takes_effect_before_the_next_request(self):
        def to_b(client):
            client.select(MODEL_B)
            return json.dumps(GOOD)
        client = FakeClient([to_b, json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        # A's reply came after the switch: it is dropped and B is asked.
        self.assertEqual([call[1] for call in client.calls], [MODEL_A, MODEL_B])
        self.assertEqual(reply["steering"], {"model": MODEL_B, "request_ids": ["r-2"], "choice": MODEL_B})

        def to_off(client):
            client.select("off")
            return json.dumps(GOOD)
        client = FakeClient([to_off, json.dumps(GOOD)])
        self.assertIsNone(steer.Steering(client).answer(REQUEST))
        self.assertEqual(len(client.calls), 1)

        bad = json.loads(json.dumps(GOOD))
        bad["plan"]["data"] = [{"source": "unapproved", "weight": 1}]

        def off_after(client):
            client.answers.insert(0, json.dumps(GOOD))
            return json.dumps(bad)
        client = FakeClient([off_after])
        steering = steer.Steering(client)
        original = steering.allowed

        def allowed(model):
            # The switch lands between the refused answer and the repair turn.
            if len(client.calls) == 1 and not getattr(allowed, "seen", False):
                allowed.seen = True
                return original(model)
            client.select("off")
            return original(model)
        steering.allowed = allowed
        self.assertIsNone(steering.answer(REQUEST))
        self.assertEqual(len(client.calls), 1)

    def test_max_tokens_is_passed_only_when_set(self):
        client = FakeClient([json.dumps(GOOD)])
        steer.Steering(client, max_tokens=512).answer(REQUEST)
        self.assertEqual(client.calls[0][3], {"max_tokens": 512})

    def test_the_next_model_starts_from_the_original_prompt(self):
        bad = json.loads(json.dumps(GOOD))
        bad["plan"]["data"] = [{"source": "unapproved", "weight": 1}]
        client = FakeClient([json.dumps(bad), json.dumps(bad), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["steering"], {"model": MODEL_B, "request_ids": ["r-3"], "choice": "auto"})
        self.assertEqual(len(client.calls[2][2]), 2)
        self.assertEqual(reply["plan"]["assist"], [{"model": MODEL_B, "request_ids": ["r-3"]}])

    def test_a_reply_without_a_recordable_request_id_is_not_used(self):
        client = FakeClient([chat.Invalid("the reply's request ID cannot be recorded"), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["steering"]["model"], MODEL_B)
        self.assertEqual(reply["plan"]["assist"], [{"model": MODEL_B, "request_ids": ["r-2"]}])

    def test_a_source_object_takes_the_repair_turn(self):
        bad = json.loads(json.dumps(GOOD))
        bad["plan"]["data"] = [{"source": {"id": "wiki-en"}, "weight": 1}]
        client = FakeClient([json.dumps(bad), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["steering"]["request_ids"], ["r-1", "r-2"])

    def test_a_stop_ends_the_answer(self):
        client = FakeClient([chat.Stopped("stop"), json.dumps(GOOD)])
        self.assertIsNone(steer.Steering(client).answer(REQUEST))
        self.assertEqual(len(client.calls), 1)

    def test_the_prompt_bans_no_material_by_model_family(self):
        for word in ("Claude", "GPT", "Gemini", "Llama", "Mistral"):
            self.assertNotIn(word, steer.SYSTEM)
        self.assertIn("External search and proposals are disabled", steer.prompt(REQUEST))
        self.assertIn("embed_tokens.weight, norm.weight and lm_head.weight", steer.SYSTEM)


class DeploymentTest(unittest.TestCase):
    """A machine's allowed methods, its steering instructions and options."""

    WEIGHT_SPACE = {"plan": {"method": "weight-space", "regions": ["lm_head.weight"],
                             "data": [{"source": "code-a", "weight": 1}], "hyper": {"rank": 4, "ridge": 0.1},
                             "seed": 2, "rationale": "A narrow analytic edit."}, "search": None, "propose": []}

    def test_a_plan_outside_the_request_methods_takes_the_repair_turn(self):
        request = dict(REQUEST, methods=["weight-space"], regions=[*REQUEST["regions"], "lm_head.weight"])
        client = FakeClient([json.dumps(GOOD), json.dumps(self.WEIGHT_SPACE)])
        reply = steer.Steering(client).answer(request)
        self.assertEqual(reply["plan"]["method"], "weight-space")
        repair = client.calls[1][2][-1]["content"]
        self.assertIn("method gradient is not allowed", repair)
        with self.assertRaises(plans.PlanError):
            steer.check_envelope(GOOD, request)
        # A request without a usable list leaves every method open.
        steer.check_envelope(GOOD, dict(REQUEST, methods=["gradient", "nonsense"]))

    def test_the_mix_reaches_the_model_with_the_request(self):
        mix = {"window": 6, "attempts": 3, "due": ["gradient", "grow"],
               "groups": [{"methods": ["weight-space"], "min_share": 0.4, "used": 3},
                          {"methods": ["gradient", "grow"], "min_share": 0.4, "used": 0}]}
        text = steer.prompt(dict(REQUEST, method_mix=mix, methods=["gradient", "grow"]))
        view = json.loads(text.split("Request:\n", 1)[1])
        self.assertEqual((view["method_mix"], view["methods"]), (mix, ["gradient", "grow"]))
        self.assertIn('"methods"', steer.SYSTEM)
        self.assertNotIn(steer.METHOD_GUIDANCE["weight-space"], text)

    def test_growth_refusal_explains_the_missing_evidence(self):
        reason = "grow requires 3 finished gradient attempts at the current model size"
        request = dict(REQUEST, methods=["gradient"], grow_blocked=reason)
        grow = dict(GOOD, plan=dict(GOOD["plan"], method="grow", hyper={"structure": [{"op": "add_layer"}]}))
        with self.assertRaisesRegex(plans.PlanError, reason):
            steer.check_envelope(grow, request)
        self.assertIn(reason, steer.prompt(request))

    def test_instructions_and_the_reasoning_effort_reach_every_request(self):
        client = FakeClient([json.dumps(GOOD)])
        steering = steer.Steering(client, max_tokens=900, instructions="Prefer small edits.",
                                  reasoning_effort="low")
        steering.answer(REQUEST)
        system = client.calls[0][2][0]["content"]
        self.assertTrue(system.startswith(steer.SYSTEM))
        self.assertTrue(system.endswith("\nPrefer small edits."))
        self.assertEqual(client.calls[0][3], {"max_tokens": 900, "reasoning_effort": "low"})
        self.assertEqual(steer.system_prompt(None), steer.SYSTEM)

    def test_instruction_files_are_bounded_utf8_text(self):
        root = tempfile.mkdtemp(prefix="steer-instructions-")
        self.addCleanup(shutil.rmtree, root, True)
        path = os.path.join(root, "steering.txt")
        for content, ok in ((b"  Use weight-space.\n", True), (b"\n \n", False), (b"\xff", False),
                            (b"x" * (steer.MAX_INSTRUCTIONS + 1), False), (b"x" * steer.MAX_INSTRUCTIONS, True)):
            with open(path, "wb") as handle:
                handle.write(content)
            if ok:
                self.assertEqual(steer.read_instructions(path), content.decode().strip())
            else:
                with self.assertRaises(ValueError):
                    steer.read_instructions(path)

    def test_busy_is_set_only_by_a_capacity_refusal(self):
        busy = chat.AccessError("unverified: Development capacity is unavailable.")
        steering = steer.Steering(FakeClient([busy, chat.AccessError("unverified: no result")]))
        self.assertIsNone(steering.answer(REQUEST))
        self.assertTrue(steering.busy)
        steering = steer.Steering(FakeClient([chat.AccessError("unverified: no result")] * 2))
        self.assertIsNone(steering.answer(REQUEST))
        self.assertFalse(steering.busy)


class MirrorTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="mirror-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.machine = os.path.join(self.root, "machine")
        os.makedirs(os.path.join(self.machine, "contributor"))
        os.makedirs(os.path.join(self.machine, "contributor-loop", "steer", "outbox"))
        os.makedirs(os.path.join(self.machine, "contributor-loop", "steer", "inbox"))
        self.mac = os.path.join(self.root, "mac", "contributor")
        self.exchange = os.path.join(self.root, "exchange")
        self.client = FakeClient([json.dumps(GOOD)])
        self.mirror = steer.Mirror(steer.LocalTransport(self.machine), self.mac, self.exchange,
                                   resolve=steer.Steering(self.client).choice)

    def machine_path(self, *parts):
        return os.path.join(self.machine, *parts)

    def test_outgoing_registry_carries_decisions_without_private_fetch_pins(self):
        remote = self.machine_path("contributor")
        entry = {"id": "public", "origin": "starter", "revision": "r1", "license": "MIT"}
        sources.save(remote, [entry])
        pin = {"version": 2, "files": [{"path": "private.txt", "bytes": 1, "sha256": "a" * 64,
                                       "codec": "none-v1", "format": "text-v1"}]}
        sources.save(self.mac, [entry, dict(entry, id="pinned", fetch_pin=pin)])
        sources.decide(self.mac, "public", "approved")
        self.assertTrue(self.mirror.sync()["sources-pushed"])
        outgoing = store.read_json(sources.incoming_path(remote))["sources"]
        self.assertEqual([(row["id"], row["status"]) for row in outgoing], [("public", "approved")])
        self.assertEqual(sources.load(self.mac)[1]["fetch_pin"], pin)

    def test_status_history_sources_control_and_plans_cross(self):
        store.write_json(self.machine_path("contributor", "status.json"), {"version": 1, "state": "training"})
        with open(self.machine_path("contributor", "history.jsonl"), "w") as handle:
            handle.write('{"method": "grow"}\n')
        sources.add_pending(self.machine_path("contributor"), [
            {"id": "wiki-en", "name": "W", "url": "u", "revision": "r", "license": "cc-by-sa-4.0",
             "license_evidence_url": "e", "size_bytes": 1, "origin": "starter", "provenance_note": ""}])
        store.write_json(os.path.join(self.mac, "control.json"),
                         {"run": True, "max_memory_gb": 20, "steering": MODEL_B})
        self.client.select(MODEL_B)
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         REQUEST)
        report = self.mirror.sync()
        status = store.read_json(os.path.join(self.mac, "status.json"))
        self.assertEqual(status, {"version": 1, "state": "training"})
        with open(os.path.join(self.mac, "history.jsonl")) as handle:
            self.assertEqual(handle.read(), '{"method": "grow"}\n')
        self.assertEqual(sources.load(self.mac)[0]["status"], "pending")
        self.assertEqual(store.read_json(self.machine_path("contributor", "control.json"))["steering"], MODEL_B)
        self.assertEqual(report["requests"], ["request-%s.json" % REQUEST["id"]])
        # The human approves on the Mac; the next sync carries it to the machine,
        # where the daemon merges it under its lock.
        sources.decide(self.mac, "wiki-en", "approved")
        self.mirror.sync()
        self.assertTrue(sources.take_incoming(self.machine_path("contributor")))
        machine = sources.load(self.machine_path("contributor"))
        self.assertEqual((machine[0]["status"], machine[0]["decided_by"]), ("approved", "human"))
        # A pending entry the loop adds later does not undo the decision.
        sources.add_pending(self.machine_path("contributor"), [
            {"id": "code-a", "name": "C", "url": "u", "revision": "r", "license": "mit",
             "license_evidence_url": "e", "size_bytes": 1, "origin": "proposed-by-agent", "provenance_note": ""}])
        self.mirror.sync()
        mac = {e["id"]: e["status"] for e in sources.load(self.mac)}
        self.assertEqual(mac, {"wiki-en": "approved", "code-a": "pending"})

    def test_serve_once_answers_and_sends_the_plan(self):
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         REQUEST)
        answered = steer.serve_once(steer.Steering(self.client), self.mirror)
        self.assertEqual(answered, [REQUEST["id"]])
        sent = store.read_json(self.machine_path("contributor-loop", "steer", "inbox", "plan-%s.json" % REQUEST["id"]))
        self.assertEqual(sent["plan"]["method"], "gradient")
        # The same request is not answered twice.
        self.assertEqual(steer.serve_once(steer.Steering(self.client), self.mirror), [])

    def test_the_node_steering_choice_reaches_the_request(self):
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         REQUEST)
        store.write_json(os.path.join(self.mac, "control.json"), {"run": True, "steering": MODEL_B})
        self.client.select(MODEL_B)
        self.assertEqual(steer.serve_once(steer.Steering(self.client), self.mirror), [REQUEST["id"]])
        self.assertEqual([call[1] for call in self.client.calls], [MODEL_B])

    def test_the_machine_gets_the_choice_the_node_has_in_force(self):
        # The person pinned a model that models.json no longer lists with the
        # contributor role: the dashboard and the node show "auto", so does the machine.
        store.write_json(os.path.join(self.mac, "control.json"),
                         {"run": True, "max_memory_gb": 20, "steering": "example-model-gone"})
        self.client.select("auto")
        self.mirror.sync()
        self.assertEqual(store.read_json(self.machine_path("contributor", "control.json")),
                         {"run": True, "max_memory_gb": 20, "steering": "auto"})
        self.assertEqual(store.read_json(os.path.join(self.mac, "control.json"))["steering"], "example-model-gone")
        # When the node cannot say, the person's file goes as it is.
        self.client.refusal = chat.AccessError("unavailable")
        self.mirror.sync()
        self.assertEqual(store.read_json(self.machine_path("contributor", "control.json"))["steering"],
                         "example-model-gone")

    def test_one_host_keeps_the_person_s_control_file(self):
        data = os.path.join(self.root, "one-host")
        contributor = os.path.join(data, "contributor")
        os.makedirs(os.path.join(data, "contributor-loop", "steer", "outbox"))
        os.makedirs(contributor)
        store.write_json(os.path.join(contributor, "control.json"), {"run": True, "steering": "example-model-gone"})
        self.client.select("auto")
        mirror = steer.Mirror(steer.LocalTransport(data), contributor, os.path.join(self.root, "x"),
                              resolve=steer.Steering(self.client).choice)
        mirror.sync()
        self.assertEqual(store.read_json(os.path.join(contributor, "control.json"))["steering"],
                         "example-model-gone")

    def test_expired_requests_are_skipped(self):
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         dict(REQUEST, deadline=1))
        self.assertEqual(steer.serve_once(steer.Steering(FakeClient([])), self.mirror), [])

    def test_steering_switched_off_or_a_stopped_run_retires_the_request(self):
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         REQUEST)
        store.write_json(os.path.join(self.mac, "control.json"), {"run": True, "steering": "off"})
        self.client.select("off")
        self.assertEqual(steer.serve_once(steer.Steering(self.client), self.mirror), [])
        self.assertEqual(self.client.calls, [])
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         dict(REQUEST, id="c000004-0123456789ab"))
        store.write_json(os.path.join(self.mac, "control.json"), {"run": False, "steering": "auto"})
        self.client.select("auto")
        self.assertEqual(steer.serve_once(steer.Steering(self.client), self.mirror), [])
        self.assertEqual(self.client.calls, [])

    def test_a_request_refused_for_capacity_is_asked_again_at_the_next_poll(self):
        now = [1000.0]
        outbox = self.machine_path("contributor-loop", "steer", "outbox")
        store.write_json(os.path.join(outbox, "request-%s.json" % REQUEST["id"]), dict(REQUEST, deadline=1200 * 1000))
        busy = chat.AccessError("limit-exceeded: no place is free")
        client = FakeClient([busy, busy, json.dumps(GOOD)])
        steering = steer.Steering(client)
        self.assertEqual(steer.serve_once(steering, self.mirror, clock=lambda: now[0]), [])
        local = os.path.join(self.exchange, "outbox", "request-%s.json" % REQUEST["id"])
        self.assertTrue(os.path.exists(local))
        now[0] = 1100.0
        self.assertEqual(steer.serve_once(steering, self.mirror, clock=lambda: now[0]), [REQUEST["id"]])
        # Each model was asked at step 0 of its run both times: nothing was recorded for the refusal.
        self.assertEqual([(call[1], call[5]) for call in client.calls], [(MODEL_A, 0), (MODEL_B, 0), (MODEL_A, 0)])
        self.assertTrue(os.path.exists(self.machine_path("contributor-loop", "steer", "inbox",
                                                         "plan-%s.json" % REQUEST["id"])))

    def test_the_teacher_waits_while_a_request_is_being_answered(self):
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         REQUEST)
        outbox = os.path.join(self.exchange, "outbox")

        class Waits(Exception):
            pass

        def sleep(seconds):
            raise Waits()

        class Idle:
            def stopped(self):
                return False
        session = distill.Session(Idle(), MODEL_A, "shard", {"yield_to": outbox, "request_seconds": 1},
                                  sleep=sleep, clock=lambda: 1000.0)
        seen = []

        class Answering:
            busy = False

            def answer(self, request):
                # The steering request left the outbox and waits for its model.
                try:
                    session.yield_to_steering()
                    seen.append("teacher dispatched")
                except Waits:
                    seen.append("teacher waited")
                return None
        steer.serve_once(Answering(), self.mirror, clock=lambda: 1000.0)
        self.assertEqual(seen, ["teacher waited"])
        # Once the request is done, the teacher goes on at once.
        session.yield_to_steering()

    def test_a_busy_repair_resumes_at_its_own_step_at_the_next_poll(self):
        request = dict(REQUEST, methods=["gradient"], deadline=1200 * 1000)
        wrong = json.loads(json.dumps(GOOD))
        wrong["plan"]["method"] = "weight-space"
        busy = chat.AccessError("limit-exceeded: no place is free")
        for persisted in (False, True):
            self.setUp()
            outbox = self.machine_path("contributor-loop", "steer", "outbox")
            store.write_json(os.path.join(outbox, "request-%s.json" % REQUEST["id"]), request)
            client = NodeRuns([json.dumps(wrong), busy, json.dumps(GOOD)], planners=(MODEL_A,))
            progress = os.path.join(self.root, "progress")
            steering = steer.Steering(client, **({"progress_dir": progress} if persisted else {}))
            now = [1000.0]
            self.assertEqual(steer.serve_once(steering, self.mirror, clock=lambda: now[0]), [])
            self.assertTrue(os.path.exists(os.path.join(self.exchange, "outbox", "request-%s.json" % REQUEST["id"])))
            now[0] = 1100.0
            if persisted:
                # A restarted agent resumes from its saved progress.
                steering = steer.Steering(client, progress_dir=progress)
            self.assertEqual(steer.serve_once(steering, self.mirror, clock=lambda: now[0]), [REQUEST["id"]])
            # The repair turn is asked again at step 1, with the first reply kept.
            self.assertEqual([(call[1], call[5]) for call in client.calls], [(MODEL_A, 0), (MODEL_A, 1), (MODEL_A, 1)])
            self.assertEqual(client.calls[1][2], client.calls[2][2])
            self.assertIn("refused", client.calls[2][2][-1]["content"])
            sent = store.read_json(self.machine_path("contributor-loop", "steer", "inbox",
                                                     "plan-%s.json" % REQUEST["id"]))
            self.assertEqual(sent["steering"]["request_ids"], ["r-1", "r-3"])
            if persisted:
                self.assertEqual(os.listdir(progress), [])

    def test_a_busy_request_close_to_its_deadline_is_retired(self):
        now = [1000.0]
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         dict(REQUEST, deadline=1020 * 1000))
        busy = chat.AccessError("limit-exceeded: no place is free")
        steering = steer.Steering(FakeClient([busy, busy]))
        self.assertEqual(steer.serve_once(steering, self.mirror, clock=lambda: now[0]), [])
        self.assertFalse(os.path.exists(os.path.join(self.exchange, "outbox", "request-%s.json" % REQUEST["id"])))
        self.assertTrue(os.path.exists(os.path.join(self.exchange, "sent", "request-%s.json" % REQUEST["id"])))

    def test_a_reply_finished_after_the_deadline_is_dropped(self):
        now = [1000.0]
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         dict(REQUEST, deadline=1500 * 1000))

        class Slow(FakeClient):
            def complete(self, *args, **kwargs):
                now[0] = 2000.0
                return super().complete(*args, **kwargs)
        steering = steer.Steering(Slow([json.dumps(GOOD)]))
        self.assertEqual(steer.serve_once(steering, self.mirror, clock=lambda: now[0]), [])
        self.assertEqual(os.listdir(self.machine_path("contributor-loop", "steer", "inbox")), [])

    def test_a_later_decision_on_the_machine_survives_a_mirror_push(self):
        entry = {"id": "wiki-en", "name": "W", "url": "u", "revision": "r", "license": "cc-by-sa-4.0",
                 "license_evidence_url": "e", "size_bytes": 1, "origin": "starter", "provenance_note": ""}
        machine = self.machine_path("contributor")
        sources.add_pending(machine, [entry])
        sources.decide(machine, "wiki-en", "approved", clock=lambda: 100)
        self.mirror.sync()
        # The person rejects it on the machine; the Mac meanwhile has a new source.
        sources.decide(machine, "wiki-en", "rejected", clock=lambda: 200)
        sources.add_pending(self.mac, [dict(entry, id="code-a")])
        self.mirror.sync()
        self.assertEqual(sources.load(machine)[0]["status"], "rejected")
        sources.take_incoming(machine)
        statuses = {e["id"]: e["status"] for e in sources.load(machine)}
        self.assertEqual(statuses, {"wiki-en": "rejected", "code-a": "pending"})
        self.mirror.sync()
        self.assertEqual({e["id"]: e["status"] for e in sources.load(self.mac)}, statuses)

    def test_the_writer_lock_waits_breaks_stale_locks_and_gives_up(self):
        lock = os.path.join(self.mac, "sources.json.lock")
        os.makedirs(self.mac, exist_ok=True)
        entry = {"id": "a", "name": "A", "url": "u", "revision": None, "license": "mit",
                 "license_evidence_url": None, "size_bytes": 1, "origin": "starter", "provenance_note": ""}
        # Staleness follows the file's modification time, not its "at" field.
        store.write_json(lock, {"pid": 1, "at": 10 ** 15, "by": "dashboard"}, mode=0o644)
        os.utime(lock, (1000, 1000))
        sources.add_pending(self.mac, [entry])
        self.assertFalse(os.path.exists(lock))
        now = [time.time()]
        store.write_json(lock, {"pid": 1, "at": 0, "by": "dashboard"}, mode=0o644)

        def sleep(seconds):
            now[0] += seconds
        with self.assertRaises(sources.LockBusy):
            sources.update(self.mac, lambda current: (current, None), clock=lambda: now[0], sleep=sleep)
        self.assertTrue(os.path.exists(lock))
        # A lock writable by others is refused, never removed.
        os.chmod(lock, 0o666)
        os.utime(lock, (1000, 1000))
        with self.assertRaises(sources.SourceError):
            sources.update(self.mac, lambda current: (current, None))
        self.assertTrue(os.path.exists(lock))

    def test_a_lock_another_writer_took_is_not_removed(self):
        lock = os.path.join(self.mac, "sources.json.lock")
        os.makedirs(self.mac, exist_ok=True)

        def change(current):
            # Another writer replaced the lock meanwhile (a stale break elsewhere).
            os.remove(lock)
            with open(lock, "w") as handle:
                handle.write('{"by": "dashboard"}')
            return None, None
        sources.update(self.mac, change)
        with open(lock) as handle:
            self.assertEqual(handle.read(), '{"by": "dashboard"}')

    def test_a_new_decision_is_later_than_the_one_it_replaces(self):
        sources.add_pending(self.mac, [{"id": "a", "name": "A", "url": "u", "revision": None, "license": "mit",
                                        "license_evidence_url": None, "size_bytes": 1, "origin": "starter",
                                        "provenance_note": ""}])
        first = sources.decide(self.mac, "a", "approved", clock=lambda: 5000)["decided_at"]
        second = sources.decide(self.mac, "a", "rejected", clock=lambda: 1000)["decided_at"]
        self.assertEqual((first, second), (5000000, 5000001))


class HubServer:
    def __init__(self, test, card):
        self.queries = []
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/api/datasets":
                    server.queries.append(urllib.parse.parse_qs(parsed.query))
                    body = json.dumps([
                        {"id": "org/open-text", "sha": "a" * 40, "tags": ["license:cc-by-4.0", "language:de"],
                         "cardData": {"dataset_info": {"dataset_size": 123456}}},
                        {"id": "bad id", "sha": "b" * 40},
                        {"id": "org/no-sha"}]).encode()
                elif parsed.path == "/datasets/org/open-text/raw/%s/README.md" % ("a" * 40):
                    body = card.encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        test.addCleanup(self.httpd.server_close)
        test.addCleanup(self.httpd.shutdown)
        self.base = "http://127.0.0.1:%d" % self.httpd.server_address[1]


class SearchTest(unittest.TestCase):
    def test_search_results_are_reduced_and_proposals_checked_against_the_card(self):
        hub = HubServer(self, "---\nlicense:\n  - cc-by-4.0\nlanguage: de\n---\n# Open text\n")
        search = sources.Search(_base_for_tests=hub.base)
        results = search.search("german encyclopedia")
        self.assertEqual(hub.queries[0]["search"], ["german encyclopedia"])
        self.assertEqual(results, [{"name": "org/open-text", "revision": "a" * 40, "license": "cc-by-4.0",
                                    "size_bytes": 123456,
                                    "card_url": "https://huggingface.co/datasets/org/open-text/blob/%s/README.md"
                                                % ("a" * 40)}])
        entry = sources.proposal_entry(search, {"name": "org/open-text", "revision": "a" * 40}, results)
        self.assertEqual((entry["license"], entry["origin"]), ("cc-by-4.0", "proposed-by-agent"))
        with self.assertRaises(sources.SourceError):
            sources.proposal_entry(search, {"name": "org/elsewhere", "revision": "c" * 40}, results)
        with self.assertRaises(sources.SourceError):
            search.search("x; rm -rf / && curl")

    def test_card_license_reads_front_matter(self):
        self.assertEqual(sources.card_license("---\nlicense: MIT\n---\n"), "mit")
        self.assertEqual(sources.card_license("---\nlicense:\n- apache-2.0\n---\n"), "apache-2.0")
        self.assertIsNone(sources.card_license("# no front matter\nlicense: mit"))

    def test_only_loopback_replaces_the_search_endpoint(self):
        with self.assertRaises(sources.SourceError):
            sources.Search(_base_for_tests="https://example.org")

    def test_daemon_runs_the_search_and_adds_pending_proposals(self):
        from tests.test_daemon import Fixture
        hub = HubServer(self, "---\nlicense: cc-by-4.0\n---\n")
        fixture = Fixture(self, steering="auto")
        daemon = fixture.start(approve=True)
        daemon.search = sources.Search(_base_for_tests=hub.base)
        daemon.take_search({"search": {"query": "open text"}})
        self.assertEqual(len(daemon.state["search_results"]), 1)
        daemon.take_search({"propose": [{"name": "org/open-text", "revision": "a" * 40},
                                        {"name": "org/made-up", "revision": "d" * 40}]})
        entries = {e["id"]: e for e in sources.load(fixture.contributor)}
        added = entries["hf-org-open-text"]
        self.assertEqual((added["status"], added["decided_by"]), ("pending", None))
        self.assertNotIn("hf-org-made-up", entries)
        self.assertNotIn("hf-org-open-text", daemon.training_sources())
        self.assertIn("proposal-refused", fixture.journal())


if __name__ == "__main__":
    unittest.main()
