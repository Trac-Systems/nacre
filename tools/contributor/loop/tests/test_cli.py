"""The command line: a source decision needs a person at a terminal."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LOOP = os.path.join(os.path.dirname(HERE), "loop.py")
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import chat, sources, store  # noqa: E402
from tests.test_chat import Agent, selection  # noqa: E402

MODEL_A = "example-model-a"
MODEL_C = "example-model-c"


class CliTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="cli-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        sources.add_pending(self.root, [{"id": "wiki-en", "name": "W", "url": "u", "revision": "r",
                                         "license": "cc-by-sa-4.0", "license_evidence_url": "e", "size_bytes": 1,
                                         "origin": "starter", "provenance_note": ""}])

    def run_loop(self, *args):
        env = dict(os.environ)
        if hasattr(self, "agent"):
            env["NACRE_NT1_TEST_ACCOUNT_HOME"] = os.path.join(self.agent.root, "account")
        return subprocess.run([sys.executable, "-I", LOOP, *args], capture_output=True,
                              stdin=subprocess.DEVNULL, env=env)

    def test_list_and_decide_without_a_terminal(self):
        listed = self.run_loop("sources", "list", "--contributor", self.root)
        self.assertEqual(listed.returncode, 0)
        self.assertIn(b"wiki-en", listed.stdout)
        refused = self.run_loop("sources", "decide", "--contributor", self.root, "wiki-en", "approved")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn(b"person at a terminal", refused.stderr)
        with open(os.path.join(self.root, "sources.json")) as handle:
            self.assertEqual(json.load(handle)["sources"][0]["status"], "pending")

    def teacher_config(self, prompts=("write a paragraph",), **fields):
        self.agent = Agent(self, selection=selection(teachers=(MODEL_A, MODEL_C)))
        state = self.agent.state_dir
        config = os.path.join(self.root, "steer.json")
        with open(config, "w") as handle:
            json.dump({"state": state, "contributor": self.root, "exchange": os.path.join(self.root, "exchange"),
                       "transport": {"local": os.path.join(self.root, "machine")},
                       "nacre": self.agent.binary, "data": self.agent.data, **fields}, handle)
        path = os.path.join(self.root, "prompts.txt")
        with open(path, "w") as handle:
            handle.write("".join(text + "\n" for text in prompts))
        return config, path, state

    def teacher(self, config, prompts, source):
        return self.run_loop("teacher", "--config", config, "--prompts", prompts, "--source", source,
                             "--out", os.path.join(self.root, "shards"))

    def test_teacher_refuses_an_existing_source_id_before_any_request(self):
        config, prompts, _ = self.teacher_config()
        done = self.teacher(config, prompts, "wiki-en")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"already exists", done.stderr)
        os.makedirs(os.path.join(self.root, "shards", "teacher-1"))
        done = self.teacher(config, prompts, "teacher-1")
        self.assertIn(b"already exists", done.stderr)
        self.assertEqual(self.agent.calls(), [])

    def test_teacher_sends_nothing_with_the_stop_file(self):
        config, prompts, state = self.teacher_config()
        open(os.path.join(state, "STOP"), "w").close()
        done = self.teacher(config, prompts, "teacher-2")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"STOP", done.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "shards", "teacher-2")))
        self.assertEqual(self.agent.calls(), [])

    def test_teacher_sends_nothing_without_a_usable_model_list(self):
        config, prompts, _ = self.teacher_config()
        shards = os.path.join(self.root, "shards")
        for value, words in (
                (selection(planners=(), teachers=(), configured=False), b"the built-in model client is off"),
                ({"error": "invalid-argument"}, b"the node refused the model list"),
                (selection(teachers=()), b"no model for the teacher role")):
            self.agent.update(selection=value)
            done = self.teacher(config, prompts, "teacher-3")
            self.assertNotEqual(done.returncode, 0)
            self.assertIn(words, done.stderr)
        self.assertFalse(os.path.exists(os.path.join(shards, "teacher-3")))
        self.assertEqual({call["op"] for call in self.agent.calls()}, {"models"})

    def test_steer_asks_a_busy_request_again_when_the_next_poll_comes_first(self):
        agent = Agent(self, selection=selection(planners=(MODEL_A,)))
        agent.update(replies={MODEL_A: [{"error": "limit-exceeded", "message": "Development capacity is unavailable."}]})
        machine = os.path.join(self.root, "machine")
        outbox = os.path.join(machine, "contributor-loop", "steer", "outbox")
        os.makedirs(outbox)
        name = "request-c000001-0123456789ab.json"
        store.write_json(os.path.join(outbox, name), {
            "version": 1, "id": "c000001-0123456789ab", "deadline": int((time.time() + 25) * 1000),
            "methods": ["gradient"], "sources": {}})
        exchange = os.path.join(self.root, "exchange")
        config = os.path.join(self.root, "steer.json")
        store.write_json(config, {"state": agent.state_dir, "contributor": os.path.join(self.root, "mac"),
                                  "exchange": exchange, "transport": {"local": machine}, "nacre": agent.binary,
                                  "data": agent.data, "poll_seconds": 5})
        done = self.run_loop("steer", "--config", config, "--once")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([call["op"] for call in agent.calls() if call["job"]], ["contributor"])
        # The next poll comes before the deadline, so the request waits for it.
        self.assertTrue(os.path.exists(os.path.join(exchange, "outbox", name)))

    def test_old_steer_fields_are_refused(self):
        config, prompts, _ = self.teacher_config(key_files={"teacher": "/k"}, models_file="/m")
        done = self.teacher(config, prompts, "teacher-4")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"unknown steer config field(s): key_files, models_file", done.stderr)

    def test_steering_instructions_and_effort_are_checked_at_start(self):
        missing = os.path.join(self.root, "missing.txt")
        for fields, words in (({"instructions": "steering.txt"}, b"instructions is the absolute path"),
                              ({"instructions": missing}, b"the steering instructions cannot be used"),
                              ({"reasoning_effort": "two words"}, b"reasoning_effort is one word")):
            config, prompts, _ = self.teacher_config(**fields)
            done = self.teacher(config, prompts, "teacher-8")
            self.assertNotEqual(done.returncode, 0)
            self.assertIn(words, done.stderr)
            self.assertEqual(self.agent.calls(), [])

    def test_teacher_writes_a_shard_of_one_model_through_the_node(self):
        config, prompts, _ = self.teacher_config(prompts=("first", "second"))
        self.agent.update(replies={MODEL_A: [{"error": "limit-exceeded"}],
                                   MODEL_C: [{"content": "one", "id": "chatcmpl-1"},
                                             {"content": "two", "id": "chatcmpl-2"}]})
        done = self.teacher(config, prompts, "teacher-5")
        self.assertEqual(done.returncode, 0, done.stderr)
        jobs = [(call["op"], call["job"]["chat"]["model"], call["job"]["run"], call["job"]["step"])
                for call in self.agent.calls() if call["job"]]
        self.assertEqual(jobs, [("teacher", MODEL_A, chat.run_id("teacher", "teacher-5", MODEL_A), 0),
                                ("teacher", MODEL_C, chat.run_id("teacher", "teacher-5", MODEL_C), 0),
                                ("teacher", MODEL_C, chat.run_id("teacher", "teacher-5", MODEL_C), 1)])
        self.assertNotIn("max_tokens", self.agent.calls()[-1]["job"]["chat"])
        shard = os.path.join(self.root, "shards", "teacher-5")
        with open(os.path.join(shard, "data.jsonl")) as handle:
            records = [json.loads(line) for line in handle]
        self.assertEqual([(r["text"], r["model"], r["request_ids"]) for r in records],
                         [("one", MODEL_C, ["chatcmpl-1"]), ("two", MODEL_C, ["chatcmpl-2"])])
        provenance = store.read_json(os.path.join(shard, "provenance.json"))
        self.assertEqual((provenance["teacher"], provenance["records"]),
                         ([{"model": MODEL_C, "request_ids": ["chatcmpl-1", "chatcmpl-2"]}], 2))
        self.assertEqual(set(provenance["requests"]), {"chatcmpl-1", "chatcmpl-2"})
        self.assertEqual(json.loads(done.stdout)["pending"], ["teacher-5"])
        entry = next(e for e in sources.load(self.root) if e["id"] == "teacher-5")
        self.assertEqual(entry["status"], "pending")

    def test_a_shard_never_mixes_models_or_keeps_a_text_without_its_request_id(self):
        config, prompts, _ = self.teacher_config(prompts=("first", "second", "third"))
        # C answers first; A is first in the order but refuses. When C refuses
        # the second prompt, A is not asked: the batch ends with C's text.
        self.agent.update(replies={MODEL_A: [{"error": "limit-exceeded"},
                                             {"content": "from a", "id": "chatcmpl-a"}],
                                   MODEL_C: [{"content": "one", "id": "chatcmpl-1"},
                                             {"error": "limit-exceeded"}]})
        done = self.teacher(config, prompts, "teacher-6")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(b"the batch ends after 1 text(s)", done.stderr)
        provenance = store.read_json(os.path.join(self.root, "shards", "teacher-6", "provenance.json"))
        self.assertEqual(provenance["teacher"], [{"model": MODEL_C, "request_ids": ["chatcmpl-1"]}])
        # A reply whose ID the loop cannot record gives no text at all.
        self.agent.update(replies={MODEL_A: [{"content": "text", "id": "bad id"}],
                                   MODEL_C: [{"content": "text", "id": "r" * 129}]})
        done = self.teacher(config, prompts, "teacher-7")
        self.assertEqual(done.returncode, 1)
        self.assertIn(b"no teacher text was produced", done.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.root, "shards", "teacher-7")))

class DistillCliTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="distill-cli-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.agent = Agent(self, selection=selection(teachers=(MODEL_A,)))
        self.config = os.path.join(self.root, "steer.json")
        store.write_json(self.config, {
            "state": self.agent.state_dir, "contributor": self.root, "exchange": os.path.join(self.root, "x"),
            "transport": {"local": os.path.join(self.root, "machine")}, "nacre": self.agent.binary,
            "data": self.agent.data})
        self.categories = os.path.join(self.root, "categories.json")
        store.write_json(self.categories, {
            "version": 1, "license": "teacher-output", "max_requests": 10, "request_seconds": 120,
            "categories": [{"id": "notes", "check": "none", "records": 1, "batch": 2, "topics": ["data structures"],
                            "prompts": {"system": "You write study questions.",
                                        "user": "Write {count} questions on {topic}. Avoid: {avoid}"},
                            "answer": {"system": "You answer study questions.", "user": "{prompt}"}}]})

    def distill(self, *extra):
        return subprocess.run([sys.executable, "-I", LOOP, "distill", "--config", self.config, "--categories",
                               self.categories, "--out", os.path.join(self.root, "teacher"), *extra],
                              capture_output=True, stdin=subprocess.DEVNULL,
                              env=dict(os.environ, NACRE_NT1_TEST_ACCOUNT_HOME=os.path.join(self.agent.root, "account")))

    def test_distill_writes_a_pending_shard_through_the_node(self):
        self.agent.update(replies={MODEL_A: [
            {"content": json.dumps([{"prompt": "What is a hash map?"}]), "id": "chatcmpl-1"},
            {"content": "A map from keys to values with constant expected lookup.", "id": "chatcmpl-2"}]})
        done = self.distill("--until", "23:59" if time.gmtime().tm_hour < 23 else "2099-01-01T00:00:00Z")
        self.assertEqual(done.returncode, 0, done.stderr)
        summary = json.loads(done.stdout.decode().splitlines()[-1])
        self.assertEqual((summary["category"], summary["records"], summary["requests"]), ("notes", 1, 2))
        jobs = [call["job"] for call in self.agent.calls() if call["job"]]
        self.assertEqual([(job["step"], job["timeout_seconds"], job["chat"]["max_tokens"]) for job in jobs],
                         [(0, 120, 4096), (1, 120, 4096)])
        self.assertEqual({call["op"] for call in self.agent.calls() if call["job"]}, {"teacher"})
        provenance = store.read_json(os.path.join(summary["shard"], "provenance.json"))
        self.assertEqual(provenance["teacher"], [{"model": MODEL_A, "request_ids": ["chatcmpl-1", "chatcmpl-2"]}])
        entry = next(e for e in sources.load(self.root) if e["id"] == summary["source"])
        self.assertEqual((entry["status"], entry["license"]), ("pending", "teacher-output"))

    def test_distill_refuses_bad_input_before_any_request(self):
        for extra, words in ((("--until", "2000-01-01T00:00:00Z"), b"in the past"),
                             (("--until", "tomorrow"), b"--until is"),
                             (("--only", "other"), b"--only names a category"),
                             (("--records", "0"), b"--records")):
            done = self.distill(*extra)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn(words, done.stderr)
        store.write_json(self.categories, {"version": 1, "categories": []})
        done = self.distill()
        self.assertIn(b"the categories file cannot be used", done.stderr)
        self.assertEqual(self.agent.calls(), [])

    def test_distill_sends_nothing_with_the_stop_file(self):
        open(os.path.join(self.agent.state_dir, "STOP"), "w").close()
        done = self.distill()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(b"STOP", done.stderr)
        self.assertEqual(self.agent.calls(), [])


if __name__ == "__main__":
    unittest.main()
