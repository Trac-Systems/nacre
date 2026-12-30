"""Full-size teacher replies through the node's CLI, against an in-process stand-in
for the node and its model service.

The stand-in takes the place of the `nacre` process (the client's runner): it keeps
the node's run rule (a job's step is the number of completed steps of its run), a
fake service answers each request with a reply of the size a run with prompt
batches of six at 2048 tokens and answers at 4096 tokens gets (the content and a
reasoning text beside it), and the reply is printed as the CLI prints it. Its
output bound is either the generic text bound, which refused such answers after
their requests had completed, or the whole JSON envelope.
"""

import json
import os
import random
import shutil
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import chat, distill  # noqa: E402

MODEL = "example-model-a"
GENERIC_TEXT_BYTES = 4096
ENVELOPE_BYTES = 16 << 20
POLICY = "The job names no model with the needed role in models.json, or breaks a job rule."
TOO_LARGE = ("The JSON value exceeds an interface limit.", "Reduce the request or result size.")
WORDS = ("rent landlord notice lease deposit repair heating budget train hostel museum ferry market "
         "recipe pantry onion garlic lentil oven freezer leftover invoice refund warranty courier parcel "
         "printer router password backup laptop battery garden compost balcony tomato basil neighbour "
         "parking permit council meeting agenda minutes letter").split()


class Node:
    """The node's `agent` CLI and a model service behind it."""

    def __init__(self, output_bytes, seed=7):
        self.output_bytes = output_bytes
        self.rng = random.Random(seed)
        self.runs = {}
        self.completed = []
        self.refused = []

    def __call__(self, command, input=b"", capture_output=True, timeout=None, start_new_session=False):
        # The node runs in a session of its own, out of reach of a signal
        # to the loop's process group.
        assert start_new_session, command
        operation = command[3]
        if operation == "models":
            selection = {"configured": True, "steering": "auto", "planners": [], "teachers": [MODEL],
                         "models": [{"id": MODEL, "roles": ["teacher"], "max_in_flight": 1}]}
            return self.print_text(json.dumps(selection) + "\n", GENERIC_TEXT_BYTES)
        assert operation == "teacher", command
        job = json.loads(input)
        steps = self.runs.setdefault(job["run"], 0)
        if job["step"] != steps:
            self.refused.append((job["run"], job["step"]))
            return self.print_error("unverified", POLICY, "")
        # The request reaches the model and the node records its step.
        body = self.reply(job["chat"])
        self.runs[job["run"]] = steps + 1
        self.completed.append(len(body))
        return self.print_text(body, self.output_bytes)

    def words(self, count):
        return " ".join(self.rng.choice(WORDS) for _ in range(count))

    def reply(self, request):
        user = request["messages"][-1]["content"]
        if user.startswith("PROMPTS"):
            # Six first messages of about 380 characters: a body under 4 KB.
            count = int(user.split()[1])
            prompts = [{"prompt": "Message %d: %s?" % (index, self.words(60))} for index in range(count)]
            content, reasoning = json.dumps(prompts), ""
        else:
            # Nine turns near the 16,000-character record bound, and reasoning text.
            turns = [{"role": "assistant" if index % 2 == 0 else "user",
                      "content": "Turn %d:\n\"%s\"\n- %s." % (index, self.words(110), self.words(100))}
                     for index in range(9)]
            content, reasoning = json.dumps(turns), self.words(1200)
        return json.dumps({
            "id": "req-%d" % (len(self.completed) + 1), "object": "chat.completion", "model": request["model"],
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": content, "reasoning_content": reasoning}}],
            "usage": {"prompt_tokens": 900, "completion_tokens": request.get("max_tokens"), "total_tokens": 0}})

    def print_text(self, text, bound):
        envelope = json.dumps({"ok": True, "data": {"text": text}}) + "\n"
        if bound == GENERIC_TEXT_BYTES and len(text.encode()) > bound or len(envelope.encode()) > ENVELOPE_BYTES:
            return self.print_error("too-large", *TOO_LARGE)
        return types.SimpleNamespace(stdout=envelope.encode(), returncode=0)

    def print_error(self, code, message, hint):
        envelope = {"ok": False, "error": {"code": code, "message": message, "hint": hint, "deadline": None}}
        return types.SimpleNamespace(stdout=(json.dumps(envelope) + "\n").encode(), returncode=3)


def category(records):
    return {"id": "chat", "check": "conversation", "records": records, "batch": 6, "max_record_chars": 16000,
            "topics": ["understanding a confusing letter from a landlord", "planning a trip on a tight budget"],
            "max_tokens": {"prompts": 2048, "answer": 4096}, "reasoning_effort": "off",
            "prompts": {"system": "You write first messages.", "user": "PROMPTS {count} {topic} {avoid}"},
            "answer": {"system": "You write one conversation.", "user": "ANSWER {prompt}"}}


class TeacherRepliesTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="teacher-replies-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.contributor = os.path.join(self.root, "contributor")
        os.makedirs(self.contributor)
        os.makedirs(os.path.join(self.root, "state"))
        self.now = 1_800_000_000.0
        self.logged = []

    def sleep(self, seconds):
        self.now += seconds

    def run_distill(self, node, records):
        client = chat.Client("nacre", os.path.join(self.root, "data"), os.path.join(self.root, "state"),
                             runner=node)
        config = distill.check_categories({"version": 1, "license": "teacher-output", "max_requests": 80,
                                           "categories": [category(records)]})
        config["digest"] = "d" * 64
        return distill.run(client, self.contributor, config, os.path.join(self.root, "teacher"),
                           clock=lambda: self.now, sleep=self.sleep, log=self.logged.append,
                           rng=random.Random(3))

    def test_full_size_replies_give_a_whole_shard(self):
        node = Node(ENVELOPE_BYTES)
        summaries = self.run_distill(node, records=6)
        self.assertEqual([s["records"] for s in summaries], [6], self.logged)
        self.assertEqual(len(node.completed), 7)
        self.assertLess(node.completed[0], GENERIC_TEXT_BYTES)
        self.assertTrue(all(size > 5 * GENERIC_TEXT_BYTES for size in node.completed[1:]), node.completed)
        self.assertEqual(node.refused, [])
        with open(os.path.join(summaries[0]["shard"], "data.jsonl")) as handle:
            records = [json.loads(line) for line in handle]
        self.assertTrue(all(len(r["text"]) > 10000 for r in records))

    def test_replies_refused_as_too_large_are_counted_and_not_asked_again(self):
        # The node printed the prompt batch and refused each answer after it
        # completed: the run then broke at its next step, run after run.
        node = Node(GENERIC_TEXT_BYTES)
        self.assertEqual(self.run_distill(node, records=6), [])
        # The prompt batch and two answers reached the model; the second
        # identical refusal ends the category.
        self.assertEqual(len(node.completed), 3, self.logged)
        # No request is asked again at a step the node already completed.
        self.assertEqual(node.refused, [])
        too_large = [line for line in self.logged if "too large" in line]
        self.assertEqual(len(too_large), 2, self.logged)
        self.assertTrue(all("may have reached the model" in line and "not asked again" in line
                            for line in too_large), too_large)
        self.assertIn("chat ends: two requests in a row were refused the same way: too-large: %s %s"
                      % TOO_LARGE, self.logged)


if __name__ == "__main__":
    unittest.main()
