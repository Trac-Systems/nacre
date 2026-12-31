"""Checked teacher shards by category, against an in-process stand-in for the node."""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import chat, daemon as daemons, distill, evidence, plan as plans, sources, store  # noqa: E402

from tests.receipt_fixture import record_receipt

MODEL = "example-model-a"
OTHER = "example-model-c"
CAPACITY = chat.AccessError("unverified: Development capacity is unavailable.")
POLICY = chat.AccessError("unverified: The job names no model with the needed role in models.json, "
                          "or breaks a job rule.")
FAILED = chat.AccessError("unverified: The development request did not produce a verified result.")


def template(marker, placeholders):
    return {"system": "You write %s." % marker,
            "user": "%s %s" % (marker, " ".join(placeholders))}


def category(ident, check, records=2, **fields):
    return dict({"id": ident, "check": check, "records": records, "batch": 3, "topics": ["topic one", "topic two"],
                 "max_tokens": {"prompts": 1024, "answer": 2048}, "reasoning_effort": {"answer": "low"},
                 "prompts": template("PROMPTS:%s" % ident, ("{count}", "{topic}", "{avoid}")),
                 "answer": template("ANSWER:%s" % ident, ("{prompt}",))}, **fields)


def categories(*entries, **fields):
    return dict({"version": 1, "license": "teacher-output", "license_note": "Outputs of an open-weight model.",
                 "max_requests": 40, "categories": list(entries)}, **fields)


CONVERSATION = json.dumps([{"role": "assistant", "content": "Start with the old town on day one."},
                           {"role": "user", "content": "And on the second day?"},
                           {"role": "assistant", "content": "Take the train to the coast."}])
RUST_GOOD = ("Here is the function.\n\n```rust\n/// Doubles.\npub fn double(x: i64) -> i64 {\n    x * 2\n}\n\n"
             "#[cfg(test)]\nmod tests {\n    use super::*;\n    #[test]\n    fn doubles() {\n"
             "        assert_eq!(double(4), 8);\n    }\n}\n```\n")
RUST_BAD = RUST_GOOD.replace("x * 2", "x * \"2\"")


class Teacher:
    """Answers by the marker in the user message; ANSWERS maps a marker to
    a list of replies (an Exception is raised, a function is called)."""

    def __init__(self, answers, teachers=(MODEL,), configured=True):
        self.answers = {k: list(v) for k, v in answers.items()}
        self.teachers = teachers
        self.configured = configured
        self.calls = []
        self.stop = False
        self.journal = None

    def stopped(self):
        return self.stop

    def selection(self):
        return chat.Selection({"configured": self.configured, "steering": "auto", "planners": [],
                               "teachers": list(self.teachers)})

    def complete(self, role, model, run, step, messages, max_tokens=None, reasoning_effort=None):
        self.calls.append({"role": role, "model": model, "run": run, "step": step, "messages": messages,
                           "max_tokens": max_tokens, "effort": reasoning_effort})
        user = messages[-1]["content"]
        marker = user.split(" ", 1)[0]
        queue = self.answers.get(marker) or []
        if not queue:
            raise FAILED
        answer = queue.pop(0)
        if callable(answer) and not isinstance(answer, Exception):
            answer = answer(self, user)
        if isinstance(answer, Exception):
            raise answer
        reply = {"content": answer, "model": model, "request_id": "req-%d" % len(self.calls)}
        if self.journal:
            body = {"model": model, "stream": False, "messages": messages}
            if max_tokens is not None:
                body["max_tokens"] = max_tokens
            if reasoning_effort is not None:
                body["reasoning_effort"] = reasoning_effort
            job = {"mode": "batch", "public_provenance": True, "timeout_seconds": 600,
                   "run": run, "step": step, "chat": body}
            ticket = self.journal.begin(role, job)
            record_receipt(self.journal.config, role, job, reply)
            reply["evidence"] = self.journal.close(ticket, reply)
        return reply


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class DistillTest(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="distill-test-")
        self.addCleanup(shutil.rmtree, self.root, True)
        self.contributor = os.path.join(self.root, "contributor")
        os.makedirs(self.contributor)
        self.out = os.path.join(self.root, "teacher")
        self.clock = Clock()
        self.logged = []
        self.evidence = evidence.Journal(self.contributor, {"NACRE_NT1_TEST_ACCOUNT_HOME": self.root})

    def run_distill(self, teacher, config, **kwargs):
        teacher.journal = self.evidence
        checked = distill.check_categories(json.loads(json.dumps(config)))
        checked["digest"] = "d" * 64
        return distill.run(teacher, self.contributor, checked, self.out, clock=self.clock, sleep=self.clock.sleep,
                           log=self.logged.append, **kwargs)

    def shard(self, summary):
        with open(os.path.join(summary["shard"], "data.jsonl")) as handle:
            records = [json.loads(line) for line in handle]
        return records, store.read_json(os.path.join(summary["shard"], "provenance.json"))

    def test_the_categories_file_is_checked_before_any_request(self):
        good = categories(category("chat", "conversation"))
        distill.check_categories(good)
        for change, words in (
                (lambda c: c.update(budget=1), "unknown categories field"),
                (lambda c: c.update(version=2), "version"),
                (lambda c: c.update(max_requests=distill.MAX_REQUESTS + 1), "max_requests"),
                (lambda c: c.update(models=["auto"]), "models"),
                (lambda c: c.update(yield_to="relative/dir"), "yield_to"),
                (lambda c: c["categories"][0].update(check="lint"), "check"),
                (lambda c: c["categories"][0].update(id="Chat"), "id"),
                (lambda c: c["categories"].append(dict(c["categories"][0])), "id"),
                (lambda c: c["categories"][0]["answer"].update(user="no placeholder"), "{prompt}"),
                (lambda c: c["categories"][0]["prompts"].update(user="{count} {topic}"), "{avoid}"),
                (lambda c: c["categories"][0].update(reasoning_effort="two words"), "reasoning_effort"),
                (lambda c: c["categories"][0].update(max_tokens={"prompts": 0}), "max_tokens"),
                (lambda c: c["categories"][0].update(records=distill.MAX_RECORDS + 1), "records"),
                (lambda c: c["categories"][0].update(topics=[]), "topics"),
                (lambda c: c["categories"][0].update(check="rust"), "rustc")):
            config = json.loads(json.dumps(good))
            change(config)
            with self.assertRaises(distill.ConfigError) as caught:
                distill.check_categories(config)
            self.assertIn(words, str(caught.exception))

    def test_each_category_gets_one_checked_shard_with_its_provenance(self):
        prompts_chat = json.dumps([{"prompt": "Plan three days in Lisbon for me."},
                                   {"prompt": "Plan three days in Lisbon for me."},
                                   {"prompt": "What should I pack for a winter week in Iceland?"},
                                   {"prompt": "too short"[:5]}])
        prompts_math = json.dumps({"items": [{"prompt": "What is 3/4 of 120?", "answer": "90"},
                                             {"prompt": "Solve 2x + 6 = 20 for x.", "answer": 7},
                                             {"prompt": "How many edges has a cube?", "answer": "12"}]})
        teacher = Teacher({
            "PROMPTS:chat": [prompts_chat],
            "ANSWER:chat": ["not a conversation", CONVERSATION],
            "PROMPTS:math": ["```json\n%s\n```" % prompts_math],
            "ANSWER:math": ["3/4 of 120 is 90.\nFinal answer: 90",
                            "Subtract 6, divide by 2.\n**Final answer:** $\\boxed{8}$",
                            "A cube has 12 edges.\nFinal answer: 12."],
        })
        config = categories(category("chat", "conversation", records=1), category("math", "math", records=2))
        summaries = self.run_distill(teacher, config)
        self.assertEqual([s["category"] for s in summaries], ["chat", "math"])
        chat_records, chat_provenance = self.shard(summaries[0])
        self.assertEqual(len(chat_records), 1)
        record = chat_records[0]
        self.assertEqual(record["text"], "User: What should I pack for a winter week in Iceland?\n\n"
                                         "Assistant: Start with the old town on day one.\n\n"
                                         "User: And on the second day?\n\nAssistant: Take the train to the coast.")
        self.assertEqual((record["model"], record["category"]), (MODEL, "chat"))
        self.assertEqual(record["request_ids"], ["req-1", "req-3"])
        self.assertEqual(chat_provenance["teacher"], [{"model": MODEL, "request_ids": ["req-1", "req-3"]}])
        self.assertEqual(chat_provenance["rejected"], {"format": 1, "duplicate": 1})
        self.assertEqual((chat_provenance["license"], chat_provenance["check"]), ("teacher-output", "conversation"))
        self.assertEqual(chat_provenance["generator"]["categories_sha256"], "d" * 64)
        math_records, math_provenance = self.shard(summaries[1])
        self.assertEqual([r["answer"] for r in math_records], ["90", "12"])
        self.assertTrue(math_records[0]["text"].startswith("Problem: What is 3/4 of 120?\n\nSolution:\n"))
        self.assertEqual(math_provenance["rejected"], {"answer": 1})
        self.assertEqual(math_provenance["records"], 2)
        # Every request of a shard ran in one node run, step by step, with the category's settings.
        math_calls = [c for c in teacher.calls if "math" in c["messages"][-1]["content"]]
        chat_calls = teacher.calls[:-len(math_calls)]
        self.assertEqual([c["step"] for c in chat_calls], [0, 1, 2])
        self.assertNotIn(math_calls[0]["run"], {c["run"] for c in chat_calls})
        self.assertEqual(len({c["run"] for c in math_calls}), 1)
        self.assertEqual([c["step"] for c in math_calls], [0, 1, 2, 3])
        self.assertEqual([(c["max_tokens"], c["effort"]) for c in math_calls[:2]], [(1024, None), (2048, "low")])
        self.assertTrue(all(c["role"] == "teacher" and c["model"] == MODEL for c in teacher.calls))
        # Both shards wait for the person's decision.
        entries = {e["id"]: e for e in sources.load(self.contributor)}
        self.assertEqual({entries[s["source"]]["status"] for s in summaries}, {"pending"})
        self.assertEqual(entries[summaries[1]["source"]]["license"], "teacher-output")
        self.assertTrue(summaries[1]["source"].startswith("teacher-math-"))
        self.assertTrue(sources.SOURCE_ID.fullmatch(summaries[1]["source"]))

    def test_the_daemon_takes_the_shard_provenance_into_the_recipe(self):
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain what a hash map is."}])],
                           "ANSWER:notes": ["A hash map stores values by key."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=1)))[0]
        owner = types.SimpleNamespace(config={"teacher_dir": self.out})
        plan = {"data": [{"source": summary["source"], "weight": 1.0}],
                "assist": [{"model": MODEL, "request_ids": ["steer-1"]}]}
        assist = daemons.Daemon.with_teacher_assist(owner, plan)
        self.assertEqual(assist, [{"model": MODEL, "request_ids": ["req-1", "req-2", "steer-1"]}])
        self.assertLessEqual(len(assist[0]["request_ids"]), plans.MAX_REQUEST_IDS)

    def test_earlier_shards_are_never_repeated(self):
        prompt = json.dumps([{"prompt": "Explain what a hash map is."}])
        config = categories(category("notes", "none", records=1))
        first = Teacher({"PROMPTS:notes": [prompt], "ANSWER:notes": ["A hash map stores values by key."]})
        self.assertEqual(len(self.run_distill(first, config)), 1)
        self.clock.now += 60
        # The same prompt, a near copy of it and the same text are all dropped.
        again = Teacher({"PROMPTS:notes": [prompt, json.dumps([{"prompt": "Explain what a hash map is!"}]),
                                           json.dumps([{"prompt": "explain   WHAT a hash map is."}])],
                         "ANSWER:notes": ["A hash map stores values by key."]})
        self.assertEqual(self.run_distill(again, config), [])
        self.assertIn("notes ends: three prompt batches in a row added no record", self.logged)
        self.assertEqual(len(os.listdir(self.out)), 1)

    def test_a_capacity_refusal_asks_again_with_the_same_request(self):
        teacher = Teacher({"PROMPTS:notes": [CAPACITY, CAPACITY, json.dumps([{"prompt": "Explain recursion well."}])],
                           "ANSWER:notes": ["Recursion is a function calling itself."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=1)))[0]
        first, second, third = teacher.calls[:3]
        self.assertEqual((first["run"], first["step"]), (second["run"], second["step"]))
        self.assertEqual(first["messages"], third["messages"])
        self.assertEqual(third["step"], 0)
        self.assertEqual(teacher.calls[3]["step"], 1)
        # Backoff from 5 seconds, with jitter of up to half.
        self.assertTrue(5 <= self.clock.slept[0] <= 7.5 and 10 <= self.clock.slept[1] <= 15, self.clock.slept)
        self.assertEqual(summary["records"], 1)

    def test_a_long_capacity_wait_ends_the_run_with_its_reason(self):
        # Every category asks the same model: once one wait passes
        # max_wait_seconds, the run ends and says why, instead of each
        # category waiting it out in turn.
        teacher = Teacher({"PROMPTS:notes": [CAPACITY] * 50, "PROMPTS:other": [CAPACITY] * 50})
        config = categories(category("notes", "none", records=1), category("other", "none", records=1),
                            max_wait_seconds=300)
        ended = []
        self.assertEqual(self.run_distill(teacher, config, ended=ended), [])
        self.assertLessEqual(sum(self.clock.slept), 300)
        self.assertEqual({c["messages"][-1]["content"].split()[0] for c in teacher.calls}, {"PROMPTS:notes"})
        self.assertEqual(len(ended), 1)
        self.assertIn("no free place for %s" % MODEL, ended[0])
        self.assertIn("max_wait_seconds (300 s)", ended[0])
        self.assertIn("Development capacity is unavailable", ended[0])
        self.assertEqual(self.logged[-1], "distill ends: %s" % ended[0])
        # The wait is in the log from its start.
        self.assertTrue(self.logged[0].startswith("the node has no free place for %s now" % MODEL), self.logged)

    def test_max_wait_seconds_bounds_one_wait_not_the_shard(self):
        # Waits with answers between them add up to more than max_wait_seconds;
        # none of them alone does, so every record is made.
        prompts = json.dumps([{"prompt": "Explain recursion well."}, {"prompt": "Explain iteration well."},
                              {"prompt": "Explain closures well."}])
        busy = [CAPACITY] * 4
        teacher = Teacher({"PROMPTS:notes": busy + [prompts],
                           "ANSWER:notes": busy + ["Recursion calls itself."] + busy + ["Iteration repeats."]
                           + busy + ["A closure keeps its scope."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=3), max_wait_seconds=200))
        self.assertEqual([s["records"] for s in summary], [3], self.logged)
        self.assertGreater(sum(self.clock.slept), 200)
        self.assertEqual(sum("answered after a wait" in line for line in self.logged), 4, self.logged)

    def test_a_stop_signal_is_named_as_such(self):
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain recursion well."}])],
                           "ANSWER:notes": ["unused"]})
        teacher.stop = True
        teacher.stop_reason = lambda: "a stop signal was received"
        with self.assertRaises(distill.Halted) as caught:
            self.run_distill(teacher, categories(category("notes", "none", records=1)))
        self.assertIn("a stop signal was received", str(caught.exception))

        def stop(teacher, user):
            teacher.stop = True
            return json.dumps([{"prompt": "Explain recursion well."}])
        teacher = Teacher({"PROMPTS:notes": [stop]})
        teacher.stop_reason = lambda: "a stop signal was received"
        ended = []
        self.assertEqual(self.run_distill(teacher, categories(category("notes", "none", records=1)), ended=ended),
                         [])
        self.assertEqual(ended, ["a stop signal was received"])

    def test_a_run_that_cannot_continue_is_replaced_and_its_request_dropped(self):
        prompts = json.dumps([{"prompt": "Explain recursion well."}, {"prompt": "Explain iteration well."}])
        teacher = Teacher({"PROMPTS:notes": [prompts],
                           "ANSWER:notes": [POLICY, "Iteration repeats a block of code."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=2)))[0]
        runs = [(c["run"], c["step"]) for c in teacher.calls]
        self.assertEqual(runs[:2], [(runs[0][0], 0), (runs[0][0], 1)])
        self.assertNotEqual(runs[2][0], runs[0][0])
        self.assertEqual(runs[2][1], 0)
        self.assertIn("Explain iteration well.", teacher.calls[2]["messages"][-1]["content"])
        self.assertEqual(summary["records"], 1)
        # A request that failed on every identical retry is not sent again as a new one.
        prompts = json.dumps([{"prompt": "Explain closures well."}, {"prompt": "Explain generators well."}])
        teacher = Teacher({"PROMPTS:notes": [prompts], "ANSWER:notes": [FAILED] * (chat.RETRIES + 1)
                           + ["A generator yields values lazily."]})
        self.clock.now += 60
        summary = self.run_distill(teacher, categories(category("notes", "none", records=2)))[0]
        answers = [c for c in teacher.calls if c["messages"][-1]["content"].startswith("ANSWER")]
        self.assertEqual([("closures" in c["messages"][-1]["content"], c["step"]) for c in answers],
                         [(True, 1)] * (chat.RETRIES + 1) + [(False, 0)])
        self.assertEqual(summary["records"], 1)

    def test_an_unverified_request_is_asked_again_identically_with_bounded_backoff(self):
        # The field case: one request without a verified result. The node
        # admits the identical request again at its run and step after an
        # unknown outcome, so the run goes on instead of being given up.
        prompts = json.dumps([{"prompt": "Explain recursion well."}])
        teacher = Teacher({"PROMPTS:notes": [prompts],
                           "ANSWER:notes": [FAILED] * chat.RETRIES + ["Recursion calls itself."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=1)))[0]
        self.assertEqual(summary["records"], 1)
        answers = teacher.calls[1:]
        self.assertEqual(len(answers), chat.RETRIES + 1)
        # Same run, step, messages and options every time: never a changed request.
        self.assertEqual({json.dumps(c, sort_keys=True) for c in answers}, {json.dumps(answers[0], sort_keys=True)})
        self.assertEqual(answers[0]["step"], 1)
        self.assertFalse([line for line in self.logged if "cannot continue" in line], self.logged)
        # Backoff of 5, 10 and 20 s with jitter of up to a quarter, slept in
        # slices of at most a second so a stop ends it.
        self.assertTrue(35 <= sum(self.clock.slept) <= 43.75, self.clock.slept)
        self.assertLessEqual(max(self.clock.slept), 1.0)
        self.assertEqual(sum("asked again unchanged" in line for line in self.logged), chat.RETRIES, self.logged)

    def test_the_identical_retries_are_bounded_then_the_run_is_replaced(self):
        prompts = json.dumps([{"prompt": "Explain closures well."}, {"prompt": "Explain generators well."}])
        teacher = Teacher({"PROMPTS:notes": [prompts],
                           "ANSWER:notes": [FAILED] * (chat.RETRIES + 1) + ["A generator yields values lazily."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=2)))[0]
        answers = [c for c in teacher.calls if c["messages"][-1]["content"].startswith("ANSWER")]
        self.assertEqual([("closures" in c["messages"][-1]["content"], c["step"]) for c in answers],
                         [(True, 1)] * (chat.RETRIES + 1) + [(False, 0)])
        self.assertNotEqual(answers[-1]["run"], answers[0]["run"])
        self.assertEqual(summary["records"], 1)
        self.assertIn("teacher run 0 gives up a request after %d identical retries; a new run follows"
                      % chat.RETRIES, self.logged)

    def test_a_stop_or_the_end_time_ends_the_backoff_of_a_retry(self):
        prompts = json.dumps([{"prompt": "Explain recursion well."}])
        teacher = Teacher({"PROMPTS:notes": [prompts], "ANSWER:notes": [FAILED, "unused"]})
        teacher.stop_reason = lambda: "a stop signal was received"

        def sleep(seconds):
            self.clock.sleep(seconds)
            teacher.stop = True
        checked = distill.check_categories(categories(category("notes", "none", records=1)))
        ended = []
        self.assertEqual(distill.run(teacher, self.contributor, checked, self.out, clock=self.clock, sleep=sleep,
                                     log=self.logged.append, ended=ended), [])
        self.assertEqual(ended, ["a stop signal was received"])
        self.assertEqual(self.clock.slept, [1.0])
        self.assertEqual(len(teacher.calls), 2)
        # No retry is sent when its wait would leave no time for the request.
        teacher = Teacher({"PROMPTS:later": [FAILED, prompts]})
        self.clock.slept = []
        ended = []
        config = categories(category("later", "none", records=1), request_seconds=60)
        self.assertEqual(self.run_distill(teacher, config, until=self.clock.now + 64, ended=ended), [])
        self.assertEqual(ended, ["no request can finish before the end time"])
        self.assertEqual((self.clock.slept, len(teacher.calls)), ([], 1))

    def test_a_refused_first_job_halts_and_the_first_teacher_is_used(self):
        teacher = Teacher({"PROMPTS:notes": [POLICY]}, teachers=(OTHER, MODEL))
        config = categories(category("notes", "none"), category("other", "none"))
        self.assertEqual(self.run_distill(teacher, config), [])
        self.assertTrue(self.logged[-1].startswith("distill ends: the node refused the first teacher job"))
        # The next category is not tried, and no other teacher model is asked.
        self.assertEqual([c["model"] for c in teacher.calls], [OTHER])
        # A teacher outside the file's allowlist is never asked.
        teacher = Teacher({}, teachers=(OTHER,))
        with self.assertRaises(distill.Halted) as caught:
            self.run_distill(teacher, categories(category("notes", "none"), models=[MODEL]))
        self.assertIn("no teacher model", str(caught.exception))
        self.assertEqual(teacher.calls, [])
        for blocked in (Teacher({}, configured=False), Teacher({}, teachers=())):
            with self.assertRaises(distill.Halted):
                self.run_distill(blocked, categories(category("notes", "none")))
            self.assertEqual(blocked.calls, [])

    def test_the_end_time_and_a_stop_keep_the_records_so_far(self):
        prompts = json.dumps([{"prompt": "Explain recursion well."}, {"prompt": "Explain iteration well."}])

        def late(teacher, user):
            self.clock.now += 3000
            return "Recursion is a function calling itself."
        teacher = Teacher({"PROMPTS:notes": [prompts], "ANSWER:notes": [late, "unused"]})
        config = categories(category("notes", "none", records=2), category("later", "none"), request_seconds=600)
        summaries = self.run_distill(teacher, config, until=self.clock.now + 3500)
        self.assertEqual([s["records"] for s in summaries], [1])
        self.assertEqual(len(teacher.calls), 2)
        self.assertIn("distill ends: no request can finish before the end time", self.logged)

        def stop(teacher, user):
            teacher.stop = True
            return "Recursion is a function calling itself, again."
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain stacks to a beginner."},
                                                         {"prompt": "Explain queues to a beginner."}])],
                           "ANSWER:notes": [stop, "unused"]})
        self.clock.now += 60
        summaries = self.run_distill(teacher, config)
        self.assertEqual([s["records"] for s in summaries], [1])
        self.assertEqual(len(teacher.calls), 2)

    def test_steering_requests_are_answered_first(self):
        outbox = os.path.join(self.root, "outbox")
        os.makedirs(outbox)
        waiting = os.path.join(outbox, "request-c000001-0123456789ab.json")
        store.write_json(waiting, {})

        def sleep(seconds):
            self.clock.sleep(seconds)
            if len(self.clock.slept) == 2:
                os.remove(waiting)
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain recursion well."}])],
                           "ANSWER:notes": ["Recursion is a function calling itself."]})
        checked = distill.check_categories(categories(category("notes", "none", records=1), yield_to=outbox,
                                                      max_wait_seconds=1))
        distill.run(teacher, self.contributor, checked, self.out, clock=self.clock, sleep=sleep,
                    log=self.logged.append)
        # Waiting for steering does not use up the wait for capacity.
        self.assertEqual(self.clock.slept, [5.0, 5.0])
        self.assertEqual(len(teacher.calls), 2)
        # The end time still bounds it.
        store.write_json(waiting, {})
        self.clock.slept = []
        checked = distill.check_categories(categories(category("later", "none", records=1), yield_to=outbox,
                                                      request_seconds=60))
        self.assertEqual(distill.run(teacher, self.contributor, checked, self.out, until=self.clock.now + 100,
                                     clock=self.clock, sleep=self.clock.sleep, log=self.logged.append), [])
        self.assertEqual(self.clock.slept, [5.0] * 9)
        self.assertEqual(len(teacher.calls), 2)

    def test_an_open_prompt_batch_is_never_sent_again_as_a_new_request(self):
        # The first batch gives a record; the next one ends with an unknown
        # outcome every time, asked each time as the same request of its run.
        first = json.dumps([{"prompt": "Explain closures well."}])
        teacher = Teacher({"PROMPTS:notes": [first] + [FAILED] * (chat.RETRIES + 1)
                           + [json.dumps([{"prompt": "Explain loops well."}])],
                           "ANSWER:notes": ["A closure keeps its scope.", "A loop repeats a block."]})
        config = categories(category("notes", "none", records=2, batch=1, topics=["topic one"]))
        summary = self.run_distill(teacher, config)[0]
        self.assertEqual(summary["records"], 1)
        batches = [c for c in teacher.calls if c["messages"][-1]["content"].startswith("PROMPTS")]
        open_batch = batches[1]["messages"]
        repeats = [(c["run"], c["step"]) for c in batches if c["messages"] == open_batch]
        # The identical batch is asked only at its own run and step, so the
        # node replays it under the same idempotency key, never in a new run.
        self.assertEqual(repeats, [(batches[1]["run"], 2)] * (chat.RETRIES + 1))

    def test_a_failed_request_counts_toward_max_requests(self):
        prompts = json.dumps([{"prompt": "Explain closures well."}, {"prompt": "Explain generators well."}])
        teacher = Teacher({"PROMPTS:notes": [prompts],
                           "ANSWER:notes": [FAILED, POLICY, "A generator yields values lazily."]})
        config = categories(category("notes", "none", records=2, batch=2), max_requests=2)
        self.assertEqual(self.run_distill(teacher, config), [])
        # The prompts and the failed answer are the two requests of the shard.
        self.assertEqual(len(teacher.calls), 2)
        self.assertIn("notes ends: the shard reached max_requests", self.logged)

    def test_no_request_is_sent_after_the_end_time_once_steering_is_done(self):
        outbox = os.path.join(self.root, "outbox")
        os.makedirs(outbox)
        waiting = os.path.join(outbox, "request-c000001-0123456789ab.json")
        store.write_json(waiting, {})

        def sleep(seconds):
            self.clock.sleep(seconds)
            if os.path.exists(waiting):
                os.remove(waiting)
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain recursion well."}])],
                           "ANSWER:notes": ["Recursion is a function calling itself."]})
        checked = distill.check_categories(categories(category("notes", "none", records=1), yield_to=outbox,
                                                      request_seconds=1))
        self.assertEqual(distill.run(teacher, self.contributor, checked, self.out, until=self.clock.now + 2,
                                     clock=self.clock, sleep=sleep, log=self.logged.append), [])
        self.assertEqual(teacher.calls, [])
        self.assertIn("distill ends: no request can finish before the end time", self.logged)

    def test_the_request_budget_bounds_a_shard(self):
        prompts = json.dumps([{"prompt": "Explain topic number %d in detail." % i} for i in range(3)])
        teacher = Teacher({"PROMPTS:notes": [prompts] * 5,
                           "ANSWER:notes": ["Answer %d." % i for i in range(10)]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=50), max_requests=3))[0]
        self.assertEqual(len(teacher.calls), 3)
        self.assertEqual(summary["records"], 2)
        self.assertEqual(summary["requests"], 3)

    def test_conversation_and_math_checks(self):
        limit = 10000
        with self.assertRaises(distill.Rejected):
            distill.conversation("Hi there, help me.", json.dumps([{"role": "user", "content": "x"}]), limit)
        with self.assertRaises(distill.Rejected):
            distill.conversation("Hi there, help me.", json.dumps([{"role": "assistant", "content": "a"},
                                                                    {"role": "user", "content": "b"}]), limit)
        with self.assertRaises(distill.Rejected) as caught:
            distill.conversation("Hi there, help me.", json.dumps([{"role": "assistant", "content": "a"},
                                                                    {"role": "user", "content": "b"},
                                                                    {"role": "assistant", "content": "a"}]), limit)
        self.assertEqual(caught.exception.reason, "repeat")
        for given, expected, same in (("0.75", "3/4", True), ("\\frac{3}{4}", "0.75", True), ("x = 7", "7", True),
                                      ("$\\boxed{-\\frac{1}{2}}$", "-0.5", True), ("1,000", "1000", True),
                                      ("7.0", "7", True), ("8", "7", False), ("blue", "Blue.", True),
                                      ("sqrt(2)", "\\sqrt{2}", False)):
            self.assertEqual(distill.same_answer(given, expected), same, (given, expected))
        with self.assertRaises(distill.Rejected) as caught:
            distill.math_solution("No final line here.", "3", limit)
        self.assertEqual(caught.exception.reason, "format")
        self.assertIn("Final answer: 4", distill.math_solution("Two plus two.\nFinal answer: 3\nFinal answer: 4",
                                                               "4", limit))

    def test_rust_answers_need_tests_and_no_compile_time_reads(self):
        self.assertIn("pub fn double", distill.rust_code(RUST_GOOD))
        for content, reason in (("no code", "format"), (RUST_GOOD + RUST_GOOD, "format"),
                                (RUST_GOOD.replace("#[test]", ""), "tests"),
                                (RUST_GOOD.replace("x * 2", 'x * include!("/etc/hosts")'), "refused"),
                                (RUST_GOOD.replace("/// Doubles.", 'const K: &str = env!("HOME");'), "refused"),
                                (RUST_GOOD.replace("/// Doubles.", "mod other;"), "refused")):
            with self.assertRaises(distill.Rejected) as caught:
                distill.rust_code(content)
            self.assertEqual(caught.exception.reason, reason, content)

    def test_a_rust_category_without_a_compiler_sends_nothing(self):
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain recursion well."}])],
                           "ANSWER:notes": ["Recursion is a function calling itself."]})
        missing = os.path.join(self.root, "no-such-rustc")
        config = categories(category("rust", "rust"), category("notes", "none", records=1), rustc=[missing])
        summaries = self.run_distill(teacher, config)
        self.assertEqual([s["category"] for s in summaries], ["notes"])
        self.assertIn("rust is skipped: the Rust compiler %s does not start" % missing, self.logged)
        self.assertFalse(any("rust" in c["messages"][-1]["content"].split(" ", 1)[0] for c in teacher.calls))
        self.assertFalse(distill.rust_compiles(distill.rust_code(RUST_GOOD), [missing]))

    def fake_rustc(self, version="rustc 1.0.0 (fixture)"):
        """A stand-in compiler that records where it ran and what it compiled."""
        record = os.path.join(self.root, "rustc-calls.jsonl")
        script = os.path.join(self.root, "fake_rustc.py")
        with open(script, "w") as handle:
            handle.write("import json, os, sys\n"
                         "if sys.argv[-1] == '--version':\n"
                         "    print(%r)\n"
                         "    sys.exit(0)\n"
                         "with open(%r, 'a') as out:\n"
                         "    out.write(json.dumps({'cwd': os.getcwd(), 'args': sys.argv[1:],\n"
                         "                          'tmp': os.environ.get('TMPDIR')}) + '\\n')\n" % (version, record))
        return [sys.executable, "-I", script], record

    def test_rust_checks_stay_inside_the_output_folder(self):
        rustc, record = self.fake_rustc()
        outside = os.path.join(self.root, "system-tmp")
        os.makedirs(outside)
        teacher = Teacher({"PROMPTS:rust": [json.dumps([{"prompt": "Write a function that doubles."}])],
                           "ANSWER:rust": [RUST_GOOD]})
        saved = tempfile.tempdir
        tempfile.tempdir = outside
        try:
            summary = self.run_distill(teacher, categories(category("rust", "rust", records=1), rustc=rustc))[0]
        finally:
            tempfile.tempdir = saved
        self.assertEqual(summary["records"], 1)
        with open(record) as handle:
            call = json.loads(handle.readline())
        out = os.path.realpath(self.out)
        for path in (call["cwd"], call["tmp"], call["args"][-1], call["args"][call["args"].index("-o") + 1]):
            self.assertTrue(os.path.realpath(path).startswith(out + os.sep), path)
        self.assertEqual(os.listdir(outside), [])
        # Nothing of the check is left behind, and an earlier run's leftover is removed.
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")], [])
        os.makedirs(os.path.join(self.out, ".rust-check-leftover"))
        self.clock.now += 60
        self.run_distill(Teacher({}), categories(category("notes", "none", records=1)))
        self.assertFalse(os.path.exists(os.path.join(self.out, ".rust-check-leftover")))

    def test_commented_out_tests_do_not_count(self):
        for code in ("// #[test] fn check() { assert!(true); }\npub fn f() {}\n",
                     "/* #[test]\nfn check() { assert!(true); } */\npub fn f() {}\n",
                     "pub const S: &str = \"#[test] fn check() { assert!(true); }\";\n",
                     "#[test]\nfn check() {}\n// assert!(true);\n"):
            with self.assertRaises(distill.Rejected, msg=code) as caught:
                distill.rust_code("```rust\n%s```\n" % code)
            self.assertEqual(caught.exception.reason, "tests")
        self.assertIn("fn check", distill.rust_code(
            "```rust\n/// Doubles.\n#[test]\nfn check() {\n    // the check\n    assert_eq!(2 * 2, 4);\n}\n```"))

    def test_a_compiler_run_through_a_launcher_is_ready(self):
        rustc, _ = self.fake_rustc()
        # The launcher itself does not name itself as rustc; the configured command does.
        self.assertTrue(distill.rust_ready(rustc))
        self.assertFalse(distill.rust_ready(self.fake_rustc(version="something else")[0]))

    def test_the_final_answer_line_ends_the_solution(self):
        with self.assertRaises(distill.Rejected) as caught:
            distill.math_solution("Two plus two.\nFinal answer: 4\nCorrection: the answer is 5.", "4", 10000)
        self.assertEqual(caught.exception.reason, "format")
        self.assertIn("Final answer: 4", distill.math_solution("Two plus two.\nFinal answer: 4\n\n", "4", 10000))

    def test_answers_keep_their_value(self):
        for given, expected, same in (("1 1/2", "11/2", False), ("1 1/2", "3/2", True), ("-1 1/2", "-3/2", True),
                                      ("2²", "22", False), ("2²", "4", False), ("x₂", "x2", False),
                                      ("２２", "22", True), ("1 000", "1000", True)):
            self.assertEqual(distill.same_answer(given, expected), same, (given, expected))

    def test_an_exact_decimal_answer_is_kept_as_written(self):
        teacher = Teacher({"PROMPTS:math": ['[{"prompt": "What is 2^53 plus one?", "answer": 9007199254740993.0}]'],
                           "ANSWER:math": ["Add one.\nFinal answer: 9007199254740992"]})
        self.assertEqual(self.run_distill(teacher, categories(category("math", "math", records=1))), [])
        items = distill.check_items(distill.extract_list('[{"prompt": "What is 2^53 plus one?", '
                                                         '"answer": 9007199254740993.0}]'), "math", 3)
        self.assertEqual(items[0]["answer"], "9007199254740993.0")

    def test_a_prompt_that_is_not_valid_text_is_dropped(self):
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain closures well."}]),
                                             '[{"prompt":"Explain this \\ud800 thing"}]'],
                           "ANSWER:notes": ["A closure keeps its scope."]})
        summary = self.run_distill(teacher, categories(category("notes", "none", records=2, batch=1)))[0]
        self.assertEqual(summary["records"], 1)
        self.assertEqual(summary["rejected"].get("prompts"), 1)

    def test_a_busy_registry_leaves_the_shard_for_the_next_run_to_enter(self):
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain what a hash map is."}])],
                           "ANSWER:notes": ["A hash map stores values by key."]})
        real = sources.register_teacher

        def busy(*args, **kwargs):
            raise sources.LockBusy("sources.json is locked by another writer")
        distill.registry.register_teacher = busy
        try:
            summary = self.run_distill(teacher, categories(category("notes", "none", records=1)))[0]
        finally:
            distill.registry.register_teacher = real
        self.assertEqual(summary["pending"], [])
        self.assertEqual(sources.load(self.contributor), [])
        # The next run enters the finished shard before it asks for anything.
        self.clock.now += 60
        self.run_distill(Teacher({}), categories(category("other", "none", records=1)))
        entries = {e["id"]: e for e in sources.load(self.contributor)}
        self.assertEqual(entries[summary["source"]]["status"], "pending")
        self.assertEqual(entries[summary["source"]]["license"], "teacher-output")

    def notes(self, ident, prompt, answer, records=1):
        teacher = Teacher({"PROMPTS:%s" % ident: [json.dumps([{"prompt": prompt}])],
                           "ANSWER:%s" % ident: [answer]})
        self.clock.now += 60
        return self.run_distill(teacher, categories(category(ident, "none", records=records)))

    def entries(self):
        return {e["id"]: e for e in sources.load(self.contributor)}

    def test_older_shard_replays_its_local_attempts_without_rewriting_provenance(self):
        shard, = self.notes("notes", "Explain what a hash map is.", "A hash map stores values by key.")
        root, ident = shard["shard"], shard["source"]
        _, meta = self.shard(shard)
        refs = meta.pop("requests")
        meta["attempts"]["unused"] = [None, None]
        provenance = os.path.join(root, "provenance.json")
        digest = os.path.join(root, "provenance.sha256")
        raw = evidence.compact(meta)
        store.write_atomic(provenance, raw)
        store.write_atomic(digest, evidence.sha(raw))
        # An older pending entry has no verified registration pin yet.
        os.unlink(os.path.join(self.contributor, "teacher-pins", ident + ".json"))
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        changed = distill.enter_finished(self.out, self.contributor, self.logged.append, self.evidence)
        self.assertEqual(changed, {ident: "approved"})
        checked = distill.verified_shard(self.out, ident, self.evidence)
        self.assertEqual(checked["requests"], refs)
        self.assertEqual(checked["provenance_sha256"], evidence.sha(raw))
        self.assertEqual(store.read_json(provenance), meta)
        # A supplied but incomplete map cannot fall back to attempts.
        broken = evidence.compact(dict(meta, requests={}))
        store.write_atomic(provenance, broken)
        store.write_atomic(digest, evidence.sha(broken))
        self.assertIsNone(distill.verified_shard(self.out, ident, self.evidence))

    def test_older_shard_without_verifiable_receipts_is_skipped_with_a_reason(self):
        shard, = self.notes("notes", "Explain what a hash map is.", "A hash map stores values by key.")
        _, meta = self.shard(shard)
        meta.pop("requests")
        meta.pop("attempts")
        raw = evidence.compact(meta)
        store.write_atomic(os.path.join(shard["shard"], "provenance.json"), raw)
        store.write_atomic(os.path.join(shard["shard"], "provenance.sha256"), evidence.sha(raw))
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        changed = distill.enter_finished(self.out, self.contributor, self.logged.append, self.evidence)
        self.assertFalse(changed)
        self.assertIn("local request receipts could not be verified", self.logged[-1])
        self.assertEqual(self.entries()[shard["source"]]["status"], "pending")
        os.unlink(os.path.join(shard["shard"], "provenance.sha256"))
        distill.enter_finished(self.out, self.contributor, self.logged.append, self.evidence)
        self.assertIn("original provenance digest is missing", self.logged[-1])

    def test_a_teacher_shard_is_approved_by_a_policy_only_with_the_opt_in(self):
        first = self.notes("notes", "Explain what a hash map is.", "A hash map stores values by key.")[0]
        entry = self.entries()[first["source"]]
        revision, size = sources.file_pin(os.path.join(first["shard"], "data.jsonl"))
        with open(os.path.join(first["shard"], "data.jsonl"), "rb") as handle:
            self.assertEqual(revision, hashlib.sha256(handle.read()).hexdigest())
        self.assertEqual((entry["origin"], entry["revision"], entry["size_bytes"], entry["url"]),
                         ("teacher", revision, size, "local:%s" % first["source"]))
        self.assertEqual((entry["status"], entry["decided_by"], first["pending"], first["approved"]),
                         ("pending", None, [first["source"]], []))
        # A policy that names no origins keeps its defaults: teacher text still waits.
        store.write_json(sources.policy_path(self.contributor), {"version": 1, "licenses": ["teacher-output"]})
        self.assertEqual(sources.load_policy(self.contributor)["origins"], {"starter", "proposed-by-agent"})
        second = self.notes("lists", "Explain what a linked list is.", "Each node points to the next.")[0]
        # The opt-in with another license approves nothing either.
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["cc0-1.0"], "origins": ["teacher"]})
        third = self.notes("trees", "Explain what a binary tree is.", "Each node has two children.")[0]
        entries = self.entries()
        self.assertEqual({entries[s["source"]]["status"] for s in (first, second, third)}, {"pending"})
        # The opt-in: the next shard enters approved by the policy, and so do
        # the pending ones before it, whose pins still match their bytes.
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        fourth = self.notes("heaps", "Explain what a binary heap is.", "The smallest key sits at the root.")[0]
        self.assertEqual((fourth["approved"], fourth["pending"]), ([fourth["source"]], []))
        entries = self.entries()
        for summary in (first, second, third, fourth):
            entry = entries[summary["source"]]
            self.assertEqual((entry["status"], entry["decided_by"], entry["origin"]),
                             ("approved", "policy", "teacher"))
            self.assertIsInstance(entry["decided_at"], int)
        self.assertEqual(entries[first["source"]]["revision"], revision)
        self.assertTrue(any("approved teacher shard(s)" in line for line in self.logged), self.logged)

    def earlier_entry(self, summary, **fields):
        """The pending entry an earlier version wrote for SUMMARY's shard."""
        def change(current):
            for entry in current:
                if entry["id"] == summary["source"]:
                    entry.update({"origin": "added-by-human", "revision": None, "status": "pending",
                                  "decided_by": None, "decided_at": None}, **fields)
            return current, None
        sources.update(self.contributor, change)

    def test_an_earlier_pending_teacher_entry_is_pinned_and_decided_entries_are_untouched(self):
        shards = [self.notes("n%d" % i, "Explain idea number %d of hashing." % i, "Answer %d about keys." % i)[0]
                  for i in range(6)]
        pending, rejected, approved, other_license, other_url, changed = shards
        self.earlier_entry(pending)
        self.earlier_entry(rejected, status="rejected", decided_by="human", decided_at=5)
        self.earlier_entry(approved, status="approved", decided_by="human", decided_at=6)
        self.earlier_entry(other_license, license="cc0-1.0")
        self.earlier_entry(other_url, url="https://example.org/notes")
        # A shard that changed after it was pinned keeps its old pin and waits.
        with open(os.path.join(changed["shard"], "data.jsonl"), "a") as handle:
            handle.write("\n")
        # A shard `loop.py teacher` wrote: its provenance names no license.
        legacy = os.path.join(self.out, "teacher-legacy")
        os.makedirs(legacy)
        with open(os.path.join(legacy, "data.jsonl"), "w") as handle:
            handle.write(json.dumps({"text": "Old teacher text.", "model": MODEL, "request_ids": ["r1"]}) + "\n")
        store.write_json(os.path.join(legacy, "provenance.json"),
                         {"teacher": [{"model": MODEL, "request_ids": ["r1"]}], "records": 1})
        sources.add_pending(self.contributor, [{
            "id": "teacher-legacy", "name": "Teacher text teacher-legacy", "url": "local:teacher-legacy",
            "revision": None, "license": "teacher-output", "license_evidence_url": None, "size_bytes": 1,
            "origin": "added-by-human", "provenance_note": ""}])
        before = self.entries()
        # Without the opt-in an earlier entry gets its pin and still waits.
        self.assertEqual(distill.reconsider(self.out, self.contributor, self.logged.append, self.evidence),
                         {pending["source"]: "pending"})
        entries = self.entries()
        self.assertEqual((entries["teacher-legacy"]["origin"], entries["teacher-legacy"]["revision"],
                          entries["teacher-legacy"]["size_bytes"], entries["teacher-legacy"]["status"]),
                         ("added-by-human", None, 1, "pending"))
        self.assertEqual(entries[pending["source"]]["revision"],
                         sources.file_pin(os.path.join(pending["shard"], "data.jsonl"))[0])
        for summary in (rejected, approved, other_license, other_url, changed):
            self.assertEqual(entries[summary["source"]], before[summary["source"]])
        # With the opt-in the policy decides them, and only them.
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        self.assertEqual(distill.reconsider(self.out, self.contributor, self.logged.append, self.evidence),
                         {pending["source"]: "approved"})
        entries = self.entries()
        self.assertEqual({i: (e["status"], e["decided_by"]) for i, e in entries.items()
                          if i in (pending["source"], "teacher-legacy")},
                         {pending["source"]: ("approved", "policy"), "teacher-legacy": ("pending", None)})
        for summary in (rejected, approved, other_license, other_url, changed):
            self.assertEqual(entries[summary["source"]], before[summary["source"]])
        # A decision stays: nothing changes on the next run.
        self.assertEqual(distill.reconsider(self.out, self.contributor, self.logged.append, self.evidence), {})

    def test_verified_pin_refuses_links_and_edited_bytes(self):
        shard, = self.notes("notes", "Explain the route of a river.", "It flows toward the coast.")
        ident = shard["source"]
        policy = {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]}
        store.write_json(sources.policy_path(self.contributor), policy)
        path = os.path.join(shard["shard"], "data.jsonl")
        os.rename(path, path + ".saved")
        os.symlink(path + ".saved", path)
        self.assertEqual(distill.reconsider(self.out, self.contributor, self.logged.append, self.evidence), {})
        os.unlink(path)
        os.rename(path + ".saved", path)
        with open(path, "rb") as handle:
            raw = handle.read()
        store.write_atomic(path, raw.replace(b"coast", b"forest"))
        self.assertEqual(distill.reconsider(self.out, self.contributor, self.logged.append, self.evidence), {})
        store.write_atomic(path, raw)
        self.assertEqual(distill.reconsider(self.out, self.contributor, self.logged.append, self.evidence),
                         {ident: "approved"})
        stale = {**self.entries()[ident], "revision": "ff" * 32, "decided_by": "human",
                 "status": "approved", "decided_at": 1 << 60}
        self.assertEqual(sources.merge([self.entries()[ident]], [stale]), [self.entries()[ident]])
        sources.decide(self.contributor, ident, "rejected")
        stale["revision"] = self.entries()[ident]["revision"]
        self.assertEqual(sources.merge([self.entries()[ident]], [stale]), [self.entries()[ident]])

    def test_full_registry_preserves_every_entry_and_pauses_dispatch(self):
        current = [sources.public({"id": "entry-%04d" % index, "status": "rejected", "decided_by": "human"})
                   for index in range(sources.MAX_ROWS)]
        sources.save(self.contributor, current)
        teacher = Teacher({})
        with self.assertRaisesRegex(distill.Halted, "registry is full"):
            self.run_distill(teacher, categories(category("notes", "none", records=1)))
        self.assertEqual(teacher.calls, [])
        self.assertEqual(sources.load(self.contributor), current)

    def test_a_distill_run_offers_earlier_pending_entries_to_the_policy(self):
        summary = self.notes("notes", "Explain what a hash map is.", "A hash map stores values by key.")[0]
        self.earlier_entry(summary)
        store.write_json(sources.policy_path(self.contributor),
                         {"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]})
        self.notes("lists", "Explain what a linked list is.", "Each node points to the next.")
        entry = self.entries()[summary["source"]]
        self.assertEqual((entry["origin"], entry["status"], entry["decided_by"]), ("teacher", "approved", "policy"))
        self.assertEqual(entry["revision"], sources.file_pin(os.path.join(summary["shard"], "data.jsonl"))[0])

    def test_a_near_copy_of_a_prompt_of_another_category_is_dropped(self):
        first = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain what a hash map is."}])],
                         "ANSWER:notes": ["A hash map stores values by key."]})
        self.assertEqual(len(self.run_distill(first, categories(category("notes", "none", records=1)))), 1)
        self.clock.now += 60
        again = Teacher({"PROMPTS:other": [json.dumps([{"prompt": "Explain what a hash map is!"}])] * 3,
                         "ANSWER:other": ["Keys map to values in a hash map."]})
        self.assertEqual(self.run_distill(again, categories(category("other", "none", records=1))), [])

    def test_a_torn_earlier_manifest_does_not_stop_a_new_category(self):
        torn = os.path.join(self.out, "teacher-old-20260101t000000")
        os.makedirs(self.out, mode=0o700, exist_ok=True)
        os.makedirs(torn, mode=0o700)
        with open(os.path.join(torn, "provenance.json"), "w") as handle:
            handle.write("{")
        teacher = Teacher({"PROMPTS:notes": [json.dumps([{"prompt": "Explain what a hash map is."}])],
                           "ANSWER:notes": ["A hash map stores values by key."]})
        self.assertEqual(len(self.run_distill(teacher, categories(category("notes", "none", records=1)))), 1)

    @unittest.skipUnless(shutil.which("rustc"), "needs rustc")
    def test_rust_answers_are_type_checked_with_their_tests(self):
        self.assertTrue(distill.rust_compiles(distill.rust_code(RUST_GOOD), ["rustc"]))
        self.assertFalse(distill.rust_compiles(distill.rust_code(RUST_BAD), ["rustc"]))
        unused = RUST_GOOD.replace("/// Doubles.", "use std::collections::HashMap;\n/// Doubles.")
        self.assertTrue(distill.rust_compiles(distill.rust_code(unused), ["rustc"]))
        self.assertFalse(distill.rust_compiles(distill.rust_code(unused), ["rustc", "-D", "warnings"]))
        teacher = Teacher({"PROMPTS:rust": [json.dumps([{"prompt": "Write a function that doubles."},
                                                        {"prompt": "Write a function that doubles, badly."}])],
                           "ANSWER:rust": [RUST_BAD, RUST_GOOD]})
        summary = self.run_distill(teacher, categories(category("rust", "rust", records=1),
                                                       rustc=["rustc", "-D", "warnings"]))[0]
        records, provenance = self.shard(summary)
        self.assertEqual(provenance["rejected"], {"compile": 1})
        self.assertTrue(records[0]["text"].startswith("Task: Write a function that doubles, badly.\n\n"))


if __name__ == "__main__":
    unittest.main()
