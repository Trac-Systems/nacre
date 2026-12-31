"""Model requests through the local node, against a stand-in `nacre` binary only."""

import json
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from contributor_loop import chat, distill, evidence  # noqa: E402

MODEL_A = "example-model-a"
MODEL_B = "example-org/example-model-b"
# The node's run identifier: letters, digits and - _ . : up to 256 bytes.
NODE_IDENTIFIER = re.compile(r"[A-Za-z0-9_.:-]{1,256}")


def selection(steering="auto", planners=(MODEL_A, MODEL_B), teachers=(MODEL_A,), configured=True):
    return {"configured": configured,
            "models": [{"id": MODEL_A, "roles": ["contributor", "teacher"], "max_in_flight": 1},
                       {"id": MODEL_B, "roles": ["contributor"], "max_in_flight": 2}],
            "steering": steering, "planners": list(planners), "teachers": list(teachers)}


class Agent:
    """A stand-in node binary and its state file."""

    def __init__(self, test, **state):
        self.root = tempfile.mkdtemp(prefix="agent-test-")
        test.addCleanup(shutil.rmtree, self.root, True)
        self.state_file = os.path.join(self.root, "agent-state.json")
        self.write(dict({"selection": selection(), "replies": {}}, **state))
        self.binary = os.path.join(self.root, "nacre")
        with open(self.binary, "w") as handle:
            handle.write('#!/bin/sh\nMOCK_AGENT_STATE="%s" exec "%s" -I "%s" "$@"\n'
                         % (self.state_file, sys.executable, os.path.join(HERE, "mock_agent.py")))
        os.chmod(self.binary, 0o700)
        self.data = os.path.join(self.root, "data")
        os.makedirs(self.data, mode=0o700)
        self.state_dir = os.path.join(self.root, "state")
        os.makedirs(self.state_dir)

    def write(self, state):
        with open(self.state_file, "w") as handle:
            json.dump(state, handle)

    def read(self):
        with open(self.state_file) as handle:
            return json.load(handle)

    def update(self, **fields):
        self.write(dict(self.read(), **fields))

    def calls(self):
        return self.read().get("calls", [])

    def client(self, **kwargs):
        return chat.Client(self.binary, self.data, self.state_dir, **kwargs)


class SelectionTest(unittest.TestCase):
    def test_the_list_and_the_steering_choice_come_from_the_node(self):
        agent = Agent(self)
        chosen = agent.client().selection()
        self.assertTrue(chosen.configured)
        self.assertEqual(chosen.steering, "auto")
        self.assertEqual(chosen.planners, (MODEL_A, MODEL_B))
        self.assertEqual(chosen.teachers, (MODEL_A,))
        self.assertEqual(chosen.order("contributor"), (MODEL_A, MODEL_B))
        self.assertEqual(chosen.order("interactive"), ())
        self.assertEqual(agent.calls(), [{"op": "models", "data": agent.data, "job": None}])
        self.assertIn("contributor %s, %s" % (MODEL_A, MODEL_B), chosen.summary())

    def test_without_models_json_nothing_is_offered(self):
        agent = Agent(self, selection=selection(planners=(), teachers=(), configured=False))
        chosen = agent.client().selection()
        self.assertFalse(chosen.configured)
        self.assertEqual((chosen.planners, chosen.teachers), ((), ()))
        self.assertIn("the built-in model client is off", chosen.summary())

    def test_a_refused_list_is_an_access_error_with_the_node_text(self):
        agent = Agent(self, selection={"error": "invalid-argument"})
        with self.assertRaises(chat.AccessError) as caught:
            agent.client().selection()
        self.assertIn("invalid-argument: The node refused", str(caught.exception))

    def test_malformed_values_from_the_node_are_not_taken(self):
        chosen = chat.Selection({"configured": True, "steering": "x y", "planners": ["auto", "a b", MODEL_A, 7],
                                 "teachers": None})
        self.assertEqual((chosen.steering, chosen.planners, chosen.teachers), ("auto", (MODEL_A,), ()))
        with self.assertRaises(chat.AccessError):
            chat.Selection([])

    def test_a_missing_binary_or_a_reply_without_json_is_an_access_error(self):
        agent = Agent(self)
        with self.assertRaises(chat.AccessError):
            chat.Client(os.path.join(agent.root, "missing"), agent.data, agent.state_dir).selection()
        with open(agent.binary, "w") as handle:
            handle.write("#!/bin/sh\necho not json\nexit 3\n")
        with self.assertRaises(chat.AccessError) as caught:
            agent.client().selection()
        self.assertIn("exited 3 without a JSON reply", str(caught.exception))


class CompleteTest(unittest.TestCase):
    def test_confirmed_capacity_refusal_releases_the_prompt_for_a_new_run(self):
        agent = Agent(self, replies={MODEL_A: [
            {"error": "limit-exceeded"}, {"content": "kept", "id": "chatcmpl-1"}]})
        client = agent.client(journal=evidence.Journal(agent.root, {"HOME": agent.root}, agent.data))
        messages = [{"role": "user", "content": "retry"}]
        with self.assertRaisesRegex(chat.AccessError, "limit-exceeded"):
            client.complete("teacher", MODEL_A, "teacher-full", 0, messages)
        self.assertEqual(client.complete("teacher", MODEL_A, "teacher-ready", 0, messages)["content"], "kept")

    def test_capacity_on_retry_preserves_an_earlier_uncertain_outcome(self):
        agent = Agent(self, replies={MODEL_A: [
            {"error": "unverified", "outcome": "open"}, {"error": "limit-exceeded"},
            {"content": "kept", "id": "chatcmpl-1"}]})
        client = agent.client(journal=evidence.Journal(agent.root, {"HOME": agent.root}, agent.data))
        messages = [{"role": "user", "content": "retry"}]
        for error in ("unverified", "limit-exceeded"):
            with self.assertRaisesRegex(chat.AccessError, error):
                client.complete("teacher", MODEL_A, "teacher-original", 0, messages)
        with self.assertRaisesRegex(chat.Unsendable, "unresolved outcome"):
            client.complete("teacher", MODEL_A, "teacher-new", 0, messages)
        reply = client.complete("teacher", MODEL_A, "teacher-original", 0, messages)
        self.assertEqual(reply["content"], "kept")
        self.assertEqual([call["job"]["run"] for call in agent.calls()], ["teacher-original"] * 3)

    def test_reply_limits_cover_both_streams_and_the_entire_envelope(self):
        agent = Agent(self)
        prefix = b'{"ok":true,"data":{}}'
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                padding = chat.MAX_REPLY_BYTES - (len(prefix) if stream == "stdout" else 0)
                for extra in (b"", b"x"):
                    with open(agent.binary, "w") as handle:
                        handle.write(f"#!{sys.executable}\nimport sys\n"
                                     f"sys.stdout.buffer.write({prefix!r})\n"
                                     f"sys.{stream}.buffer.write(b' ' * {padding} + {extra!r})\n")
                    if extra:
                        with self.assertRaisesRegex(chat.AccessError, "exceeded its byte limit"):
                            agent.client().selection()
                    else:
                        self.assertFalse(agent.client().selection().configured)

    @unittest.skipUnless(hasattr(os, "killpg"), "process groups")
    def test_a_signal_to_the_loops_process_group_lets_the_request_in_flight_finish(self):
        # A stop at the terminal or by the scheduler signals the loop's whole
        # process group. The node runs in a session of its own, so its request
        # finishes and its reply is read instead of the node dying of the signal.
        agent = Agent(self, replies={MODEL_A: [{"content": "kept", "id": "chatcmpl-9", "delay": 1.5}]})
        script = (
            "import json, signal, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from contributor_loop import chat\n"
            "signal.signal(signal.SIGTERM, lambda *_: None)\n"
            "client = chat.Client(sys.argv[2], sys.argv[3], sys.argv[4])\n"
            "reply = client.complete('teacher', sys.argv[5], 'teacher-signal', 0, [{'role': 'user', 'content': 'x'}])\n"
            "print(json.dumps(reply))\n")
        loop = subprocess.Popen([sys.executable, "-I", "-c", script, os.path.dirname(HERE), agent.binary, agent.data,
                                 agent.state_dir, MODEL_A], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        self.addCleanup(lambda: loop.poll() is None and loop.kill())
        deadline = time.time() + 30
        while not os.path.exists(agent.state_file + ".started") and time.time() < deadline:
            time.sleep(0.05)
        os.killpg(loop.pid, signal.SIGTERM)
        out, err = loop.communicate(timeout=30)
        self.assertEqual(loop.returncode, 0, err)
        self.assertEqual(json.loads(out)["content"], "kept")

    def test_a_job_larger_than_the_node_reads_is_not_sent(self):
        agent = Agent(self)
        with self.assertRaises(chat.Unsendable):
            agent.client().complete("teacher", MODEL_A, "teacher-big", 0,
                                    [{"role": "user", "content": "x" * chat.MAX_JOB_BYTES}])
        self.assertEqual(agent.calls(), [])

    def test_a_request_is_one_job_of_the_node_run(self):
        agent = Agent(self, replies={MODEL_B: [{"content": "first", "id": "chatcmpl-1"},
                                               {"content": "second", "id": "chatcmpl-2"}]})
        client = agent.client(timeout=90)
        run = chat.run_id("steer", "c000001-0123456789ab", MODEL_B)
        messages = [{"role": "user", "content": "plan"}]
        reply = client.complete("contributor", MODEL_B, run, 0, messages, max_tokens=64)
        self.assertEqual(reply, {"content": "first", "model": MODEL_B, "request_id": "chatcmpl-1"})
        reply = client.complete("contributor", MODEL_B, run, 1, messages)
        self.assertEqual(reply["request_id"], "chatcmpl-2")
        first, second = agent.calls()
        self.assertEqual((first["op"], first["data"]), ("contributor", agent.data))
        self.assertEqual(first["job"], {
            "run": run, "step": 0, "mode": "batch", "timeout_seconds": 90, "public_provenance": True,
            "chat": {"model": MODEL_B, "stream": False, "messages": messages, "max_tokens": 64}})
        self.assertNotIn("max_tokens", second["job"]["chat"])
        self.assertEqual(second["job"]["step"], 1)

    def test_a_reasoning_effort_is_passed_on_only_when_given(self):
        agent = Agent(self, replies={MODEL_A: [{"content": "x", "id": "chatcmpl-1"}]})
        client = agent.client()
        messages = [{"role": "user", "content": "t"}]
        client.complete("teacher", MODEL_A, "teacher-e-1", 0, messages, max_tokens=8, reasoning_effort="low")
        self.assertEqual(agent.calls()[0]["job"]["chat"]["reasoning_effort"], "low")
        for bad in ("", "two words", "x" * 33, 3):
            with self.assertRaises(chat.AccessError):
                client.complete("teacher", MODEL_A, "teacher-e-1", 1, messages, reasoning_effort=bad)
        self.assertEqual(len(agent.calls()), 1)

    def test_capacity_and_job_rule_refusals_are_told_apart(self):
        agent = Agent(self, replies={MODEL_A: [
            {"error": "unverified", "message": "Development capacity is unavailable."},
            {"error": "limit-exceeded"},
            {"error": "unverified", "message": "The job names no model with the needed role in models.json, "
                                               "or breaks a job rule."},
            {"error": "unverified", "message": "The development request did not produce a verified result."}]})
        client = agent.client()
        kinds = []
        for _ in range(4):
            with self.assertRaises(chat.AccessError) as caught:
                client.complete("teacher", MODEL_A, "teacher-k-1", 0, [{"role": "user", "content": "t"}])
            kinds.append((chat.capacity(caught.exception), chat.policy(caught.exception)))
        self.assertEqual(kinds, [(True, False), (True, False), (False, True), (False, False)])

    def test_a_retry_after_an_unverified_result_is_the_identical_job(self):
        # Against the node's replay rule: after an unknown outcome the
        # identical job is admitted again; after a reply the node refused as
        # final, the retry is refused by a job rule and a new run follows.
        unverified = {"error": "unverified", "message": "The development request did not produce a verified result."}
        agent = Agent(self, replies={MODEL_A: [dict(unverified, outcome="open"), {"content": "kept", "id": "chatcmpl-1"},
                                               dict(unverified, outcome="failed"),
                                               {"content": "next run", "id": "chatcmpl-2"}]})
        logged, slept = [], []
        config = {"max_requests": 10, "request_seconds": 60, "max_wait_seconds": 60, "pause_seconds": 0}
        session = distill.Session(agent.client(timeout=60), MODEL_A, "teacher-chat-1", config, sleep=slept.append,
                                  log=logged.append, rng=random.Random(1))
        messages = [{"role": "user", "content": "t"}]
        self.assertEqual(session.ask(messages, 64, "low")["content"], "kept")
        first, second = [c["job"] for c in agent.calls()]
        self.assertEqual(first, second)
        self.assertEqual((first["run"], first["step"]), (session.run(), 0))
        self.assertTrue(5 <= sum(slept) <= 6.25 and max(slept) <= chat.PAUSE_SECONDS, slept)
        # A failed attempt: the node refuses its retry before sending it.
        self.assertIsNone(session.ask([{"role": "user", "content": "u"}], 64, "low"))
        third, fourth = [c["job"] for c in agent.calls()[2:]]
        self.assertEqual(third, fourth)
        self.assertIn("teacher run 0 cannot continue at step 1; a new run follows", logged)
        self.assertEqual(session.ask([{"role": "user", "content": "v"}], 64, "low")["content"], "next run")
        self.assertEqual((agent.calls()[-1]["job"]["run"], agent.calls()[-1]["job"]["step"]), (session.run(), 0))
        self.assertNotEqual(session.run(), first["run"])

    def test_retry_waits_are_bounded_and_end_at_a_stop(self):
        rng = random.Random(7)
        waits = [chat.retry_seconds(retry, rng) for retry in range(8)]
        for retry, seconds in enumerate(waits[:3]):
            base = chat.RETRY_SECONDS * (1 << retry)
            self.assertTrue(base <= seconds <= base * 1.25, waits)
        self.assertLessEqual(max(waits), chat.MAX_RETRY_SECONDS)
        slept = []
        self.assertTrue(chat.pause(2.5, slept.append, lambda: False))
        self.assertEqual(slept, [1.0, 1.0, 0.5])
        slept = []
        self.assertFalse(chat.pause(20, slept.append, lambda: len(slept) >= 2))
        self.assertEqual(slept, [1.0, 1.0])

    def test_run_ids_fit_the_node_and_bind_one_model(self):
        for model in (MODEL_A, MODEL_B, "m" * 128):
            ident = chat.run_id("teacher", "teacher-" + "s" * 90, model)
            self.assertTrue(NODE_IDENTIFIER.fullmatch(ident), ident)
        self.assertNotEqual(chat.run_id("steer", "c1", MODEL_A), chat.run_id("steer", "c1", MODEL_B))
        self.assertEqual(chat.run_id("steer", "c1", MODEL_A), chat.run_id("steer", "c1", MODEL_A))

    def test_a_node_refusal_is_an_access_error(self):
        agent = Agent(self, replies={MODEL_A: [{"error": "limit-exceeded"}]})
        with self.assertRaises(chat.AccessError) as caught:
            agent.client().complete("teacher", MODEL_A, "teacher-x-1", 0, [{"role": "user", "content": "t"}])
        self.assertIn("limit-exceeded", str(caught.exception))

    def test_a_reply_the_loop_cannot_record_is_refused(self):
        agent = Agent(self, replies={MODEL_A: [{"content": "text", "id": "r" * 129},
                                               {"content": "text", "id": "bad id"},
                                               {"content": "text", "id": "r1", "model": MODEL_B},
                                               {"content": "", "id": "r2"}]})
        client = agent.client()
        messages = [{"role": "user", "content": "t"}]
        for step, error in enumerate((chat.Invalid, chat.Invalid, chat.AccessError, chat.AccessError)):
            with self.assertRaises(error):
                client.complete("teacher", MODEL_A, "teacher-y-%d" % step, 0, messages)

    def test_the_stop_file_and_bad_arguments_send_nothing(self):
        agent = Agent(self, replies={MODEL_A: [{"content": "text", "id": "r1"}]})
        client = agent.client()
        messages = [{"role": "user", "content": "t"}]
        for role, kwargs in (("interactive", {}), ("contributor", {"max_tokens": 0}),
                             ("contributor", {"max_tokens": True})):
            with self.assertRaises(chat.AccessError):
                client.complete(role, MODEL_A, "run-1", 0, messages, **kwargs)
        open(os.path.join(agent.state_dir, "STOP"), "w").close()
        with self.assertRaises(chat.Stopped):
            client.complete("contributor", MODEL_A, "run-1", 0, messages)
        self.assertEqual(agent.calls(), [])

    def test_the_loop_holds_no_model_client_of_its_own(self):
        # No HTTP client, no key and no models.json reader: the node does all of it.
        with open(chat.__file__) as handle:
            source = handle.read()
        for word in ("urllib", "http.client", "ssl", "socket", "Authorization", "key_file", "open(self.models"):
            self.assertNotIn(word, source)


if __name__ == "__main__":
    unittest.main()
