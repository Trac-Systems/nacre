import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import node as nodes  # noqa: E402
from data import Refused  # noqa: E402


class Calls:
    """A stand-in for the node CLI that records each call."""

    def __init__(self, approval):
        self.approval = approval
        self.calls = []

    def __call__(self, *args, check=True):
        self.calls.append(args)
        if args[:2] == ("node", "principal"):
            return {"ok": True, "data": {"principal": "p", "work_account": "aa" * 32,
                                         "work_approval": self.approval}}
        if args[:2] == ("work", "build"):
            return {"ok": True, "data": {"job_id": "b1" * 32}}
        if args[:2] == ("work", "check-local"):
            return {"ok": True, "data": {"job_id": "c1" * 32}}
        raise AssertionError(args)


def node(approval):
    client = nodes.Node.__new__(nodes.Node)
    client.cli = Calls(approval)
    client.stage_build = lambda raw, payload_id, approve: {"expiry": 9}
    client.principal = lambda: "p"
    client.wait = lambda job, timeout: {"state": "complete"}
    client.artifact = lambda status: (None, b"")
    return client


class BudgetTest(unittest.TestCase):
    def test_the_build_budget_follows_the_node_allowance_not_a_fixed_count(self):
        client = node({"height": "1", "expiry": "9", "requests_remaining": 3, "device_millis_remaining": "1"})
        client.build_and_check(b"x", b"\x01" * 32)
        build = next(call for call in client.cli.calls if call[:2] == ("work", "build"))
        agent = json.loads(build[build.index("--agent") + 1])
        self.assertEqual(agent["budget"]["requests"], 4294967295)

    def test_a_used_up_allowance_refuses_before_any_build(self):
        client = node({"height": "1", "expiry": "9", "requests_remaining": 0, "device_millis_remaining": "1"})
        with self.assertRaisesRegex(Refused, "used up"):
            client.build_and_check(b"x", b"\x01" * 32)
        self.assertNotIn(("work", "build"), [call[:2] for call in client.cli.calls])


if __name__ == "__main__":
    unittest.main()
