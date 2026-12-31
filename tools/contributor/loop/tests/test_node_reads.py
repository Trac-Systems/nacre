"""Paged node reads: fixed queries, complete pages, exact arguments."""

import base64
import json
import types
import unittest
from unittest.mock import patch

from contributor_loop import node

AT = {"network": 1, "fork": 0, "height": "3", "block_id": "ab" * 32}
COMMIT = "cd" * 32


class Pages:
    """A fake `nacre --json` runner serving one page per cursor."""

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, command, **kwargs):
        args = command[4:]
        self.calls.append(args)
        cursor = args[args.index("--cursor") + 1] if "--cursor" in args else None
        data = self.pages[cursor]
        return types.SimpleNamespace(stdout=json.dumps({"ok": True, "data": data}).encode(), returncode=0)


def metric(name):
    return {"at": AT, "name": name, "value": "1", "unit": "base-units"}


class NodeReadsTest(unittest.TestCase):
    def client(self, pages):
        runner = Pages(pages)
        return node.Node("nacre", "/data", runner=runner), runner

    def test_command_budget_limits_all_pages_and_restores_the_default_after_timeout(self):
        timeouts = []
        elapsed = 0

        def run(command, **kwargs):
            nonlocal elapsed
            timeouts.append(kwargs["timeout"])
            elapsed += 4
            page = {"items": [], "next_cursor": str(elapsed)}
            return types.SimpleNamespace(stdout=json.dumps({"ok": True, "data": page}).encode(), returncode=0)

        client = node.Node("nacre", "/data", timeout=10, runner=run)
        with patch.object(node, "time", types.SimpleNamespace(monotonic=lambda: elapsed)):
            with self.assertRaisesRegex(node.NodeError, "timeout"), node.command_budget(7):
                client.trials()
            client.head()
        self.assertEqual(timeouts, [7, 3, 10])

    def test_results_use_the_commit_option_and_follow_every_page(self):
        client, runner = self.client({None: {"items": [metric("public.gain")], "next_cursor": "p2"},
                                      "p2": {"items": [metric("public.payment")], "next_cursor": None}})
        self.assertEqual([item["name"] for item in client.results(COMMIT)], ["public.gain", "public.payment"])
        self.assertEqual(runner.calls, [["work", "results", "--commit", COMMIT],
                                        ["work", "results", "--commit", COMMIT, "--cursor", "p2"]])

    def test_release_status_keeps_its_positional_id(self):
        client, runner = self.client({None: {"phase": "registered"}})
        client.release_status(COMMIT)
        self.assertEqual(runner.calls, [["work", "release-status", COMMIT, "--source", "head"]])

    def test_repeated_cursor_malformed_items_and_page_limits_fail_explicitly(self):
        cases = (
            ({None: {"items": [], "next_cursor": "p"}, "p": {"items": [], "next_cursor": "p"}}, "stale-cursor"),
            ({None: {"items": [{"name": "public.gain"}], "next_cursor": None}}, "bad-reply"),
            ({None: {"items": "none", "next_cursor": None}}, "bad-reply"),
            ({None: {"items": [], "next_cursor": ""}}, "stale-cursor"),
        )
        for pages, code in cases:
            client, _ = self.client(pages)
            with self.subTest(code=code), self.assertRaises(node.NodeError) as caught:
                client.results(COMMIT)
            self.assertEqual(caught.exception.code, code)
        endless = {None: {"items": [], "next_cursor": "c0"}}
        endless.update({"c%d" % i: {"items": [], "next_cursor": "c%d" % (i + 1)} for i in range(node.MAX_PAGES + 1)})
        client, runner = self.client(endless)
        with self.assertRaises(node.NodeError) as caught:
            client.trials()
        self.assertEqual(caught.exception.code, "limit-exceeded")
        self.assertEqual(len(runner.calls), node.MAX_PAGES)

    def test_trials_need_every_deadline_field(self):
        deadline = {"anchor": "ef" * 32, "start": "4", "trial": "0", "seal": "5", "draw_height": "8",
                    "first": "11", "last": "21"}
        client, _ = self.client({None: {"items": [deadline], "next_cursor": None}})
        self.assertEqual(client.trials(), [deadline])
        partial = dict(deadline)
        del partial["seal"]
        client, _ = self.client({None: {"items": [partial], "next_cursor": None}})
        with self.assertRaises(node.NodeError):
            client.trials()



class Objects:
    """A fake runner serving `jobs read` slices of stored objects, and one error envelope."""

    def __init__(self, objects, error=None):
        self.objects = objects
        self.error = error

    def __call__(self, command, **kwargs):
        args = command[4:]
        if self.error is not None:
            return types.SimpleNamespace(stdout=json.dumps({"ok": False, "error": self.error}).encode(), returncode=1)
        ident = args[args.index("--id") + 1]
        offset, length = int(args[args.index("--offset") + 1]), int(args[args.index("--length") + 1])
        raw = self.objects[ident][offset:offset + length]
        data = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        return types.SimpleNamespace(stdout=json.dumps({"ok": True, "data": data}).encode(), returncode=0)


def verdict_job(kind="Verdict", body=None, at=AT, declared=None, parts="1"):
    body = body if body is not None else json.dumps({"at": AT, "valid": True, "detail": "ok"}).encode()
    digest = node.api_digest(kind, body)
    descriptor = json.dumps({"kind": kind, "at": at, "parts": parts,
                             "bytes": str(len(body) if declared is None else declared), "digest": digest}).encode()
    ident = node.api_digest("Artifact", descriptor)
    status = {"state": "complete", "at": AT, "result": {"type": "Artifact", "id": ident, "bytes": str(len(descriptor))}}
    return status, {ident: descriptor, digest: body}


class ArtifactReadTest(unittest.TestCase):
    def test_a_verdict_is_read_only_through_its_typed_descriptor(self):
        status, objects = verdict_job()
        client = node.Node("nacre", "/data", runner=Objects(objects))
        self.assertIs(client.artifact(status)["valid"], True)
        other = dict(AT, height="4")
        for case in (verdict_job(kind="Output"), verdict_job(declared=1), verdict_job(at=other),
                     verdict_job(parts="0")):
            client = node.Node("nacre", "/data", runner=Objects(case[1]))
            with self.subTest(case=case[0]), self.assertRaises(ValueError):
                client.artifact(case[0])
        # A body that differs from its typed digest, or a descriptor that differs from the result reference.
        status, objects = verdict_job()
        digest = json.loads(objects[status["result"]["id"]])["digest"]
        objects[digest] = objects[digest].replace(b"true", b"null")
        with self.assertRaises(ValueError):
            node.Node("nacre", "/data", runner=Objects(objects)).artifact(status)
        status, objects = verdict_job()
        objects[status["result"]["id"]] = objects[status["result"]["id"]].replace(b'"1"', b'"2"')
        with self.assertRaises(ValueError):
            node.Node("nacre", "/data", runner=Objects(objects)).artifact(status)

    def test_an_invalid_error_code_is_a_malformed_reply(self):
        for code in ([], "", "Not Found", 7, "x" * 65):
            client = node.Node("nacre", "/data", runner=Objects({}, error={"code": code, "message": "m"}))
            with self.subTest(code=code), self.assertRaises(node.NodeError) as caught:
                client.head()
            self.assertEqual(caught.exception.code, "bad-reply")
            self.assertIsInstance(str(caught.exception), str)
        client = node.Node("nacre", "/data", runner=Objects({}, error={"code": "not-found", "message": []}))
        with self.assertRaises(node.NodeError) as caught:
            client.head()
        self.assertEqual(caught.exception.code, "not-found")

    def test_recovery_lookup_never_signs(self):
        runner = Pages({None: {}})
        client = node.Node("nacre", "/data", runner=runner)
        client.commit_prepare("REF", sign=True, recover=True)
        self.assertEqual(runner.calls, [["work", "commit-prepare", "--payload", "REF", "--recover"]])


if __name__ == "__main__":
    unittest.main()


class CapacityReadTest(unittest.TestCase):
    def checked_client(self, changed=None, head=AT):
        raw = (b"\x01\x00" + (1).to_bytes(4, "little") + bytes(4)
               + bytes.fromhex(AT["block_id"]) + (3).to_bytes(8, "little") + bytes(32))
        model = base64.urlsafe_b64encode(raw).decode().rstrip("=")
        rules = "ac" * 32
        prices = dict.fromkeys(map(str, range(48)), "1") | {"start": "4", "trial": "0"}
        capacity = {"version": 1, "phase": "next", "point": AT, "rules": rules, "release": raw.hex(),
                    "scales": dict.fromkeys(("score", "data", "positions", "registration"), {}),
                    "limits": dict.fromkeys(map(str, range(21)), "1"), "prices": prices, "one_unit_limits": None}
        changed = dict(changed or {})
        if "prices" in changed:
            changed["prices"] = prices | changed["prices"]
        calls = []

        def runner(command, **_):
            args = command[4:]
            calls.append(args)
            data = {
                ("chain", "head"): head,
                ("work", "edit-activity"): {"items": [{"header": {"at": AT, "rules": rules, "model": "00" * 32,
                                                                "next": {"start": "4", "trial": "0"}}}],
                                            "next_cursor": None},
                ("work", "edit-capacity"): capacity | changed,
            }[tuple(args[:2])]
            return types.SimpleNamespace(stdout=json.dumps({"ok": True, "data": data}).encode(), returncode=0)

        return node.Node("nacre", "/data", runner=runner), model, calls

    def test_capacity_reads_once_with_the_exact_point_grants_and_room(self):
        client, model, calls = self.checked_client()
        grant = {"work": "11" * 32, "filing": "22" * 32}
        room = {"memory_bytes": "10", "storage_bytes": "20", "device_millis": "30", "evaluation_millis": "1"}
        document = client.edit_capacity(AT, grant, room, model)
        self.assertEqual(document["point"], AT)
        self.assertEqual(calls, [
            ["work", "edit-activity", "--source", "head", "--after", "3"],
            ["work", "edit-capacity", "--at", node.encode(AT), "--work", grant["work"],
             "--filing", grant["filing"], "--room", node.encode(room)],
            ["chain", "head"],
        ])

    def test_capacity_refuses_mismatched_rules_release_trial_or_new_head(self):
        another = dict(AT, block_id="dd" * 32)
        cases = (({"rules": "ff" * 32}, AT, "unverified"),
                 ({"release": "00" * 82}, AT, "unverified"),
                 ({"prices": {"start": "4", "trial": "1"}}, AT, "unverified"),
                 (None, another, "wrong-branch"))
        for changed, head, code in cases:
            client, model, calls = self.checked_client(changed, head)
            with self.subTest(code=code, changed=changed), self.assertRaises(node.NodeError) as error:
                client.edit_capacity(AT, {"work": "11" * 32, "filing": "22" * 32}, {}, model)
            self.assertEqual(error.exception.code, code)
            self.assertEqual(sum(call[:2] == ["work", "edit-capacity"] for call in calls), 1)
