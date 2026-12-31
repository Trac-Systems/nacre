"""A stand-in for `nacre --json --data D ...` driven by a JSON state file.

MOCK_NACRE_STATE names the file. Every call is appended to its "calls" list.
State fields: height, model, trials, release (by commit), results, fail (by
operation: error code), jobs (by id: state).
"""
import base64
import fcntl
import hashlib
import json
import os
import struct
import sys

path = os.environ["MOCK_NACRE_STATE"]
args = sys.argv[1:]
assert args[0] == "--json" and args[1] == "--data", args
argv = args[3:]
operation = "/".join(argv[:2])
with open(path + ".lock", "a+") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    state = json.load(open(path))
    state.setdefault("calls", []).append(argv)

    def reply(data):
        json.dump(state, open(path, "w"))
        print(json.dumps({"ok": True, "data": data}))
        sys.exit(0)

    def error(code):
        json.dump(state, open(path, "w"))
        print(json.dumps({"ok": False, "error": {"code": code, "message": code, "hint": "", "deadline": None}}))
        sys.exit(3)

    if operation in state.get("fail", {}):
        error(state["fail"][operation])
    height = state["height"]
    at = {"network": 1, "fork": 0, "height": str(height), "block_id": "%064x" % height}
    manifest = hashlib.sha256(state["model"].encode()).digest()
    release = struct.pack("<HII", 1, 1, 0) + bytes.fromhex(at["block_id"]) + struct.pack("<Q", height) + manifest
    rules = "ad" * 32
    if operation == "wallet/session-status":
        reply({"approved_sessions": state.get("sessions", []), "session": state.get("session")})
    if operation == "chain/head":
        reply(at)
    if operation == "node/sync":
        reply({"job_id": "ab" * 32})
    if operation == "model/info":
        reply(base64.urlsafe_b64encode(release).decode().rstrip("="))
    if operation == "work/edit-activity":
        reply({"items": [{"header": {"at": at, "rules": rules, "model": manifest.hex(),
                                      "next": {"start": str(height + 1), "trial": "0"}}}],
               "next_cursor": None})
    if operation == "work/edit-capacity":
        reply({"version": 1, "phase": "next", "point": at, "rules": rules, "release": release.hex(),
               "scales": {str(i): 1 for i in range(4)}, "limits": {str(i): "1" for i in range(21)},
               "prices": {"start": str(height + 1), "trial": "0"} | {str(i): "1" for i in range(48)},
               "one_unit_limits": None})
    if operation == "chain/trials":
        start = height + 1
        reply({"items": [{"anchor": "cd" * 32, "start": str(start), "trial": "0", "seal": str(start + 1),
                          "draw_height": str(start + 4), "first": str(start + 7), "last": str(start + 17)}],
               "next_cursor": None})
    if operation == "node/principal":
        reply({"principal": "contributor", "work_account": "aa" * 32, "work_approval": state.get("work_approval")})
    if operation == "work/build":
        agent = json.loads(argv[argv.index("--agent") + 1])
        assert agent["profile"] == "inert", agent
        state.setdefault("budgets", []).append(agent["budget"]["requests"])
        policy = json.load(open(os.path.join(args[2], "training", "policy.json")))
        named = policy["grants"][0].get("build_payload")
        state.setdefault("builds", []).append({"payload": bytes(named).hex() if named else None, "height": height})
        state.setdefault("jobs", {})["b1" * 32] = state.get("build_state", "complete")
        reply({"job_id": "b1" * 32})
    if operation == "jobs/status":
        job = argv[argv.index("--job-id") + 1]
        reply({"job_id": job, "state": state["jobs"][job], "done": "1", "total": "1", "at": at, "result": None,
               "error": None})
    if operation == "work/commit-prepare":
        payload = json.loads(argv[argv.index("--payload") + 1])
        start = height + 1
        state["prepared_payload"] = payload
        # With --sign the node's automation session signs the core.
        signed = "--sign" in argv
        commit = state.get("commit", "c0" * 32)
        reply({"at": at, "prepared": "ee" * 32, "payload": payload["id"], "payload_bytes": payload["bytes"],
               "deadline": {"anchor": "cd" * 32, "start": str(start), "trial": "0", "seal": str(start + 1),
                            "draw_height": str(start + 4), "first": str(start + 7), "last": str(start + 17)},
               "register_by": str(start + 1), "author": "aa" * 32, "payer": "aa" * 32, "fee": "0",
               "stamp_bits": 9, "stamp": "3", "rebase": False, "initial": not signed, "core": "AAAA",
               "commit": {"type": "Commitment", "id": commit, "bytes": "900"} if signed else None,
               "authority": "Tk9ERQ" if signed else None})
    if operation == "work/commit":
        state["committed"] = argv
        state.setdefault("release", {})[state.get("commit", "c0" * 32)] = {
            "registration": {"registered": str(height + 1), "burn": "1100"}, "fee": "1100", "measured": None,
            "phase": "registered"}
        reply({"id": state.get("commit", "c0" * 32), "burn_if_registered": "1100", "burn_if_skipped": "0",
               "refund_on_omission": "0", "burn_at_parent": None, "register_by": str(height + 1)})
    if operation == "work/release-status":
        commit = argv[2]
        reply(state["release"][commit])
    if operation == "work/reveal":
        state["revealed"] = argv
        reply({"id": "0f" * 32})
    if operation == "work/results":
        assert argv[2] == "--commit" and len(argv[3]) == 64, argv
        reply({"items": state.get("results", []), "next_cursor": None})
    error("unsupported")
