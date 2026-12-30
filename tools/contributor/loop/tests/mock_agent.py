"""A stand-in for `nacre --json agent OP --data D` driven by a JSON state file.

MOCK_AGENT_STATE names the file. Every call is appended to its "calls" list
as {"op", "data", "job"}. State fields:

  selection   the `agent models` answer, or {"error": code} for a refusal
  replies     by model ID: a queue of {"content", "id", "delay": optional
              seconds to wait first, after writing STATE.started} or
              {"error": code, "message": optional text in place of the default}
  runs        kept by the mock: a run holds the model of its first job, and a
              job's step must be the number of its completed steps, as in
              the node's scheduler
"""
import fcntl
import json
import os
import sys
import time

path = os.environ["MOCK_AGENT_STATE"]
args = sys.argv[1:]
assert args[:2] == ["--json", "agent"] and args[3] == "--data" and len(args) == 5, args
operation, data = args[2], args[4]
job = sys.stdin.read()
with open(path + ".lock", "a+") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    with open(path) as handle:
        state = json.load(handle)
    state.setdefault("calls", []).append({"op": operation, "data": data, "job": json.loads(job) if job else None})

    def finish(envelope, code):
        with open(path, "w") as handle:
            json.dump(state, handle)
        print(json.dumps(envelope))
        sys.exit(code)

    def error(code, message=None):
        finish({"ok": False, "error": {"code": code, "message": message or "The node refused: %s." % code,
                                       "hint": "", "deadline": None}}, 3)

    if operation == "models":
        selection = state["selection"]
        if "error" in selection:
            error(selection["error"])
        finish({"ok": True, "data": {"text": json.dumps(selection) + "\n"}}, 0)
    assert operation in ("contributor", "teacher"), operation
    job = json.loads(job)
    model = job["chat"]["model"]
    run = state.setdefault("runs", {}).setdefault(job["run"], {"model": model, "steps": 0})
    if run["model"] != model or run["steps"] != job["step"]:
        error("unverified")
    queue = state.setdefault("replies", {}).get(model) or []
    if not queue:
        error("unverified")
    reply = queue.pop(0)
    if "error" in reply:
        error(reply["error"], reply.get("message"))
    if reply.get("delay"):
        with open(path + ".started", "w"):
            pass
        time.sleep(reply["delay"])
    run["steps"] += 1
    body = {"id": reply["id"], "model": reply.get("model", model), "object": "chat.completion",
            "choices": [{"index": 0, "message": {"role": "assistant", "content": reply["content"]},
                         "finish_reason": "stop"}]}
    finish({"ok": True, "data": {"text": json.dumps(body)}}, 0)
