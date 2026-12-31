"""Publish the same receipt records as the disposable node stand-in."""

import os

from contributor_loop import evidence, store


def record_receipt(config, role, job, reply):
    directory = os.path.join(config, "agent-ledger-v1", evidence.digest(job["run"].encode()))
    os.makedirs(config, mode=0o700, exist_ok=True)
    os.makedirs(os.path.dirname(directory), mode=0o700, exist_ok=True)
    os.makedirs(directory, mode=0o700, exist_ok=True)
    live = os.path.join(config, "agent-scheduler-v1.json")
    if not os.path.exists(live):
        store.write_atomic(os.path.join(config, "agent-scheduler-v1.lock"), b"")
        store.write_json(live, {"health": {}, "active": {}, "reconciling_stop": False})
    head_file = os.path.join(directory, "head.json")
    head = (store.read_json(head_file) or {}).get("Model", {})
    step = job["step"]
    if step != head.get("steps", 0):
        raise AssertionError("the mock node received a nonconsecutive step")
    raw = evidence.compact({"first": step, "previous": head.get("tail"), "steps": [{
        "id": reply["request_id"], "input": list(bytes.fromhex(evidence.digest(evidence.request_body(job)))),
        "output": list(bytes.fromhex(evidence.blob_id(reply["content"]))),
    }]})
    store.write_atomic(os.path.join(directory, "%016x.json" % step), raw)
    store.write_json(head_file, {"Model": {"role": role, "model": job["chat"]["model"], "steps": step + 1,
                                          "tail": list(bytes.fromhex(evidence.digest(raw))),
                                          "pending": None, "sealed": False}})
