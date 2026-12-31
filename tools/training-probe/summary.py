#!/usr/bin/env python3
"""Step records and the JSON summary of one rehearsal.

  summary.py step ROOT NAME RESULT REASON [--accounts ROLE=HEX,...]
      Append one step to ROOT/steps.jsonl with the state of nodes a, b and c
      at that moment: each node's checked head (height, block ID), model hash
      (the model ID of `model info --source head`, without the block it was
      read at) and NACRE balances (spendable, immature, locked) of the named
      accounts, keyed by ROLE so a fresh run's random account IDs do not
      enter the summary. RESULT is pass, fail, not-supported-yet or not-reached.
  summary.py same ROOT [--accounts ROLE=HEX,...]
      Print {"height": H, "same": BOOL, "nodes": ...}: at H, the lowest of the
      three checked heads, each node's block ID, model hash and balances read
      with --source {"height": "H"}, so a block mined meanwhile does not matter.
      BOOL is true only when every node answered every read (block ID,
      release, each account's spendable, immature and locked) and the values
      agree; "missing" names each node's failed or partial reads.
  summary.py history FILE
      Print counts of the loop's history rows (DATA/contributor/history.jsonl):
      rows, without gain, filed, the first landed row or null, and "retry":
      in history order the first attempt without gain that a later attempt
      of another cycle follows ({"no_gain_cycle", "next_cycle",
      "next_outcome"}), or null.
  summary.py write ROOT OUT
      Write OUT: {"version": 1, "steps": [...]} with sorted keys, two-space
      indentation and a final newline. It holds no time, port, path or
      process ID, so the summaries of the same run on two platforms can be
      compared byte for byte; the timings stay in ROOT/rehearse.log.

Reads go through probe.sh cli (inside the loopback sandbox on macOS).
"""
import base64
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
NACRE = "00" * 32
RELEASE_BYTES = 82


def cli(root, node, *args):
    done = subprocess.run(["sh", os.path.join(HERE, "probe.sh"), "cli", root, node, *args],
                          capture_output=True, timeout=600)
    try:
        reply = json.loads(done.stdout.decode(errors="replace").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None, "no-reply"
    if reply.get("ok") is not True:
        return None, (reply.get("error") or {}).get("code", "error")
    return reply.get("data"), None


def model_hash(release):
    try:
        raw = base64.urlsafe_b64decode(release + "=" * (-len(release) % 4))
    except (ValueError, TypeError):
        return None
    if len(raw) != RELEASE_BYTES:
        return None
    return raw[50:].hex()


def state_at(root, node, accounts, height):
    source = json.dumps({"height": str(height)})
    block, error = cli(root, node, "chain", "block", "--source", source)
    release, model_error = cli(root, node, "model", "info", "--source", source)
    balances = {}
    for role, account in accounts:
        reply, failed = cli(root, node, "wallet", "balance", "--account", account, "--asset", NACRE,
                            "--source", source)
        balances[role] = ({key: reply.get(key) for key in ("spendable", "immature", "locked")}
                             if reply else {"error": failed})
    return {"block_id": block.get("id") if block else None, "block_error": error,
            "model": model_hash(release) if release else None, "model_error": model_error,
            "balances": balances}


def missing(state, accounts):
    """The reads of one node's state that failed or lack a required field."""
    gaps = []
    if state["block_error"] is not None or state["block_id"] is None:
        gaps.append("block")
    if state["model_error"] is not None or state["model"] is None:
        gaps.append("release")
    for role, _ in accounts:
        balance = state["balances"].get(role) or {}
        if "error" in balance or any(balance.get(key) is None for key in ("spendable", "immature", "locked")):
            gaps.append("balance " + role)
    return gaps


def same(root, accounts):
    heights = []
    for node in "abc":
        head, _ = cli(root, node, "chain", "head")
        heights.append(int(head["height"]) if head else -1)
    height = min(heights)
    nodes = {node: state_at(root, node, accounts, height) for node in "abc"}
    gaps = {node: missing(state, accounts) for node, state in nodes.items()}
    # Values are compared only once every node answered every read in full.
    equal = (height >= 0 and not any(gaps.values())
             and nodes["a"] == nodes["b"] == nodes["c"])
    print(json.dumps({"height": height, "same": equal, "missing": {n: g for n, g in gaps.items() if g},
                      "nodes": nodes}, sort_keys=True))


def without_gain(row):
    return row.get("outcome") == "no-gain" or row.get("gate_passed") is False


def retry(rows):
    """In history order, the first completed attempt without gain that a
    distinct later attempt (another cycle) follows, or None."""
    for at, row in enumerate(rows):
        if not without_gain(row):
            continue
        later = next((r for r in rows[at + 1:] if r.get("cycle") is not None and r.get("cycle") != row.get("cycle")),
                     None)
        if later is not None:
            return {"no_gain_cycle": row.get("cycle"), "next_cycle": later["cycle"], "next_outcome": later.get("outcome")}
    return None


def history(path):
    try:
        with open(path) as handle:
            rows = [json.loads(line) for line in handle if line.strip()]
    except OSError:
        rows = []
    landed = next((r for r in rows if r.get("outcome") == "landed"), None)
    print(json.dumps({"rows": len(rows),
                      "no_gain": sum(1 for r in rows if without_gain(r)),
                      "filed": sum(1 for r in rows if r.get("submitted") is True),
                      "landed": landed, "retry": retry(rows)}, sort_keys=True))


def node_state(root, node, accounts):
    head, error = cli(root, node, "chain", "head")
    state = {"head": None if head is None else {"height": int(head["height"]), "block_id": head["block_id"]},
             "head_error": error}
    release, error = cli(root, node, "model", "info", "--source", "head")
    state["model"] = model_hash(release) if release else None
    state["model_error"] = error
    balances = {}
    for role, account in accounts:
        reply, error = cli(root, node, "wallet", "balance", "--account", account, "--asset", NACRE,
                           "--source", "head")
        balances[role] = ({key: reply.get(key) for key in ("spendable", "immature", "locked")}
                             if reply else {"error": error})
    state["balances"] = balances
    return state


def step(root, name, result, reason, accounts):
    if result not in ("pass", "fail", "not-supported-yet", "not-reached"):
        raise SystemExit("unknown result %r" % result)
    nodes = {node: node_state(root, node, accounts) for node in "abc"}
    record = {"step": name, "result": result, "reason": reason, "nodes": nodes}
    with open(os.path.join(root, "steps.jsonl"), "a") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    print("%s: %s: %s" % (name, result, reason))


def write(root, out):
    steps = []
    path = os.path.join(root, "steps.jsonl")
    if os.path.exists(path):
        with open(path) as handle:
            steps = [json.loads(line) for line in handle if line.strip()]
    text = json.dumps({"version": 1, "steps": steps}, sort_keys=True, indent=2) + "\n"
    with open(out, "w") as handle:
        handle.write(text)


def main(argv):
    accounts = []
    if "--accounts" in argv:
        at = argv.index("--accounts")
        accounts = [tuple(a.split("=", 1)) for a in argv[at + 1].split(",") if a]
        if any(len(pair) != 2 for pair in accounts):
            raise SystemExit("--accounts is ROLE=HEX,...")
        argv = argv[:at] + argv[at + 2:]
    if len(argv) == 5 and argv[0] == "step":
        step(argv[1], argv[2], argv[3], argv[4], accounts)
        return 0
    if len(argv) == 2 and argv[0] == "same":
        same(argv[1], accounts)
        return 0
    if len(argv) == 2 and argv[0] == "history":
        history(argv[1])
        return 0
    if len(argv) == 3 and argv[0] == "write":
        write(argv[1], argv[2])
        return 0
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
