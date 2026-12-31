#!/usr/bin/env python3
"""Write a disposable test definition: the pinned test genesis with other parameter values.

A node accepts any installed non-founding definition whose genesis it can rebuild
from the documents pinned in the executable, the installed parameter table and the
Pool 2 commitments (crates/nacre/src/status.rs `read_installed`), so a private
test network may choose its own table rows within their 06 inventory ranges.

This script starts from the pinned trace (spec/traces/00-genesis.json), sets the
given rows of its parameter table (each within the row's range; the whole table
passes the reference's joint constraints, reference/py nacre_ref/parameters.py
`validate`) and rederives the four objects that commit to the table: RuleSet,
UpgradeState, State and Genesis. With --time-ms it also sets the genesis time
(the trace's is 1800000000000, 2027-01-15). Every other object and the network number are
the trace's own. `nacre node start` checks the result again.

A producer clamps its host clock into the header time window after the median
of recent times (crates/nacre-order/src/node/read.rs `child_times`). With a
genesis time after the host clock every header takes the median plus one
millisecond, so the per-block work rule raises the work by about e^(1/11) per
block without end. With a genesis time well before the host clock every header
takes the median plus BlockDrift, the work falls to WorkMin and stays there, so
WorkMin sets a steady block rate.

Usage: test_definition.py --repo REPO --out DIR [--time-ms MS] FILE:NAME=VALUE ...
Writes DIR/genesis.nbe, DIR/parameters.nbe and DIR/definition.json. Needs blake3
(the rehearsal Python, with -I).
"""
import argparse
import hashlib
import json
import os
import sys


def parse_row(text):
    try:
        key, value = text.split("=", 1)
        file, name = key.split(":", 1)
        return int(file), name, int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"expected FILE:NAME=VALUE, got {text!r}")


def private_file(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)


def substitute(raw, old, new, what):
    """Replace the one occurrence of a 32-byte commitment."""
    if raw.count(old) != 1:
        sys.exit(f"{what}: expected one occurrence of {old.hex()}")
    return raw.replace(old, new)


def table(parameters, nbe, rows):
    """The trace's table with `rows` set, checked like the reference's own tables."""
    settings = parameters.inventory()
    for key, value in parameters.PUZZLE.items():
        _, low, high, unit = settings[6, key]
        settings[6, key] = value, low, high, unit
    for file, name, value in rows:
        if (file, name) not in settings:
            sys.exit(f"no parameter {file:02}:{name}")
        _, low, high, unit = settings[file, name]
        if not low <= value <= high:
            sys.exit(f"{file:02}:{name}={value} is outside {low}..{high}")
        settings[file, name] = value, low, high, unit
    try:
        parameters.validate(settings)
    except ValueError as error:
        sys.exit(f"the changed table fails the joint parameter constraints: {error}")
    return nbe.V1 + nbe.seq(parameters.encoded_rows(settings), 8192)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--time-ms", type=int)
    parser.add_argument("rows", nargs="+", type=parse_row)
    args = parser.parse_args()

    trace_dir = os.path.join(args.repo, "spec", "traces")
    raw = open(os.path.join(trace_dir, "00-genesis.json"), "rb").read()
    sums = dict(
        reversed(line.split()) for line in open(os.path.join(trace_dir, "SHA256SUMS")) if line.strip()
    )
    if hashlib.sha256(raw).hexdigest() != sums.get("00-genesis.json"):
        sys.exit("genesis trace does not match SHA256SUMS")
    trace = json.loads(raw)
    sys.path.insert(0, os.path.join(args.repo, "reference", "py"))
    from nacre_ref import nbe, parameters

    objects = {}
    for record in trace["objects"]:
        if record["type"] in ("ParameterTable", "RuleSet", "UpgradeState", "State", "Genesis"):
            if record["type"] in objects:
                sys.exit(f"expected one {record['type']}")
            wire = bytes.fromhex(record["nbe"])
            if nbe.H(record["tag"], wire) != bytes.fromhex(record["id"]):
                sys.exit(f"{record['type']} does not hash to its trace ID")
            objects[record["type"]] = record["tag"], wire
            if record["type"] == "Genesis":
                trace_time = record["inputs"]["time_ms"]

    tag, old_table = objects["ParameterTable"]
    if table(parameters, nbe, []) != old_table:
        sys.exit("the reference table without changes differs from the trace's table")
    new_table = table(parameters, nbe, args.rows)
    old = {"ParameterTable": nbe.H(tag, old_table)}
    new = {"ParameterTable": nbe.H(tag, new_table)}
    # Each object and the commitments it holds, in derivation order.
    for kind, fields in (("RuleSet", ["ParameterTable"]), ("UpgradeState", ["RuleSet"]),
                         ("State", ["UpgradeState"]), ("Genesis", ["RuleSet", "ParameterTable", "State"])):
        tag, wire = objects[kind]
        old[kind] = nbe.H(tag, wire)
        for field in fields:
            wire = substitute(wire, old[field], new[field], kind)
        if kind == "Genesis" and args.time_ms is not None:
            # Version (2 bytes), the 8-byte network, then the u64 time.
            if int.from_bytes(wire[10:18], "little") != trace_time:
                sys.exit("the trace genesis has an unexpected time layout")
            wire = wire[:10] + args.time_ms.to_bytes(8, "little") + wire[18:]
        new[kind] = nbe.H(tag, wire)
        objects[kind] = tag, wire

    os.makedirs(args.out, mode=0o700, exist_ok=False)
    private_file(os.path.join(args.out, "genesis.nbe"), objects["Genesis"][1])
    private_file(os.path.join(args.out, "parameters.nbe"), new_table)
    summary = {
        "genesis": new["Genesis"].hex(),
        "parameters": new["ParameterTable"].hex(),
        "trace_genesis": old["Genesis"].hex(),
        "rows": [{"file": f, "name": n, "value": v} for f, n, v in args.rows],
        "time_ms": int.from_bytes(objects["Genesis"][1][10:18], "little"),
    }
    private_file(os.path.join(args.out, "definition.json"), json.dumps(summary, sort_keys=True).encode())
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
