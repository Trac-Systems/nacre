#!/usr/bin/env python3
"""Prepare one private test node data directory from the pinned genesis trace.

The layout is the one `nacre node start` reads (crates/nacre/src/status.rs
`local_definition`): genesis.nbe, parameters.nbe, objects/<hex id> for the
catalog, tokenizer/ with the three pinned tokenizer files. It also writes the host
approval in a scratch HOME so the real ~/.nacre stays untouched.

With --principal and --operations it also writes the CLI selection
(cli.json) and one multi-operation grant row (grants.json, operations
sorted). With --payout it writes the host mining configuration (mining.json).
With --definition it installs genesis.nbe and parameters.nbe from a disposable
test definition written by test_definition.py (the same catalog objects) instead
of the trace's own.

Usage: prepare_node.py --repo REPO --tokenizer DIR --home HOME --data DATA
           [--principal LABEL --operations A,B,...] [--payout HEX] [--definition DIR]
"""
import argparse
import hashlib
import json
import os
import shutil
import sys

CATALOG = {"Pool", "Suites", "Blob", "Source", "Document", "Problem", "Shard"}
TOKENIZER = ("tokenizer.json", "tokenizer_config.json", "chat_template.jinja")


def private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=False)
    os.chmod(path, 0o700)


def private_file(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", required=True)
    parser.add_argument("--tokenizer", required=True)
    parser.add_argument("--home", required=True)
    parser.add_argument("--data", required=True)
    parser.add_argument("--principal")
    parser.add_argument("--operations")
    parser.add_argument("--payout")
    parser.add_argument("--definition")
    args = parser.parse_args()

    trace_dir = os.path.join(args.repo, "spec", "traces")
    trace = os.path.join(trace_dir, "00-genesis.json")
    raw = open(trace, "rb").read()
    sums = dict(
        reversed(line.split()) for line in open(os.path.join(trace_dir, "SHA256SUMS")) if line.strip()
    )
    if hashlib.sha256(raw).hexdigest() != sums.get("00-genesis.json"):
        sys.exit("genesis trace does not match SHA256SUMS")
    objects = json.loads(raw)["objects"]
    single = {}
    for kind in ("Genesis", "ParameterTable"):
        found = [o for o in objects if o["type"] == kind]
        if len(found) != 1:
            sys.exit(f"expected one {kind}")
        single[kind] = bytes.fromhex(found[0]["nbe"])
    genesis_id = [o["id"] for o in objects if o["type"] == "Genesis"][0]
    if args.definition:
        single["Genesis"] = open(os.path.join(args.definition, "genesis.nbe"), "rb").read()
        single["ParameterTable"] = open(os.path.join(args.definition, "parameters.nbe"), "rb").read()
        genesis_id = json.load(open(os.path.join(args.definition, "definition.json")))["genesis"]

    private_dir(args.data)
    data = os.path.realpath(args.data)
    private_file(os.path.join(data, "genesis.nbe"), single["Genesis"])
    private_file(os.path.join(data, "parameters.nbe"), single["ParameterTable"])
    private_dir(os.path.join(data, "objects"))
    count = 0
    for record in objects:
        if record["type"] in CATALOG:
            private_file(os.path.join(data, "objects", record["id"]), bytes.fromhex(record["nbe"]))
            count += 1
    private_dir(os.path.join(data, "tokenizer"))
    for name in TOKENIZER:
        shutil.copyfile(os.path.join(args.tokenizer, name), os.path.join(data, "tokenizer", name))
        os.chmod(os.path.join(data, "tokenizer", name), 0o600)

    private_dir(args.home)
    private_dir(os.path.join(args.home, ".nacre"))
    approvals = json.dumps({"version": 1, "data": data}).encode()
    private_file(os.path.join(args.home, ".nacre", "approvals.json"), approvals)
    # The sidecar store; the loopback seed creates its transport keys.
    private_dir(os.path.join(data, "sidecar"))
    network = int.from_bytes(bytes.fromhex(json.loads(raw)["network"])[:4], "little")
    config = os.path.join(args.home, ".nacre")
    if args.principal:
        selection = {"version": 1, "principal": args.principal, "network": network, "fork": 0}
        private_file(os.path.join(config, "cli.json"), json.dumps(selection).encode())
        operations = sorted(set(args.operations.split(",")))
        grants = {"version": 1, "grants": [{"principal": args.principal, "client": "cli",
                                            "network": network, "fork": 0, "operations": operations}]}
        private_file(os.path.join(config, "grants.json"), json.dumps(grants).encode())
    if args.payout:
        mining = {"version": 1, "payout": args.payout}
        private_file(os.path.join(config, "mining.json"), json.dumps(mining).encode())
    print(json.dumps({"data": data, "home": args.home, "catalog_objects": count, "genesis": genesis_id,
                      "network": network}))


if __name__ == "__main__":
    main()
