#!/usr/bin/env python3
"""The one-time standing setup of the rehearsal, inside disposable roots.

  standing.py seed --data DATA --account HEX --key-id N
      Write the node-held seed sessions/key-<account>-<N>.seed (64 fresh
      random bytes: the ML-DSA-65 seed, then the Ed25519 seed), owner-only,
      never replacing one, and print its public key (base64url NBE), as
      `nacre wallet session-key-new` does. Needs the reference package
      (reference/py) and a Python with dilithium-py, cryptography and blake3.
  standing.py session-key-add --head JSON --account HEX --key B64 --expiry H
                              --limit UNITS --actions MASK [--rate R] [--units U]
      Print {"submit": ..., "action": ...}: the inputs of
      `nacre wallet session-key-add --submit JSON --action WIRE` for the
      account's first transaction (lane 0, nonce 0), the action encoded as the
      dashboard encodes it (crates/nacre/src/local/dashboard/nbe.js, tag 3).
  standing.py files --repo REPO --data DATA --home HOME --out OUT --work WORK
                    --nacre BIN --python PY --tokenizer DIR --principal LABEL
                    --network N --author HEX --endpoint URL --model ID
      Write the operator's files: DATA/training/policy.json (a dedicated
      teacher grant), DATA/contributor/source-policy.json, HOME/.nacre/models.json,
      and WORK/daemon.json, steer.json and categories.json for
      tools/contributor/loop/loop.py daemon in self-teach mode.
"""
import argparse
import base64
import json
import os
import sys

# Session permissions 48 (commitment) and 49 (opening); the founding
# network adds 47 (pledge): 985162418487296.
TRAINING_ACTIONS = (1 << 48) | (1 << 49)
NACRE = "00" * 32
WORK_ID = [0x81] * 32
FILING_ID = [0x82] * 32


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def private_dir(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def private_file(path, raw, replace=False):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if replace else os.O_EXCL)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)


def seed(args):
    sys.path.insert(0, os.path.join(args.repo, "reference", "py"))
    from nacre_ref.crypto import TestKey  # noqa: E402

    sessions = os.path.join(args.data, "sessions")
    private_dir(sessions)
    raw = os.urandom(64)
    key = TestKey(raw[:32], raw[32:])
    private_file(os.path.join(sessions, "key-%s-%d.seed" % (args.account, args.key_id)), raw)
    print(json.dumps({"key": b64(key.public)}))


def integer(value, width):
    return int(value).to_bytes(width, "little")


def length(value):
    out = b""
    while value >= 128:
        out += bytes([(value & 127) | 128])
        value >>= 7
    return out + bytes([value])


def session_key_add(args):
    head = json.loads(args.head)
    key = base64.urlsafe_b64decode(args.key + "=" * (-len(args.key) % 4))
    # tag 3: key, co_key none, expiry, max_per_day [(NACRE, limit)],
    # recipients none (any), actions, lane, calls [].
    action = (bytes([3]) + key + b"\x00" + integer(args.expiry, 8)
              + length(1) + bytes.fromhex(NACRE) + integer(args.limit, 16)
              + b"\x00" + integer(args.actions, 8) + integer(0, 2) + b"\x00")
    units, rate = args.units, args.rate
    product = rate * units
    fee_cap = product // 1000000 + (1 if product % 1000000 else 0)
    until = int(head["height"]) + 36
    submit = {"at": head, "sender": args.account, "lane": 0, "nonce": "0", "max_base_fee": str(rate),
              "tip": "0", "unit_limit": str(units), "valid_until": str(until), "sponsor": None,
              "payer_proof": None, "memo": "",
              "budget": {"account": args.account, "key_id": 0, "fee_cap": str(fee_cap),
                         "spend_cap": "100000000000", "expiry": str(until + 1), "requests": 1}}
    print(json.dumps({"submit": submit, "action": b64(action)}))


def categories():
    return {"version": 1, "license": "teacher-output",
            "license_note": "Deterministic stand-in teacher of the disposable rehearsal.",
            "max_requests": 40, "request_seconds": 120, "max_wait_seconds": 600,
            "categories": [{
                "id": "symbols", "check": "none", "records": 24, "batch": 6,
                "topics": ["practice text one", "practice text two", "practice text three"],
                "max_tokens": {"prompts": 1024, "answer": 4096},
                "prompts": {"system": "You write short practice prompts. Reply with a JSON list of strings.",
                            "user": "PROMPTS:symbols Write {count} new prompts about {topic}. Avoid: {avoid}"},
                "answer": {"system": "You answer with symbol practice text only.",
                           "user": "ANSWER:symbols {prompt}"}}]}


def files(args):
    data, home, out, work = (os.path.realpath(p) for p in (args.data, args.home, args.out, args.work))
    author = list(bytes.fromhex(args.author))
    training = os.path.join(data, "training")
    private_dir(training)
    policy = {"version": 1, "payout": author, "grants": [{
        "principal": args.principal, "network": args.network, "fork": 0, "account": author,
        "work": WORK_ID, "filing": FILING_ID, "requests": 400, "expiry": 100000,
        "fees": 10 ** 12, "device_millis": 4 * 3600 * 1000, "opening_millis": 600 * 1000,
        "teacher_build": ["weight-space", "gradient"]}]}
    private_file(os.path.join(training, "policy.json"), json.dumps(policy).encode(), replace=True)
    contributor = os.path.join(data, "contributor")
    private_dir(contributor)
    private_file(os.path.join(contributor, "source-policy.json"),
                 json.dumps({"version": 1, "licenses": ["teacher-output"], "origins": ["teacher"]}).encode(),
                 replace=True)
    models = {"version": 1, "endpoint": args.endpoint,
              "models": [{"id": args.model, "roles": ["teacher"]}]}
    private_file(os.path.join(home, ".nacre", "models.json"), json.dumps(models).encode(), replace=True)
    private_dir(work)
    private_dir(out)
    state = os.path.join(work, "steer-state")
    exchange = os.path.join(work, "steer-exchange")
    for path in (state, exchange):
        private_dir(path)
    steer = {"nacre": args.nacre, "data": data, "state": state, "contributor": contributor,
             "exchange": exchange, "transport": {"local": data}, "poll_seconds": 5, "timeout_seconds": 600}
    private_file(os.path.join(work, "steer.json"), json.dumps(steer, indent=1).encode(), replace=True)
    private_file(os.path.join(work, "categories.json"), json.dumps(categories(), indent=1).encode(), replace=True)
    trainer = os.path.join(args.repo, "tools", "contributor", "trainer", "trainer.py")
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": home}
    daemon = {
        "nacre": args.nacre, "data": data, "work": os.path.join(work, "loop"),
        "env": env,
        "trainer": [args.python, "-I", trainer],
        "trainer_env": dict(env, NACRE_TEXT_TOKENIZER_DIR=args.tokenizer),
        "teacher_dir": os.path.join(out, "shards"),
        "train": os.path.join(out, "train"),
        "heldout": os.path.join(out, "heldout", "heldout.bin"),
        "principal": args.principal,
        "provision": "teacher", "search": False, "methods": ["weight-space", "gradient"],
        "self_teach": {"steer": "steer.json", "categories": "categories.json", "tokenizer": args.tokenizer,
                       "interval_seconds": 30, "heldout_fraction": "0.25", "heldout_tokens": 16384},
        "caps": {"seconds": 900, "steps": 2000, "memory_gb": 8},
        "evaluate_reserve_seconds": 120, "evaluate_seq_len": 64, "evaluate_windows": 64,
        "plan_wait_seconds": 30, "block_seconds": 45, "poll_seconds": 5, "sync_seconds": 60,
        "min_attempt_seconds": 30, "max_ready_seconds": 1800,
        "margin": {"factor": 1.0, "ticks": 0, "heldout_nats": 0.0, "heldout_relative": 0.0,
                   "heldout_min_tokens": 4096},
        "machine": "rehearsal-a",
    }
    private_file(os.path.join(work, "daemon.json"), json.dumps(daemon, indent=1).encode(), replace=True)
    print(json.dumps({"daemon": os.path.join(work, "daemon.json"), "policy": os.path.join(training, "policy.json")}))


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("seed")
    command.add_argument("--repo", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
    command.add_argument("--data", required=True)
    command.add_argument("--account", required=True)
    command.add_argument("--key-id", type=int, default=0)
    command = commands.add_parser("session-key-add")
    for name in ("--head", "--account", "--key"):
        command.add_argument(name, required=True)
    command.add_argument("--expiry", type=int, required=True)
    command.add_argument("--limit", type=int, required=True)
    command.add_argument("--actions", type=int, default=TRAINING_ACTIONS)
    command.add_argument("--rate", type=int, default=2)
    command.add_argument("--units", type=int, default=700000)
    command = commands.add_parser("files")
    for name in ("--repo", "--data", "--home", "--out", "--work", "--nacre", "--python", "--tokenizer",
                 "--principal", "--author", "--endpoint", "--model"):
        command.add_argument(name, required=True)
    command.add_argument("--network", type=int, required=True)
    args = parser.parse_args()
    return {"seed": seed, "session-key-add": session_key_add, "files": files}[args.command](args) or 0


if __name__ == "__main__":
    sys.exit(main())
