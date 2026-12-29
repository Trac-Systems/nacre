#!/usr/bin/env python3
"""The perpetual contributor loop.

  loop.py daemon --config DAEMON.json [--once]     run the training loop (training machine)
  loop.py status --config DAEMON.json              print contributor/status.json
  loop.py steer --config STEER.json [--once]       answer steering requests and mirror (owner's Mac)
  loop.py teacher --config STEER.json --prompts FILE --source ID --out DIR
                                                   write a teacher shard with its provenance
  loop.py sources list --contributor DIR
  loop.py sources decide --contributor DIR ID approved|rejected
                                                   a human decision, typed at a terminal

Run with `python3 -I`; the package next to this file is loaded explicitly.
"""

import argparse
import json
import os
import signal
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from contributor_loop import daemon as daemons  # noqa: E402
from contributor_loop import mayhem, sources, steer, store  # noqa: E402


def run_daemon(args):
    config = daemons.load_config(args.config)
    loop = daemons.Daemon(config)
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    signal.signal(signal.SIGINT, lambda *_: stopping.append(True))
    if args.once:
        # A trainer the single step starts is supervised until no child runs.
        loop.step()
        while loop.running_child() and not stopping:
            time.sleep(config["poll_seconds"])
            loop.step()
        if stopping:
            loop.stop_training("the daemon stopped")
            loop.write_status()
        return 0
    loop.run(stop=lambda: bool(stopping))
    loop.stop_training("the daemon stopped")
    loop.set_state("stopped", "the daemon stopped")
    loop.write_status()
    return 0


def run_status(args):
    config = daemons.load_config(args.config)
    status = store.read_json(os.path.join(config["data"], "contributor", "status.json"), None)
    print(json.dumps(status, indent=1, sort_keys=True))
    return 0 if status else 1


def steer_parts(path):
    with open(path) as handle:
        config = json.load(handle)
    allowed = {"state", "contributor", "exchange", "transport", "max_tokens", "poll_seconds", "capacity_file",
               "remote_contributor", "remote_outbox", "remote_inbox"}
    unknown = set(config) - allowed
    if unknown:
        raise SystemExit("unknown steer config field(s): %s" % ", ".join(sorted(unknown)))
    client = mayhem.Client(config["state"], capacity_file=config.get("capacity_file"), key_files=config.get("key_files"))
    transport = config.get("transport") or {}
    if "local" in transport:
        link = steer.LocalTransport(transport["local"])
    elif "rsync" in transport:
        link = steer.RsyncTransport(transport["rsync"])
    else:
        raise SystemExit('transport is {"local": DIR} or {"rsync": "host:/data-root"}')
    mirror = steer.Mirror(link, config["contributor"], config["exchange"], client,
                          remote_contributor=config.get("remote_contributor", "contributor"),
                          remote_outbox=config.get("remote_outbox", "contributor-loop/steer/outbox"),
                          remote_inbox=config.get("remote_inbox", "contributor-loop/steer/inbox"))
    log = store.BoundedLog(os.path.join(config["state"], "steer.log"))
    return config, client, mirror, steer.Steering(client, config.get("max_tokens", 4096), log)


def run_steer(args):
    config, client, mirror, steering = steer_parts(args.config)
    stop_file = os.path.join(config["state"], "STOP")
    while True:
        if os.path.exists(stop_file):
            # An explicit stop: no further dispatch.
            return 0
        steer.serve_once(steering, mirror)
        if args.once:
            return 0
        time.sleep(config.get("poll_seconds", 30))


def run_teacher(args):
    config, client, _, _ = steer_parts(args.config)
    if not sources.SOURCE_ID.match(args.source):
        raise SystemExit("bad source ID")
    shard = os.path.join(args.out, args.source)
    # A batch always gets a new pending ID: an existing shard or registry
    # entry (perhaps approved) is never replaced.
    if os.path.exists(shard) or any(e["id"] == args.source for e in sources.load(config["contributor"])):
        raise SystemExit("source ID %s already exists; use a new ID for each teacher batch" % args.source)
    if client.stopped():
        raise SystemExit("the STOP file is present; no teacher request is sent")
    os.makedirs(shard, mode=0o700)
    records, provenance = [], {}
    with open(args.prompts) as handle:
        prompts = [line.strip() for line in handle if line.strip()]
    for index, text in enumerate(prompts):
        reply = None
        stopped = False
        for model in mayhem.TEACHER_ORDER:
            try:
                reply = client.complete("teacher", model, [{"role": "user", "content": text}],
                                        max_tokens=args.max_tokens, logical="%s-%d" % (args.source, index))
                break
            except mayhem.Stopped as error:
                print("teacher stopped: %s" % error, file=sys.stderr)
                stopped = True
                break
            except (mayhem.AccessError, mayhem.Busy) as error:
                print("teacher %s: %s" % (model, error), file=sys.stderr)
            except (mayhem.Unresolved, mayhem.Mismatch) as error:
                print("teacher %s stopped: %s" % (model, error), file=sys.stderr)
                reply = None
                break
        if reply is None or stopped:
            break
        records.append({"text": reply["content"], "model": reply["model"], "request_ids": reply["request_ids"]})
        provenance.setdefault(reply["model"], []).extend(reply["request_ids"])
    if not records:
        print("no teacher text was produced", file=sys.stderr)
        return 1
    store.write_atomic(os.path.join(shard, "data.jsonl"),
                       "".join(json.dumps(r, sort_keys=True) + "\n" for r in records))
    store.write_json(os.path.join(shard, "provenance.json"),
                     {"teacher": [{"model": m, "request_ids": ids} for m, ids in sorted(provenance.items())],
                      "records": len(records)})
    added = sources.add_pending(config["contributor"], [{
        "id": args.source, "name": "Teacher text %s" % args.source, "url": "local:%s" % args.source,
        "revision": None, "license": "teacher-output", "license_evidence_url": None,
        "size_bytes": os.path.getsize(os.path.join(shard, "data.jsonl")), "origin": "added-by-human",
        "provenance_note": "Generated by %s; request IDs in provenance.json." % ", ".join(sorted(provenance)),
    }])
    print(json.dumps({"shard": shard, "records": len(records), "pending": added}))
    return 0


def run_sources(args):
    entries = sources.load(args.contributor)
    if args.action == "list":
        for entry in entries:
            print("%-40s %-9s %-14s %s" % (entry["id"], entry.get("status"), entry.get("license"), entry.get("name")))
        return 0
    if not sys.stdin.isatty():
        raise SystemExit("a source decision is made by a person at a terminal")
    entry = next((e for e in entries if e["id"] == args.id), None)
    if entry is None:
        raise SystemExit("no source %r" % args.id)
    print(json.dumps(entry, indent=1, sort_keys=True))
    typed = input("Type the source ID to mark it %s: " % args.decision).strip()
    if typed != args.id:
        raise SystemExit("not confirmed")
    sources.decide(args.contributor, args.id, args.decision)
    print("%s is now %s" % (args.id, args.decision))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="loop.py")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("daemon")
    command.add_argument("--config", required=True)
    command.add_argument("--once", action="store_true")
    command = commands.add_parser("status")
    command.add_argument("--config", required=True)
    command = commands.add_parser("steer")
    command.add_argument("--config", required=True)
    command.add_argument("--once", action="store_true")
    command = commands.add_parser("teacher")
    command.add_argument("--config", required=True)
    command.add_argument("--prompts", required=True)
    command.add_argument("--source", required=True)
    command.add_argument("--out", required=True)
    command.add_argument("--max-tokens", type=int, default=2048)
    command = commands.add_parser("sources")
    command.add_argument("action", choices=("list", "decide"))
    command.add_argument("--contributor", required=True)
    command.add_argument("id", nargs="?")
    command.add_argument("decision", nargs="?", choices=("approved", "rejected"))
    args = parser.parse_args(argv)
    if args.command == "sources" and args.action == "decide" and not (args.id and args.decision):
        parser.error("decide needs ID and approved|rejected")
    return {"daemon": run_daemon, "status": run_status, "steer": run_steer, "teacher": run_teacher,
            "sources": run_sources}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
