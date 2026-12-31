#!/usr/bin/env python3
"""The perpetual contributor loop.

  loop.py daemon --config DAEMON.json [--once]     run the training loop (training machine)
  loop.py status --config DAEMON.json              print contributor/status.json
  loop.py steer --config STEER.json [--once]       answer steering requests and mirror (next to the local node)
  loop.py teacher --config STEER.json --prompts FILE --source ID --out DIR [--max-tokens N]
                                                   write a teacher shard with its provenance
  loop.py distill --config STEER.json --categories FILE --out DIR [--only ID ...] [--until TIME] [--records N]
                                                   checked teacher shards by category (prompts and answers)
  loop.py sources list --contributor DIR
  loop.py sources decide --contributor DIR ID approved|rejected
                                                   a human decision, typed at a terminal

Run with `python3 -I`; the package next to this file is loaded explicitly.
steer and teacher send their model requests through the local node ("nacre"
and "data" in STEER.json): the node reads the person's models.json and holds
the key; without that file they send no model request.
"""

import argparse
import datetime
import json
import os
import signal
import sys
import time
from contextlib import contextmanager

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from contributor_loop import daemon as daemons  # noqa: E402
from contributor_loop import chat, evidence, distill, sources, steer, store  # noqa: E402


def run_daemon(args):
    config = daemons.load_config(args.config)
    contributor = os.path.join(config["data"], "contributor")
    os.makedirs(contributor, mode=0o700, exist_ok=True)
    with store.service_lock(os.path.join(contributor, "daemon.lock")) as acquired:
        if not acquired:
            raise SystemExit("the contributor daemon is already running on this node")
        return supervise_daemon(daemons.Daemon(config), args.once)


def supervise_daemon(loop, once):
    stopping = []
    signal.signal(signal.SIGTERM, lambda *_: stopping.append(True))
    signal.signal(signal.SIGINT, lambda *_: stopping.append(True))
    if once:
        loop.step()
        producer = loop.producer
        try:
            while not stopping and (loop.running_child() or (producer and producer.thread and producer.thread.is_alive())):
                time.sleep(loop.config["poll_seconds"])
                loop.step()
        finally:
            if producer:
                producer.close()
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
    allowed = {"state", "contributor", "exchange", "transport", "max_tokens", "poll_seconds", "nacre", "data",
               "timeout_seconds", "remote_contributor", "remote_outbox", "remote_inbox", "instructions",
               "reasoning_effort"}
    unknown = set(config) - allowed
    if unknown:
        raise SystemExit("unknown steer config field(s): %s" % ", ".join(sorted(unknown)))
    max_tokens = config.get("max_tokens")
    if max_tokens is not None and (type(max_tokens) is not int or max_tokens < 1):
        raise SystemExit("max_tokens is a positive integer, or absent to leave the length to the service")
    for name in ("nacre", "data"):
        if not isinstance(config.get(name), str) or not os.path.isabs(config[name]):
            raise SystemExit("%s is the absolute path of the local node's %s" % (
                name, "binary" if name == "nacre" else "data directory"))
    timeout = config.get("timeout_seconds", 600)
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise SystemExit("timeout_seconds is an integer from 1 to 3600")
    poll = config.get("poll_seconds", 30)
    if isinstance(poll, bool) or not isinstance(poll, (int, float)) or not 0 < poll <= 3600:
        raise SystemExit("poll_seconds is a number of seconds from 0 to 3600")
    effort = config.get("reasoning_effort")
    if effort is not None and not chat.effort_ok(effort):
        raise SystemExit("reasoning_effort is one word of 1 to 32 letters, digits, - or _, or absent")
    instructions = None
    if config.get("instructions") is not None:
        path = config["instructions"]
        if not isinstance(path, str) or not os.path.isabs(path):
            raise SystemExit("instructions is the absolute path of the deployment's steering instructions")
        try:
            instructions = steer.read_instructions(path)
        except (OSError, ValueError) as error:
            raise SystemExit("the steering instructions cannot be used: %s" % error)
    client = chat.Client(config["nacre"], config["data"], config["state"], timeout=timeout)
    transport = config.get("transport") or {}
    if "local" in transport:
        link = steer.LocalTransport(transport["local"])
    elif "rsync" in transport:
        link = steer.RsyncTransport(transport["rsync"])
    else:
        raise SystemExit('transport is {"local": DIR} or {"rsync": "host:/data-root"}')
    log = store.BoundedLog(os.path.join(config["state"], "steer.log"))
    steering = steer.Steering(client, max_tokens, log, instructions=instructions, reasoning_effort=effort,
                              progress_dir=os.path.join(config["state"], "steer-progress"))
    mirror = steer.Mirror(link, config["contributor"], config["exchange"],
                          remote_contributor=config.get("remote_contributor", "contributor"),
                          remote_outbox=config.get("remote_outbox", "contributor-loop/steer/outbox"),
                          remote_inbox=config.get("remote_inbox", "contributor-loop/steer/inbox"),
                          resolve=steering.choice)
    return config, client, mirror, steering


def client_state(client):
    """One line on the model client for the person: off, refused or which models serve which role."""
    try:
        return client.selection().summary()
    except chat.AccessError as error:
        return "the node refused the model list (%s); no model request is sent until it is fixed" % error


def run_steer(args):
    config, client, mirror, steering = steer_parts(args.config)
    print(client_state(client), file=sys.stderr)
    while True:
        if client.stopped():
            # An explicit stop: no further dispatch.
            return 0
        # A request refused for capacity waits for the next poll while that
        # poll comes before its deadline.
        poll = config.get("poll_seconds", 30)
        steer.serve_once(steering, mirror, retry_seconds=poll)
        if args.once:
            return 0
        time.sleep(poll)


def teacher_texts(client, order, source, prompts, max_tokens, evidence_refs):
    """The texts of one batch from one teacher model, through one node run.

    The first model in ORDER that answers the first prompt answers every
    later one; when it refuses, the batch ends with the texts it has, so a
    shard never mixes models and every text has its request ID."""
    model, records = None, []
    total = 0
    for text in prompts[:distill.MAX_REQUESTS]:
        messages = [{"role": "user", "content": text}]
        reply = None
        for candidate in (model,) if model else order:
            run = chat.run_id("teacher", source, candidate)
            try:
                reply = client.complete("teacher", candidate, run, len(records), messages, max_tokens=max_tokens)
                break
            except chat.Stopped as error:
                print("teacher stopped: %s" % error, file=sys.stderr)
                return model, records
            except chat.AccessError as error:
                print("teacher %s: %s" % (candidate, error), file=sys.stderr)
        if reply is None:
            if records:
                print("the batch ends after %d text(s)" % len(records), file=sys.stderr)
            return model, records
        model = reply["model"]
        ident = reply["request_id"]
        record = {"text": reply["content"], "model": model, "request_ids": [ident]}
        total += len(json.dumps(record, sort_keys=True).encode()) + 1
        if total > distill.MAX_SHARD_BYTES or ident in evidence_refs:
            break
        if reply.get("evidence"):
            evidence_refs[ident] = reply["evidence"]
        records.append(record)
    return model, records


def run_teacher(args):
    config, client, _, _ = steer_parts(args.config)
    with teacher_lock(config["contributor"]):
        return run_teacher_locked(args, config, client)


@contextmanager
def teacher_lock(contributor):
    os.makedirs(contributor, mode=0o700, exist_ok=True)
    with store.service_lock(os.path.join(contributor, "teacher.lock")) as held:
        if not held:
            raise SystemExit("a teacher producer is already running on this node")
        yield


def run_teacher_locked(args, config, client):
    if not sources.SOURCE_ID.fullmatch(args.source):
        raise SystemExit("bad source ID")
    if args.max_tokens is not None and args.max_tokens < 1:
        raise SystemExit("--max-tokens is a positive integer, or absent to leave the length to the service")
    client.journal = evidence.Journal(config["contributor"], data=config["data"])
    os.makedirs(args.out, mode=0o700, exist_ok=True)
    distill.enter_finished(args.out, config["contributor"], lambda _: None, client.journal)
    try:
        distill.check_registry_capacity(config["contributor"])
    except distill.Halted as error:
        raise SystemExit(str(error)) from None
    if not distill.valid_root(args.out):
        raise SystemExit("a private teacher root is required")
    shard = os.path.join(args.out, args.source)
    # A batch always gets a new pending ID: an existing shard or registry
    # entry (perhaps approved) is never replaced.
    if os.path.lexists(shard) or any(e["id"] == args.source for e in sources.load(config["contributor"])):
        raise SystemExit("source ID %s already exists; use a new ID for each teacher batch" % args.source)
    if client.stopped():
        raise SystemExit("the STOP file is present; no teacher request is sent")
    try:
        selection = client.selection()
    except chat.AccessError as error:
        raise SystemExit("the node refused the model list (%s); no teacher request is sent" % error)
    if not selection.configured:
        raise SystemExit("there is no models.json: the built-in model client is off; no teacher request is sent")
    if not selection.teachers:
        raise SystemExit("models.json lists no model for the teacher role; no teacher request is sent")
    with open(args.prompts) as handle:
        prompts = [line.strip() for line in handle if line.strip()]
    refs = {}
    model, records = teacher_texts(client, selection.teachers, args.source, prompts, args.max_tokens, refs)
    if not records:
        print("no teacher text was produced", file=sys.stderr)
        return 1
    try:
        summary = distill.write_shard(args.out, args.source, model, records, config["contributor"],
                                      client.journal, replies=refs)
    except sources.LockBusy:
        summary = {"shard": shard, "source": args.source, "records": len(records), "pending": [], "approved": []}
    print(json.dumps(summary, sort_keys=True))
    return 0


def end_time(text, now=None):
    """--until: an ISO 8601 UTC time (2026-01-01T05:50:00Z) or HH:MM UTC later today."""
    now = time.time() if now is None else now
    if text is None:
        return None
    try:
        if len(text) == 5 and text[2] == ":":
            today = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
            hour, minute = int(text[:2]), int(text[3:])
            value = today.replace(hour=hour, minute=minute, second=0, microsecond=0).timestamp()
        else:
            if not text.endswith("Z"):
                raise ValueError
            value = datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        raise SystemExit("--until is YYYY-MM-DDTHH:MM:SSZ or HH:MM (UTC)")
    if value <= now:
        raise SystemExit("--until is in the past")
    return value


def run_distill(args):
    config, _, _, _ = steer_parts(args.config)
    with teacher_lock(config["contributor"]):
        return run_distill_locked(args, config)


def run_distill_locked(args, config):
    try:
        categories = distill.load_categories(args.categories)
    except (OSError, distill.ConfigError) as error:
        raise SystemExit("the categories file cannot be used: %s" % error)
    if args.records is not None and args.records < 1:
        raise SystemExit("--records is a positive integer")
    known = {c["id"] for c in categories["categories"]}
    if args.only and not set(args.only) <= known:
        raise SystemExit("--only names a category the file does not have")
    until = end_time(args.until)
    client = chat.Client(config["nacre"], config["data"], config["state"], timeout=categories["request_seconds"],
                         journal=evidence.Journal(config["contributor"], data=config["data"]))
    stopping = []

    def stop(*_):
        # The request in flight finishes; no further one is sent.
        stopping.append(True)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    stopped = client.stopped
    client.stopped = lambda: bool(stopping) or stopped()
    client.stop_reason = lambda: "a stop signal was received" if stopping else "the STOP file is present"
    ended = []
    try:
        summaries = distill.run(client, config["contributor"], categories, args.out, only=args.only,
                                until=until, records=args.records, ended=ended)
    except distill.Ended as error:
        raise SystemExit(str(error))
    for summary in summaries:
        print(json.dumps(summary, sort_keys=True))
    if not summaries:
        print("no teacher text was produced%s" % (": %s" % ended[0] if ended else ""), file=sys.stderr)
        return 1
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
    command.add_argument("--max-tokens", type=int, default=None)
    command = commands.add_parser("distill")
    command.add_argument("--config", required=True)
    command.add_argument("--categories", required=True)
    command.add_argument("--out", required=True)
    command.add_argument("--only", nargs="+")
    command.add_argument("--until")
    command.add_argument("--records", type=int)
    command = commands.add_parser("sources")
    command.add_argument("--contributor")
    actions = command.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list")
    deciding = actions.add_parser("decide")
    for action in (listing, deciding):
        action.add_argument("--contributor", default=argparse.SUPPRESS)
    deciding.add_argument("id")
    deciding.add_argument("decision", choices=("approved", "rejected"))
    args = parser.parse_args(argv)
    if args.command == "sources" and not args.contributor:
        parser.error("sources requires --contributor")
    return {"daemon": run_daemon, "status": run_status, "steer": run_steer, "teacher": run_teacher,
            "distill": run_distill, "sources": run_sources}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
